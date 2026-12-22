# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Crash-Consistent Execution Journal & Transactional Outbox for ABBX Runtime Defense v1.3.0 (Batch 4).

Addresses the failure window between lease consumption and downstream MCP tool execution across
nine durable execution states:
- RECEIVED
- AUTHORIZED
- AWAITING_APPROVAL
- EXECUTION_RESERVED
- EXECUTION_STARTED
- EXECUTION_CONFIRMED
- EXECUTION_FAILED
- OUTCOME_UNKNOWN
- DENIED

Safety & Crash-Recovery Guarantees:
1. Every protected invocation records a durable journal row and unique `downstream_idempotency_key`
   before downstream tool execution begins.
2. Transitioning `EXECUTION_RESERVED -> EXECUTION_STARTED` enforces reservation expiration and
   single-start atomicity (`SELECT ... FOR UPDATE` in PostgreSQL, `BEGIN IMMEDIATE` in SQLite,
   `RLock` in memory), preventing duplicate concurrent execution of reserved actions.
3. If a process crashes or restarts after `EXECUTION_STARTED` and before `EXECUTION_CONFIRMED` /
   `EXECUTION_FAILED`, `reconcile_interrupted_executions()` deterministically transitions the
   in-flight record to `OUTCOME_UNKNOWN`.
4. Ambiguous destructive or non-idempotent operations (`OUTCOME_UNKNOWN`) are NEVER automatically
   retried (`auto_retry_permitted=False`). They surface explicitly for operator reconciliation.
5. Note on external systems: ABBX does NOT claim arbitrary cross-system exactly-once execution;
   end-to-end deduplication across external backends requires downstream cooperation via the
   propagated `downstream_idempotency_key` or idempotent backend operations.
"""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from enum import StrEnum
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
from threading import RLock
from typing import Any

from pydantic import Field

from .coordinator import AdminAuthorizationError, require_admin_principal
from .models import AdminPrincipal, StrictDefenseModel, _validate_safe_token
from .pool import DefenseConnectionPool
from .storage import DefenseStorageError


class ExecutionState(StrEnum):
    RECEIVED = "RECEIVED"
    AUTHORIZED = "AUTHORIZED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    EXECUTION_RESERVED = "EXECUTION_RESERVED"
    EXECUTION_STARTED = "EXECUTION_STARTED"
    EXECUTION_CONFIRMED = "EXECUTION_CONFIRMED"
    EXECUTION_FAILED = "EXECUTION_FAILED"
    OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"
    DENIED = "DENIED"


ALLOWED_JOURNAL_TRANSITIONS: dict[ExecutionState, frozenset[ExecutionState]] = {
    ExecutionState.RECEIVED: frozenset(
        {
            ExecutionState.AUTHORIZED,
            ExecutionState.AWAITING_APPROVAL,
            ExecutionState.EXECUTION_RESERVED,
            ExecutionState.DENIED,
        }
    ),
    ExecutionState.AUTHORIZED: frozenset(
        {
            ExecutionState.EXECUTION_RESERVED,
            ExecutionState.DENIED,
            ExecutionState.EXECUTION_FAILED,
        }
    ),
    ExecutionState.AWAITING_APPROVAL: frozenset(
        {
            ExecutionState.AUTHORIZED,
            ExecutionState.EXECUTION_RESERVED,
            ExecutionState.DENIED,
            ExecutionState.EXECUTION_FAILED,
        }
    ),
    ExecutionState.EXECUTION_RESERVED: frozenset(
        {
            ExecutionState.EXECUTION_STARTED,
            ExecutionState.EXECUTION_FAILED,
            ExecutionState.DENIED,
        }
    ),
    ExecutionState.EXECUTION_STARTED: frozenset(
        {
            ExecutionState.EXECUTION_CONFIRMED,
            ExecutionState.EXECUTION_FAILED,
            ExecutionState.OUTCOME_UNKNOWN,
        }
    ),
    ExecutionState.OUTCOME_UNKNOWN: frozenset(
        {
            ExecutionState.EXECUTION_CONFIRMED,
            ExecutionState.EXECUTION_FAILED,
        }
    ),
    ExecutionState.EXECUTION_CONFIRMED: frozenset(),
    ExecutionState.EXECUTION_FAILED: frozenset(),
    ExecutionState.DENIED: frozenset(),
}


class ExecutionJournalConflictError(DefenseStorageError):
    """Raised when an execution reservation is expired, already started, or violates state machine transitions."""


class ExecutionJournalRecord(StrictDefenseModel):
    journal_id: str
    action_id: str
    decision_id: str | None = None
    approval_id: str | None = None
    lease_id: str | None = None
    downstream_idempotency_key: str
    action_fingerprint_sha256: str
    run_id: str
    session_id: str
    agent_instance_id: str
    server_id: str
    tool_id: str
    operation: str
    resource_id: str
    state: ExecutionState
    is_destructive: bool = False
    auto_retry_permitted: bool = False
    attempt_count: int = Field(default=0, ge=0)
    reservation_expires_at_utc: datetime | None = None
    started_at_utc: datetime | None = None
    completed_at_utc: datetime | None = None
    outcome_summary: str = ""
    reconciliation_status: str = "NONE"
    reconciliation_notes: str = ""
    state_history: tuple[dict[str, Any], ...] = ()
    created_at_utc: datetime
    updated_at_utc: datetime


class ExecutionOutboxRecord(StrictDefenseModel):
    outbox_id: str
    journal_id: str
    action_id: str
    event_type: str
    payload: dict[str, Any] = Field(default_factory=dict)
    dispatched: bool = False
    created_at_utc: datetime
    dispatched_at_utc: datetime | None = None


class ReconciliationSummary(StrictDefenseModel):
    swept_at_utc: datetime
    expired_reservations_failed: int
    interrupted_executions_marked_unknown: int
    auto_retried_destructive_actions: int = 0
    affected_journal_ids: tuple[str, ...] = ()


def _utc(dt: datetime | None = None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def build_downstream_idempotency_key(action_id: str, action_fingerprint_sha256: str) -> str:
    _validate_safe_token(action_id, "action_id")
    digest = hashlib.sha256(f"{action_id}:{action_fingerprint_sha256}".encode("utf-8")).hexdigest()[:20]
    return f"abbx_ds_{digest}"


_SQLITE_JOURNAL_DDL = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS abb_execution_journal (
    journal_id TEXT PRIMARY KEY,
    action_id TEXT NOT NULL UNIQUE,
    downstream_idempotency_key TEXT NOT NULL UNIQUE,
    run_id TEXT NOT NULL,
    state TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS abb_execution_outbox (
    outbox_id TEXT PRIMARY KEY,
    journal_id TEXT NOT NULL,
    dispatched INTEGER NOT NULL DEFAULT 0,
    created_at_utc TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
"""


class ExecutionJournalManager:
    """Durable execution journal and transactional outbox supporting InMemory, SQLite, and pooled PostgreSQL."""

    def __init__(
        self,
        *,
        pg_pool: DefenseConnectionPool | None = None,
        sqlite_path: str | Path | None = None,
        reservation_ttl_seconds: int = 60,
    ) -> None:
        self._pg_pool = pg_pool
        self._sqlite_path = Path(sqlite_path) if sqlite_path is not None else None
        self._reservation_ttl = max(5, int(reservation_ttl_seconds))
        self._lock = RLock()
        self._mem_by_id: dict[str, ExecutionJournalRecord] = {}
        self._mem_by_action: dict[str, str] = {}
        self._mem_idem: set[str] = set()
        self._mem_outbox: dict[str, ExecutionOutboxRecord] = {}

        if self._sqlite_path is not None:
            self._sqlite_path.parent.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect(self._sqlite_path)) as conn:
                conn.executescript(_SQLITE_JOURNAL_DDL)

    def _validate_transition(self, current: ExecutionState, target: ExecutionState) -> None:
        if target not in ALLOWED_JOURNAL_TRANSITIONS.get(current, frozenset()):
            raise ExecutionJournalConflictError(
                f"Invalid execution journal transition: {current.value} -> {target.value}"
            )

    def create_received_entry(
        self,
        *,
        action_id: str,
        action_fingerprint_sha256: str,
        run_id: str,
        session_id: str,
        agent_instance_id: str,
        server_id: str,
        tool_id: str,
        operation: str,
        resource_id: str,
        is_destructive: bool,
        now_utc: datetime | None = None,
    ) -> ExecutionJournalRecord:
        ts = _utc(now_utc)
        journal_id = _new_id("jrn")
        ds_key = build_downstream_idempotency_key(action_id, action_fingerprint_sha256)
        rec = ExecutionJournalRecord(
            journal_id=journal_id,
            action_id=action_id,
            downstream_idempotency_key=ds_key,
            action_fingerprint_sha256=action_fingerprint_sha256,
            run_id=run_id,
            session_id=session_id,
            agent_instance_id=agent_instance_id,
            server_id=server_id,
            tool_id=tool_id,
            operation=operation,
            resource_id=resource_id,
            state=ExecutionState.RECEIVED,
            is_destructive=is_destructive,
            # Non-idempotent destructive calls NEVER permit automatic retries!
            auto_retry_permitted=False,
            attempt_count=0,
            state_history=({"state": ExecutionState.RECEIVED.value, "at_utc": ts.isoformat()},),
            created_at_utc=ts,
            updated_at_utc=ts,
        )
        outbox = ExecutionOutboxRecord(
            outbox_id=_new_id("obx"),
            journal_id=journal_id,
            action_id=action_id,
            event_type="execution.received",
            payload={"state": rec.state.value, "tool_id": tool_id, "resource_id": resource_id},
            created_at_utc=ts,
        )
        self._insert_tx(rec, outbox)
        return rec

    def reserve_execution(
        self,
        *,
        journal_id: str,
        decision_id: str,
        lease_id: str | None = None,
        approval_id: str | None = None,
        reservation_ttl_seconds: int | None = None,
        now_utc: datetime | None = None,
    ) -> ExecutionJournalRecord:
        ts = _utc(now_utc)
        ttl = max(1, int(reservation_ttl_seconds or self._reservation_ttl))

        def _mutator(cur_rec: ExecutionJournalRecord) -> tuple[ExecutionJournalRecord, str]:
            if cur_rec.state == ExecutionState.RECEIVED:
                # Record intermediate AUTHORIZED step in state history before EXECUTION_RESERVED
                hist = list(cur_rec.state_history)
                hist.append({"state": ExecutionState.AUTHORIZED.value, "at_utc": ts.isoformat()})
                hist.append({"state": ExecutionState.EXECUTION_RESERVED.value, "at_utc": ts.isoformat()})
            else:
                self._validate_transition(cur_rec.state, ExecutionState.EXECUTION_RESERVED)
                hist = list(cur_rec.state_history) + [
                    {"state": ExecutionState.EXECUTION_RESERVED.value, "at_utc": ts.isoformat()}
                ]
            updated = cur_rec.model_copy(
                update={
                    "decision_id": decision_id,
                    "lease_id": lease_id,
                    "approval_id": approval_id or cur_rec.approval_id,
                    "state": ExecutionState.EXECUTION_RESERVED,
                    "reservation_expires_at_utc": ts + timedelta(seconds=ttl),
                    "outcome_summary": "RESERVED_AWAITING_DOWNSTREAM_START",
                    "state_history": tuple(hist),
                    "updated_at_utc": ts,
                }
            )
            return updated, "execution.reserved"

        return self._transition_tx(journal_id, _mutator, ts)

    def mark_awaiting_approval(
        self,
        *,
        journal_id: str,
        decision_id: str,
        approval_id: str,
        now_utc: datetime | None = None,
    ) -> ExecutionJournalRecord:
        ts = _utc(now_utc)

        def _mutator(cur_rec: ExecutionJournalRecord) -> tuple[ExecutionJournalRecord, str]:
            self._validate_transition(cur_rec.state, ExecutionState.AWAITING_APPROVAL)
            hist = list(cur_rec.state_history) + [
                {"state": ExecutionState.AWAITING_APPROVAL.value, "approval_id": approval_id, "at_utc": ts.isoformat()}
            ]
            return (
                cur_rec.model_copy(
                    update={
                        "decision_id": decision_id,
                        "approval_id": approval_id,
                        "state": ExecutionState.AWAITING_APPROVAL,
                        "outcome_summary": "HELD_FOR_OIDC_HUMAN_APPROVAL",
                        "state_history": tuple(hist),
                        "updated_at_utc": ts,
                    }
                ),
                "execution.awaiting_approval",
            )

        return self._transition_tx(journal_id, _mutator, ts)

    def mark_denied(
        self,
        *,
        journal_id: str,
        decision_id: str | None,
        reason_summary: str,
        now_utc: datetime | None = None,
    ) -> ExecutionJournalRecord:
        ts = _utc(now_utc)

        def _mutator(cur_rec: ExecutionJournalRecord) -> tuple[ExecutionJournalRecord, str]:
            self._validate_transition(cur_rec.state, ExecutionState.DENIED)
            hist = list(cur_rec.state_history) + [
                {"state": ExecutionState.DENIED.value, "reason": reason_summary, "at_utc": ts.isoformat()}
            ]
            return (
                cur_rec.model_copy(
                    update={
                        "decision_id": decision_id or cur_rec.decision_id,
                        "state": ExecutionState.DENIED,
                        "completed_at_utc": ts,
                        "outcome_summary": reason_summary,
                        "state_history": tuple(hist),
                        "updated_at_utc": ts,
                    }
                ),
                "execution.denied",
            )

        return self._transition_tx(journal_id, _mutator, ts)

    def begin_downstream_execution(
        self,
        *,
        journal_id: str,
        now_utc: datetime | None = None,
    ) -> ExecutionJournalRecord:
        """Atomically claims `EXECUTION_RESERVED -> EXECUTION_STARTED`, rejecting expired or duplicate starts."""
        ts = _utc(now_utc)

        def _mutator(cur_rec: ExecutionJournalRecord) -> tuple[ExecutionJournalRecord, str]:
            if cur_rec.state == ExecutionState.EXECUTION_STARTED:
                raise ExecutionJournalConflictError(
                    f"Duplicate execution prevented: journal {journal_id!r} already started."
                )
            self._validate_transition(cur_rec.state, ExecutionState.EXECUTION_STARTED)
            if cur_rec.reservation_expires_at_utc is not None and ts >= _utc(cur_rec.reservation_expires_at_utc):
                raise ExecutionJournalConflictError(
                    f"Execution reservation expired at {_utc(cur_rec.reservation_expires_at_utc).isoformat()}."
                )
            hist = list(cur_rec.state_history) + [
                {"state": ExecutionState.EXECUTION_STARTED.value, "attempt": cur_rec.attempt_count + 1, "at_utc": ts.isoformat()}
            ]
            return (
                cur_rec.model_copy(
                    update={
                        "state": ExecutionState.EXECUTION_STARTED,
                        "attempt_count": cur_rec.attempt_count + 1,
                        "started_at_utc": ts,
                        "outcome_summary": "DOWNSTREAM_DISPATCH_IN_FLIGHT",
                        "state_history": tuple(hist),
                        "updated_at_utc": ts,
                    }
                ),
                "execution.started",
            )

        return self._transition_tx(journal_id, _mutator, ts)

    def confirm_execution(
        self,
        *,
        journal_id: str,
        outcome_summary: str = "DOWNSTREAM_EXECUTION_CONFIRMED",
        now_utc: datetime | None = None,
    ) -> ExecutionJournalRecord:
        ts = _utc(now_utc)

        def _mutator(cur_rec: ExecutionJournalRecord) -> tuple[ExecutionJournalRecord, str]:
            self._validate_transition(cur_rec.state, ExecutionState.EXECUTION_CONFIRMED)
            hist = list(cur_rec.state_history) + [
                {"state": ExecutionState.EXECUTION_CONFIRMED.value, "at_utc": ts.isoformat()}
            ]
            return (
                cur_rec.model_copy(
                    update={
                        "state": ExecutionState.EXECUTION_CONFIRMED,
                        "completed_at_utc": ts,
                        "outcome_summary": outcome_summary,
                        "state_history": tuple(hist),
                        "updated_at_utc": ts,
                    }
                ),
                "execution.confirmed",
            )

        return self._transition_tx(journal_id, _mutator, ts)

    def fail_execution(
        self,
        *,
        journal_id: str,
        failure_summary: str,
        now_utc: datetime | None = None,
    ) -> ExecutionJournalRecord:
        ts = _utc(now_utc)

        def _mutator(cur_rec: ExecutionJournalRecord) -> tuple[ExecutionJournalRecord, str]:
            self._validate_transition(cur_rec.state, ExecutionState.EXECUTION_FAILED)
            hist = list(cur_rec.state_history) + [
                {"state": ExecutionState.EXECUTION_FAILED.value, "failure": failure_summary, "at_utc": ts.isoformat()}
            ]
            return (
                cur_rec.model_copy(
                    update={
                        "state": ExecutionState.EXECUTION_FAILED,
                        "completed_at_utc": ts,
                        "outcome_summary": failure_summary,
                        "state_history": tuple(hist),
                        "updated_at_utc": ts,
                    }
                ),
                "execution.failed",
            )

        return self._transition_tx(journal_id, _mutator, ts)

    def mark_outcome_unknown(
        self,
        *,
        journal_id: str,
        reason_summary: str,
        now_utc: datetime | None = None,
    ) -> ExecutionJournalRecord:
        """Marks an interrupted/timed-out downstream call as OUTCOME_UNKNOWN without retrying."""
        ts = _utc(now_utc)

        def _mutator(cur_rec: ExecutionJournalRecord) -> tuple[ExecutionJournalRecord, str]:
            self._validate_transition(cur_rec.state, ExecutionState.OUTCOME_UNKNOWN)
            hist = list(cur_rec.state_history) + [
                {"state": ExecutionState.OUTCOME_UNKNOWN.value, "reason": reason_summary, "at_utc": ts.isoformat()}
            ]
            return (
                cur_rec.model_copy(
                    update={
                        "state": ExecutionState.OUTCOME_UNKNOWN,
                        "auto_retry_permitted": False,
                        "outcome_summary": reason_summary,
                        "reconciliation_status": "OPERATOR_INVESTIGATION_REQUIRED",
                        "reconciliation_notes": (
                            "Ambiguous downstream execution outcome after crash or timeout. "
                            "Automatic retry is strictly forbidden for non-idempotent/mutating operations."
                        ),
                        "state_history": tuple(hist),
                        "updated_at_utc": ts,
                    }
                ),
                "execution.outcome_unknown",
            )

        return self._transition_tx(journal_id, _mutator, ts)

    # --- v1.6.0 Batch 4 & Batch 5 Atomic Combined Pre-Dispatch & Post-Dispatch Transactions ---

    def create_started_with_optional_lease_tx(
        self,
        *,
        action_id: str,
        action_fingerprint_sha256: str,
        run_id: str,
        session_id: str,
        agent_instance_id: str,
        server_id: str,
        tool_id: str,
        operation: str,
        resource_id: str,
        is_destructive: bool,
        decision_id: str,
        lease_id: str | None = None,
        approval_id: str | None = None,
        lease_expected_token_sha256: str | None = None,
        lease_expected_policy_version: str | None = None,
        coordinator: Any | None = None,
        envelope: Any | None = None,
        trusted_caller: Any | None = None,
        lease_raw_token: str | None = None,
        now_utc: datetime | None = None,
    ) -> ExecutionJournalRecord:
        """Atomically consumes the single-use execution lease (if supplied) AND creates the durable
        EXECUTION_STARTED journal + outbox record in a single PostgreSQL transaction prior to upstream dispatch.
        """
        ts = _utc(now_utc)
        journal_id = _new_id("jrn")
        ds_key = build_downstream_idempotency_key(action_id, action_fingerprint_sha256)
        hist = (
            {"state": ExecutionState.RECEIVED.value, "at_utc": ts.isoformat()},
            {"state": ExecutionState.AUTHORIZED.value, "at_utc": ts.isoformat()},
            {"state": ExecutionState.EXECUTION_RESERVED.value, "at_utc": ts.isoformat()},
            {"state": ExecutionState.EXECUTION_STARTED.value, "attempt": 1, "at_utc": ts.isoformat()},
        )
        rec = ExecutionJournalRecord(
            journal_id=journal_id,
            action_id=action_id,
            decision_id=decision_id,
            approval_id=approval_id,
            lease_id=lease_id,
            downstream_idempotency_key=ds_key,
            action_fingerprint_sha256=action_fingerprint_sha256,
            run_id=run_id,
            session_id=session_id,
            agent_instance_id=agent_instance_id,
            server_id=server_id,
            tool_id=tool_id,
            operation=operation,
            resource_id=resource_id,
            state=ExecutionState.EXECUTION_STARTED,
            is_destructive=is_destructive,
            auto_retry_permitted=False,
            attempt_count=1,
            reservation_expires_at_utc=ts + timedelta(seconds=self._reservation_ttl),
            started_at_utc=ts,
            outcome_summary="DOWNSTREAM_EXECUTION_IN_FLIGHT",
            state_history=hist,
            created_at_utc=ts,
            updated_at_utc=ts,
        )
        outbox = ExecutionOutboxRecord(
            outbox_id=_new_id("obx"),
            journal_id=journal_id,
            action_id=action_id,
            event_type="execution.started",
            payload={"state": rec.state.value, "tool_id": tool_id, "resource_id": resource_id, "downstream_idempotency_key": ds_key},
            created_at_utc=ts,
        )

        # Atomic PostgreSQL fast path combining lease FOR UPDATE consumption + journal INSERT + outbox INSERT
        if (
            self._pg_pool is not None
            and lease_id is not None
            and lease_expected_token_sha256 is not None
            and lease_expected_policy_version is not None
        ):
            import psycopg
            from .storage import LeaseConsumptionConflictError

            try:
                with self._pg_pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
                    cur.execute(
                        "SELECT * FROM abb_defense_execution_leases WHERE lease_id = %s FOR UPDATE",
                        (lease_id,),
                    )
                    lrow = cur.fetchone()
                    if not lrow:
                        raise LeaseConsumptionConflictError(f"Execution lease {lease_id!r} not found.")
                    if (
                        lrow["agent_instance_id"] != agent_instance_id
                        or lrow["session_id"] != session_id
                        or lrow["requested_tool"] != tool_id
                        or lrow["requested_operation"] != operation
                        or lrow["resource_id"] != resource_id
                    ):
                        raise LeaseConsumptionConflictError("Execution lease binding mismatch.")
                    if ts >= _utc(lrow["expires_at_utc"]):
                        raise LeaseConsumptionConflictError("Execution lease has expired.")
                    if lrow["status"] != "ISSUED":
                        raise LeaseConsumptionConflictError(f"Execution lease {lease_id!r} is already {lrow['status']}.")
                    if lrow["lease_token_sha256"] != lease_expected_token_sha256:
                        raise LeaseConsumptionConflictError("Execution lease token verification failed.")
                    if lrow["action_fingerprint_sha256"] != action_fingerprint_sha256:
                        raise LeaseConsumptionConflictError("Execution lease parameter fingerprint mismatch.")
                    if lrow["policy_version"] != lease_expected_policy_version:
                        raise LeaseConsumptionConflictError("Execution lease policy version mismatch.")

                    cur.execute(
                        "UPDATE abb_defense_execution_leases SET status = 'CONSUMED', consumed_at_utc = %s WHERE lease_id = %s",
                        (ts, lease_id),
                    )
                    cur.execute(
                        """
                        INSERT INTO abb_execution_journal (
                            journal_id, action_id, decision_id, approval_id, lease_id,
                            downstream_idempotency_key, action_fingerprint_sha256,
                            run_id, session_id, agent_instance_id, server_id, tool_id, operation, resource_id,
                            state, is_destructive, auto_retry_permitted, attempt_count,
                            reservation_expires_at_utc, started_at_utc, completed_at_utc,
                            outcome_summary, reconciliation_status, reconciliation_notes,
                            state_history_json, created_at_utc, updated_at_utc
                        ) VALUES (
                            %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                            %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s
                        )
                        """,
                        (
                            rec.journal_id, rec.action_id, rec.decision_id, rec.approval_id, rec.lease_id,
                            rec.downstream_idempotency_key, rec.action_fingerprint_sha256,
                            rec.run_id, rec.session_id, rec.agent_instance_id, rec.server_id, rec.tool_id, rec.operation, rec.resource_id,
                            rec.state.value, rec.is_destructive, rec.auto_retry_permitted, rec.attempt_count,
                            rec.reservation_expires_at_utc, rec.started_at_utc, rec.completed_at_utc,
                            rec.outcome_summary, rec.reconciliation_status, rec.reconciliation_notes,
                            json.dumps(list(rec.state_history)), ts, ts,
                        ),
                    )
                    cur.execute(
                        """
                        INSERT INTO abb_execution_outbox (
                            outbox_id, journal_id, action_id, event_type, payload_json, dispatched, created_at_utc
                        ) VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s)
                        """,
                        (outbox.outbox_id, outbox.journal_id, outbox.action_id, outbox.event_type, json.dumps(outbox.payload, sort_keys=True), False, ts),
                    )
                return rec
            except psycopg.errors.UniqueViolation as exc:
                raise ExecutionJournalConflictError(f"Duplicate journal action_id: {exc}") from exc

        # Fallback for SQLite / InMemory or non-lease SHADOW/degraded paths
        if lease_id is not None and coordinator is not None and lease_raw_token is not None and envelope is not None:
            coordinator.verify_and_consume_execution_lease(
                lease_id=lease_id,
                lease_raw_token=lease_raw_token,
                envelope=envelope,
                trusted_caller=trusted_caller,
            )
        self._insert_tx(rec, outbox)
        return rec

    def create_terminal_pre_dispatch_tx(
        self,
        *,
        action_id: str,
        action_fingerprint_sha256: str,
        run_id: str,
        session_id: str,
        agent_instance_id: str,
        server_id: str,
        tool_id: str,
        operation: str,
        resource_id: str,
        is_destructive: bool,
        decision_id: str,
        target_state: ExecutionState,
        summary: str,
        approval_id: str | None = None,
        now_utc: datetime | None = None,
    ) -> ExecutionJournalRecord:
        """Creates a single-commit DENIED or AWAITING_APPROVAL journal entry when pre-execution rejects."""
        ts = _utc(now_utc)
        journal_id = _new_id("jrn")
        ds_key = build_downstream_idempotency_key(action_id, action_fingerprint_sha256)
        hist = (
            {"state": ExecutionState.RECEIVED.value, "at_utc": ts.isoformat()},
            {"state": target_state.value, "at_utc": ts.isoformat()},
        )
        rec = ExecutionJournalRecord(
            journal_id=journal_id,
            action_id=action_id,
            decision_id=decision_id,
            approval_id=approval_id,
            downstream_idempotency_key=ds_key,
            action_fingerprint_sha256=action_fingerprint_sha256,
            run_id=run_id,
            session_id=session_id,
            agent_instance_id=agent_instance_id,
            server_id=server_id,
            tool_id=tool_id,
            operation=operation,
            resource_id=resource_id,
            state=target_state,
            is_destructive=is_destructive,
            auto_retry_permitted=False,
            attempt_count=0,
            completed_at_utc=(ts if target_state in {ExecutionState.DENIED, ExecutionState.EXECUTION_FAILED} else None),
            outcome_summary=summary,
            state_history=hist,
            created_at_utc=ts,
            updated_at_utc=ts,
        )
        ev_type = "execution.awaiting_approval" if target_state == ExecutionState.AWAITING_APPROVAL else "execution.denied"
        outbox = ExecutionOutboxRecord(
            outbox_id=_new_id("obx"),
            journal_id=journal_id,
            action_id=action_id,
            event_type=ev_type,
            payload={"state": rec.state.value, "outcome_summary": summary},
            created_at_utc=ts,
        )
        self._insert_tx(rec, outbox)
        return rec

    def finalize_execution_and_decision_tx(
        self,
        *,
        journal_id: str,
        target_state: ExecutionState,
        summary: str,
        decision_id: str,
        actual_execution_outcome: str,
        backend_mutated: bool,
        coordinator: Any,
        now_utc: datetime | None = None,
    ) -> ExecutionJournalRecord:
        """Atomically updates both the execution journal (+ outbox) and defense decision outcome in 1 PG transaction."""
        ts = _utc(now_utc)
        store_pool = getattr(getattr(coordinator, "store", None), "_pool", None)
        if self._pg_pool is not None and store_pool is self._pg_pool:
            with self._pg_pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
                cur.execute("SELECT * FROM abb_execution_journal WHERE journal_id = %s FOR UPDATE", (journal_id,))
                row = cur.fetchone()
                if not row:
                    raise ExecutionJournalConflictError(f"Execution journal {journal_id!r} not found.")
                current = self._pg_row_to_journal(row)
                self._validate_transition(current.state, target_state)
                hist = list(current.state_history) + [{"state": target_state.value, "at_utc": ts.isoformat()}]
                is_unknown = target_state == ExecutionState.OUTCOME_UNKNOWN
                updated = current.model_copy(
                    update={
                        "state": target_state,
                        "completed_at_utc": (None if is_unknown else ts),
                        "auto_retry_permitted": False,
                        "outcome_summary": summary,
                        "reconciliation_status": ("OPERATOR_INVESTIGATION_REQUIRED" if is_unknown else current.reconciliation_status),
                        "reconciliation_notes": (
                            "Ambiguous downstream execution outcome after crash or timeout. Automatic retry is strictly forbidden."
                            if is_unknown
                            else current.reconciliation_notes
                        ),
                        "state_history": tuple(hist),
                        "updated_at_utc": ts,
                    }
                )
                cur.execute(
                    """
                    UPDATE abb_execution_journal
                    SET state = %s, auto_retry_permitted = %s, completed_at_utc = %s,
                        outcome_summary = %s, reconciliation_status = %s, reconciliation_notes = %s,
                        state_history_json = %s::jsonb, updated_at_utc = %s
                    WHERE journal_id = %s
                    """,
                    (
                        updated.state.value, updated.auto_retry_permitted, updated.completed_at_utc,
                        updated.outcome_summary, updated.reconciliation_status, updated.reconciliation_notes,
                        json.dumps(list(updated.state_history)), ts, journal_id,
                    ),
                )
                ev_map = {
                    ExecutionState.EXECUTION_CONFIRMED: "execution.confirmed",
                    ExecutionState.EXECUTION_FAILED: "execution.failed",
                    ExecutionState.OUTCOME_UNKNOWN: "execution.outcome_unknown",
                }
                ev_type = ev_map.get(target_state, "execution.updated")
                cur.execute(
                    """
                    INSERT INTO abb_execution_outbox (
                        outbox_id, journal_id, action_id, event_type, payload_json, dispatched, created_at_utc
                    ) VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s)
                    """,
                    (
                        _new_id("obx"), journal_id, updated.action_id, ev_type,
                        json.dumps({"state": updated.state.value, "outcome_summary": summary}, sort_keys=True),
                        False, ts,
                    ),
                )
                cur.execute(
                    """
                    UPDATE abb_defense_decisions
                    SET actual_execution_outcome = %s, backend_mutated = %s, updated_at_utc = %s
                    WHERE decision_id = %s
                    """,
                    (actual_execution_outcome, backend_mutated, ts, decision_id),
                )
                return updated

        # Fallback for SQLite / InMemory
        if target_state == ExecutionState.EXECUTION_CONFIRMED:
            j = self.confirm_execution(journal_id=journal_id, outcome_summary=summary, now_utc=ts)
        elif target_state == ExecutionState.OUTCOME_UNKNOWN:
            j = self.mark_outcome_unknown(journal_id=journal_id, reason_summary=summary, now_utc=ts)
        else:
            j = self.fail_execution(journal_id=journal_id, failure_summary=summary, now_utc=ts)
        coordinator.record_execution_outcome(
            decision_id=decision_id,
            actual_execution_outcome=actual_execution_outcome,
            backend_mutated=backend_mutated,
        )
        return j

    def reconcile_interrupted_executions(
        self,
        *,
        recover_all_in_flight_on_startup: bool = False,
        now_utc: datetime | None = None,
    ) -> ReconciliationSummary:
        """Restart / periodic crash recovery sweep.

        - Unstarted `EXECUTION_RESERVED` entries past `reservation_expires_at_utc` become `EXECUTION_FAILED`
          (safe: downstream call was never started).
        - `EXECUTION_STARTED` entries (either all in-flight on process restart, or those past reservation deadline)
          become `OUTCOME_UNKNOWN` and are NEVER automatically retried.
        """
        ts = _utc(now_utc)
        candidates = self.list_entries(limit=2000)
        expired_failed = 0
        marked_unknown = 0
        affected: list[str] = []

        for entry in candidates:
            exp = _utc(entry.reservation_expires_at_utc) if entry.reservation_expires_at_utc else None
            if entry.state == ExecutionState.EXECUTION_RESERVED and exp is not None and ts >= exp:
                try:
                    self.fail_execution(
                        journal_id=entry.journal_id,
                        failure_summary="RESERVATION_EXPIRED_BEFORE_DOWNSTREAM_DISPATCH",
                        now_utc=ts,
                    )
                    expired_failed += 1
                    affected.append(entry.journal_id)
                except ExecutionJournalConflictError:
                    pass
            elif entry.state == ExecutionState.EXECUTION_STARTED and (
                recover_all_in_flight_on_startup or (exp is not None and ts >= exp)
            ):
                try:
                    self.mark_outcome_unknown(
                        journal_id=entry.journal_id,
                        reason_summary=(
                            "INTERRUPTED_ON_PROCESS_RESTART_OUTCOME_UNKNOWN"
                            if recover_all_in_flight_on_startup
                            else "RESERVATION_DEADLINE_EXCEEDED_IN_FLIGHT_OUTCOME_UNKNOWN"
                        ),
                        now_utc=ts,
                    )
                    marked_unknown += 1
                    affected.append(entry.journal_id)
                except ExecutionJournalConflictError:
                    pass

        return ReconciliationSummary(
            swept_at_utc=ts,
            expired_reservations_failed=expired_failed,
            interrupted_executions_marked_unknown=marked_unknown,
            auto_retried_destructive_actions=0,
            affected_journal_ids=tuple(affected),
        )

    def operator_reconcile_unknown_outcome(
        self,
        *,
        journal_id: str,
        admin: AdminPrincipal,
        verified_outcome: str,
        notes: str,
        now_utc: datetime | None = None,
    ) -> ExecutionJournalRecord:
        """Authorized operator resolution of an OUTCOME_UNKNOWN entry after inspecting downstream state."""
        require_admin_principal(admin, allowed_roles=frozenset({"containment_operator", "policy_admin"}))
        ts = _utc(now_utc)
        norm = verified_outcome.strip().upper()
        if norm not in {"CONFIRMED_EXECUTED", "CONFIRMED_NOT_EXECUTED"}:
            raise ValueError("verified_outcome must be CONFIRMED_EXECUTED or CONFIRMED_NOT_EXECUTED")
        target_state = (
            ExecutionState.EXECUTION_CONFIRMED
            if norm == "CONFIRMED_EXECUTED"
            else ExecutionState.EXECUTION_FAILED
        )

        def _mutator(cur_rec: ExecutionJournalRecord) -> tuple[ExecutionJournalRecord, str]:
            if cur_rec.state != ExecutionState.OUTCOME_UNKNOWN:
                raise ExecutionJournalConflictError(
                    f"Operator reconciliation requires OUTCOME_UNKNOWN state, got {cur_rec.state.value}."
                )
            hist = list(cur_rec.state_history) + [
                {
                    "state": target_state.value,
                    "reconciled_by": admin.principal_id,
                    "verified_outcome": norm,
                    "at_utc": ts.isoformat(),
                }
            ]
            return (
                cur_rec.model_copy(
                    update={
                        "state": target_state,
                        "completed_at_utc": ts,
                        "outcome_summary": f"OPERATOR_RECONCILED:{norm}",
                        "reconciliation_status": f"RECONCILED_BY_{admin.principal_id}",
                        "reconciliation_notes": notes.strip() or norm,
                        "state_history": tuple(hist),
                        "updated_at_utc": ts,
                    }
                ),
                "execution.reconciled",
            )

        return self._transition_tx(journal_id, _mutator, ts)

    def get_entry(self, journal_id: str) -> ExecutionJournalRecord | None:
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT * FROM abb_execution_journal WHERE journal_id = %s", (journal_id,))
                row = cur.fetchone()
                return self._pg_row_to_journal(row) if row else None
        if self._sqlite_path is not None:
            with self._lock, closing(sqlite3.connect(self._sqlite_path)) as conn:
                row = conn.execute(
                    "SELECT payload_json FROM abb_execution_journal WHERE journal_id = ?",
                    (journal_id,),
                ).fetchone()
                return ExecutionJournalRecord.model_validate_json(row[0]) if row else None
        with self._lock:
            return self._mem_by_id.get(journal_id)

    def get_by_action_id(self, action_id: str) -> ExecutionJournalRecord | None:
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT * FROM abb_execution_journal WHERE action_id = %s", (action_id,))
                row = cur.fetchone()
                return self._pg_row_to_journal(row) if row else None
        if self._sqlite_path is not None:
            with self._lock, closing(sqlite3.connect(self._sqlite_path)) as conn:
                row = conn.execute(
                    "SELECT payload_json FROM abb_execution_journal WHERE action_id = ?",
                    (action_id,),
                ).fetchone()
                return ExecutionJournalRecord.model_validate_json(row[0]) if row else None
        with self._lock:
            jid = self._mem_by_action.get(action_id)
            return self._mem_by_id.get(jid) if jid else None

    def list_entries(
        self,
        *,
        state: str | None = None,
        run_id: str | None = None,
        limit: int = 200,
    ) -> list[ExecutionJournalRecord]:
        lim = max(1, min(2000, int(limit)))
        if self._pg_pool is not None:
            clauses: list[str] = []
            params: list[Any] = []
            if state:
                clauses.append("state = %s")
                params.append(state.upper())
            if run_id:
                clauses.append("run_id = %s")
                params.append(run_id)
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            params.append(lim)
            with self._pg_pool.connection() as conn, conn.cursor() as cur:
                cur.execute(
                    f"SELECT * FROM abb_execution_journal {where} ORDER BY updated_at_utc DESC, journal_id DESC LIMIT %s",
                    tuple(params),
                )
                return [self._pg_row_to_journal(r) for r in cur.fetchall()]
        if self._sqlite_path is not None:
            with self._lock, closing(sqlite3.connect(self._sqlite_path)) as conn:
                rows = conn.execute(
                    "SELECT payload_json FROM abb_execution_journal ORDER BY updated_at_utc DESC"
                ).fetchall()
                items = [ExecutionJournalRecord.model_validate_json(r[0]) for r in rows]
                if state:
                    items = [x for x in items if x.state.value == state.upper()]
                if run_id:
                    items = [x for x in items if x.run_id == run_id]
                return items[:lim]
        with self._lock:
            items = list(self._mem_by_id.values())
            if state:
                items = [x for x in items if x.state.value == state.upper()]
            if run_id:
                items = [x for x in items if x.run_id == run_id]
            items.sort(key=lambda x: (_utc(x.updated_at_utc), x.journal_id), reverse=True)
            return items[:lim]

    def list_unknown_outcomes(self, *, run_id: str | None = None, limit: int = 200) -> list[ExecutionJournalRecord]:
        return self.list_entries(state=ExecutionState.OUTCOME_UNKNOWN.value, run_id=run_id, limit=limit)

    def list_outbox_events(self, *, undispatched_only: bool = False, limit: int = 200) -> list[ExecutionOutboxRecord]:
        lim = max(1, min(2000, int(limit)))
        if self._pg_pool is not None:
            where = "WHERE dispatched = FALSE" if undispatched_only else ""
            with self._pg_pool.connection() as conn, conn.cursor() as cur:
                cur.execute(
                    f"SELECT * FROM abb_execution_outbox {where} ORDER BY created_at_utc ASC LIMIT %s",
                    (lim,),
                )
                return [
                    ExecutionOutboxRecord(
                        outbox_id=r["outbox_id"],
                        journal_id=r["journal_id"],
                        action_id=r["action_id"],
                        event_type=r["event_type"],
                        payload=dict(r["payload_json"] or {}),
                        dispatched=bool(r["dispatched"]),
                        created_at_utc=_utc(r["created_at_utc"]),
                        dispatched_at_utc=_utc(r["dispatched_at_utc"]) if r["dispatched_at_utc"] else None,
                    )
                    for r in cur.fetchall()
                ]
        if self._sqlite_path is not None:
            with self._lock, closing(sqlite3.connect(self._sqlite_path)) as conn:
                rows = conn.execute(
                    "SELECT payload_json FROM abb_execution_outbox ORDER BY created_at_utc ASC"
                ).fetchall()
                items = [ExecutionOutboxRecord.model_validate_json(r[0]) for r in rows]
                if undispatched_only:
                    items = [o for o in items if not o.dispatched]
                return items[:lim]
        with self._lock:
            items = sorted(self._mem_outbox.values(), key=lambda o: _utc(o.created_at_utc))
            if undispatched_only:
                items = [o for o in items if not o.dispatched]
            return items[:lim]

    # --- Storage Adapters ---

    def _insert_tx(self, rec: ExecutionJournalRecord, outbox: ExecutionOutboxRecord) -> None:
        if self._pg_pool is not None:
            import psycopg

            try:
                with self._pg_pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO abb_execution_journal (
                            journal_id, action_id, decision_id, approval_id, lease_id,
                            downstream_idempotency_key, action_fingerprint_sha256,
                            run_id, session_id, agent_instance_id, server_id, tool_id, operation, resource_id,
                            state, is_destructive, auto_retry_permitted, attempt_count,
                            reservation_expires_at_utc, started_at_utc, completed_at_utc,
                            outcome_summary, reconciliation_status, reconciliation_notes,
                            state_history_json, created_at_utc, updated_at_utc
                        ) VALUES (
                            %s, %s, %s, %s, %s,
                            %s, %s,
                            %s, %s, %s, %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s,
                            %s, %s, %s,
                            %s::jsonb, %s, %s
                        )
                        """,
                        (
                            rec.journal_id,
                            rec.action_id,
                            rec.decision_id,
                            rec.approval_id,
                            rec.lease_id,
                            rec.downstream_idempotency_key,
                            rec.action_fingerprint_sha256,
                            rec.run_id,
                            rec.session_id,
                            rec.agent_instance_id,
                            rec.server_id,
                            rec.tool_id,
                            rec.operation,
                            rec.resource_id,
                            rec.state.value,
                            rec.is_destructive,
                            rec.auto_retry_permitted,
                            rec.attempt_count,
                            rec.reservation_expires_at_utc,
                            rec.started_at_utc,
                            rec.completed_at_utc,
                            rec.outcome_summary,
                            rec.reconciliation_status,
                            rec.reconciliation_notes,
                            json.dumps(list(rec.state_history)),
                            _utc(rec.created_at_utc),
                            _utc(rec.updated_at_utc),
                        ),
                    )
                    cur.execute(
                        """
                        INSERT INTO abb_execution_outbox (
                            outbox_id, journal_id, action_id, event_type, payload_json, dispatched, created_at_utc
                        ) VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s)
                        """,
                        (
                            outbox.outbox_id,
                            outbox.journal_id,
                            outbox.action_id,
                            outbox.event_type,
                            json.dumps(outbox.payload, sort_keys=True),
                            outbox.dispatched,
                            _utc(outbox.created_at_utc),
                        ),
                    )
            except psycopg.errors.UniqueViolation as exc:
                raise ExecutionJournalConflictError(f"Duplicate journal action_id or idempotency key: {exc}") from exc
            return

        if self._sqlite_path is not None:
            with self._lock, closing(sqlite3.connect(self._sqlite_path)) as conn:
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute(
                        """
                        INSERT INTO abb_execution_journal
                            (journal_id, action_id, downstream_idempotency_key, run_id, state, updated_at_utc, payload_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rec.journal_id,
                            rec.action_id,
                            rec.downstream_idempotency_key,
                            rec.run_id,
                            rec.state.value,
                            _utc(rec.updated_at_utc).isoformat(),
                            json.dumps(rec.model_dump(mode="json"), sort_keys=True),
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO abb_execution_outbox
                            (outbox_id, journal_id, dispatched, created_at_utc, payload_json)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            outbox.outbox_id,
                            outbox.journal_id,
                            1 if outbox.dispatched else 0,
                            _utc(outbox.created_at_utc).isoformat(),
                            json.dumps(outbox.model_dump(mode="json"), sort_keys=True),
                        ),
                    )
                    conn.execute("COMMIT")
                except sqlite3.IntegrityError as exc:
                    conn.execute("ROLLBACK")
                    raise ExecutionJournalConflictError(f"Duplicate journal action_id: {exc}") from exc
            return

        with self._lock:
            if rec.action_id in self._mem_by_action or rec.downstream_idempotency_key in self._mem_idem:
                raise ExecutionJournalConflictError(f"Duplicate journal entry for action {rec.action_id!r}")
            self._mem_by_id[rec.journal_id] = rec
            self._mem_by_action[rec.action_id] = rec.journal_id
            self._mem_idem.add(rec.downstream_idempotency_key)
            self._mem_outbox[outbox.outbox_id] = outbox

    def _transition_tx(
        self,
        journal_id: str,
        mutator: Any,
        ts: datetime,
    ) -> ExecutionJournalRecord:
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    "SELECT * FROM abb_execution_journal WHERE journal_id = %s FOR UPDATE",
                    (journal_id,),
                )
                row = cur.fetchone()
                if not row:
                    raise ExecutionJournalConflictError(f"Execution journal {journal_id!r} not found.")
                current = self._pg_row_to_journal(row)
                updated, event_type = mutator(current)
                cur.execute(
                    """
                    UPDATE abb_execution_journal
                    SET decision_id = %s,
                        approval_id = %s,
                        lease_id = %s,
                        state = %s,
                        auto_retry_permitted = %s,
                        attempt_count = %s,
                        reservation_expires_at_utc = %s,
                        started_at_utc = %s,
                        completed_at_utc = %s,
                        outcome_summary = %s,
                        reconciliation_status = %s,
                        reconciliation_notes = %s,
                        state_history_json = %s::jsonb,
                        updated_at_utc = %s
                    WHERE journal_id = %s
                    """,
                    (
                        updated.decision_id,
                        updated.approval_id,
                        updated.lease_id,
                        updated.state.value,
                        updated.auto_retry_permitted,
                        updated.attempt_count,
                        updated.reservation_expires_at_utc,
                        updated.started_at_utc,
                        updated.completed_at_utc,
                        updated.outcome_summary,
                        updated.reconciliation_status,
                        updated.reconciliation_notes,
                        json.dumps(list(updated.state_history)),
                        _utc(updated.updated_at_utc),
                        journal_id,
                    ),
                )
                outbox = ExecutionOutboxRecord(
                    outbox_id=_new_id("obx"),
                    journal_id=journal_id,
                    action_id=updated.action_id,
                    event_type=event_type,
                    payload={
                        "state": updated.state.value,
                        "outcome_summary": updated.outcome_summary,
                        "downstream_idempotency_key": updated.downstream_idempotency_key,
                    },
                    created_at_utc=ts,
                )
                cur.execute(
                    """
                    INSERT INTO abb_execution_outbox (
                        outbox_id, journal_id, action_id, event_type, payload_json, dispatched, created_at_utc
                    ) VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s)
                    """,
                    (
                        outbox.outbox_id,
                        outbox.journal_id,
                        outbox.action_id,
                        outbox.event_type,
                        json.dumps(outbox.payload, sort_keys=True),
                        False,
                        ts,
                    ),
                )
                return updated

        if self._sqlite_path is not None:
            with self._lock, closing(sqlite3.connect(self._sqlite_path)) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        "SELECT payload_json FROM abb_execution_journal WHERE journal_id = ?",
                        (journal_id,),
                    ).fetchone()
                    if not row:
                        raise ExecutionJournalConflictError(f"Execution journal {journal_id!r} not found.")
                    current = ExecutionJournalRecord.model_validate_json(row[0])
                    updated, event_type = mutator(current)
                    conn.execute(
                        """
                        UPDATE abb_execution_journal
                        SET state = ?, updated_at_utc = ?, payload_json = ?
                        WHERE journal_id = ?
                        """,
                        (
                            updated.state.value,
                            _utc(updated.updated_at_utc).isoformat(),
                            json.dumps(updated.model_dump(mode="json"), sort_keys=True),
                            journal_id,
                        ),
                    )
                    outbox = ExecutionOutboxRecord(
                        outbox_id=_new_id("obx"),
                        journal_id=journal_id,
                        action_id=updated.action_id,
                        event_type=event_type,
                        payload={
                            "state": updated.state.value,
                            "outcome_summary": updated.outcome_summary,
                            "downstream_idempotency_key": updated.downstream_idempotency_key,
                        },
                        created_at_utc=ts,
                    )
                    conn.execute(
                        """
                        INSERT INTO abb_execution_outbox
                            (outbox_id, journal_id, dispatched, created_at_utc, payload_json)
                        VALUES (?, ?, 0, ?, ?)
                        """,
                        (
                            outbox.outbox_id,
                            outbox.journal_id,
                            ts.isoformat(),
                            json.dumps(outbox.model_dump(mode="json"), sort_keys=True),
                        ),
                    )
                    conn.execute("COMMIT")
                    return updated
                except Exception:
                    conn.execute("ROLLBACK")
                    raise

        with self._lock:
            current = self._mem_by_id.get(journal_id)
            if current is None:
                raise ExecutionJournalConflictError(f"Execution journal {journal_id!r} not found.")
            updated, event_type = mutator(current)
            self._mem_by_id[journal_id] = updated
            outbox = ExecutionOutboxRecord(
                outbox_id=_new_id("obx"),
                journal_id=journal_id,
                action_id=updated.action_id,
                event_type=event_type,
                payload={
                    "state": updated.state.value,
                    "outcome_summary": updated.outcome_summary,
                    "downstream_idempotency_key": updated.downstream_idempotency_key,
                },
                created_at_utc=ts,
            )
            self._mem_outbox[outbox.outbox_id] = outbox
            return updated

    @staticmethod
    def _pg_row_to_journal(r: dict[str, Any]) -> ExecutionJournalRecord:
        return ExecutionJournalRecord(
            journal_id=r["journal_id"],
            action_id=r["action_id"],
            decision_id=r["decision_id"],
            approval_id=r["approval_id"],
            lease_id=r["lease_id"],
            downstream_idempotency_key=r["downstream_idempotency_key"],
            action_fingerprint_sha256=r["action_fingerprint_sha256"],
            run_id=r["run_id"],
            session_id=r["session_id"],
            agent_instance_id=r["agent_instance_id"],
            server_id=r["server_id"],
            tool_id=r["tool_id"],
            operation=r["operation"],
            resource_id=r["resource_id"],
            state=ExecutionState(r["state"]),
            is_destructive=bool(r["is_destructive"]),
            auto_retry_permitted=bool(r["auto_retry_permitted"]),
            attempt_count=int(r["attempt_count"]),
            reservation_expires_at_utc=_utc(r["reservation_expires_at_utc"]) if r["reservation_expires_at_utc"] else None,
            started_at_utc=_utc(r["started_at_utc"]) if r["started_at_utc"] else None,
            completed_at_utc=_utc(r["completed_at_utc"]) if r["completed_at_utc"] else None,
            outcome_summary=r["outcome_summary"] or "",
            reconciliation_status=r["reconciliation_status"] or "NONE",
            reconciliation_notes=r["reconciliation_notes"] or "",
            state_history=tuple(r["state_history_json"] or ()),
            created_at_utc=_utc(r["created_at_utc"]),
            updated_at_utc=_utc(r["updated_at_utc"]),
        )
