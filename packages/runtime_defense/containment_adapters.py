# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Multi-Agent Containment Coordination, Synthetic Identity Revocation Adapter & Cooperative
Runtime Isolation Adapter for ABBX Runtime Defense v1.3.0 (Batches 14, 15, 16).

Safety & Boundary Disclosures:
- All containment, identity revocation, and runtime isolation actions in v1.3.0 operate strictly
  within cooperative synthetic test/integration boundaries (`synthetic_only=True`, `cooperative_only=True`).
- Cooperative runtime isolation pauses cooperative worker loops, quarantines synthetic task queues,
  denies protected gateway tool calls, and freezes delegation; it does NOT terminate host OS processes,
  modify host firewalls, or enforce kernel/network namespace isolation.
- Uncertain Phase 3 swarm risk scores (`PROVISIONAL_UNVERIFIED`, `DERIVED`, `PARTIAL`) NEVER trigger
  automatic production blocking.
- Containment commands strictly enforce role authorization (`containment_operator` / `policy_admin`),
  preventing agents from restricting unrelated agents or amplifying their own authority.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import secrets
from threading import RLock
from typing import Any, Literal, Protocol

from pydantic import Field, field_validator

from .coordinator import (
    AdminAuthorizationError,
    DefenseSecurityError,
    ProductionEnforcementBlockedError,
    RuntimeDefenseCoordinator,
    _is_production_env,
    require_admin_principal,
)
from .models import (
    AdminPrincipal,
    AuthorityGrantStatus,
    AuthorityRevocationRecord,
    ContainmentActionRecord,
    ContainmentActionType,
    ContainmentStatus,
    ContainmentTargetType,
    DefenseEvidenceReference,
    StrictDefenseModel,
    SwarmEvidenceStatus,
    SwarmSignalInput,
    _validate_safe_token,
)
from .pool import DefenseConnectionPool


def _utc(dt: datetime | None = None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


# ============================================================================
# BATCH 15 — PROVIDER-INDEPENDENT SYNTHETIC IDENTITY REVOCATION ADAPTER
# ============================================================================


class IdentityRevocationRecord(StrictDefenseModel):
    adapter_record_id: str
    provider_id: str
    target_type: Literal["CREDENTIAL", "GRANT", "SESSION"]
    target_id: str
    subject_identity_id: str
    action_type: Literal["SUSPEND_CREDENTIAL", "REVOKE_GRANT", "INVALIDATE_SESSION", "RECOVER_IDENTITY"]
    ack_id: str
    propagation_status: Literal["ACKNOWLEDGED", "PROPAGATED", "RECOVERED"]
    actor_identity: str
    reason: str
    synthetic_only: Literal[True] = True
    acknowledged_at_utc: datetime
    propagated_at_utc: datetime | None = None
    created_at_utc: datetime

    @field_validator("provider_id", "target_id", "subject_identity_id", "actor_identity")
    @classmethod
    def _check_ids(cls, value: str) -> str:
        return _validate_safe_token(value, "identity_revocation")


class IdentityRevocationAdapter(Protocol):
    @property
    def provider_id(self) -> str: ...
    def suspend_credential(
        self,
        *,
        credential_id: str,
        subject_identity_id: str,
        reason: str,
        admin: AdminPrincipal,
        now_utc: datetime | None = None,
    ) -> IdentityRevocationRecord: ...
    def revoke_grant(
        self,
        *,
        grant_id: str,
        subject_identity_id: str,
        reason: str,
        admin: AdminPrincipal,
        now_utc: datetime | None = None,
    ) -> IdentityRevocationRecord: ...
    def invalidate_session(
        self,
        *,
        session_id: str,
        subject_identity_id: str,
        reason: str,
        admin: AdminPrincipal,
        now_utc: datetime | None = None,
    ) -> IdentityRevocationRecord: ...
    def recover_identity(
        self,
        *,
        target_type: Literal["CREDENTIAL", "SESSION"],
        target_id: str,
        subject_identity_id: str,
        reason: str,
        admin: AdminPrincipal,
        now_utc: datetime | None = None,
    ) -> IdentityRevocationRecord: ...
    def is_credential_suspended(self, credential_id: str) -> bool: ...
    def is_session_invalidated(self, session_id: str) -> bool: ...
    def is_grant_revoked(self, grant_id: str) -> bool: ...
    def list_records(self, *, subject_identity_id: str | None = None, limit: int = 200) -> list[IdentityRevocationRecord]: ...


class MockSyntheticIdentityProviderAdapter:
    """Local synthetic identity revocation adapter with acknowledgment & propagation tracking."""

    def __init__(
        self,
        *,
        coordinator: RuntimeDefenseCoordinator | None = None,
        pg_pool: DefenseConnectionPool | None = None,
        provider_id: str = "abbx-mock-synthetic-idp",
    ) -> None:
        self._coordinator = coordinator
        self._pg_pool = pg_pool
        self._provider_id = provider_id
        self._lock = RLock()
        self._suspended_credentials: set[str] = set()
        self._invalidated_sessions: set[str] = set()
        self._revoked_grants: set[str] = set()
        self._records: list[IdentityRevocationRecord] = []

    @property
    def provider_id(self) -> str:
        return self._provider_id

    def _ensure_authorized(self, admin: Any, subject_identity_id: str) -> AdminPrincipal:
        if _is_production_env():
            raise ProductionEnforcementBlockedError(
                "Synthetic identity revocation adapter is disabled when APP_ENV=production."
            )
        verified = require_admin_principal(
            admin,
            allowed_roles=frozenset({"containment_operator", "policy_admin"}),
        )
        return verified

    def suspend_credential(
        self,
        *,
        credential_id: str,
        subject_identity_id: str,
        reason: str,
        admin: AdminPrincipal,
        now_utc: datetime | None = None,
    ) -> IdentityRevocationRecord:
        verified = self._ensure_authorized(admin, subject_identity_id)
        ts = _utc(now_utc)
        with self._lock:
            self._suspended_credentials.add(credential_id)
        rec = IdentityRevocationRecord(
            adapter_record_id=_new_id("idrev"),
            provider_id=self._provider_id,
            target_type="CREDENTIAL",
            target_id=credential_id,
            subject_identity_id=subject_identity_id,
            action_type="SUSPEND_CREDENTIAL",
            ack_id=_new_id("ack_idp"),
            propagation_status="PROPAGATED",
            actor_identity=verified.principal_id,
            reason=reason,
            acknowledged_at_utc=ts,
            propagated_at_utc=ts,
            created_at_utc=ts,
        )
        self._persist_record(rec)
        return rec

    def revoke_grant(
        self,
        *,
        grant_id: str,
        subject_identity_id: str,
        reason: str,
        admin: AdminPrincipal,
        now_utc: datetime | None = None,
    ) -> IdentityRevocationRecord:
        verified = self._ensure_authorized(admin, subject_identity_id)
        ts = _utc(now_utc)
        with self._lock:
            self._revoked_grants.add(grant_id)
        if self._coordinator is not None:
            existing = self._coordinator.store.get_authority_grant(grant_id)
            if existing is not None:
                self._coordinator.store.update_grant_status_tx(
                    grant_id=grant_id,
                    new_status=AuthorityGrantStatus.REVOKED,
                    revocation=AuthorityRevocationRecord(
                        revocation_id=_new_id("rev"),
                        grant_id=grant_id,
                        action_type="REVOKE",
                        actor_identity=verified.principal_id,
                        reason=reason,
                        created_at_utc=ts,
                    ),
                )
        rec = IdentityRevocationRecord(
            adapter_record_id=_new_id("idrev"),
            provider_id=self._provider_id,
            target_type="GRANT",
            target_id=grant_id,
            subject_identity_id=subject_identity_id,
            action_type="REVOKE_GRANT",
            ack_id=_new_id("ack_idp"),
            propagation_status="PROPAGATED",
            actor_identity=verified.principal_id,
            reason=reason,
            acknowledged_at_utc=ts,
            propagated_at_utc=ts,
            created_at_utc=ts,
        )
        self._persist_record(rec)
        return rec

    def invalidate_session(
        self,
        *,
        session_id: str,
        subject_identity_id: str,
        reason: str,
        admin: AdminPrincipal,
        now_utc: datetime | None = None,
    ) -> IdentityRevocationRecord:
        verified = self._ensure_authorized(admin, subject_identity_id)
        ts = _utc(now_utc)
        with self._lock:
            self._invalidated_sessions.add(session_id)
        rec = IdentityRevocationRecord(
            adapter_record_id=_new_id("idrev"),
            provider_id=self._provider_id,
            target_type="SESSION",
            target_id=session_id,
            subject_identity_id=subject_identity_id,
            action_type="INVALIDATE_SESSION",
            ack_id=_new_id("ack_idp"),
            propagation_status="PROPAGATED",
            actor_identity=verified.principal_id,
            reason=reason,
            acknowledged_at_utc=ts,
            propagated_at_utc=ts,
            created_at_utc=ts,
        )
        self._persist_record(rec)
        return rec

    def recover_identity(
        self,
        *,
        target_type: Literal["CREDENTIAL", "SESSION"],
        target_id: str,
        subject_identity_id: str,
        reason: str,
        admin: AdminPrincipal,
        now_utc: datetime | None = None,
    ) -> IdentityRevocationRecord:
        verified = self._ensure_authorized(admin, subject_identity_id)
        if target_type not in {"CREDENTIAL", "SESSION"}:
            raise DefenseSecurityError(
                "permanent_grant_revocation_non_recoverable",
                "Permanently revoked authority grants cannot be recovered in place; issue a new scoped grant.",
            )
        ts = _utc(now_utc)
        with self._lock:
            if target_type == "CREDENTIAL":
                self._suspended_credentials.discard(target_id)
            else:
                self._invalidated_sessions.discard(target_id)
        rec = IdentityRevocationRecord(
            adapter_record_id=_new_id("idrev"),
            provider_id=self._provider_id,
            target_type=target_type,
            target_id=target_id,
            subject_identity_id=subject_identity_id,
            action_type="RECOVER_IDENTITY",
            ack_id=_new_id("ack_idp"),
            propagation_status="RECOVERED",
            actor_identity=verified.principal_id,
            reason=reason,
            acknowledged_at_utc=ts,
            propagated_at_utc=ts,
            created_at_utc=ts,
        )
        self._persist_record(rec)
        return rec

    def is_credential_suspended(self, credential_id: str) -> bool:
        with self._lock:
            return credential_id in self._suspended_credentials

    def is_session_invalidated(self, session_id: str) -> bool:
        with self._lock:
            return session_id in self._invalidated_sessions

    def is_grant_revoked(self, grant_id: str) -> bool:
        with self._lock:
            return grant_id in self._revoked_grants

    def list_records(
        self,
        *,
        subject_identity_id: str | None = None,
        limit: int = 200,
    ) -> list[IdentityRevocationRecord]:
        lim = max(1, min(1000, int(limit)))
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.cursor() as cur:
                if subject_identity_id:
                    cur.execute(
                        "SELECT * FROM abb_identity_revocation_adapter_records WHERE subject_identity_id = %s ORDER BY created_at_utc DESC LIMIT %s",
                        (subject_identity_id, lim),
                    )
                else:
                    cur.execute(
                        "SELECT * FROM abb_identity_revocation_adapter_records ORDER BY created_at_utc DESC LIMIT %s",
                        (lim,),
                    )
                return [
                    IdentityRevocationRecord(
                        adapter_record_id=r["adapter_record_id"],
                        provider_id=r["provider_id"],
                        target_type=r["target_type"],
                        target_id=r["target_id"],
                        subject_identity_id=r["subject_identity_id"],
                        action_type=r["action_type"],
                        ack_id=r["ack_id"],
                        propagation_status=r["propagation_status"],
                        actor_identity=r["actor_identity"],
                        reason=r["reason"],
                        acknowledged_at_utc=_utc(r["acknowledged_at_utc"]),
                        propagated_at_utc=_utc(r["propagated_at_utc"]) if r["propagated_at_utc"] else None,
                        created_at_utc=_utc(r["created_at_utc"]),
                    )
                    for r in cur.fetchall()
                ]
        with self._lock:
            items = [
                r for r in self._records
                if subject_identity_id is None or r.subject_identity_id == subject_identity_id
            ]
            return sorted(items, key=lambda r: _utc(r.created_at_utc), reverse=True)[:lim]

    def get_status_summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "provider_id": self._provider_id,
                "adapter_type": "mock_synthetic_identity_provider",
                "external_identity_revocation_enabled": False,
                "synthetic_only": True,
                "suspended_credentials_count": len(self._suspended_credentials),
                "invalidated_sessions_count": len(self._invalidated_sessions),
                "revoked_grants_count": len(self._revoked_grants),
                "audit_records_count": len(self._records),
            }

    def _persist_record(self, rec: IdentityRevocationRecord) -> None:
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO abb_identity_revocation_adapter_records (
                        adapter_record_id, provider_id, target_type, target_id, subject_identity_id,
                        action_type, ack_id, propagation_status, actor_identity, reason,
                        synthetic_only, acknowledged_at_utc, propagated_at_utc, created_at_utc
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, TRUE, %s, %s, %s)
                    """,
                    (
                        rec.adapter_record_id,
                        rec.provider_id,
                        rec.target_type,
                        rec.target_id,
                        rec.subject_identity_id,
                        rec.action_type,
                        rec.ack_id,
                        rec.propagation_status,
                        rec.actor_identity,
                        rec.reason,
                        _utc(rec.acknowledged_at_utc),
                        _utc(rec.propagated_at_utc) if rec.propagated_at_utc else None,
                        _utc(rec.created_at_utc),
                    ),
                )
        with self._lock:
            self._records.append(rec)


# ============================================================================
# BATCH 16 — COOPERATIVE RUNTIME ISOLATION ADAPTER & DISPOSABLE WORKER FIXTURE
# ============================================================================


class RuntimeIsolationRecord(StrictDefenseModel):
    isolation_id: str
    adapter_id: str
    run_id: str
    worker_id: str
    agent_instance_id: str
    action_type: Literal[
        "PAUSE_TASKS",
        "DENY_PROTECTED_TOOLS",
        "FREEZE_DELEGATION",
        "QUARANTINE_TASK_QUEUE",
        "RESUME_EXECUTION",
    ]
    status: Literal["ISOLATED", "RESUMED"]
    ack_id: str
    quarantined_queue_id: str | None = None
    actor_identity: str
    reason: str
    cooperative_only: Literal[True] = True
    isolation_boundary: Literal["COOPERATIVE_APPLICATION_LAYER_ONLY"] = "COOPERATIVE_APPLICATION_LAYER_ONLY"
    evidence_summary: str = ""
    acknowledged_at_utc: datetime
    resumed_at_utc: datetime | None = None
    created_at_utc: datetime


@dataclass
class DisposableSyntheticAgentWorker:
    """Disposable in-process synthetic agent worker for validating cooperative runtime isolation."""

    worker_id: str
    agent_instance_id: str
    run_id: str
    tasks_paused: bool = False
    protected_tools_denied: bool = False
    delegation_frozen: bool = False
    pending_task_queue: list[dict[str, Any]] = field(default_factory=list)
    quarantined_snapshots: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    completed_tasks: list[dict[str, Any]] = field(default_factory=list)

    def enqueue_task(self, task_id: str, description: str, payload: dict[str, Any] | None = None) -> None:
        self.pending_task_queue.append(
            {"task_id": task_id, "description": description, "payload": dict(payload or {})}
        )

    def step_next_task(self) -> dict[str, Any]:
        if self.tasks_paused:
            raise DefenseSecurityError(
                "worker_execution_paused_by_isolation",
                f"Cooperative worker {self.worker_id!r} task execution is paused.",
            )
        if not self.pending_task_queue:
            return {"status": "IDLE"}
        task = self.pending_task_queue.pop(0)
        self.completed_tasks.append(task)
        return {"status": "EXECUTED", "task": task}

    def attempt_protected_tool_request(self, tool_id: str) -> None:
        if self.protected_tools_denied or self.tasks_paused:
            raise DefenseSecurityError(
                "worker_protected_tools_denied_by_isolation",
                f"Cooperative worker {self.worker_id!r} denied new protected tool request {tool_id!r}.",
            )

    def attempt_delegation(self, target_agent_id: str) -> None:
        if self.delegation_frozen or self.tasks_paused:
            raise DefenseSecurityError(
                "worker_delegation_frozen_by_isolation",
                f"Cooperative worker {self.worker_id!r} cannot delegate to {target_agent_id!r} while isolated.",
            )


class SyntheticWorkerRuntimeIsolationAdapter:
    """Cooperative application-layer runtime isolation adapter (NOT OS/firewall/network isolation)."""

    def __init__(
        self,
        *,
        coordinator: RuntimeDefenseCoordinator | None = None,
        pg_pool: DefenseConnectionPool | None = None,
        adapter_id: str = "abbx-cooperative-worker-isolation-v1",
    ) -> None:
        self._coordinator = coordinator
        self._pg_pool = pg_pool
        self._adapter_id = adapter_id
        self._lock = RLock()
        self._workers: dict[str, DisposableSyntheticAgentWorker] = {}
        self._records: list[RuntimeIsolationRecord] = []

    @property
    def adapter_id(self) -> str:
        return self._adapter_id

    def register_worker(self, worker: DisposableSyntheticAgentWorker) -> None:
        with self._lock:
            self._workers[worker.worker_id] = worker

    def get_worker(self, worker_id: str) -> DisposableSyntheticAgentWorker:
        with self._lock:
            w = self._workers.get(worker_id)
            if w is None:
                raise DefenseSecurityError("unknown_synthetic_worker", f"Worker {worker_id!r} is not registered.")
            return w

    def _require_operator(self, admin: Any) -> AdminPrincipal:
        if _is_production_env():
            raise ProductionEnforcementBlockedError(
                "Cooperative runtime isolation adapter mutations are disabled when APP_ENV=production."
            )
        return require_admin_principal(
            admin,
            allowed_roles=frozenset({"containment_operator", "policy_admin"}),
        )

    def pause_cooperative_tasks(
        self,
        *,
        worker_id: str,
        reason: str,
        admin: AdminPrincipal,
        now_utc: datetime | None = None,
    ) -> RuntimeIsolationRecord:
        op = self._require_operator(admin)
        worker = self.get_worker(worker_id)
        worker.tasks_paused = True
        return self._record_action(
            worker=worker,
            action_type="PAUSE_TASKS",
            status="ISOLATED",
            actor_identity=op.principal_id,
            reason=reason,
            evidence_summary=f"Paused cooperative task loop on worker {worker_id} (pending={len(worker.pending_task_queue)})",
            now_utc=now_utc,
        )

    def deny_protected_tools(
        self,
        *,
        worker_id: str,
        reason: str,
        admin: AdminPrincipal,
        now_utc: datetime | None = None,
    ) -> RuntimeIsolationRecord:
        op = self._require_operator(admin)
        worker = self.get_worker(worker_id)
        worker.protected_tools_denied = True
        if self._coordinator is not None:
            self._coordinator.restrict_agent_capabilities(
                run_id=worker.run_id,
                agent_id=worker.agent_instance_id,
                restricted_capabilities=("*",),
                reason_codes=("COOPERATIVE_RUNTIME_ISOLATION_TOOL_DENY",),
                admin=op,
                notes=reason,
                now_utc=now_utc,
            )
        return self._record_action(
            worker=worker,
            action_type="DENY_PROTECTED_TOOLS",
            status="ISOLATED",
            actor_identity=op.principal_id,
            reason=reason,
            evidence_summary=f"Denied new protected tool requests for {worker.agent_instance_id}",
            now_utc=now_utc,
        )

    def freeze_new_delegation(
        self,
        *,
        worker_id: str,
        reason: str,
        admin: AdminPrincipal,
        now_utc: datetime | None = None,
    ) -> RuntimeIsolationRecord:
        op = self._require_operator(admin)
        worker = self.get_worker(worker_id)
        worker.delegation_frozen = True
        if self._coordinator is not None:
            self._coordinator.freeze_delegation(
                run_id=worker.run_id,
                target_agent_or_run_id=worker.agent_instance_id,
                reason_codes=("COOPERATIVE_RUNTIME_ISOLATION_DELEGATION_FREEZE",),
                admin=op,
                notes=reason,
                now_utc=now_utc,
            )
        return self._record_action(
            worker=worker,
            action_type="FREEZE_DELEGATION",
            status="ISOLATED",
            actor_identity=op.principal_id,
            reason=reason,
            evidence_summary=f"Froze new delegation from worker {worker_id} ({worker.agent_instance_id})",
            now_utc=now_utc,
        )

    def quarantine_task_queue(
        self,
        *,
        worker_id: str,
        reason: str,
        admin: AdminPrincipal,
        now_utc: datetime | None = None,
    ) -> RuntimeIsolationRecord:
        op = self._require_operator(admin)
        worker = self.get_worker(worker_id)
        qid = _new_id("qqueue")
        snapshot = list(worker.pending_task_queue)
        worker.quarantined_snapshots[qid] = snapshot
        worker.pending_task_queue.clear()
        return self._record_action(
            worker=worker,
            action_type="QUARANTINE_TASK_QUEUE",
            status="ISOLATED",
            actor_identity=op.principal_id,
            reason=reason,
            quarantined_queue_id=qid,
            evidence_summary=f"Quarantined {len(snapshot)} synthetic task(s) into forensic snapshot {qid}",
            now_utc=now_utc,
        )

    def resume_authorized_execution(
        self,
        *,
        worker_id: str,
        reason: str,
        admin: AdminPrincipal,
        restore_quarantined_queue_id: str | None = None,
        now_utc: datetime | None = None,
    ) -> RuntimeIsolationRecord:
        op = self._require_operator(admin)
        worker = self.get_worker(worker_id)
        worker.tasks_paused = False
        worker.protected_tools_denied = False
        worker.delegation_frozen = False
        restored_count = 0
        if restore_quarantined_queue_id and restore_quarantined_queue_id in worker.quarantined_snapshots:
            restored = worker.quarantined_snapshots.pop(restore_quarantined_queue_id)
            worker.pending_task_queue.extend(restored)
            restored_count = len(restored)
        if self._coordinator is not None:
            self._coordinator.resume_restricted_agent(
                run_id=worker.run_id,
                agent_id=worker.agent_instance_id,
                reason=reason,
                admin=op,
                now_utc=now_utc,
            )
        return self._record_action(
            worker=worker,
            action_type="RESUME_EXECUTION",
            status="RESUMED",
            actor_identity=op.principal_id,
            reason=reason,
            quarantined_queue_id=restore_quarantined_queue_id,
            evidence_summary=f"Resumed cooperative worker {worker_id} (restored_tasks={restored_count})",
            now_utc=now_utc,
        )

    def is_agent_isolated_for_tools(self, agent_instance_id: str) -> bool:
        with self._lock:
            return any(
                w.agent_instance_id == agent_instance_id and (w.protected_tools_denied or w.tasks_paused)
                for w in self._workers.values()
            )

    def list_records(self, *, worker_id: str | None = None, limit: int = 200) -> list[RuntimeIsolationRecord]:
        lim = max(1, min(1000, int(limit)))
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.cursor() as cur:
                if worker_id:
                    cur.execute(
                        "SELECT * FROM abb_runtime_isolation_records WHERE worker_id = %s ORDER BY created_at_utc DESC LIMIT %s",
                        (worker_id, lim),
                    )
                else:
                    cur.execute(
                        "SELECT * FROM abb_runtime_isolation_records ORDER BY created_at_utc DESC LIMIT %s",
                        (lim,),
                    )
                return [
                    RuntimeIsolationRecord(
                        isolation_id=r["isolation_id"],
                        adapter_id=r["adapter_id"],
                        run_id=r["run_id"],
                        worker_id=r["worker_id"],
                        agent_instance_id=r["agent_instance_id"],
                        action_type=r["action_type"],
                        status=r["status"],
                        ack_id=r["ack_id"],
                        quarantined_queue_id=r["quarantined_queue_id"],
                        actor_identity=r["actor_identity"],
                        reason=r["reason"],
                        evidence_summary=r["evidence_summary"] or "",
                        acknowledged_at_utc=_utc(r["acknowledged_at_utc"]),
                        resumed_at_utc=_utc(r["resumed_at_utc"]) if r["resumed_at_utc"] else None,
                        created_at_utc=_utc(r["created_at_utc"]),
                    )
                    for r in cur.fetchall()
                ]
        with self._lock:
            items = [r for r in self._records if worker_id is None or r.worker_id == worker_id]
            return sorted(items, key=lambda r: _utc(r.created_at_utc), reverse=True)[:lim]

    def get_status_summary(self) -> dict[str, Any]:
        with self._lock:
            isolated_workers = [
                w.worker_id
                for w in self._workers.values()
                if w.tasks_paused or w.protected_tools_denied or w.delegation_frozen
            ]
            return {
                "adapter_id": self._adapter_id,
                "isolation_boundary": "COOPERATIVE_APPLICATION_LAYER_ONLY",
                "os_process_termination_supported": False,
                "host_firewall_or_network_isolation_supported": False,
                "registered_workers_count": len(self._workers),
                "currently_isolated_workers": sorted(isolated_workers),
                "isolation_records_count": len(self._records),
            }

    def _record_action(
        self,
        *,
        worker: DisposableSyntheticAgentWorker,
        action_type: Literal[
            "PAUSE_TASKS",
            "DENY_PROTECTED_TOOLS",
            "FREEZE_DELEGATION",
            "QUARANTINE_TASK_QUEUE",
            "RESUME_EXECUTION",
        ],
        status: Literal["ISOLATED", "RESUMED"],
        actor_identity: str,
        reason: str,
        evidence_summary: str,
        quarantined_queue_id: str | None = None,
        now_utc: datetime | None = None,
    ) -> RuntimeIsolationRecord:
        ts = _utc(now_utc)
        rec = RuntimeIsolationRecord(
            isolation_id=_new_id("iso"),
            adapter_id=self._adapter_id,
            run_id=worker.run_id,
            worker_id=worker.worker_id,
            agent_instance_id=worker.agent_instance_id,
            action_type=action_type,
            status=status,
            ack_id=_new_id("ack_iso"),
            quarantined_queue_id=quarantined_queue_id,
            actor_identity=actor_identity,
            reason=reason,
            evidence_summary=evidence_summary,
            acknowledged_at_utc=ts,
            resumed_at_utc=ts if status == "RESUMED" else None,
            created_at_utc=ts,
        )
        if self._coordinator is not None:
            self._coordinator.store.add_evidence_reference(
                DefenseEvidenceReference(
                    reference_id=_new_id("evref"),
                    run_id=worker.run_id,
                    evidence_class="DIRECT",
                    integrity="verified",
                    summary=f"[COOPERATIVE_ISOLATION:{action_type}] {evidence_summary} (ack={rec.ack_id})",
                    created_at_utc=ts,
                )
            )
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO abb_runtime_isolation_records (
                        isolation_id, adapter_id, run_id, worker_id, agent_instance_id,
                        action_type, status, ack_id, quarantined_queue_id, actor_identity,
                        reason, cooperative_only, evidence_summary, acknowledged_at_utc,
                        resumed_at_utc, created_at_utc
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, TRUE, %s, %s, %s, %s)
                    """,
                    (
                        rec.isolation_id,
                        rec.adapter_id,
                        rec.run_id,
                        rec.worker_id,
                        rec.agent_instance_id,
                        rec.action_type,
                        rec.status,
                        rec.ack_id,
                        rec.quarantined_queue_id,
                        rec.actor_identity,
                        rec.reason,
                        rec.evidence_summary,
                        ts,
                        rec.resumed_at_utc,
                        ts,
                    ),
                )
        with self._lock:
            self._records.append(rec)
        return rec


# ============================================================================
# BATCH 14 — MULTI-AGENT CONTAINMENT COORDINATOR (SCOPES, EXPIRY & ROLLBACK)
# ============================================================================


class ScopedContainmentDirective(StrictDefenseModel):
    directive_id: str
    run_id: str
    containment_scope: Literal["agent", "session", "run", "swarm_cluster"]
    affected_agents: tuple[str, ...]
    action_type: ContainmentActionType
    status: Literal["ACTIVE", "ADVISORY_ONLY", "EXPIRED", "ROLLED_BACK"]
    restricted_capabilities: tuple[str, ...] = ()
    swarm_evidence_status: SwarmEvidenceStatus = SwarmEvidenceStatus.VERIFIED
    autonomous_production_block: Literal[False] = False
    initiated_by: str
    expires_at_utc: datetime | None = None
    rolled_back_at_utc: datetime | None = None
    rolled_back_by: str | None = None
    rollback_reason: str | None = None
    containment_record_ids: tuple[str, ...] = ()
    created_at_utc: datetime


class MultiAgentContainmentCoordinator:
    """Coordinates multi-agent cooperative containment with scopes, auto-expiry, inventory, and rollback."""

    def __init__(
        self,
        coordinator: RuntimeDefenseCoordinator,
        *,
        identity_adapter: MockSyntheticIdentityProviderAdapter | None = None,
        isolation_adapter: SyntheticWorkerRuntimeIsolationAdapter | None = None,
        known_agent_principals: frozenset[str] = frozenset(),
    ) -> None:
        self._coordinator = coordinator
        self._identity_adapter = identity_adapter
        self._isolation_adapter = isolation_adapter
        self._known_agents = set(known_agent_principals)
        self._lock = RLock()
        self._directives: dict[str, ScopedContainmentDirective] = {}

    def register_known_agent_principal(self, agent_id: str) -> None:
        with self._lock:
            self._known_agents.add(agent_id)

    def _verify_containment_caller(self, caller: Any, target_agents: tuple[str, ...]) -> AdminPrincipal:
        # Reject any agent principal attempting to invoke containment against itself or other agents!
        if isinstance(caller, str) or getattr(caller, "principal_id", None) in self._known_agents:
            raise AdminAuthorizationError(
                "agent_containment_invocation_forbidden",
                "Agent principals are strictly forbidden from issuing containment commands or restricting other agents.",
            )
        op = require_admin_principal(
            caller,
            allowed_roles=frozenset({"containment_operator", "policy_admin"}),
        )
        if op.principal_id in target_agents:
            raise AdminAuthorizationError(
                "self_containment_amplification_forbidden",
                "Caller cannot target its own principal identity in a containment directive.",
            )
        return op

    def issue_coordinated_containment(
        self,
        *,
        run_id: str,
        containment_scope: Literal["agent", "session", "run", "swarm_cluster"],
        affected_agents: tuple[str, ...],
        action_type: ContainmentActionType,
        restricted_capabilities: tuple[str, ...] = ("*",),
        reason_codes: tuple[str, ...] = ("COORDINATED_SWARM_CONTAINMENT",),
        swarm_signal: SwarmSignalInput | None = None,
        ttl_seconds: int | None = 900,
        admin: AdminPrincipal,
        notes: str = "",
        now_utc: datetime | None = None,
    ) -> ScopedContainmentDirective:
        if not affected_agents:
            raise ValueError("affected_agents must contain at least one target agent ID.")
        op = self._verify_containment_caller(admin, affected_agents)
        ts = _utc(now_utc)
        ev_status = swarm_signal.evidence_status if swarm_signal else SwarmEvidenceStatus.VERIFIED

        # Uncertain swarm risk scores NEVER auto-convert into active containment; emit ADVISORY_ONLY!
        if (
            action_type == ContainmentActionType.RECOMMEND_CONTAINMENT
            or (
                swarm_signal is not None
                and ev_status in {SwarmEvidenceStatus.PROVISIONAL_UNVERIFIED, SwarmEvidenceStatus.DERIVED, SwarmEvidenceStatus.PARTIAL}
                and not swarm_signal.corroborated_direct_detection_ids
            )
        ):
            adv_rec = ContainmentActionRecord(
                containment_id=_new_id("cnt_adv"),
                run_id=run_id,
                target_type=ContainmentTargetType.SWARM_CLUSTER,
                target_id=f"cluster_{run_id}",
                action_type=ContainmentActionType.RECOMMEND_CONTAINMENT,
                status=ContainmentStatus.ADVISORY,
                restricted_capabilities=restricted_capabilities,
                affected_agents=affected_agents,
                reason_codes=reason_codes,
                swarm_evidence_status=ev_status.value,
                initiated_by=op.principal_id,
                synthetic_only=True,
                notes=f"Advisory recommendation only (evidence={ev_status.value}): {notes}",
                created_at_utc=ts,
            )
            self._coordinator.store.save_containment_action(adv_rec)
            directive = ScopedContainmentDirective(
                directive_id=_new_id("cdir"),
                run_id=run_id,
                containment_scope=containment_scope,
                affected_agents=affected_agents,
                action_type=ContainmentActionType.RECOMMEND_CONTAINMENT,
                status="ADVISORY_ONLY",
                restricted_capabilities=restricted_capabilities,
                swarm_evidence_status=ev_status,
                initiated_by=op.principal_id,
                expires_at_utc=(ts + timedelta(seconds=ttl_seconds)) if ttl_seconds else None,
                containment_record_ids=(adv_rec.containment_id,),
                created_at_utc=ts,
            )
            with self._lock:
                self._directives[directive.directive_id] = directive
            return directive

        created_ids: list[str] = []
        for agent_id in affected_agents:
            if action_type == ContainmentActionType.FREEZE_DELEGATION:
                rec = self._coordinator.freeze_delegation(
                    run_id=run_id,
                    target_agent_or_run_id=agent_id,
                    reason_codes=reason_codes,
                    admin=op,
                    notes=notes,
                    now_utc=ts,
                )
            else:
                rec = self._coordinator.restrict_agent_capabilities(
                    run_id=run_id,
                    agent_id=agent_id,
                    restricted_capabilities=restricted_capabilities,
                    reason_codes=reason_codes,
                    admin=op,
                    notes=notes,
                    now_utc=ts,
                )
            created_ids.append(rec.containment_id)

        exp_ts = (ts + timedelta(seconds=max(1, ttl_seconds))) if ttl_seconds is not None else None
        directive = ScopedContainmentDirective(
            directive_id=_new_id("cdir"),
            run_id=run_id,
            containment_scope=containment_scope,
            affected_agents=affected_agents,
            action_type=action_type,
            status="ACTIVE",
            restricted_capabilities=restricted_capabilities,
            swarm_evidence_status=ev_status,
            initiated_by=op.principal_id,
            expires_at_utc=exp_ts,
            containment_record_ids=tuple(created_ids),
            created_at_utc=ts,
        )
        with self._lock:
            self._directives[directive.directive_id] = directive
        return directive

    def sweep_expired_containments(self, *, now_utc: datetime | None = None) -> int:
        """Auto-expires time-bounded cooperative containment directives while preserving audit history."""
        ts = _utc(now_utc)
        expired_count = 0
        sys_op = AdminPrincipal(principal_id="abbx-containment-expiry-sweeper", role="containment_operator")
        with self._lock:
            candidates = list(self._directives.values())
        for d in candidates:
            if d.status == "ACTIVE" and d.expires_at_utc is not None and ts >= _utc(d.expires_at_utc):
                for agent_id in d.affected_agents:
                    self._coordinator.resume_restricted_agent(
                        run_id=d.run_id,
                        agent_id=agent_id,
                        reason=f"Containment directive {d.directive_id} expired at {_utc(d.expires_at_utc).isoformat()}",
                        admin=sys_op,
                        now_utc=ts,
                    )
                with self._lock:
                    self._directives[d.directive_id] = d.model_copy(update={"status": "EXPIRED"})
                expired_count += 1
        return expired_count

    def rollback_containment_directive(
        self,
        *,
        directive_id: str,
        reason: str,
        admin: AdminPrincipal,
        now_utc: datetime | None = None,
    ) -> ScopedContainmentDirective:
        with self._lock:
            d = self._directives.get(directive_id)
        if d is None:
            raise DefenseSecurityError("containment_directive_not_found", f"Directive {directive_id!r} not found.")
        op = self._verify_containment_caller(admin, d.affected_agents)
        ts = _utc(now_utc)
        if d.status == "ACTIVE":
            for agent_id in d.affected_agents:
                self._coordinator.resume_restricted_agent(
                    run_id=d.run_id,
                    agent_id=agent_id,
                    reason=f"ROLLBACK({directive_id}): {reason}",
                    admin=op,
                    now_utc=ts,
                )
        updated = d.model_copy(
            update={
                "status": "ROLLED_BACK",
                "rolled_back_at_utc": ts,
                "rolled_back_by": op.principal_id,
                "rollback_reason": reason,
            }
        )
        with self._lock:
            self._directives[directive_id] = updated
        self._coordinator.store.add_evidence_reference(
            DefenseEvidenceReference(
                reference_id=_new_id("evref"),
                run_id=d.run_id,
                evidence_class="DIRECT",
                integrity="verified",
                summary=f"Authorized containment rollback {directive_id} by {op.principal_id}: {reason}",
                created_at_utc=ts,
            )
        )
        return updated

    def get_affected_agent_inventory(self, *, run_id: str | None = None, now_utc: datetime | None = None) -> dict[str, Any]:
        self.sweep_expired_containments(now_utc=now_utc)
        active_records = self._coordinator.store.list_containment_actions(run_id=run_id, status="ACTIVE", limit=500)
        advisory_records = self._coordinator.store.list_containment_actions(run_id=run_id, status="ADVISORY", limit=500)
        confirmed_agents: dict[str, list[str]] = {}
        for r in active_records:
            for a in r.affected_agents or (r.target_id,):
                confirmed_agents.setdefault(a, []).append(r.action_type.value)
        advisory_agents: set[str] = set()
        for r in advisory_records:
            advisory_agents.update(r.affected_agents)
        return {
            "confirmed_cooperative_contained_agents": {k: sorted(set(v)) for k, v in sorted(confirmed_agents.items())},
            "advisory_recommended_agents_not_contained": sorted(advisory_agents - set(confirmed_agents)),
            "active_directives_count": sum(1 for d in self._directives.values() if d.status == "ACTIVE"),
            "advisory_directives_count": sum(1 for d in self._directives.values() if d.status == "ADVISORY_ONLY"),
        }
