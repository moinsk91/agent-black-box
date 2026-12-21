# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Persistent storage backends for ABBX Runtime Defense v1.2.0.

Provides three interchangeable transactional backends behind `RuntimeDefenseStore`:
1. `PostgresRuntimeDefenseStore` — Production-grade ACID PostgreSQL 16+ store (`003_runtime_defense.sql`)
   using `SELECT ... FOR UPDATE` row locking for concurrency-safe lease and approval transitions.
2. `SqliteDurableRuntimeDefenseStore` — File-backed transactional SQLite store (`BEGIN IMMEDIATE`)
   enabling local non-Docker service-restart durability and concurrency verification.
3. `InMemoryRuntimeDefenseStore` — Thread-safe `RLock` store for fast unit and 1,000+ corpus tests.
"""

from __future__ import annotations

from contextlib import closing
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Protocol

from .models import (
    ApprovalDecisionRecord,
    ApprovalRequestRecord,
    ApprovalStatus,
    AuthorityGrantStatus,
    AuthorityRevocationRecord,
    ContainmentActionRecord,
    ContainmentActionType,
    ContainmentStatus,
    ContainmentTargetType,
    DefenseEvidenceReference,
    ExecutionLeaseRecord,
    IdempotencyLedgerRecord,
    LeaseStatus,
    OperatingMode,
    PersistedDefenseDecision,
    PolicyActivationRecord,
    PolicyLifecycleState,
    PolicyMetadataRecord,
    PolicyRollbackRecord,
    PolicyVersionRecord,
    SensitiveToolTier,
    TrustedAuthorityGrant,
)


class DefenseStorageError(RuntimeError):
    """Raised when the persistent runtime defense store is unreachable or fails a transaction."""


class DuplicateActionConflictError(DefenseStorageError):
    """Raised when a duplicate action_id or conflicting idempotency record violates uniqueness."""


class ApprovalTransitionConflictError(DefenseStorageError):
    """Raised on invalid or concurrent approval state transition."""


class LeaseConsumptionConflictError(DefenseStorageError):
    """Raised when an execution lease cannot be consumed (already consumed, expired, or invalid)."""


def _utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return _utc(dt).isoformat()


def _parse_dt(raw: str | datetime | None) -> datetime | None:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return _utc(raw)
    cleaned = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    return _utc(datetime.fromisoformat(cleaned))


class RuntimeDefenseStore(Protocol):
    # Policy persistence
    def upsert_policy_metadata(self, meta: PolicyMetadataRecord) -> None: ...
    def get_policy_metadata(self, policy_id: str) -> PolicyMetadataRecord | None: ...
    def list_policy_metadata(self) -> list[PolicyMetadataRecord]: ...
    def save_policy_version(self, record: PolicyVersionRecord) -> None: ...
    def get_policy_version(self, policy_id: str, policy_version: str) -> PolicyVersionRecord | None: ...
    def list_policy_versions(self, policy_id: str | None = None) -> list[PolicyVersionRecord]: ...
    def get_active_policy_version(self, policy_id: str) -> PolicyVersionRecord | None: ...
    def activate_policy_version_tx(
        self,
        *,
        policy_id: str,
        target_version: str,
        activation: PolicyActivationRecord,
        rollback: PolicyRollbackRecord | None = None,
    ) -> PolicyVersionRecord: ...
    def disable_policy_version_tx(
        self,
        *,
        policy_id: str,
        policy_version: str,
        activation: PolicyActivationRecord,
    ) -> PolicyVersionRecord: ...
    def list_policy_activations(self, policy_id: str | None = None) -> list[PolicyActivationRecord]: ...
    def list_policy_rollbacks(self, policy_id: str | None = None) -> list[PolicyRollbackRecord]: ...

    # Authority grants
    def upsert_authority_grant(self, grant: TrustedAuthorityGrant) -> None: ...
    def get_authority_grant(self, grant_id: str) -> TrustedAuthorityGrant | None: ...
    def list_authority_grants(self, subject_identity_id: str | None = None) -> list[TrustedAuthorityGrant]: ...
    def update_grant_status_tx(
        self,
        *,
        grant_id: str,
        new_status: AuthorityGrantStatus,
        revocation: AuthorityRevocationRecord,
    ) -> TrustedAuthorityGrant: ...
    def list_authority_revocations(self, grant_id: str | None = None) -> list[AuthorityRevocationRecord]: ...

    # Idempotency, Decisions, Approvals & Leases
    def get_idempotency_record(self, idempotency_key: str) -> IdempotencyLedgerRecord | None: ...
    def get_decision_by_action_id(self, action_id: str) -> PersistedDefenseDecision | None: ...
    def get_decision(self, decision_id: str) -> PersistedDefenseDecision | None: ...
    def record_decision_bundle_tx(
        self,
        *,
        decision: PersistedDefenseDecision,
        idempotency: IdempotencyLedgerRecord | None = None,
        approval_request: ApprovalRequestRecord | None = None,
        lease: ExecutionLeaseRecord | None = None,
        evidence_refs: tuple[DefenseEvidenceReference, ...] = (),
    ) -> None: ...
    def update_decision_outcome(
        self,
        *,
        decision_id: str,
        actual_execution_outcome: str,
        backend_mutated: bool,
        incident_id: str | None = None,
        evidence_ref: DefenseEvidenceReference | None = None,
    ) -> PersistedDefenseDecision: ...
    def list_decisions(
        self,
        *,
        run_id: str | None = None,
        agent_id: str | None = None,
        operating_mode: str | None = None,
        decision: str | None = None,
        simulated_only: bool | None = None,
        enforced: bool | None = None,
        limit: int = 200,
    ) -> list[PersistedDefenseDecision]: ...

    # Approvals
    def get_approval_request(self, approval_id: str) -> ApprovalRequestRecord | None: ...
    def list_approval_requests(
        self,
        *,
        status: str | None = None,
        run_id: str | None = None,
        limit: int = 200,
    ) -> list[ApprovalRequestRecord]: ...
    def list_approval_decisions(self, approval_id: str) -> list[ApprovalDecisionRecord]: ...
    def decide_approval_tx(
        self,
        *,
        approval_id: str,
        new_status: ApprovalStatus,
        decision_audit: ApprovalDecisionRecord,
        now_utc: datetime,
    ) -> ApprovalRequestRecord: ...
    def consume_approval_and_issue_lease_tx(
        self,
        *,
        approval_id: str,
        expected_fingerprint: str,
        lease: ExecutionLeaseRecord,
        now_utc: datetime,
    ) -> tuple[ApprovalRequestRecord, ExecutionLeaseRecord]: ...

    # Leases
    def get_execution_lease(self, lease_id: str) -> ExecutionLeaseRecord | None: ...
    def consume_execution_lease_tx(
        self,
        *,
        lease_id: str,
        expected_token_sha256: str,
        expected_fingerprint: str,
        expected_policy_version: str,
        now_utc: datetime,
    ) -> ExecutionLeaseRecord: ...

    # Containment & Evidence
    def save_containment_action(self, record: ContainmentActionRecord) -> None: ...
    def get_containment_action(self, containment_id: str) -> ContainmentActionRecord | None: ...
    def list_containment_actions(
        self,
        *,
        run_id: str | None = None,
        target_type: str | None = None,
        target_id: str | None = None,
        status: str | None = None,
        limit: int = 200,
    ) -> list[ContainmentActionRecord]: ...
    def resume_agent_containment_tx(
        self,
        *,
        agent_id: str,
        resumed_by: str,
        resume_record: ContainmentActionRecord,
        now_utc: datetime,
    ) -> int: ...
    def add_evidence_reference(self, ref: DefenseEvidenceReference) -> None: ...
    def list_evidence_references(
        self,
        *,
        decision_id: str | None = None,
        run_id: str | None = None,
    ) -> list[DefenseEvidenceReference]: ...
    def purge_expired_operational_records(self, *, retention_days: int, now_utc: datetime) -> dict[str, int]: ...


class InMemoryRuntimeDefenseStore:
    """Thread-safe transactional in-memory RuntimeDefenseStore."""

    def __init__(self, *, simulate_unavailable: bool = False) -> None:
        self._lock = RLock()
        self.simulate_unavailable = simulate_unavailable
        self._policies: dict[str, PolicyMetadataRecord] = {}
        self._policy_versions: dict[tuple[str, str], PolicyVersionRecord] = {}
        self._policy_activations: list[PolicyActivationRecord] = []
        self._policy_rollbacks: list[PolicyRollbackRecord] = []
        self._grants: dict[str, TrustedAuthorityGrant] = {}
        self._revocations: list[AuthorityRevocationRecord] = []
        self._decisions: dict[str, PersistedDefenseDecision] = {}
        self._action_to_decision: dict[str, str] = {}
        self._idempotency: dict[str, IdempotencyLedgerRecord] = {}
        self._approvals: dict[str, ApprovalRequestRecord] = {}
        self._approval_decisions: list[ApprovalDecisionRecord] = []
        self._leases: dict[str, ExecutionLeaseRecord] = {}
        self._lease_tokens: set[str] = set()
        self._containment: dict[str, ContainmentActionRecord] = {}
        self._evidence: list[DefenseEvidenceReference] = []

    def _check_online(self) -> None:
        if self.simulate_unavailable:
            raise DefenseStorageError("Runtime defense persistence store is unavailable.")

    def upsert_policy_metadata(self, meta: PolicyMetadataRecord) -> None:
        with self._lock:
            self._check_online()
            self._policies[meta.policy_id] = meta

    def get_policy_metadata(self, policy_id: str) -> PolicyMetadataRecord | None:
        with self._lock:
            self._check_online()
            return self._policies.get(policy_id)

    def list_policy_metadata(self) -> list[PolicyMetadataRecord]:
        with self._lock:
            self._check_online()
            return sorted(self._policies.values(), key=lambda p: p.policy_id)

    def save_policy_version(self, record: PolicyVersionRecord) -> None:
        with self._lock:
            self._check_online()
            if record.policy_id not in self._policies:
                raise DefenseStorageError(f"Unknown policy_id: {record.policy_id}")
            self._policy_versions[(record.policy_id, record.policy_version)] = record

    def get_policy_version(self, policy_id: str, policy_version: str) -> PolicyVersionRecord | None:
        with self._lock:
            self._check_online()
            return self._policy_versions.get((policy_id, policy_version))

    def list_policy_versions(self, policy_id: str | None = None) -> list[PolicyVersionRecord]:
        with self._lock:
            self._check_online()
            items = [
                v for (pid, _), v in self._policy_versions.items()
                if policy_id is None or pid == policy_id
            ]
            return sorted(items, key=lambda r: (r.created_at_utc, r.policy_version), reverse=True)

    def get_active_policy_version(self, policy_id: str) -> PolicyVersionRecord | None:
        with self._lock:
            self._check_online()
            for (pid, _), rec in self._policy_versions.items():
                if pid == policy_id and rec.lifecycle_state == PolicyLifecycleState.ACTIVE:
                    return rec
            return None

    def activate_policy_version_tx(
        self,
        *,
        policy_id: str,
        target_version: str,
        activation: PolicyActivationRecord,
        rollback: PolicyRollbackRecord | None = None,
    ) -> PolicyVersionRecord:
        with self._lock:
            self._check_online()
            target = self._policy_versions.get((policy_id, target_version))
            if target is None:
                raise DefenseStorageError(f"Policy version {policy_id}@{target_version} not found.")
            if target.lifecycle_state == PolicyLifecycleState.DRAFT:
                raise DefenseStorageError("DRAFT policy version must be VALIDATED before activation.")
            for key, rec in list(self._policy_versions.items()):
                if key[0] == policy_id and rec.lifecycle_state == PolicyLifecycleState.ACTIVE and key[1] != target_version:
                    self._policy_versions[key] = rec.model_copy(
                        update={"lifecycle_state": PolicyLifecycleState.DISABLED}
                    )
            updated = target.model_copy(update={"lifecycle_state": PolicyLifecycleState.ACTIVE})
            self._policy_versions[(policy_id, target_version)] = updated
            self._policy_activations.append(activation)
            if rollback is not None:
                self._policy_rollbacks.append(rollback)
            return updated

    def disable_policy_version_tx(
        self,
        *,
        policy_id: str,
        policy_version: str,
        activation: PolicyActivationRecord,
    ) -> PolicyVersionRecord:
        with self._lock:
            self._check_online()
            target = self._policy_versions.get((policy_id, policy_version))
            if target is None:
                raise DefenseStorageError(f"Policy version {policy_id}@{policy_version} not found.")
            updated = target.model_copy(update={"lifecycle_state": PolicyLifecycleState.DISABLED})
            self._policy_versions[(policy_id, policy_version)] = updated
            self._policy_activations.append(activation)
            return updated

    def list_policy_activations(self, policy_id: str | None = None) -> list[PolicyActivationRecord]:
        with self._lock:
            self._check_online()
            items = [a for a in self._policy_activations if policy_id is None or a.policy_id == policy_id]
            return sorted(items, key=lambda a: a.activated_at_utc, reverse=True)

    def list_policy_rollbacks(self, policy_id: str | None = None) -> list[PolicyRollbackRecord]:
        with self._lock:
            self._check_online()
            items = [r for r in self._policy_rollbacks if policy_id is None or r.policy_id == policy_id]
            return sorted(items, key=lambda r: r.rolled_back_at_utc, reverse=True)

    def upsert_authority_grant(self, grant: TrustedAuthorityGrant) -> None:
        with self._lock:
            self._check_online()
            self._grants[grant.grant_id] = grant

    def get_authority_grant(self, grant_id: str) -> TrustedAuthorityGrant | None:
        with self._lock:
            self._check_online()
            return self._grants.get(grant_id)

    def list_authority_grants(self, subject_identity_id: str | None = None) -> list[TrustedAuthorityGrant]:
        with self._lock:
            self._check_online()
            items = [
                g for g in self._grants.values()
                if subject_identity_id is None or g.subject_identity_id == subject_identity_id
            ]
            return sorted(items, key=lambda g: g.grant_id)

    def update_grant_status_tx(
        self,
        *,
        grant_id: str,
        new_status: AuthorityGrantStatus,
        revocation: AuthorityRevocationRecord,
    ) -> TrustedAuthorityGrant:
        with self._lock:
            self._check_online()
            grant = self._grants.get(grant_id)
            if grant is None:
                raise DefenseStorageError(f"Authority grant {grant_id!r} not found.")
            updated = grant.model_copy(update={"status": new_status})
            self._grants[grant_id] = updated
            self._revocations.append(revocation)
            return updated

    def list_authority_revocations(self, grant_id: str | None = None) -> list[AuthorityRevocationRecord]:
        with self._lock:
            self._check_online()
            items = [r for r in self._revocations if grant_id is None or r.grant_id == grant_id]
            return sorted(items, key=lambda r: r.created_at_utc, reverse=True)

    def get_idempotency_record(self, idempotency_key: str) -> IdempotencyLedgerRecord | None:
        with self._lock:
            self._check_online()
            return self._idempotency.get(idempotency_key)

    def get_decision_by_action_id(self, action_id: str) -> PersistedDefenseDecision | None:
        with self._lock:
            self._check_online()
            did = self._action_to_decision.get(action_id)
            return self._decisions.get(did) if did else None

    def get_decision(self, decision_id: str) -> PersistedDefenseDecision | None:
        with self._lock:
            self._check_online()
            return self._decisions.get(decision_id)

    def record_decision_bundle_tx(
        self,
        *,
        decision: PersistedDefenseDecision,
        idempotency: IdempotencyLedgerRecord | None = None,
        approval_request: ApprovalRequestRecord | None = None,
        lease: ExecutionLeaseRecord | None = None,
        evidence_refs: tuple[DefenseEvidenceReference, ...] = (),
    ) -> None:
        with self._lock:
            self._check_online()
            if decision.action_id in self._action_to_decision or decision.decision_id in self._decisions:
                raise DuplicateActionConflictError(f"Duplicate action_id or decision_id: {decision.action_id}")
            if idempotency is not None and idempotency.idempotency_key in self._idempotency:
                raise DuplicateActionConflictError(f"Duplicate idempotency_key: {idempotency.idempotency_key}")
            if lease is not None and lease.lease_token_sha256 in self._lease_tokens:
                raise LeaseConsumptionConflictError("Duplicate execution lease token digest.")

            self._decisions[decision.decision_id] = decision
            self._action_to_decision[decision.action_id] = decision.decision_id
            if idempotency is not None:
                self._idempotency[idempotency.idempotency_key] = idempotency
            if approval_request is not None:
                self._approvals[approval_request.approval_id] = approval_request
            if lease is not None:
                self._leases[lease.lease_id] = lease
                self._lease_tokens.add(lease.lease_token_sha256)
            self._evidence.extend(evidence_refs)

    def update_decision_outcome(
        self,
        *,
        decision_id: str,
        actual_execution_outcome: str,
        backend_mutated: bool,
        incident_id: str | None = None,
        evidence_ref: DefenseEvidenceReference | None = None,
    ) -> PersistedDefenseDecision:
        with self._lock:
            self._check_online()
            current = self._decisions.get(decision_id)
            if current is None:
                raise DefenseStorageError(f"Decision {decision_id!r} not found.")
            updates: dict[str, Any] = {
                "actual_execution_outcome": actual_execution_outcome,
                "backend_mutated": backend_mutated,
            }
            if incident_id is not None:
                updates["incident_id"] = incident_id
            updated = current.model_copy(update=updates)
            self._decisions[decision_id] = updated
            if evidence_ref is not None:
                self._evidence.append(evidence_ref)
            return updated

    def list_decisions(
        self,
        *,
        run_id: str | None = None,
        agent_id: str | None = None,
        operating_mode: str | None = None,
        decision: str | None = None,
        simulated_only: bool | None = None,
        enforced: bool | None = None,
        limit: int = 200,
    ) -> list[PersistedDefenseDecision]:
        with self._lock:
            self._check_online()
            items = list(self._decisions.values())
            if run_id is not None:
                items = [d for d in items if d.run_id == run_id]
            if agent_id is not None:
                items = [
                    d for d in items
                    if agent_id in {d.agent_instance_id, d.agent_definition_id, d.service_identity_id}
                ]
            if operating_mode is not None:
                items = [d for d in items if d.operating_mode.value == operating_mode.upper()]
            if decision is not None:
                items = [d for d in items if d.decision == decision.upper()]
            if simulated_only is not None:
                items = [d for d in items if d.simulated_only is simulated_only]
            if enforced is not None:
                items = [d for d in items if d.enforced is enforced]
            items.sort(key=lambda d: (_utc(d.created_at_utc), d.decision_id), reverse=True)
            return items[: max(1, limit)]

    def get_approval_request(self, approval_id: str) -> ApprovalRequestRecord | None:
        with self._lock:
            self._check_online()
            return self._approvals.get(approval_id)

    def list_approval_requests(
        self,
        *,
        status: str | None = None,
        run_id: str | None = None,
        limit: int = 200,
    ) -> list[ApprovalRequestRecord]:
        with self._lock:
            self._check_online()
            items = list(self._approvals.values())
            if status is not None:
                items = [a for a in items if a.status.value == status.upper()]
            if run_id is not None:
                items = [a for a in items if a.run_id == run_id]
            items.sort(key=lambda a: (_utc(a.created_at_utc), a.approval_id), reverse=True)
            return items[: max(1, limit)]

    def list_approval_decisions(self, approval_id: str) -> list[ApprovalDecisionRecord]:
        with self._lock:
            self._check_online()
            items = [d for d in self._approval_decisions if d.approval_id == approval_id]
            return sorted(items, key=lambda d: _utc(d.decided_at_utc), reverse=True)

    def decide_approval_tx(
        self,
        *,
        approval_id: str,
        new_status: ApprovalStatus,
        decision_audit: ApprovalDecisionRecord,
        now_utc: datetime,
    ) -> ApprovalRequestRecord:
        with self._lock:
            self._check_online()
            req = self._approvals.get(approval_id)
            if req is None:
                raise ApprovalTransitionConflictError(f"Approval request {approval_id!r} not found.")
            if _utc(now_utc) >= _utc(req.expires_at_utc):
                expired = req.model_copy(
                    update={"status": ApprovalStatus.EXPIRED, "updated_at_utc": _utc(now_utc)}
                )
                self._approvals[approval_id] = expired
                raise ApprovalTransitionConflictError("Approval request has expired.")
            if req.status != ApprovalStatus.PENDING:
                raise ApprovalTransitionConflictError(
                    f"Approval request {approval_id!r} is in state {req.status.value}, expected PENDING."
                )
            updated = req.model_copy(update={"status": new_status, "updated_at_utc": _utc(now_utc)})
            self._approvals[approval_id] = updated
            self._approval_decisions.append(decision_audit)
            return updated

    def consume_approval_and_issue_lease_tx(
        self,
        *,
        approval_id: str,
        expected_fingerprint: str,
        lease: ExecutionLeaseRecord,
        now_utc: datetime,
    ) -> tuple[ApprovalRequestRecord, ExecutionLeaseRecord]:
        with self._lock:
            self._check_online()
            req = self._approvals.get(approval_id)
            if req is None:
                raise ApprovalTransitionConflictError(f"Approval request {approval_id!r} not found.")
            if _utc(now_utc) >= _utc(req.expires_at_utc):
                expired = req.model_copy(
                    update={"status": ApprovalStatus.EXPIRED, "updated_at_utc": _utc(now_utc)}
                )
                self._approvals[approval_id] = expired
                raise ApprovalTransitionConflictError("Approval has expired and cannot authorize execution.")
            if req.status != ApprovalStatus.APPROVED:
                raise ApprovalTransitionConflictError(
                    f"Approval {approval_id!r} cannot be consumed from state {req.status.value}."
                )
            if req.action_fingerprint_sha256 != expected_fingerprint:
                raise ApprovalTransitionConflictError(
                    "Action fingerprint mismatch against approved action envelope."
                )
            if req.non_overridable:
                raise ApprovalTransitionConflictError(
                    "Approval cannot authorize a non-overridable security restriction."
                )
            consumed = req.model_copy(
                update={"status": ApprovalStatus.CONSUMED, "updated_at_utc": _utc(now_utc)}
            )
            self._approvals[approval_id] = consumed
            self._leases[lease.lease_id] = lease
            self._lease_tokens.add(lease.lease_token_sha256)
            return consumed, lease

    def get_execution_lease(self, lease_id: str) -> ExecutionLeaseRecord | None:
        with self._lock:
            self._check_online()
            return self._leases.get(lease_id)

    def consume_execution_lease_tx(
        self,
        *,
        lease_id: str,
        expected_token_sha256: str,
        expected_fingerprint: str,
        expected_policy_version: str,
        now_utc: datetime,
        expected_binding: tuple[str, str, str, str, str] | None = None,
    ) -> ExecutionLeaseRecord:
        with self._lock:
            self._check_online()
            lease = self._leases.get(lease_id)
            if lease is None:
                raise LeaseConsumptionConflictError(f"Execution lease {lease_id!r} not found.")
            if expected_binding is not None:
                exp_agent, exp_sess, exp_tool, exp_op, exp_res = expected_binding
                if (
                    lease.agent_instance_id != exp_agent
                    or lease.session_id != exp_sess
                    or lease.requested_tool != exp_tool
                    or lease.requested_operation != exp_op
                    or lease.resource_id != exp_res
                ):
                    raise LeaseConsumptionConflictError(
                        "Execution lease binding mismatch against agent, session, tool, operation, or resource."
                    )
            if _utc(now_utc) >= _utc(lease.expires_at_utc):
                if lease.status == LeaseStatus.ISSUED:
                    self._leases[lease_id] = lease.model_copy(update={"status": LeaseStatus.EXPIRED})
                raise LeaseConsumptionConflictError("Execution lease has expired.")
            if lease.status != LeaseStatus.ISSUED:
                raise LeaseConsumptionConflictError(
                    f"Execution lease {lease_id!r} is already {lease.status.value}."
                )
            if lease.lease_token_sha256 != expected_token_sha256:
                raise LeaseConsumptionConflictError("Execution lease token verification failed.")
            if lease.action_fingerprint_sha256 != expected_fingerprint:
                raise LeaseConsumptionConflictError("Execution lease parameter fingerprint mismatch (TOCTOU).")
            if lease.policy_version != expected_policy_version:
                raise LeaseConsumptionConflictError("Execution lease policy version mismatch (stale policy).")
            consumed = lease.model_copy(
                update={"status": LeaseStatus.CONSUMED, "consumed_at_utc": _utc(now_utc)}
            )
            self._leases[lease_id] = consumed
            return consumed

    def save_containment_action(self, record: ContainmentActionRecord) -> None:
        with self._lock:
            self._check_online()
            self._containment[record.containment_id] = record

    def get_containment_action(self, containment_id: str) -> ContainmentActionRecord | None:
        with self._lock:
            self._check_online()
            return self._containment.get(containment_id)

    def list_containment_actions(
        self,
        *,
        run_id: str | None = None,
        target_type: str | None = None,
        target_id: str | None = None,
        status: str | None = None,
        limit: int = 200,
    ) -> list[ContainmentActionRecord]:
        with self._lock:
            self._check_online()
            items = list(self._containment.values())
            if run_id is not None:
                items = [c for c in items if c.run_id == run_id]
            if target_type is not None:
                items = [c for c in items if c.target_type.value == target_type.upper()]
            if target_id is not None:
                items = [c for c in items if c.target_id == target_id]
            if status is not None:
                items = [c for c in items if c.status.value == status.upper()]
            items.sort(key=lambda c: (_utc(c.created_at_utc), c.containment_id), reverse=True)
            return items[: max(1, limit)]

    def resume_agent_containment_tx(
        self,
        *,
        agent_id: str,
        resumed_by: str,
        resume_record: ContainmentActionRecord,
        now_utc: datetime,
    ) -> int:
        with self._lock:
            self._check_online()
            count = 0
            for cid, rec in list(self._containment.items()):
                if (
                    rec.target_id == agent_id
                    and rec.status == ContainmentStatus.ACTIVE
                    and rec.action_type in {
                        ContainmentActionType.RESTRICT_CAPABILITIES,
                        ContainmentActionType.FREEZE_DELEGATION,
                    }
                ):
                    self._containment[cid] = rec.model_copy(
                        update={
                            "status": ContainmentStatus.RESUMED,
                            "resumed_at_utc": _utc(now_utc),
                            "resumed_by": resumed_by,
                        }
                    )
                    count += 1
            self._containment[resume_record.containment_id] = resume_record
            return count

    def add_evidence_reference(self, ref: DefenseEvidenceReference) -> None:
        with self._lock:
            self._check_online()
            self._evidence.append(ref)

    def list_evidence_references(
        self,
        *,
        decision_id: str | None = None,
        run_id: str | None = None,
    ) -> list[DefenseEvidenceReference]:
        with self._lock:
            self._check_online()
            items = self._evidence
            if decision_id is not None:
                items = [r for r in items if r.decision_id == decision_id]
            if run_id is not None:
                items = [r for r in items if r.run_id == run_id]
            return sorted(items, key=lambda r: _utc(r.created_at_utc))

    def purge_expired_operational_records(self, *, retention_days: int, now_utc: datetime) -> dict[str, int]:
        with self._lock:
            self._check_online()
            cutoff = _utc(now_utc) - timedelta(days=max(1, retention_days))
            removed_idem = 0
            for key, rec in list(self._idempotency.items()):
                if _utc(rec.expires_at_utc) < cutoff:
                    del self._idempotency[key]
                    removed_idem += 1
            removed_leases = 0
            for lid, lease in list(self._leases.items()):
                if _utc(lease.expires_at_utc) < cutoff and lease.status in {LeaseStatus.CONSUMED, LeaseStatus.EXPIRED}:
                    self._lease_tokens.discard(lease.lease_token_sha256)
                    del self._leases[lid]
                    removed_leases += 1
            return {"purged_idempotency": removed_idem, "purged_leases": removed_leases}


_SQLITE_SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS abb_defense_policies (
    policy_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    created_by TEXT NOT NULL,
    retention_days INTEGER NOT NULL,
    created_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS abb_defense_policy_versions (
    policy_id TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    lifecycle_state TEXT NOT NULL,
    integrity_sha256 TEXT NOT NULL,
    bundle_json TEXT NOT NULL,
    created_by TEXT NOT NULL,
    validated_at_utc TEXT,
    created_at_utc TEXT NOT NULL,
    PRIMARY KEY (policy_id, policy_version)
);

CREATE TABLE IF NOT EXISTS abb_defense_policy_activations (
    activation_id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    previous_version TEXT,
    action_type TEXT NOT NULL,
    actor_identity TEXT NOT NULL,
    reason TEXT NOT NULL,
    activated_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS abb_defense_policy_rollbacks (
    rollback_id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL,
    from_version TEXT NOT NULL,
    to_version TEXT NOT NULL,
    actor_identity TEXT NOT NULL,
    reason TEXT NOT NULL,
    rolled_back_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS abb_authority_grants (
    grant_id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    subject_identity_id TEXT NOT NULL,
    status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS abb_authority_revocations (
    revocation_id TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS abb_defense_decisions (
    decision_id TEXT PRIMARY KEY,
    action_id TEXT NOT NULL UNIQUE,
    run_id TEXT NOT NULL,
    agent_instance_id TEXT NOT NULL,
    operating_mode TEXT NOT NULL,
    decision TEXT NOT NULL,
    simulated_only INTEGER NOT NULL,
    enforced INTEGER NOT NULL,
    created_at_utc TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS abb_defense_idempotency_ledger (
    idempotency_key TEXT PRIMARY KEY,
    action_id TEXT NOT NULL UNIQUE,
    decision_id TEXT NOT NULL,
    expires_at_utc TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS abb_defense_approval_requests (
    approval_id TEXT PRIMARY KEY,
    action_id TEXT NOT NULL UNIQUE,
    run_id TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS abb_defense_approval_decisions (
    approval_decision_id TEXT PRIMARY KEY,
    approval_id TEXT NOT NULL,
    decided_at_utc TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS abb_defense_execution_leases (
    lease_id TEXT PRIMARY KEY,
    lease_token_sha256 TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    expires_at_utc TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS abb_defense_containment_actions (
    containment_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS abb_defense_evidence_references (
    reference_id TEXT PRIMARY KEY,
    decision_id TEXT,
    run_id TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
"""


class SqliteDurableRuntimeDefenseStore:
    """File-backed ACID SQLite durable store for service-restart and thread-concurrency verification."""

    def __init__(self, db_path: str | Path, *, simulate_unavailable: bool = False) -> None:
        self._db_path = str(db_path)
        self._lock = RLock()
        self.simulate_unavailable = simulate_unavailable
        with self._connect() as conn:
            conn.executescript(_SQLITE_SCHEMA)

    def _check_online(self) -> None:
        if self.simulate_unavailable:
            raise DefenseStorageError("SQLite durable runtime defense store is unavailable.")

    def _connect(self):
        conn = sqlite3.connect(self._db_path, timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        return closing(conn)

    def upsert_policy_metadata(self, meta: PolicyMetadataRecord) -> None:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO abb_defense_policies (policy_id, name, description, created_by, retention_days, created_at_utc)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(policy_id) DO UPDATE SET
                        name=excluded.name,
                        description=excluded.description,
                        retention_days=excluded.retention_days
                    """,
                    (
                        meta.policy_id,
                        meta.name,
                        meta.description,
                        meta.created_by,
                        meta.retention_days,
                        _iso(meta.created_at_utc),
                    ),
                )
                conn.execute("COMMIT")

    def get_policy_metadata(self, policy_id: str) -> PolicyMetadataRecord | None:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM abb_defense_policies WHERE policy_id = ?",
                    (policy_id,),
                ).fetchone()
                if row is None:
                    return None
                return PolicyMetadataRecord(
                    policy_id=row["policy_id"],
                    name=row["name"],
                    description=row["description"],
                    created_by=row["created_by"],
                    retention_days=int(row["retention_days"]),
                    created_at_utc=_parse_dt(row["created_at_utc"]),  # type: ignore[arg-type]
                )

    def list_policy_metadata(self) -> list[PolicyMetadataRecord]:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                rows = conn.execute("SELECT * FROM abb_defense_policies ORDER BY policy_id ASC").fetchall()
                return [
                    PolicyMetadataRecord(
                        policy_id=r["policy_id"],
                        name=r["name"],
                        description=r["description"],
                        created_by=r["created_by"],
                        retention_days=int(r["retention_days"]),
                        created_at_utc=_parse_dt(r["created_at_utc"]),  # type: ignore[arg-type]
                    )
                    for r in rows
                ]

    def save_policy_version(self, record: PolicyVersionRecord) -> None:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                exists = conn.execute(
                    "SELECT 1 FROM abb_defense_policies WHERE policy_id = ?",
                    (record.policy_id,),
                ).fetchone()
                if exists is None:
                    conn.execute("ROLLBACK")
                    raise DefenseStorageError(f"Unknown policy_id: {record.policy_id}")
                conn.execute(
                    """
                    INSERT INTO abb_defense_policy_versions
                        (policy_id, policy_version, lifecycle_state, integrity_sha256, bundle_json, created_by, validated_at_utc, created_at_utc)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(policy_id, policy_version) DO UPDATE SET
                        lifecycle_state=excluded.lifecycle_state,
                        integrity_sha256=excluded.integrity_sha256,
                        bundle_json=excluded.bundle_json,
                        validated_at_utc=excluded.validated_at_utc
                    """,
                    (
                        record.policy_id,
                        record.policy_version,
                        record.lifecycle_state.value,
                        record.integrity_sha256,
                        json.dumps(record.bundle_json, sort_keys=True),
                        record.created_by,
                        _iso(record.validated_at_utc),
                        _iso(record.created_at_utc),
                    ),
                )
                conn.execute("COMMIT")

    @staticmethod
    def _row_to_policy_version(row: sqlite3.Row) -> PolicyVersionRecord:
        return PolicyVersionRecord(
            policy_id=row["policy_id"],
            policy_version=row["policy_version"],
            lifecycle_state=PolicyLifecycleState(row["lifecycle_state"]),
            integrity_sha256=row["integrity_sha256"],
            bundle_json=json.loads(row["bundle_json"]),
            created_by=row["created_by"],
            validated_at_utc=_parse_dt(row["validated_at_utc"]),
            created_at_utc=_parse_dt(row["created_at_utc"]),  # type: ignore[arg-type]
        )

    def get_policy_version(self, policy_id: str, policy_version: str) -> PolicyVersionRecord | None:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM abb_defense_policy_versions WHERE policy_id = ? AND policy_version = ?",
                    (policy_id, policy_version),
                ).fetchone()
                return self._row_to_policy_version(row) if row else None

    def list_policy_versions(self, policy_id: str | None = None) -> list[PolicyVersionRecord]:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                if policy_id:
                    rows = conn.execute(
                        "SELECT * FROM abb_defense_policy_versions WHERE policy_id = ? ORDER BY created_at_utc DESC",
                        (policy_id,),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM abb_defense_policy_versions ORDER BY created_at_utc DESC"
                    ).fetchall()
                return [self._row_to_policy_version(r) for r in rows]

    def get_active_policy_version(self, policy_id: str) -> PolicyVersionRecord | None:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM abb_defense_policy_versions WHERE policy_id = ? AND lifecycle_state = 'ACTIVE' LIMIT 1",
                    (policy_id,),
                ).fetchone()
                return self._row_to_policy_version(row) if row else None

    def activate_policy_version_tx(
        self,
        *,
        policy_id: str,
        target_version: str,
        activation: PolicyActivationRecord,
        rollback: PolicyRollbackRecord | None = None,
    ) -> PolicyVersionRecord:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        "SELECT * FROM abb_defense_policy_versions WHERE policy_id = ? AND policy_version = ?",
                        (policy_id, target_version),
                    ).fetchone()
                    if row is None:
                        raise DefenseStorageError(f"Policy version {policy_id}@{target_version} not found.")
                    if row["lifecycle_state"] == "DRAFT":
                        raise DefenseStorageError("DRAFT policy version must be VALIDATED before activation.")
                    conn.execute(
                        "UPDATE abb_defense_policy_versions SET lifecycle_state = 'DISABLED' WHERE policy_id = ? AND lifecycle_state = 'ACTIVE' AND policy_version != ?",
                        (policy_id, target_version),
                    )
                    conn.execute(
                        "UPDATE abb_defense_policy_versions SET lifecycle_state = 'ACTIVE' WHERE policy_id = ? AND policy_version = ?",
                        (policy_id, target_version),
                    )
                    conn.execute(
                        """
                        INSERT INTO abb_defense_policy_activations
                            (activation_id, policy_id, policy_version, previous_version, action_type, actor_identity, reason, activated_at_utc)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            activation.activation_id,
                            activation.policy_id,
                            activation.policy_version,
                            activation.previous_version,
                            activation.action_type,
                            activation.actor_identity,
                            activation.reason,
                            _iso(activation.activated_at_utc),
                        ),
                    )
                    if rollback is not None:
                        conn.execute(
                            """
                            INSERT INTO abb_defense_policy_rollbacks
                                (rollback_id, policy_id, from_version, to_version, actor_identity, reason, rolled_back_at_utc)
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                rollback.rollback_id,
                                rollback.policy_id,
                                rollback.from_version,
                                rollback.to_version,
                                rollback.actor_identity,
                                rollback.reason,
                                _iso(rollback.rolled_back_at_utc),
                            ),
                        )
                    updated_row = conn.execute(
                        "SELECT * FROM abb_defense_policy_versions WHERE policy_id = ? AND policy_version = ?",
                        (policy_id, target_version),
                    ).fetchone()
                    conn.execute("COMMIT")
                    return self._row_to_policy_version(updated_row)
                except Exception:
                    conn.execute("ROLLBACK")
                    raise

    def disable_policy_version_tx(
        self,
        *,
        policy_id: str,
        policy_version: str,
        activation: PolicyActivationRecord,
    ) -> PolicyVersionRecord:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        "SELECT * FROM abb_defense_policy_versions WHERE policy_id = ? AND policy_version = ?",
                        (policy_id, policy_version),
                    ).fetchone()
                    if row is None:
                        raise DefenseStorageError(f"Policy version {policy_id}@{policy_version} not found.")
                    conn.execute(
                        "UPDATE abb_defense_policy_versions SET lifecycle_state = 'DISABLED' WHERE policy_id = ? AND policy_version = ?",
                        (policy_id, policy_version),
                    )
                    conn.execute(
                        """
                        INSERT INTO abb_defense_policy_activations
                            (activation_id, policy_id, policy_version, previous_version, action_type, actor_identity, reason, activated_at_utc)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            activation.activation_id,
                            activation.policy_id,
                            activation.policy_version,
                            activation.previous_version,
                            activation.action_type,
                            activation.actor_identity,
                            activation.reason,
                            _iso(activation.activated_at_utc),
                        ),
                    )
                    updated = conn.execute(
                        "SELECT * FROM abb_defense_policy_versions WHERE policy_id = ? AND policy_version = ?",
                        (policy_id, policy_version),
                    ).fetchone()
                    conn.execute("COMMIT")
                    return self._row_to_policy_version(updated)
                except Exception:
                    conn.execute("ROLLBACK")
                    raise

    def list_policy_activations(self, policy_id: str | None = None) -> list[PolicyActivationRecord]:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                rows = (
                    conn.execute(
                        "SELECT * FROM abb_defense_policy_activations WHERE policy_id = ? ORDER BY activated_at_utc DESC",
                        (policy_id,),
                    ).fetchall()
                    if policy_id
                    else conn.execute(
                        "SELECT * FROM abb_defense_policy_activations ORDER BY activated_at_utc DESC"
                    ).fetchall()
                )
                return [
                    PolicyActivationRecord(
                        activation_id=r["activation_id"],
                        policy_id=r["policy_id"],
                        policy_version=r["policy_version"],
                        previous_version=r["previous_version"],
                        action_type=r["action_type"],
                        actor_identity=r["actor_identity"],
                        reason=r["reason"],
                        activated_at_utc=_parse_dt(r["activated_at_utc"]),  # type: ignore[arg-type]
                    )
                    for r in rows
                ]

    def list_policy_rollbacks(self, policy_id: str | None = None) -> list[PolicyRollbackRecord]:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                rows = (
                    conn.execute(
                        "SELECT * FROM abb_defense_policy_rollbacks WHERE policy_id = ? ORDER BY rolled_back_at_utc DESC",
                        (policy_id,),
                    ).fetchall()
                    if policy_id
                    else conn.execute(
                        "SELECT * FROM abb_defense_policy_rollbacks ORDER BY rolled_back_at_utc DESC"
                    ).fetchall()
                )
                return [
                    PolicyRollbackRecord(
                        rollback_id=r["rollback_id"],
                        policy_id=r["policy_id"],
                        from_version=r["from_version"],
                        to_version=r["to_version"],
                        actor_identity=r["actor_identity"],
                        reason=r["reason"],
                        rolled_back_at_utc=_parse_dt(r["rolled_back_at_utc"]),  # type: ignore[arg-type]
                    )
                    for r in rows
                ]

    def upsert_authority_grant(self, grant: TrustedAuthorityGrant) -> None:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO abb_authority_grants (grant_id, payload_json, subject_identity_id, status)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(grant_id) DO UPDATE SET
                        payload_json=excluded.payload_json,
                        subject_identity_id=excluded.subject_identity_id,
                        status=excluded.status
                    """,
                    (
                        grant.grant_id,
                        json.dumps(grant.model_dump(mode="json"), sort_keys=True),
                        grant.subject_identity_id,
                        grant.status.value,
                    ),
                )
                conn.execute("COMMIT")

    def get_authority_grant(self, grant_id: str) -> TrustedAuthorityGrant | None:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT payload_json FROM abb_authority_grants WHERE grant_id = ?",
                    (grant_id,),
                ).fetchone()
                return TrustedAuthorityGrant.model_validate_json(row["payload_json"]) if row else None

    def list_authority_grants(self, subject_identity_id: str | None = None) -> list[TrustedAuthorityGrant]:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                rows = (
                    conn.execute(
                        "SELECT payload_json FROM abb_authority_grants WHERE subject_identity_id = ? ORDER BY grant_id",
                        (subject_identity_id,),
                    ).fetchall()
                    if subject_identity_id
                    else conn.execute("SELECT payload_json FROM abb_authority_grants ORDER BY grant_id").fetchall()
                )
                return [TrustedAuthorityGrant.model_validate_json(r["payload_json"]) for r in rows]

    def update_grant_status_tx(
        self,
        *,
        grant_id: str,
        new_status: AuthorityGrantStatus,
        revocation: AuthorityRevocationRecord,
    ) -> TrustedAuthorityGrant:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        "SELECT payload_json FROM abb_authority_grants WHERE grant_id = ?",
                        (grant_id,),
                    ).fetchone()
                    if row is None:
                        raise DefenseStorageError(f"Authority grant {grant_id!r} not found.")
                    grant = TrustedAuthorityGrant.model_validate_json(row["payload_json"])
                    updated = grant.model_copy(update={"status": new_status})
                    conn.execute(
                        "UPDATE abb_authority_grants SET payload_json = ?, status = ? WHERE grant_id = ?",
                        (json.dumps(updated.model_dump(mode="json"), sort_keys=True), new_status.value, grant_id),
                    )
                    conn.execute(
                        "INSERT INTO abb_authority_revocations (revocation_id, grant_id, payload_json, created_at_utc) VALUES (?, ?, ?, ?)",
                        (
                            revocation.revocation_id,
                            grant_id,
                            json.dumps(revocation.model_dump(mode="json"), sort_keys=True),
                            _iso(revocation.created_at_utc),
                        ),
                    )
                    conn.execute("COMMIT")
                    return updated
                except Exception:
                    conn.execute("ROLLBACK")
                    raise

    def list_authority_revocations(self, grant_id: str | None = None) -> list[AuthorityRevocationRecord]:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                rows = (
                    conn.execute(
                        "SELECT payload_json FROM abb_authority_revocations WHERE grant_id = ? ORDER BY created_at_utc DESC",
                        (grant_id,),
                    ).fetchall()
                    if grant_id
                    else conn.execute(
                        "SELECT payload_json FROM abb_authority_revocations ORDER BY created_at_utc DESC"
                    ).fetchall()
                )
                return [AuthorityRevocationRecord.model_validate_json(r["payload_json"]) for r in rows]

    def get_idempotency_record(self, idempotency_key: str) -> IdempotencyLedgerRecord | None:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT payload_json FROM abb_defense_idempotency_ledger WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
                return IdempotencyLedgerRecord.model_validate_json(row["payload_json"]) if row else None

    def get_decision_by_action_id(self, action_id: str) -> PersistedDefenseDecision | None:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT payload_json FROM abb_defense_decisions WHERE action_id = ?",
                    (action_id,),
                ).fetchone()
                return PersistedDefenseDecision.model_validate_json(row["payload_json"]) if row else None

    def get_decision(self, decision_id: str) -> PersistedDefenseDecision | None:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT payload_json FROM abb_defense_decisions WHERE decision_id = ?",
                    (decision_id,),
                ).fetchone()
                return PersistedDefenseDecision.model_validate_json(row["payload_json"]) if row else None

    def record_decision_bundle_tx(
        self,
        *,
        decision: PersistedDefenseDecision,
        idempotency: IdempotencyLedgerRecord | None = None,
        approval_request: ApprovalRequestRecord | None = None,
        lease: ExecutionLeaseRecord | None = None,
        evidence_refs: tuple[DefenseEvidenceReference, ...] = (),
    ) -> None:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute(
                        """
                        INSERT INTO abb_defense_decisions
                            (decision_id, action_id, run_id, agent_instance_id, operating_mode, decision, simulated_only, enforced, created_at_utc, payload_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            decision.decision_id,
                            decision.action_id,
                            decision.run_id,
                            decision.agent_instance_id,
                            decision.operating_mode.value,
                            decision.decision,
                            1 if decision.simulated_only else 0,
                            1 if decision.enforced else 0,
                            _iso(decision.created_at_utc),
                            json.dumps(decision.model_dump(mode="json"), sort_keys=True),
                        ),
                    )
                    if idempotency is not None:
                        conn.execute(
                            """
                            INSERT INTO abb_defense_idempotency_ledger
                                (idempotency_key, action_id, decision_id, expires_at_utc, payload_json)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (
                                idempotency.idempotency_key,
                                idempotency.action_id,
                                idempotency.decision_id,
                                _iso(idempotency.expires_at_utc),
                                json.dumps(idempotency.model_dump(mode="json"), sort_keys=True),
                            ),
                        )
                    if approval_request is not None:
                        conn.execute(
                            """
                            INSERT INTO abb_defense_approval_requests
                                (approval_id, action_id, run_id, status, created_at_utc, payload_json)
                            VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            (
                                approval_request.approval_id,
                                approval_request.action_id,
                                approval_request.run_id,
                                approval_request.status.value,
                                _iso(approval_request.created_at_utc),
                                json.dumps(approval_request.model_dump(mode="json"), sort_keys=True),
                            ),
                        )
                    if lease is not None:
                        conn.execute(
                            """
                            INSERT INTO abb_defense_execution_leases
                                (lease_id, lease_token_sha256, status, expires_at_utc, payload_json)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (
                                lease.lease_id,
                                lease.lease_token_sha256,
                                lease.status.value,
                                _iso(lease.expires_at_utc),
                                json.dumps(lease.model_dump(mode="json"), sort_keys=True),
                            ),
                        )
                    for ref in evidence_refs:
                        conn.execute(
                            """
                            INSERT INTO abb_defense_evidence_references
                                (reference_id, decision_id, run_id, created_at_utc, payload_json)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (
                                ref.reference_id,
                                ref.decision_id,
                                ref.run_id,
                                _iso(ref.created_at_utc),
                                json.dumps(ref.model_dump(mode="json"), sort_keys=True),
                            ),
                        )
                    conn.execute("COMMIT")
                except sqlite3.IntegrityError as exc:
                    conn.execute("ROLLBACK")
                    raise DuplicateActionConflictError(str(exc)) from exc
                except Exception:
                    conn.execute("ROLLBACK")
                    raise

    def update_decision_outcome(
        self,
        *,
        decision_id: str,
        actual_execution_outcome: str,
        backend_mutated: bool,
        incident_id: str | None = None,
        evidence_ref: DefenseEvidenceReference | None = None,
    ) -> PersistedDefenseDecision:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        "SELECT payload_json FROM abb_defense_decisions WHERE decision_id = ?",
                        (decision_id,),
                    ).fetchone()
                    if row is None:
                        raise DefenseStorageError(f"Decision {decision_id!r} not found.")
                    current = PersistedDefenseDecision.model_validate_json(row["payload_json"])
                    updates: dict[str, Any] = {
                        "actual_execution_outcome": actual_execution_outcome,
                        "backend_mutated": backend_mutated,
                    }
                    if incident_id is not None:
                        updates["incident_id"] = incident_id
                    updated = current.model_copy(update=updates)
                    conn.execute(
                        "UPDATE abb_defense_decisions SET payload_json = ? WHERE decision_id = ?",
                        (json.dumps(updated.model_dump(mode="json"), sort_keys=True), decision_id),
                    )
                    if evidence_ref is not None:
                        conn.execute(
                            """
                            INSERT INTO abb_defense_evidence_references
                                (reference_id, decision_id, run_id, created_at_utc, payload_json)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (
                                evidence_ref.reference_id,
                                evidence_ref.decision_id,
                                evidence_ref.run_id,
                                _iso(evidence_ref.created_at_utc),
                                json.dumps(evidence_ref.model_dump(mode="json"), sort_keys=True),
                            ),
                        )
                    conn.execute("COMMIT")
                    return updated
                except Exception:
                    conn.execute("ROLLBACK")
                    raise

    def list_decisions(
        self,
        *,
        run_id: str | None = None,
        agent_id: str | None = None,
        operating_mode: str | None = None,
        decision: str | None = None,
        simulated_only: bool | None = None,
        enforced: bool | None = None,
        limit: int = 200,
    ) -> list[PersistedDefenseDecision]:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT payload_json FROM abb_defense_decisions ORDER BY created_at_utc DESC, decision_id DESC"
                ).fetchall()
                items = [PersistedDefenseDecision.model_validate_json(r["payload_json"]) for r in rows]
                if run_id is not None:
                    items = [d for d in items if d.run_id == run_id]
                if agent_id is not None:
                    items = [
                        d for d in items
                        if agent_id in {d.agent_instance_id, d.agent_definition_id, d.service_identity_id}
                    ]
                if operating_mode is not None:
                    items = [d for d in items if d.operating_mode.value == operating_mode.upper()]
                if decision is not None:
                    items = [d for d in items if d.decision == decision.upper()]
                if simulated_only is not None:
                    items = [d for d in items if d.simulated_only is simulated_only]
                if enforced is not None:
                    items = [d for d in items if d.enforced is enforced]
                return items[: max(1, limit)]

    def get_approval_request(self, approval_id: str) -> ApprovalRequestRecord | None:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT payload_json FROM abb_defense_approval_requests WHERE approval_id = ?",
                    (approval_id,),
                ).fetchone()
                return ApprovalRequestRecord.model_validate_json(row["payload_json"]) if row else None

    def list_approval_requests(
        self,
        *,
        status: str | None = None,
        run_id: str | None = None,
        limit: int = 200,
    ) -> list[ApprovalRequestRecord]:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT payload_json FROM abb_defense_approval_requests ORDER BY created_at_utc DESC, approval_id DESC"
                ).fetchall()
                items = [ApprovalRequestRecord.model_validate_json(r["payload_json"]) for r in rows]
                if status is not None:
                    items = [a for a in items if a.status.value == status.upper()]
                if run_id is not None:
                    items = [a for a in items if a.run_id == run_id]
                return items[: max(1, limit)]

    def list_approval_decisions(self, approval_id: str) -> list[ApprovalDecisionRecord]:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT payload_json FROM abb_defense_approval_decisions WHERE approval_id = ? ORDER BY decided_at_utc DESC",
                    (approval_id,),
                ).fetchall()
                return [ApprovalDecisionRecord.model_validate_json(r["payload_json"]) for r in rows]

    def decide_approval_tx(
        self,
        *,
        approval_id: str,
        new_status: ApprovalStatus,
        decision_audit: ApprovalDecisionRecord,
        now_utc: datetime,
    ) -> ApprovalRequestRecord:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        "SELECT payload_json FROM abb_defense_approval_requests WHERE approval_id = ?",
                        (approval_id,),
                    ).fetchone()
                    if row is None:
                        raise ApprovalTransitionConflictError(f"Approval request {approval_id!r} not found.")
                    req = ApprovalRequestRecord.model_validate_json(row["payload_json"])
                    if _utc(now_utc) >= _utc(req.expires_at_utc):
                        expired = req.model_copy(
                            update={"status": ApprovalStatus.EXPIRED, "updated_at_utc": _utc(now_utc)}
                        )
                        conn.execute(
                            "UPDATE abb_defense_approval_requests SET status = ?, payload_json = ? WHERE approval_id = ?",
                            ("EXPIRED", json.dumps(expired.model_dump(mode="json"), sort_keys=True), approval_id),
                        )
                        conn.execute("COMMIT")
                        raise ApprovalTransitionConflictError("Approval request has expired.")
                    if req.status != ApprovalStatus.PENDING:
                        raise ApprovalTransitionConflictError(
                            f"Approval request {approval_id!r} is in state {req.status.value}, expected PENDING."
                        )
                    updated = req.model_copy(update={"status": new_status, "updated_at_utc": _utc(now_utc)})
                    conn.execute(
                        "UPDATE abb_defense_approval_requests SET status = ?, payload_json = ? WHERE approval_id = ?",
                        (new_status.value, json.dumps(updated.model_dump(mode="json"), sort_keys=True), approval_id),
                    )
                    conn.execute(
                        "INSERT INTO abb_defense_approval_decisions (approval_decision_id, approval_id, decided_at_utc, payload_json) VALUES (?, ?, ?, ?)",
                        (
                            decision_audit.approval_decision_id,
                            approval_id,
                            _iso(decision_audit.decided_at_utc),
                            json.dumps(decision_audit.model_dump(mode="json"), sort_keys=True),
                        ),
                    )
                    conn.execute("COMMIT")
                    return updated
                except ApprovalTransitionConflictError:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.OperationalError:
                        pass
                    raise
                except Exception:
                    conn.execute("ROLLBACK")
                    raise

    def consume_approval_and_issue_lease_tx(
        self,
        *,
        approval_id: str,
        expected_fingerprint: str,
        lease: ExecutionLeaseRecord,
        now_utc: datetime,
    ) -> tuple[ApprovalRequestRecord, ExecutionLeaseRecord]:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        "SELECT payload_json FROM abb_defense_approval_requests WHERE approval_id = ?",
                        (approval_id,),
                    ).fetchone()
                    if row is None:
                        raise ApprovalTransitionConflictError(f"Approval request {approval_id!r} not found.")
                    req = ApprovalRequestRecord.model_validate_json(row["payload_json"])
                    if _utc(now_utc) >= _utc(req.expires_at_utc):
                        expired = req.model_copy(
                            update={"status": ApprovalStatus.EXPIRED, "updated_at_utc": _utc(now_utc)}
                        )
                        conn.execute(
                            "UPDATE abb_defense_approval_requests SET status = ?, payload_json = ? WHERE approval_id = ?",
                            ("EXPIRED", json.dumps(expired.model_dump(mode="json"), sort_keys=True), approval_id),
                        )
                        conn.execute("COMMIT")
                        raise ApprovalTransitionConflictError("Approval has expired.")
                    if req.status != ApprovalStatus.APPROVED:
                        raise ApprovalTransitionConflictError(
                            f"Approval {approval_id!r} cannot be consumed from state {req.status.value}."
                        )
                    if req.action_fingerprint_sha256 != expected_fingerprint:
                        raise ApprovalTransitionConflictError("Action fingerprint mismatch against approved envelope.")
                    if req.non_overridable:
                        raise ApprovalTransitionConflictError(
                            "Approval cannot authorize a non-overridable security restriction."
                        )
                    consumed = req.model_copy(
                        update={"status": ApprovalStatus.CONSUMED, "updated_at_utc": _utc(now_utc)}
                    )
                    conn.execute(
                        "UPDATE abb_defense_approval_requests SET status = ?, payload_json = ? WHERE approval_id = ?",
                        ("CONSUMED", json.dumps(consumed.model_dump(mode="json"), sort_keys=True), approval_id),
                    )
                    conn.execute(
                        "INSERT INTO abb_defense_execution_leases (lease_id, lease_token_sha256, status, expires_at_utc, payload_json) VALUES (?, ?, ?, ?, ?)",
                        (
                            lease.lease_id,
                            lease.lease_token_sha256,
                            lease.status.value,
                            _iso(lease.expires_at_utc),
                            json.dumps(lease.model_dump(mode="json"), sort_keys=True),
                        ),
                    )
                    conn.execute("COMMIT")
                    return consumed, lease
                except ApprovalTransitionConflictError:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.OperationalError:
                        pass
                    raise
                except Exception:
                    conn.execute("ROLLBACK")
                    raise

    def get_execution_lease(self, lease_id: str) -> ExecutionLeaseRecord | None:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT payload_json FROM abb_defense_execution_leases WHERE lease_id = ?",
                    (lease_id,),
                ).fetchone()
                return ExecutionLeaseRecord.model_validate_json(row["payload_json"]) if row else None

    def consume_execution_lease_tx(
        self,
        *,
        lease_id: str,
        expected_token_sha256: str,
        expected_fingerprint: str,
        expected_policy_version: str,
        now_utc: datetime,
    ) -> ExecutionLeaseRecord:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        "SELECT payload_json FROM abb_defense_execution_leases WHERE lease_id = ?",
                        (lease_id,),
                    ).fetchone()
                    if row is None:
                        raise LeaseConsumptionConflictError(f"Execution lease {lease_id!r} not found.")
                    lease = ExecutionLeaseRecord.model_validate_json(row["payload_json"])
                    if _utc(now_utc) >= _utc(lease.expires_at_utc):
                        if lease.status == LeaseStatus.ISSUED:
                            exp_l = lease.model_copy(update={"status": LeaseStatus.EXPIRED})
                            conn.execute(
                                "UPDATE abb_defense_execution_leases SET status = ?, payload_json = ? WHERE lease_id = ?",
                                ("EXPIRED", json.dumps(exp_l.model_dump(mode="json"), sort_keys=True), lease_id),
                            )
                            conn.execute("COMMIT")
                        raise LeaseConsumptionConflictError("Execution lease has expired.")
                    if lease.status != LeaseStatus.ISSUED:
                        raise LeaseConsumptionConflictError(
                            f"Execution lease {lease_id!r} is already {lease.status.value}."
                        )
                    if lease.lease_token_sha256 != expected_token_sha256:
                        raise LeaseConsumptionConflictError("Execution lease token verification failed.")
                    if lease.action_fingerprint_sha256 != expected_fingerprint:
                        raise LeaseConsumptionConflictError("Execution lease fingerprint mismatch (TOCTOU).")
                    if lease.policy_version != expected_policy_version:
                        raise LeaseConsumptionConflictError("Execution lease policy version mismatch.")
                    consumed = lease.model_copy(
                        update={"status": LeaseStatus.CONSUMED, "consumed_at_utc": _utc(now_utc)}
                    )
                    conn.execute(
                        "UPDATE abb_defense_execution_leases SET status = ?, payload_json = ? WHERE lease_id = ?",
                        ("CONSUMED", json.dumps(consumed.model_dump(mode="json"), sort_keys=True), lease_id),
                    )
                    conn.execute("COMMIT")
                    return consumed
                except LeaseConsumptionConflictError:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.OperationalError:
                        pass
                    raise
                except Exception:
                    conn.execute("ROLLBACK")
                    raise

    def save_containment_action(self, record: ContainmentActionRecord) -> None:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO abb_defense_containment_actions
                        (containment_id, run_id, target_type, target_id, status, created_at_utc, payload_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(containment_id) DO UPDATE SET
                        status=excluded.status,
                        payload_json=excluded.payload_json
                    """,
                    (
                        record.containment_id,
                        record.run_id,
                        record.target_type.value,
                        record.target_id,
                        record.status.value,
                        _iso(record.created_at_utc),
                        json.dumps(record.model_dump(mode="json"), sort_keys=True),
                    ),
                )
                conn.execute("COMMIT")

    def get_containment_action(self, containment_id: str) -> ContainmentActionRecord | None:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT payload_json FROM abb_defense_containment_actions WHERE containment_id = ?",
                    (containment_id,),
                ).fetchone()
                return ContainmentActionRecord.model_validate_json(row["payload_json"]) if row else None

    def list_containment_actions(
        self,
        *,
        run_id: str | None = None,
        target_type: str | None = None,
        target_id: str | None = None,
        status: str | None = None,
        limit: int = 200,
    ) -> list[ContainmentActionRecord]:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT payload_json FROM abb_defense_containment_actions ORDER BY created_at_utc DESC, containment_id DESC"
                ).fetchall()
                items = [ContainmentActionRecord.model_validate_json(r["payload_json"]) for r in rows]
                if run_id is not None:
                    items = [c for c in items if c.run_id == run_id]
                if target_type is not None:
                    items = [c for c in items if c.target_type.value == target_type.upper()]
                if target_id is not None:
                    items = [c for c in items if c.target_id == target_id]
                if status is not None:
                    items = [c for c in items if c.status.value == status.upper()]
                return items[: max(1, limit)]

    def resume_agent_containment_tx(
        self,
        *,
        agent_id: str,
        resumed_by: str,
        resume_record: ContainmentActionRecord,
        now_utc: datetime,
    ) -> int:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    rows = conn.execute(
                        "SELECT containment_id, payload_json FROM abb_defense_containment_actions WHERE target_id = ? AND status = 'ACTIVE'",
                        (agent_id,),
                    ).fetchall()
                    count = 0
                    for row in rows:
                        rec = ContainmentActionRecord.model_validate_json(row["payload_json"])
                        if rec.action_type in {
                            ContainmentActionType.RESTRICT_CAPABILITIES,
                            ContainmentActionType.FREEZE_DELEGATION,
                        }:
                            updated = rec.model_copy(
                                update={
                                    "status": ContainmentStatus.RESUMED,
                                    "resumed_at_utc": _utc(now_utc),
                                    "resumed_by": resumed_by,
                                }
                            )
                            conn.execute(
                                "UPDATE abb_defense_containment_actions SET status = 'RESUMED', payload_json = ? WHERE containment_id = ?",
                                (json.dumps(updated.model_dump(mode="json"), sort_keys=True), row["containment_id"]),
                            )
                            count += 1
                    conn.execute(
                        """
                        INSERT INTO abb_defense_containment_actions
                            (containment_id, run_id, target_type, target_id, status, created_at_utc, payload_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            resume_record.containment_id,
                            resume_record.run_id,
                            resume_record.target_type.value,
                            resume_record.target_id,
                            resume_record.status.value,
                            _iso(resume_record.created_at_utc),
                            json.dumps(resume_record.model_dump(mode="json"), sort_keys=True),
                        ),
                    )
                    conn.execute("COMMIT")
                    return count
                except Exception:
                    conn.execute("ROLLBACK")
                    raise

    def add_evidence_reference(self, ref: DefenseEvidenceReference) -> None:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO abb_defense_evidence_references
                        (reference_id, decision_id, run_id, created_at_utc, payload_json)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        ref.reference_id,
                        ref.decision_id,
                        ref.run_id,
                        _iso(ref.created_at_utc),
                        json.dumps(ref.model_dump(mode="json"), sort_keys=True),
                    ),
                )
                conn.execute("COMMIT")

    def list_evidence_references(
        self,
        *,
        decision_id: str | None = None,
        run_id: str | None = None,
    ) -> list[DefenseEvidenceReference]:
        with self._lock:
            self._check_online()
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT payload_json FROM abb_defense_evidence_references ORDER BY created_at_utc ASC"
                ).fetchall()
                items = [DefenseEvidenceReference.model_validate_json(r["payload_json"]) for r in rows]
                if decision_id is not None:
                    items = [r for r in items if r.decision_id == decision_id]
                if run_id is not None:
                    items = [r for r in items if r.run_id == run_id]
                return items

    def purge_expired_operational_records(self, *, retention_days: int, now_utc: datetime) -> dict[str, int]:
        with self._lock:
            self._check_online()
            cutoff = _iso(_utc(now_utc) - timedelta(days=max(1, retention_days)))
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                cur1 = conn.execute(
                    "DELETE FROM abb_defense_idempotency_ledger WHERE expires_at_utc < ?",
                    (cutoff,),
                )
                cur2 = conn.execute(
                    "DELETE FROM abb_defense_execution_leases WHERE expires_at_utc < ? AND status IN ('CONSUMED', 'EXPIRED')",
                    (cutoff,),
                )
                conn.execute("COMMIT")
                return {"purged_idempotency": cur1.rowcount, "purged_leases": cur2.rowcount}


class PostgresRuntimeDefenseStore:
    """PostgreSQL 16+ ACID store backed by `004_runtime_defense.sql` & `005_runtime_defense_v130.sql`
    with `psycopg_pool` connection pooling, `InvalidationCoherentCache`, and `SELECT ... FOR UPDATE` row locks.
    """

    def __init__(
        self,
        dsn: str,
        *,
        connect_timeout: int = 5,
        use_pool: bool = True,
        pool: Any = None,
        pool_config: Any = None,
        cache_ttl_seconds: float = 2.0,
    ) -> None:
        from .pool import DefenseConnectionPool, DefensePoolConfig, InvalidationCoherentCache

        self._dsn = dsn
        self._connect_timeout = connect_timeout
        self._use_pool = bool(use_pool)
        self._owns_pool = False
        if pool is not None:
            self._pool: DefenseConnectionPool | None = pool
            self._use_pool = True
        elif self._use_pool:
            cfg = pool_config or DefensePoolConfig(
                min_size=2,
                max_size=20,
                acquire_timeout_seconds=float(max(2, connect_timeout)),
                connect_timeout_seconds=connect_timeout,
            )
            self._pool = DefenseConnectionPool(dsn, cfg, auto_open=True)
            self._owns_pool = True
        else:
            self._pool = None
        self._cache = InvalidationCoherentCache(ttl_seconds=cache_ttl_seconds if self._use_pool else 0.0)

    @property
    def pool(self) -> Any:
        return self._pool

    def invalidate_caches(self) -> int:
        return self._cache.invalidate_all()

    def get_pool_and_cache_metrics(self) -> dict[str, Any]:
        return {
            "pooled_mode": self._use_pool,
            "pool": self._pool.get_metrics() if self._pool is not None else {"backend_driver": "unpooled_v120_compat"},
            "coherent_cache": self._cache.snapshot_metrics(),
        }

    def close(self) -> None:
        if self._owns_pool and self._pool is not None:
            self._pool.close()

    def _connect(self):
        if self._pool is not None:
            return self._pool.connection()
        try:
            import psycopg
            from psycopg.rows import dict_row

            return psycopg.connect(
                self._dsn,
                connect_timeout=self._connect_timeout,
                row_factory=dict_row,
            )
        except Exception as exc:
            raise DefenseStorageError(f"PostgreSQL connection failed: {exc.__class__.__name__}") from exc

    def upsert_policy_metadata(self, meta: PolicyMetadataRecord) -> None:
        with self._connect() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO abb_defense_policies (policy_id, name, description, created_by, retention_days, created_at_utc)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (policy_id) DO UPDATE SET
                    name = EXCLUDED.name,
                    description = EXCLUDED.description,
                    retention_days = EXCLUDED.retention_days,
                    updated_at_utc = NOW()
                """,
                (
                    meta.policy_id,
                    meta.name,
                    meta.description,
                    meta.created_by,
                    meta.retention_days,
                    _utc(meta.created_at_utc),
                ),
            )

    def get_policy_metadata(self, policy_id: str) -> PolicyMetadataRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM abb_defense_policies WHERE policy_id = %s", (policy_id,))
            row = cur.fetchone()
            if not row:
                return None
            return PolicyMetadataRecord(
                policy_id=row["policy_id"],
                name=row["name"],
                description=row["description"],
                created_by=row["created_by"],
                retention_days=row["retention_days"],
                created_at_utc=_utc(row["created_at_utc"]),
            )

    def list_policy_metadata(self) -> list[PolicyMetadataRecord]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM abb_defense_policies ORDER BY policy_id ASC")
            return [
                PolicyMetadataRecord(
                    policy_id=r["policy_id"],
                    name=r["name"],
                    description=r["description"],
                    created_by=r["created_by"],
                    retention_days=r["retention_days"],
                    created_at_utc=_utc(r["created_at_utc"]),
                )
                for r in cur.fetchall()
            ]

    @staticmethod
    def _pg_row_to_policy_version(row: dict[str, Any]) -> PolicyVersionRecord:
        bjson = row["bundle_json"]
        if isinstance(bjson, str):
            bjson = json.loads(bjson)
        return PolicyVersionRecord(
            policy_id=row["policy_id"],
            policy_version=row["policy_version"],
            lifecycle_state=PolicyLifecycleState(row["lifecycle_state"]),
            integrity_sha256=row["integrity_sha256"],
            bundle_json=bjson,
            created_by=row["created_by"],
            validated_at_utc=_parse_dt(row["validated_at_utc"]),
            created_at_utc=_utc(row["created_at_utc"]),
        )

    def save_policy_version(self, record: PolicyVersionRecord) -> None:
        with self._connect() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO abb_defense_policy_versions
                    (policy_id, policy_version, lifecycle_state, integrity_sha256, bundle_json, created_by, validated_at_utc, created_at_utc)
                VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s, %s)
                ON CONFLICT (policy_id, policy_version) DO UPDATE SET
                    lifecycle_state = EXCLUDED.lifecycle_state,
                    integrity_sha256 = EXCLUDED.integrity_sha256,
                    bundle_json = EXCLUDED.bundle_json,
                    validated_at_utc = EXCLUDED.validated_at_utc,
                    updated_at_utc = NOW()
                """,
                (
                    record.policy_id,
                    record.policy_version,
                    record.lifecycle_state.value,
                    record.integrity_sha256,
                    json.dumps(record.bundle_json, sort_keys=True),
                    record.created_by,
                    _utc(record.validated_at_utc) if record.validated_at_utc else None,
                    _utc(record.created_at_utc),
                ),
            )
        self._cache.invalidate_all()

    def get_policy_version(self, policy_id: str, policy_version: str) -> PolicyVersionRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM abb_defense_policy_versions WHERE policy_id = %s AND policy_version = %s",
                (policy_id, policy_version),
            )
            row = cur.fetchone()
            return self._pg_row_to_policy_version(row) if row else None

    def list_policy_versions(self, policy_id: str | None = None) -> list[PolicyVersionRecord]:
        with self._connect() as conn, conn.cursor() as cur:
            if policy_id:
                cur.execute(
                    "SELECT * FROM abb_defense_policy_versions WHERE policy_id = %s ORDER BY created_at_utc DESC",
                    (policy_id,),
                )
            else:
                cur.execute("SELECT * FROM abb_defense_policy_versions ORDER BY created_at_utc DESC")
            return [self._pg_row_to_policy_version(r) for r in cur.fetchall()]

    def get_active_policy_version(self, policy_id: str) -> PolicyVersionRecord | None:
        cache_key = f"active_policy:{policy_id}"
        hit, val = self._cache.get(cache_key)
        if hit:
            return val
        gen = self._cache.generation
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM abb_defense_policy_versions WHERE policy_id = %s AND lifecycle_state = 'ACTIVE' LIMIT 1",
                (policy_id,),
            )
            row = cur.fetchone()
            parsed = self._pg_row_to_policy_version(row) if row else None
            self._cache.put(cache_key, parsed, expected_generation=gen)
            return parsed

    def activate_policy_version_tx(
        self,
        *,
        policy_id: str,
        target_version: str,
        activation: PolicyActivationRecord,
        rollback: PolicyRollbackRecord | None = None,
    ) -> PolicyVersionRecord:
        with self._connect() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM abb_defense_policy_versions WHERE policy_id = %s AND policy_version = %s FOR UPDATE",
                (policy_id, target_version),
            )
            row = cur.fetchone()
            if not row:
                raise DefenseStorageError(f"Policy version {policy_id}@{target_version} not found.")
            if row["lifecycle_state"] == "DRAFT":
                raise DefenseStorageError("DRAFT policy version must be VALIDATED before activation.")
            cur.execute(
                "UPDATE abb_defense_policy_versions SET lifecycle_state = 'DISABLED', updated_at_utc = NOW() WHERE policy_id = %s AND lifecycle_state = 'ACTIVE' AND policy_version <> %s",
                (policy_id, target_version),
            )
            cur.execute(
                "UPDATE abb_defense_policy_versions SET lifecycle_state = 'ACTIVE', updated_at_utc = NOW() WHERE policy_id = %s AND policy_version = %s RETURNING *",
                (policy_id, target_version),
            )
            updated = cur.fetchone()
            cur.execute(
                """
                INSERT INTO abb_defense_policy_activations
                    (activation_id, policy_id, policy_version, previous_version, action_type, actor_identity, reason, activated_at_utc)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    activation.activation_id,
                    activation.policy_id,
                    activation.policy_version,
                    activation.previous_version,
                    activation.action_type,
                    activation.actor_identity,
                    activation.reason,
                    _utc(activation.activated_at_utc),
                ),
            )
            if rollback is not None:
                cur.execute(
                    """
                    INSERT INTO abb_defense_policy_rollbacks
                        (rollback_id, policy_id, from_version, to_version, actor_identity, reason, rolled_back_at_utc)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        rollback.rollback_id,
                        rollback.policy_id,
                        rollback.from_version,
                        rollback.to_version,
                        rollback.actor_identity,
                        rollback.reason,
                        _utc(rollback.rolled_back_at_utc),
                    ),
                )
            self._cache.invalidate_all()
            return self._pg_row_to_policy_version(updated)

    def disable_policy_version_tx(
        self,
        *,
        policy_id: str,
        policy_version: str,
        activation: PolicyActivationRecord,
    ) -> PolicyVersionRecord:
        with self._connect() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "UPDATE abb_defense_policy_versions SET lifecycle_state = 'DISABLED', updated_at_utc = NOW() WHERE policy_id = %s AND policy_version = %s RETURNING *",
                (policy_id, policy_version),
            )
            updated = cur.fetchone()
            if not updated:
                raise DefenseStorageError(f"Policy version {policy_id}@{policy_version} not found.")
            cur.execute(
                """
                INSERT INTO abb_defense_policy_activations
                    (activation_id, policy_id, policy_version, previous_version, action_type, actor_identity, reason, activated_at_utc)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    activation.activation_id,
                    activation.policy_id,
                    activation.policy_version,
                    activation.previous_version,
                    activation.action_type,
                    activation.actor_identity,
                    activation.reason,
                    _utc(activation.activated_at_utc),
                ),
            )
            self._cache.invalidate_all()
            return self._pg_row_to_policy_version(updated)

    def list_policy_activations(self, policy_id: str | None = None) -> list[PolicyActivationRecord]:
        with self._connect() as conn, conn.cursor() as cur:
            if policy_id:
                cur.execute(
                    "SELECT * FROM abb_defense_policy_activations WHERE policy_id = %s ORDER BY activated_at_utc DESC",
                    (policy_id,),
                )
            else:
                cur.execute("SELECT * FROM abb_defense_policy_activations ORDER BY activated_at_utc DESC")
            return [
                PolicyActivationRecord(
                    activation_id=r["activation_id"],
                    policy_id=r["policy_id"],
                    policy_version=r["policy_version"],
                    previous_version=r["previous_version"],
                    action_type=r["action_type"],
                    actor_identity=r["actor_identity"],
                    reason=r["reason"],
                    activated_at_utc=_utc(r["activated_at_utc"]),
                )
                for r in cur.fetchall()
            ]

    def list_policy_rollbacks(self, policy_id: str | None = None) -> list[PolicyRollbackRecord]:
        with self._connect() as conn, conn.cursor() as cur:
            if policy_id:
                cur.execute(
                    "SELECT * FROM abb_defense_policy_rollbacks WHERE policy_id = %s ORDER BY rolled_back_at_utc DESC",
                    (policy_id,),
                )
            else:
                cur.execute("SELECT * FROM abb_defense_policy_rollbacks ORDER BY rolled_back_at_utc DESC")
            return [
                PolicyRollbackRecord(
                    rollback_id=r["rollback_id"],
                    policy_id=r["policy_id"],
                    from_version=r["from_version"],
                    to_version=r["to_version"],
                    actor_identity=r["actor_identity"],
                    reason=r["reason"],
                    rolled_back_at_utc=_utc(r["rolled_back_at_utc"]),
                )
                for r in cur.fetchall()
            ]

    @staticmethod
    def _pg_row_to_grant(r: dict[str, Any]) -> TrustedAuthorityGrant:
        return TrustedAuthorityGrant(
            grant_id=r["grant_id"],
            issuer_id=r["issuer_id"],
            subject_identity_id=r["subject_identity_id"],
            agent_definition_id=r["agent_definition_id"],
            run_scope=r["run_scope"],
            session_scope=r["session_scope"],
            capabilities=tuple(r["capabilities_json"] or ()),
            allowed_tools=tuple(r["allowed_tools_json"] or ()),
            allowed_operations=tuple(r["allowed_operations_json"] or ()),
            resource_scopes=tuple(r["resource_scopes_json"] or ()),
            allowed_destinations=tuple(r["allowed_destinations_json"] or ()),
            explicit_deny=tuple(r["explicit_deny_json"] or ()),
            parent_grant_id=r["parent_grant_id"],
            max_delegation_depth=r["max_delegation_depth"],
            status=AuthorityGrantStatus(r["status"]),
            issued_at_utc=_utc(r["issued_at_utc"]),
            expires_at_utc=_utc(r["expires_at_utc"]),
        )

    def upsert_authority_grant(self, grant: TrustedAuthorityGrant) -> None:
        with self._connect() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO abb_authority_grants (
                    grant_id, issuer_id, subject_identity_id, agent_definition_id, run_scope, session_scope,
                    capabilities_json, allowed_tools_json, allowed_operations_json, resource_scopes_json,
                    allowed_destinations_json, explicit_deny_json, parent_grant_id, max_delegation_depth,
                    status, issued_at_utc, expires_at_utc
                ) VALUES (
                    %s, %s, %s, %s, %s, %s,
                    %s::jsonb, %s::jsonb, %s::jsonb, %s::jsonb,
                    %s::jsonb, %s::jsonb, %s, %s,
                    %s, %s, %s
                )
                ON CONFLICT (grant_id) DO UPDATE SET
                    status = EXCLUDED.status,
                    capabilities_json = EXCLUDED.capabilities_json,
                    allowed_tools_json = EXCLUDED.allowed_tools_json,
                    allowed_operations_json = EXCLUDED.allowed_operations_json,
                    resource_scopes_json = EXCLUDED.resource_scopes_json,
                    explicit_deny_json = EXCLUDED.explicit_deny_json,
                    expires_at_utc = EXCLUDED.expires_at_utc,
                    updated_at_utc = NOW()
                """,
                (
                    grant.grant_id,
                    grant.issuer_id,
                    grant.subject_identity_id,
                    grant.agent_definition_id,
                    grant.run_scope,
                    grant.session_scope,
                    json.dumps(list(grant.capabilities)),
                    json.dumps(list(grant.allowed_tools)),
                    json.dumps(list(grant.allowed_operations)),
                    json.dumps(list(grant.resource_scopes)),
                    json.dumps(list(grant.allowed_destinations)),
                    json.dumps(list(grant.explicit_deny)),
                    grant.parent_grant_id,
                    grant.max_delegation_depth,
                    grant.status.value,
                    _utc(grant.issued_at_utc),
                    _utc(grant.expires_at_utc),
                ),
            )
        self._cache.invalidate_all()

    def get_authority_grant(self, grant_id: str) -> TrustedAuthorityGrant | None:
        cache_key = f"grant:{grant_id}"
        hit, val = self._cache.get(cache_key)
        if hit:
            return val
        gen = self._cache.generation
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM abb_authority_grants WHERE grant_id = %s", (grant_id,))
            row = cur.fetchone()
            parsed = self._pg_row_to_grant(row) if row else None
            self._cache.put(cache_key, parsed, expected_generation=gen)
            return parsed

    def list_authority_grants(self, subject_identity_id: str | None = None) -> list[TrustedAuthorityGrant]:
        with self._connect() as conn, conn.cursor() as cur:
            if subject_identity_id:
                cur.execute(
                    "SELECT * FROM abb_authority_grants WHERE subject_identity_id = %s ORDER BY grant_id",
                    (subject_identity_id,),
                )
            else:
                cur.execute("SELECT * FROM abb_authority_grants ORDER BY grant_id")
            return [self._pg_row_to_grant(r) for r in cur.fetchall()]

    def update_grant_status_tx(
        self,
        *,
        grant_id: str,
        new_status: AuthorityGrantStatus,
        revocation: AuthorityRevocationRecord,
    ) -> TrustedAuthorityGrant:
        with self._connect() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "UPDATE abb_authority_grants SET status = %s, updated_at_utc = NOW() WHERE grant_id = %s RETURNING *",
                (new_status.value, grant_id),
            )
            row = cur.fetchone()
            if not row:
                raise DefenseStorageError(f"Authority grant {grant_id!r} not found.")
            cur.execute(
                """
                INSERT INTO abb_authority_revocations (revocation_id, grant_id, action_type, actor_identity, reason, created_at_utc)
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (
                    revocation.revocation_id,
                    grant_id,
                    revocation.action_type,
                    revocation.actor_identity,
                    revocation.reason,
                    _utc(revocation.created_at_utc),
                ),
            )
            self._cache.invalidate_all()
            return self._pg_row_to_grant(row)

    def list_authority_revocations(self, grant_id: str | None = None) -> list[AuthorityRevocationRecord]:
        with self._connect() as conn, conn.cursor() as cur:
            if grant_id:
                cur.execute(
                    "SELECT * FROM abb_authority_revocations WHERE grant_id = %s ORDER BY created_at_utc DESC",
                    (grant_id,),
                )
            else:
                cur.execute("SELECT * FROM abb_authority_revocations ORDER BY created_at_utc DESC")
            return [
                AuthorityRevocationRecord(
                    revocation_id=r["revocation_id"],
                    grant_id=r["grant_id"],
                    action_type=r["action_type"],
                    actor_identity=r["actor_identity"],
                    reason=r["reason"],
                    created_at_utc=_utc(r["created_at_utc"]),
                )
                for r in cur.fetchall()
            ]

    @staticmethod
    def _pg_row_to_decision(r: dict[str, Any]) -> PersistedDefenseDecision:
        return PersistedDefenseDecision(
            decision_id=r["decision_id"],
            action_id=r["action_id"],
            idempotency_key=r["idempotency_key"],
            run_id=r["run_id"],
            session_id=r["session_id"],
            agent_instance_id=r["agent_instance_id"],
            agent_definition_id=r["agent_definition_id"],
            service_identity_id=r["service_identity_id"],
            grant_id=r["grant_id"],
            requested_tool=r["requested_tool"],
            requested_operation=r["requested_operation"],
            resource_id=r["resource_id"],
            tool_sensitivity_tier=SensitiveToolTier(r["tool_sensitivity_tier"]),
            operating_mode=OperatingMode(r["operating_mode"]),
            decision=r["decision"],
            simulated_only=bool(r["simulated_only"]),
            enforced=bool(r["enforced"]),
            non_overridable=bool(r["non_overridable"]),
            policy_id=r["policy_id"],
            policy_version=r["policy_version"],
            policy_integrity_sha256=r["policy_integrity_sha256"],
            action_fingerprint_sha256=r["action_fingerprint_sha256"],
            matched_rule_ids=tuple(r["matched_rule_ids_json"] or ()),
            reason_codes=tuple(r["reason_codes_json"] or ()),
            authority_provenance=dict(r["authority_provenance_json"] or {}),
            swarm_context=dict(r["swarm_context_json"] or {}),
            evidence_posture=r["evidence_posture"],
            evidence_complete=bool(r["evidence_complete"]),
            is_duplicate_replay=bool(r["is_duplicate_replay"]),
            engine_degraded=bool(r["engine_degraded"]),
            evaluation_latency_ms=float(r["evaluation_latency_ms"]),
            actual_execution_outcome=r["actual_execution_outcome"],
            backend_mutated=bool(r["backend_mutated"]),
            approval_id=r["approval_id"],
            lease_id=r["lease_id"],
            incident_id=r["incident_id"],
            disclosure=r["disclosure"],
            created_at_utc=_utc(r["created_at_utc"]),
        )

    def check_replay_pair_fast(
        self,
        action_id: str,
        idempotency_key: str,
    ) -> tuple[bool, IdempotencyLedgerRecord | None]:
        """Single pooled SQL round-trip fetching action_id existence + idempotency ledger entry."""
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    EXISTS(SELECT 1 FROM abb_defense_decisions WHERE action_id = %s) AS action_exists,
                    idem.idempotency_key,
                    idem.action_id,
                    idem.decision_id,
                    idem.action_fingerprint_sha256,
                    idem.agent_instance_id,
                    idem.service_identity_id,
                    idem.session_id,
                    idem.run_id,
                    idem.requested_tool,
                    idem.requested_operation,
                    idem.resource_id,
                    idem.policy_version,
                    idem.expires_at_utc,
                    idem.created_at_utc
                FROM (SELECT 1) AS dummy
                LEFT JOIN abb_defense_idempotency_ledger AS idem
                    ON idem.idempotency_key = %s
                """,
                (action_id, idempotency_key),
            )
            r = cur.fetchone()
            if not r:
                return False, None
            act_exists = bool(r["action_exists"])
            if r["idempotency_key"] is None:
                return act_exists, None
            return act_exists, IdempotencyLedgerRecord(
                idempotency_key=r["idempotency_key"],
                action_id=r["action_id"],
                decision_id=r["decision_id"],
                action_fingerprint_sha256=r["action_fingerprint_sha256"],
                agent_instance_id=r["agent_instance_id"],
                service_identity_id=r["service_identity_id"],
                session_id=r["session_id"],
                run_id=r["run_id"],
                requested_tool=r["requested_tool"],
                requested_operation=r["requested_operation"],
                resource_id=r["resource_id"],
                policy_version=r["policy_version"],
                expires_at_utc=_utc(r["expires_at_utc"]),
                created_at_utc=_utc(r["created_at_utc"]),
            )

    def get_idempotency_record(self, idempotency_key: str) -> IdempotencyLedgerRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM abb_defense_idempotency_ledger WHERE idempotency_key = %s",
                (idempotency_key,),
            )
            r = cur.fetchone()
            if not r:
                return None
            return IdempotencyLedgerRecord(
                idempotency_key=r["idempotency_key"],
                action_id=r["action_id"],
                decision_id=r["decision_id"],
                action_fingerprint_sha256=r["action_fingerprint_sha256"],
                agent_instance_id=r["agent_instance_id"],
                service_identity_id=r["service_identity_id"],
                session_id=r["session_id"],
                run_id=r["run_id"],
                requested_tool=r["requested_tool"],
                requested_operation=r["requested_operation"],
                resource_id=r["resource_id"],
                policy_version=r["policy_version"],
                expires_at_utc=_utc(r["expires_at_utc"]),
                created_at_utc=_utc(r["created_at_utc"]),
            )

    def get_decision_by_action_id(self, action_id: str) -> PersistedDefenseDecision | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM abb_defense_decisions WHERE action_id = %s", (action_id,))
            row = cur.fetchone()
            return self._pg_row_to_decision(row) if row else None

    def get_decision(self, decision_id: str) -> PersistedDefenseDecision | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM abb_defense_decisions WHERE decision_id = %s", (decision_id,))
            row = cur.fetchone()
            return self._pg_row_to_decision(row) if row else None

    def record_decision_bundle_tx(
        self,
        *,
        decision: PersistedDefenseDecision,
        idempotency: IdempotencyLedgerRecord | None = None,
        approval_request: ApprovalRequestRecord | None = None,
        lease: ExecutionLeaseRecord | None = None,
        evidence_refs: tuple[DefenseEvidenceReference, ...] = (),
    ) -> None:
        import psycopg

        try:
            with self._connect() as conn, conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO abb_defense_decisions (
                        decision_id, action_id, idempotency_key, run_id, session_id, agent_instance_id,
                        agent_definition_id, service_identity_id, grant_id, requested_tool, requested_operation,
                        resource_id, tool_sensitivity_tier, operating_mode, decision, simulated_only, enforced,
                        non_overridable, policy_id, policy_version, policy_integrity_sha256,
                        action_fingerprint_sha256, matched_rule_ids_json, reason_codes_json,
                        authority_provenance_json, swarm_context_json, evidence_posture, evidence_complete,
                        is_duplicate_replay, engine_degraded, evaluation_latency_ms, actual_execution_outcome,
                        backend_mutated, approval_id, lease_id, incident_id, disclosure, created_at_utc
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s::jsonb, %s::jsonb,
                        %s::jsonb, %s::jsonb, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        decision.decision_id,
                        decision.action_id,
                        decision.idempotency_key,
                        decision.run_id,
                        decision.session_id,
                        decision.agent_instance_id,
                        decision.agent_definition_id,
                        decision.service_identity_id,
                        decision.grant_id,
                        decision.requested_tool,
                        decision.requested_operation,
                        decision.resource_id,
                        decision.tool_sensitivity_tier.value,
                        decision.operating_mode.value,
                        decision.decision,
                        decision.simulated_only,
                        decision.enforced,
                        decision.non_overridable,
                        decision.policy_id,
                        decision.policy_version,
                        decision.policy_integrity_sha256,
                        decision.action_fingerprint_sha256,
                        json.dumps(list(decision.matched_rule_ids)),
                        json.dumps(list(decision.reason_codes)),
                        json.dumps(decision.authority_provenance, sort_keys=True),
                        json.dumps(decision.swarm_context, sort_keys=True),
                        decision.evidence_posture,
                        decision.evidence_complete,
                        decision.is_duplicate_replay,
                        decision.engine_degraded,
                        decision.evaluation_latency_ms,
                        decision.actual_execution_outcome,
                        decision.backend_mutated,
                        decision.approval_id,
                        decision.lease_id,
                        decision.incident_id,
                        decision.disclosure,
                        _utc(decision.created_at_utc),
                    ),
                )
                if idempotency is not None:
                    cur.execute(
                        """
                        INSERT INTO abb_defense_idempotency_ledger (
                            idempotency_key, action_id, decision_id, action_fingerprint_sha256,
                            agent_instance_id, service_identity_id, session_id, run_id,
                            requested_tool, requested_operation, resource_id, policy_version,
                            expires_at_utc, created_at_utc
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            idempotency.idempotency_key,
                            idempotency.action_id,
                            idempotency.decision_id,
                            idempotency.action_fingerprint_sha256,
                            idempotency.agent_instance_id,
                            idempotency.service_identity_id,
                            idempotency.session_id,
                            idempotency.run_id,
                            idempotency.requested_tool,
                            idempotency.requested_operation,
                            idempotency.resource_id,
                            idempotency.policy_version,
                            _utc(idempotency.expires_at_utc),
                            _utc(idempotency.created_at_utc),
                        ),
                    )
                if approval_request is not None:
                    cur.execute(
                        """
                        INSERT INTO abb_defense_approval_requests (
                            approval_id, decision_id, action_id, run_id, session_id,
                            requested_by_agent, service_identity_id, requested_tool, requested_operation,
                            resource_id, action_fingerprint_sha256, policy_id, policy_version,
                            grant_id, status, non_overridable, reason_codes_json, envelope_json,
                            expires_at_utc, created_at_utc, updated_at_utc
                        ) VALUES (
                            %s, %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s, %s::jsonb, %s::jsonb,
                            %s, %s, %s
                        )
                        """,
                        (
                            approval_request.approval_id,
                            approval_request.decision_id,
                            approval_request.action_id,
                            approval_request.run_id,
                            approval_request.session_id,
                            approval_request.requested_by_agent,
                            approval_request.service_identity_id,
                            approval_request.requested_tool,
                            approval_request.requested_operation,
                            approval_request.resource_id,
                            approval_request.action_fingerprint_sha256,
                            approval_request.policy_id,
                            approval_request.policy_version,
                            approval_request.grant_id,
                            approval_request.status.value,
                            approval_request.non_overridable,
                            json.dumps(list(approval_request.reason_codes)),
                            json.dumps(approval_request.envelope_json, sort_keys=True),
                            _utc(approval_request.expires_at_utc),
                            _utc(approval_request.created_at_utc),
                            _utc(approval_request.updated_at_utc),
                        ),
                    )
                if lease is not None:
                    cur.execute(
                        """
                        INSERT INTO abb_defense_execution_leases (
                            lease_id, decision_id, approval_id, action_id, action_fingerprint_sha256,
                            agent_instance_id, service_identity_id, session_id, run_id,
                            requested_tool, requested_operation, resource_id, policy_version,
                            lease_token_sha256, status, issued_at_utc, expires_at_utc, consumed_at_utc
                        ) VALUES (
                            %s, %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s, %s, %s
                        )
                        """,
                        (
                            lease.lease_id,
                            lease.decision_id,
                            lease.approval_id,
                            lease.action_id,
                            lease.action_fingerprint_sha256,
                            lease.agent_instance_id,
                            lease.service_identity_id,
                            lease.session_id,
                            lease.run_id,
                            lease.requested_tool,
                            lease.requested_operation,
                            lease.resource_id,
                            lease.policy_version,
                            lease.lease_token_sha256,
                            lease.status.value,
                            _utc(lease.issued_at_utc),
                            _utc(lease.expires_at_utc),
                            _utc(lease.consumed_at_utc) if lease.consumed_at_utc else None,
                        ),
                    )
                for ref in evidence_refs:
                    cur.execute(
                        """
                        INSERT INTO abb_defense_evidence_references (
                            reference_id, decision_id, approval_id, containment_id, run_id,
                            event_id, incident_id, audit_id, evidence_class, integrity, summary, created_at_utc
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            ref.reference_id,
                            ref.decision_id,
                            ref.approval_id,
                            ref.containment_id,
                            ref.run_id,
                            ref.event_id,
                            ref.incident_id,
                            ref.audit_id,
                            ref.evidence_class,
                            ref.integrity,
                            ref.summary,
                            _utc(ref.created_at_utc),
                        ),
                    )
        except psycopg.errors.UniqueViolation as exc:
            raise DuplicateActionConflictError(str(exc)) from exc

    def update_decision_outcome(
        self,
        *,
        decision_id: str,
        actual_execution_outcome: str,
        backend_mutated: bool,
        incident_id: str | None = None,
        evidence_ref: DefenseEvidenceReference | None = None,
    ) -> PersistedDefenseDecision:
        with self._connect() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                UPDATE abb_defense_decisions
                SET actual_execution_outcome = %s,
                    backend_mutated = %s,
                    incident_id = COALESCE(%s, incident_id),
                    updated_at_utc = NOW()
                WHERE decision_id = %s
                RETURNING *
                """,
                (actual_execution_outcome, backend_mutated, incident_id, decision_id),
            )
            row = cur.fetchone()
            if not row:
                raise DefenseStorageError(f"Decision {decision_id!r} not found.")
            if evidence_ref is not None:
                cur.execute(
                    """
                    INSERT INTO abb_defense_evidence_references (
                        reference_id, decision_id, approval_id, containment_id, run_id,
                        event_id, incident_id, audit_id, evidence_class, integrity, summary, created_at_utc
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        evidence_ref.reference_id,
                        evidence_ref.decision_id,
                        evidence_ref.approval_id,
                        evidence_ref.containment_id,
                        evidence_ref.run_id,
                        evidence_ref.event_id,
                        evidence_ref.incident_id,
                        evidence_ref.audit_id,
                        evidence_ref.evidence_class,
                        evidence_ref.integrity,
                        evidence_ref.summary,
                        _utc(evidence_ref.created_at_utc),
                    ),
                )
            return self._pg_row_to_decision(row)

    def list_decisions(
        self,
        *,
        run_id: str | None = None,
        agent_id: str | None = None,
        operating_mode: str | None = None,
        decision: str | None = None,
        simulated_only: bool | None = None,
        enforced: bool | None = None,
        limit: int = 200,
    ) -> list[PersistedDefenseDecision]:
        clauses: list[str] = []
        params: list[Any] = []
        if run_id is not None:
            clauses.append("run_id = %s")
            params.append(run_id)
        if agent_id is not None:
            clauses.append("(agent_instance_id = %s OR agent_definition_id = %s OR service_identity_id = %s)")
            params.extend([agent_id, agent_id, agent_id])
        if operating_mode is not None:
            clauses.append("operating_mode = %s")
            params.append(operating_mode.upper())
        if decision is not None:
            clauses.append("decision = %s")
            params.append(decision.upper())
        if simulated_only is not None:
            clauses.append("simulated_only = %s")
            params.append(simulated_only)
        if enforced is not None:
            clauses.append("enforced = %s")
            params.append(enforced)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, limit))
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                f"SELECT * FROM abb_defense_decisions {where} ORDER BY created_at_utc DESC, decision_id DESC LIMIT %s",
                tuple(params),
            )
            return [self._pg_row_to_decision(r) for r in cur.fetchall()]

    @staticmethod
    def _pg_row_to_approval(r: dict[str, Any]) -> ApprovalRequestRecord:
        return ApprovalRequestRecord(
            approval_id=r["approval_id"],
            decision_id=r["decision_id"],
            action_id=r["action_id"],
            run_id=r["run_id"],
            session_id=r["session_id"],
            requested_by_agent=r["requested_by_agent"],
            service_identity_id=r["service_identity_id"],
            requested_tool=r["requested_tool"],
            requested_operation=r["requested_operation"],
            resource_id=r["resource_id"],
            action_fingerprint_sha256=r["action_fingerprint_sha256"],
            policy_id=r["policy_id"],
            policy_version=r["policy_version"],
            grant_id=r["grant_id"],
            status=ApprovalStatus(r["status"]),
            non_overridable=bool(r["non_overridable"]),
            reason_codes=tuple(r["reason_codes_json"] or ()),
            envelope_json=dict(r["envelope_json"] or {}),
            expires_at_utc=_utc(r["expires_at_utc"]),
            created_at_utc=_utc(r["created_at_utc"]),
            updated_at_utc=_utc(r["updated_at_utc"]),
        )

    def get_approval_request(self, approval_id: str) -> ApprovalRequestRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM abb_defense_approval_requests WHERE approval_id = %s", (approval_id,))
            row = cur.fetchone()
            return self._pg_row_to_approval(row) if row else None

    def list_approval_requests(
        self,
        *,
        status: str | None = None,
        run_id: str | None = None,
        limit: int = 200,
    ) -> list[ApprovalRequestRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = %s")
            params.append(status.upper())
        if run_id is not None:
            clauses.append("run_id = %s")
            params.append(run_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, limit))
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                f"SELECT * FROM abb_defense_approval_requests {where} ORDER BY created_at_utc DESC, approval_id DESC LIMIT %s",
                tuple(params),
            )
            return [self._pg_row_to_approval(r) for r in cur.fetchall()]

    def list_approval_decisions(self, approval_id: str) -> list[ApprovalDecisionRecord]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM abb_defense_approval_decisions WHERE approval_id = %s ORDER BY decided_at_utc DESC",
                (approval_id,),
            )
            return [
                ApprovalDecisionRecord(
                    approval_decision_id=r["approval_decision_id"],
                    approval_id=r["approval_id"],
                    approver_identity=r["approver_identity"],
                    verdict=r["verdict"],
                    reason=r["reason"],
                    action_fingerprint_sha256=r["action_fingerprint_sha256"],
                    decided_at_utc=_utc(r["decided_at_utc"]),
                )
                for r in cur.fetchall()
            ]

    def decide_approval_tx(
        self,
        *,
        approval_id: str,
        new_status: ApprovalStatus,
        decision_audit: ApprovalDecisionRecord,
        now_utc: datetime,
    ) -> ApprovalRequestRecord:
        with self._connect() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM abb_defense_approval_requests WHERE approval_id = %s FOR UPDATE",
                (approval_id,),
            )
            row = cur.fetchone()
            if not row:
                raise ApprovalTransitionConflictError(f"Approval request {approval_id!r} not found.")
            req = self._pg_row_to_approval(row)
            if _utc(now_utc) >= _utc(req.expires_at_utc):
                cur.execute(
                    "UPDATE abb_defense_approval_requests SET status = 'EXPIRED', updated_at_utc = %s WHERE approval_id = %s",
                    (_utc(now_utc), approval_id),
                )
                raise ApprovalTransitionConflictError("Approval request has expired.")
            if req.status != ApprovalStatus.PENDING:
                raise ApprovalTransitionConflictError(
                    f"Approval request {approval_id!r} is in state {req.status.value}, expected PENDING."
                )
            cur.execute(
                "UPDATE abb_defense_approval_requests SET status = %s, updated_at_utc = %s WHERE approval_id = %s RETURNING *",
                (new_status.value, _utc(now_utc), approval_id),
            )
            updated_row = cur.fetchone()
            cur.execute(
                """
                INSERT INTO abb_defense_approval_decisions
                    (approval_decision_id, approval_id, approver_identity, verdict, reason, action_fingerprint_sha256, decided_at_utc)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    decision_audit.approval_decision_id,
                    approval_id,
                    decision_audit.approver_identity,
                    decision_audit.verdict,
                    decision_audit.reason,
                    decision_audit.action_fingerprint_sha256,
                    _utc(decision_audit.decided_at_utc),
                ),
            )
            return self._pg_row_to_approval(updated_row)

    @staticmethod
    def _pg_row_to_lease(r: dict[str, Any]) -> ExecutionLeaseRecord:
        return ExecutionLeaseRecord(
            lease_id=r["lease_id"],
            decision_id=r["decision_id"],
            approval_id=r["approval_id"],
            action_id=r["action_id"],
            action_fingerprint_sha256=r["action_fingerprint_sha256"],
            agent_instance_id=r["agent_instance_id"],
            service_identity_id=r["service_identity_id"],
            session_id=r["session_id"],
            run_id=r["run_id"],
            requested_tool=r["requested_tool"],
            requested_operation=r["requested_operation"],
            resource_id=r["resource_id"],
            policy_version=r["policy_version"],
            lease_token_sha256=r["lease_token_sha256"],
            status=LeaseStatus(r["status"]),
            issued_at_utc=_utc(r["issued_at_utc"]),
            expires_at_utc=_utc(r["expires_at_utc"]),
            consumed_at_utc=_parse_dt(r["consumed_at_utc"]),
        )

    def consume_approval_and_issue_lease_tx(
        self,
        *,
        approval_id: str,
        expected_fingerprint: str,
        lease: ExecutionLeaseRecord,
        now_utc: datetime,
    ) -> tuple[ApprovalRequestRecord, ExecutionLeaseRecord]:
        with self._connect() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM abb_defense_approval_requests WHERE approval_id = %s FOR UPDATE",
                (approval_id,),
            )
            row = cur.fetchone()
            if not row:
                raise ApprovalTransitionConflictError(f"Approval request {approval_id!r} not found.")
            req = self._pg_row_to_approval(row)
            if _utc(now_utc) >= _utc(req.expires_at_utc):
                raise ApprovalTransitionConflictError("Approval has expired.")
            if req.status != ApprovalStatus.APPROVED:
                raise ApprovalTransitionConflictError(
                    f"Approval {approval_id!r} cannot be consumed from state {req.status.value}."
                )
            if req.action_fingerprint_sha256 != expected_fingerprint:
                raise ApprovalTransitionConflictError("Action fingerprint mismatch against approved envelope.")
            if req.non_overridable:
                raise ApprovalTransitionConflictError(
                    "Approval cannot authorize a non-overridable security restriction."
                )
            cur.execute(
                "UPDATE abb_defense_approval_requests SET status = 'CONSUMED', updated_at_utc = %s WHERE approval_id = %s RETURNING *",
                (_utc(now_utc), approval_id),
            )
            consumed_row = cur.fetchone()
            cur.execute(
                """
                INSERT INTO abb_defense_execution_leases (
                    lease_id, decision_id, approval_id, action_id, action_fingerprint_sha256,
                    agent_instance_id, service_identity_id, session_id, run_id,
                    requested_tool, requested_operation, resource_id, policy_version,
                    lease_token_sha256, status, issued_at_utc, expires_at_utc, consumed_at_utc
                ) VALUES (
                    %s, %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, %s, %s, %s
                ) RETURNING *
                """,
                (
                    lease.lease_id,
                    lease.decision_id,
                    lease.approval_id,
                    lease.action_id,
                    lease.action_fingerprint_sha256,
                    lease.agent_instance_id,
                    lease.service_identity_id,
                    lease.session_id,
                    lease.run_id,
                    lease.requested_tool,
                    lease.requested_operation,
                    lease.resource_id,
                    lease.policy_version,
                    lease.lease_token_sha256,
                    lease.status.value,
                    _utc(lease.issued_at_utc),
                    _utc(lease.expires_at_utc),
                    None,
                ),
            )
            lease_row = cur.fetchone()
            return self._pg_row_to_approval(consumed_row), self._pg_row_to_lease(lease_row)

    def get_execution_lease(self, lease_id: str) -> ExecutionLeaseRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM abb_defense_execution_leases WHERE lease_id = %s", (lease_id,))
            row = cur.fetchone()
            return self._pg_row_to_lease(row) if row else None

    def consume_execution_lease_tx(
        self,
        *,
        lease_id: str,
        expected_token_sha256: str,
        expected_fingerprint: str,
        expected_policy_version: str,
        now_utc: datetime,
        expected_binding: tuple[str, str, str, str, str] | None = None,
    ) -> ExecutionLeaseRecord:
        with self._connect() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM abb_defense_execution_leases WHERE lease_id = %s FOR UPDATE",
                (lease_id,),
            )
            row = cur.fetchone()
            if not row:
                raise LeaseConsumptionConflictError(f"Execution lease {lease_id!r} not found.")
            lease = self._pg_row_to_lease(row)
            if expected_binding is not None:
                exp_agent, exp_sess, exp_tool, exp_op, exp_res = expected_binding
                if (
                    lease.agent_instance_id != exp_agent
                    or lease.session_id != exp_sess
                    or lease.requested_tool != exp_tool
                    or lease.requested_operation != exp_op
                    or lease.resource_id != exp_res
                ):
                    raise LeaseConsumptionConflictError(
                        "Execution lease binding mismatch against agent, session, tool, operation, or resource."
                    )
            if _utc(now_utc) >= _utc(lease.expires_at_utc):
                raise LeaseConsumptionConflictError("Execution lease has expired.")
            if lease.status != LeaseStatus.ISSUED:
                raise LeaseConsumptionConflictError(
                    f"Execution lease {lease_id!r} is already {lease.status.value}."
                )
            if lease.lease_token_sha256 != expected_token_sha256:
                raise LeaseConsumptionConflictError("Execution lease token verification failed.")
            if lease.action_fingerprint_sha256 != expected_fingerprint:
                raise LeaseConsumptionConflictError("Execution lease fingerprint mismatch (TOCTOU).")
            if lease.policy_version != expected_policy_version:
                raise LeaseConsumptionConflictError("Execution lease policy version mismatch.")
            cur.execute(
                "UPDATE abb_defense_execution_leases SET status = 'CONSUMED', consumed_at_utc = %s WHERE lease_id = %s RETURNING *",
                (_utc(now_utc), lease_id),
            )
            return self._pg_row_to_lease(cur.fetchone())

    @staticmethod
    def _pg_row_to_containment(r: dict[str, Any]) -> ContainmentActionRecord:
        return ContainmentActionRecord(
            containment_id=r["containment_id"],
            run_id=r["run_id"],
            target_type=ContainmentTargetType(r["target_type"]),
            target_id=r["target_id"],
            action_type=ContainmentActionType(r["action_type"]),
            status=ContainmentStatus(r["status"]),
            restricted_capabilities=tuple(r["restricted_capabilities_json"] or ()),
            affected_agents=tuple(r["affected_agents_json"] or ()),
            reason_codes=tuple(r["reason_codes_json"] or ()),
            swarm_evidence_status=r["swarm_evidence_status"],
            initiated_by=r["initiated_by"],
            synthetic_only=bool(r["synthetic_only"]),
            notes=r["notes"] or "",
            created_at_utc=_utc(r["created_at_utc"]),
            resumed_at_utc=_parse_dt(r["resumed_at_utc"]),
            resumed_by=r["resumed_by"],
        )

    def save_containment_action(self, record: ContainmentActionRecord) -> None:
        with self._connect() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO abb_defense_containment_actions (
                    containment_id, run_id, target_type, target_id, action_type, status,
                    restricted_capabilities_json, affected_agents_json, reason_codes_json,
                    swarm_evidence_status, initiated_by, synthetic_only, notes, created_at_utc,
                    resumed_at_utc, resumed_by
                ) VALUES (
                    %s, %s, %s, %s, %s, %s,
                    %s::jsonb, %s::jsonb, %s::jsonb,
                    %s, %s, %s, %s, %s,
                    %s, %s
                )
                ON CONFLICT (containment_id) DO UPDATE SET
                    status = EXCLUDED.status,
                    resumed_at_utc = EXCLUDED.resumed_at_utc,
                    resumed_by = EXCLUDED.resumed_by
                """,
                (
                    record.containment_id,
                    record.run_id,
                    record.target_type.value,
                    record.target_id,
                    record.action_type.value,
                    record.status.value,
                    json.dumps(list(record.restricted_capabilities)),
                    json.dumps(list(record.affected_agents)),
                    json.dumps(list(record.reason_codes)),
                    record.swarm_evidence_status,
                    record.initiated_by,
                    record.synthetic_only,
                    record.notes,
                    _utc(record.created_at_utc),
                    _utc(record.resumed_at_utc) if record.resumed_at_utc else None,
                    record.resumed_by,
                ),
            )
        self._cache.invalidate_all()

    def get_containment_action(self, containment_id: str) -> ContainmentActionRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM abb_defense_containment_actions WHERE containment_id = %s",
                (containment_id,),
            )
            row = cur.fetchone()
            return self._pg_row_to_containment(row) if row else None

    def list_containment_actions(
        self,
        *,
        run_id: str | None = None,
        target_type: str | None = None,
        target_id: str | None = None,
        status: str | None = None,
        limit: int = 200,
    ) -> list[ContainmentActionRecord]:
        is_hot_active_lookup = (
            run_id is None and target_type is None and target_id is None and status == "ACTIVE" and limit == 500
        )
        if is_hot_active_lookup:
            hit, val = self._cache.get("active_containments:500")
            if hit:
                return list(val)
        gen = self._cache.generation
        clauses: list[str] = []
        params: list[Any] = []
        if run_id is not None:
            clauses.append("run_id = %s")
            params.append(run_id)
        if target_type is not None:
            clauses.append("target_type = %s")
            params.append(target_type.upper())
        if target_id is not None:
            clauses.append("target_id = %s")
            params.append(target_id)
        if status is not None:
            clauses.append("status = %s")
            params.append(status.upper())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, limit))
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                f"SELECT * FROM abb_defense_containment_actions {where} ORDER BY created_at_utc DESC, containment_id DESC LIMIT %s",
                tuple(params),
            )
            res = [self._pg_row_to_containment(r) for r in cur.fetchall()]
            if is_hot_active_lookup:
                self._cache.put("active_containments:500", tuple(res), expected_generation=gen)
            return res

    def resume_agent_containment_tx(
        self,
        *,
        agent_id: str,
        resumed_by: str,
        resume_record: ContainmentActionRecord,
        now_utc: datetime,
    ) -> int:
        with self._connect() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                UPDATE abb_defense_containment_actions
                SET status = 'RESUMED', resumed_at_utc = %s, resumed_by = %s
                WHERE target_id = %s
                  AND status = 'ACTIVE'
                  AND action_type IN ('RESTRICT_CAPABILITIES', 'FREEZE_DELEGATION')
                """,
                (_utc(now_utc), resumed_by, agent_id),
            )
            count = cur.rowcount
            cur.execute(
                """
                INSERT INTO abb_defense_containment_actions (
                    containment_id, run_id, target_type, target_id, action_type, status,
                    restricted_capabilities_json, affected_agents_json, reason_codes_json,
                    swarm_evidence_status, initiated_by, synthetic_only, notes, created_at_utc,
                    resumed_at_utc, resumed_by
                ) VALUES (
                    %s, %s, %s, %s, %s, %s,
                    %s::jsonb, %s::jsonb, %s::jsonb,
                    %s, %s, %s, %s, %s,
                    %s, %s
                )
                """,
                (
                    resume_record.containment_id,
                    resume_record.run_id,
                    resume_record.target_type.value,
                    resume_record.target_id,
                    resume_record.action_type.value,
                    resume_record.status.value,
                    json.dumps(list(resume_record.restricted_capabilities)),
                    json.dumps(list(resume_record.affected_agents)),
                    json.dumps(list(resume_record.reason_codes)),
                    resume_record.swarm_evidence_status,
                    resume_record.initiated_by,
                    resume_record.synthetic_only,
                    resume_record.notes,
                    _utc(resume_record.created_at_utc),
                    _utc(resume_record.resumed_at_utc) if resume_record.resumed_at_utc else None,
                    resume_record.resumed_by,
                ),
            )
            self._cache.invalidate_all()
            return count

    def add_evidence_reference(self, ref: DefenseEvidenceReference) -> None:
        with self._connect() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO abb_defense_evidence_references (
                    reference_id, decision_id, approval_id, containment_id, run_id,
                    event_id, incident_id, audit_id, evidence_class, integrity, summary, created_at_utc
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    ref.reference_id,
                    ref.decision_id,
                    ref.approval_id,
                    ref.containment_id,
                    ref.run_id,
                    ref.event_id,
                    ref.incident_id,
                    ref.audit_id,
                    ref.evidence_class,
                    ref.integrity,
                    ref.summary,
                    _utc(ref.created_at_utc),
                ),
            )

    def list_evidence_references(
        self,
        *,
        decision_id: str | None = None,
        run_id: str | None = None,
    ) -> list[DefenseEvidenceReference]:
        clauses: list[str] = []
        params: list[Any] = []
        if decision_id is not None:
            clauses.append("decision_id = %s")
            params.append(decision_id)
        if run_id is not None:
            clauses.append("run_id = %s")
            params.append(run_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                f"SELECT * FROM abb_defense_evidence_references {where} ORDER BY created_at_utc ASC",
                tuple(params),
            )
            return [
                DefenseEvidenceReference(
                    reference_id=r["reference_id"],
                    decision_id=r["decision_id"],
                    approval_id=r["approval_id"],
                    containment_id=r["containment_id"],
                    run_id=r["run_id"],
                    event_id=r["event_id"],
                    incident_id=r["incident_id"],
                    audit_id=r["audit_id"],
                    evidence_class=r["evidence_class"],
                    integrity=r["integrity"],
                    summary=r["summary"] or "",
                    created_at_utc=_utc(r["created_at_utc"]),
                )
                for r in cur.fetchall()
            ]

    def purge_expired_operational_records(self, *, retention_days: int, now_utc: datetime) -> dict[str, int]:
        cutoff = _utc(now_utc) - timedelta(days=max(1, retention_days))
        with self._connect() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "DELETE FROM abb_defense_idempotency_ledger WHERE expires_at_utc < %s",
                (cutoff,),
            )
            idem = cur.rowcount
            cur.execute(
                "DELETE FROM abb_defense_execution_leases WHERE expires_at_utc < %s AND status IN ('CONSUMED', 'EXPIRED')",
                (cutoff,),
            )
            leases = cur.rowcount
            return {"purged_idempotency": idem, "purged_leases": leases}
