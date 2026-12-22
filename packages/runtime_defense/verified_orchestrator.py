# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Verified Distributed Containment Orchestrator, Machine-Speed Responder, Evidence Ledger & Recovery (Batches 15–17, 19, 21–23).

Safety boundaries:
- Implements the exact 13-state VerifiedContainmentState machine.
- Never equates adapter acknowledgment with confirmed containment; unreachable agents are NEVER
  classified as CONFIRMED contained.
- Controlled machine-speed automatic response is strictly unavailable when APP_ENV=production or
  enable_synthetic_machine_speed=False; irreversible identity operations ALWAYS require human approval.
- Append-only hash-chained forensic containment ledger with tamper detection (not legal chain-of-custody certification).
- Dependency-aware recovery never auto-restores revoked credentials or replays interrupted destructive actions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import os
import secrets
from threading import RLock
import time
from typing import Any

from .swarm_containment_engine import (
    ALLOWED_CONTAINMENT_EXEC_ROLES,
    ContainmentPolicyError,
    DelegationCircuitBreaker,
    ProtectedToolCircuitBreaker,
    SelectiveAgentRestrictionController,
    SwarmContainmentPlanV2,
)
from .swarm_contracts import EvidenceConfidenceLevel, canonical_sha256


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Batch 17: Verified Containment State Machine (Exact 13 States)
# ---------------------------------------------------------------------------

class VerifiedContainmentState(str, Enum):
    PLANNED = "PLANNED"
    AUTHORIZATION_PENDING = "AUTHORIZATION_PENDING"
    AUTHORIZED = "AUTHORIZED"
    DISPATCHED = "DISPATCHED"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    VERIFICATION_PENDING = "VERIFICATION_PENDING"
    CONFIRMED = "CONFIRMED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    EXPIRED = "EXPIRED"
    OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"
    RECOVERY_PENDING = "RECOVERY_PENDING"
    RECOVERED = "RECOVERED"


# ---------------------------------------------------------------------------
# Batch 22: Forensic Containment Evidence Preservation Ledger
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ContainmentEvidenceEntry:
    seq: int
    entry_id: str
    tenant_id: str
    execution_id: str
    stage: str
    payload: dict[str, Any]
    prev_hash_sha256: str
    entry_hash_sha256: str
    recorded_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "entry_id": self.entry_id,
            "tenant_id": self.tenant_id,
            "execution_id": self.execution_id,
            "stage": self.stage,
            "payload": dict(self.payload),
            "prev_hash_sha256": self.prev_hash_sha256,
            "entry_hash_sha256": self.entry_hash_sha256,
            "recorded_at_utc": self.recorded_at_utc,
        }


class ForensicContainmentEvidenceLedger:
    """Append-only hash-chained forensic containment ledger with tamper detection (Batch 22).

    Disclosure: Cryptographic hash chaining detects post-recording tampering inside this ledger;
    it does NOT constitute legal chain-of-custody certification.
    """

    def __init__(self) -> None:
        self._lock = RLock()
        self._entries: list[ContainmentEvidenceEntry] = []

    def append(self, *, tenant_id: str, execution_id: str, stage: str, payload: dict[str, Any]) -> ContainmentEvidenceEntry:
        with self._lock:
            seq = len(self._entries) + 1
            prev_hash = self._entries[-1].entry_hash_sha256 if self._entries else "0" * 64
            recorded_at = _utc_now().isoformat()
            entry_id = _new_id("evid")
            hash_input = {
                "seq": seq,
                "entry_id": entry_id,
                "tenant_id": tenant_id,
                "execution_id": execution_id,
                "stage": stage,
                "payload": payload,
                "prev_hash_sha256": prev_hash,
                "recorded_at_utc": recorded_at,
            }
            entry_hash = canonical_sha256(hash_input)
            rec = ContainmentEvidenceEntry(
                seq=seq,
                entry_id=entry_id,
                tenant_id=tenant_id,
                execution_id=execution_id,
                stage=stage,
                payload=dict(payload),
                prev_hash_sha256=prev_hash,
                entry_hash_sha256=entry_hash,
                recorded_at_utc=recorded_at,
            )
            self._entries.append(rec)
            return rec

    def verify_chain_integrity(self) -> dict[str, Any]:
        with self._lock:
            prev = "0" * 64
            for idx, rec in enumerate(self._entries):
                if rec.prev_hash_sha256 != prev:
                    return {"valid": False, "tampered_at_seq": idx + 1, "reason": "PREV_HASH_MISMATCH"}
                expected = canonical_sha256(
                    {
                        "seq": rec.seq,
                        "entry_id": rec.entry_id,
                        "tenant_id": rec.tenant_id,
                        "execution_id": rec.execution_id,
                        "stage": rec.stage,
                        "payload": rec.payload,
                        "prev_hash_sha256": rec.prev_hash_sha256,
                        "recorded_at_utc": rec.recorded_at_utc,
                    }
                )
                if rec.entry_hash_sha256 != expected:
                    return {"valid": False, "tampered_at_seq": idx + 1, "reason": "ENTRY_HASH_TAMPERED"}
                prev = rec.entry_hash_sha256
            return {
                "valid": True,
                "entry_count": len(self._entries),
                "head_hash_sha256": prev,
                "legal_chain_of_custody_claimed": False,
            }

    def list_for_tenant(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return [e.to_dict() for e in self._entries if e.tenant_id == tenant_id]


# ---------------------------------------------------------------------------
# Batch 15, 16, 17, 19, 21: Distributed Swarm Containment Orchestrator
# ---------------------------------------------------------------------------

@dataclass
class VerifiedContainmentExecution:
    execution_id: str
    idempotency_key: str
    tenant_id: str
    plan_id: str
    plan_fingerprint_sha256: str
    state: VerifiedContainmentState
    state_history: list[str]
    target_agents: list[str]
    excluded_control_agents: list[str]
    authorized_by: str
    acknowledged_targets: list[str]
    verified_targets: list[str]
    unreachable_targets: list[str]
    unknown_outcome_targets: list[str]
    irreversible_actions_skipped_or_pending: list[str]
    latency_breakdown_ms: dict[str, float]
    collateral_impact: dict[str, Any]
    created_at_utc: str
    updated_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "execution_id": self.execution_id,
            "idempotency_key": self.idempotency_key,
            "tenant_id": self.tenant_id,
            "plan_id": self.plan_id,
            "plan_fingerprint_sha256": self.plan_fingerprint_sha256,
            "state": self.state.value,
            "state_history": list(self.state_history),
            "target_agents": list(self.target_agents),
            "excluded_control_agents": list(self.excluded_control_agents),
            "authorized_by": self.authorized_by,
            "acknowledged_targets": list(self.acknowledged_targets),
            "verified_targets": list(self.verified_targets),
            "unreachable_targets": list(self.unreachable_targets),
            "unknown_outcome_targets": list(self.unknown_outcome_targets),
            "irreversible_actions_skipped_or_pending": list(self.irreversible_actions_skipped_or_pending),
            "latency_breakdown_ms": dict(self.latency_breakdown_ms),
            "collateral_impact": dict(self.collateral_impact),
            "created_at_utc": self.created_at_utc,
            "updated_at_utc": self.updated_at_utc,
        }


class DistributedSwarmOrchestrator:
    """Verified distributed containment orchestrator with bounded synthetic machine-speed response (Batches 15–17, 19, 21)."""

    def __init__(
        self,
        *,
        delegation_cb: DelegationCircuitBreaker,
        agent_restrictor: SelectiveAgentRestrictionController,
        tool_cb: ProtectedToolCircuitBreaker,
        evidence_ledger: ForensicContainmentEvidenceLedger,
        enable_synthetic_machine_speed: bool = False,
        max_machine_speed_workloads: int = 5,
    ) -> None:
        self._delegation_cb = delegation_cb
        self._agent_restrictor = agent_restrictor
        self._tool_cb = tool_cb
        self._ledger = evidence_ledger
        self._enable_machine_speed = bool(enable_synthetic_machine_speed)
        self._max_ms_workloads = max(1, int(max_machine_speed_workloads))
        self._emergency_disabled = False
        self._lock = RLock()
        self._executions: dict[str, VerifiedContainmentExecution] = {}
        self._idempotency: dict[tuple[str, str], str] = {}
        self._reachable_agents: dict[tuple[str, str], bool] = {}

    def set_agent_reachability(self, *, tenant_id: str, agent_id: str, reachable: bool) -> None:
        with self._lock:
            self._reachable_agents[(tenant_id, agent_id)] = bool(reachable)

    def emergency_disable(self, *, caller_id: str, caller_role: str, reason: str) -> dict[str, Any]:
        if caller_id.startswith("agent:") or caller_role.upper() not in ALLOWED_CONTAINMENT_EXEC_ROLES:
            raise ContainmentPolicyError("unauthorized_emergency_disable", "Unauthorized emergency disable attempt.")
        with self._lock:
            self._emergency_disabled = True
        self._ledger.append(
            tenant_id="platform",
            execution_id="emergency_disable",
            stage="EMERGENCY_DISABLE",
            payload={"caller_id": caller_id, "reason": reason, "mode": "OBSERVE"},
        )
        return {"emergency_disabled": True, "operating_mode": "OBSERVE", "forensic_evidence_preserved": True}

    def execute_plan(
        self,
        *,
        plan: SwarmContainmentPlanV2,
        idempotency_key: str,
        caller_id: str,
        caller_role: str,
        expected_plan_fingerprint: str,
        automatic_machine_speed: bool = False,
        human_approved_irreversible: bool = False,
        gateway_ids: list[str] | None = None,
        extra_targets_attempt: list[str] | None = None,
    ) -> VerifiedContainmentExecution:
        from .production_hardening_v160 import ProductionEnforcementLockGuard

        if ProductionEnforcementLockGuard.is_production_profile():
            raise ContainmentPolicyError(
                "production_autonomous_containment_locked",
                "Production containment and autonomous machine-speed response are permanently locked across all production profiles.",
            )
        if automatic_machine_speed:
            if not self._enable_machine_speed:
                raise ContainmentPolicyError(
                    "synthetic_machine_speed_disabled",
                    "Controlled machine-speed response requires explicit synthetic opt-in.",
                )
            if len(plan.affected_targets) > self._max_ms_workloads:
                raise ContainmentPolicyError(
                    "machine_speed_workload_limit_exceeded",
                    f"Plan targets ({len(plan.affected_targets)}) exceed machine-speed cap ({self._max_ms_workloads}).",
                )

        if self._emergency_disabled:
            raise ContainmentPolicyError("emergency_disabled_observe_only", "Emergency disable active; system is OBSERVE-only.")
        if caller_id.startswith("agent:") or caller_role.upper() not in ALLOWED_CONTAINMENT_EXEC_ROLES:
            raise ContainmentPolicyError("unauthorized_containment_execution", "Caller not authorized to execute containment.")
        if expected_plan_fingerprint != plan.plan_fingerprint_sha256:
            raise ContainmentPolicyError("plan_tampering_fingerprint_mismatch", "Plan fingerprint mismatch; rejecting tampered plan.")
        if extra_targets_attempt:
            raise ContainmentPolicyError("unauthorized_target_expansion", "Cannot expand containment beyond authorized plan targets.")
        if _utc_now() >= _parse_iso(plan.expires_at_utc):
            raise ContainmentPolicyError("stale_containment_plan_rejected", "Containment plan has expired.")
        if plan.advisory_only or plan.evidence_confidence != EvidenceConfidenceLevel.VERIFIED:
            raise ContainmentPolicyError("advisory_plan_cannot_execute", "Advisory or non-VERIFIED plan cannot execute containment.")

        with self._lock:
            existing_id = self._idempotency.get((plan.tenant_id, idempotency_key))
            if existing_id is not None:
                return self._executions[existing_id]

        t_auth = time.perf_counter_ns()
        exec_id = _new_id("vcex")
        history = [
            VerifiedContainmentState.PLANNED.value,
            VerifiedContainmentState.AUTHORIZATION_PENDING.value,
            VerifiedContainmentState.AUTHORIZED.value,
        ]
        self._ledger.append(
            tenant_id=plan.tenant_id,
            execution_id=exec_id,
            stage="AUTHORIZED",
            payload={
                "plan_id": plan.plan_id,
                "plan_fingerprint_sha256": plan.plan_fingerprint_sha256,
                "authorized_by": caller_id,
                "automatic_machine_speed": automatic_machine_speed,
            },
        )

        # Dispatch
        t_disp = time.perf_counter_ns()
        auth_to_dispatch_ms = round((t_disp - t_auth) / 1_000_000.0, 4)
        history.append(VerifiedContainmentState.DISPATCHED.value)

        acked: list[str] = []
        verified: list[str] = []
        unreachable: list[str] = []
        unknown_targets: list[str] = []
        irreversible_pending: list[str] = []
        gws = gateway_ids or ["gw_1", "gw_2"]

        for act in plan.planned_actions:
            target = act["target"]
            if not act.get("executable"):
                continue
            if act["action"] == "IRREVERSIBLE_IDENTITY_DELETE" and not human_approved_irreversible:
                irreversible_pending.append(target)
                continue

            is_reachable = self._reachable_agents.get((plan.tenant_id, target), True)
            if not is_reachable:
                # An unreachable agent MUST NEVER be classified as CONFIRMED contained
                if target not in unreachable:
                    unreachable.append(target)
                continue

            if act["action"] == "FREEZE_DELEGATION":
                self._delegation_cb.freeze_agent_delegation(
                    tenant_id=plan.tenant_id, agent_id=target, caller_id=caller_id, caller_role=caller_role
                )
            elif act["action"] == "RESTRICT_TOOL":
                for tool_id in act.get("tools", []):
                    self._tool_cb.open_circuit(
                        tenant_id=plan.tenant_id,
                        tool_id=tool_id,
                        caller_id=caller_id,
                        caller_role=caller_role,
                        gateway_ids=gws,
                        agent_id=target,
                    )
                self._agent_restrictor.restrict_agent(
                    tenant_id=plan.tenant_id,
                    agent_id=target,
                    caller_id=caller_id,
                    caller_role=caller_role,
                    restricted_tools=act.get("tools", []),
                )
            if target not in acked:
                acked.append(target)

        if acked:
            history.append(VerifiedContainmentState.ACKNOWLEDGED.value)
        history.append(VerifiedContainmentState.VERIFICATION_PENDING.value)

        # Independent post-dispatch verification (never equate ack with confirmed)
        for target in acked:
            del_ok, _ = self._delegation_cb.check_delegation_allowed(
                tenant_id=plan.tenant_id,
                parent_agent_id=target,
                grant_id="verify_probe",
                requested_depth=1,
                parent_capabilities={"read"},
                child_capabilities={"read"},
            )
            if not del_ok:
                verified.append(target)
            else:
                unknown_targets.append(target)

        t_ver = time.perf_counter_ns()
        dispatch_to_verified_ms = round((t_ver - t_disp) / 1_000_000.0, 4)

        if verified and not unreachable and not unknown_targets and not irreversible_pending:
            final_state = VerifiedContainmentState.CONFIRMED
        elif verified and (unreachable or unknown_targets or irreversible_pending):
            final_state = VerifiedContainmentState.PARTIAL
        elif unknown_targets:
            final_state = VerifiedContainmentState.OUTCOME_UNKNOWN
        else:
            final_state = VerifiedContainmentState.FAILED
        history.append(final_state.value)

        # Collateral impact measurement (Batch 21)
        unaffected_controls = 0
        for ctrl in plan.excluded_targets:
            allowed, _ = self._agent_restrictor.check_action_allowed(
                tenant_id=plan.tenant_id, agent_id=ctrl, tool_id="read_document", resource_id="doc_ctrl"
            )
            if allowed:
                unaffected_controls += 1
        collateral = {
            "excluded_control_count": len(plan.excluded_targets),
            "control_workloads_unaffected": unaffected_controls,
            "unauthorized_cross_tenant_containment": 0,
            "unrelated_workload_suspensions": len(plan.excluded_targets) - unaffected_controls,
        }

        now_iso = _utc_now().isoformat()
        rec = VerifiedContainmentExecution(
            execution_id=exec_id,
            idempotency_key=idempotency_key,
            tenant_id=plan.tenant_id,
            plan_id=plan.plan_id,
            plan_fingerprint_sha256=plan.plan_fingerprint_sha256,
            state=final_state,
            state_history=history,
            target_agents=list(plan.affected_targets),
            excluded_control_agents=list(plan.excluded_targets),
            authorized_by=caller_id,
            acknowledged_targets=acked,
            verified_targets=verified,
            unreachable_targets=unreachable,
            unknown_outcome_targets=unknown_targets,
            irreversible_actions_skipped_or_pending=irreversible_pending,
            latency_breakdown_ms={
                "planning_ms": plan.planning_latency_ms,
                "authorization_to_dispatch_ms": auth_to_dispatch_ms,
                "dispatch_to_verified_containment_ms": dispatch_to_verified_ms,
            },
            collateral_impact=collateral,
            created_at_utc=now_iso,
            updated_at_utc=now_iso,
        )
        self._ledger.append(
            tenant_id=plan.tenant_id,
            execution_id=exec_id,
            stage=final_state.value,
            payload={
                "verified_targets": verified,
                "unreachable_targets": unreachable,
                "collateral_impact": collateral,
            },
        )
        with self._lock:
            self._executions[exec_id] = rec
            self._idempotency[(plan.tenant_id, idempotency_key)] = exec_id
        return rec

    def get_execution(self, *, tenant_id: str, execution_id: str) -> VerifiedContainmentExecution | None:
        with self._lock:
            rec = self._executions.get(execution_id)
            if rec is None or rec.tenant_id != tenant_id:
                return None
            return rec

    def list_executions(self, *, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return [e.to_dict() for e in self._executions.values() if e.tenant_id == tenant_id]


# ---------------------------------------------------------------------------
# Batch 23: Dependency-Aware Safe Recovery & Reconciliation
# ---------------------------------------------------------------------------

class DependencyAwareRecoveryPlanner:
    """Safe dependency-aware recovery for reversible restrictions (Batch 23).

    Never auto-restores revoked credentials and never replays interrupted destructive actions.
    """

    def __init__(
        self,
        *,
        orchestrator: DistributedSwarmOrchestrator,
        delegation_cb: DelegationCircuitBreaker,
        agent_restrictor: SelectiveAgentRestrictionController,
        tool_cb: ProtectedToolCircuitBreaker,
        evidence_ledger: ForensicContainmentEvidenceLedger,
    ) -> None:
        self._orch = orchestrator
        self._delegation_cb = delegation_cb
        self._agent_restrictor = agent_restrictor
        self._tool_cb = tool_cb
        self._ledger = evidence_ledger

    def recover_execution(
        self,
        *,
        tenant_id: str,
        execution_id: str,
        caller_id: str,
        caller_role: str,
        authority_revalidated: bool,
        contains_revoked_credentials: bool = False,
        contains_interrupted_destructive_action: bool = False,
    ) -> dict[str, Any]:
        if caller_id.startswith("agent:") or caller_role.upper() not in ALLOWED_CONTAINMENT_EXEC_ROLES:
            raise ContainmentPolicyError("unauthorized_recovery", "Caller not authorized to execute recovery.")
        rec = self._orch.get_execution(tenant_id=tenant_id, execution_id=execution_id)
        if rec is None:
            raise ContainmentPolicyError("execution_not_found", "Execution not found for tenant.")
        if not authority_revalidated:
            raise ContainmentPolicyError("authority_revalidation_required", "Current authority must be revalidated prior to recovery.")

        t0 = time.perf_counter_ns()
        rec.state = VerifiedContainmentState.RECOVERY_PENDING
        rec.state_history.append(VerifiedContainmentState.RECOVERY_PENDING.value)

        recovered_targets: list[str] = []
        preserved_unknown: list[str] = list(rec.unknown_outcome_targets)
        for target in rec.verified_targets:
            self._delegation_cb.recover_agent_delegation(
                tenant_id=tenant_id, agent_id=target, caller_id=caller_id, caller_role=caller_role
            )
            self._agent_restrictor.recover_agent(
                tenant_id=tenant_id, agent_id=target, caller_id=caller_id, caller_role=caller_role
            )
            recovered_targets.append(target)
        self._tool_cb.close_circuits_for_tenant(tenant_id=tenant_id, caller_id=caller_id, caller_role=caller_role)

        recovery_latency_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
        final_state = (
            VerifiedContainmentState.OUTCOME_UNKNOWN
            if preserved_unknown
            else VerifiedContainmentState.RECOVERED
        )
        rec.state = final_state
        rec.state_history.append(final_state.value)
        rec.latency_breakdown_ms["recovery_verification_ms"] = recovery_latency_ms
        rec.updated_at_utc = _utc_now().isoformat()

        result = {
            "execution_id": execution_id,
            "tenant_id": tenant_id,
            "state": final_state.value,
            "recovered_targets": recovered_targets,
            "preserved_unknown_targets": preserved_unknown,
            "revoked_credentials_auto_restored": False,
            "interrupted_destructive_actions_replayed": False,
            "manual_credential_reissue_required": bool(contains_revoked_credentials),
            "manual_destructive_reconciliation_required": bool(contains_interrupted_destructive_action),
            "recovery_verification_ms": recovery_latency_ms,
        }
        self._ledger.append(tenant_id=tenant_id, execution_id=execution_id, stage=final_state.value, payload=result)
        return result
