# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Swarm Containment Planner V2, Policy Engine & Circuit Breakers (v1.5.0 Batches 10–14).

Implements:
- Batch 10: DeterministicSwarmPlannerV2 (smallest effective scope, deterministic plan fingerprint).
- Batch 11: ContainmentPolicyEngine (versioned policies, authenticated POLICY_ADMIN, history).
- Batch 12: DelegationCircuitBreaker (freeze, grant suspend, depth limit, concurrency-safe).
- Batch 13: SelectiveAgentRestrictionController (verified ownership, never disables unrelated).
- Batch 14: ProtectedToolCircuitBreaker (scoped restrictions, distinguishes in-flight vs blocked).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import secrets
from threading import RLock
import time
from typing import Any

from .authority_intelligence import BlastRadiusEstimate, TemporalAuthorityGraph, TransitiveAuthorityValidator
from .swarm_contracts import EvidenceConfidenceLevel, EvidenceEligibilityGate, canonical_sha256


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


class ContainmentPolicyError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


ALLOWED_POLICY_ADMIN_ROLES: frozenset[str] = frozenset({"POLICY_ADMIN", "TENANT_ADMIN"})
ALLOWED_CONTAINMENT_EXEC_ROLES: frozenset[str] = frozenset({"CONTAINMENT_OPERATOR", "TENANT_ADMIN"})


# ---------------------------------------------------------------------------
# Batch 10: Deterministic Swarm Containment Planner V2
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SwarmContainmentPlanV2:
    plan_id: str
    plan_version: str
    tenant_id: str
    run_id: str
    policy_id: str
    policy_version: str
    affected_targets: tuple[str, ...]
    excluded_targets: tuple[str, ...]
    planned_actions: tuple[dict[str, Any], ...]
    expected_consequences: tuple[str, ...]
    required_approvals: tuple[str, ...]
    verification_requirements: tuple[str, ...]
    evidence_confidence: EvidenceConfidenceLevel
    evidence_refs: tuple[str, ...]
    advisory_only: bool
    plan_fingerprint_sha256: str
    created_at_utc: str
    expires_at_utc: str
    planning_latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "plan_version": self.plan_version,
            "tenant_id": self.tenant_id,
            "run_id": self.run_id,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "affected_targets": list(self.affected_targets),
            "excluded_targets": list(self.excluded_targets),
            "planned_actions": list(self.planned_actions),
            "expected_consequences": list(self.expected_consequences),
            "required_approvals": list(self.required_approvals),
            "verification_requirements": list(self.verification_requirements),
            "evidence_confidence": self.evidence_confidence.value,
            "evidence_refs": list(self.evidence_refs),
            "advisory_only": self.advisory_only,
            "plan_fingerprint_sha256": self.plan_fingerprint_sha256,
            "created_at_utc": self.created_at_utc,
            "expires_at_utc": self.expires_at_utc,
            "planning_latency_ms": self.planning_latency_ms,
        }


# ---------------------------------------------------------------------------
# Batch 11: Containment Policy Engine
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SwarmContainmentPolicy:
    policy_id: str
    version: str
    tenant_id: str
    trigger_conditions: tuple[str, ...]
    approved_target_types: tuple[str, ...]
    allowed_actions: tuple[str, ...]
    max_affected_targets: int
    max_duration_seconds: int
    approval_required_actions: tuple[str, ...]
    min_evidence_confidence: EvidenceConfidenceLevel
    emergency_exclusions: tuple[str, ...]
    recovery_requirements: tuple[str, ...]
    activated_by: str
    activated_at_utc: str
    policy_hash_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "version": self.version,
            "tenant_id": self.tenant_id,
            "trigger_conditions": list(self.trigger_conditions),
            "approved_target_types": list(self.approved_target_types),
            "allowed_actions": list(self.allowed_actions),
            "max_affected_targets": self.max_affected_targets,
            "max_duration_seconds": self.max_duration_seconds,
            "approval_required_actions": list(self.approval_required_actions),
            "min_evidence_confidence": self.min_evidence_confidence.value,
            "emergency_exclusions": list(self.emergency_exclusions),
            "recovery_requirements": list(self.recovery_requirements),
            "activated_by": self.activated_by,
            "activated_at_utc": self.activated_at_utc,
            "policy_hash_sha256": self.policy_hash_sha256,
        }


class ContainmentPolicyEngine:
    """Versioned swarm containment policy store & validator (Batch 11)."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._active: dict[str, SwarmContainmentPolicy] = {}
        self._history: dict[str, list[SwarmContainmentPolicy]] = {}

    def activate_policy(
        self,
        *,
        tenant_id: str,
        policy_id: str,
        version: str,
        trigger_conditions: tuple[str, ...],
        approved_target_types: tuple[str, ...],
        allowed_actions: tuple[str, ...],
        max_affected_targets: int,
        max_duration_seconds: int,
        approval_required_actions: tuple[str, ...],
        min_evidence_confidence: EvidenceConfidenceLevel,
        emergency_exclusions: tuple[str, ...],
        recovery_requirements: tuple[str, ...],
        caller_id: str,
        caller_role: str,
    ) -> SwarmContainmentPolicy:
        if caller_id.startswith("agent:") or caller_role.upper() not in ALLOWED_POLICY_ADMIN_ROLES:
            raise ContainmentPolicyError(
                "unauthorized_policy_mutation",
                f"Caller '{caller_id}' ({caller_role}) cannot activate or override containment policy.",
            )
        if max_affected_targets < 1 or max_affected_targets > 25:
            raise ContainmentPolicyError("invalid_max_targets", "max_affected_targets must be between 1 and 25.")
        if max_duration_seconds < 30 or max_duration_seconds > 86400:
            raise ContainmentPolicyError("invalid_duration", "max_duration_seconds must be between 30 and 86400.")
        now = _utc_now().isoformat()
        body = {
            "policy_id": policy_id,
            "version": version,
            "tenant_id": tenant_id,
            "trigger_conditions": sorted(trigger_conditions),
            "approved_target_types": sorted(approved_target_types),
            "allowed_actions": sorted(allowed_actions),
            "max_affected_targets": max_affected_targets,
            "max_duration_seconds": max_duration_seconds,
            "approval_required_actions": sorted(approval_required_actions),
            "min_evidence_confidence": min_evidence_confidence.value,
            "emergency_exclusions": sorted(emergency_exclusions),
            "recovery_requirements": sorted(recovery_requirements),
        }
        pol = SwarmContainmentPolicy(
            policy_id=policy_id,
            version=version,
            tenant_id=tenant_id,
            trigger_conditions=tuple(sorted(trigger_conditions)),
            approved_target_types=tuple(sorted(approved_target_types)),
            allowed_actions=tuple(sorted(allowed_actions)),
            max_affected_targets=max_affected_targets,
            max_duration_seconds=max_duration_seconds,
            approval_required_actions=tuple(sorted(approval_required_actions)),
            min_evidence_confidence=min_evidence_confidence,
            emergency_exclusions=tuple(sorted(emergency_exclusions)),
            recovery_requirements=tuple(sorted(recovery_requirements)),
            activated_by=caller_id,
            activated_at_utc=now,
            policy_hash_sha256=canonical_sha256(body),
        )
        with self._lock:
            self._active[tenant_id] = pol
            self._history.setdefault(tenant_id, []).append(pol)
        return pol

    def get_active_policy(self, tenant_id: str) -> SwarmContainmentPolicy | None:
        with self._lock:
            return self._active.get(tenant_id)

    def list_history(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return [p.to_dict() for p in self._history.get(tenant_id, [])]


class DeterministicSwarmPlannerV2:
    """Smallest-effective-scope deterministic swarm containment planner (Batch 10)."""

    def __init__(self, policy_engine: ContainmentPolicyEngine) -> None:
        self._policies = policy_engine

    def build_plan(
        self,
        *,
        tenant_id: str,
        run_id: str,
        candidate_agents: list[str],
        unrelated_control_agents: list[str],
        registered_owned_agents: set[str],
        confirmed_workload_ids: dict[str, str],
        blast_radius: BlastRadiusEstimate,
        evidence_confidence: EvidenceConfidenceLevel,
        evidence_refs: list[str],
        available_adapters: list[str],
        requested_ttl_seconds: int = 300,
        triggered_by_risk_score_only: bool = False,
    ) -> SwarmContainmentPlanV2:
        t0 = time.perf_counter_ns()
        pol = self._policies.get_active_policy(tenant_id)
        if pol is None:
            raise ContainmentPolicyError("missing_containment_policy", f"No active containment policy for tenant '{tenant_id}'.")

        exclusions = set(pol.emergency_exclusions) | set(unrelated_control_agents)
        affected: list[str] = []
        excluded: list[str] = sorted(exclusions)
        actions: list[dict[str, Any]] = []
        approvals: set[str] = set()
        verifications: set[str] = set()

        for agent_id in sorted(set(candidate_agents)):
            if agent_id in exclusions:
                continue
            if len(affected) >= pol.max_affected_targets:
                excluded.append(agent_id)
                continue
            owned = agent_id in registered_owned_agents
            elig = EvidenceEligibilityGate.evaluate(
                evidence_confidence=evidence_confidence,
                verified_authority_present=bool(evidence_refs),
                trusted_target_ownership=owned,
                is_destructive_or_irreversible=False,
                human_approval_verified=True,
                triggered_by_risk_score_only=triggered_by_risk_score_only,
            )
            if not owned:
                excluded.append(agent_id)
                actions.append(
                    {
                        "target": agent_id,
                        "action": "ADVISORY_ALERT_UNOWNED_TARGET",
                        "adapter": "advisory_only",
                        "executable": False,
                    }
                )
                continue

            affected.append(agent_id)
            if "FREEZE_DELEGATION" in pol.allowed_actions:
                actions.append(
                    {
                        "target": agent_id,
                        "action": "FREEZE_DELEGATION",
                        "adapter": "delegation_circuit_breaker",
                        "executable": elig.eligible_for_execution,
                    }
                )
                verifications.add(f"verify_delegation_frozen:{agent_id}")
            if "RESTRICT_TOOL" in pol.allowed_actions and blast_radius.reachable_tools:
                actions.append(
                    {
                        "target": agent_id,
                        "action": "RESTRICT_TOOL",
                        "tools": list(blast_radius.reachable_tools),
                        "adapter": "tool_circuit_breaker",
                        "executable": elig.eligible_for_execution,
                    }
                )
                verifications.add(f"verify_tool_blocked:{agent_id}")
            if agent_id in confirmed_workload_ids and "QUARANTINE_WORKLOAD" in pol.allowed_actions and "disposable_container_isolation" in available_adapters:
                actions.append(
                    {
                        "target": agent_id,
                        "workload_id": confirmed_workload_ids[agent_id],
                        "action": "QUARANTINE_WORKLOAD",
                        "adapter": "disposable_container_isolation",
                        "executable": elig.eligible_for_execution,
                    }
                )
                verifications.add(f"verify_container_paused:{confirmed_workload_ids[agent_id]}")
            for act in actions:
                if act.get("target") == agent_id and act["action"] in pol.approval_required_actions:
                    approvals.add(f"HUMAN_APPROVAL:{act['action']}:{agent_id}")

        advisory_only = (
            evidence_confidence != EvidenceConfidenceLevel.VERIFIED
            or triggered_by_risk_score_only
            or not any(a.get("executable") for a in actions)
        )
        ttl = min(max(30, int(requested_ttl_seconds)), pol.max_duration_seconds)
        now = _utc_now()
        fingerprint_payload = {
            "tenant_id": tenant_id,
            "run_id": run_id,
            "policy_id": pol.policy_id,
            "policy_version": pol.version,
            "affected_targets": sorted(affected),
            "planned_actions": actions,
            "evidence_refs": sorted(set(evidence_refs)),
        }
        latency_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
        return SwarmContainmentPlanV2(
            plan_id=_new_id("swp2"),
            plan_version="1.5.0",
            tenant_id=tenant_id,
            run_id=run_id,
            policy_id=pol.policy_id,
            policy_version=pol.version,
            affected_targets=tuple(sorted(affected)),
            excluded_targets=tuple(sorted(set(excluded))),
            planned_actions=tuple(actions),
            expected_consequences=(
                f"Smallest-scope containment targeting {len(affected)} registered agent(s); "
                f"{len(set(excluded))} excluded/control agent(s) preserved.",
            ),
            required_approvals=tuple(sorted(approvals)),
            verification_requirements=tuple(sorted(verifications)),
            evidence_confidence=evidence_confidence,
            evidence_refs=tuple(sorted(set(evidence_refs))),
            advisory_only=advisory_only,
            plan_fingerprint_sha256=canonical_sha256(fingerprint_payload),
            created_at_utc=now.isoformat(),
            expires_at_utc=(now + timedelta(seconds=ttl)).isoformat(),
            planning_latency_ms=latency_ms,
        )


# ---------------------------------------------------------------------------
# Batch 12: Delegation Circuit Breaker
# ---------------------------------------------------------------------------

@dataclass
class DelegationRestriction:
    restriction_id: str
    tenant_id: str
    agent_id: str
    freeze_new_delegation: bool
    suspended_grants: set[str] = field(default_factory=set)
    max_allowed_depth: int | None = None
    expires_at_utc: datetime | None = None
    active: bool = True
    created_by: str = ""


class DelegationCircuitBreaker:
    """Concurrency-safe delegation circuit breaker for registered synthetic agents (Batch 12)."""

    def __init__(self, authority_validator: TransitiveAuthorityValidator | None = None) -> None:
        self._lock = RLock()
        self._validator = authority_validator
        self._restrictions: dict[tuple[str, str], DelegationRestriction] = {}

    def freeze_agent_delegation(
        self,
        *,
        tenant_id: str,
        agent_id: str,
        caller_id: str,
        caller_role: str,
        suspend_grant_ids: list[str] | None = None,
        max_allowed_depth: int | None = 0,
        ttl_seconds: int = 300,
    ) -> DelegationRestriction:
        if caller_id.startswith("agent:") or caller_role.upper() not in ALLOWED_CONTAINMENT_EXEC_ROLES:
            raise ContainmentPolicyError("unauthorized_delegation_freeze", "Caller cannot freeze delegation.")
        with self._lock:
            rec = DelegationRestriction(
                restriction_id=_new_id("delcb"),
                tenant_id=tenant_id,
                agent_id=agent_id,
                freeze_new_delegation=True,
                suspended_grants=set(suspend_grant_ids or []),
                max_allowed_depth=max_allowed_depth,
                expires_at_utc=_utc_now() + timedelta(seconds=max(5, int(ttl_seconds))),
                active=True,
                created_by=caller_id,
            )
            self._restrictions[(tenant_id, agent_id)] = rec
            return rec

    def check_delegation_allowed(
        self,
        *,
        tenant_id: str,
        parent_agent_id: str,
        grant_id: str,
        requested_depth: int,
        parent_capabilities: set[str],
        child_capabilities: set[str],
        at_utc: datetime | None = None,
    ) -> tuple[bool, str]:
        now = at_utc or _utc_now()
        if not child_capabilities.issubset(parent_capabilities):
            return False, "DELEGATION_SCOPE_EXPANSION_BLOCKED"
        with self._lock:
            rec = self._restrictions.get((tenant_id, parent_agent_id))
            if rec and rec.active:
                if rec.expires_at_utc and now >= rec.expires_at_utc:
                    rec.active = False
                else:
                    if rec.freeze_new_delegation:
                        return False, "DELEGATION_FROZEN_BY_CIRCUIT_BREAKER"
                    if grant_id in rec.suspended_grants:
                        return False, "GRANT_SUSPENDED_BY_CIRCUIT_BREAKER"
                    if rec.max_allowed_depth is not None and requested_depth > rec.max_allowed_depth:
                        return False, "DELEGATION_DEPTH_RESTRICTED"
        return True, "DELEGATION_ALLOWED"

    def recover_agent_delegation(
        self, *, tenant_id: str, agent_id: str, caller_id: str, caller_role: str
    ) -> bool:
        if caller_id.startswith("agent:") or caller_role.upper() not in ALLOWED_CONTAINMENT_EXEC_ROLES:
            raise ContainmentPolicyError("unauthorized_delegation_recovery", "Caller cannot recover delegation.")
        with self._lock:
            rec = self._restrictions.get((tenant_id, agent_id))
            if rec is None:
                return False
            rec.active = False
            rec.freeze_new_delegation = False
            rec.suspended_grants.clear()
            return True


# ---------------------------------------------------------------------------
# Batch 13: Selective Agent Restriction Controller
# ---------------------------------------------------------------------------

@dataclass
class AgentRestrictionRecord:
    tenant_id: str
    agent_id: str
    deny_new_protected_actions: bool = False
    restricted_tools: set[str] = field(default_factory=set)
    restricted_resources: set[str] = field(default_factory=set)
    task_admission_suspended: bool = False
    quarantined_until_utc: datetime | None = None
    active: bool = True


class SelectiveAgentRestrictionController:
    """Selective cooperative restriction controller preserving unrelated agents (Batch 13)."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._registered_agents: dict[str, set[str]] = {}
        self._restrictions: dict[tuple[str, str], AgentRestrictionRecord] = {}

    def register_owned_agent(self, *, tenant_id: str, agent_id: str) -> None:
        with self._lock:
            self._registered_agents.setdefault(tenant_id, set()).add(agent_id)

    def restrict_agent(
        self,
        *,
        tenant_id: str,
        agent_id: str,
        caller_id: str,
        caller_role: str,
        deny_new_protected_actions: bool = True,
        restricted_tools: list[str] | None = None,
        restricted_resources: list[str] | None = None,
        suspend_task_admission: bool = True,
        ttl_seconds: int = 300,
    ) -> AgentRestrictionRecord:
        if caller_id.startswith("agent:") or caller_role.upper() not in ALLOWED_CONTAINMENT_EXEC_ROLES:
            raise ContainmentPolicyError("unauthorized_agent_restriction", "Unauthorized selective restriction.")
        with self._lock:
            if agent_id not in self._registered_agents.get(tenant_id, set()):
                raise ContainmentPolicyError("unowned_agent_target", f"Agent '{agent_id}' is not registered for tenant '{tenant_id}'.")
            rec = AgentRestrictionRecord(
                tenant_id=tenant_id,
                agent_id=agent_id,
                deny_new_protected_actions=deny_new_protected_actions,
                restricted_tools=set(restricted_tools or []),
                restricted_resources=set(restricted_resources or []),
                task_admission_suspended=suspend_task_admission,
                quarantined_until_utc=_utc_now() + timedelta(seconds=max(5, int(ttl_seconds))),
                active=True,
            )
            self._restrictions[(tenant_id, agent_id)] = rec
            return rec

    def check_action_allowed(
        self, *, tenant_id: str, agent_id: str, tool_id: str, resource_id: str
    ) -> tuple[bool, str]:
        now = _utc_now()
        with self._lock:
            rec = self._restrictions.get((tenant_id, agent_id))
            if not rec or not rec.active:
                return True, "AGENT_UNRESTRICTED"
            if rec.quarantined_until_utc and now >= rec.quarantined_until_utc:
                rec.active = False
                return True, "AGENT_RESTRICTION_EXPIRED"
            if rec.deny_new_protected_actions:
                return False, "AGENT_PROTECTED_ACTIONS_DENIED"
            if tool_id in rec.restricted_tools:
                return False, "AGENT_TOOL_RESTRICTED"
            if resource_id in rec.restricted_resources:
                return False, "AGENT_RESOURCE_RESTRICTED"
            return True, "AGENT_ACTION_ALLOWED"

    def recover_agent(self, *, tenant_id: str, agent_id: str, caller_id: str, caller_role: str) -> bool:
        if caller_id.startswith("agent:") or caller_role.upper() not in ALLOWED_CONTAINMENT_EXEC_ROLES:
            raise ContainmentPolicyError("unauthorized_agent_recovery", "Unauthorized agent recovery.")
        with self._lock:
            rec = self._restrictions.get((tenant_id, agent_id))
            if not rec:
                return False
            rec.active = False
            rec.deny_new_protected_actions = False
            rec.task_admission_suspended = False
            return True


# ---------------------------------------------------------------------------
# Batch 14: Protected Tool Circuit Breaker
# ---------------------------------------------------------------------------

@dataclass
class ToolCircuitRule:
    rule_id: str
    tenant_id: str
    tool_id: str
    agent_id: str | None
    session_id: str | None
    resource_id: str | None
    expires_at_utc: datetime
    active: bool = True
    acknowledged_gateways: list[str] = field(default_factory=list)


class ProtectedToolCircuitBreaker:
    """Scoped tool circuit breaker distinguishing blocked calls from in-flight executions (Batch 14)."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._rules: list[ToolCircuitRule] = []
        self._in_flight: set[str] = set()

    def mark_in_flight(self, execution_id: str) -> None:
        with self._lock:
            self._in_flight.add(execution_id)

    def clear_in_flight(self, execution_id: str) -> None:
        with self._lock:
            self._in_flight.discard(execution_id)

    def open_circuit(
        self,
        *,
        tenant_id: str,
        tool_id: str,
        caller_id: str,
        caller_role: str,
        gateway_ids: list[str],
        agent_id: str | None = None,
        session_id: str | None = None,
        resource_id: str | None = None,
        ttl_seconds: int = 300,
    ) -> ToolCircuitRule:
        if caller_id.startswith("agent:") or caller_role.upper() not in ALLOWED_CONTAINMENT_EXEC_ROLES:
            raise ContainmentPolicyError("unauthorized_tool_circuit_breaker", "Caller cannot open tool circuit breaker.")
        rule = ToolCircuitRule(
            rule_id=_new_id("toolcb"),
            tenant_id=tenant_id,
            tool_id=tool_id,
            agent_id=agent_id,
            session_id=session_id,
            resource_id=resource_id,
            expires_at_utc=_utc_now() + timedelta(seconds=max(5, int(ttl_seconds))),
            active=True,
            acknowledged_gateways=sorted(gateway_ids),
        )
        with self._lock:
            self._rules.append(rule)
        return rule

    def evaluate_invocation(
        self,
        *,
        tenant_id: str,
        tool_id: str,
        agent_id: str,
        session_id: str,
        resource_id: str,
        execution_id: str = "",
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._lock:
            if execution_id and execution_id in self._in_flight:
                return {
                    "allowed": True,
                    "status": "ALREADY_EXECUTING_IN_FLIGHT",
                    "retroactive_prevention_claimed": False,
                }
            for rule in self._rules:
                if not rule.active:
                    continue
                if now >= rule.expires_at_utc:
                    rule.active = False
                    continue
                if rule.tenant_id != tenant_id or rule.tool_id != tool_id:
                    continue
                if rule.agent_id and rule.agent_id != agent_id:
                    continue
                if rule.session_id and rule.session_id != session_id:
                    continue
                if rule.resource_id and rule.resource_id != resource_id:
                    continue
                return {
                    "allowed": False,
                    "status": "BLOCKED_BEFORE_EXECUTION",
                    "rule_id": rule.rule_id,
                    "retroactive_prevention_claimed": False,
                }
        return {"allowed": True, "status": "ALLOWED", "retroactive_prevention_claimed": False}

    def close_circuits_for_tenant(self, *, tenant_id: str, caller_id: str, caller_role: str) -> int:
        if caller_id.startswith("agent:") or caller_role.upper() not in ALLOWED_CONTAINMENT_EXEC_ROLES:
            raise ContainmentPolicyError("unauthorized_tool_recovery", "Caller cannot close tool circuit breakers.")
        closed = 0
        with self._lock:
            for rule in self._rules:
                if rule.tenant_id == tenant_id and rule.active:
                    rule.active = False
                    closed += 1
        return closed
