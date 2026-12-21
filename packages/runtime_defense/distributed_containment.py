# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Distributed Containment Coordinator, Swarm Containment Planner & Emergency Recovery (Batches 18–20).

Safety boundaries:
- Never classifies an unreachable gateway or unintegrated external agent as CONFIRMED contained.
- Keeps swarm risk scores and provisional evidence strictly ADVISORY; execution requires explicit
  administrative authorization.
- Emergency disable immediately rolls back all registered gateways to OBSERVE without deleting
  any forensic evidence or automatically reversing irreversible identity provider operations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import json
import secrets
from threading import RLock
from typing import Any, Callable


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class DistributedContainmentStatus(str, Enum):
    REQUESTED = "REQUESTED"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    CONFIRMED = "CONFIRMED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    ADVISORY_ONLY = "ADVISORY_ONLY"
    ROLLED_BACK = "ROLLED_BACK"
    EXPIRED = "EXPIRED"


ALLOWED_CONTAINMENT_ROLES: frozenset[str] = frozenset(
    {"CONTAINMENT_OPERATOR", "TENANT_ADMIN", "RESTRICTED_PLATFORM_ADMIN"}
)


class DistributedContainmentError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class RegisteredGatewayNode:
    gateway_id: str
    tenant_id: str
    reachable: bool = True
    operating_mode: str = "OBSERVE"
    contained_agents: set[str] = field(default_factory=set)
    delivered_intents: set[str] = field(default_factory=set)
    fail_rollback: bool = False


@dataclass
class DistributedContainmentIntent:
    intent_id: str
    idempotency_key: str
    tenant_id: str
    scope_type: str
    target_agent_ids: list[str]
    requested_by: str
    requested_role: str
    status: DistributedContainmentStatus
    confirmed_gateways: list[str]
    unreachable_gateways: list[str]
    advisory_unintegrated_targets: list[str]
    evidence_hash_sha256: str
    created_at_utc: datetime
    updated_at_utc: datetime
    expires_at_utc: datetime | None
    rollback_status: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "intent_id": self.intent_id,
            "idempotency_key": self.idempotency_key,
            "tenant_id": self.tenant_id,
            "scope_type": self.scope_type,
            "target_agent_ids": list(self.target_agent_ids),
            "requested_by": self.requested_by,
            "requested_role": self.requested_role,
            "status": self.status.value,
            "confirmed_gateways": list(self.confirmed_gateways),
            "unreachable_gateways": list(self.unreachable_gateways),
            "advisory_unintegrated_targets": list(self.advisory_unintegrated_targets),
            "evidence_hash_sha256": self.evidence_hash_sha256,
            "created_at_utc": self.created_at_utc.isoformat(),
            "updated_at_utc": self.updated_at_utc.isoformat(),
            "expires_at_utc": self.expires_at_utc.isoformat() if self.expires_at_utc else None,
            "rollback_status": self.rollback_status,
        }


class DistributedContainmentCoordinator:
    """Multi-gateway & disposable-worker containment coordinator (Batch 18)."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._gateways: dict[str, RegisteredGatewayNode] = {}
        self._integrated_agents_by_tenant: dict[str, set[str]] = {}
        self._intents: dict[str, DistributedContainmentIntent] = {}
        self._idempotency_index: dict[tuple[str, str], str] = {}

    def register_gateway(
        self, *, gateway_id: str, tenant_id: str, integrated_agents: list[str], operating_mode: str = "OBSERVE"
    ) -> RegisteredGatewayNode:
        with self._lock:
            node = RegisteredGatewayNode(
                gateway_id=gateway_id, tenant_id=tenant_id, operating_mode=operating_mode
            )
            self._gateways[gateway_id] = node
            self._integrated_agents_by_tenant.setdefault(tenant_id, set()).update(integrated_agents)
            return node

    def set_gateway_reachability(self, gateway_id: str, reachable: bool) -> None:
        with self._lock:
            self._gateways[gateway_id].reachable = bool(reachable)

    def dispatch_containment(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        scope_type: str,
        target_agent_ids: list[str],
        requested_by: str,
        requested_role: str,
        ttl_seconds: int | None = 300,
    ) -> DistributedContainmentIntent:
        if requested_by.startswith("agent:") or requested_role.upper() not in ALLOWED_CONTAINMENT_ROLES:
            raise DistributedContainmentError(
                "unauthorized_distributed_containment",
                f"Caller '{requested_by}' ({requested_role}) cannot execute distributed containment.",
            )
        with self._lock:
            existing_id = self._idempotency_index.get((tenant_id, idempotency_key))
            if existing_id is not None:
                return self._intents[existing_id]

            tenant_gateways = [g for g in self._gateways.values() if g.tenant_id == tenant_id]
            integrated = self._integrated_agents_by_tenant.get(tenant_id, set())
            advisory = sorted(a for a in target_agent_ids if a not in integrated)
            enforce_targets = sorted(a for a in target_agent_ids if a in integrated)

            confirmed_gws: list[str] = []
            unreachable_gws: list[str] = []
            intent_id = _new_id("dcint")

            if enforce_targets:
                for gw in tenant_gateways:
                    if gw.reachable:
                        gw.contained_agents.update(enforce_targets)
                        gw.delivered_intents.add(intent_id)
                        confirmed_gws.append(gw.gateway_id)
                    else:
                        unreachable_gws.append(gw.gateway_id)

            if not enforce_targets:
                status = DistributedContainmentStatus.ADVISORY_ONLY
            elif confirmed_gws and not unreachable_gws and not advisory:
                status = DistributedContainmentStatus.CONFIRMED
            elif confirmed_gws:
                status = DistributedContainmentStatus.PARTIAL
            else:
                status = DistributedContainmentStatus.FAILED

            now = _utc_now()
            rec = DistributedContainmentIntent(
                intent_id=intent_id,
                idempotency_key=idempotency_key,
                tenant_id=tenant_id,
                scope_type=scope_type,
                target_agent_ids=sorted(target_agent_ids),
                requested_by=requested_by,
                requested_role=requested_role.upper(),
                status=status,
                confirmed_gateways=confirmed_gws,
                unreachable_gateways=unreachable_gws,
                advisory_unintegrated_targets=advisory,
                evidence_hash_sha256=_sha256_hex(
                    json.dumps(
                        {"id": intent_id, "t": tenant_id, "s": status.value, "c": confirmed_gws, "u": unreachable_gws},
                        sort_keys=True,
                    )
                ),
                created_at_utc=now,
                updated_at_utc=now,
                expires_at_utc=(now + timedelta(seconds=ttl_seconds)) if ttl_seconds else None,
            )
            self._intents[intent_id] = rec
            self._idempotency_index[(tenant_id, idempotency_key)] = intent_id
            return rec

    def reconcile_intent(self, *, tenant_id: str, intent_id: str) -> DistributedContainmentIntent:
        with self._lock:
            rec = self._intents.get(intent_id)
            if rec is None or rec.tenant_id != tenant_id:
                raise DistributedContainmentError("intent_not_found", "Containment intent not found for tenant.")
            now = _utc_now()
            if rec.expires_at_utc and now >= rec.expires_at_utc:
                for gw in self._gateways.values():
                    if gw.tenant_id == tenant_id and gw.reachable:
                        gw.contained_agents.difference_update(rec.target_agent_ids)
                rec.status = DistributedContainmentStatus.EXPIRED
                rec.updated_at_utc = now
                return rec

            integrated = self._integrated_agents_by_tenant.get(tenant_id, set())
            enforce_targets = [a for a in rec.target_agent_ids if a in integrated]
            for gw_id in list(rec.unreachable_gateways):
                gw = self._gateways.get(gw_id)
                if gw and gw.reachable:
                    gw.contained_agents.update(enforce_targets)
                    gw.delivered_intents.add(rec.intent_id)
                    rec.unreachable_gateways.remove(gw_id)
                    if gw_id not in rec.confirmed_gateways:
                        rec.confirmed_gateways.append(gw_id)
            if enforce_targets and not rec.unreachable_gateways and not rec.advisory_unintegrated_targets:
                rec.status = DistributedContainmentStatus.CONFIRMED
            rec.updated_at_utc = now
            return rec

    def rollback_intent(
        self, *, tenant_id: str, intent_id: str, requested_by: str, requested_role: str
    ) -> DistributedContainmentIntent:
        if requested_by.startswith("agent:") or requested_role.upper() not in ALLOWED_CONTAINMENT_ROLES:
            raise DistributedContainmentError("unauthorized_rollback", "Unauthorized containment rollback.")
        with self._lock:
            rec = self._intents.get(intent_id)
            if rec is None or rec.tenant_id != tenant_id:
                raise DistributedContainmentError("intent_not_found", "Containment intent not found for tenant.")
            failed_gws: list[str] = []
            for gw in self._gateways.values():
                if gw.tenant_id == tenant_id:
                    if not gw.reachable or gw.fail_rollback:
                        failed_gws.append(gw.gateway_id)
                    else:
                        gw.contained_agents.difference_update(rec.target_agent_ids)
            rec.updated_at_utc = _utc_now()
            if failed_gws:
                rec.rollback_status = f"PARTIAL_ROLLBACK_FAILED_ON:{','.join(sorted(failed_gws))}"
                rec.status = DistributedContainmentStatus.PARTIAL
            else:
                rec.rollback_status = "CONFIRMED_ROLLED_BACK"
                rec.status = DistributedContainmentStatus.ROLLED_BACK
            return rec

    def list_intents(self, *, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return [r.to_dict() for r in self._intents.values() if r.tenant_id == tenant_id]


@dataclass(frozen=True)
class SwarmContainmentPlan:
    plan_id: str
    tenant_id: str
    run_id: str
    advisory_only: bool
    requires_explicit_admin_authorization: bool
    recommended_steps: list[dict[str, Any]]
    estimated_blast_radius: str
    provisional_evidence_disclosure: str
    evidence_hash_sha256: str
    created_at_utc: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "tenant_id": self.tenant_id,
            "run_id": self.run_id,
            "advisory_only": self.advisory_only,
            "requires_explicit_admin_authorization": self.requires_explicit_admin_authorization,
            "recommended_steps": list(self.recommended_steps),
            "estimated_blast_radius": self.estimated_blast_radius,
            "provisional_evidence_disclosure": self.provisional_evidence_disclosure,
            "evidence_hash_sha256": self.evidence_hash_sha256,
            "created_at_utc": self.created_at_utc.isoformat(),
        }


class DeterministicSwarmContainmentPlanner:
    """Deterministic advisory swarm containment planner (Batch 19).

    Never executes autonomous production swarm blocking; keeps swarm scores and provisional
    evidence strictly advisory until explicit administrative authorization.
    """

    def build_plan(
        self,
        *,
        tenant_id: str,
        run_id: str,
        delegation_lineage: list[str],
        registered_gateway_agents: set[str],
        confirmed_workload_ids: dict[str, str],
        resource_sensitivity: str,
        evidence_confidence: str,
        available_adapters: list[str],
    ) -> SwarmContainmentPlan:
        steps: list[dict[str, Any]] = []
        for agent_id in delegation_lineage:
            if agent_id in registered_gateway_agents:
                steps.append(
                    {
                        "agent_id": agent_id,
                        "action": "FREEZE_DELEGATION_AND_RESTRICT_MUTATIONS",
                        "adapter": "distributed_gateway_coordinator",
                        "execution_posture": "REQUIRES_ADMIN_APPROVAL",
                    }
                )
            else:
                steps.append(
                    {
                        "agent_id": agent_id,
                        "action": "RECORD_ADVISORY_ALERT_ONLY",
                        "adapter": "none_unintegrated",
                        "execution_posture": "ADVISORY_ONLY_NOT_CONTAINABLE",
                    }
                )
            if agent_id in confirmed_workload_ids and "disposable_container_isolation" in available_adapters:
                steps.append(
                    {
                        "agent_id": agent_id,
                        "workload_id": confirmed_workload_ids[agent_id],
                        "action": "PAUSE_MANAGED_DISPOSABLE_WORKLOAD",
                        "adapter": "disposable_container_isolation",
                        "execution_posture": "REQUIRES_ADMIN_APPROVAL",
                    }
                )

        blast = (
            "HIGH_MULTI_AGENT_DELEGATION_CHAIN"
            if len(delegation_lineage) >= 3 or resource_sensitivity.upper() == "CRITICAL"
            else "BOUNDED_SINGLE_OR_PAIR"
        )
        plan_id = _new_id("swplan")
        now = _utc_now()
        return SwarmContainmentPlan(
            plan_id=plan_id,
            tenant_id=tenant_id,
            run_id=run_id,
            advisory_only=True,
            requires_explicit_admin_authorization=True,
            recommended_steps=steps,
            estimated_blast_radius=blast,
            provisional_evidence_disclosure=(
                f"Evidence confidence={evidence_confidence}. Swarm risk assessments and provisional "
                "evidence remain strictly advisory; autonomous production swarm blocking is disabled."
            ),
            evidence_hash_sha256=_sha256_hex(json.dumps({"plan_id": plan_id, "steps": steps}, sort_keys=True)),
            created_at_utc=now,
        )


class EmergencySafetyController:
    """Emergency enforcement disable & rollback-to-OBSERVE controller (Batch 20)."""

    def __init__(self, coordinator: DistributedContainmentCoordinator) -> None:
        self._coordinator = coordinator
        self._lock = RLock()
        self._emergency_disabled: bool = False
        self._audit_log: list[dict[str, Any]] = []

    @property
    def is_emergency_disabled(self) -> bool:
        with self._lock:
            return self._emergency_disabled

    def trigger_emergency_disable(
        self,
        *,
        tenant_id: str,
        requested_by: str,
        requested_role: str,
        reason: str,
    ) -> dict[str, Any]:
        if requested_by.startswith("agent:") or requested_role.upper() not in ALLOWED_CONTAINMENT_ROLES:
            raise DistributedContainmentError(
                "unauthorized_emergency_override",
                f"Caller '{requested_by}' ({requested_role}) is not authorized for emergency disable.",
            )
        rolled_back: list[str] = []
        failed: list[str] = []
        with self._coordinator._lock:
            for gw in self._coordinator._gateways.values():
                if tenant_id == "*" or gw.tenant_id == tenant_id:
                    if not gw.reachable or gw.fail_rollback:
                        failed.append(gw.gateway_id)
                    else:
                        gw.operating_mode = "OBSERVE"
                        gw.contained_agents.clear()
                        rolled_back.append(gw.gateway_id)
        now = _utc_now()
        record = {
            "event_id": _new_id("emg"),
            "tenant_id": tenant_id,
            "action": "EMERGENCY_DISABLE_TO_OBSERVE",
            "requested_by": requested_by,
            "requested_role": requested_role.upper(),
            "reason": reason,
            "gateways_rolled_back_to_observe": sorted(rolled_back),
            "gateways_failed_rollback": sorted(failed),
            "forensic_records_preserved": True,
            "irreversible_idp_ops_auto_reversed": False,
            "status": "CONFIRMED_OBSERVE_ROLLBACK" if not failed else "PARTIAL_ROLLBACK_FAILURE_REPORTED",
            "recorded_at_utc": now.isoformat(),
        }
        with self._lock:
            self._emergency_disabled = True
            self._audit_log.append(record)
        return record

    def list_audit_records(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._audit_log)
