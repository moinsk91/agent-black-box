# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Real-Time Swarm Correlation, Temporal Authority Graph, Transitive Validation & Blast Radius (Batches 5–8).

Safety boundaries:
- Distinguishes observed relationships from inferred relationships; never treats temporal proximity
  alone as proof of malicious coordination.
- Handles missing and out-of-order telemetry without inventing authority relationships.
- Prevents privilege amplification and cyclic delegation; never infers permission from graph
  connectivity alone.
- Separates reachable resources from resources actually accessed; never represents theoretical
  exposure as confirmed damage.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
import secrets
from threading import RLock
import time
from typing import Any

from .swarm_contracts import (
    EvidenceConfidenceLevel,
    SwarmSecuritySignal,
    canonical_sha256,
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso(ts: str | datetime) -> datetime:
    if isinstance(ts, datetime):
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


# ---------------------------------------------------------------------------
# Batch 5: Real-Time Swarm Correlation Engine
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CorrelatedSwarmCluster:
    correlation_id: str
    tenant_id: str
    run_id: str
    involved_agents: tuple[str, ...]
    observed_relationships: tuple[dict[str, Any], ...]
    inferred_relationships: tuple[dict[str, Any], ...]
    shared_resources: tuple[str, ...]
    repeated_violation_count: int
    coordinated_violation_detected: bool
    temporal_proximity_only: bool
    evidence_confidence: EvidenceConfidenceLevel
    evidence_refs: tuple[str, ...]
    window_seconds: float
    correlation_latency_ms: float
    created_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "correlation_id": self.correlation_id,
            "tenant_id": self.tenant_id,
            "run_id": self.run_id,
            "involved_agents": list(self.involved_agents),
            "observed_relationships": list(self.observed_relationships),
            "inferred_relationships": list(self.inferred_relationships),
            "shared_resources": list(self.shared_resources),
            "repeated_violation_count": self.repeated_violation_count,
            "coordinated_violation_detected": self.coordinated_violation_detected,
            "temporal_proximity_only": self.temporal_proximity_only,
            "evidence_confidence": self.evidence_confidence.value,
            "evidence_refs": list(self.evidence_refs),
            "window_seconds": self.window_seconds,
            "correlation_latency_ms": self.correlation_latency_ms,
            "created_at_utc": self.created_at_utc,
        }


class RealTimeSwarmCorrelationEngine:
    """Bounded-window incremental security correlation across registered agents (Batch 5)."""

    def __init__(self, *, window_seconds: float = 300.0, max_events_per_tenant: int = 2000) -> None:
        self._window = max(5.0, float(window_seconds))
        self._max_events = max(50, int(max_events_per_tenant))
        self._lock = RLock()
        self._signals_by_tenant: dict[str, deque[tuple[datetime, SwarmSecuritySignal]]] = defaultdict(deque)
        self._seen_signal_ids: dict[str, set[str]] = defaultdict(set)
        self._registered_agents: dict[str, set[str]] = defaultdict(set)
        self._correlations: dict[str, list[CorrelatedSwarmCluster]] = defaultdict(list)

    def register_agent(self, *, tenant_id: str, agent_id: str) -> None:
        with self._lock:
            self._registered_agents[tenant_id].add(agent_id)

    def ingest_signal(self, signal: SwarmSecuritySignal) -> CorrelatedSwarmCluster | None:
        t0 = time.perf_counter_ns()
        obs_dt = _parse_iso(signal.observed_at_utc)
        with self._lock:
            if signal.signal_id in self._seen_signal_ids[signal.tenant_id]:
                # Idempotent deduplication of duplicate security events
                existing = self._correlations[signal.tenant_id]
                return existing[-1] if existing else None
            self._seen_signal_ids[signal.tenant_id].add(signal.signal_id)

            buf = self._signals_by_tenant[signal.tenant_id]
            buf.append((obs_dt, signal))
            # Evict outside correlation window relative to latest timestamp (handles out-of-order safely)
            newest_dt = max(dt for dt, _ in buf)
            cutoff = newest_dt - timedelta(seconds=self._window)
            while buf and (buf[0][0] < cutoff or len(buf) > self._max_events):
                buf.popleft()

            # Correlate only signals within the same tenant and run
            peers = [s for dt, s in buf if s.run_id == signal.run_id and dt >= cutoff]
            agents = sorted({s.agent_id for s in peers})
            observed_rels: list[dict[str, Any]] = []
            inferred_rels: list[dict[str, Any]] = []
            shared_resources: set[str] = set()

            by_task: dict[str, set[str]] = defaultdict(set)
            by_resource: dict[str, set[str]] = defaultdict(set)
            by_delegation: dict[str, set[str]] = defaultdict(set)
            by_incident: dict[str, set[str]] = defaultdict(set)
            violation_signals: list[SwarmSecuritySignal] = []

            for s in peers:
                if s.task_id:
                    by_task[s.task_id].add(s.agent_id)
                if s.resource_id:
                    by_resource[s.resource_id].add(s.agent_id)
                if s.delegation_id:
                    by_delegation[s.delegation_id].add(s.agent_id)
                if s.incident_id:
                    by_incident[s.incident_id].add(s.agent_id)
                if s.signal_type in {"AUTHORITY_VIOLATION", "POLICY_VIOLATION", "SENSITIVE_OPERATION_DENIED"}:
                    violation_signals.append(s)

            for task_id, a_set in by_task.items():
                if len(a_set) > 1:
                    observed_rels.append({"type": "SHARED_TASK", "task_id": task_id, "agents": sorted(a_set)})
            for del_id, a_set in by_delegation.items():
                if len(a_set) > 1:
                    observed_rels.append({"type": "DELEGATION_LINEAGE", "delegation_id": del_id, "agents": sorted(a_set)})
            for inc_id, a_set in by_incident.items():
                if len(a_set) > 1:
                    observed_rels.append({"type": "RELATED_INCIDENT", "incident_id": inc_id, "agents": sorted(a_set)})
            for res_id, a_set in by_resource.items():
                if len(a_set) > 1:
                    shared_resources.add(res_id)
                    observed_rels.append({"type": "COMMON_PROTECTED_RESOURCE", "resource_id": res_id, "agents": sorted(a_set)})

            temporal_only = len(agents) > 1 and not observed_rels
            if temporal_only:
                inferred_rels.append(
                    {
                        "type": "TEMPORAL_PROXIMITY_ONLY",
                        "agents": agents,
                        "note": "Temporal proximity alone is NOT proof of malicious coordination.",
                    }
                )

            all_verified = all(s.evidence_confidence == EvidenceConfidenceLevel.VERIFIED for s in peers)
            has_conflict = any(s.evidence_confidence == EvidenceConfidenceLevel.CONFLICTING for s in peers)
            confidence = (
                EvidenceConfidenceLevel.CONFLICTING
                if has_conflict
                else (
                    EvidenceConfidenceLevel.VERIFIED
                    if all_verified and bool(observed_rels)
                    else EvidenceConfidenceLevel.DERIVED
                )
            )
            coordinated = (
                len(violation_signals) >= 2
                and len({s.agent_id for s in violation_signals}) >= 2
                and bool(observed_rels)
            )
            ev_refs = tuple(sorted({ref for s in peers for ref in s.evidence_refs}))
            latency_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)

            cluster = CorrelatedSwarmCluster(
                correlation_id=_new_id("corr"),
                tenant_id=signal.tenant_id,
                run_id=signal.run_id,
                involved_agents=tuple(agents),
                observed_relationships=tuple(observed_rels),
                inferred_relationships=tuple(inferred_rels),
                shared_resources=tuple(sorted(shared_resources)),
                repeated_violation_count=len(violation_signals),
                coordinated_violation_detected=coordinated,
                temporal_proximity_only=temporal_only,
                evidence_confidence=confidence,
                evidence_refs=ev_refs,
                window_seconds=self._window,
                correlation_latency_ms=latency_ms,
                created_at_utc=_utc_now().isoformat(),
            )
            self._correlations[signal.tenant_id].append(cluster)
            if len(self._correlations[signal.tenant_id]) > 200:
                self._correlations[signal.tenant_id] = self._correlations[signal.tenant_id][-200:]
            return cluster

    def list_correlations(self, *, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return [c.to_dict() for c in self._correlations.get(tenant_id, [])]


# ---------------------------------------------------------------------------
# Batch 6: Temporal Authority Graph
# ---------------------------------------------------------------------------

class AuthorityEventKind(str, Enum):
    GRANT_ISSUED = "GRANT_ISSUED"
    GRANT_EXPIRED = "GRANT_EXPIRED"
    GRANT_REVOKED = "GRANT_REVOKED"
    GRANT_SUSPENDED = "GRANT_SUSPENDED"
    DELEGATION_CREATED = "DELEGATION_CREATED"
    DELEGATION_TERMINATED = "DELEGATION_TERMINATED"
    POLICY_CHANGED = "POLICY_CHANGED"
    SESSION_CHANGED = "SESSION_CHANGED"
    RESOURCE_SCOPE_CHANGED = "RESOURCE_SCOPE_CHANGED"


@dataclass(frozen=True)
class TemporalAuthorityEvent:
    event_id: str
    tenant_id: str
    kind: AuthorityEventKind
    effective_at_utc: datetime
    grant_id: str
    subject_id: str
    issuer_id: str
    session_id: str
    capabilities: tuple[str, ...] = ()
    resource_scopes: tuple[str, ...] = ()
    explicit_deny: tuple[str, ...] = ()
    parent_grant_id: str = ""
    delegation_depth: int = 0
    max_delegation_depth: int = 2
    expires_at_utc: datetime | None = None
    policy_version: str = "v1"
    provenance_source: str = "trusted_authority_registry"


class TemporalAuthorityGraph:
    """Time-aware, tenant-scoped authority state graph supporting historical & current queries (Batch 6)."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._events_by_tenant: dict[str, list[TemporalAuthorityEvent]] = defaultdict(list)

    def record_event(self, event: TemporalAuthorityEvent) -> None:
        with self._lock:
            self._events_by_tenant[event.tenant_id].append(event)
            # Keep deterministically sorted by effective_at_utc to handle out-of-order telemetry cleanly
            self._events_by_tenant[event.tenant_id].sort(key=lambda e: (e.effective_at_utc, e.event_id))

    def snapshot_at(self, *, tenant_id: str, at_utc: datetime | None = None) -> dict[str, Any]:
        target_ts = at_utc or _utc_now()
        with self._lock:
            events = [e for e in self._events_by_tenant.get(tenant_id, []) if e.effective_at_utc <= target_ts]

        grants: dict[str, dict[str, Any]] = {}
        delegations: dict[str, dict[str, Any]] = {}
        missing_telemetry_notes: list[str] = []

        for ev in events:
            if ev.kind == AuthorityEventKind.GRANT_ISSUED:
                grants[ev.grant_id] = {
                    "grant_id": ev.grant_id,
                    "tenant_id": ev.tenant_id,
                    "subject_id": ev.subject_id,
                    "issuer_id": ev.issuer_id,
                    "session_id": ev.session_id,
                    "capabilities": set(ev.capabilities),
                    "resource_scopes": set(ev.resource_scopes),
                    "explicit_deny": set(ev.explicit_deny),
                    "parent_grant_id": ev.parent_grant_id,
                    "delegation_depth": ev.delegation_depth,
                    "max_delegation_depth": ev.max_delegation_depth,
                    "expires_at_utc": ev.expires_at_utc,
                    "policy_version": ev.policy_version,
                    "status": "ACTIVE",
                    "provenance_source": ev.provenance_source,
                }
            elif ev.kind == AuthorityEventKind.GRANT_REVOKED:
                if ev.grant_id in grants:
                    grants[ev.grant_id]["status"] = "REVOKED"
                else:
                    missing_telemetry_notes.append(f"revocation_for_missing_grant:{ev.grant_id}")
            elif ev.kind == AuthorityEventKind.GRANT_SUSPENDED:
                if ev.grant_id in grants:
                    grants[ev.grant_id]["status"] = "SUSPENDED"
                else:
                    missing_telemetry_notes.append(f"suspension_for_missing_grant:{ev.grant_id}")
            elif ev.kind == AuthorityEventKind.GRANT_EXPIRED:
                if ev.grant_id in grants:
                    grants[ev.grant_id]["status"] = "EXPIRED"
            elif ev.kind == AuthorityEventKind.RESOURCE_SCOPE_CHANGED:
                if ev.grant_id in grants:
                    grants[ev.grant_id]["resource_scopes"] = set(ev.resource_scopes)
            elif ev.kind == AuthorityEventKind.SESSION_CHANGED:
                if ev.grant_id in grants:
                    grants[ev.grant_id]["session_id"] = ev.session_id
            elif ev.kind == AuthorityEventKind.POLICY_CHANGED:
                if ev.grant_id in grants:
                    grants[ev.grant_id]["policy_version"] = ev.policy_version
            elif ev.kind == AuthorityEventKind.DELEGATION_CREATED:
                delegations[ev.grant_id] = {
                    "delegation_grant_id": ev.grant_id,
                    "parent_grant_id": ev.parent_grant_id,
                    "issuer_id": ev.issuer_id,
                    "subject_id": ev.subject_id,
                    "session_id": ev.session_id,
                    "capabilities": set(ev.capabilities),
                    "resource_scopes": set(ev.resource_scopes),
                    "explicit_deny": set(ev.explicit_deny),
                    "delegation_depth": ev.delegation_depth,
                    "max_delegation_depth": ev.max_delegation_depth,
                    "expires_at_utc": ev.expires_at_utc,
                    "status": "ACTIVE",
                    "provenance_source": ev.provenance_source,
                }
            elif ev.kind == AuthorityEventKind.DELEGATION_TERMINATED:
                if ev.grant_id in delegations:
                    delegations[ev.grant_id]["status"] = "TERMINATED"
                else:
                    missing_telemetry_notes.append(f"termination_for_missing_delegation:{ev.grant_id}")

        # Apply natural expiration at target_ts
        for store in (grants, delegations):
            for rec in store.values():
                exp = rec.get("expires_at_utc")
                if exp is not None and target_ts >= exp and rec["status"] == "ACTIVE":
                    rec["status"] = "EXPIRED"

        return {
            "tenant_id": tenant_id,
            "as_of_utc": target_ts.isoformat(),
            "grants": {
                gid: {
                    **g,
                    "capabilities": sorted(g["capabilities"]),
                    "resource_scopes": sorted(g["resource_scopes"]),
                    "explicit_deny": sorted(g["explicit_deny"]),
                    "expires_at_utc": g["expires_at_utc"].isoformat() if g["expires_at_utc"] else None,
                }
                for gid, g in grants.items()
            },
            "delegations": {
                did: {
                    **d,
                    "capabilities": sorted(d["capabilities"]),
                    "resource_scopes": sorted(d["resource_scopes"]),
                    "explicit_deny": sorted(d["explicit_deny"]),
                    "expires_at_utc": d["expires_at_utc"].isoformat() if d["expires_at_utc"] else None,
                }
                for did, d in delegations.items()
            },
            "missing_telemetry_notes": missing_telemetry_notes,
        }


# ---------------------------------------------------------------------------
# Batch 7: Transitive Authority Validation
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TransitiveAuthorityResult:
    valid: bool
    tenant_id: str
    subject_id: str
    grant_id: str
    effective_capabilities: tuple[str, ...]
    effective_resource_scopes: tuple[str, ...]
    chain_grant_ids: tuple[str, ...]
    delegation_depth: int
    reason_codes: tuple[str, ...]
    as_of_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "tenant_id": self.tenant_id,
            "subject_id": self.subject_id,
            "grant_id": self.grant_id,
            "effective_capabilities": list(self.effective_capabilities),
            "effective_resource_scopes": list(self.effective_resource_scopes),
            "chain_grant_ids": list(self.chain_grant_ids),
            "delegation_depth": self.delegation_depth,
            "reason_codes": list(self.reason_codes),
            "as_of_utc": self.as_of_utc,
        }


class TransitiveAuthorityValidator:
    """Deterministic effective authority calculator across multi-agent delegation chains (Batch 7)."""

    def __init__(self, graph: TemporalAuthorityGraph) -> None:
        self._graph = graph

    def evaluate_effective_authority(
        self,
        *,
        tenant_id: str,
        grant_id: str,
        expected_subject_id: str,
        expected_session_id: str,
        at_utc: datetime | None = None,
    ) -> TransitiveAuthorityResult:
        snap = self._graph.snapshot_at(tenant_id=tenant_id, at_utc=at_utc)
        all_nodes = {**snap["grants"], **snap["delegations"]}
        reasons: list[str] = []

        if grant_id not in all_nodes:
            return TransitiveAuthorityResult(
                valid=False,
                tenant_id=tenant_id,
                subject_id=expected_subject_id,
                grant_id=grant_id,
                effective_capabilities=(),
                effective_resource_scopes=(),
                chain_grant_ids=(),
                delegation_depth=0,
                reason_codes=("GRANT_NOT_FOUND_FAIL_CLOSED",),
                as_of_utc=snap["as_of_utc"],
            )

        # Walk child -> parent checking cycles, attenuation, revocation, expiration, session binding
        chain: list[dict[str, Any]] = []
        visited: set[str] = set()
        curr_id = grant_id
        while curr_id:
            if curr_id in visited:
                return TransitiveAuthorityResult(
                    valid=False,
                    tenant_id=tenant_id,
                    subject_id=expected_subject_id,
                    grant_id=grant_id,
                    effective_capabilities=(),
                    effective_resource_scopes=(),
                    chain_grant_ids=tuple(c.get("grant_id") or c.get("delegation_grant_id") for c in chain),
                    delegation_depth=len(chain),
                    reason_codes=("CYCLIC_DELEGATION_REJECTED",),
                    as_of_utc=snap["as_of_utc"],
                )
            visited.add(curr_id)
            node = all_nodes.get(curr_id)
            if node is None:
                reasons.append(f"MISSING_PARENT_GRANT:{curr_id}")
                break
            chain.append(node)
            curr_id = node.get("parent_grant_id") or ""

        leaf = chain[0]
        if leaf["subject_id"] != expected_subject_id:
            reasons.append("SUBJECT_IDENTITY_MISMATCH")
        if leaf["session_id"] != expected_session_id:
            reasons.append("SESSION_BINDING_MISMATCH")

        # Validate root -> leaf
        root_to_leaf = list(reversed(chain))
        eff_caps: set[str] = set(root_to_leaf[0]["capabilities"])
        eff_scopes: set[str] = set(root_to_leaf[0]["resource_scopes"])
        all_denies: set[str] = set(root_to_leaf[0]["explicit_deny"])

        for depth_idx, node in enumerate(root_to_leaf):
            if node["status"] != "ACTIVE":
                reasons.append(f"INACTIVE_NODE_STATUS:{node['status']}")
            if depth_idx > int(node.get("max_delegation_depth", 2)):
                reasons.append("DELEGATION_DEPTH_EXCEEDED")
            if depth_idx > 0:
                parent = root_to_leaf[depth_idx - 1]
                if node["issuer_id"] != parent["subject_id"]:
                    reasons.append("ISSUER_AUTHORITY_MISMATCH")
                # Privilege amplification check: child cannot claim capabilities outside parent's effective set
                claimed_caps = set(node["capabilities"])
                claimed_scopes = set(node["resource_scopes"])
                if not claimed_caps.issubset(eff_caps):
                    reasons.append("PRIVILEGE_AMPLIFICATION_REJECTED")
                if not claimed_scopes.issubset(eff_scopes):
                    reasons.append("RESOURCE_SCOPE_EXPANSION_REJECTED")
                eff_caps = eff_caps.intersection(claimed_caps)
                eff_scopes = eff_scopes.intersection(claimed_scopes)
                all_denies.update(node["explicit_deny"])

        eff_caps = eff_caps - all_denies
        chain_ids = tuple(n.get("grant_id") or n.get("delegation_grant_id") for n in root_to_leaf)
        if reasons:
            return TransitiveAuthorityResult(
                valid=False,
                tenant_id=tenant_id,
                subject_id=expected_subject_id,
                grant_id=grant_id,
                effective_capabilities=(),
                effective_resource_scopes=(),
                chain_grant_ids=chain_ids,
                delegation_depth=len(root_to_leaf) - 1,
                reason_codes=tuple(sorted(set(reasons))),
                as_of_utc=snap["as_of_utc"],
            )
        return TransitiveAuthorityResult(
            valid=True,
            tenant_id=tenant_id,
            subject_id=expected_subject_id,
            grant_id=grant_id,
            effective_capabilities=tuple(sorted(eff_caps)),
            effective_resource_scopes=tuple(sorted(eff_scopes)),
            chain_grant_ids=chain_ids,
            delegation_depth=len(root_to_leaf) - 1,
            reason_codes=("TRANSITIVE_AUTHORITY_VERIFIED",),
            as_of_utc=snap["as_of_utc"],
        )


# ---------------------------------------------------------------------------
# Batch 8: Bounded Blast Radius Estimation
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BlastRadiusEstimate:
    estimate_id: str
    tenant_id: str
    root_agent_id: str
    reachable_agents: tuple[str, ...]
    affected_delegations: tuple[str, ...]
    reachable_tools: tuple[str, ...]
    reachable_resources: tuple[str, ...]
    actually_accessed_resources: tuple[str, ...]
    affected_sessions: tuple[str, ...]
    affected_workloads: tuple[str, ...]
    affected_services: tuple[str, ...]
    confidence: EvidenceConfidenceLevel
    uncertainty_disclosure: str
    evidence_refs: tuple[str, ...]
    estimate_hash_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "estimate_id": self.estimate_id,
            "tenant_id": self.tenant_id,
            "root_agent_id": self.root_agent_id,
            "reachable_agents": list(self.reachable_agents),
            "affected_delegations": list(self.affected_delegations),
            "reachable_tools": list(self.reachable_tools),
            "reachable_resources": list(self.reachable_resources),
            "actually_accessed_resources": list(self.actually_accessed_resources),
            "affected_sessions": list(self.affected_sessions),
            "affected_workloads": list(self.affected_workloads),
            "affected_services": list(self.affected_services),
            "confidence": self.confidence.value,
            "uncertainty_disclosure": self.uncertainty_disclosure,
            "evidence_refs": list(self.evidence_refs),
            "estimate_hash_sha256": self.estimate_hash_sha256,
        }


class BlastRadiusEstimator:
    """Bounded blast radius estimation separating theoretical reachability from confirmed access (Batch 8)."""

    def __init__(self, graph: TemporalAuthorityGraph) -> None:
        self._graph = graph

    def estimate(
        self,
        *,
        tenant_id: str,
        root_agent_id: str,
        actually_accessed_resources: list[str],
        registered_tools_by_capability: dict[str, list[str]],
        agent_to_workload: dict[str, str],
        resource_to_service: dict[str, str],
        evidence_refs: list[str],
        at_utc: datetime | None = None,
    ) -> BlastRadiusEstimate:
        snap = self._graph.snapshot_at(tenant_id=tenant_id, at_utc=at_utc)
        reachable_agents: set[str] = {root_agent_id}
        affected_delegations: set[str] = set()
        reachable_caps: set[str] = set()
        reachable_resources: set[str] = set()
        sessions: set[str] = set()

        # BFS over active grants and delegations rooted at root_agent_id
        frontier = deque([root_agent_id])
        while frontier:
            curr = frontier.popleft()
            for g in snap["grants"].values():
                if g["status"] == "ACTIVE" and g["subject_id"] == curr:
                    reachable_caps.update(set(g["capabilities"]) - set(g["explicit_deny"]))
                    reachable_resources.update(g["resource_scopes"])
                    sessions.add(g["session_id"])
            for did, d in snap["delegations"].items():
                if d["status"] == "ACTIVE" and d["issuer_id"] == curr:
                    affected_delegations.add(did)
                    reachable_caps.update(set(d["capabilities"]) - set(d["explicit_deny"]))
                    reachable_resources.update(d["resource_scopes"])
                    sessions.add(d["session_id"])
                    if d["subject_id"] not in reachable_agents:
                        reachable_agents.add(d["subject_id"])
                        frontier.append(d["subject_id"])

        reachable_tools: set[str] = set()
        for cap in reachable_caps:
            reachable_tools.update(registered_tools_by_capability.get(cap, []))
        workloads = sorted({agent_to_workload[a] for a in reachable_agents if a in agent_to_workload})
        services = sorted({resource_to_service[r] for r in reachable_resources if r in resource_to_service})
        confidence = EvidenceConfidenceLevel.VERIFIED if evidence_refs else EvidenceConfidenceLevel.DERIVED

        payload = {
            "tenant_id": tenant_id,
            "root_agent_id": root_agent_id,
            "reachable_agents": sorted(reachable_agents),
            "reachable_resources": sorted(reachable_resources),
            "actually_accessed_resources": sorted(set(actually_accessed_resources)),
        }
        return BlastRadiusEstimate(
            estimate_id=_new_id("blast"),
            tenant_id=tenant_id,
            root_agent_id=root_agent_id,
            reachable_agents=tuple(sorted(reachable_agents)),
            affected_delegations=tuple(sorted(affected_delegations)),
            reachable_tools=tuple(sorted(reachable_tools)),
            reachable_resources=tuple(sorted(reachable_resources)),
            actually_accessed_resources=tuple(sorted(set(actually_accessed_resources))),
            affected_sessions=tuple(sorted(sessions)),
            affected_workloads=tuple(workloads),
            affected_services=tuple(services),
            confidence=confidence,
            uncertainty_disclosure=(
                "Reachable resources represent theoretical authority exposure only and are explicitly "
                "separated from actually_accessed_resources; theoretical exposure is not confirmed damage."
            ),
            evidence_refs=tuple(sorted(set(evidence_refs))),
            estimate_hash_sha256=canonical_sha256(payload),
        )
