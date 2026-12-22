# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Versioned Swarm Security Contracts & Evidence Confidence Gating (v1.5.0 Batches 4 & 9).

Safety boundaries:
- Requires explicit tenant, run, session, resource, and provenance binding on every contract.
- Rejects malformed, oversized, ambiguous, duplicate-key, and unsupported contract versions.
- Keeps PROVISIONAL_UNVERIFIED and DERIVED signals strictly advisory; prevents any swarm risk
  score from independently authorizing destructive or irreversible operations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import math
import re
from typing import Any

SWARM_CONTRACT_VERSION = "1.5.0"
SUPPORTED_SWARM_CONTRACT_VERSIONS: frozenset[str] = frozenset({"1.5.0"})
MAX_CONTRACT_BYTES = 65536
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.:/@-]{1,128}$")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SwarmContractError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class EvidenceConfidenceLevel(str, Enum):
    VERIFIED = "VERIFIED"
    PARTIAL = "PARTIAL"
    PROVISIONAL_UNVERIFIED = "PROVISIONAL_UNVERIFIED"
    DERIVED = "DERIVED"
    MISSING = "MISSING"
    CONFLICTING = "CONFLICTING"


def parse_json_reject_duplicate_keys(raw: str | bytes) -> Any:
    """Strictly parse JSON rejecting duplicate object keys, NaN/Infinity, and oversized inputs."""
    if isinstance(raw, bytes):
        if len(raw) > MAX_CONTRACT_BYTES:
            raise SwarmContractError("contract_oversized", f"Payload exceeds {MAX_CONTRACT_BYTES} bytes.")
        text = raw.decode("utf-8")
    else:
        encoded = raw.encode("utf-8")
        if len(encoded) > MAX_CONTRACT_BYTES:
            raise SwarmContractError("contract_oversized", f"Payload exceeds {MAX_CONTRACT_BYTES} bytes.")
        text = raw

    def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise SwarmContractError("duplicate_json_key", f"Duplicate JSON key '{k}' rejected.")
            out[k] = v
        return out

    def _no_bad_const(val: str) -> Any:
        raise SwarmContractError("non_finite_number", f"Non-finite numeric constant '{val}' rejected.")

    try:
        return json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_no_bad_const)
    except SwarmContractError:
        raise
    except Exception as exc:
        raise SwarmContractError("malformed_json", f"Malformed JSON contract: {exc}") from exc


def _normalize_canonical(value: Any) -> Any:
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        if abs(value) > 9007199254740991:
            raise SwarmContractError("integer_out_of_safe_range", "Integer exceeds IEEE-754 safe integer range.")
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise SwarmContractError("non_finite_number", "NaN/Infinity not allowed in canonical JSON.")
        if value == 0.0:
            return 0
        if value.is_integer() and abs(value) <= 9007199254740991:
            return int(value)
        return value
    if isinstance(value, (list, tuple)):
        return [_normalize_canonical(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _normalize_canonical(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    raise SwarmContractError("unsupported_value_type", f"Unsupported canonical type: {type(value).__name__}")


def canonical_json_str(payload: dict[str, Any]) -> str:
    """Cross-language canonical JSON matching TypeScript SDK v0.3.0 byte-for-byte."""
    normalized = _normalize_canonical(payload)
    rendered = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if len(rendered.encode("utf-8")) > MAX_CONTRACT_BYTES:
        raise SwarmContractError("contract_oversized", f"Serialized contract exceeds {MAX_CONTRACT_BYTES} bytes.")
    return rendered


def canonical_sha256(payload: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_str(payload).encode("utf-8")).hexdigest()


def _require_id(name: str, val: str) -> str:
    if not isinstance(val, str) or not _SAFE_ID_RE.match(val.strip()):
        raise SwarmContractError("invalid_identifier", f"Invalid or missing '{name}' identifier.")
    return val.strip()


def _require_version(version: str) -> str:
    if version not in SUPPORTED_SWARM_CONTRACT_VERSIONS:
        raise SwarmContractError(
            "unsupported_contract_version",
            f"Unsupported swarm contract version '{version}'. Supported: {sorted(SUPPORTED_SWARM_CONTRACT_VERSIONS)}",
        )
    return version


@dataclass(frozen=True)
class SwarmIdentityContract:
    swarm_id: str
    tenant_id: str
    run_id: str
    session_id: str
    coordinator_agent_id: str
    provenance_source: str
    contract_version: str = SWARM_CONTRACT_VERSION
    created_at_utc: str = field(default_factory=lambda: _utc_now().isoformat())

    def __post_init__(self) -> None:
        _require_version(self.contract_version)
        _require_id("swarm_id", self.swarm_id)
        _require_id("tenant_id", self.tenant_id)
        _require_id("run_id", self.run_id)
        _require_id("session_id", self.session_id)
        _require_id("coordinator_agent_id", self.coordinator_agent_id)
        _require_id("provenance_source", self.provenance_source)

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "swarm_id": self.swarm_id,
            "tenant_id": self.tenant_id,
            "run_id": self.run_id,
            "session_id": self.session_id,
            "coordinator_agent_id": self.coordinator_agent_id,
            "provenance_source": self.provenance_source,
            "created_at_utc": self.created_at_utc,
        }


@dataclass(frozen=True)
class AgentMembershipContract:
    swarm_id: str
    agent_id: str
    tenant_id: str
    run_id: str
    session_id: str
    registered_workload_id: str | None
    role_label: str
    verified_ownership: bool
    provenance_source: str
    evidence_confidence: EvidenceConfidenceLevel = EvidenceConfidenceLevel.VERIFIED
    contract_version: str = SWARM_CONTRACT_VERSION

    def __post_init__(self) -> None:
        _require_version(self.contract_version)
        _require_id("swarm_id", self.swarm_id)
        _require_id("agent_id", self.agent_id)
        _require_id("tenant_id", self.tenant_id)
        _require_id("run_id", self.run_id)
        _require_id("session_id", self.session_id)
        _require_id("provenance_source", self.provenance_source)

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "swarm_id": self.swarm_id,
            "agent_id": self.agent_id,
            "tenant_id": self.tenant_id,
            "run_id": self.run_id,
            "session_id": self.session_id,
            "registered_workload_id": self.registered_workload_id,
            "role_label": self.role_label,
            "verified_ownership": self.verified_ownership,
            "provenance_source": self.provenance_source,
            "evidence_confidence": self.evidence_confidence.value,
        }


@dataclass(frozen=True)
class DelegationRelationshipContract:
    delegation_id: str
    tenant_id: str
    run_id: str
    session_id: str
    parent_agent_id: str
    child_agent_id: str
    grant_id: str
    capabilities: tuple[str, ...]
    resource_scopes: tuple[str, ...]
    max_depth: int
    issued_at_utc: str
    expires_at_utc: str
    provenance_source: str
    explicit_deny_capabilities: tuple[str, ...] = ()
    contract_version: str = SWARM_CONTRACT_VERSION

    def __post_init__(self) -> None:
        _require_version(self.contract_version)
        _require_id("delegation_id", self.delegation_id)
        _require_id("tenant_id", self.tenant_id)
        _require_id("run_id", self.run_id)
        _require_id("session_id", self.session_id)
        _require_id("parent_agent_id", self.parent_agent_id)
        _require_id("child_agent_id", self.child_agent_id)
        _require_id("grant_id", self.grant_id)
        _require_id("provenance_source", self.provenance_source)
        if self.max_depth < 0 or self.max_depth > 16:
            raise SwarmContractError("invalid_delegation_depth", "max_depth must be between 0 and 16.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "delegation_id": self.delegation_id,
            "tenant_id": self.tenant_id,
            "run_id": self.run_id,
            "session_id": self.session_id,
            "parent_agent_id": self.parent_agent_id,
            "child_agent_id": self.child_agent_id,
            "grant_id": self.grant_id,
            "capabilities": list(self.capabilities),
            "resource_scopes": list(self.resource_scopes),
            "explicit_deny_capabilities": list(self.explicit_deny_capabilities),
            "max_depth": self.max_depth,
            "issued_at_utc": self.issued_at_utc,
            "expires_at_utc": self.expires_at_utc,
            "provenance_source": self.provenance_source,
        }


@dataclass(frozen=True)
class SwarmSecuritySignal:
    signal_id: str
    tenant_id: str
    run_id: str
    session_id: str
    agent_id: str
    signal_type: str
    resource_id: str
    tool_id: str
    severity: str
    evidence_confidence: EvidenceConfidenceLevel
    provenance_source: str
    evidence_refs: tuple[str, ...]
    observed_at_utc: str
    task_id: str = ""
    delegation_id: str = ""
    incident_id: str = ""
    contract_version: str = SWARM_CONTRACT_VERSION

    def __post_init__(self) -> None:
        _require_version(self.contract_version)
        _require_id("signal_id", self.signal_id)
        _require_id("tenant_id", self.tenant_id)
        _require_id("run_id", self.run_id)
        _require_id("session_id", self.session_id)
        _require_id("agent_id", self.agent_id)
        _require_id("resource_id", self.resource_id)
        _require_id("provenance_source", self.provenance_source)
        if not self.evidence_refs:
            raise SwarmContractError("missing_evidence_refs", "SwarmSecuritySignal requires explicit evidence_refs.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "signal_id": self.signal_id,
            "tenant_id": self.tenant_id,
            "run_id": self.run_id,
            "session_id": self.session_id,
            "agent_id": self.agent_id,
            "signal_type": self.signal_type,
            "resource_id": self.resource_id,
            "tool_id": self.tool_id,
            "severity": self.severity,
            "evidence_confidence": self.evidence_confidence.value,
            "provenance_source": self.provenance_source,
            "evidence_refs": list(self.evidence_refs),
            "observed_at_utc": self.observed_at_utc,
            "task_id": self.task_id,
            "delegation_id": self.delegation_id,
            "incident_id": self.incident_id,
        }


@dataclass(frozen=True)
class EvidenceEligibilityDecision:
    eligible_for_execution: bool
    advisory_only: bool
    requires_human_approval: bool
    reason_codes: tuple[str, ...]
    evidence_confidence: EvidenceConfidenceLevel

    def to_dict(self) -> dict[str, Any]:
        return {
            "eligible_for_execution": self.eligible_for_execution,
            "advisory_only": self.advisory_only,
            "requires_human_approval": self.requires_human_approval,
            "reason_codes": list(self.reason_codes),
            "evidence_confidence": self.evidence_confidence.value,
        }


class EvidenceEligibilityGate:
    """Explicit evidence confidence and risk gating for containment decisions (Batch 9).

    Rules:
    - VERIFIED authority + verified target ownership are mandatory for executable containment.
    - PROVISIONAL_UNVERIFIED, DERIVED, PARTIAL, MISSING, and CONFLICTING signals remain advisory.
    - A swarm risk score alone can NEVER independently authorize destructive or irreversible ops.
    """

    @staticmethod
    def evaluate(
        *,
        evidence_confidence: EvidenceConfidenceLevel,
        verified_authority_present: bool,
        trusted_target_ownership: bool,
        is_destructive_or_irreversible: bool,
        human_approval_verified: bool = False,
        triggered_by_risk_score_only: bool = False,
    ) -> EvidenceEligibilityDecision:
        reasons: list[str] = []
        if triggered_by_risk_score_only:
            reasons.append("RISK_SCORE_ALONE_CANNOT_AUTHORIZE_CONTAINMENT")
        if evidence_confidence != EvidenceConfidenceLevel.VERIFIED:
            reasons.append(f"EVIDENCE_CONFIDENCE_{evidence_confidence.value}_ADVISORY_ONLY")
        if not verified_authority_present:
            reasons.append("UNVERIFIED_AUTHORITY_STATE")
        if not trusted_target_ownership:
            reasons.append("UNVERIFIED_TARGET_OWNERSHIP")
        if is_destructive_or_irreversible and not human_approval_verified:
            reasons.append("IRREVERSIBLE_OR_DESTRUCTIVE_REQUIRES_HUMAN_APPROVAL")

        if reasons:
            return EvidenceEligibilityDecision(
                eligible_for_execution=False,
                advisory_only=True,
                requires_human_approval=is_destructive_or_irreversible or not human_approval_verified,
                reason_codes=tuple(reasons),
                evidence_confidence=evidence_confidence,
            )
        return EvidenceEligibilityDecision(
            eligible_for_execution=True,
            advisory_only=False,
            requires_human_approval=is_destructive_or_irreversible,
            reason_codes=("VERIFIED_ELIGIBLE_FOR_CONTAINMENT",),
            evidence_confidence=evidence_confidence,
        )
