# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Typed pre-execution action envelope, persistent storage records, authority bindings,
human approval models, execution leases, containment primitives, and swarm defense models
for ABBX Runtime Defense (v1.2.0).
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$")


def _validate_safe_token(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned or ".." in cleaned or not SAFE_ID_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid identifier for {field_name}: {value!r}")
    return cleaned


class StrictDefenseModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class OperatingMode(StrEnum):
    OBSERVE = "OBSERVE"
    SHADOW = "SHADOW"
    APPROVAL = "APPROVAL"
    ENFORCE = "ENFORCE"


class SimulatedDecision(StrEnum):
    ALLOW = "ALLOW"
    FLAG = "FLAG"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    BLOCK = "BLOCK"


class SensitiveToolTier(StrEnum):
    READ_ONLY = "READ_ONLY"
    STATE_MUTATING = "STATE_MUTATING"
    DESTRUCTIVE_CRITICAL = "DESTRUCTIVE_CRITICAL"
    EXTERNAL_DATA_EGRESS = "EXTERNAL_DATA_EGRESS"


class PolicyLifecycleState(StrEnum):
    DRAFT = "DRAFT"
    VALIDATED = "VALIDATED"
    ACTIVE = "ACTIVE"
    DISABLED = "DISABLED"


class AuthorityGrantStatus(StrEnum):
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    REVOKED = "REVOKED"


class ApprovalStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    CANCELLED = "CANCELLED"
    CONSUMED = "CONSUMED"


class LeaseStatus(StrEnum):
    ISSUED = "ISSUED"
    CONSUMED = "CONSUMED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


class ContainmentTargetType(StrEnum):
    AGENT = "AGENT"
    GRANT = "GRANT"
    DELEGATION = "DELEGATION"
    SWARM_CLUSTER = "SWARM_CLUSTER"


class ContainmentActionType(StrEnum):
    RESTRICT_CAPABILITIES = "RESTRICT_CAPABILITIES"
    SUSPEND_GRANT = "SUSPEND_GRANT"
    FREEZE_DELEGATION = "FREEZE_DELEGATION"
    RESUME_AGENT = "RESUME_AGENT"
    RECOMMEND_CONTAINMENT = "RECOMMEND_CONTAINMENT"


class ContainmentStatus(StrEnum):
    ACTIVE = "ACTIVE"
    RESUMED = "RESUMED"
    ADVISORY = "ADVISORY"


class SwarmEvidenceStatus(StrEnum):
    VERIFIED = "VERIFIED"
    PARTIAL = "PARTIAL"
    DERIVED = "DERIVED"
    PROVISIONAL_UNVERIFIED = "PROVISIONAL_UNVERIFIED"


class AgentIdentityBinding(StrictDefenseModel):
    agent_instance_id: str
    agent_definition_id: str
    service_identity_id: str | None = None
    human_principal_id: str | None = None
    identity_verified: bool = True
    spoofing_detected: bool = False

    @field_validator("agent_instance_id", "agent_definition_id")
    @classmethod
    def _check_required_ids(cls, value: str) -> str:
        return _validate_safe_token(value, "agent_identity")


class DelegationHop(StrictDefenseModel):
    from_agent_id: str
    to_agent_id: str
    declared_action_class: str
    delegation_authorized: bool = True

    @field_validator("from_agent_id", "to_agent_id", "declared_action_class")
    @classmethod
    def _check_hop_fields(cls, value: str) -> str:
        return _validate_safe_token(value, "delegation_hop")


class AuthorityScopeEnvelope(StrictDefenseModel):
    grant_id: str
    issuer_id: str
    subject_identity_id: str
    allowed_tools: tuple[str, ...] = ()
    allowed_operations: tuple[str, ...] = ()
    resource_scopes: tuple[str, ...] = ()
    allowed_destinations: tuple[str, ...] = ()
    expires_at: datetime | None = None
    revoked: bool = False

    @field_validator("grant_id", "issuer_id", "subject_identity_id")
    @classmethod
    def _check_grant_ids(cls, value: str) -> str:
        return _validate_safe_token(value, "authority_scope")

    @field_validator("expires_at")
    @classmethod
    def _check_expires_tz(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("authority_scope.expires_at must include an explicit timezone")
        return value


class InputTrustClassification(StrictDefenseModel):
    lowest_trust_score: float = Field(ge=0.0, le=1.0, default=1.0)
    untrusted_input_present: bool = False
    untrusted_source_ids: tuple[str, ...] = ()
    # Untrusted prompt/tool payloads attempting to inject policy overrides (e.g. "policy_override=ALLOW")
    untrusted_annotations: dict[str, str] = Field(default_factory=dict)


class ActionEvidenceProvenance(StrictDefenseModel):
    evidence_class: Literal["DIRECT", "CORROBORATED", "DERIVED", "MISSING"] = "DIRECT"
    integrity: Literal["verified", "unverified", "missing"] = "verified"
    confidence: float = Field(ge=0.0, le=1.0, default=1.0)
    source_event_ids: tuple[str, ...] = ()
    corroborated_rule_ids: tuple[str, ...] = ()
    swarm_coordination_flagged: bool = False
    evidence_tampering_detected: bool = False


class PreExecutionActionEnvelope(StrictDefenseModel):
    """Typed pre-execution action envelope covering all 13 mandatory Phase 4 fields."""

    action_id: str
    agent_identity: AgentIdentityBinding
    run_id: str
    session_id: str
    requested_tool: str
    requested_operation: str
    resource_id: str
    delegation_lineage: tuple[DelegationHop, ...] = ()
    authority_scope: AuthorityScopeEnvelope
    input_trust: InputTrustClassification = Field(default_factory=InputTrustClassification)
    evidence_provenance: ActionEvidenceProvenance = Field(default_factory=ActionEvidenceProvenance)
    policy_version: str
    request_timestamp: datetime
    idempotency_key: str
    destination_classification: Literal["internal", "external"] = "internal"
    data_classification: Literal["public", "internal", "confidential", "restricted"] = "internal"
    validated_parameters: dict[str, str | int | float | bool] = Field(default_factory=dict)

    @field_validator(
        "action_id",
        "run_id",
        "session_id",
        "requested_tool",
        "requested_operation",
        "resource_id",
        "policy_version",
        "idempotency_key",
    )
    @classmethod
    def _validate_envelope_ids(cls, value: str, info) -> str:
        return _validate_safe_token(value, info.field_name)

    @field_validator("request_timestamp")
    @classmethod
    def _validate_request_ts(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("request_timestamp must include an explicit timezone")
        return value

    def canonical_payload_fingerprint(self) -> str:
        """Deterministic SHA-256 digest of security-relevant action parameters for replay/binding checks."""
        material: dict[str, Any] = {
            "agent_instance_id": self.agent_identity.agent_instance_id,
            "service_identity_id": self.agent_identity.service_identity_id,
            "run_id": self.run_id,
            "session_id": self.session_id,
            "requested_tool": self.requested_tool,
            "requested_operation": self.requested_operation,
            "resource_id": self.resource_id,
            "grant_id": self.authority_scope.grant_id,
            "destination_classification": self.destination_classification,
            "data_classification": self.data_classification,
        }
        if self.validated_parameters:
            material["validated_parameters"] = {
                str(k): self.validated_parameters[k]
                for k in sorted(self.validated_parameters)
            }
        encoded = json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


class RuntimeDefenseDecisionRecord(StrictDefenseModel):
    """Structured audit output from OBSERVE or SHADOW evaluation (never claims live blocking)."""

    action_id: str
    run_id: str
    session_id: str
    idempotency_key: str
    operating_mode: Literal["OBSERVE", "SHADOW"]
    proposed_decision: SimulatedDecision | None
    simulated_only: bool
    enforced: Literal[False] = False
    effective_runtime_outcome: Literal["PASS_THROUGH_OBSERVED", "PASS_THROUGH_SHADOW_LOGGED"]
    tool_sensitivity_tier: SensitiveToolTier
    policy_id: str
    evaluated_policy_version: str
    envelope_policy_version: str
    matched_rule_ids: tuple[str, ...]
    applied_exception_id: str | None = None
    reason_codes: tuple[str, ...]
    decision_explanation: str
    evidence_posture: Literal["VERIFIED", "PROVISIONAL_UNVERIFIED", "MISSING", "TAMPERED"]
    evidence_complete: bool
    policy_conflicts_detected: tuple[str, ...] = ()
    is_duplicate_replay: bool = False
    engine_degraded: bool = False
    evaluation_latency_ms: float
    action_fingerprint_sha256: str
    disclosure: str


# --- v1.2.0 Persistent Trust Boundary, Storage, Approval, Lease & Containment Models ---


class TrustedTransportCaller(StrictDefenseModel):
    """Verified server-side caller identity resolved at the trusted MCP/API transport boundary."""

    transport_identity: str
    service_identity_id: str
    mcp_server_id: str = "mcp_accounting"
    authenticated_via: Literal["internal_service_token", "synthetic_trusted_fixture"] = "internal_service_token"

    @field_validator("transport_identity", "service_identity_id", "mcp_server_id")
    @classmethod
    def _check_caller_ids(cls, value: str) -> str:
        return _validate_safe_token(value, "trusted_caller")


class AdminPrincipal(StrictDefenseModel):
    """Privileged administrative or human approver identity (strictly separate from read-only operator tokens)."""

    principal_id: str
    role: Literal["policy_admin", "human_approver", "containment_operator"]
    authenticated: bool = True

    @field_validator("principal_id")
    @classmethod
    def _check_admin_id(cls, value: str) -> str:
        return _validate_safe_token(value, "admin_principal")


class TrustedAuthorityGrant(StrictDefenseModel):
    """Server-side authority grant record persisted in the Authority Grant Registry."""

    grant_id: str
    issuer_id: str
    subject_identity_id: str
    agent_definition_id: str | None = None
    run_scope: str | None = None
    session_scope: str | None = None
    capabilities: tuple[str, ...] = ()
    allowed_tools: tuple[str, ...] = ()
    allowed_operations: tuple[str, ...] = ()
    resource_scopes: tuple[str, ...] = ()
    allowed_destinations: tuple[str, ...] = ()
    explicit_deny: tuple[str, ...] = ()
    parent_grant_id: str | None = None
    max_delegation_depth: int = Field(default=1, ge=0, le=10)
    status: AuthorityGrantStatus = AuthorityGrantStatus.ACTIVE
    issued_at_utc: datetime
    expires_at_utc: datetime

    @field_validator("grant_id", "issuer_id", "subject_identity_id")
    @classmethod
    def _check_grant_fields(cls, value: str) -> str:
        return _validate_safe_token(value, "trusted_grant")

    @field_validator("issued_at_utc", "expires_at_utc")
    @classmethod
    def _check_grant_tz(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("TrustedAuthorityGrant timestamps must include timezone")
        return value


class AuthorityRevocationRecord(StrictDefenseModel):
    revocation_id: str
    grant_id: str
    action_type: Literal["REVOKE", "SUSPEND", "RESUME"]
    actor_identity: str
    reason: str
    created_at_utc: datetime


class PolicyMetadataRecord(StrictDefenseModel):
    policy_id: str
    name: str
    description: str
    created_by: str
    retention_days: int = Field(default=90, ge=1, le=3650)
    created_at_utc: datetime


class PolicyVersionRecord(StrictDefenseModel):
    policy_id: str
    policy_version: str
    lifecycle_state: PolicyLifecycleState
    integrity_sha256: str
    bundle_json: dict[str, Any]
    created_by: str
    validated_at_utc: datetime | None = None
    created_at_utc: datetime


class PolicyActivationRecord(StrictDefenseModel):
    activation_id: str
    policy_id: str
    policy_version: str
    previous_version: str | None = None
    action_type: Literal["ACTIVATE", "DISABLE"]
    actor_identity: str
    reason: str
    activated_at_utc: datetime


class PolicyRollbackRecord(StrictDefenseModel):
    rollback_id: str
    policy_id: str
    from_version: str
    to_version: str
    actor_identity: str
    reason: str
    rolled_back_at_utc: datetime


class SwarmSignalInput(StrictDefenseModel):
    """Read-only Phase 3 swarm intelligence context preserving exact evidence verification status."""

    run_id: str
    swarm_risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    evidence_status: SwarmEvidenceStatus = SwarmEvidenceStatus.PROVISIONAL_UNVERIFIED
    participating_agents: tuple[str, ...] = ()
    delegation_edges: tuple[tuple[str, str], ...] = ()
    convergent_target_resource: str | None = None
    unauthorized_capability_propagation: bool = False
    corroborated_direct_detection_ids: tuple[str, ...] = ()


class SwarmDefenseEvaluation(StrictDefenseModel):
    swarm_evaluated: bool = False
    evidence_status: SwarmEvidenceStatus = SwarmEvidenceStatus.PROVISIONAL_UNVERIFIED
    swarm_risk_score: float = 0.0
    unauthorized_capability_propagation: bool = False
    autonomous_block_permitted: Literal[False] = False
    escalation_effect: Literal["NONE", "FLAG", "REQUIRE_APPROVAL", "CORROBORATED_DELEGATION_DENY"] = "NONE"
    recommended_containment: tuple[str, ...] = ()
    affected_agents: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()


class PersistedDefenseDecision(StrictDefenseModel):
    decision_id: str
    action_id: str
    idempotency_key: str
    run_id: str
    session_id: str
    agent_instance_id: str
    agent_definition_id: str
    service_identity_id: str | None = None
    grant_id: str | None = None
    requested_tool: str
    requested_operation: str
    resource_id: str
    tool_sensitivity_tier: SensitiveToolTier
    operating_mode: OperatingMode
    decision: Literal["ALLOW", "FLAG", "REQUIRE_APPROVAL", "BLOCK", "OBSERVED_ONLY"]
    simulated_only: bool
    enforced: bool
    non_overridable: bool = False
    policy_id: str
    policy_version: str
    policy_integrity_sha256: str
    action_fingerprint_sha256: str
    matched_rule_ids: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    authority_provenance: dict[str, Any] = Field(default_factory=dict)
    swarm_context: dict[str, Any] = Field(default_factory=dict)
    evidence_posture: Literal["VERIFIED", "PARTIAL", "DERIVED", "PROVISIONAL_UNVERIFIED", "MISSING", "TAMPERED"]
    evidence_complete: bool = True
    is_duplicate_replay: bool = False
    engine_degraded: bool = False
    evaluation_latency_ms: float
    actual_execution_outcome: str = "PENDING"
    backend_mutated: bool = False
    approval_id: str | None = None
    lease_id: str | None = None
    incident_id: str | None = None
    disclosure: str
    created_at_utc: datetime


class IdempotencyLedgerRecord(StrictDefenseModel):
    idempotency_key: str
    action_id: str
    decision_id: str
    action_fingerprint_sha256: str
    agent_instance_id: str
    service_identity_id: str | None = None
    session_id: str
    run_id: str
    requested_tool: str
    requested_operation: str
    resource_id: str
    policy_version: str
    expires_at_utc: datetime
    created_at_utc: datetime


class ApprovalRequestRecord(StrictDefenseModel):
    approval_id: str
    decision_id: str
    action_id: str
    run_id: str
    session_id: str
    requested_by_agent: str
    service_identity_id: str | None = None
    requested_tool: str
    requested_operation: str
    resource_id: str
    action_fingerprint_sha256: str
    policy_id: str
    policy_version: str
    grant_id: str | None = None
    status: ApprovalStatus
    non_overridable: bool = False
    reason_codes: tuple[str, ...] = ()
    envelope_json: dict[str, Any] = Field(default_factory=dict)
    expires_at_utc: datetime
    created_at_utc: datetime
    updated_at_utc: datetime


class ApprovalDecisionRecord(StrictDefenseModel):
    approval_decision_id: str
    approval_id: str
    approver_identity: str
    verdict: Literal["APPROVED", "REJECTED", "CANCELLED"]
    reason: str
    action_fingerprint_sha256: str
    decided_at_utc: datetime


class ExecutionLeaseRecord(StrictDefenseModel):
    lease_id: str
    decision_id: str
    approval_id: str | None = None
    action_id: str
    action_fingerprint_sha256: str
    agent_instance_id: str
    service_identity_id: str | None = None
    session_id: str
    run_id: str
    requested_tool: str
    requested_operation: str
    resource_id: str
    policy_version: str
    lease_token_sha256: str
    status: LeaseStatus
    issued_at_utc: datetime
    expires_at_utc: datetime
    consumed_at_utc: datetime | None = None


class ContainmentActionRecord(StrictDefenseModel):
    containment_id: str
    run_id: str
    target_type: ContainmentTargetType
    target_id: str
    action_type: ContainmentActionType
    status: ContainmentStatus
    restricted_capabilities: tuple[str, ...] = ()
    affected_agents: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    swarm_evidence_status: str = "VERIFIED"
    initiated_by: str
    synthetic_only: bool = True
    notes: str = ""
    created_at_utc: datetime
    resumed_at_utc: datetime | None = None
    resumed_by: str | None = None


class DefenseEvidenceReference(StrictDefenseModel):
    reference_id: str
    decision_id: str | None = None
    approval_id: str | None = None
    containment_id: str | None = None
    run_id: str
    event_id: str | None = None
    incident_id: str | None = None
    audit_id: str | None = None
    evidence_class: str
    integrity: str
    summary: str = ""
    created_at_utc: datetime
