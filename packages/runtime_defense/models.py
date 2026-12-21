# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Typed pre-execution action envelope and simulated decision models for ABBX Runtime Defense."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from enum import StrEnum
from typing import Literal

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
    # Reserved for future active enforcement phase — unavailable in this foundation batch:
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
        material = {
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
