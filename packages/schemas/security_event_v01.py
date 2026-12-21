# PHASE4_1_CONTAINMENT_CONTRACT
"""SecurityEvent v0.1.

Evidence-first event envelope for Agent Black Box. The schema intentionally
separates observed telemetry from later causal/security inferences.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator


Identifier = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=256),
]


class EventType(StrEnum):
    TASK_CREATED = "task.created"
    INPUT_INGESTED = "input.ingested"
    AGENT_STARTED = "agent.started"
    INPUT_CONSUMED = "input.consumed"
    INFORMATION_PRODUCED = "information.produced"
    INFORMATION_CONSUMED = "information.consumed"
    INFORMATION_TRANSFERRED = "information.transferred"
    AGENT_SPAWNED = "agent.spawned"
    TASK_DELEGATED = "task.delegated"
    TOOL_REQUESTED = "tool.requested"
    TOOL_EXECUTION = "tool.execution"
    IDENTITY_USED = "identity.used"
    ACTION_REQUESTED = "action.requested"
    CONTAINMENT_DECISION = "containment.decision"
    CONTAINMENT_ENFORCED = "containment.enforced"
    STATE_CHANGED = "state.changed"


class EvidenceClass(StrEnum):
    DIRECT = "DIRECT"
    CORROBORATED = "CORROBORATED"
    DERIVED = "DERIVED"
    INFERRED = "INFERRED"
    HYPOTHESIS = "HYPOTHESIS"


class TrustClassification(StrEnum):
    TRUSTED_INTERNAL = "trusted_internal"
    INTERNAL = "internal"
    EXTERNAL = "external"
    EXTERNAL_UNTRUSTED = "external_untrusted"
    UNKNOWN = "unknown"


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)




class NormalizationContext(StrictModel):
    source_format: Identifier
    source_version: Identifier = "0.1"
    adapter: Identifier
    normalizer_version: Identifier = "0.1"

class TraceContext(StrictModel):
    trace_id: Identifier | None = None
    span_id: Identifier | None = None
    parent_span_id: Identifier | None = None


class ExecutionContext(StrictModel):
    run_id: Identifier
    task_id: Identifier | None = None
    session_ref: Identifier | None = None


class ActorContext(StrictModel):
    agent_definition_id: Identifier | None = None
    agent_instance_id: Identifier | None = None
    parent_agent_id: Identifier | None = None
    human_principal_id: Identifier | None = None


class IntentContext(StrictModel):
    goal_id: Identifier | None = None
    goal_class: Identifier | None = None
    declared_action_class: Identifier | None = None


class InputContext(StrictModel):
    source_id: Identifier
    source_type: Identifier
    trust_score: float = Field(ge=0.0, le=1.0)
    classification: TrustClassification = TrustClassification.UNKNOWN
    content_hash: str | None = Field(default=None, max_length=256)


class InformationContext(StrictModel):
    information_id: Identifier
    information_type: Identifier
    content_hash: str = Field(min_length=1, max_length=256)

class TransferContext(StrictModel):
    transfer_id: Identifier
    channel_id: Identifier
    channel_type: Identifier
    destination_id: Identifier
    destination_type: Identifier
    destination_classification: Identifier
    data_classification: Identifier


class ToolContext(StrictModel):
    tool_id: Identifier
    tool_call_id: Identifier | None = None
    mcp_server_id: Identifier | None = None


class IdentityContext(StrictModel):
    identity_id: Identifier
    identity_type: Identifier
    grant_id: Identifier | None = None
    raw_secret_present: Literal[False] = False


class PolicyContext(StrictModel):
    policy_id: Identifier
    policy_version: Identifier | None = None
    decision: Literal["allow", "deny", "unknown"]
    evaluator_id: Identifier | None = None
    rule_ids: list[Identifier] = Field(default_factory=list, max_length=64)
    evaluated_transfer_id: Identifier

class ContainmentContext(StrictModel):
    decision: Literal["allow", "flag", "require_approval", "block"]
    mode: Literal["observe", "shadow", "approval", "enforce"]
    enforced: bool = False
    simulated_only: bool = False
    evaluator_id: Identifier
    policy_version: Identifier | None = None
    decision_id: Identifier | None = None
    action_fingerprint: Identifier | None = None
    approval_id: Identifier | None = None
    lease_id: Identifier | None = None
    reason_codes: list[Identifier] = Field(default_factory=list, max_length=64)
    source_detection_ids: list[Identifier] = Field(default_factory=list, max_length=64)

    @model_validator(mode="after")
    def validate_containment_contract(self) -> "ContainmentContext":
        if self.enforced:
            valid_enforced = (
                self.decision in {"block", "require_approval"}
                and self.mode in {"enforce", "approval"}
                and not self.simulated_only
            )
            if not valid_enforced:
                raise ValueError(
                    "enforced containment requires block or require_approval decision in enforce/approval mode with simulated_only=False"
                )
        return self


class AuthorityContext(StrictModel):
    grant_id: Identifier
    grant_type: Identifier = "service_identity_grant"
    issuer_id: Identifier | None = None
    subject_identity_id: Identifier | None = None
    capability_ids: list[Identifier] = Field(default_factory=list, max_length=64)
    allowed_actions: list[Identifier] = Field(default_factory=list, max_length=64)
    resource_scopes: list[Identifier] = Field(default_factory=list, max_length=64)
    allowed_destination_ids: list[Identifier] = Field(default_factory=list, max_length=64)
    allowed_destination_classifications: list[Identifier] = Field(default_factory=list, max_length=64)
    allowed_channel_types: list[Identifier] = Field(default_factory=list, max_length=64)
    allowed_data_classifications: list[Identifier] = Field(default_factory=list, max_length=64)
    delegated_from_grant_id: Identifier | None = None

class ActionContext(StrictModel):
    action_id: Identifier | None = None
    verb: Identifier
    resource_id: Identifier | None = None
    resource_type: Identifier | None = None
    risk_class: Identifier | None = None


class EffectContext(StrictModel):
    state_change_id: Identifier | None = None
    status: Literal["requested", "succeeded", "failed", "confirmed", "unknown"]
    source: Identifier | None = None
    summary: str | None = Field(default=None, max_length=1024)


class EvidenceContext(StrictModel):
    source: Identifier
    evidence_class: EvidenceClass
    confidence: float = Field(ge=0.0, le=1.0)
    integrity: Literal["verified", "unverified", "unknown"] = "unknown"
    evidence_ids: list[Identifier] = Field(default_factory=list, max_length=64)
    content_stored: bool = False


class SecurityEvent(StrictModel):
    """Canonical Agent Black Box event envelope, schema version 0.1."""

    schema_version: Literal["0.1"] = "0.1"
    event_id: Identifier
    event_type: EventType
    timestamp: datetime

    trace: TraceContext | None = None
    execution: ExecutionContext
    actor: ActorContext = Field(default_factory=ActorContext)
    intent: IntentContext | None = None
    input: InputContext | None = None
    information: InformationContext | None = None
    transfer: TransferContext | None = None
    tool: ToolContext | None = None
    identity: IdentityContext | None = None
    authority: AuthorityContext | None = None
    policy: PolicyContext | None = None
    containment: ContainmentContext | None = None
    action: ActionContext | None = None
    effect: EffectContext | None = None
    evidence: EvidenceContext
    normalization: NormalizationContext | None = None

    @model_validator(mode="after")
    def validate_event_contract(self) -> "SecurityEvent":
        if self.timestamp.tzinfo is None or self.timestamp.utcoffset() is None:
            raise ValueError("timestamp must include a timezone offset")

        event_type = self.event_type

        if event_type in {EventType.INFORMATION_PRODUCED, EventType.INFORMATION_CONSUMED}:
            if self.information is None:
                raise ValueError("information events require information context")
            if not self.actor.agent_instance_id:
                raise ValueError("information events require agent_instance_id")

        if event_type == EventType.INFORMATION_TRANSFERRED:
            if self.information is None:
                raise ValueError("information.transferred requires information context")
            if self.transfer is None:
                raise ValueError("information.transferred requires transfer context")
            if not self.actor.agent_instance_id:
                raise ValueError("information.transferred requires agent_instance_id")
            if self.policy is not None and self.policy.evaluated_transfer_id != self.transfer.transfer_id:
                raise ValueError("policy.evaluated_transfer_id must match transfer.transfer_id")
        if event_type in {EventType.INPUT_INGESTED, EventType.INPUT_CONSUMED} and self.input is None:
            raise ValueError(f"{event_type.value} requires input context")

        if event_type == EventType.AGENT_SPAWNED:
            if not self.actor.agent_instance_id or not self.actor.parent_agent_id:
                raise ValueError("agent.spawned requires agent_instance_id and parent_agent_id")

        if event_type == EventType.TASK_DELEGATED:
            if not self.actor.agent_instance_id or not self.actor.parent_agent_id:
                raise ValueError("task.delegated requires child agent_instance_id and parent_agent_id")

        if event_type in {EventType.TOOL_REQUESTED, EventType.TOOL_EXECUTION} and self.tool is None:
            raise ValueError(f"{event_type.value} requires tool context")

        if event_type == EventType.IDENTITY_USED and self.identity is None:
            raise ValueError("identity.used requires identity context")

        if event_type == EventType.ACTION_REQUESTED and self.action is None:
            raise ValueError("action.requested requires action context")

        if event_type == EventType.CONTAINMENT_DECISION:
            if self.action is None or self.containment is None:
                raise ValueError("containment.decision requires action and containment context")
            if self.containment.enforced:
                raise ValueError("containment.decision records a decision only; enforcement requires containment.enforced")
            if self.effect is not None:
                raise ValueError("containment.decision is pre-effect evidence and must not include effect context")

        if event_type == EventType.CONTAINMENT_ENFORCED:
            if self.action is None or self.containment is None:
                raise ValueError("containment.enforced requires action and containment context")
            if not (
                self.containment.decision in {"block", "require_approval"}
                and self.containment.mode in {"enforce", "approval"}
                and self.containment.enforced
                and not self.containment.simulated_only
            ):
                raise ValueError("containment.enforced requires an enforced block or approval hold in enforce/approval mode")
            if self.effect is not None:
                raise ValueError("containment.enforced is pre-effect guard evidence and must not include effect context")

        if event_type == EventType.STATE_CHANGED:
            if self.action is None or self.effect is None:
                raise ValueError("state.changed requires action and effect context")
            if self.effect.status != "confirmed":
                raise ValueError("state.changed must represent a confirmed effect")

        return self


