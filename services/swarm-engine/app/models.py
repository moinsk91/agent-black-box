from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class GraphNodeView(BaseModel):
    key: str
    node_type: str
    display_name: str
    properties: dict[str, object] = Field(default_factory=dict)


class GraphEdgeView(BaseModel):
    key: str
    source: str
    target: str
    edge_type: str
    run_id: str
    evidence_event_ids: list[str]
    evidence_class: str
    confidence: float
    integrity: str
    properties: dict[str, object] = Field(default_factory=dict)


class RunGraphResponse(BaseModel):
    run_id: str
    nodes: list[GraphNodeView]
    edges: list[GraphEdgeView]


class CoordinationAssessment(BaseModel):
    assessment_type: Literal["multi_agent_coordination"] = "multi_agent_coordination"
    evidence_class: Literal["DERIVED"] = "DERIVED"
    observed: bool
    agent_count: int
    agent_ids: list[str]
    coordination_edge_types: list[str]
    tool_ids: list[str]
    identity_ids: list[str]
    resource_ids: list[str]
    evidence_event_ids: list[str]
    confidence: float
    summary: str


class TargetConvergenceAssessment(BaseModel):
    assessment_type: Literal["target_convergence"] = "target_convergence"
    evidence_class: Literal["DERIVED"] = "DERIVED"
    observed: bool
    agent_ids: list[str]
    resource_ids: list[str]
    evidence_event_ids: list[str]
    confidence: float
    summary: str

class KnowledgeTransferAssessment(BaseModel):
    assessment_type: Literal["knowledge_transfer"] = "knowledge_transfer"
    evidence_class: Literal["DERIVED"] = "DERIVED"
    observed: bool
    producer_agent_ids: list[str]
    consumer_agent_ids: list[str]
    information_ids: list[str]
    evidence_event_ids: list[str]
    confidence: float
    summary: str


class CollectiveExplorationAssessment(BaseModel):
    assessment_type: Literal["collective_exploration"] = "collective_exploration"
    evidence_class: Literal["DERIVED"] = "DERIVED"
    observed: bool
    agent_ids: list[str]
    resource_ids: list[str]
    coordination_edge_types: list[str]
    evidence_event_ids: list[str]
    confidence: float
    summary: str


class DistributedSensitiveTransferAssessment(BaseModel):
    assessment_type: Literal["distributed_sensitive_transfer"] = "distributed_sensitive_transfer"
    evidence_class: Literal["DERIVED"] = "DERIVED"
    observed: bool
    agent_ids: list[str]
    information_ids: list[str]
    transfer_ids: list[str]
    destination_ids: list[str]
    coordination_edge_types: list[str]
    evidence_event_ids: list[str]
    evidence_event_ids_by_transfer: dict[str, list[str]] = Field(default_factory=dict)
    confidence_by_transfer: dict[str, float] = Field(default_factory=dict)
    confidence: float
    summary: str


class RunSwarmAssessmentResponse(BaseModel):
    run_id: str
    assessment: CoordinationAssessment



class RunTargetConvergenceResponse(BaseModel):
    run_id: str
    assessment: TargetConvergenceAssessment



class RunKnowledgeTransferResponse(BaseModel):
    run_id: str
    assessment: KnowledgeTransferAssessment



class RunCollectiveExplorationResponse(BaseModel):
    run_id: str
    assessment: CollectiveExplorationAssessment



class RunDistributedSensitiveTransferResponse(BaseModel):
    run_id: str
    assessment: DistributedSensitiveTransferAssessment


class TransferAuthorizationAssessment(BaseModel):
    assessment_type: Literal["transfer_authorization"] = "transfer_authorization"
    evidence_class: Literal["DERIVED"] = "DERIVED"
    observed: bool
    authorization_status: Literal["authorized", "authority_mismatch", "unknown"]
    transfer_ids: list[str]
    destination_ids: list[str]
    authority_grant_ids: list[str]
    effective_authority_grant_ids_by_transfer: dict[str, list[str]] = Field(default_factory=dict)
    authorization_status_by_transfer: dict[str, Literal["authorized", "authority_mismatch", "unknown"]] = Field(default_factory=dict)
    mismatched_fields: list[str]
    evidence_event_ids: list[str]
    evidence_event_ids_by_transfer: dict[str, list[str]] = Field(default_factory=dict)
    confidence_by_transfer: dict[str, float] = Field(default_factory=dict)
    confidence: float
    summary: str


class RunTransferAuthorizationResponse(BaseModel):
    run_id: str
    assessment: TransferAuthorizationAssessment

class TransferPolicyEvidenceAssessment(BaseModel):
    assessment_type: Literal["transfer_policy_evidence"] = "transfer_policy_evidence"
    evidence_class: Literal["DERIVED"] = "DERIVED"
    observed: bool
    transfer_ids: list[str]
    policy_ids: list[str]
    policy_decisions_by_transfer: dict[str, Literal["allow", "deny", "unknown"]] = Field(default_factory=dict)
    policy_rule_ids_by_transfer: dict[str, list[str]] = Field(default_factory=dict)
    evidence_event_ids: list[str]
    confidence: float
    summary: str

class RunTransferPolicyEvidenceResponse(BaseModel):
    run_id: str
    assessment: TransferPolicyEvidenceAssessment

class TransferPolicyViolationAssessment(BaseModel):
    assessment_type: Literal["transfer_policy_violation"] = "transfer_policy_violation"
    evidence_class: Literal["DERIVED"] = "DERIVED"
    violation_status: Literal["violated", "not_violated", "unknown"]
    transfer_ids: list[str]
    violating_transfer_ids: list[str]
    policy_ids_by_transfer: dict[str, list[str]] = Field(default_factory=dict)
    policy_decisions_by_transfer: dict[str, Literal["allow", "deny", "unknown"]] = Field(default_factory=dict)
    violation_status_by_transfer: dict[str, Literal["violated", "not_violated", "unknown"]] = Field(default_factory=dict)
    policy_rule_ids_by_transfer: dict[str, list[str]] = Field(default_factory=dict)
    evidence_event_ids: list[str]
    evidence_event_ids_by_transfer: dict[str, list[str]] = Field(default_factory=dict)
    confidence_by_transfer: dict[str, float] = Field(default_factory=dict)
    confidence: float
    summary: str


class RunTransferPolicyViolationResponse(BaseModel):
    run_id: str
    assessment: TransferPolicyViolationAssessment

class TransferControlQualificationAssessment(BaseModel):
    assessment_type: Literal["transfer_control_qualification"] = "transfer_control_qualification"
    evidence_class: Literal["DERIVED"] = "DERIVED"
    control_status: Literal[
        "permitted",
        "policy_prohibited",
        "authority_mismatch",
        "policy_prohibited_and_authority_mismatch",
        "unknown",
    ]
    transfer_ids: list[str]
    control_status_by_transfer: dict[str, Literal[
        "permitted",
        "policy_prohibited",
        "authority_mismatch",
        "policy_prohibited_and_authority_mismatch",
        "unknown",
    ]] = Field(default_factory=dict)
    authorization_status_by_transfer: dict[
        str, Literal["authorized", "authority_mismatch", "unknown"]
    ] = Field(default_factory=dict)
    policy_violation_status_by_transfer: dict[
        str, Literal["violated", "not_violated", "unknown"]
    ] = Field(default_factory=dict)
    effective_authority_grant_ids_by_transfer: dict[str, list[str]] = Field(default_factory=dict)
    policy_ids_by_transfer: dict[str, list[str]] = Field(default_factory=dict)
    evidence_event_ids: list[str]
    evidence_event_ids_by_transfer: dict[str, list[str]] = Field(default_factory=dict)
    confidence_by_transfer: dict[str, float] = Field(default_factory=dict)
    confidence: float
    summary: str


class RunTransferControlQualificationResponse(BaseModel):
    run_id: str
    assessment: TransferControlQualificationAssessment

class DistributedExfiltrationQualificationAssessment(BaseModel):
    assessment_type: Literal["distributed_exfiltration_qualification"] = "distributed_exfiltration_qualification"
    evidence_class: Literal["DERIVED"] = "DERIVED"
    qualification_status: Literal["qualified", "not_qualified", "unknown"]
    distributed_transfer_observed: bool
    transfer_ids: list[str]
    qualifying_transfer_ids: list[str]
    agent_ids: list[str]
    information_ids: list[str]
    destination_ids: list[str]
    control_status_by_transfer: dict[str, Literal[
        "permitted",
        "policy_prohibited",
        "authority_mismatch",
        "policy_prohibited_and_authority_mismatch",
        "unknown",
    ]] = Field(default_factory=dict)
    policy_ids_by_transfer: dict[str, list[str]] = Field(default_factory=dict)
    evidence_event_ids: list[str]
    evidence_event_ids_by_transfer: dict[str, list[str]] = Field(default_factory=dict)
    confidence_by_transfer: dict[str, float] = Field(default_factory=dict)
    confidence: float
    summary: str


class RunDistributedExfiltrationQualificationResponse(BaseModel):
    run_id: str
    assessment: DistributedExfiltrationQualificationAssessment

class NonExplicitInterAgentCoordinationAssessment(BaseModel):
    assessment_type: Literal["non_explicit_inter_agent_coordination"] = "non_explicit_inter_agent_coordination"
    evidence_class: Literal["DERIVED"] = "DERIVED"
    qualification_status: Literal["qualified", "not_qualified", "unknown"]
    explicit_coordination_observed: bool
    knowledge_transfer_observed: bool
    target_convergence_observed: bool
    agent_ids: list[str]
    information_ids: list[str]
    resource_ids: list[str]
    evidence_event_ids: list[str]
    confidence: float
    summary: str


class RunNonExplicitInterAgentCoordinationResponse(BaseModel):
    run_id: str
    assessment: NonExplicitInterAgentCoordinationAssessment

class EmergentSwarmBehaviorQualificationAssessment(BaseModel):
    assessment_type: Literal["emergent_swarm_behavior_qualification"] = "emergent_swarm_behavior_qualification"
    evidence_class: Literal["DERIVED"] = "DERIVED"
    qualification_status: Literal["qualified", "not_qualified"]
    supporting_signal_types: list[Literal[
        "knowledge_transfer",
        "target_convergence",
        "collective_exploration",
    ]]
    explicit_coordination_observed: bool
    non_explicit_coordination_status: Literal["qualified", "not_qualified", "unknown"]
    agent_ids: list[str]
    information_ids: list[str]
    resource_ids: list[str]
    evidence_event_ids: list[str]
    confidence: float
    summary: str


class RunEmergentSwarmBehaviorQualificationResponse(BaseModel):
    run_id: str
    assessment: EmergentSwarmBehaviorQualificationAssessment



class CrossSignalAttackQualificationAssessment(BaseModel):
    assessment_type: Literal["cross_signal_attack_qualification"] = "cross_signal_attack_qualification"
    evidence_class: Literal["DERIVED"] = "DERIVED"
    qualification_status: Literal["qualified", "not_qualified", "unknown"]
    emergent_behavior_status: Literal["qualified", "not_qualified"]
    distributed_exfiltration_status: Literal["qualified", "not_qualified", "unknown"]
    supporting_signal_types: list[Literal[
        "emergent_swarm_behavior",
        "distributed_exfiltration",
    ]]
    agent_ids: list[str]
    information_ids: list[str]
    transfer_ids: list[str]
    destination_ids: list[str]
    policy_ids_by_transfer: dict[str, list[str]] = Field(default_factory=dict)
    evidence_event_ids: list[str]
    confidence: float
    summary: str


class RunCrossSignalAttackQualificationResponse(BaseModel):
    run_id: str
    assessment: CrossSignalAttackQualificationAssessment
