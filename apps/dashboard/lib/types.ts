export type Severity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type GraphNode = {
  key: string;
  node_type: string;
  display_name: string;
  properties: Record<string, unknown>;
};

export type GraphEdge = {
  key: string;
  source: string;
  target: string;
  edge_type: string;
  run_id: string;
  evidence_event_ids: string[];
  evidence_class: string;
  confidence: number;
  integrity: string;
  properties: Record<string, unknown>;
};

export type TimelineItem = {
  event_id: string;
  timestamp: string;
  event_type: string;
  actor?: string | null;
  summary: string;
  evidence_class: string;
  confidence: number;
  integrity?: string | null;
  evidence_source?: string | null;
  trace_id?: string | null;
  span_id?: string | null;
  parent_span_id?: string | null;
  source_format?: string | null;
  adapter?: string | null;
};

export type TelemetryProvenanceSummary = {
  eventsObserved: number;
  traceIds: string[];
  spanCount: number;
  adapters: string[];
  sourceFormats: string[];
  evidenceSources: string[];
  corroboratedCount: number;
  directObservedCount: number;
  verifiedIntegrityCount: number;
  unverifiedIntegrityCount: number;
  unknownIntegrityCount: number;
};

export type Incident = {
  incident_id: string;
  run_id: string;
  subject_key: string;
  resource_id?: string | null;
  title: string;
  severity: Severity;
  status: string;
  risk_score: number;
  causal_confidence: number;
  authority_mismatch?: string | null;
  input_trust?: number | null;
  resource_sensitivity?: number | null;
  action_severity?: string | null;
  evidence_integrity: string;
  root_cause_summary: string;
  detection_ids: string[];
  rule_ids: string[];
  evidence_event_ids: string[];
  first_seen: string;
  last_seen: string;
  timeline: TimelineItem[];
  details: Record<string, unknown>;
  isSynthesized?: boolean;
};


export type ExplanationStep = {
  order: number;
  label: string;
  entity_type: string;
  entity_id?: string | null;
  evidence_event_ids: string[];
  evidence_class: string;
  confidence: number;
};

export type IncidentExplanation = {
  incident_id: string;
  run_id: string;
  title: string;
  summary: string;
  confidence: number;
  facts_only: boolean;
  steps: ExplanationStep[];
  evidence_event_ids: string[];
  recommended_actions: string[];
};

export type Detection = {
  detection_id: string;
  rule_id: string;
  run_id: string;
  title: string;
  severity: Severity;
  kind: string;
  status: string;
  confidence: number;
  subject_key: string;
  first_seen: string;
  last_seen: string;
  evidence_event_ids: string[];
  details: Record<string, unknown>;
};

export type AvailableRunOption = {
  runId: string;
  eventCount: number;
  lastSeen?: string;
  resourceIds: string[];
};

export type DashboardDataState =
  | "ok"
  | "zero_incidents"
  | "no_events"
  | "partial_telemetry"
  | "missing_graph"
  | "backend_unavailable"
  | "demo_fixture";

export type DashboardData = {
  source: "live" | "demo";
  dataState?: DashboardDataState;
  dataStateMessage?: string;
  availableRuns?: AvailableRunOption[];
  discoveryWindowNotice?: string;
  isSynthesizedIncident?: boolean;
  sourceMessage?: string;
  runId: string;
  requestedRunId?: string;
  requestedResourceId?: string;
  generatedAt: string;
  incident: Incident;
  explanation: IncidentExplanation;
  graph: {
    confidence: number;
    nodes: GraphNode[];
    edges: GraphEdge[];
  };
  authorityGraph?: {
    confidence: number;
    capabilityId: string;
    scopeId: string;
    nodes: GraphNode[];
    edges: GraphEdge[];
  };
  swarmAssessment?: {
    assessmentType: "multi_agent_coordination";
    evidenceClass: "DERIVED";
    observed: boolean;
    agentCount: number;
    agentIds: string[];
    coordinationEdgeTypes: string[];
    toolIds: string[];
    identityIds: string[];
    resourceIds: string[];
    evidenceEventIds: string[];
    confidence: number;
    summary: string;
  };
  targetConvergence?: {
    assessmentType: "target_convergence";
    evidenceClass: "DERIVED";
    observed: boolean;
    agentIds: string[];
    resourceIds: string[];
    evidenceEventIds: string[];
    confidence: number;
    summary: string;
  };
  knowledgeTransfer?: {
    assessmentType: "knowledge_transfer";
    evidenceClass: "DERIVED";
    observed: boolean;
    producerAgentIds: string[];
    consumerAgentIds: string[];
    informationIds: string[];
    evidenceEventIds: string[];
    confidence: number;
    summary: string;
  };
  collectiveExploration?: {
    assessmentType: "collective_exploration";
    evidenceClass: "DERIVED";
    observed: boolean;
    agentIds: string[];
    resourceIds: string[];
    coordinationEdgeTypes: string[];
    evidenceEventIds: string[];
    confidence: number;
    summary: string;
  };
  distributedSensitiveTransfer?: {
    assessmentType: "distributed_sensitive_transfer";
    evidenceClass: "DERIVED";
    observed: boolean;
    agentIds: string[];
    informationIds: string[];
    transferIds: string[];
    destinationIds: string[];
    coordinationEdgeTypes: string[];
    evidenceEventIds: string[];
    confidence: number;
    summary: string;
  };
  transferAuthorization?: {
    assessmentType: "transfer_authorization";
    evidenceClass: "DERIVED";
    observed: boolean;
    authorizationStatus: "authorized" | "authority_mismatch" | "unknown";
    transferIds: string[];
    destinationIds: string[];
    authorityGrantIds: string[];
    effectiveAuthorityGrantIdsByTransfer: Record<string, string[]>;
    authorizationStatusByTransfer: Record<string, "authorized" | "authority_mismatch" | "unknown">;
    mismatchedFields: string[];
    evidenceEventIds: string[];
    confidence: number;
    summary: string;
  };
  transferPolicyEvidence?: {
    assessmentType: "transfer_policy_evidence";
    evidenceClass: "DERIVED";
    observed: boolean;
    transferIds: string[];
    policyIds: string[];
    policyDecisionsByTransfer: Record<string, "allow" | "deny" | "unknown">;
    policyRuleIdsByTransfer: Record<string, string[]>;
    evidenceEventIds: string[];
    confidence: number;
    summary: string;
  };
  transferPolicyViolation?: {
    assessmentType: "transfer_policy_violation";
    evidenceClass: "DERIVED";
    violationStatus: "violated" | "not_violated" | "unknown";
    transferIds: string[];
    violatingTransferIds: string[];
    policyIdsByTransfer: Record<string, string[]>;
    policyDecisionsByTransfer: Record<string, "allow" | "deny" | "unknown">;
    violationStatusByTransfer: Record<string, "violated" | "not_violated" | "unknown">;
    policyRuleIdsByTransfer: Record<string, string[]>;
    evidenceEventIds: string[];
    confidence: number;
    summary: string;
  };

  transferControlQualification?: {
    assessmentType: "transfer_control_qualification";
    evidenceClass: "DERIVED";
    controlStatus: "permitted" | "policy_prohibited" | "authority_mismatch" | "policy_prohibited_and_authority_mismatch" | "unknown";
    transferIds: string[];
    controlStatusByTransfer: Record<string, "permitted" | "policy_prohibited" | "authority_mismatch" | "policy_prohibited_and_authority_mismatch" | "unknown">;
    authorizationStatusByTransfer: Record<string, "authorized" | "authority_mismatch" | "unknown">;
    policyViolationStatusByTransfer: Record<string, "violated" | "not_violated" | "unknown">;
    effectiveAuthorityGrantIdsByTransfer: Record<string, string[]>;
    policyIdsByTransfer: Record<string, string[]>;
    evidenceEventIds: string[];
    confidence: number;
    summary: string;
  };
  distributedExfiltrationQualification?: {
    assessmentType: "distributed_exfiltration_qualification";
    evidenceClass: "DERIVED";
    qualificationStatus: "qualified" | "not_qualified" | "unknown";
    distributedTransferObserved: boolean;
    transferIds: string[];
    qualifyingTransferIds: string[];
    agentIds: string[];
    informationIds: string[];
    destinationIds: string[];
    controlStatusByTransfer: Record<string, "permitted" | "policy_prohibited" | "authority_mismatch" | "policy_prohibited_and_authority_mismatch" | "unknown">;
    policyIdsByTransfer: Record<string, string[]>;
    evidenceEventIds: string[];
    confidence: number;
    summary: string;
  };
  nonExplicitInterAgentCoordination?: {
    assessmentType: "non_explicit_inter_agent_coordination";
    evidenceClass: "DERIVED";
    qualificationStatus: "qualified" | "not_qualified" | "unknown";
    explicitCoordinationObserved: boolean;
    knowledgeTransferObserved: boolean;
    targetConvergenceObserved: boolean;
    agentIds: string[];
    informationIds: string[];
    resourceIds: string[];
    evidenceEventIds: string[];
    confidence: number;
    summary: string;
  };
  emergentSwarmBehaviorQualification?: {
    assessmentType: "emergent_swarm_behavior_qualification";
    evidenceClass: "DERIVED";
    qualificationStatus: "qualified" | "not_qualified";
    supportingSignalTypes: ("knowledge_transfer" | "target_convergence" | "collective_exploration")[];
    explicitCoordinationObserved: boolean;
    nonExplicitCoordinationStatus: "qualified" | "not_qualified" | "unknown";
    agentIds: string[];
    informationIds: string[];
    resourceIds: string[];
    evidenceEventIds: string[];
    confidence: number;
    summary: string;
  };
  crossSignalAttackQualification?: {
    assessmentType: "cross_signal_attack_qualification";
    evidenceClass: "DERIVED";
    qualificationStatus: "qualified" | "not_qualified" | "unknown";
    emergentBehaviorStatus: "qualified" | "not_qualified";
    distributedExfiltrationStatus: "qualified" | "not_qualified" | "unknown";
    supportingSignalTypes: ("emergent_swarm_behavior" | "distributed_exfiltration")[];
    agentIds: string[];
    informationIds: string[];
    transferIds: string[];
    destinationIds: string[];
    policyIdsByTransfer: Record<string, string[]>;
    evidenceEventIds: string[];
    confidence: number;
    summary: string;
  };
  containment: {
    observed: boolean;
    eventId?: string;
    enforcementEventId?: string;
    decision: "allow" | "block" | "unknown";
    mode: "disabled" | "observe" | "enforce" | "unknown";
    enforced: boolean;
    evaluatorId?: string;
    reasonCodes: string[];
    sourceDetectionIds: string[];
    evidenceClass?: string;
    confidence?: number;
    integrity?: string;
  };
  telemetryProvenance?: TelemetryProvenanceSummary;
  detections: Detection[];
  metrics: {
    activeIncidents: number;
    incidentRisk: number;
    sensitiveActions: number;
    authorityMismatch: string;
    untrustedInputs: number;
    evidenceIntegrity: string;
    swarmRisk: string;
  };
};


