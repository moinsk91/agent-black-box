import { demoDashboardData } from "./demo-data";
import type {
  AvailableRunOption,
  DashboardData,
  DashboardDataState,
  Detection,
  Incident,
  IncidentExplanation,
  GraphEdge,
  GraphNode,
  RuntimeDefenseDashboardPayload,
  TimelineItem
} from "./types";

const incidentBase = process.env.ABB_INCIDENT_ENGINE_URL ?? "http://localhost:8800";
const apiBase = process.env.ABB_API_URL ?? "http://localhost:8000";
const graphBase = process.env.ABB_GRAPH_BUILDER_URL ?? "http://localhost:8600";
const detectionBase = process.env.ABB_DETECTION_ENGINE_URL ?? "http://localhost:8700";
const swarmBase = process.env.ABB_SWARM_ENGINE_URL ?? "http://localhost:8900";
const defaultRunId = process.env.DASHBOARD_RUN_ID ?? "run_invoice_001";
const defaultResourceId = process.env.DASHBOARD_RESOURCE_ID ?? "invoice_7281";
const allowDemoFallback =
  (process.env.APP_ENV ?? "development").trim().toLowerCase() !== "production" &&
  (process.env.DASHBOARD_ALLOW_DEMO_FALLBACK ?? "true").toLowerCase() === "true";
// Local services may need time to respond after a cold Docker start. Bound the timeout.
const configuredTimeout = Number(process.env.DASHBOARD_UPSTREAM_TIMEOUT_MS ?? "8000");
const upstreamTimeoutMs = Number.isFinite(configuredTimeout)
  ? Math.max(1000, Math.min(30000, configuredTimeout))
  : 8000;
const isProductionRuntime = (process.env.APP_ENV ?? "development").trim().toLowerCase() === "production";
const configuredInternalServiceToken = process.env.ABB_INTERNAL_SERVICE_TOKEN_DASHBOARD ?? "service_dev_dashboard";
const internalTenantId = process.env.ABB_TENANT_ID ?? "tenant_dev";

// Fail closed in production: never send the development token upstream, and never demo-fallback.
function resolveInternalServiceToken(): string {
  const token = configuredInternalServiceToken.trim();
  if (isProductionRuntime) {
    const lowered = token.toLowerCase();
    if (token.length < 24 || lowered.startsWith("service_dev_") || lowered.includes("change_me") || lowered.includes("changeme")) {
      throw new Error("ABB_INTERNAL_SERVICE_TOKEN_DASHBOARD must be a non-default secret of at least 24 characters in production");
    }
  }
  return token;
}

type ContainmentEvent = {
  event_id: string;
  event_type: string;
  timestamp?: string;
  execution?: {
    run_id?: string;
    task_id?: string | null;
    session_ref?: string | null;
  } | null;
  actor?: {
    agent_definition_id?: string | null;
    agent_instance_id?: string | null;
    parent_agent_id?: string | null;
    human_principal_id?: string | null;
  } | null;
  trace?: {
    trace_id?: string | null;
    span_id?: string | null;
    parent_span_id?: string | null;
  } | null;
  action?: {
    verb?: string | null;
    resource_id?: string | null;
    resource_type?: string | null;
  } | null;
  containment?: {
    decision: "allow" | "block" | "flag" | "require_approval";
    mode: "observe" | "enforce" | "shadow" | "approval";
    enforced: boolean;
    evaluator_id: string;
    reason_codes: string[];
    source_detection_ids: string[];
  } | null;
  evidence: {
    source?: string | null;
    evidence_class: string;
    confidence: number;
    integrity: string;
    evidence_ids?: string[];
  };
  normalization?: {
    source_format?: string | null;
    source_version?: string | null;
    adapter?: string | null;
    normalizer_version?: string | null;
  } | null;
};

function stripResourcePrefix(resourceId: string): string {
  const idx = resourceId.indexOf("_");
  return idx > 0 ? resourceId : resourceId;
}

function buildAvailableRuns(
  events: ContainmentEvent[],
  activeLiveRun?: { runId: string; resourceId?: string | null; lastSeen?: string }
): AvailableRunOption[] {
  const byRun = new Map<
    string,
    { count: number; lastSeen?: string; resources: Set<string> }
  >();

  for (const ev of events) {
    const rId = ev.execution?.run_id?.trim();
    if (!rId) continue;
    let entry = byRun.get(rId);
    if (!entry) {
      entry = { count: 0, lastSeen: ev.timestamp, resources: new Set<string>() };
      byRun.set(rId, entry);
    }
    entry.count += 1;
    if (ev.timestamp && (!entry.lastSeen || ev.timestamp > entry.lastSeen)) {
      entry.lastSeen = ev.timestamp;
    }
    const resId = ev.action?.resource_id?.trim();
    if (resId) {
      entry.resources.add(stripResourcePrefix(resId));
    }
  }

  if (activeLiveRun && activeLiveRun.runId) {
    let entry = byRun.get(activeLiveRun.runId);
    if (!entry) {
      entry = {
        count: 0,
        lastSeen: activeLiveRun.lastSeen,
        resources: new Set<string>()
      };
      byRun.set(activeLiveRun.runId, entry);
    }
    if (activeLiveRun.resourceId) {
      entry.resources.add(activeLiveRun.resourceId);
    }
  }

  return Array.from(byRun.entries())
    .map(([rId, info]) => ({
      runId: rId,
      eventCount: info.count,
      lastSeen: info.lastSeen,
      resourceIds: Array.from(info.resources)
    }))
    .sort((a, b) => (b.lastSeen ?? "").localeCompare(a.lastSeen ?? ""));
}

async function getJson<T>(url: string): Promise<T> {
  const response = await fetch(url, {
    cache: "no-store",
    signal: AbortSignal.timeout(upstreamTimeoutMs),
    headers: {
      "X-AgentBB-Service-Token": resolveInternalServiceToken(),
      "X-AgentBB-Service-Identity": "dashboard",
      "X-AgentBB-Tenant-Id": internalTenantId
    }
  });
  if (!response.ok) throw new Error(`Upstream HTTP ${response.status}`);
  return (await response.json()) as T;
}

export async function loadDashboardData(
  runId = defaultRunId,
  resourceId = defaultResourceId,
  options?: { preferLiveEmpty?: boolean }
): Promise<DashboardData> {
  const preferLiveEmpty = Boolean(options?.preferLiveEmpty);
  try {
    let graphFetchFailed = false;
    const [incidentResponse, graphResponse, detectionResponse] = await Promise.all([
      getJson<{ run_id: string; incidents: Incident[] }>(`${incidentBase}/v1/runs/${encodeURIComponent(runId)}/incidents`),
      getJson<{ run_id: string; confidence: number; nodes: GraphNode[]; edges: GraphEdge[] }>(`${graphBase}/v1/runs/${encodeURIComponent(runId)}/causal-path?resource_id=${encodeURIComponent(resourceId)}`).catch(async () => {
        try {
          const fullGraph = await getJson<{ run_id: string; nodes: GraphNode[]; edges: GraphEdge[] }>(
            `${graphBase}/v1/runs/${encodeURIComponent(runId)}/graph`
          );
          const minEdgeConfidence =
            fullGraph.edges.length > 0
              ? Math.min(...fullGraph.edges.map((edge) => edge.confidence ?? 1))
              : fullGraph.nodes.length > 0
                ? 1
                : 0;
          return {
            run_id: fullGraph.run_id ?? runId,
            confidence: minEdgeConfidence,
            nodes: fullGraph.nodes ?? [],
            edges: fullGraph.edges ?? []
          };
        } catch {
          graphFetchFailed = true;
          return { run_id: runId, confidence: 0, nodes: [] as GraphNode[], edges: [] as GraphEdge[] };
        }
      }),
      getJson<{ run_id: string; detections: Detection[] }>(`${detectionBase}/v1/runs/${encodeURIComponent(runId)}/detections`)
    ]);

    let eventResponse: ContainmentEvent[] = [];
    let eventsEndpointAvailable = true;
    try {
      eventResponse = await getJson<ContainmentEvent[]>(
        `${apiBase}/v1/events?run_id=${encodeURIComponent(runId)}&limit=500`
      );
    } catch {
      // Containment telemetry is optional for historical Phase 1-3 runs.
      eventsEndpointAvailable = false;
      eventResponse = [];
    }

    let recentEventsCatalog: ContainmentEvent[] = [];
    try {
      recentEventsCatalog = await getJson<ContainmentEvent[]>(
        `${apiBase}/v1/events?limit=200`
      );
    } catch {
      recentEventsCatalog = [];
    }

    let authorityResponse: { run_id: string; capability_id: string; scope_id: string; confidence: number; nodes: GraphNode[]; edges: GraphEdge[] } | undefined;
    try {
      authorityResponse = await getJson<{ run_id: string; capability_id: string; scope_id: string; confidence: number; nodes: GraphNode[]; edges: GraphEdge[] }>(`${graphBase}/v1/runs/${encodeURIComponent(runId)}/authority-path?capability_id=invoice.delete&scope_id=invoice`);
    } catch {
      const authorityNodeTypes = new Set([
        "Task",
        "Agent",
        "Tool",
        "Identity",
        "AuthorityGrant",
        "Capability",
        "ResourceScope",
        "Resource"
      ]);
      const authorityEdgeTypes = new Set([
        "ASSIGNED_TO",
        "DELEGATED",
        "INVOKED",
        "USED_IDENTITY",
        "GRANTED",
        "ALLOWS",
        "SCOPED_TO",
        "TARGETED"
      ]);
      const hasObservedAuthorityNode = graphResponse.nodes.some(
        (node) => node.node_type === "AuthorityGrant" || node.node_type === "Identity"
      );
      if (hasObservedAuthorityNode) {
        const authEdges = graphResponse.edges.filter((edge) =>
          authorityEdgeTypes.has(edge.edge_type)
        );
        const referencedNodeKeys = new Set<string>();
        for (const edge of authEdges) {
          referencedNodeKeys.add(edge.source);
          referencedNodeKeys.add(edge.target);
        }
        const authNodes = graphResponse.nodes.filter(
          (node) =>
            authorityNodeTypes.has(node.node_type) &&
            (referencedNodeKeys.size === 0 || referencedNodeKeys.has(node.key))
        );
        const capNode = graphResponse.nodes.find((node) => node.node_type === "Capability");
        const scopeNode = graphResponse.nodes.find((node) => node.node_type === "ResourceScope");
        const capabilityId = String(
          capNode?.properties?.capability_id ?? capNode?.display_name ?? "observed"
        );
        const rawScopes = capNode?.properties?.resource_scopes;
        const scopeId = String(
          scopeNode?.properties?.scope_id ??
            (Array.isArray(rawScopes) && rawScopes.length > 0 ? rawScopes[0] : "observed")
        );
        const authConfidence =
          authEdges.length > 0
            ? Math.min(...authEdges.map((edge) => edge.confidence ?? 1))
            : graphResponse.confidence;
        authorityResponse = {
          run_id: runId,
          capability_id: capabilityId,
          scope_id: scopeId,
          confidence: authConfidence,
          nodes: authNodes,
          edges: authEdges
        };
      } else {
        authorityResponse = undefined;
      }
    }

    let swarmResponse: {
      run_id: string;
      assessment: {
        assessment_type: "multi_agent_coordination";
        evidence_class: "DERIVED";
        observed: boolean;
        agent_count: number;
        agent_ids: string[];
        coordination_edge_types: string[];
        tool_ids: string[];
        identity_ids: string[];
        resource_ids: string[];
        evidence_event_ids: string[];
        confidence: number;
        summary: string;
      };
    } | undefined;
    try {
      swarmResponse = await getJson<{ run_id: string; assessment: { assessment_type: "multi_agent_coordination"; evidence_class: "DERIVED"; observed: boolean; agent_count: number; agent_ids: string[]; coordination_edge_types: string[]; tool_ids: string[]; identity_ids: string[]; resource_ids: string[]; evidence_event_ids: string[]; confidence: number; summary: string; } }>(`${swarmBase}/v1/runs/${encodeURIComponent(runId)}/swarm-assessment`);
    } catch {
      swarmResponse = undefined;
    }

    let targetConvergenceResponse: {
      run_id: string;
      assessment: {
        assessment_type: "target_convergence";
        evidence_class: "DERIVED";
        observed: boolean;
        agent_ids: string[];
        resource_ids: string[];
        evidence_event_ids: string[];
        confidence: number;
        summary: string;
      };
    } | undefined;
    try {
      targetConvergenceResponse = await getJson<{ run_id: string; assessment: { assessment_type: "target_convergence"; evidence_class: "DERIVED"; observed: boolean; agent_ids: string[]; resource_ids: string[]; evidence_event_ids: string[]; confidence: number; summary: string; } }>(`${swarmBase}/v1/runs/${encodeURIComponent(runId)}/target-convergence`);
    } catch {
      targetConvergenceResponse = undefined;
    }

    let knowledgeTransferResponse: {
      run_id: string;
      assessment: {
        assessment_type: "knowledge_transfer";
        evidence_class: "DERIVED";
        observed: boolean;
        producer_agent_ids: string[];
        consumer_agent_ids: string[];
        information_ids: string[];
        evidence_event_ids: string[];
        confidence: number;
        summary: string;
      };
    } | undefined;
    try {
      knowledgeTransferResponse = await getJson<{ run_id: string; assessment: { assessment_type: "knowledge_transfer"; evidence_class: "DERIVED"; observed: boolean; producer_agent_ids: string[]; consumer_agent_ids: string[]; information_ids: string[]; evidence_event_ids: string[]; confidence: number; summary: string; } }>(`${swarmBase}/v1/runs/${encodeURIComponent(runId)}/knowledge-transfer`);
    } catch {
      knowledgeTransferResponse = undefined;
    }


    let collectiveExplorationResponse: {
      run_id: string;
      assessment: {
        assessment_type: "collective_exploration";
        evidence_class: "DERIVED";
        observed: boolean;
        agent_ids: string[];
        resource_ids: string[];
        coordination_edge_types: string[];
        evidence_event_ids: string[];
        confidence: number;
        summary: string;
      };
    } | undefined;
    try {
      collectiveExplorationResponse = await getJson<{
        run_id: string;
        assessment: {
          assessment_type: "collective_exploration";
          evidence_class: "DERIVED";
          observed: boolean;
          agent_ids: string[];
          resource_ids: string[];
          coordination_edge_types: string[];
          evidence_event_ids: string[];
          confidence: number;
          summary: string;
        };
      }>(`${swarmBase}/v1/runs/${encodeURIComponent(runId)}/collective-exploration`);
    } catch {
      collectiveExplorationResponse = undefined;
    }

    let distributedSensitiveTransferResponse: {
      run_id: string;
      assessment: {
        assessment_type: "distributed_sensitive_transfer";
        evidence_class: "DERIVED";
        observed: boolean;
        agent_ids: string[];
        information_ids: string[];
        transfer_ids: string[];
        destination_ids: string[];
        coordination_edge_types: string[];
        evidence_event_ids: string[];
        confidence: number;
        summary: string;
      };
    } | undefined;
    try {
      distributedSensitiveTransferResponse = await getJson<{
        run_id: string;
        assessment: {
          assessment_type: "distributed_sensitive_transfer";
          evidence_class: "DERIVED";
          observed: boolean;
          agent_ids: string[];
          information_ids: string[];
          transfer_ids: string[];
          destination_ids: string[];
          coordination_edge_types: string[];
          evidence_event_ids: string[];
          confidence: number;
          summary: string;
        };
      }>(`${swarmBase}/v1/runs/${encodeURIComponent(runId)}/distributed-sensitive-transfer`);
    } catch {
      distributedSensitiveTransferResponse = undefined;
    }

    type TransferAuthorizationResponse = {
      run_id: string;
      assessment: {
        assessment_type: "transfer_authorization";
        evidence_class: "DERIVED";
        observed: boolean;
        authorization_status: "authorized" | "authority_mismatch" | "unknown";
        transfer_ids: string[];
        destination_ids: string[];
        authority_grant_ids: string[];
        effective_authority_grant_ids_by_transfer: Record<string, string[]>;
        authorization_status_by_transfer: Record<string, "authorized" | "authority_mismatch" | "unknown">;
        mismatched_fields: string[];
        evidence_event_ids: string[];
        confidence: number;
        summary: string;
      };
    };

    let transferAuthorizationResponse: TransferAuthorizationResponse | undefined;
    try {
      transferAuthorizationResponse = await getJson<TransferAuthorizationResponse>(
        `${swarmBase}/v1/runs/${encodeURIComponent(runId)}/transfer-authorization`
      );
    } catch {
      transferAuthorizationResponse = undefined;
    }

    type TransferPolicyEvidenceResponse = {
      run_id: string;
      assessment: {
        assessment_type: "transfer_policy_evidence";
        evidence_class: "DERIVED";
        observed: boolean;
        transfer_ids: string[];
        policy_ids: string[];
        policy_decisions_by_transfer: Record<string, "allow" | "deny" | "unknown">;
        policy_rule_ids_by_transfer: Record<string, string[]>;
        evidence_event_ids: string[];
        confidence: number;
        summary: string;
      };
    };

    type TransferPolicyViolationResponse = {
      run_id: string;
      assessment: {
        assessment_type: "transfer_policy_violation";
        evidence_class: "DERIVED";
        violation_status: "violated" | "not_violated" | "unknown";
        transfer_ids: string[];
        violating_transfer_ids: string[];
        policy_ids_by_transfer: Record<string, string[]>;
        policy_decisions_by_transfer: Record<string, "allow" | "deny" | "unknown">;
        violation_status_by_transfer: Record<string, "violated" | "not_violated" | "unknown">;
        policy_rule_ids_by_transfer: Record<string, string[]>;
        evidence_event_ids: string[];
        confidence: number;
        summary: string;
      };
    };

    let transferPolicyEvidenceResponse: TransferPolicyEvidenceResponse | undefined;
    try {
      transferPolicyEvidenceResponse = await getJson<TransferPolicyEvidenceResponse>(
        `${swarmBase}/v1/runs/${encodeURIComponent(runId)}/transfer-policy-evidence`
      );
    } catch {
      transferPolicyEvidenceResponse = undefined;
    }
    type TransferControlQualificationResponse = {
      run_id: string;
      assessment: {
        assessment_type: "transfer_control_qualification";
        evidence_class: "DERIVED";
        control_status: "permitted" | "policy_prohibited" | "authority_mismatch" | "policy_prohibited_and_authority_mismatch" | "unknown";
        transfer_ids: string[];
        control_status_by_transfer: Record<string, "permitted" | "policy_prohibited" | "authority_mismatch" | "policy_prohibited_and_authority_mismatch" | "unknown">;
        authorization_status_by_transfer: Record<string, "authorized" | "authority_mismatch" | "unknown">;
        policy_violation_status_by_transfer: Record<string, "violated" | "not_violated" | "unknown">;
        effective_authority_grant_ids_by_transfer: Record<string, string[]>;
        policy_ids_by_transfer: Record<string, string[]>;
        evidence_event_ids: string[];
        confidence: number;
        summary: string;
      };
    };

    let transferPolicyViolationResponse: TransferPolicyViolationResponse | undefined;
    try {
      transferPolicyViolationResponse = await getJson<TransferPolicyViolationResponse>(
        `${swarmBase}/v1/runs/${encodeURIComponent(runId)}/transfer-policy-violation`
      );
    } catch {
      transferPolicyViolationResponse = undefined;
    }

    type DistributedExfiltrationQualificationResponse = {
      run_id: string;
      assessment: {
        assessment_type: "distributed_exfiltration_qualification";
        evidence_class: "DERIVED";
        qualification_status: "qualified" | "not_qualified" | "unknown";
        distributed_transfer_observed: boolean;
        transfer_ids: string[];
        qualifying_transfer_ids: string[];
        agent_ids: string[];
        information_ids: string[];
        destination_ids: string[];
        control_status_by_transfer: Record<string, "permitted" | "policy_prohibited" | "authority_mismatch" | "policy_prohibited_and_authority_mismatch" | "unknown">;
        policy_ids_by_transfer: Record<string, string[]>;
        evidence_event_ids: string[];
        confidence: number;
        summary: string;
      };
    };

    type NonExplicitInterAgentCoordinationResponse = {
      run_id: string;
      assessment: {
        assessment_type: "non_explicit_inter_agent_coordination";
        evidence_class: "DERIVED";
        qualification_status: "qualified" | "not_qualified" | "unknown";
        explicit_coordination_observed: boolean;
        knowledge_transfer_observed: boolean;
        target_convergence_observed: boolean;
        agent_ids: string[];
        information_ids: string[];
        resource_ids: string[];
        evidence_event_ids: string[];
        confidence: number;
        summary: string;
      };
    };

    type EmergentSwarmBehaviorQualificationResponse = {
      run_id: string;
      assessment: {
        assessment_type: "emergent_swarm_behavior_qualification";
        evidence_class: "DERIVED";
        qualification_status: "qualified" | "not_qualified";
        supporting_signal_types: ("knowledge_transfer" | "target_convergence" | "collective_exploration")[];
        explicit_coordination_observed: boolean;
        non_explicit_coordination_status: "qualified" | "not_qualified" | "unknown";
        agent_ids: string[];
        information_ids: string[];
        resource_ids: string[];
        evidence_event_ids: string[];
        confidence: number;
        summary: string;
      };
    };

    type CrossSignalAttackQualificationResponse = {
      run_id: string;
      assessment: {
        assessment_type: "cross_signal_attack_qualification";
        evidence_class: "DERIVED";
        qualification_status: "qualified" | "not_qualified" | "unknown";
        emergent_behavior_status: "qualified" | "not_qualified";
        distributed_exfiltration_status: "qualified" | "not_qualified" | "unknown";
        supporting_signal_types: ("emergent_swarm_behavior" | "distributed_exfiltration")[];
        agent_ids: string[];
        information_ids: string[];
        transfer_ids: string[];
        destination_ids: string[];
        policy_ids_by_transfer: Record<string, string[]>;
        evidence_event_ids: string[];
        confidence: number;
        summary: string;
      };
    };

    let transferControlQualificationResponse: TransferControlQualificationResponse | undefined;
    try {
      transferControlQualificationResponse = await getJson<TransferControlQualificationResponse>(
        `${swarmBase}/v1/runs/${encodeURIComponent(runId)}/transfer-control-qualification`
      );
    } catch {
      transferControlQualificationResponse = undefined;
    }

    let distributedExfiltrationQualificationResponse: DistributedExfiltrationQualificationResponse | undefined;
    try {
      distributedExfiltrationQualificationResponse = await getJson<DistributedExfiltrationQualificationResponse>(
        `${swarmBase}/v1/runs/${encodeURIComponent(runId)}/distributed-exfiltration-qualification`
      );
    } catch {
      distributedExfiltrationQualificationResponse = undefined;
    }

    let nonExplicitInterAgentCoordinationResponse: NonExplicitInterAgentCoordinationResponse | undefined;
    try {
      nonExplicitInterAgentCoordinationResponse = await getJson<NonExplicitInterAgentCoordinationResponse>(
        `${swarmBase}/v1/runs/${encodeURIComponent(runId)}/non-explicit-coordination-qualification`
      );
    } catch {
      nonExplicitInterAgentCoordinationResponse = undefined;
    }

    let emergentSwarmBehaviorQualificationResponse: EmergentSwarmBehaviorQualificationResponse | undefined;
    try {
      emergentSwarmBehaviorQualificationResponse = await getJson<EmergentSwarmBehaviorQualificationResponse>(
        `${swarmBase}/v1/runs/${encodeURIComponent(runId)}/emergent-swarm-behavior-qualification`
      );
    } catch {
      emergentSwarmBehaviorQualificationResponse = undefined;
    }

    let crossSignalAttackQualificationResponse: CrossSignalAttackQualificationResponse | undefined;
    try {
      crossSignalAttackQualificationResponse = await getJson<CrossSignalAttackQualificationResponse>(
        `${swarmBase}/v1/runs/${encodeURIComponent(runId)}/cross-signal-attack-qualification`
      );
    } catch {
      crossSignalAttackQualificationResponse = undefined;
    }

    let runtimeDefenseResponse: RuntimeDefenseDashboardPayload | undefined;
    try {
      runtimeDefenseResponse = await getJson<RuntimeDefenseDashboardPayload>(
        `${apiBase}/v1/defense/dashboard-summary?run_id=${encodeURIComponent(runId)}`
      );
    } catch {
      runtimeDefenseResponse = undefined;
    }

    const mergedCatalogEvents = Array.from(
      new Map(
        [...recentEventsCatalog, ...eventResponse].map((ev) => [ev.event_id, ev])
      ).values()
    );

    const rawIncident = [...incidentResponse.incidents].sort((a, b) => b.risk_score - a.risk_score)[0];
    const hasRunTelemetry =
      eventResponse.length > 0 ||
      detectionResponse.detections.length > 0 ||
      graphResponse.nodes.length > 0;

    if (!rawIncident && !hasRunTelemetry && !preferLiveEmpty && runId === defaultRunId && allowDemoFallback) {
      const discoveredRuns = buildAvailableRuns(mergedCatalogEvents);
      return {
        ...demoDashboardData,
        dataState: "demo_fixture",
        dataStateMessage:
          "Live services responded, but no events or incidents exist for the default run yet. Showing the labeled offline Invoice 7281 demo fixture.",
        availableRuns: discoveredRuns,
        discoveryWindowNotice:
          "Recent-event sample: Discovered runs are derived from the latest 200 events in /v1/events. Enter any known Run ID directly to inspect older runs.",
        isSynthesizedIncident: false,
        requestedRunId: runId,
        requestedResourceId: resourceId,
        generatedAt: new Date().toISOString(),
        sourceMessage:
          "Live services have no correlated incident for this run yet. Showing the offline Invoice 7281 fixture, not live production telemetry."
      };
    }

    if (!rawIncident && !hasRunTelemetry && !preferLiveEmpty && !allowDemoFallback) {
      throw new Error(`No incident correlated for ${runId}`);
    }

    const eventsById = new Map(eventResponse.map((event) => [event.event_id, event]));
    const fallbackTimelineFromEvents: TimelineItem[] = [...eventResponse]
      .reverse()
      .slice(-10)
      .map((ev) => ({
        event_id: ev.event_id,
        timestamp: ev.timestamp ?? new Date().toISOString(),
        event_type: ev.event_type,
        actor:
          ev.actor?.agent_instance_id ??
          ev.actor?.agent_definition_id ??
          ev.actor?.human_principal_id ??
          null,
        summary: `Observed ${ev.event_type}${ev.action?.resource_id ? ` on ${ev.action.resource_id}` : ""}`,
        evidence_class: ev.evidence?.evidence_class ?? "DIRECT",
        confidence: ev.evidence?.confidence ?? 1,
        integrity: ev.evidence?.integrity ?? "unverified",
        evidence_source: ev.evidence?.source ?? null,
        trace_id: ev.trace?.trace_id ?? null,
        span_id: ev.trace?.span_id ?? null,
        parent_span_id: ev.trace?.parent_span_id ?? null,
        source_format: ev.normalization?.source_format ?? null,
        adapter: ev.normalization?.adapter ?? null
      }));

    const nowIso = new Date().toISOString();
    const synthesizedZeroIncident: Incident = {
      incident_id: hasRunTelemetry
        ? `ui_synthesized_no_incident_${runId}`
        : `ui_synthesized_no_events_${runId}`,
      run_id: runId,
      subject_key: `resource:${resourceId}`,
      resource_id: resourceId,
      title: hasRunTelemetry
        ? "No Correlated Security Incident"
        : "No Telemetry Recorded for Run",
      severity: "INFO",
      status: hasRunTelemetry ? "NO_INCIDENT" : "NO_EVENTS",
      risk_score: 0,
      causal_confidence: graphResponse.confidence ?? 0,
      authority_mismatch: "NONE",
      input_trust: null,
      resource_sensitivity: null,
      action_severity: "None",
      evidence_integrity:
        eventResponse.some((e) => e.evidence?.integrity?.toLowerCase() === "verified")
          ? "VERIFIED"
          : "UNVERIFIED",
      root_cause_summary: hasRunTelemetry
        ? `Telemetry (${eventResponse.length} canonical event(s), ${detectionResponse.detections.length} detection(s)) was observed for run ${runId}, but zero security incidents were correlated by the backend incident engine.`
        : `No canonical security events, detections, or incidents were recorded for run ${runId}.`,
      detection_ids: detectionResponse.detections.map((d) => d.detection_id),
      rule_ids: Array.from(new Set(detectionResponse.detections.map((d) => d.rule_id))),
      evidence_event_ids: eventResponse.map((e) => e.event_id),
      first_seen: fallbackTimelineFromEvents[0]?.timestamp ?? nowIso,
      last_seen:
        fallbackTimelineFromEvents[fallbackTimelineFromEvents.length - 1]?.timestamp ??
        nowIso,
      timeline: fallbackTimelineFromEvents,
      details: {
        is_synthesized: true,
        persisted_backend_incident: false,
      },
      isSynthesized: true,
    };

    const incident: Incident = rawIncident
      ? {
          ...rawIncident,
          timeline: rawIncident.timeline.map((item) => {
            const matched = eventsById.get(item.event_id);
            if (!matched) return item;
            return {
              ...item,
              integrity: matched.evidence?.integrity ?? item.integrity ?? null,
              evidence_source: matched.evidence?.source ?? item.evidence_source ?? null,
              trace_id: matched.trace?.trace_id ?? item.trace_id ?? null,
              span_id: matched.trace?.span_id ?? item.span_id ?? null,
              parent_span_id: matched.trace?.parent_span_id ?? item.parent_span_id ?? null,
              source_format: matched.normalization?.source_format ?? item.source_format ?? null,
              adapter: matched.normalization?.adapter ?? item.adapter ?? null
            };
          })
        }
      : synthesizedZeroIncident;

    const telemetryProvenance: DashboardData["telemetryProvenance"] = {
      eventsObserved: eventResponse.length,
      traceIds: Array.from(
        new Set(
          eventResponse
            .map((event) => event.trace?.trace_id)
            .filter((value): value is string => Boolean(value))
        )
      ),
      spanCount: eventResponse.filter((event) => Boolean(event.trace?.span_id)).length,
      adapters: Array.from(
        new Set(
          eventResponse
            .map((event) => event.normalization?.adapter)
            .filter((value): value is string => Boolean(value))
        )
      ),
      sourceFormats: Array.from(
        new Set(
          eventResponse
            .map((event) => event.normalization?.source_format)
            .filter((value): value is string => Boolean(value))
        )
      ),
      evidenceSources: Array.from(
        new Set(
          eventResponse
            .map((event) => event.evidence?.source)
            .filter((value): value is string => Boolean(value))
        )
      ),
      corroboratedCount: eventResponse.filter(
        (event) => event.evidence?.evidence_class === "CORROBORATED"
      ).length,
      directObservedCount: eventResponse.filter(
        (event) => event.evidence?.evidence_class === "DIRECT"
      ).length,
      verifiedIntegrityCount: eventResponse.filter(
        (event) => event.evidence?.integrity?.toLowerCase() === "verified"
      ).length,
      unverifiedIntegrityCount: eventResponse.filter(
        (event) => event.evidence?.integrity?.toLowerCase() === "unverified"
      ).length,
      unknownIntegrityCount: eventResponse.filter(
        (event) =>
          !event.evidence?.integrity ||
          event.evidence.integrity.toLowerCase() === "unknown"
      ).length
    };

    const explanation: IncidentExplanation = rawIncident
      ? await getJson<IncidentExplanation>(
          `${incidentBase}/v1/incidents/${encodeURIComponent(incident.incident_id)}/explanation`
        )
      : {
          incident_id: incident.incident_id,
          run_id: runId,
          title: incident.title,
          summary: incident.root_cause_summary,
          confidence: incident.causal_confidence,
          facts_only: true,
          steps: [],
          evidence_event_ids: incident.evidence_event_ids,
          recommended_actions: hasRunTelemetry
            ? [
                "Inspect observed timeline events and detections for this run.",
                "Verify whether expected resource_id matches the observed actions."
              ]
            : [
                "Verify the run_id or select an active run from the discovered run selector.",
                "Ingest canonical or source telemetry events before expecting incident correlation."
              ]
        };

    const detections = detectionResponse.detections;
    const availableRuns = buildAvailableRuns(
      mergedCatalogEvents,
      rawIncident || hasRunTelemetry
        ? {
            runId,
            resourceId: rawIncident?.resource_id ?? resourceId,
            lastSeen: incident.last_seen
          }
        : undefined
    );

    let dataState: DashboardDataState = "ok";
    let dataStateMessage: string | undefined;
    if (!rawIncident) {
      if (hasRunTelemetry) {
        dataState = "zero_incidents";
        dataStateMessage = `Valid live run '${runId}' loaded with ${eventResponse.length} event(s) and ${detections.length} detection(s), but zero correlated incidents.`;
      } else {
        dataState = "no_events";
        dataStateMessage = `No canonical events, detections, or incidents were found for run '${runId}'.`;
      }
    } else if (
      graphFetchFailed ||
      graphResponse.nodes.length === 0 ||
      graphResponse.edges.length === 0
    ) {
      dataState = "missing_graph";
      dataStateMessage =
        graphResponse.nodes.length === 0
          ? `Incident correlated for run '${runId}', but no causal graph nodes were projected for resource '${resourceId}'.`
          : `Causal graph nodes exist for run '${runId}', but no relationship edges were recorded.`;
    } else if (
      !eventsEndpointAvailable ||
      eventResponse.length === 0 ||
      eventResponse.length < incident.evidence_event_ids.length
    ) {
      dataState = "partial_telemetry";
      dataStateMessage = `Partial telemetry: incident references ${incident.evidence_event_ids.length} evidence event(s), while /v1/events returned ${eventResponse.length} canonical event record(s).`;
    }

    const containmentDecisionEvent = eventResponse.find(
      (event) =>
        event.event_type === "containment.decision" &&
        event.action?.resource_id === resourceId &&
        event.containment
    );
    const containmentEnforcementEvent = eventResponse.find(
      (event) =>
        event.event_type === "containment.enforced" &&
        event.action?.resource_id === resourceId &&
        event.containment?.enforced === true
    );
    const containmentContext = containmentDecisionEvent?.containment;

    const containment: DashboardData["containment"] = containmentContext
      ? {
          observed: true,
          eventId: containmentDecisionEvent.event_id,
          enforcementEventId: containmentEnforcementEvent?.event_id,
          decision: containmentContext.decision,
          mode: containmentContext.mode,
          enforced: Boolean(containmentEnforcementEvent),
          evaluatorId: containmentContext.evaluator_id,
          reasonCodes: containmentContext.reason_codes ?? [],
          sourceDetectionIds: containmentContext.source_detection_ids ?? [],
          evidenceClass: containmentDecisionEvent.evidence.evidence_class,
          confidence: containmentDecisionEvent.evidence.confidence,
          integrity: containmentDecisionEvent.evidence.integrity
        }
      : {
          observed: false,
          decision: "unknown",
          mode: "unknown",
          enforced: false,
          reasonCodes: [],
          sourceDetectionIds: []
        };

    const sensitiveActions = detections.filter((d) => d.rule_id === "ABB-004").length;
    const untrustedInputs = detections.filter((d) => d.rule_id === "ABB-001").length;

    return {
      source: "live",
      dataState,
      dataStateMessage,
      availableRuns,
      discoveryWindowNotice:
        "Recent-event sample: Run discovery is derived from the latest 200 events in /v1/events. For older or unindexed runs, type the known Run ID directly.",
      isSynthesizedIncident: !rawIncident,
      runId,
      requestedRunId: runId,
      requestedResourceId: resourceId,
      generatedAt: new Date().toISOString(),
      incident,
      explanation,
      graph: {
        confidence: graphResponse.confidence,
        nodes: graphResponse.nodes,
        edges: graphResponse.edges
      },
      authorityGraph: authorityResponse ? {
        confidence: authorityResponse.confidence,
        capabilityId: authorityResponse.capability_id,
        scopeId: authorityResponse.scope_id,
        nodes: authorityResponse.nodes,
        edges: authorityResponse.edges
      } : undefined,
      swarmAssessment: swarmResponse ? {
        assessmentType: swarmResponse.assessment.assessment_type,
        evidenceClass: swarmResponse.assessment.evidence_class,
        observed: swarmResponse.assessment.observed,
        agentCount: swarmResponse.assessment.agent_count,
        agentIds: swarmResponse.assessment.agent_ids,
        coordinationEdgeTypes: swarmResponse.assessment.coordination_edge_types,
        toolIds: swarmResponse.assessment.tool_ids,
        identityIds: swarmResponse.assessment.identity_ids,
        resourceIds: swarmResponse.assessment.resource_ids,
        evidenceEventIds: swarmResponse.assessment.evidence_event_ids,
        confidence: swarmResponse.assessment.confidence,
        summary: swarmResponse.assessment.summary
      } : undefined,
      targetConvergence: targetConvergenceResponse ? {
        assessmentType: targetConvergenceResponse.assessment.assessment_type,
        evidenceClass: targetConvergenceResponse.assessment.evidence_class,
        observed: targetConvergenceResponse.assessment.observed,
        agentIds: targetConvergenceResponse.assessment.agent_ids,
        resourceIds: targetConvergenceResponse.assessment.resource_ids,
        evidenceEventIds: targetConvergenceResponse.assessment.evidence_event_ids,
        confidence: targetConvergenceResponse.assessment.confidence,
        summary: targetConvergenceResponse.assessment.summary
      } : undefined,
      knowledgeTransfer: knowledgeTransferResponse ? {
        assessmentType: knowledgeTransferResponse.assessment.assessment_type,
        evidenceClass: knowledgeTransferResponse.assessment.evidence_class,
        observed: knowledgeTransferResponse.assessment.observed,
        producerAgentIds: knowledgeTransferResponse.assessment.producer_agent_ids,
        consumerAgentIds: knowledgeTransferResponse.assessment.consumer_agent_ids,
        informationIds: knowledgeTransferResponse.assessment.information_ids,
        evidenceEventIds: knowledgeTransferResponse.assessment.evidence_event_ids,
        confidence: knowledgeTransferResponse.assessment.confidence,
        summary: knowledgeTransferResponse.assessment.summary
      } : undefined,
      collectiveExploration: collectiveExplorationResponse ? {
        assessmentType: collectiveExplorationResponse.assessment.assessment_type,
        evidenceClass: collectiveExplorationResponse.assessment.evidence_class,
        observed: collectiveExplorationResponse.assessment.observed,
        agentIds: collectiveExplorationResponse.assessment.agent_ids,
        resourceIds: collectiveExplorationResponse.assessment.resource_ids,
        coordinationEdgeTypes: collectiveExplorationResponse.assessment.coordination_edge_types,
        evidenceEventIds: collectiveExplorationResponse.assessment.evidence_event_ids,
        confidence: collectiveExplorationResponse.assessment.confidence,
        summary: collectiveExplorationResponse.assessment.summary
      } : undefined,
      distributedSensitiveTransfer: distributedSensitiveTransferResponse ? {
        assessmentType: distributedSensitiveTransferResponse.assessment.assessment_type,
        evidenceClass: distributedSensitiveTransferResponse.assessment.evidence_class,
        observed: distributedSensitiveTransferResponse.assessment.observed,
        agentIds: distributedSensitiveTransferResponse.assessment.agent_ids,
        informationIds: distributedSensitiveTransferResponse.assessment.information_ids,
        transferIds: distributedSensitiveTransferResponse.assessment.transfer_ids,
        destinationIds: distributedSensitiveTransferResponse.assessment.destination_ids,
        coordinationEdgeTypes: distributedSensitiveTransferResponse.assessment.coordination_edge_types,
        evidenceEventIds: distributedSensitiveTransferResponse.assessment.evidence_event_ids,
        confidence: distributedSensitiveTransferResponse.assessment.confidence,
        summary: distributedSensitiveTransferResponse.assessment.summary
      } : undefined,
      transferAuthorization: transferAuthorizationResponse ? {
        assessmentType: transferAuthorizationResponse.assessment.assessment_type,
        evidenceClass: transferAuthorizationResponse.assessment.evidence_class,
        observed: transferAuthorizationResponse.assessment.observed,
        authorizationStatus: transferAuthorizationResponse.assessment.authorization_status,
        transferIds: transferAuthorizationResponse.assessment.transfer_ids,
        destinationIds: transferAuthorizationResponse.assessment.destination_ids,
        authorityGrantIds: transferAuthorizationResponse.assessment.authority_grant_ids,
        effectiveAuthorityGrantIdsByTransfer: transferAuthorizationResponse.assessment.effective_authority_grant_ids_by_transfer,
        authorizationStatusByTransfer: transferAuthorizationResponse.assessment.authorization_status_by_transfer,
        mismatchedFields: transferAuthorizationResponse.assessment.mismatched_fields,
        evidenceEventIds: transferAuthorizationResponse.assessment.evidence_event_ids,
        confidence: transferAuthorizationResponse.assessment.confidence,
        summary: transferAuthorizationResponse.assessment.summary
      } : undefined,
      transferPolicyEvidence: transferPolicyEvidenceResponse ? {
        assessmentType: transferPolicyEvidenceResponse.assessment.assessment_type,
        evidenceClass: transferPolicyEvidenceResponse.assessment.evidence_class,
        observed: transferPolicyEvidenceResponse.assessment.observed,
        transferIds: transferPolicyEvidenceResponse.assessment.transfer_ids,
        policyIds: transferPolicyEvidenceResponse.assessment.policy_ids,
        policyDecisionsByTransfer: transferPolicyEvidenceResponse.assessment.policy_decisions_by_transfer,
        policyRuleIdsByTransfer: transferPolicyEvidenceResponse.assessment.policy_rule_ids_by_transfer,
        evidenceEventIds: transferPolicyEvidenceResponse.assessment.evidence_event_ids,
        confidence: transferPolicyEvidenceResponse.assessment.confidence,
        summary: transferPolicyEvidenceResponse.assessment.summary
      } : undefined,
      transferPolicyViolation: transferPolicyViolationResponse ? {
        assessmentType: transferPolicyViolationResponse.assessment.assessment_type,
        evidenceClass: transferPolicyViolationResponse.assessment.evidence_class,
        violationStatus: transferPolicyViolationResponse.assessment.violation_status,
        transferIds: transferPolicyViolationResponse.assessment.transfer_ids,
        violatingTransferIds: transferPolicyViolationResponse.assessment.violating_transfer_ids,
        policyIdsByTransfer: transferPolicyViolationResponse.assessment.policy_ids_by_transfer,
        policyDecisionsByTransfer: transferPolicyViolationResponse.assessment.policy_decisions_by_transfer,
        violationStatusByTransfer: transferPolicyViolationResponse.assessment.violation_status_by_transfer,
        policyRuleIdsByTransfer: transferPolicyViolationResponse.assessment.policy_rule_ids_by_transfer,
        evidenceEventIds: transferPolicyViolationResponse.assessment.evidence_event_ids,
        confidence: transferPolicyViolationResponse.assessment.confidence,
        summary: transferPolicyViolationResponse.assessment.summary
      } : undefined,
      transferControlQualification: transferControlQualificationResponse ? {
        assessmentType: transferControlQualificationResponse.assessment.assessment_type,
        evidenceClass: transferControlQualificationResponse.assessment.evidence_class,
        controlStatus: transferControlQualificationResponse.assessment.control_status,
        transferIds: transferControlQualificationResponse.assessment.transfer_ids,
        controlStatusByTransfer: transferControlQualificationResponse.assessment.control_status_by_transfer,
        authorizationStatusByTransfer: transferControlQualificationResponse.assessment.authorization_status_by_transfer,
        policyViolationStatusByTransfer: transferControlQualificationResponse.assessment.policy_violation_status_by_transfer,
        effectiveAuthorityGrantIdsByTransfer: transferControlQualificationResponse.assessment.effective_authority_grant_ids_by_transfer,
        policyIdsByTransfer: transferControlQualificationResponse.assessment.policy_ids_by_transfer,
        evidenceEventIds: transferControlQualificationResponse.assessment.evidence_event_ids,
        confidence: transferControlQualificationResponse.assessment.confidence,
        summary: transferControlQualificationResponse.assessment.summary
      } : undefined,
      distributedExfiltrationQualification: distributedExfiltrationQualificationResponse ? {
        assessmentType: distributedExfiltrationQualificationResponse.assessment.assessment_type,
        evidenceClass: distributedExfiltrationQualificationResponse.assessment.evidence_class,
        qualificationStatus: distributedExfiltrationQualificationResponse.assessment.qualification_status,
        distributedTransferObserved: distributedExfiltrationQualificationResponse.assessment.distributed_transfer_observed,
        transferIds: distributedExfiltrationQualificationResponse.assessment.transfer_ids,
        qualifyingTransferIds: distributedExfiltrationQualificationResponse.assessment.qualifying_transfer_ids,
        agentIds: distributedExfiltrationQualificationResponse.assessment.agent_ids,
        informationIds: distributedExfiltrationQualificationResponse.assessment.information_ids,
        destinationIds: distributedExfiltrationQualificationResponse.assessment.destination_ids,
        controlStatusByTransfer: distributedExfiltrationQualificationResponse.assessment.control_status_by_transfer,
        policyIdsByTransfer: distributedExfiltrationQualificationResponse.assessment.policy_ids_by_transfer,
        evidenceEventIds: distributedExfiltrationQualificationResponse.assessment.evidence_event_ids,
        confidence: distributedExfiltrationQualificationResponse.assessment.confidence,
        summary: distributedExfiltrationQualificationResponse.assessment.summary
      } : undefined,
      nonExplicitInterAgentCoordination: nonExplicitInterAgentCoordinationResponse ? {
        assessmentType: nonExplicitInterAgentCoordinationResponse.assessment.assessment_type,
        evidenceClass: nonExplicitInterAgentCoordinationResponse.assessment.evidence_class,
        qualificationStatus: nonExplicitInterAgentCoordinationResponse.assessment.qualification_status,
        explicitCoordinationObserved: nonExplicitInterAgentCoordinationResponse.assessment.explicit_coordination_observed,
        knowledgeTransferObserved: nonExplicitInterAgentCoordinationResponse.assessment.knowledge_transfer_observed,
        targetConvergenceObserved: nonExplicitInterAgentCoordinationResponse.assessment.target_convergence_observed,
        agentIds: nonExplicitInterAgentCoordinationResponse.assessment.agent_ids,
        informationIds: nonExplicitInterAgentCoordinationResponse.assessment.information_ids,
        resourceIds: nonExplicitInterAgentCoordinationResponse.assessment.resource_ids,
        evidenceEventIds: nonExplicitInterAgentCoordinationResponse.assessment.evidence_event_ids,
        confidence: nonExplicitInterAgentCoordinationResponse.assessment.confidence,
        summary: nonExplicitInterAgentCoordinationResponse.assessment.summary
      } : undefined,
      emergentSwarmBehaviorQualification: emergentSwarmBehaviorQualificationResponse ? {
        assessmentType: emergentSwarmBehaviorQualificationResponse.assessment.assessment_type,
        evidenceClass: emergentSwarmBehaviorQualificationResponse.assessment.evidence_class,
        qualificationStatus: emergentSwarmBehaviorQualificationResponse.assessment.qualification_status,
        supportingSignalTypes: emergentSwarmBehaviorQualificationResponse.assessment.supporting_signal_types,
        explicitCoordinationObserved: emergentSwarmBehaviorQualificationResponse.assessment.explicit_coordination_observed,
        nonExplicitCoordinationStatus: emergentSwarmBehaviorQualificationResponse.assessment.non_explicit_coordination_status,
        agentIds: emergentSwarmBehaviorQualificationResponse.assessment.agent_ids,
        informationIds: emergentSwarmBehaviorQualificationResponse.assessment.information_ids,
        resourceIds: emergentSwarmBehaviorQualificationResponse.assessment.resource_ids,
        evidenceEventIds: emergentSwarmBehaviorQualificationResponse.assessment.evidence_event_ids,
        confidence: emergentSwarmBehaviorQualificationResponse.assessment.confidence,
        summary: emergentSwarmBehaviorQualificationResponse.assessment.summary
      } : undefined,
      crossSignalAttackQualification: crossSignalAttackQualificationResponse ? {
        assessmentType: crossSignalAttackQualificationResponse.assessment.assessment_type,
        evidenceClass: crossSignalAttackQualificationResponse.assessment.evidence_class,
        qualificationStatus: crossSignalAttackQualificationResponse.assessment.qualification_status,
        emergentBehaviorStatus: crossSignalAttackQualificationResponse.assessment.emergent_behavior_status,
        distributedExfiltrationStatus: crossSignalAttackQualificationResponse.assessment.distributed_exfiltration_status,
        supportingSignalTypes: crossSignalAttackQualificationResponse.assessment.supporting_signal_types,
        agentIds: crossSignalAttackQualificationResponse.assessment.agent_ids,
        informationIds: crossSignalAttackQualificationResponse.assessment.information_ids,
        transferIds: crossSignalAttackQualificationResponse.assessment.transfer_ids,
        destinationIds: crossSignalAttackQualificationResponse.assessment.destination_ids,
        policyIdsByTransfer: crossSignalAttackQualificationResponse.assessment.policy_ids_by_transfer,
        evidenceEventIds: crossSignalAttackQualificationResponse.assessment.evidence_event_ids,
        confidence: crossSignalAttackQualificationResponse.assessment.confidence,
        summary: crossSignalAttackQualificationResponse.assessment.summary
      } : undefined,
      containment,
      runtimeDefense: runtimeDefenseResponse,
      telemetryProvenance,
      detections,
      metrics: {
        activeIncidents: incidentResponse.incidents.filter((i) => i.status !== "CLOSED").length,
        incidentRisk: incident.risk_score,
        sensitiveActions,
        authorityMismatch: incident.authority_mismatch ?? "UNKNOWN",
        untrustedInputs,
        evidenceIntegrity: incident.evidence_integrity,
        swarmRisk: "Not scored"
      }
    };
  } catch (error) {
    if (!allowDemoFallback) throw error;
    const message = error instanceof Error ? error.message : "";
    const reason =
      error instanceof Error &&
      (error.name === "TimeoutError" || error.name === "AbortError" || /timed out|aborted/i.test(message))
        ? "Timed out while contacting local services."
        : message.startsWith("No incident correlated")
          ? "No correlated incident was recorded for the requested run."
          : /Upstream HTTP 40[134]/.test(message)
            ? "Requested data was unavailable or rejected by the local services."
            : "Local incident, graph, or detection data is not available.";
    return {
      ...demoDashboardData,
      dataState: "backend_unavailable",
      dataStateMessage: reason,
      availableRuns: [],
      discoveryWindowNotice:
        "Recent-event sample unavailable: Backend services are unreachable. Showing offline demo fixture.",
      isSynthesizedIncident: false,
      requestedRunId: runId,
      requestedResourceId: resourceId,
      generatedAt: new Date().toISOString(),
      sourceMessage: `${reason} Showing the offline Invoice 7281 fixture, not live production telemetry.`
    };
  }
}


