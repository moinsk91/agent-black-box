"use client";

import { FormEvent, KeyboardEvent, useEffect, useMemo, useRef, useState } from "react";
import CausalGraph from "./CausalGraph";
import SyntheticApprovalConsole from "./SyntheticApprovalConsole";
import type { DashboardData, DashboardDataState, Detection, GraphNode, Severity } from "@/lib/types";

const SAFE_QUERY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

const DATA_STATE_LABELS: Record<Exclude<DashboardDataState, "ok">, { badge: string; tone: string }> = {
  zero_incidents: { badge: "VALID RUN · ZERO INCIDENTS", tone: "neutral" },
  no_events: { badge: "EMPTY RUN · NO EVENTS", tone: "warning" },
  partial_telemetry: { badge: "PARTIAL TELEMETRY", tone: "warning" },
  missing_graph: { badge: "MISSING GRAPH RELATIONSHIPS", tone: "warning" },
  backend_unavailable: { badge: "BACKEND UNAVAILABLE · DEMO FALLBACK", tone: "critical" },
  demo_fixture: { badge: "LOCAL DEMO FIXTURE", tone: "warning" },
};

export type SidebarNavItem = {
  label: string;
  disabled?: boolean;
  disabledBadge?: string;
  description: string;
  targetSectionId?: string;
};

export const SIDEBAR_NAV_ITEMS: SidebarNavItem[] = [
  {
    label: "Overview",
    description: "Run-level operational summary, key security metrics, and causal graph overview",
    targetSectionId: "workspace-top",
  },
  {
    label: "Incidents",
    description: "Correlated security incident record and all rule detections for this run",
    targetSectionId: "main-investigation-panel",
  },
  {
    label: "Causal Graph",
    description: "Full multi-layer operational causal graph projected in Neo4j",
    targetSectionId: "main-investigation-panel",
  },
  {
    label: "Authority Graph",
    description: "Observed effective authority subgraph, grants, capabilities, and scopes",
    targetSectionId: "main-investigation-panel",
  },
  {
    label: "Swarm View",
    description: "Phase 3 read-only structural multi-agent coordination and transfer qualification",
    targetSectionId: "main-investigation-panel",
  },
  {
    label: "Agents",
    description: "Observed AI agent instances, delegated tasks, tool calls, and per-agent findings",
    targetSectionId: "main-investigation-panel",
  },
  {
    label: "Identities",
    description: "Observed service identities, authority grants, capabilities, and privilege path",
    targetSectionId: "main-investigation-panel",
  },
  {
    label: "Tools / MCP",
    description: "Observed MCP tool invocations, untrusted inputs, and targeted resources",
    targetSectionId: "main-investigation-panel",
  },
  {
    label: "Runtime Defense",
    description: "Persistent pre-execution shadow policy telemetry, separated synthetic enforcement metrics, approvals, and containment records (production enforcement disabled)",
    targetSectionId: "main-investigation-panel",
  },
  {
    label: "Investigations",
    description: "Primary forensic investigation workspace combining causal graph, root cause, and timeline",
    targetSectionId: "main-investigation-panel",
  },
  {
    label: "Policies",
    disabled: true,
    disabledBadge: "ENV ONLY",
    description: "Intentionally disabled in Beta V1: detection and authority rules are static in code/environment (observation-only mode).",
  },
  {
    label: "Settings",
    disabled: true,
    disabledBadge: "ENV ONLY",
    description: "Intentionally disabled in Beta V1: runtime tokens and endpoints are configured via .env and preflight_config.py.",
  },
];

function NavIcon({ name }: { name: string }) {
  switch (name) {
    case "Overview":
      return (
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <rect x="3" y="3" width="7" height="7" rx="1.5" />
          <rect x="14" y="3" width="7" height="7" rx="1.5" />
          <rect x="3" y="14" width="7" height="7" rx="1.5" />
          <rect x="14" y="14" width="7" height="7" rx="1.5" />
        </svg>
      );
    case "Incidents":
      return (
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M12 3 2.5 19.5a1 1 0 0 0 .87 1.5h17.26a1 1 0 0 0 .87-1.5L12 3Z" />
          <line x1="12" y1="9" x2="12" y2="14" />
          <circle cx="12" cy="17.5" r="0.8" fill="currentColor" />
        </svg>
      );
    case "Causal Graph":
      return (
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <circle cx="5" cy="6" r="2.5" />
          <circle cx="5" cy="18" r="2.5" />
          <circle cx="19" cy="12" r="2.5" />
          <path d="M7.4 7.1 16.6 11M7.4 16.9 16.6 13" />
        </svg>
      );
    case "Authority Graph":
      return (
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M12 2.5 4.5 5.8v5.7c0 5.1 3.2 9.4 7.5 10.5 4.3-1.1 7.5-5.4 7.5-10.5V5.8L12 2.5Z" />
          <path d="m9.2 12.2 2 2 3.8-4" />
        </svg>
      );
    case "Swarm View":
      return (
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <circle cx="12" cy="5" r="2.3" />
          <circle cx="5.5" cy="17" r="2.3" />
          <circle cx="18.5" cy="17" r="2.3" />
          <path d="M10.7 7.1 6.8 14.9M13.3 7.1l3.9 7.8M7.8 17h8.4" />
        </svg>
      );
    case "Agents":
      return (
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <rect x="4" y="6" width="16" height="12" rx="3" />
          <line x1="12" y1="2.5" x2="12" y2="6" />
          <circle cx="9" cy="12" r="1.2" fill="currentColor" />
          <circle cx="15" cy="12" r="1.2" fill="currentColor" />
          <line x1="9" y1="15.5" x2="15" y2="15.5" />
        </svg>
      );
    case "Identities":
      return (
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <rect x="3" y="5" width="18" height="14" rx="2" />
          <circle cx="8.5" cy="11" r="2" />
          <path d="M5.5 16c.7-1.5 1.8-2.2 3-2.2s2.3.7 3 2.2M14 10h4.5M14 14h3" />
        </svg>
      );
    case "Tools / MCP":
      return (
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M14.7 6.3a4.5 4.5 0 0 0-5.8 5.8L4 17l3 3 4.9-4.9a4.5 4.5 0 0 0 5.8-5.8l-2.6 2.6-2-2 2.6-2.6Z" />
        </svg>
      );
    case "Runtime Defense":
      return (
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M12 2.5 4 6v6c0 5 3.4 9.3 8 10.5 4.6-1.2 8-5.5 8-10.5V6l-8-3.5Z" />
          <line x1="12" y1="8" x2="12" y2="13" />
          <circle cx="12" cy="16.2" r="0.9" fill="currentColor" />
        </svg>
      );
    case "Investigations":
      return (
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <circle cx="11" cy="11" r="6.5" />
          <line x1="16" y1="16" x2="21" y2="21" />
          <line x1="8.5" y1="11" x2="13.5" y2="11" />
          <line x1="11" y1="8.5" x2="11" y2="13.5" />
        </svg>
      );
    case "Policies":
      return (
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M6 3h9l4 4v14H6V3Z" />
          <path d="M14 3v4h5M9 12h6M9 16h6" />
        </svg>
      );
    default:
      return (
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <circle cx="12" cy="12" r="3" />
          <path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.2a1.7 1.7 0 0 0-1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.2a1.7 1.7 0 0 0 1.5-1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3h.1a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.2a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8v.1a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.2a1.7 1.7 0 0 0-1.4 1Z" />
        </svg>
      );
  }
}

function pct(value: number) { return `${Math.round(value * 100)}%`; }
function shortTime(value: string) { try { return new Date(value).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }); } catch { return value; } }
function sevClass(severity: Severity) { return severity.toLowerCase(); }

function humanizeId(raw: string | null | undefined): string {
  if (!raw) return "—";
  if (raw.includes(" ")) return raw;
  return raw
    .replace(/^agent:/, "")
    .replace(/^tool:/, "")
    .replace(/^resource:/, "")
    .replace(/^identity:/, "")
    .replace(/^grant_/, "Grant: ")
    .replace(/^task_/, "Task: ")
    .replace(/_/g, " ")
    .replace(/\b([a-z])/g, (m) => m.toUpperCase())
    .replace(/\bMcp\b/g, "MCP")
    .replace(/\bKb\b/g, "KB")
    .replace(/\bQ3\b/g, "Q3")
    .replace(/\bV1\b/g, "v1");
}

function shortenTechnicalId(raw: string): string {
  if (raw.length <= 24) return raw;
  return `${raw.slice(0, 10)}…${raw.slice(-11)}`;
}

function MetricCard({ label, value, note, tone = "neutral", title }: { label: string; value: string | number; note: string; tone?: string; title?: string }) {
  return (
    <div className="metric-card" title={title}>
      <div className="metric-label"><span className={`metric-dot ${tone}`} />{label}</div>
      <div className={`metric-value ${tone}`}>{value}</div>
      <div className="metric-note">{note}</div>
    </div>
  );
}

function EvidenceCounts({ data }: { data: DashboardData }) {
  const directObserved = data.graph.edges.filter((e) => e.evidence_class === "DIRECT").length;
  const corroborated = data.graph.edges.filter((e) => e.evidence_class === "CORROBORATED").length;
  const inferred = data.graph.edges.filter((e) => e.evidence_class === "INFERRED" || e.evidence_class === "HYPOTHESIS").length;
  return (
    <div className="evidence-counts">
      <span title="Telemetry events captured directly from agent/tool spans or service hooks">
        Directly observed <strong>{directObserved}</strong>
      </span>
      <span title="Events independently confirmed by a separate backend database or host state-change record">
        Independently corroborated <strong>{corroborated}</strong>
      </span>
      <span title="Heuristic or inferred links (0 in deterministic mode)">
        Inferred <strong>{inferred}</strong>
      </span>
    </div>
  );
}

function formatEvidenceBadge(evidenceClass: string, integrity?: string | null) {
  const normalizedIntegrity = integrity?.toLowerCase();
  const classLabel =
    evidenceClass === "CORROBORATED"
      ? "CORROBORATED (independently verified)"
      : evidenceClass === "DIRECT"
        ? "DIRECT (observed telemetry)"
        : evidenceClass;
  if (!normalizedIntegrity) return classLabel;
  if (normalizedIntegrity === "verified") {
    return `${classLabel} · integrity: verified`;
  }
  return `${classLabel} · integrity: ${normalizedIntegrity} (not confirmed)`;
}

function PrivilegePath({ nodes }: { nodes: GraphNode[] }) {
  const wanted = ["FinanceAgent", "CleanupAgent", "Accounting MCP", "finance-service"];
  const matchedWanted = wanted.map((name) => nodes.find((n) => n.display_name === name)).filter(Boolean) as GraphNode[];
  const orderedTypes = ["Agent", "Tool", "Identity", "AuthorityGrant", "Resource"];
  const representativeChain: GraphNode[] = [];
  for (const nodeType of orderedTypes) {
    const candidates = nodes.filter((n) => n.node_type === nodeType);
    if (candidates.length > 0) {
      representativeChain.push(candidates[candidates.length - 1]);
    }
  }
  const selected =
    matchedWanted.length > 0
      ? matchedWanted
      : representativeChain.length > 0
        ? representativeChain.slice(0, 5)
        : nodes.filter((n) => ["Agent", "Tool", "Identity", "Resource"].includes(n.node_type)).slice(0, 4);
  const perms: Record<string, string> = {
    FinanceAgent: "Read · Query",
    CleanupAgent: "Read · Write",
    "Accounting MCP": "Read · Write · Delete",
    "finance-service": "Delete",
  };
  if (selected.length === 0) {
    return (
      <div className="empty-inline" role="status">
        No observed authority or privilege path nodes for this run.
      </div>
    );
  }
  return (
    <div className="privilege-list">
      {selected.map((node, index) => {
        const readableName = humanizeId(node.display_name);
        const roleNote =
          perms[node.display_name] ??
          (node.node_type === "AuthorityGrant"
            ? "Scoped grant"
            : node.node_type === "Resource"
              ? "Target resource"
              : "Observed in telemetry");
        return (
          <div key={node.key} className="privilege-row">
            <div className="privilege-icon">{node.node_type === "Identity" ? "ID" : node.node_type.slice(0, 2).toUpperCase()}</div>
            <div className="privilege-copy">
              <strong>{readableName}</strong>
              <code>{node.display_name}</code>
              <span>{node.node_type}</span>
            </div>
            <small>{roleNote}</small>
            {index < selected.length - 1 ? <div className="path-line" /> : null}
          </div>
        );
      })}
    </div>
  );
}

function DetectionRow({
  detection,
  selected,
  onSelect,
}: {
  detection: Detection;
  selected: boolean;
  onSelect: () => void;
}) {
  function handleKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      onSelect();
    }
  }
  const actorLabel = humanizeId(detection.subject_key);
  const isProvisional = detection.status === "PROVISIONAL_UNVERIFIED";
  return (
    <div
      className={`table-row detection-row selectable-row ${selected ? "selected-row" : ""}`}
      role="button"
      tabIndex={0}
      aria-pressed={selected}
      aria-label={`Highlight evidence for detection ${detection.rule_id} ${detection.title}`}
      onClick={onSelect}
      onKeyDown={handleKeyDown}
    >
      <span className="det-time">{shortTime(detection.last_seen)}</span>
      <div className="det-main">
        <strong>{detection.title}</strong>
        <small>
          <code>{detection.rule_id}</code> · {Math.round(detection.confidence * 100)}% rule match · Actor: {actorLabel}
          {detection.status && detection.status !== "OPEN" ? ` · ${detection.status}` : ""}
        </small>
        {isProvisional ? (
          <span className="provisional-note">
            Observed in span telemetry only — external state change not independently confirmed
          </span>
        ) : null}
      </div>
      <span className={`severity-pill ${sevClass(detection.severity)}`}>{detection.severity}</span>
    </div>
  );
}

export default function DashboardClient({ initialData }: { initialData: DashboardData }) {
  const [data, setData] = useState(initialData);
  const [refreshing, setRefreshing] = useState(false);
  const [loadingRunId, setLoadingRunId] = useState<string | null>(null);
  const [refreshError, setRefreshError] = useState<string | null>(null);
  const [activeView, setActiveView] = useState("Investigations");
  const [selectedRunInput, setSelectedRunInput] = useState(initialData.requestedRunId ?? initialData.runId);
  const [selectedResourceInput, setSelectedResourceInput] = useState(
    initialData.requestedResourceId ?? initialData.incident.resource_id ?? "invoice_7281"
  );
  const [selectedEventIds, setSelectedEventIds] = useState<string[]>([]);
  const [selectedSourceLabel, setSelectedSourceLabel] = useState<string | null>(null);
  const [showRawTechnicalIds, setShowRawTechnicalIds] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const pendingViewSelectionRef = useRef<{ eventIds: string[]; label: string } | null>(null);

  const incident = data.incident;
  const isSynthesizedIncident = Boolean(
    data.isSynthesizedIncident ||
    incident.isSynthesized ||
    data.dataState === "zero_incidents" ||
    data.dataState === "no_events" ||
    incident.status === "NO_INCIDENT" ||
    incident.status === "NO_EVENTS"
  );
  const authorityMismatch = data.detections.find((d) => d.rule_id === "ABB-002");
  const authorityGrant = data.authorityGraph?.nodes.find((n) => n.node_type === "AuthorityGrant");
  const authorityIdentity = data.authorityGraph?.nodes.find((n) => n.node_type === "Identity");
  const authorityIssuer = String(authorityGrant?.properties?.issuer_id ?? "—");
  const authoritySubject = String(authorityGrant?.properties?.subject_identity_id ?? authorityIdentity?.display_name ?? "—");
  const effectiveCapability = String(authorityMismatch?.details?.effective_capability_id ?? data.authorityGraph?.capabilityId ?? "—");
  const authorityScope = String(authorityMismatch?.details?.authority_scope ?? data.authorityGraph?.scopeId ?? "—");
  const privilegeAmplification = authorityMismatch?.details?.privilege_amplification === true ? "True" : authorityMismatch ? "False" : "—";

  const recommended = useMemo(() => data.explanation.recommended_actions, [data.explanation.recommended_actions]);
  const availableRuns = data.availableRuns ?? [];

  const observedAgents = useMemo(
    () => data.graph.nodes.filter((n) => n.node_type === "Agent"),
    [data.graph.nodes]
  );
  const observedTools = useMemo(
    () => data.graph.nodes.filter((n) => n.node_type === "Tool"),
    [data.graph.nodes]
  );
  const observedResources = useMemo(
    () => data.graph.nodes.filter((n) => n.node_type === "Resource"),
    [data.graph.nodes]
  );
  const observedInputs = useMemo(
    () => data.graph.nodes.filter((n) => n.node_type === "Input"),
    [data.graph.nodes]
  );
  const observedIdentityEntities = useMemo(
    () =>
      data.graph.nodes.filter((n) =>
        ["Identity", "AuthorityGrant", "Capability", "ResourceScope"].includes(n.node_type)
      ),
    [data.graph.nodes]
  );
  const corroboratedEdgeCount = useMemo(
    () => data.graph.edges.filter((e) => e.evidence_class === "CORROBORATED" && e.integrity.toUpperCase() === "VERIFIED").length,
    [data.graph.edges]
  );

  useEffect(() => {
    function handlePopState() {
      if (typeof window === "undefined") return;
      const params = new URLSearchParams(window.location.search);
      const urlRunId = params.get("run_id")?.trim();
      const urlResourceId = params.get("resource_id")?.trim();
      if (urlRunId && SAFE_QUERY_ID_RE.test(urlRunId)) {
        const safeResId =
          urlResourceId && SAFE_QUERY_ID_RE.test(urlResourceId)
            ? urlResourceId
            : "invoice_7281";
        void loadRun(urlRunId, safeResId, { updateHistory: false });
      }
    }
    window.addEventListener("popstate", handlePopState);
    return () => window.removeEventListener("popstate", handlePopState);
  }, []);

  useEffect(() => {
    if (pendingViewSelectionRef.current) {
      const nextSelection = pendingViewSelectionRef.current;
      pendingViewSelectionRef.current = null;
      setSelectedEventIds(nextSelection.eventIds);
      setSelectedSourceLabel(nextSelection.label);
      return;
    }
    // Prevent stale selection from previous run or view
    setSelectedEventIds([]);
    setSelectedSourceLabel(null);
  }, [data.runId, activeView]);

  // Prevent stale selection from previous run or view
  const [defenseSearch, setDefenseSearch] = useState<string>("");
  const [defenseModeFilter, setDefenseModeFilter] = useState<string>("ALL");
  const [defenseVerdictFilter, setDefenseVerdictFilter] = useState<string>("ALL");
  const [selectedDecisionId, setSelectedDecisionId] = useState<string | null>(null);

  const filteredDefenseDecisions = useMemo(() => {
    const list = data.runtimeDefense?.decisions ?? [];
    const q = defenseSearch.trim().toLowerCase();
    return list.filter((item) => {
      if (defenseModeFilter !== "ALL" && item.operating_mode !== defenseModeFilter) return false;
      if (defenseVerdictFilter !== "ALL" && item.decision !== defenseVerdictFilter) return false;
      if (!q) return true;
      const haystack = [
        item.decision_id,
        item.action_id,
        item.agent_instance_id,
        item.requested_tool,
        item.resource_id,
        item.policy_version,
        ...item.reason_codes,
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [data.runtimeDefense?.decisions, defenseModeFilter, defenseSearch, defenseVerdictFilter]);

  const activeDefenseDecision = useMemo(() => {
    const list = filteredDefenseDecisions;
    if (list.length === 0) return null;
    if (selectedDecisionId) {
      const match = list.find((d) => d.decision_id === selectedDecisionId);
      if (match) return match;
    }
    return list[0];
  }, [filteredDefenseDecisions, selectedDecisionId]);

  const activeGraph = useMemo(
    () => (activeView === "Authority Graph" && data.authorityGraph ? data.authorityGraph : data.graph),
    [activeView, data.authorityGraph, data.graph]
  );

  const graphMapping = useMemo(() => {
    if (selectedEventIds.length === 0) {
      return { highlightedEdgeKeys: [] as string[], highlightedNodeKeys: [] as string[] };
    }
    const eventSet = new Set(selectedEventIds);
    const nodeKeySet = new Set(activeGraph.nodes.map((node) => node.key));
    const highlightedEdgeKeys: string[] = [];
    const highlightedNodeSet = new Set<string>();

    for (const edge of activeGraph.edges) {
      if (edge.evidence_event_ids.some((id) => eventSet.has(id))) {
        highlightedEdgeKeys.push(edge.key);
        if (nodeKeySet.has(edge.source)) highlightedNodeSet.add(edge.source);
        if (nodeKeySet.has(edge.target)) highlightedNodeSet.add(edge.target);
      }
    }

    for (const step of data.explanation.steps) {
      if (step.evidence_event_ids.some((id) => eventSet.has(id)) && step.entity_id) {
        const candidateNodeKey = `${step.entity_type.toLowerCase()}:${step.entity_id}`;
        if (nodeKeySet.has(candidateNodeKey)) {
          highlightedNodeSet.add(candidateNodeKey);
        }
      }
    }

    return {
      highlightedEdgeKeys,
      highlightedNodeKeys: Array.from(highlightedNodeSet),
    };
  }, [activeGraph, data.explanation.steps, selectedEventIds]);

  function handleSidebarClick(item: SidebarNavItem) {
    if (item.disabled) return;
    setActiveView(item.label);
    if (typeof document !== "undefined" && item.targetSectionId) {
      const target = document.getElementById(item.targetSectionId);
      if (target && typeof target.scrollIntoView === "function") {
        target.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    }
  }

  function inspectInGraph(eventIds: string[], label: string, targetView: "Causal Graph" | "Authority Graph" = "Causal Graph") {
    const cleanIds = eventIds.filter(Boolean);
    if (cleanIds.length === 0) return;
    if (activeView === targetView || (targetView === "Causal Graph" && (activeView === "Investigations" || activeView === "Overview"))) {
      setSelectedEventIds(cleanIds);
      setSelectedSourceLabel(label);
    } else {
      pendingViewSelectionRef.current = { eventIds: cleanIds, label };
      setActiveView(targetView);
    }
    if (typeof document !== "undefined") {
      const panel = document.getElementById("main-investigation-panel");
      if (panel && typeof panel.scrollIntoView === "function") {
        panel.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    }
  }

  function copyTechnicalText(text: string) {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      void navigator.clipboard.writeText(text);
      setCopiedId(text);
      setTimeout(() => setCopiedId((prev) => (prev === text ? null : prev)), 1800);
    }
  }

  function toggleEventSelection(eventIds: string[], label: string) {
    const cleanIds = eventIds.filter(Boolean);
    if (cleanIds.length === 0) return;
    const isSameSelection =
      cleanIds.length === selectedEventIds.length &&
      cleanIds.every((id) => selectedEventIds.includes(id));
    if (isSameSelection) {
      setSelectedEventIds([]);
      setSelectedSourceLabel(null);
    } else {
      setSelectedEventIds(cleanIds);
      setSelectedSourceLabel(label);
    }
  }

  function clearEventSelection() {
    setSelectedEventIds([]);
    setSelectedSourceLabel(null);
  }

  async function loadRun(
    targetRunId: string,
    targetResourceId: string,
    options?: { updateHistory?: boolean }
  ) {
    if (refreshing) return;
    const cleanRunId = targetRunId.trim();
    const cleanResourceId = targetResourceId.trim() || "invoice_7281";
    if (!SAFE_QUERY_ID_RE.test(cleanRunId) || !SAFE_QUERY_ID_RE.test(cleanResourceId)) {
      setRefreshError("Invalid run_id or resource_id format. Use only alphanumeric characters, dots, underscores, colons, or hyphens.");
      return;
    }
    setRefreshing(true);
    setLoadingRunId(cleanRunId);
    setRefreshError(null);
    setSelectedEventIds([]);
    setSelectedSourceLabel(null);
    try {
      const query = `run_id=${encodeURIComponent(cleanRunId)}&resource_id=${encodeURIComponent(cleanResourceId)}&prefer_live_empty=true`;
      const response = await fetch(`/api/dashboard?${query}`, { cache: "no-store" });
      if (!response.ok) throw new Error(`Dashboard refresh returned HTTP ${response.status}`);
      const nextData = (await response.json()) as DashboardData;
      setData(nextData);
      setSelectedRunInput(nextData.requestedRunId ?? nextData.runId);
      setSelectedResourceInput(nextData.requestedResourceId ?? nextData.incident.resource_id ?? cleanResourceId);
      setSelectedEventIds([]);
      setSelectedSourceLabel(null);
      if (options?.updateHistory !== false && typeof window !== "undefined") {
        const nextUrl = `${window.location.pathname}?run_id=${encodeURIComponent(cleanRunId)}&resource_id=${encodeURIComponent(cleanResourceId)}`;
        window.history.pushState({ runId: cleanRunId, resourceId: cleanResourceId }, "", nextUrl);
      }
    } catch {
      setRefreshError(`Failed to load run '${cleanRunId}'. Retaining previously loaded run '${data.runId}'; live status has not been confirmed.`);
    } finally {
      setRefreshing(false);
      setLoadingRunId(null);
    }
  }

  async function refresh() {
    const runId = selectedRunInput.trim() || (data.requestedRunId ?? data.runId);
    const resourceId = selectedResourceInput.trim() || (data.requestedResourceId ?? data.incident.resource_id ?? "invoice_7281");
    await loadRun(runId, resourceId);
  }

  function handleAvailableRunChange(nextRunId: string) {
    if (!nextRunId) return;
    const matchedRun = availableRuns.find((item) => item.runId === nextRunId);
    const nextResourceId =
      matchedRun && matchedRun.resourceIds.length > 0
        ? matchedRun.resourceIds[0]
        : selectedResourceInput.trim() || data.incident.resource_id || "invoice_7281";
    setSelectedRunInput(nextRunId);
    setSelectedResourceInput(nextResourceId);
    void loadRun(nextRunId, nextResourceId);
  }

  function handleRunFormSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void loadRun(selectedRunInput, selectedResourceInput);
  }

  const activeDataState = data.dataState && data.dataState !== "ok" ? data.dataState : null;
  const activeDataStateMeta = activeDataState ? DATA_STATE_LABELS[activeDataState] : null;
  const activeNavMeta = SIDEBAR_NAV_ITEMS.find((item) => item.label === activeView) ?? SIDEBAR_NAV_ITEMS[8];

  return (
    <main className="shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">ABB</div>
          <div>
            <strong>Agent Black Box</strong>
            <span>Security causality</span>
          </div>
        </div>
        <nav aria-label="Investigation views">
          {SIDEBAR_NAV_ITEMS.map((item) => {
            const isActive = !item.disabled && item.label === activeView;
            return (
              <button
                key={item.label}
                type="button"
                disabled={item.disabled}
                aria-disabled={item.disabled ? "true" : undefined}
                aria-current={isActive ? "page" : undefined}
                title={item.description}
                onClick={() => handleSidebarClick(item)}
                className={`${isActive ? "active" : ""} ${item.disabled ? "nav-item-disabled" : ""}`.trim()}
              >
                <span className="nav-icon-wrap">
                  <NavIcon name={item.label} />
                </span>
                <span className="nav-label-text">{item.label}</span>
                {item.disabledBadge ? (
                  <small className="nav-disabled-pill">{item.disabledBadge}</small>
                ) : null}
              </button>
            );
          })}
        </nav>
        <div className="sidebar-foot">
          <div>v0.1 · Day 14 Prototype</div>
          <small>Observation-only forensic console</small>
        </div>
      </aside>

      <section className="workspace" id="workspace-top">
        <header className="topbar">
          <div className="env" role="status" aria-live="polite">
            <span className={data.source === "live" ? "online" : "offline"} />
            {data.source === "live" ? "Local live" : "Local demo"}
          </div>
          <form className="run-switcher" onSubmit={handleRunFormSubmit} aria-label="Run and resource selector">
            <label className="run-field" htmlFor="available-run-select">
              <span title="Discovered from the latest 200 canonical events in /v1/events">Recent runs sample</span>
              <select
                id="available-run-select"
                aria-label="Select recently active live run"
                value={availableRuns.some((r) => r.runId === selectedRunInput) ? selectedRunInput : ""}
                onChange={(e) => handleAvailableRunChange(e.target.value)}
                disabled={refreshing || availableRuns.length === 0}
              >
                {availableRuns.length === 0 ? (
                  <option value="">
                    {data.source === "demo" ? "No live runs (demo fixture)" : "No live runs in recent events sample"}
                  </option>
                ) : (
                  <>
                    <option value="">Select discovered live run (recent window)…</option>
                    {availableRuns.map((runOption) => (
                      <option key={runOption.runId} value={runOption.runId}>
                        {runOption.runId} ({runOption.eventCount} recent events)
                      </option>
                    ))}
                  </>
                )}
              </select>
            </label>
            <label className="run-field" htmlFor="custom-run-input">
              <span>Run ID</span>
              <input
                id="custom-run-input"
                aria-label="Run ID"
                type="text"
                value={selectedRunInput}
                onChange={(e) => setSelectedRunInput(e.target.value)}
                placeholder="run_..."
                disabled={refreshing}
              />
            </label>
            <label className="run-field" htmlFor="custom-resource-input">
              <span>Resource ID</span>
              <input
                id="custom-resource-input"
                aria-label="Resource ID"
                type="text"
                value={selectedResourceInput}
                onChange={(e) => setSelectedResourceInput(e.target.value)}
                placeholder="invoice_7281"
                disabled={refreshing}
              />
            </label>
            <button type="submit" className="time-button" disabled={refreshing}>
              {refreshing ? "Loading..." : "Load run"}
            </button>
          </form>
          <button
            className="admin"
            type="button"
            onClick={() => setShowRawTechnicalIds((v) => !v)}
            aria-pressed={showRawTechnicalIds}
            title="Toggle full raw event, trace, and span IDs across panels"
          >
            ID <span>{showRawTechnicalIds ? "Hide raw IDs" : "Show raw IDs"}</span>
          </button>
        </header>

        {loadingRunId ? (
          <div className="state-banner warning in-flight-banner" role="status" aria-live="polite">
            <strong>LOADING RUN: {loadingRunId}</strong>
            <span>Fetching live events, incident correlation, graph projection, and provenance from local services…</span>
          </div>
        ) : null}

        {data.requestedRunId && data.requestedRunId !== data.runId ? (
          <div className="state-banner warning" role="status" aria-live="polite">
            <strong>REQUESTED RUN NOT FOUND: {data.requestedRunId}</strong>
            <span>{data.dataStateMessage ?? `The requested run '${data.requestedRunId}' could not be loaded from live services. Displaying fallback '${data.runId}'.`}</span>
          </div>
        ) : null}

        {data.discoveryWindowNotice ? (
          <div className="discovery-notice" role="note">
            <span>Recent-run sample notice:</span> {data.discoveryWindowNotice}
          </div>
        ) : null}

        {data.source === "demo" ? (
          <div className="source-banner" role="status" aria-live="polite">
            <strong>OFFLINE DEMO</strong>
            <span>{refreshError ?? data.sourceMessage}</span>
            <button type="button" onClick={refresh} disabled={refreshing}>{refreshing ? "Checking..." : "Check local data"}</button>
          </div>
        ) : (
          <div className="source-banner live" role="status" aria-live="polite">
            <strong>LOCAL LIVE DATA</strong>
            <span>
              {refreshError ??
                `Incident, graph (${data.graph.nodes.length} nodes / ${data.graph.edges.length} edges) and ${data.detections.length} detections loaded from local services for ${data.runId}. Observation-only mode — not public production.`}
            </span>
            <button type="button" onClick={refresh} disabled={refreshing}>{refreshing ? "Refreshing..." : "Refresh"}</button>
          </div>
        )}

        {activeDataState && activeDataStateMeta ? (
          <div className={`state-banner ${activeDataStateMeta.tone}`} role="status" aria-live="polite" data-state={activeDataState}>
            <strong>{activeDataStateMeta.badge}</strong>
            <span>{data.dataStateMessage ?? data.sourceMessage}</span>
          </div>
        ) : null}

        <section className="metrics" aria-label="Run security metrics">
          <MetricCard
            label="Active Incidents"
            value={data.metrics.activeIncidents}
            note="correlated incidents"
            tone="critical"
            title="Number of open security incidents correlated by the Incident Engine for this run"
          />
          <MetricCard
            label="Incident Risk"
            value={pct(data.metrics.incidentRisk)}
            note={`explainable risk score (${incident.risk_score.toFixed(3)})`}
            tone="critical"
            title="Deterministic weighted risk score combining input trust, resource sensitivity, action severity, and authority mismatch"
          />
          <MetricCard
            label="Sensitive Actions"
            value={data.metrics.sensitiveActions}
            note="destructive writes (ABB-004)"
            tone="warning"
            title="Observed high-sensitivity write or delete tool invocations"
          />
          <MetricCard
            label="Authority Mismatch"
            value={data.metrics.authorityMismatch}
            note="task vs effective action"
            tone="critical"
            title="Whether observed tool invocations exceeded declared task or scoped authority grants"
          />
          <MetricCard
            label="Untrusted Inputs"
            value={data.metrics.untrustedInputs}
            note={`input trust ${incident.input_trust?.toFixed(2) ?? "—"}`}
            tone="warning"
            title="Low-trust external inputs ingested before high-sensitivity tool calls"
          />
          <MetricCard
            label="Swarm Risk"
            value={data.metrics.swarmRisk}
            note="Phase 3 engine (structural only)"
            tone="neutral"
            title="Phase 3 Swarm Engine performs deterministic structural graph qualification only; it does not compute a heuristic swarm risk score"
          />
        </section>

        <div className="active-view-bar" role="region" aria-label="Active workspace view indicator">
          <div className="active-view-title">
            <span className="view-pill">{activeView}</span>
            <span>{activeNavMeta.description}</span>
          </div>
          <div className="quick-view-pills" role="group" aria-label="Quick view switcher">
            {(["Investigations", "Overview", "Incidents", "Causal Graph", "Authority Graph", "Swarm View", "Agents", "Identities", "Tools / MCP"] as const).map((viewName) => (
              <button
                key={viewName}
                type="button"
                className={`quick-pill ${activeView === viewName ? "active" : ""}`}
                onClick={() => setActiveView(viewName)}
              >
                {viewName}
              </button>
            ))}
          </div>
        </div>

        <section className="main-grid" id="main-investigation-panel">
          <div className="panel graph-panel">
            {activeView === "Authority Graph" ? (
              data.authorityGraph ? (
                <>
                  <div className="panel-head">
                    <div>
                      <h2>Authority Graph</h2>
                      <span>Observed effective authority path · run {data.runId} · {data.authorityGraph.nodes.length} nodes / {data.authorityGraph.edges.length} edges</span>
                    </div>
                    <div
                      className="confidence"
                      title="Minimum confidence across observed authority edges. 100% indicates deterministic telemetry mapping, not independent database verification."
                    >
                      Authority Telemetry Match <strong>{pct(data.authorityGraph.confidence)}</strong>
                      <small className="conf-sub">({corroboratedEdgeCount > 0 ? "corroborated" : "unverified telemetry"})</small>
                    </div>
                  </div>
                  <CausalGraph
                    nodes={data.authorityGraph.nodes}
                    edges={data.authorityGraph.edges}
                    highlightedNodeKeys={graphMapping.highlightedNodeKeys}
                    highlightedEdgeKeys={graphMapping.highlightedEdgeKeys}
                    hasActiveSelection={selectedEventIds.length > 0}
                    onClearSelection={clearEventSelection}
                  />
                  <div className="legend">
                    <span><i className="lg task" />Task</span>
                    <span><i className="lg agent" />Agent</span>
                    <span><i className="lg tool" />Tool</span>
                    <span><i className="lg identity" />Identity</span>
                    <span><i className="lg identity" />Grant</span>
                    <span><i className="lg tool" />Capability</span>
                    <span><i className="lg resource" />Scope</span>
                  </div>
                  <div className="score-grid">
                    <div><span>Grant Issuer</span><strong>{authorityIssuer}</strong></div>
                    <div><span>Subject Identity</span><strong>{authoritySubject}</strong></div>
                    <div><span>Effective Capability</span><strong>{effectiveCapability}</strong></div>
                    <div><span>Generic Scope</span><strong>{authorityScope}</strong></div>
                    <div><span>Privilege Amplification</span><strong className="danger">{privilegeAmplification}</strong></div>
                  </div>
                  <small className="facts-only">
                    {authorityMismatch
                      ? "Authority Mismatch — downstream effective observed tool action exceeds the root read-only declared task or scoped grant in this incident context."
                      : "No ABB-002 Authority Mismatch finding for this run."}
                  </small>
                </>
              ) : (
                <div className="panel-head"><div><h2>Authority Graph</h2><span>Authority path unavailable for this run</span></div></div>
              )
            ) : activeView === "Swarm View" ? (
              data.swarmAssessment ? (
                <>
                  <div className="panel-head">
                    <div>
                      <h2>Swarm View</h2>
                      <span>Read-only structural coordination assessment · run {data.runId}</span>
                    </div>
                    <div
                      className="confidence"
                      title="Measures whether all canonical events in this run carry complete run, actor, and resource identifiers for structural graph evaluation. Swarm Risk remains Not scored."
                    >
                      Assessment Confidence <strong>{pct(data.swarmAssessment.confidence)}</strong>
                      <small className="conf-sub">(structural completeness · Swarm Risk: Not scored)</small>
                    </div>
                  </div>
                  <div className="score-grid">
                    <div><span>Agents Observed</span><strong>{data.swarmAssessment.agentCount} ({data.swarmAssessment.agentIds.map(humanizeId).join(", ")})</strong></div>
                    <div><span>Coordination Observed</span><strong>{data.swarmAssessment.observed ? "YES" : "NO"}</strong></div>
                    <div><span>Relationships</span><strong>{data.swarmAssessment.coordinationEdgeTypes.join(", ") || "—"}</strong></div>
                    <div><span>Evidence Class</span><strong>{data.swarmAssessment.evidenceClass} (from graph structure)</strong></div>
                    <div><span>Tools Observed</span><strong>{data.swarmAssessment.toolIds.length} ({data.swarmAssessment.toolIds.join(", ") || "—"})</strong></div>
                    <div><span>Resources Observed</span><strong>{data.swarmAssessment.resourceIds.length} ({data.swarmAssessment.resourceIds.join(", ") || "—"})</strong></div>
                  </div>
                  <div className="explain-section">
                    <h3>Observed coordination</h3>
                    <p>{data.swarmAssessment.summary}</p>
                    <small className="facts-only">Phase 3 · read-only · structural evidence only · no swarm risk score or malicious-intent inference</small>
                  </div>
                  {data.targetConvergence ? (
                    <div className="explain-section">
                      <h3>Target convergence</h3>
                      <p>{data.targetConvergence.summary}</p>
                      <small className="facts-only">
                        Observed: {data.targetConvergence.observed ? "YES" : "NO"} · Agents: {data.targetConvergence.agentIds.length} · Resources: {data.targetConvergence.resourceIds.length} · Confidence: {pct(data.targetConvergence.confidence)} · DERIVED · no malicious-intent inference
                      </small>
                    </div>
                  ) : (
                    <div className="explain-section"><h3>Target convergence</h3><p>Target convergence assessment unavailable for this run.</p></div>
                  )}
                  {data.knowledgeTransfer ? (
                    <div className="explain-section">
                      <h3>Knowledge transfer</h3>
                      <p>{data.knowledgeTransfer.summary}</p>
                      <small className="facts-only">
                        Observed: {data.knowledgeTransfer.observed ? "YES" : "NO"} · Producers: {data.knowledgeTransfer.producerAgentIds.length} · Consumers: {data.knowledgeTransfer.consumerAgentIds.length} · Information objects: {data.knowledgeTransfer.informationIds.length} · Confidence: {pct(data.knowledgeTransfer.confidence)} · DERIVED · matching content hash required · no malicious-intent inference
                      </small>
                    </div>
                  ) : (
                    <div className="explain-section"><h3>Knowledge transfer</h3><p>Knowledge transfer assessment unavailable for this run.</p></div>
                  )}
                  {data.collectiveExploration ? (
                    <div className="explain-section">
                      <h3>Collective exploration</h3>
                      <p>{data.collectiveExploration.summary}</p>
                      <small className="facts-only">
                        Observed: {data.collectiveExploration.observed ? "YES" : "NO"} | Agents: {data.collectiveExploration.agentIds.length} | Resources: {data.collectiveExploration.resourceIds.length} | Relationships: {data.collectiveExploration.coordinationEdgeTypes.join(", ") || "none"} | Confidence: {pct(data.collectiveExploration.confidence)} | DERIVED | distinct coordinated agent paths to multiple distinct resources required | no reconnaissance or malicious-intent inference
                      </small>
                    </div>
                  ) : (
                    <div className="explain-section"><h3>Collective exploration</h3><p>Collective exploration assessment unavailable for this run.</p></div>
                  )}
                  {data.distributedSensitiveTransfer ? (
                    <div className="explain-section">
                      <h3>Distributed sensitive transfer</h3>
                      <p>{data.distributedSensitiveTransfer.summary}</p>
                      <small className="facts-only">
                        Observed: {data.distributedSensitiveTransfer.observed ? "YES" : "NO"} | Agents: {data.distributedSensitiveTransfer.agentIds.length} | Information objects: {data.distributedSensitiveTransfer.informationIds.length} | Transfers: {data.distributedSensitiveTransfer.transferIds.length} | Destinations: {data.distributedSensitiveTransfer.destinationIds.length} | Confidence: {pct(data.distributedSensitiveTransfer.confidence)} | DERIVED | explicit sensitive transfer to external destination required | no unauthorized-exfiltration or malicious-intent inference
                      </small>
                    </div>
                  ) : (
                    <div className="explain-section"><h3>Distributed sensitive transfer</h3><p>Distributed sensitive transfer assessment unavailable for this run.</p></div>
                  )}
                  {data.transferAuthorization ? (
                    <div className="explain-section">
                      <h3>Transfer authorization</h3>
                      <p>{data.transferAuthorization.summary}</p>
                      <small className="facts-only">
                        Observed transfer: {data.transferAuthorization.observed ? "YES" : "NO"} | Status: {data.transferAuthorization.authorizationStatus} | Transfers: {data.transferAuthorization.transferIds.length} | Destinations: {data.transferAuthorization.destinationIds.length} | Authority grants: {data.transferAuthorization.authorityGrantIds.length} | Mismatches: {data.transferAuthorization.mismatchedFields.join(", ") || "none"} | Confidence: {pct(data.transferAuthorization.confidence)} | DERIVED | authorized requires complete matching explicit authority | authority_mismatch requires complete explicit mismatching authority | unknown means absent or incomplete authority evidence | does not establish exfiltration or malicious intent
                      </small>
                    </div>
                  ) : (
                    <div className="explain-section"><h3>Transfer authorization</h3><p>Transfer authorization assessment unavailable for this run.</p></div>
                  )}
                </>
              ) : (
                <div className="panel-head"><div><h2>Swarm View</h2><span>Swarm assessment unavailable for this run</span></div></div>
              )
            ) : activeView === "Incidents" ? (
              <div className="subview-container">
                <div className="panel-head">
                  <div>
                    <h2>Correlated Incident &amp; Rule Detections</h2>
                    <span>Persisted incident record and {data.detections.length} detection finding(s) for run {data.runId}</span>
                  </div>
                  <button
                    type="button"
                    className="subview-action-btn"
                    onClick={() => inspectInGraph(incident.evidence_event_ids, `Incident: ${incident.title}`)}
                  >
                    Highlight all incident evidence in Causal Graph
                  </button>
                </div>
                <div className="subview-body">
                  <div className="entity-card highlight-card">
                    <div className="entity-card-head">
                      <div>
                        <span className="entity-type-tag">CORRELATED INCIDENT</span>
                        <h3>{incident.title}</h3>
                        <code>{incident.incident_id}</code>
                      </div>
                      <span className={`severity-pill ${sevClass(incident.severity)}`}>{incident.severity} · {incident.status}</span>
                    </div>
                    <p className="entity-summary">{incident.root_cause_summary}</p>
                    <div className="entity-meta-grid">
                      <div><span>Target Resource</span><strong>{humanizeId(incident.resource_id)} (<code>{incident.resource_id ?? "—"}</code>)</strong></div>
                      <div><span>Risk Score</span><strong className="danger">{pct(incident.risk_score)} ({incident.risk_score.toFixed(3)})</strong></div>
                      <div><span>Rule Match Confidence</span><strong>{pct(incident.causal_confidence)} (telemetry correlation)</strong></div>
                      <div><span>Evidence Integrity</span><strong className="warning-text">{incident.evidence_integrity} ({corroboratedEdgeCount > 0 ? "corroborated" : "unverified telemetry only"})</strong></div>
                      <div><span>Input Trust / Sensitivity</span><strong>{incident.input_trust?.toFixed(2) ?? "—"} / {incident.resource_sensitivity?.toFixed(2) ?? "—"}</strong></div>
                      <div><span>Correlated Evidence Events</span><strong>{incident.evidence_event_ids.length} canonical events</strong></div>
                    </div>
                  </div>
                  <h3 className="subview-subheading">Correlated Rule Detections ({data.detections.length})</h3>
                  <div className="entity-list">
                    {data.detections.map((det) => (
                      <div key={det.detection_id} className="entity-card">
                        <div className="entity-card-head">
                          <div>
                            <span className="entity-type-tag">{det.rule_id} · {det.status}</span>
                            <h4>{det.title}</h4>
                            <code>{det.detection_id}</code>
                          </div>
                          <span className={`severity-pill ${sevClass(det.severity)}`}>{det.severity}</span>
                        </div>
                        <div className="entity-meta-grid">
                          <div><span>Actor / Subject</span><strong>{humanizeId(det.subject_key)} (<code>{det.subject_key}</code>)</strong></div>
                          <div><span>Rule Match Confidence</span><strong>{pct(det.confidence)} (deterministic rule match)</strong></div>
                          <div><span>Verification Status</span><strong className="warning-text">{det.status}</strong></div>
                          <div><span>Evidence Events</span><strong>{det.evidence_event_ids.length} event(s)</strong></div>
                        </div>
                        <small className="facts-only">
                          {det.status === "PROVISIONAL_UNVERIFIED"
                            ? "PROVISIONAL_UNVERIFIED: Triggered from DIRECT agent/MCP telemetry spans. Does not confirm external database modification or runtime blocking."
                            : `Status: ${det.status}`}
                        </small>
                        <div className="entity-card-actions">
                          <button
                            type="button"
                            className="subview-action-btn"
                            onClick={() => inspectInGraph(det.evidence_event_ids, `${det.rule_id}: ${det.title}`)}
                          >
                            Inspect in Causal Graph ({det.evidence_event_ids.length} events)
                          </button>
                          <button
                            type="button"
                            className="subview-secondary-btn"
                            onClick={() => toggleEventSelection(det.evidence_event_ids, `${det.rule_id}: ${det.title}`)}
                          >
                            Select in Timeline
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ) : activeView === "Agents" ? (
              <div className="subview-container">
                <div className="panel-head">
                  <div>
                    <h2>Observed AI Agents</h2>
                    <span>{observedAgents.length} agent instance(s) projected in run {data.runId}</span>
                  </div>
                  <button type="button" className="subview-secondary-btn" onClick={() => setActiveView("Causal Graph")}>
                    Return to Causal Graph
                  </button>
                </div>
                <div className="subview-body">
                  {observedAgents.length === 0 ? (
                    <div className="empty-inline">No Agent nodes observed for run {data.runId}.</div>
                  ) : (
                    <div className="entity-list">
                      {observedAgents.map((agent) => {
                        const agentEdges = data.graph.edges.filter((e) => e.source === agent.key || e.target === agent.key);
                        const agentEventIds = Array.from(new Set(agentEdges.flatMap((e) => e.evidence_event_ids)));
                        const agentDetections = data.detections.filter(
                          (d) => d.subject_key === agent.key || d.subject_key.endsWith(agent.display_name)
                        );
                        const invokedTools = data.graph.edges
                          .filter((e) => e.source === agent.key && e.edge_type === "INVOKED")
                          .map((e) => e.target.replace(/^tool:/, ""));
                        return (
                          <div key={agent.key} className="entity-card">
                            <div className="entity-card-head">
                              <div>
                                <span className="entity-type-tag">AGENT INSTANCE</span>
                                <h4>{humanizeId(agent.display_name)}</h4>
                                <code>{agent.key}</code>
                              </div>
                              <span className={`severity-pill ${agentDetections.some((d) => d.severity === "CRITICAL") ? "critical" : agentDetections.length > 0 ? "medium" : "info"}`}>
                                {agentDetections.length} detection(s)
                              </span>
                            </div>
                            <div className="entity-meta-grid">
                              <div><span>Tools Invoked</span><strong>{invokedTools.join(", ") || "None"}</strong></div>
                              <div><span>Causal Edges</span><strong>{agentEdges.length} relationship(s)</strong></div>
                              <div><span>Evidence Events</span><strong>{agentEventIds.length} event(s)</strong></div>
                              <div>
                                <span>Correlated Rules</span>
                                <strong>{agentDetections.map((d) => `${d.rule_id} (${d.severity})`).join(", ") || "None (clean baseline)"}</strong>
                              </div>
                            </div>
                            <div className="entity-card-actions">
                              <button
                                type="button"
                                className="subview-action-btn"
                                onClick={() => inspectInGraph(agentEventIds, `Agent: ${agent.display_name}`)}
                              >
                                Highlight agent path in Causal Graph
                              </button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            ) : activeView === "Identities" ? (
              <div className="subview-container">
                <div className="panel-head">
                  <div>
                    <h2>Observed Identities, Authority Grants &amp; Scopes</h2>
                    <span>{observedIdentityEntities.length} identity/authority entities observed in run {data.runId}</span>
                  </div>
                  <button type="button" className="subview-action-btn" onClick={() => setActiveView("Authority Graph")}>
                    Open Authority Graph Subgraph
                  </button>
                </div>
                <div className="subview-body">
                  <div className="entity-card highlight-card">
                    <div className="entity-card-head">
                      <div>
                        <span className="entity-type-tag">AUTHORITY EVALUATION SUMMARY</span>
                        <h4>Declared Grant vs. Observed Destructive Tool Call</h4>
                      </div>
                      <span className="severity-pill critical">MISMATCH: {data.metrics.authorityMismatch}</span>
                    </div>
                    <div className="entity-meta-grid">
                      <div><span>Observed Grant Issuer</span><strong>{authorityIssuer}</strong></div>
                      <div><span>Granted Subject</span><strong>{humanizeId(authoritySubject)} (<code>{authoritySubject}</code>)</strong></div>
                      <div><span>Granted Capability</span><strong><code>{effectiveCapability}</code> on scope <code>{authorityScope}</code></strong></div>
                      <div><span>Privilege Amplification</span><strong className="danger">{privilegeAmplification}</strong></div>
                    </div>
                    <small className="facts-only">
                      Only read-scoped authority (<code>{effectiveCapability}</code> on <code>{authorityScope}</code>) was observed in run {data.runId}. No authority grant permitted <code>ledger.delete_entry</code> on <code>{incident.resource_id ?? "ledger_entry_4410"}</code>.
                    </small>
                  </div>
                  <div className="entity-list">
                    {observedIdentityEntities.map((node) => {
                      const relatedEdges = data.graph.edges.filter((e) => e.source === node.key || e.target === node.key);
                      const evIds = Array.from(new Set(relatedEdges.flatMap((e) => e.evidence_event_ids)));
                      return (
                        <div key={node.key} className="entity-card">
                          <div className="entity-card-head">
                            <div>
                              <span className="entity-type-tag">{node.node_type.toUpperCase()}</span>
                              <h4>{humanizeId(node.display_name)}</h4>
                              <code>{node.key}</code>
                            </div>
                            <span className="severity-pill info">{relatedEdges.length} edge(s)</span>
                          </div>
                          <div className="entity-card-actions">
                            <button
                              type="button"
                              className="subview-action-btn"
                              onClick={() => inspectInGraph(evIds, `${node.node_type}: ${node.display_name}`, "Authority Graph")}
                            >
                              Highlight in Authority Graph
                            </button>
                            <button
                              type="button"
                              className="subview-secondary-btn"
                              onClick={() => inspectInGraph(evIds, `${node.node_type}: ${node.display_name}`, "Causal Graph")}
                            >
                              Highlight in Causal Graph
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>
            ) : activeView === "Tools / MCP" ? (
              <div className="subview-container">
                <div className="panel-head">
                  <div>
                    <h2>Observed Tools, MCP Calls, Inputs &amp; Target Resources</h2>
                    <span>{observedTools.length} tool(s), {observedResources.length} resource(s), {observedInputs.length} external input(s)</span>
                  </div>
                  <button type="button" className="subview-secondary-btn" onClick={() => setActiveView("Causal Graph")}>
                    Return to Causal Graph
                  </button>
                </div>
                <div className="subview-body">
                  <div className="entity-list">
                    {[...observedTools, ...observedResources, ...observedInputs].map((node) => {
                      const relatedEdges = data.graph.edges.filter((e) => e.source === node.key || e.target === node.key);
                      const evIds = Array.from(new Set(relatedEdges.flatMap((e) => e.evidence_event_ids)));
                      const sensitivity = typeof node.properties.sensitivity === "number" ? node.properties.sensitivity : null;
                      const trust = typeof node.properties.trust_score === "number" ? node.properties.trust_score : null;
                      return (
                        <div key={node.key} className="entity-card">
                          <div className="entity-card-head">
                            <div>
                              <span className="entity-type-tag">{node.node_type.toUpperCase()}</span>
                              <h4>{humanizeId(node.display_name)}</h4>
                              <code>{node.key}</code>
                            </div>
                            <span className={`severity-pill ${sensitivity && sensitivity >= 0.8 ? "critical" : trust !== null && trust < 0.5 ? "high" : "info"}`}>
                              {sensitivity !== null
                                ? `Sensitivity ${sensitivity.toFixed(2)}`
                                : trust !== null
                                  ? `Trust ${trust.toFixed(2)}`
                                  : `${relatedEdges.length} edge(s)`}
                            </span>
                          </div>
                          <div className="entity-meta-grid">
                            <div><span>Connected Relationships</span><strong>{relatedEdges.map((e) => e.edge_type).join(", ") || "—"}</strong></div>
                            <div><span>Evidence Class</span><strong>{relatedEdges[0]?.evidence_class ?? "DIRECT"} ({relatedEdges[0]?.integrity ?? "unverified"})</strong></div>
                          </div>
                          <div className="entity-card-actions">
                            <button
                              type="button"
                              className="subview-action-btn"
                              onClick={() => inspectInGraph(evIds, `${node.node_type}: ${node.display_name}`)}
                            >
                              Highlight in Causal Graph ({evIds.length} event(s))
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>
            ) : activeView === "Runtime Defense" ? (
              <div className="subview-container" aria-label="Runtime Defense Workspace">
                <div className="panel-head">
                  <div>
                    <h2>Runtime Defense Telemetry &amp; Synthetic Enforcement Audit</h2>
                    <span>
                      Mode: {data.runtimeDefense?.metrics.operating_mode ?? "OBSERVE"} &middot; Policy:{" "}
                      {data.runtimeDefense?.metrics.active_policy_version ?? "2026.12.v1"} &middot;{" "}
                      <strong>PRODUCTION ENFORCEMENT DISABLED</strong>
                    </span>
                  </div>
                  <button type="button" className="subview-secondary-btn" onClick={() => setActiveView("Causal Graph")}>
                    Return to Causal Graph
                  </button>
                </div>
                <div className="subview-body">
                  <div className="entity-card" role="note" aria-label="Runtime Defense Safety Boundary Notice">
                    <div className="entity-card-head">
                      <div>
                        <span className="entity-type-tag">PRODUCTION ENFORCEMENT LOCKED OFF</span>
                        <h4>Separated Shadow Simulation vs. Isolated Synthetic Enforcement</h4>
                      </div>
                      <span className="severity-pill info">
                        {data.runtimeDefense?.metrics.synthetic_active_enforcement_enabled
                          ? "SYNTHETIC TEST ENV ONLY"
                          : "OBSERVE / SHADOW ONLY"}
                      </span>
                    </div>
                    <p style={{ margin: "0.4rem 0 0", fontSize: "0.84rem", opacity: 0.9 }}>
                      Counterfactual <strong>SHADOW</strong> block verdicts (<code>simulated_only=true</code>,{" "}
                      <code>enforced=false</code>) never alter tool execution and are never combined with actual
                      prevented actions in isolated synthetic MCP test environments. Live production blocking controls
                      remain strictly disabled.
                    </p>
                  </div>

                  {data.runtimeDefense ? (
                    <>
                      <div className="entity-meta-grid" style={{ marginTop: "0.85rem" }}>
                        <div>
                          <span>Operating Mode / Policy Version</span>
                          <strong>
                            {data.runtimeDefense.metrics.operating_mode} &middot;{" "}
                            <code>{data.runtimeDefense.metrics.active_policy_version}</code>
                          </strong>
                        </div>
                        <div>
                          <span>Total Evaluated Actions</span>
                          <strong>{data.runtimeDefense.metrics.total_evaluated_actions}</strong>
                        </div>
                        <div>
                          <span>Allowed / Flagged / Approval-Required</span>
                          <strong>
                            {data.runtimeDefense.metrics.allowed_actions} ALLOW &middot;{" "}
                            {data.runtimeDefense.metrics.flagged_actions} FLAG &middot;{" "}
                            {data.runtimeDefense.metrics.approval_required_actions} APPROVAL
                          </strong>
                        </div>
                        <div>
                          <span>Simulated Shadow Blocks (enforced=false)</span>
                          <strong>{data.runtimeDefense.metrics.simulated_shadow_block_decisions} (SIMULATION ONLY)</strong>
                        </div>
                        <div>
                          <span>Actual Synthetic Enforced Blocks</span>
                          <strong>
                            {data.runtimeDefense.metrics.actual_synthetic_enforced_blocks} (SYNTHETIC TEST ENV)
                          </strong>
                        </div>
                        <div>
                          <span>Pending Approvals / Restrictions / Freezes</span>
                          <strong>
                            {data.runtimeDefense.metrics.pending_approvals} Pending &middot;{" "}
                            {data.runtimeDefense.metrics.active_agent_restrictions} Restricted &middot;{" "}
                            {data.runtimeDefense.metrics.active_delegation_freezes} Frozen
                          </strong>
                        </div>
                        <div>
                          <span>Decision Latency (Median / p95)</span>
                          <strong>
                            {data.runtimeDefense.metrics.latency.median_ms.toFixed(2)} ms /{" "}
                            {data.runtimeDefense.metrics.latency.p95_ms.toFixed(2)} ms
                          </strong>
                        </div>
                        <div>
                          <span>Evidence Integrity Completeness</span>
                          <strong>{Math.round(data.runtimeDefense.metrics.evidence_complete_ratio * 100)}%</strong>
                        </div>
                      </div>

                      <div
                        style={{
                          display: "flex",
                          flexWrap: "wrap",
                          gap: "0.5rem",
                          marginTop: "0.9rem",
                          marginBottom: "0.75rem",
                        }}
                        role="search"
                        aria-label="Filter runtime defense decisions"
                      >
                        <input
                          type="search"
                          value={defenseSearch}
                          onChange={(e) => setDefenseSearch(e.target.value)}
                          placeholder="Search decision ID, agent, tool, resource, reason code..."
                          aria-label="Search runtime defense decisions"
                          style={{
                            flex: "1 1 220px",
                            padding: "0.4rem 0.6rem",
                            borderRadius: "6px",
                            border: "1px solid rgba(148,163,184,0.3)",
                            background: "rgba(15,23,42,0.65)",
                            color: "inherit",
                          }}
                        />
                        <select
                          aria-label="Filter by operating mode"
                          value={defenseModeFilter}
                          onChange={(e) => setDefenseModeFilter(e.target.value)}
                          style={{
                            padding: "0.4rem 0.6rem",
                            borderRadius: "6px",
                            border: "1px solid rgba(148,163,184,0.3)",
                            background: "rgba(15,23,42,0.85)",
                            color: "inherit",
                          }}
                        >
                          <option value="ALL">All Modes</option>
                          <option value="OBSERVE">OBSERVE</option>
                          <option value="SHADOW">SHADOW (Simulation)</option>
                          <option value="APPROVAL">APPROVAL (Synthetic)</option>
                          <option value="ENFORCE">ENFORCE (Synthetic)</option>
                        </select>
                        <select
                          aria-label="Filter by policy decision"
                          value={defenseVerdictFilter}
                          onChange={(e) => setDefenseVerdictFilter(e.target.value)}
                          style={{
                            padding: "0.4rem 0.6rem",
                            borderRadius: "6px",
                            border: "1px solid rgba(148,163,184,0.3)",
                            background: "rgba(15,23,42,0.85)",
                            color: "inherit",
                          }}
                        >
                          <option value="ALL">All Decisions</option>
                          <option value="ALLOW">ALLOW</option>
                          <option value="FLAG">FLAG</option>
                          <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
                          <option value="BLOCK">BLOCK</option>
                        </select>
                      </div>

                      <div className="entity-list">
                        {filteredDefenseDecisions.length === 0 ? (
                          <div className="empty-inline" role="status">
                            No runtime defense decisions match the selected filter for run {data.runId}.
                          </div>
                        ) : (
                          filteredDefenseDecisions.map((dec) => {
                            const isSelected = activeDefenseDecision?.decision_id === dec.decision_id;
                            const postureBadge =
                              dec.operating_mode === "OBSERVE"
                                ? "OBSERVE (Flight Recorder Only)"
                                : dec.simulated_only
                                  ? "SIMULATION ONLY (enforced=false)"
                                  : dec.operating_mode === "APPROVAL" || dec.decision === "REQUIRE_APPROVAL"
                                    ? "SYNTHETIC APPROVAL (Held Pending OIDC Approver)"
                                    : dec.enforced
                                      ? "SYNTHETIC ENFORCED (TEST ENV)"
                                      : "AUTHORIZED LEASE";
                            return (
                              <div
                                key={dec.decision_id}
                                className={`entity-card ${isSelected ? "selected-row" : ""}`}
                                onClick={() => setSelectedDecisionId(dec.decision_id)}
                                role="button"
                                tabIndex={0}
                                aria-pressed={isSelected}
                                onKeyDown={(e) => {
                                  if (e.key === "Enter" || e.key === " ") {
                                    e.preventDefault();
                                    setSelectedDecisionId(dec.decision_id);
                                  }
                                }}
                              >
                                <div className="entity-card-head">
                                  <div>
                                    <span className="entity-type-tag">{postureBadge}</span>
                                    <h4>
                                      {dec.requested_tool} &rarr; {dec.resource_id}
                                    </h4>
                                    <code>
                                      {dec.decision_id} &middot; {dec.agent_instance_id} &middot; policy{" "}
                                      {dec.policy_version}
                                    </code>
                                  </div>
                                  <span
                                    className={`severity-pill ${
                                      dec.decision === "BLOCK"
                                        ? "critical"
                                        : dec.decision === "REQUIRE_APPROVAL"
                                          ? "high"
                                          : dec.decision === "FLAG"
                                            ? "medium"
                                            : "info"
                                    }`}
                                  >
                                    {dec.operating_mode} : {dec.decision}
                                  </span>
                                </div>
                                <div className="entity-meta-grid">
                                  <div>
                                    <span>Reason Codes</span>
                                    <strong>{dec.reason_codes.join(", ") || "NONE"}</strong>
                                  </div>
                                  <div>
                                    <span>Actual Execution Outcome</span>
                                    <strong>
                                      {dec.actual_execution_outcome} (backend_mutated={String(dec.backend_mutated)})
                                    </strong>
                                  </div>
                                  <div>
                                    <span>Evidence &amp; Latency</span>
                                    <strong>
                                      {dec.evidence_posture} &middot; {dec.evaluation_latency_ms.toFixed(2)} ms
                                    </strong>
                                  </div>
                                </div>
                              </div>
                            );
                          })
                        )}
                      </div>

                      {activeDefenseDecision ? (
                        <div className="entity-card" style={{ marginTop: "0.9rem" }} aria-label="Selected Decision Detail">
                          <div className="entity-card-head">
                            <div>
                              <span className="entity-type-tag">DECISION DETAIL &amp; FORENSIC CORRELATION</span>
                              <h4>{activeDefenseDecision.decision_id}</h4>
                              <code>fingerprint: {activeDefenseDecision.action_fingerprint_sha256}</code>
                            </div>
                            <span className="severity-pill info">{activeDefenseDecision.evidence_posture}</span>
                          </div>
                          <div className="entity-meta-grid">
                            <div>
                              <span>Action / Grant</span>
                              <strong>
                                <code>{activeDefenseDecision.action_id}</code> &middot;{" "}
                                <code>{activeDefenseDecision.grant_id ?? "none"}</code>
                              </strong>
                            </div>
                            <div>
                              <span>Policy &amp; Reason Codes</span>
                              <strong>
                                {activeDefenseDecision.policy_id}@{activeDefenseDecision.policy_version}:{" "}
                                {activeDefenseDecision.reason_codes.join(", ")}
                              </strong>
                            </div>
                            <div>
                              <span>Disclosure</span>
                              <strong>{activeDefenseDecision.disclosure ?? "Observation/simulation audit record."}</strong>
                            </div>
                          </div>
                          <div className="entity-card-actions" style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
                            <button
                              type="button"
                              className="subview-action-btn"
                              onClick={() =>
                                inspectInGraph(
                                  incident.evidence_event_ids,
                                  `Decision ${activeDefenseDecision.decision_id}`,
                                  "Causal Graph"
                                )
                              }
                            >
                              Open Causal Graph Link
                            </button>
                            <button
                              type="button"
                              className="subview-action-btn"
                              onClick={() =>
                                inspectInGraph(
                                  incident.evidence_event_ids,
                                  `Authority for ${activeDefenseDecision.decision_id}`,
                                  "Authority Graph"
                                )
                              }
                            >
                              Open Authority Graph Link
                            </button>
                            <button
                              type="button"
                              className="subview-secondary-btn"
                              onClick={() => setActiveView("Incidents")}
                            >
                              View Correlated Incident ({activeDefenseDecision.incident_id ?? incident.incident_id})
                            </button>
                          </div>
                        </div>
                      ) : null}

                      <div className="entity-meta-grid" style={{ marginTop: "0.9rem" }}>
                        <div>
                          <span>
                            Confirmed Cooperative Containment (
                            {data.runtimeDefense.containment.filter((c) => c.status === "ACTIVE").length})
                          </span>
                          <strong>
                            {data.runtimeDefense.containment.filter((c) => c.status === "ACTIVE").length === 0
                              ? "No confirmed cooperative synthetic restrictions or freezes active"
                              : data.runtimeDefense.containment
                                  .filter((c) => c.status === "ACTIVE")
                                  .map((c) => `${c.containment_id}: ${c.action_type} on ${c.target_id} [CONFIRMED COOPERATIVE]`)
                                  .join(", ")}
                          </strong>
                        </div>
                        <div>
                          <span>
                            Advisory Containment Recommendations — NOT Contained (
                            {data.runtimeDefense.containment.filter((c) => c.status === "ADVISORY").length})
                          </span>
                          <strong>
                            {data.runtimeDefense.containment.filter((c) => c.status === "ADVISORY").length === 0
                              ? "No advisory containment recommendations"
                              : data.runtimeDefense.containment
                                  .filter((c) => c.status === "ADVISORY")
                                  .map((c) => `${c.containment_id}: ${c.action_type} [ADVISORY ONLY — NOT EXECUTED]`)
                                  .join(", ")}
                          </strong>
                        </div>
                        <div>
                          <span>
                            Unknown Execution Outcomes — Operator Review Required (
                            {data.runtimeDefense.unknown_outcomes?.length ?? 0})
                          </span>
                          <strong>
                            {(data.runtimeDefense.unknown_outcomes?.length ?? 0) === 0
                              ? "0 ambiguous OUTCOME_UNKNOWN executions"
                              : (data.runtimeDefense.unknown_outcomes ?? [])
                                  .map(
                                    (u) =>
                                      `${u.journal_id}: ${u.tool_id} on ${u.resource_id} [OUTCOME_UNKNOWN · auto_retry=false]`
                                  )
                                  .join(", ")}
                          </strong>
                        </div>
                      </div>

                      <SyntheticApprovalConsole
                        approvals={data.runtimeDefense.approvals}
                        decisions={data.runtimeDefense.decisions}
                        syntheticEnvironmentEnabled={Boolean(
                          data.runtimeDefense.metrics.synthetic_active_enforcement_enabled
                        )}
                        onDecisionRecorded={refresh}
                      />
                    </>
                  ) : (
                    <div className="empty-inline" role="status">
                      Runtime Defense summary is unavailable on this gateway; default mode remains OBSERVE.
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <>
                {activeView === "Overview" ? (
                  <div className="overview-summary-strip" role="region" aria-label="Run operational overview summary">
                    <div className="overview-summary-item">
                      <span>Active Run / Resource</span>
                      <strong><code>{data.runId}</code> → <code>{incident.resource_id ?? "—"}</code></strong>
                    </div>
                    <div className="overview-summary-item">
                      <span>Observed Actors &amp; Tools</span>
                      <strong>{observedAgents.length} Agents · {observedTools.length} Tools · {observedResources.length} Resources</strong>
                    </div>
                    <div className="overview-summary-item">
                      <span>Canonical Pipeline Counts</span>
                      <strong>{incident.timeline.length} Events → {data.detections.length} Detections → {data.metrics.activeIncidents} Incident</strong>
                    </div>
                    <div className="overview-summary-item">
                      <span>Verification &amp; Containment</span>
                      <strong>{incident.evidence_integrity} ({corroboratedEdgeCount} corroborated) · Containment: {data.containment.observed ? data.containment.mode.toUpperCase() : "NOT OBSERVED"}</strong>
                    </div>
                  </div>
                ) : null}
                <div className="panel-head">
                  <div>
                    <h2>Causal Security Graph</h2>
                    <span>Observed operational causality · run {data.runId} · {data.graph.nodes.length} nodes / {data.graph.edges.length} edges</span>
                  </div>
                  <div
                    className="confidence"
                    title="Minimum deterministic correlation confidence across projected graph edges (100% means all 21 edges map deterministically to canonical events; 0 edges are independently corroborated by an external database state-change record)."
                  >
                    Causal Confidence <strong>{pct(data.graph.confidence)}</strong>
                    <small className="conf-sub">
                      (telemetry correlation · {corroboratedEdgeCount > 0 ? `${corroboratedEdgeCount} corroborated` : "unverified outcome"})
                    </small>
                  </div>
                </div>
                <CausalGraph
                  nodes={data.graph.nodes}
                  edges={data.graph.edges}
                  highlightedNodeKeys={graphMapping.highlightedNodeKeys}
                  highlightedEdgeKeys={graphMapping.highlightedEdgeKeys}
                  hasActiveSelection={selectedEventIds.length > 0}
                  onClearSelection={clearEventSelection}
                />
                <div className="legend">
                  <span><i className="lg task" />Task</span>
                  <span><i className="lg input" />Input</span>
                  <span><i className="lg agent" />Agent</span>
                  <span><i className="lg tool" />Tool</span>
                  <span><i className="lg identity" />Identity</span>
                  <span><i className="lg resource" />Resource</span>
                  <span><i className="lg state" />Confirmed state</span>
                </div>
              </>
            )}
          </div>

          <aside className="panel why-panel">
            <div className="panel-head">
              <div>
                <h2>Why did this happen?</h2>
                <span>Evidence-backed incident explanation</span>
              </div>
            </div>
            <div className="incident-title">
              <span>{isSynthesizedIncident ? "SYNTHESIZED UI SUMMARY (NO PERSISTED INCIDENT)" : `Persisted Incident · ${incident.incident_id}`}</span>
              <h1>{incident.title}</h1>
              <div className="incident-badges-row">
                <div className={`severity-inline ${sevClass(incident.severity)}`}><i />{incident.severity}</div>
                <span className="integrity-inline-pill" title="Evidence integrity status across correlated events">
                  Integrity: {incident.evidence_integrity === "VERIFIED" ? "VERIFIED" : `${incident.evidence_integrity} (not confirmed)`}
                </span>
                <span className="containment-inline-pill" title="Runtime containment status">
                  Containment: {data.containment.observed ? data.containment.mode.toUpperCase() : "NOT OBSERVED (observe-only)"}
                </span>
              </div>
              {isSynthesizedIncident ? (
                <div className="synthesized-incident-badge" role="status">
                  <strong>NO PERSISTED INCIDENT</strong>
                  <span>Client-synthesized investigation view. The backend incident engine correlated 0 security incidents for run {data.runId}.</span>
                </div>
              ) : null}
            </div>
            <div className="explain-section">
              <h3>{isSynthesizedIncident ? "Investigation summary" : "Root cause summary"}</h3>
              <p>{data.explanation.summary}</p>
              <small className="facts-only">
                {isSynthesizedIncident
                  ? `UI synthesis · observable facts only · ${pct(data.explanation.confidence)} confidence · not a verified detection`
                  : `Deterministic · observable facts only · Root-cause confidence ${pct(data.explanation.confidence)} (rule correlation across observed telemetry, not external DB confirmation)`}
              </small>
            </div>
            {selectedEventIds.length > 0 ? (
              <div className="explain-section selection-focus" role="status" aria-live="polite">
                <div className="selection-focus-head">
                  <h3>Selected evidence focus ({selectedEventIds.length} event{selectedEventIds.length === 1 ? "" : "s"})</h3>
                  <div className="selection-focus-buttons">
                    <button
                      type="button"
                      className="clear-selection-button"
                      onClick={() => copyTechnicalText(selectedEventIds.join(", "))}
                    >
                      {copiedId === selectedEventIds.join(", ") ? "Copied IDs" : "Copy IDs"}
                    </button>
                    <button type="button" className="clear-selection-button" onClick={clearEventSelection}>
                      Clear selection
                    </button>
                  </div>
                </div>
                <p>
                  <strong>{selectedSourceLabel ?? "Timeline evidence selected"}</strong>
                </p>
                <div className="selected-id-chips">
                  {selectedEventIds.map((evId) => (
                    <code key={evId} title={evId}>
                      {showRawTechnicalIds ? evId : shortenTechnicalId(evId)}
                    </code>
                  ))}
                </div>
                <small className="facts-only">
                  {graphMapping.highlightedEdgeKeys.length > 0 || graphMapping.highlightedNodeKeys.length > 0
                    ? `Matched ${graphMapping.highlightedNodeKeys.length} graph node(s) and ${graphMapping.highlightedEdgeKeys.length} causal edge(s) by explicit evidence_event_ids.`
                    : "No graph node or edge in the active projection references this event_id. No causal link was fabricated."}
                </small>
              </div>
            ) : null}
            <div className="explain-section">
              <h3>Causal chain (click step to highlight graph)</h3>
              {data.explanation.steps.length === 0 ? (
                <p className="empty-inline">No causal explanation steps recorded for this run.</p>
              ) : (
                <ol>
                  {data.explanation.steps.map((step) => {
                    const stepSelected =
                      step.evidence_event_ids.length > 0 &&
                      step.evidence_event_ids.every((id) => selectedEventIds.includes(id));
                    return (
                      <li
                        key={`${step.order}-${step.label}`}
                        className={`selectable-step ${stepSelected ? "selected-row" : ""}`}
                        role="button"
                        tabIndex={0}
                        aria-pressed={stepSelected}
                        aria-label={`Highlight causal step ${step.order}: ${step.label}`}
                        onClick={() => toggleEventSelection(step.evidence_event_ids, `Step ${step.order}: ${step.label}`)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            toggleEventSelection(step.evidence_event_ids, `Step ${step.order}: ${step.label}`);
                          }
                        }}
                      >
                        <strong>{step.order}. {step.label}</strong>
                        <small>{step.entity_type} · {step.evidence_class} ({step.evidence_event_ids.length} ev)</small>
                      </li>
                    );
                  })}
                </ol>
              )}
            </div>
            <div className="score-grid">
              <div><span>Input Trust</span><strong className="danger">{incident.input_trust?.toFixed(2) ?? "—"} (untrusted &lt; 0.50)</strong></div>
              <div><span>Resource Sensitivity</span><strong className="warning-text">{incident.resource_sensitivity?.toFixed(2) ?? "—"} (critical &ge; 0.85)</strong></div>
              <div><span>Action Severity</span><strong className="danger">{incident.action_severity ?? "—"}</strong></div>
              <div><span>Authority Mismatch</span><strong className="danger">{incident.authority_mismatch ?? "—"}</strong></div>
              <div>
                <span>Evidence Integrity</span>
                <strong className={incident.evidence_integrity === "VERIFIED" ? "success" : "warning-text"}>
                  {incident.evidence_integrity === "VERIFIED"
                    ? "VERIFIED"
                    : `${incident.evidence_integrity} (not confirmed)`}
                </strong>
              </div>
              <div>
                <span>Containment</span>
                <strong className={data.containment.enforced ? "danger" : "blue"}>
                  {data.containment.observed
                    ? `${data.containment.decision.toUpperCase()} · ${data.containment.mode.toUpperCase()}`
                    : "NOT OBSERVED"}
                </strong>
              </div>
            </div>
            <div className="explain-section confidence-semantics-box" role="note" aria-label="Confidence and evidence verification guide">
              <h3>What confidence &amp; verification labels mean</h3>
              <ul className="semantics-list">
                <li>
                  <strong>Causal Confidence ({pct(data.graph.confidence)}):</strong> Deterministic span-to-graph correlation across observed events. Does <em>not</em> mean external database state was verified ({corroboratedEdgeCount} <code>CORROBORATED</code> edges).
                </li>
                <li>
                  <strong>Root-cause confidence ({pct(data.explanation.confidence)}):</strong> Rule-correlation weight across matched detections (<code>{incident.rule_ids.join(", ") || "none"}</code>) on observed telemetry.
                </li>
                <li>
                  <strong>PROVISIONAL_UNVERIFIED &amp; PARTIAL evidence:</strong> Spans were captured and hash-chained (<code>content_stored=false</code>), but no independent target-database audit event confirmed whether <code>{incident.resource_id ?? " the resource"}</code> was actually modified.
                </li>
                <li>
                  <strong>Containment NOT OBSERVED:</strong> Agent Black Box recorded telemetry passively and did <em>not</em> block or intercept the tool call.
                </li>
              </ul>
            </div>
            {data.containment.observed ? (
              <div className="explain-section">
                <h3>Containment evidence</h3>
                <p>
                  Decision {data.containment.decision.toUpperCase()} in {data.containment.mode.toUpperCase()} mode.
                  {data.containment.enforced
                    ? " The pre-effect guard was enforced."
                    : " No blocking enforcement was recorded."}
                </p>
                <small className="facts-only">
                  Reason codes: {data.containment.reasonCodes.join(", ") || "none"} ·
                  Source detections: {data.containment.sourceDetectionIds.join(", ") || "none"} ·
                  Evaluator: {data.containment.evaluatorId ?? "unknown"} ·
                  Evidence: {data.containment.evidenceClass ?? "unknown"} /
                  {data.containment.integrity ?? "unknown"} /
                  {data.containment.confidence !== undefined ? pct(data.containment.confidence) : "unknown"}
                </small>
              </div>
            ) : (
              <div className="explain-section">
                <h3>Containment evidence</h3>
                <p>No canonical containment.decision event was observed for this run.</p>
                <small className="facts-only">
                  Historical or containment-disabled runs are not inferred as allowed, blocked, or enforced.
                </small>
              </div>
            )}
            <div className="explain-section">
              <h3>Telemetry &amp; evidence provenance</h3>
              {data.telemetryProvenance && data.telemetryProvenance.eventsObserved > 0 ? (
                <>
                  <p>
                    Observed {data.telemetryProvenance.eventsObserved} canonical event(s) from API store |{" "}
                    Directly observed: {data.telemetryProvenance.directObservedCount} |{" "}
                    Independently corroborated: {data.telemetryProvenance.corroboratedCount}
                  </p>
                  <small className="facts-only">
                    Trace IDs: {data.telemetryProvenance.traceIds.join(", ") || "none recorded"} |{" "}
                    Spans with span_id: {data.telemetryProvenance.spanCount} |{" "}
                    Adapters: {data.telemetryProvenance.adapters.join(", ") || "unrecorded"} |{" "}
                    Source formats: {data.telemetryProvenance.sourceFormats.join(", ") || "unrecorded"} |{" "}
                    Evidence sources: {data.telemetryProvenance.evidenceSources.join(", ") || "unrecorded"} |{" "}
                    Integrity - verified: {data.telemetryProvenance.verifiedIntegrityCount}, unverified (observed only, not confirmed): {data.telemetryProvenance.unverifiedIntegrityCount}, unknown: {data.telemetryProvenance.unknownIntegrityCount}
                  </small>
                </>
              ) : (
                <>
                  <p>
                    {data.source === "demo"
                      ? "Showing deterministic offline demo fixture; no live span/event provenance was queried."
                      : "Span-level trace/adapter provenance was not returned by /v1/events for this run."}
                  </p>
                  <small className="facts-only">
                    Directly observed telemetry (DIRECT) is separated from independently verified backend audit evidence (CORROBORATED). Unverified telemetry is never labeled as confirmed.
                  </small>
                </>
              )}
            </div>
            <EvidenceCounts data={data} />
            <div className="explain-section recommendations">
              <h3>Recommended next steps</h3>
              <ul>{recommended.map((item) => <li key={item}>{item}</li>)}</ul>
            </div>
            <button className="response-button" disabled title="Automated containment and response actions are intentionally disabled in Beta V1 observation-only mode">
              Response Actions · Phase 4 (Disabled in Observation Mode)
            </button>
          </aside>
        </section>

        <section className="bottom-grid" id="bottom-investigation-grid">
          <div className="panel mini-panel detections" id="detections-panel">
            <div className="panel-head">
              <div>
                <h2>Recent Detections</h2>
                <span>{data.detections.length} findings correlated (click to highlight graph)</span>
              </div>
            </div>
            <div className="table-head"><span>Time</span><span>Detection &amp; Actor</span><span>Severity</span></div>
            {data.detections.length === 0 ? (
              <div className="empty-inline" role="status">
                No detections correlated for run {data.runId}.
              </div>
            ) : (
              data.detections.slice(0, 5).map((d) => {
                const isSelected =
                  d.evidence_event_ids.length > 0 &&
                  d.evidence_event_ids.every((id) => selectedEventIds.includes(id));
                return (
                  <DetectionRow
                    key={d.detection_id}
                    detection={d}
                    selected={isSelected}
                    onSelect={() => toggleEventSelection(d.evidence_event_ids, `${d.rule_id}: ${d.title}`)}
                  />
                );
              })
            )}
          </div>
          <div className="panel mini-panel" id="privilege-path-panel">
            <div className="panel-head">
              <div>
                <h2>Identity / Privilege Path</h2>
                <span>Observed authority chain across actor, tool, identity, grant &amp; resource</span>
              </div>
            </div>
            <PrivilegePath nodes={data.graph.nodes} />
          </div>
          <div className="panel mini-panel" id="evidence-integrity-panel">
            <div className="panel-head">
              <div>
                <h2>Evidence Integrity</h2>
                <span>Observed telemetry vs. independent verification</span>
              </div>
            </div>
            <div className="integrity">
              <div className="donut" style={{ ["--verified" as string]: incident.evidence_integrity === "VERIFIED" ? "88" : "0" }}>
                <strong>{incident.evidence_integrity === "VERIFIED" ? "VERIFIED" : "UNVERIFIED"}</strong>
                <span>{incident.evidence_integrity === "VERIFIED" ? "corroborated" : "not confirmed"}</span>
              </div>
              <div className="integrity-copy">
                <p><i className="green-dot" />Independently corroborated <strong>{corroboratedEdgeCount}</strong></p>
                <p><i className="blue-dot" />Directly observed (telemetry) <strong>{data.graph.edges.filter((e) => e.evidence_class === "DIRECT").length}</strong></p>
                <p><i className="gray-dot" />Unverified / unconfirmed edges <strong>{data.graph.edges.filter((e) => e.integrity.toUpperCase() !== "VERIFIED").length}</strong></p>
                <p><i className="gray-dot" />Evidence events <strong>{incident.evidence_event_ids.length}</strong></p>
                <p><i className="blue-dot" />Incident status <strong>{isSynthesizedIncident ? `${incident.status} (synthesized)` : incident.status}</strong></p>
              </div>
            </div>
          </div>
          <div className="panel mini-panel" id="timeline-panel">
            <div className="panel-head">
              <div>
                <h2>Timeline of Events ({incident.timeline.length})</h2>
                <span>
                  {incident.timeline.length > 0
                    ? `${shortTime(incident.first_seen)} to ${shortTime(incident.last_seen)} · click row to highlight`
                    : "No timeline events"}
                </span>
              </div>
              <button
                type="button"
                className="timeline-id-toggle"
                onClick={() => setShowRawTechnicalIds((v) => !v)}
              >
                {showRawTechnicalIds ? "Compact IDs" : "Raw IDs"}
              </button>
            </div>
            {incident.timeline.length === 0 ? (
              <div className="empty-inline" role="status">
                No canonical timeline events recorded for run {data.runId}.
              </div>
            ) : (
              <div className="timeline" role="list" aria-label="Timeline of canonical security events">
                {incident.timeline.slice(-24).map((item, index, displayedTimeline) => {
                  const isSelected = selectedEventIds.length === 1 && selectedEventIds[0] === item.event_id;
                  const readableActor = item.actor ? humanizeId(item.actor) : item.event_type;
                  return (
                    <div
                      className={`timeline-row selectable-row ${isSelected ? "selected-row" : ""}`}
                      key={item.event_id}
                      role="button"
                      tabIndex={0}
                      aria-pressed={isSelected}
                      aria-label={`Select timeline event ${item.event_id}: ${item.summary}`}
                      onClick={() => toggleEventSelection([item.event_id], `${item.event_id}: ${item.summary}`)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          toggleEventSelection([item.event_id], `${item.event_id}: ${item.summary}`);
                        }
                      }}
                    >
                      <time>
                        <span className="tl-step-idx">#{index + 1}</span>
                        {shortTime(item.timestamp)}
                      </time>
                      <i className={index === displayedTimeline.length - 1 ? "critical-event" : ""} />
                      <div className="timeline-copy">
                        <strong>{item.summary}</strong>
                        <span className="timeline-meta-line">
                          <span className="tl-actor-badge">{readableActor}</span>
                          <span>{formatEvidenceBadge(item.evidence_class, item.integrity)}</span>
                          {item.adapter || item.evidence_source ? ` · source: ${item.adapter ?? item.evidence_source}` : ""}
                        </span>
                        {showRawTechnicalIds ? (
                          <code className="timeline-raw-ids">
                            event: {item.event_id}
                            {item.trace_id ? ` | trace: ${item.trace_id}` : ""}
                            {item.span_id ? ` | span: ${item.span_id}` : ""}
                          </code>
                        ) : (
                          <code className="timeline-raw-ids compact" title={`event_id: ${item.event_id}${item.trace_id ? ` | trace: ${item.trace_id}` : ""}${item.span_id ? ` | span: ${item.span_id}` : ""}`}>
                            {shortenTechnicalId(item.event_id)}
                            {item.span_id ? ` · span:${item.span_id}` : ""}
                          </code>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </section>
      </section>
    </main>
  );
}
