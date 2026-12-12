"use client";

import { useMemo, useState } from "react";
import { Background, Controls, Handle, Position, ReactFlow, type Edge, type Node, type NodeProps } from "@xyflow/react";
import type { GraphEdge, GraphNode } from "@/lib/types";

const nodeColors: Record<string, string> = {
  Task: "#66a7ff",
  Input: "#7f8ba3",
  Agent: "#5797ff",
  Tool: "#8b7cff",
  Identity: "#3ac69a",
  AuthorityGrant: "#d18cff",
  Capability: "#ffbf69",
  ResourceScope: "#58d6c7",
  Resource: "#f0a651",
  StateChange: "#e85f68"
};

const LAYER_ORDER: Record<string, number> = {
  Task: 0,
  Input: 0,
  Agent: 1,
  Tool: 2,
  Identity: 2,
  AuthorityGrant: 3,
  Capability: 3,
  ResourceScope: 3,
  Resource: 4,
  StateChange: 4
};

function humanizeNodeLabel(raw: string): string {
  if (!raw) return "Unknown";
  if (raw.includes(" ")) return raw;
  return raw
    .replace(/^grant_/, "Grant: ")
    .replace(/^task_/, "Task: ")
    .replace(/^kb_/, "KB: ")
    .replace(/_/g, " ")
    .replace(/\b([a-z])/g, (m) => m.toUpperCase())
    .replace(/\bMcp\b/g, "MCP")
    .replace(/\bKb\b/g, "KB")
    .replace(/\bQ3\b/g, "Q3")
    .replace(/\bV1\b/g, "v1");
}

function SecurityNode({ data }: NodeProps) {
  const d = data as {
    label: string;
    rawLabel?: string;
    kind: string;
    meta?: string;
    highlighted?: boolean;
    dimmed?: boolean;
  };
  const color = nodeColors[d.kind] ?? "#6f7c91";
  const stateClass = d.highlighted ? " highlighted" : d.dimmed ? " dimmed" : "";
  const iconText =
    d.kind === "Agent"
      ? "AG"
      : d.kind === "Identity"
        ? "ID"
        : d.kind === "AuthorityGrant"
          ? "GR"
          : d.kind === "ResourceScope"
            ? "SC"
            : d.kind === "StateChange"
              ? "ST"
              : d.kind.slice(0, 2).toUpperCase();

  return (
    <div
      className={`graph-node${stateClass}`}
      style={{ ["--node-color" as string]: color }}
      title={`${d.kind}: ${d.rawLabel ?? d.label}${d.meta ? ` (${d.meta})` : ""}`}
    >
      <Handle type="target" position={Position.Left} className="graph-handle" />
      <div className="node-icon" aria-hidden="true">{iconText}</div>
      <div className="node-copy">
        <strong>{d.label}</strong>
        {d.rawLabel && d.rawLabel !== d.label ? (
          <code className="node-raw-id">{d.rawLabel}</code>
        ) : null}
        <span>{d.kind}</span>
        {d.meta ? <small>{d.meta}</small> : null}
      </div>
      <Handle type="source" position={Position.Right} className="graph-handle" />
    </div>
  );
}

const nodeTypes = { security: SecurityNode };

function metaForNode(node: GraphNode): string | undefined {
  if (node.node_type === "Input") {
    const trust = node.properties.trust_score;
    if (typeof trust === "number") {
      return `Input trust ${trust.toFixed(2)}${trust < 0.5 ? " (untrusted)" : ""}`;
    }
  }
  if (node.node_type === "Resource") {
    const sensitivity = node.properties.sensitivity;
    if (typeof sensitivity === "number") {
      return `Sensitivity ${sensitivity.toFixed(2)}${sensitivity >= 0.8 ? " (high)" : ""}`;
    }
  }
  if (node.node_type === "AuthorityGrant") {
    const issuer = node.properties.issuer_id;
    return typeof issuer === "string" ? `Issuer: ${issuer}` : "Authority Grant";
  }
  if (node.node_type === "Capability") return "Granted capability";
  if (node.node_type === "ResourceScope") return "Granted resource scope";
  if (node.node_type === "Identity") return "Service identity";
  if (node.display_name === "CleanupAgent") return "Child agent";
  if (node.node_type === "StateChange") return "Corroborated state change";
  return undefined;
}

export function computeLayeredGraphLayout(
  nodes: GraphNode[],
  edges: GraphEdge[],
  mode: "layered" | "grid" = "layered"
): Map<string, { x: number; y: number }> {
  const positions = new Map<string, { x: number; y: number }>();
  if (nodes.length === 0) return positions;

  if (mode === "grid") {
    const cols = Math.max(2, Math.min(4, Math.ceil(Math.sqrt(nodes.length))));
    const colGap = 248;
    const rowGap = 118;
    nodes.forEach((node, idx) => {
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      positions.set(node.key, {
        x: col * colGap + (row % 2 === 1 ? 18 : 0),
        y: row * rowGap
      });
    });
    return positions;
  }

  // Degree / connectivity hint so central actors/tools sit near the vertical center
  const degreeByKey = new Map<string, number>();
  for (const node of nodes) degreeByKey.set(node.key, 0);
  for (const edge of edges) {
    degreeByKey.set(edge.source, (degreeByKey.get(edge.source) ?? 0) + 1);
    degreeByKey.set(edge.target, (degreeByKey.get(edge.target) ?? 0) + 1);
  }

  const buckets = new Map<number, GraphNode[]>();
  for (const node of nodes) {
    const layer = LAYER_ORDER[node.node_type] ?? 2;
    const list = buckets.get(layer) ?? [];
    list.push(node);
    buckets.set(layer, list);
  }

  const sortedLayerIndices = Array.from(buckets.keys()).sort((a, b) => a - b);
  const columns: GraphNode[][] = [];
  const maxNodesPerColumn = 4;

  for (const layerIdx of sortedLayerIndices) {
    const group = buckets.get(layerIdx) ?? [];
    group.sort((a, b) => {
      if (a.node_type !== b.node_type) return a.node_type.localeCompare(b.node_type);
      const degDiff = (degreeByKey.get(b.key) ?? 0) - (degreeByKey.get(a.key) ?? 0);
      if (degDiff !== 0) return degDiff;
      return a.key.localeCompare(b.key);
    });
    for (let i = 0; i < group.length; i += maxNodesPerColumn) {
      columns.push(group.slice(i, i + maxNodesPerColumn));
    }
  }

  const colGap = 246;
  const rowGap = 114;
  const maxRows = Math.max(1, ...columns.map((col) => col.length));
  const totalHeight = (maxRows - 1) * rowGap;

  columns.forEach((colNodes, colIndex) => {
    const colHeight = (colNodes.length - 1) * rowGap;
    const startY = (totalHeight - colHeight) / 2;
    const staggerY = colIndex % 2 === 1 ? 16 : 0;
    colNodes.forEach((node, rowIndex) => {
      positions.set(node.key, {
        x: colIndex * colGap,
        y: Math.round(startY + rowIndex * rowGap + staggerY)
      });
    });
  });

  return positions;
}

export default function CausalGraph({
  nodes,
  edges,
  highlightedNodeKeys = [],
  highlightedEdgeKeys = [],
  hasActiveSelection = false,
  onClearSelection
}: {
  nodes: GraphNode[];
  edges: GraphEdge[];
  highlightedNodeKeys?: string[];
  highlightedEdgeKeys?: string[];
  hasActiveSelection?: boolean;
  onClearSelection?: () => void;
}) {
  const [layoutMode, setLayoutMode] = useState<"layered" | "grid">("layered");
  const [fitCycle, setFitCycle] = useState(0);

  if (nodes.length === 0) {
    return (
      <div className="graph-canvas graph-empty" role="status" aria-live="polite">
        <p>No causal graph nodes or relationships were recorded for this run and resource.</p>
      </div>
    );
  }

  const matchedNodes = new Set(highlightedNodeKeys);
  const matchedEdges = new Set(highlightedEdgeKeys);
  const hasMappedMatch = matchedNodes.size > 0 || matchedEdges.size > 0;

  const positions = useMemo(
    () => computeLayeredGraphLayout(nodes, edges, layoutMode),
    [nodes, edges, layoutMode]
  );

  const flowNodes: Node[] = useMemo(
    () =>
      nodes.map((node) => {
        const isHighlighted = hasMappedMatch && matchedNodes.has(node.key);
        const isDimmed = hasMappedMatch && !isHighlighted;
        const pos = positions.get(node.key) ?? { x: 0, y: 0 };
        const humanLabel = humanizeNodeLabel(node.display_name);
        return {
          id: node.key,
          type: "security",
          position: pos,
          data: {
            label: humanLabel,
            rawLabel: node.display_name,
            kind: node.node_type,
            meta: metaForNode(node),
            highlighted: isHighlighted,
            dimmed: isDimmed
          },
          draggable: true
        };
      }),
    [nodes, positions, hasMappedMatch, highlightedNodeKeys]
  );

  const flowEdges: Edge[] = useMemo(
    () =>
      edges.map((edge) => {
        const isEdgeHighlighted = hasMappedMatch && matchedEdges.has(edge.key);
        const baseStroke = edge.evidence_class === "CORROBORATED" ? "#3ac69a" : "#6c829e";
        return {
          id: edge.key,
          source: edge.source,
          target: edge.target,
          type: "smoothstep",
          label: edge.edge_type.replaceAll("_", " "),
          animated: isEdgeHighlighted || edge.evidence_class === "INFERRED",
          style: {
            stroke: isEdgeHighlighted ? "#f0a651" : baseStroke,
            strokeWidth: isEdgeHighlighted ? 2.8 : 1.75,
            opacity: hasMappedMatch && !isEdgeHighlighted ? 0.32 : 0.92
          },
          labelStyle: {
            fill: isEdgeHighlighted ? "#ffd28a" : "#a7b5c8",
            fontSize: 9.5,
            fontWeight: isEdgeHighlighted ? 700 : 500
          },
          labelBgStyle: { fill: "#0b1119", fillOpacity: 0.92 },
          labelBgPadding: [4, 2] as [number, number],
          labelBgBorderRadius: 4
        };
      }),
    [edges, hasMappedMatch, highlightedEdgeKeys]
  );

  const flowInstanceKey = `${layoutMode}-${fitCycle}-${nodes.length}-${edges.length}-${nodes[0]?.key ?? "empty"}`;

  return (
    <div className="graph-canvas-wrap">
      <div className="graph-toolbar" role="toolbar" aria-label="Causal graph layout and viewport controls">
        <div className="graph-toolbar-meta">
          <span className="graph-stat-pill">
            <strong>{nodes.length}</strong> nodes · <strong>{edges.length}</strong> edges
          </span>
          <span className="graph-layout-hint">
            Columns: Inputs/Tasks → Agents → Tools/Identities → Grants/Scopes → Resources
          </span>
        </div>
        <div className="graph-toolbar-actions">
          {hasMappedMatch ? (
            <span className="graph-highlight-pill" role="status">
              Highlighting {matchedNodes.size} node(s) · {matchedEdges.size} edge(s)
              {onClearSelection ? (
                <button
                  type="button"
                  className="graph-inline-clear"
                  onClick={onClearSelection}
                  title="Clear evidence highlight and restore full graph opacity"
                >
                  Reset highlight
                </button>
              ) : null}
            </span>
          ) : null}
          <button
            type="button"
            className={`graph-tool-btn ${layoutMode === "layered" ? "active" : ""}`}
            onClick={() => setLayoutMode("layered")}
            aria-pressed={layoutMode === "layered"}
            title="Organize nodes by causal stage (Inputs → Agents → Tools → Grants → Resources)"
          >
            Layered causal
          </button>
          <button
            type="button"
            className={`graph-tool-btn ${layoutMode === "grid" ? "active" : ""}`}
            onClick={() => setLayoutMode("grid")}
            aria-pressed={layoutMode === "grid"}
            title="Organize nodes into a compact multi-row grid"
          >
            Compact grid
          </button>
          <button
            type="button"
            className="graph-tool-btn fit-btn"
            onClick={() => setFitCycle((c) => c + 1)}
            title="Re-center and fit all graph nodes inside the viewport"
          >
            Fit to view
          </button>
        </div>
      </div>
      <div className="graph-canvas">
        {edges.length === 0 ? (
          <div className="graph-notice" role="status" aria-live="polite">
            Nodes observed, but no causal graph relationship edges were recorded for this run.
          </div>
        ) : null}
        {hasActiveSelection && !hasMappedMatch ? (
          <div className="graph-notice warning" role="status" aria-live="polite">
            No causal graph node or edge in this projection carries the selected evidence ID. No causal link was fabricated.
          </div>
        ) : null}
        <ReactFlow
          key={flowInstanceKey}
          nodes={flowNodes}
          edges={flowEdges}
          nodeTypes={nodeTypes}
          fitView
          fitViewOptions={{ padding: 0.14, minZoom: 0.42, maxZoom: 1.15 }}
          minZoom={0.28}
          maxZoom={1.75}
          proOptions={{ hideAttribution: true }}
        >
          <Background gap={24} size={1} color="#1c2431" />
          <Controls showInteractive={false} position="top-right" />
        </ReactFlow>
      </div>
    </div>
  );
}

