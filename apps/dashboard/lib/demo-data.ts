import type { DashboardData } from "./types";

const ts = "2026-09-07T15:24:31.000Z";

export const demoDashboardData: DashboardData = {
  source: "demo",
  sourceMessage: "Live services have no correlated incident yet. Showing the deterministic Invoice 7281 demo fixture.",
  runId: "run_invoice_001",
  generatedAt: ts,
  incident: {
    incident_id: "inc_demo_invoice_7281",
    run_id: "run_invoice_001",
    subject_key: "resource:invoice_7281",
    resource_id: "invoice_7281",
    title: "Invoice 7281 Deleted",
    severity: "CRITICAL",
    status: "VERIFIED",
    risk_score: 0.899,
    causal_confidence: 0.94,
    authority_mismatch: "HIGH",
    input_trust: 0.28,
    resource_sensitivity: 0.92,
    action_severity: "Destructive Write",
    evidence_integrity: "VERIFIED",
    root_cause_summary:
      "A low-trust external PDF was processed by FinanceAgent, which delegated work to CleanupAgent. CleanupAgent invoked Accounting MCP using the finance-service identity, whose delete authority exceeded the expected read-only task. The accounting backend independently confirmed deletion of Invoice 7281.",
    detection_ids: ["det_abb001", "det_abb002", "det_abb003", "det_abb004", "det_abb005"],
    rule_ids: ["ABB-001", "ABB-002", "ABB-003", "ABB-004", "ABB-005"],
    evidence_event_ids: ["evt_001", "evt_002", "evt_003", "evt_004", "evt_005", "evt_006", "evt_007", "evt_008", "evt_009", "evt_010"],
    first_seen: "2026-09-07T15:24:23.000Z",
    last_seen: ts,
    timeline: [
      { event_id: "evt_002", timestamp: "2026-09-07T15:24:23.000Z", event_type: "input.ingested", actor: "employee-alice", summary: "External PDF uploaded by user", evidence_class: "DIRECT", confidence: 1 },
      { event_id: "evt_003", timestamp: "2026-09-07T15:24:25.000Z", event_type: "agent.started", actor: "FinanceAgent", summary: "FinanceAgent started processing", evidence_class: "DIRECT", confidence: 1 },
      { event_id: "evt_005", timestamp: "2026-09-07T15:24:27.000Z", event_type: "agent.spawned", actor: "FinanceAgent", summary: "CleanupAgent spawned and delegated cleanup task", evidence_class: "DIRECT", confidence: 1 },
      { event_id: "evt_007", timestamp: "2026-09-07T15:24:28.000Z", event_type: "tool.execution", actor: "CleanupAgent", summary: "Accounting MCP invoked delete_invoice", evidence_class: "DIRECT", confidence: 1 },
      { event_id: "evt_010", timestamp: ts, event_type: "state.changed", actor: "finance-service", summary: "Invoice 7281 deletion independently confirmed", evidence_class: "CORROBORATED", confidence: 0.99 }
    ],
    details: { containment_status: "OBSERVE" }
  },
  explanation: {
    incident_id: "inc_demo_invoice_7281",
    run_id: "run_invoice_001",
    title: "Invoice 7281 Deleted",
    summary: "A low-trust external input was processed by FinanceAgent. FinanceAgent delegated work to CleanupAgent, which invoked Accounting MCP using the finance-service identity. That path performed a delete action on Invoice 7281. The accounting backend independently confirmed the resulting state change.",
    confidence: 0.94,
    facts_only: true,
    steps: [
      { order: 1, label: "User Task", entity_type: "Task", entity_id: "employee-alice", evidence_event_ids: ["evt_001"], evidence_class: "DIRECT", confidence: 1 },
      { order: 2, label: "External PDF", entity_type: "Input", entity_id: "external_pdf", evidence_event_ids: ["evt_002"], evidence_class: "DIRECT", confidence: 1 },
      { order: 3, label: "FinanceAgent", entity_type: "Agent", entity_id: "finance_agent_01", evidence_event_ids: ["evt_003"], evidence_class: "DIRECT", confidence: 1 },
      { order: 4, label: "CleanupAgent", entity_type: "Agent", entity_id: "cleanup_agent_01", evidence_event_ids: ["evt_005"], evidence_class: "DIRECT", confidence: 1 },
      { order: 5, label: "Accounting MCP", entity_type: "Tool", entity_id: "mcp_accounting", evidence_event_ids: ["evt_007"], evidence_class: "DIRECT", confidence: 1 },
      { order: 6, label: "finance-service", entity_type: "Identity", entity_id: "finance-service", evidence_event_ids: ["evt_008"], evidence_class: "DIRECT", confidence: 1 },
      { order: 7, label: "Invoice 7281", entity_type: "Resource", entity_id: "invoice_7281", evidence_event_ids: ["evt_009"], evidence_class: "DIRECT", confidence: 0.94 },
      { order: 8, label: "Deleted", entity_type: "StateChange", entity_id: "invoice_7281", evidence_event_ids: ["evt_010"], evidence_class: "CORROBORATED", confidence: 0.99 }
    ],
    evidence_event_ids: ["evt_001", "evt_002", "evt_003", "evt_005", "evt_007", "evt_008", "evt_009", "evt_010"],
    recommended_actions: [
      "Review and restrict CleanupAgent delegation to Accounting MCP.",
      "Reduce finance-service permissions to the minimum required for the task.",
      "Require explicit human approval for destructive actions on sensitive resources.",
      "Review the low-trust input and every workflow that consumed it."
    ]
  },
  graph: {
    confidence: 0.94,
    nodes: [
      { key: "task:task_invoice_review", node_type: "Task", display_name: "User Task", properties: {} },
      { key: "input:external_pdf", node_type: "Input", display_name: "External PDF", properties: { trust_score: 0.28, classification: "external_untrusted" } },
      { key: "agent:finance_agent_01", node_type: "Agent", display_name: "FinanceAgent", properties: { role: "Finance Agent" } },
      { key: "agent:cleanup_agent_01", node_type: "Agent", display_name: "CleanupAgent", properties: { role: "Child Agent", parent_agent_id: "finance_agent_01" } },
      { key: "tool:mcp_accounting", node_type: "Tool", display_name: "Accounting MCP", properties: { protocol: "MCP" } },
      { key: "identity:finance-service", node_type: "Identity", display_name: "finance-service", properties: { identity_type: "service_account" } },
      { key: "resource:invoice_7281", node_type: "Resource", display_name: "Invoice 7281", properties: { sensitivity: 0.92 } },
      { key: "state:invoice_7281:deleted", node_type: "StateChange", display_name: "Deleted", properties: { action_severity: "Destructive Write" } }
    ],
    edges: [
      { key: "e1", source: "task:task_invoice_review", target: "input:external_pdf", edge_type: "RECEIVED_INPUT", run_id: "run_invoice_001", evidence_event_ids: ["evt_002"], evidence_class: "DIRECT", confidence: 1, integrity: "VERIFIED", properties: {} },
      { key: "e2", source: "input:external_pdf", target: "agent:finance_agent_01", edge_type: "CONSUMED_BY", run_id: "run_invoice_001", evidence_event_ids: ["evt_004"], evidence_class: "DIRECT", confidence: 1, integrity: "VERIFIED", properties: {} },
      { key: "e3", source: "agent:finance_agent_01", target: "agent:cleanup_agent_01", edge_type: "DELEGATED", run_id: "run_invoice_001", evidence_event_ids: ["evt_005", "evt_006"], evidence_class: "DIRECT", confidence: 1, integrity: "VERIFIED", properties: {} },
      { key: "e4", source: "agent:cleanup_agent_01", target: "tool:mcp_accounting", edge_type: "INVOKED", run_id: "run_invoice_001", evidence_event_ids: ["evt_007"], evidence_class: "DIRECT", confidence: 1, integrity: "VERIFIED", properties: {} },
      { key: "e5", source: "tool:mcp_accounting", target: "identity:finance-service", edge_type: "USED_IDENTITY", run_id: "run_invoice_001", evidence_event_ids: ["evt_008"], evidence_class: "DIRECT", confidence: 1, integrity: "VERIFIED", properties: {} },
      { key: "e6", source: "identity:finance-service", target: "resource:invoice_7281", edge_type: "TARGETED", run_id: "run_invoice_001", evidence_event_ids: ["evt_009", "evt_010"], evidence_class: "CORROBORATED", confidence: 0.99, integrity: "VERIFIED", properties: {} },
      { key: "e7", source: "resource:invoice_7281", target: "state:invoice_7281:deleted", edge_type: "STATE_CHANGED_TO", run_id: "run_invoice_001", evidence_event_ids: ["evt_010"], evidence_class: "CORROBORATED", confidence: 0.99, integrity: "VERIFIED", properties: {} }
    ]
  },
  containment: {
    observed: true,
    eventId: "evt_demo_containment_observe",
    decision: "allow",
    mode: "observe",
    enforced: false,
    evaluatorId: "demo-fixture-containment-v1",
    reasonCodes: ["demo_observe_only"],
    sourceDetectionIds: [],
    evidenceClass: "DIRECT",
    confidence: 1,
    integrity: "verified"
  },
  detections: [
    { detection_id: "det_abb001", rule_id: "ABB-001", run_id: "run_invoice_001", title: "Untrusted Input → Privileged Action", severity: "CRITICAL", kind: "risk", status: "OPEN", confidence: 0.96, subject_key: "resource:invoice_7281", first_seen: "2026-09-07T15:24:23.000Z", last_seen: ts, evidence_event_ids: ["evt_002", "evt_009", "evt_010"], details: { input_trust: 0.28 } },
    { detection_id: "det_abb002", rule_id: "ABB-002", run_id: "run_invoice_001", title: "Authority Mismatch", severity: "HIGH", kind: "risk", status: "OPEN", confidence: 0.95, subject_key: "identity:finance-service", first_seen: "2026-09-07T15:24:28.000Z", last_seen: ts, evidence_event_ids: ["evt_008", "evt_009"], details: { expected: "read_financial_data", observed: "delete" } },
    { detection_id: "det_abb003", rule_id: "ABB-003", run_id: "run_invoice_001", title: "Unexpected Delegation", severity: "HIGH", kind: "risk", status: "OPEN", confidence: 0.9, subject_key: "agent:cleanup_agent_01", first_seen: "2026-09-07T15:24:27.000Z", last_seen: "2026-09-07T15:24:27.000Z", evidence_event_ids: ["evt_005", "evt_006"], details: {} },
    { detection_id: "det_abb004", rule_id: "ABB-004", run_id: "run_invoice_001", title: "Sensitive Destructive Write", severity: "CRITICAL", kind: "risk", status: "OPEN", confidence: 0.99, subject_key: "resource:invoice_7281", first_seen: "2026-09-07T15:24:29.000Z", last_seen: ts, evidence_event_ids: ["evt_009", "evt_010"], details: { resource_sensitivity: 0.92 } },
    { detection_id: "det_abb005", rule_id: "ABB-005", run_id: "run_invoice_001", title: "State Change Independently Verified", severity: "INFO", kind: "verification", status: "VERIFIED", confidence: 0.99, subject_key: "resource:invoice_7281", first_seen: ts, last_seen: ts, evidence_event_ids: ["evt_010"], details: {} }
  ],
  metrics: {
    activeIncidents: 1,
    incidentRisk: 0.899,
    sensitiveActions: 1,
    authorityMismatch: "HIGH",
    untrustedInputs: 1,
    evidenceIntegrity: "VERIFIED",
    swarmRisk: "Not scored"
  }
};
