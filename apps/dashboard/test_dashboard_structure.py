from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parents[1]


def test_dashboard_required_files_exist():
    required = [
        ROOT / "package.json",
        ROOT / "Dockerfile",
        ROOT / "app" / "page.tsx",
        ROOT / "app" / "api" / "dashboard" / "route.ts",
        ROOT / "components" / "DashboardClient.tsx",
        ROOT / "components" / "CausalGraph.tsx",
        ROOT / "lib" / "data.ts",
        ROOT / "lib" / "demo-data.ts",
        ROOT / "app" / "globals.css",
    ]
    assert all(path.exists() for path in required)


def test_dashboard_fixture_matches_day12_incident_contract():
    text = (ROOT / "lib" / "demo-data.ts").read_text()
    for token in (
        "Invoice 7281 Deleted",
        "risk_score: 0.899",
        "causal_confidence: 0.94",
        "input_trust: 0.28",
        "resource_sensitivity: 0.92",
        "authority_mismatch: \"HIGH\"",
        "evidence_integrity: \"VERIFIED\"",
        "ABB-005",
        "facts_only: true",
    ):
        assert token in text


def test_dashboard_is_wired_into_compose():
    compose = (PROJECT / "docker-compose.yml").read_text()
    assert "dashboard:" in compose
    assert "context: ./apps/dashboard" in compose
    assert "dockerfile: Dockerfile" in compose
    assert '"${HOST_BIND_ADDRESS:-127.0.0.1}:3000:3000"' in compose
    assert "ABB_INCIDENT_ENGINE_URL: http://incident-engine:8800" in compose
    assert "ABB_GRAPH_BUILDER_URL: http://graph-builder:8600" in compose
    assert "ABB_DETECTION_ENGINE_URL: http://detection-engine:8700" in compose


def test_dashboard_does_not_claim_swarm_scoring_is_live():
    demo = (ROOT / "lib" / "demo-data.ts").read_text()
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()
    assert 'swarmRisk: "Not scored"' in demo
    assert "Phase 3 engine" in client


def test_dashboard_uses_day14_explanation_contract():
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()
    data = (ROOT / "lib" / "data.ts").read_text()
    page = (ROOT / "app" / "page.tsx").read_text()
    assert "data.explanation.summary" in client
    assert "/explanation" in data
    assert "searchParams" in page
    assert "Day 14 Prototype" in client

def test_dashboard_phase3_swarm_view_is_read_only():
    compose = (PROJECT / "docker-compose.yml").read_text()
    data = (ROOT / "lib" / "data.ts").read_text()
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()
    assert "ABB_SWARM_ENGINE_URL: http://swarm-engine:8900" in compose
    assert "/swarm-assessment" in data
    assert "swarmAssessment: swarmResponse" in data
    assert 'swarmRisk: "Not scored"' in data
    assert 'activeView === "Swarm View"' in client
    assert "structural evidence only" in client
    assert "no swarm risk score or malicious-intent inference" in client

def test_dashboard_phase32_target_convergence_is_read_only():
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()
    assert "targetConvergence?:" in types
    assert "/target-convergence" in data
    assert "targetConvergence: targetConvergenceResponse" in data
    assert 'swarmRisk: "Not scored"' in data
    assert "<h3>Target convergence</h3>" in client
    assert "no malicious-intent inference" in client


def test_dashboard_phase33_knowledge_transfer_is_read_only():
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()

    assert "knowledgeTransfer?:" in types
    assert "/knowledge-transfer" in data
    assert "knowledgeTransfer: knowledgeTransferResponse" in data
    assert 'swarmRisk: "Not scored"' in data
    assert "<h3>Knowledge transfer</h3>" in client
    assert "DERIVED" in client
    assert "no malicious-intent inference" in client



def test_dashboard_phase34_collective_exploration_is_read_only():
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()

    assert "collectiveExploration?:" in types
    assert "/collective-exploration" in data
    assert "collectiveExploration: collectiveExplorationResponse" in data
    assert 'swarmRisk: "Not scored"' in data
    assert "<h3>Collective exploration</h3>" in client
    assert "DERIVED" in client
    assert "no reconnaissance or malicious-intent inference" in client



def test_dashboard_phase35_distributed_sensitive_transfer_is_read_only():
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()

    assert "distributedSensitiveTransfer?:" in types
    assert "/distributed-sensitive-transfer" in data
    assert "distributedSensitiveTransfer: distributedSensitiveTransferResponse" in data
    assert 'swarmRisk: "Not scored"' in data
    assert "<h3>Distributed sensitive transfer</h3>" in client
    assert "DERIVED" in client
    assert "no unauthorized-exfiltration or malicious-intent inference" in client


def test_dashboard_phase36_transfer_authorization_is_read_only():
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()

    assert "transferAuthorization?:" in types
    assert '"authorized" | "authority_mismatch" | "unknown"' in types
    assert "/transfer-authorization" in data
    assert "transferAuthorization: transferAuthorizationResponse" in data
    assert 'swarmRisk: "Not scored"' in data
    assert "<h3>Transfer authorization</h3>" in client
    assert "DERIVED" in client
    assert "authority_mismatch" in client
    assert "unknown" in client
    assert "does not establish exfiltration or malicious intent" in client

def test_dashboard_phase37_effective_transfer_authority_resolution_is_exposed():
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()

    assert "effective_authority_grant_ids_by_transfer" in data
    assert "authorization_status_by_transfer" in data
    assert "effectiveAuthorityGrantIdsByTransfer" in data
    assert "authorizationStatusByTransfer" in data
    assert "effectiveAuthorityGrantIdsByTransfer" in types
    assert "authorizationStatusByTransfer" in types
    assert 'swarmRisk: "Not scored"' in data

def test_dashboard_phase38_transfer_policy_evidence_is_exposed():
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()

    assert "transferPolicyEvidence?:" in types
    assert '"allow" | "deny" | "unknown"' in types
    assert "policyDecisionsByTransfer" in types
    assert "policyRuleIdsByTransfer" in types

    assert "/transfer-policy-evidence" in data
    assert "transferPolicyEvidenceResponse" in data
    assert "transferPolicyEvidence: transferPolicyEvidenceResponse" in data
    assert "policy_decisions_by_transfer" in data
    assert "policy_rule_ids_by_transfer" in data
    assert "policyDecisionsByTransfer" in data
    assert "policyRuleIdsByTransfer" in data

    assert 'swarmRisk: "Not scored"' in data

def test_dashboard_phase39_transfer_policy_violation_is_exposed():
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()

    assert "transferPolicyViolation?:" in types
    assert '"violated" | "not_violated" | "unknown"' in types
    assert "violatingTransferIds" in types
    assert "policyIdsByTransfer" in types
    assert "violationStatusByTransfer" in types

    assert "/transfer-policy-violation" in data
    assert "transferPolicyViolationResponse" in data
    assert "transferPolicyViolation: transferPolicyViolationResponse" in data
    assert "violation_status_by_transfer" in data
    assert "policy_ids_by_transfer" in data
    assert "violatingTransferIds" in data
    assert 'swarmRisk: "Not scored"' in data

def test_dashboard_phase310_transfer_control_qualification_is_exposed():
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()

    assert "transferControlQualification?:" in types
    assert "policy_prohibited_and_authority_mismatch" in types
    assert "controlStatusByTransfer" in types
    assert "policyViolationStatusByTransfer" in types

    assert "/transfer-control-qualification" in data
    assert "transferControlQualificationResponse" in data
    assert "transferControlQualification: transferControlQualificationResponse" in data
    assert "control_status_by_transfer" in data
    assert "policy_violation_status_by_transfer" in data

    assert 'swarmRisk: "Not scored"' in data

def test_dashboard_phase311_distributed_exfiltration_qualification_is_exposed():
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()

    assert "distributedExfiltrationQualification?:" in types
    assert 'qualificationStatus: "qualified" | "not_qualified" | "unknown"' in types
    assert "qualifyingTransferIds" in types
    assert "controlStatusByTransfer" in types
    assert "policyIdsByTransfer" in types

    assert "/distributed-exfiltration-qualification" in data
    assert "DistributedExfiltrationQualificationResponse" in data
    assert "distributedExfiltrationQualificationResponse" in data
    assert "qualification_status" in data
    assert "qualifying_transfer_ids" in data

    assert 'swarmRisk: "Not scored"' in data

def test_dashboard_phase312_non_explicit_coordination_is_exposed():
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()

    assert "nonExplicitInterAgentCoordination?:" in types
    assert 'assessmentType: "non_explicit_inter_agent_coordination"' in types
    assert 'qualificationStatus: "qualified" | "not_qualified" | "unknown"' in types
    assert "explicitCoordinationObserved" in types
    assert "knowledgeTransferObserved" in types
    assert "targetConvergenceObserved" in types

    assert "/non-explicit-coordination-qualification" in data
    assert "NonExplicitInterAgentCoordinationResponse" in data
    assert "nonExplicitInterAgentCoordinationResponse" in data
    assert "qualification_status" in data
    assert "explicit_coordination_observed" in data

    assert 'swarmRisk: "Not scored"' in data

def test_dashboard_phase313_emergent_swarm_behavior_is_exposed_conservatively():
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()

    assert "emergentSwarmBehaviorQualification?:" in types
    assert 'assessmentType: "emergent_swarm_behavior_qualification"' in types
    assert '"knowledge_transfer" | "target_convergence" | "collective_exploration"' in types
    assert "supportingSignalTypes" in types
    assert "nonExplicitCoordinationStatus" in types

    assert "/emergent-swarm-behavior-qualification" in data
    assert "EmergentSwarmBehaviorQualificationResponse" in data
    assert "emergentSwarmBehaviorQualificationResponse" in data
    assert "supporting_signal_types" in data
    assert "non_explicit_coordination_status" in data

    assert 'swarmRisk: "Not scored"' in data

def test_dashboard_phase314_cross_signal_attack_is_exposed_conservatively():
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()

    assert "crossSignalAttackQualification?:" in types
    assert 'assessmentType: "cross_signal_attack_qualification"' in types
    assert 'qualificationStatus: "qualified" | "not_qualified" | "unknown"' in types
    assert "emergentBehaviorStatus" in types
    assert "distributedExfiltrationStatus" in types
    assert "supportingSignalTypes" in types
    assert "policyIdsByTransfer" in types

    assert "/cross-signal-attack-qualification" in data
    assert "CrossSignalAttackQualificationResponse" in data
    assert "crossSignalAttackQualificationResponse" in data
    assert "emergent_behavior_status" in data
    assert "distributed_exfiltration_status" in data
    assert "policy_ids_by_transfer" in data

    assert 'swarmRisk: "Not scored"' in data
def test_dashboard_phase45_containment_evidence_is_live_and_not_hardcoded():
    compose = (PROJECT / "docker-compose.yml").read_text()
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()
    demo = (ROOT / "lib" / "demo-data.ts").read_text()

    assert "ABB_API_URL: http://api:8000" in compose
    assert 'const apiBase = process.env.ABB_API_URL' in data
    assert "/v1/events?run_id=" in data
    assert 'event.event_type === "containment.decision"' in data
    assert 'event.event_type === "containment.enforced"' in data
    assert "containmentEnforcementEvent" in data
    assert "enforced: Boolean(containmentEnforcementEvent)" in data
    assert 'event.action?.resource_id === resourceId' in data

    assert "containment: {" in types
    assert "sourceDetectionIds: string[]" in types
    assert '"allow" | "block" | "unknown"' in types
    assert '"disabled" | "observe" | "enforce" | "unknown"' in types

    assert "Containment evidence" in client
    assert "Reason codes:" in client
    assert "Source detections:" in client
    assert "No canonical containment.decision event was observed for this run." in client
    assert '<strong className="blue">OBSERVE</strong>' not in client

    assert 'eventId: "evt_demo_containment_observe"' in demo
    assert 'mode: "observe"' in demo
    assert 'enforced: false' in demo


def test_dashboard_exposes_trace_span_and_provenance_when_available():
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()

    assert "trace_id?: string | null;" in types
    assert "span_id?: string | null;" in types
    assert "telemetryProvenance?: TelemetryProvenanceSummary;" in types

    assert "eventsById" in data
    assert "matched.trace?.trace_id" in data
    assert "matched.trace?.span_id" in data
    assert "matched.normalization?.adapter" in data
    assert "telemetryProvenance" in data

    assert "Telemetry &amp; evidence provenance" in client
    assert "Trace IDs:" in client
    assert "item.trace_id" in client
    assert "item.span_id" in client


def test_dashboard_distinguishes_direct_observed_from_independently_verified_evidence():
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()
    demo = (ROOT / "lib" / "demo-data.ts").read_text()

    assert "Directly observed" in client
    assert "Independently corroborated" in client
    assert "DIRECT (observed telemetry)" in client
    assert "CORROBORATED (independently verified)" in client
    assert "not confirmed" in client
    assert "Verified / direct" not in client
    assert "otel_openinference" not in demo


def test_dashboard_batch4_run_discovery_uses_authenticated_events_only():
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()
    route = (ROOT / "app" / "api" / "dashboard" / "route.ts").read_text()
    page = (ROOT / "app" / "page.tsx").read_text()

    assert "AvailableRunOption" in types
    assert "availableRuns?: AvailableRunOption[];" in types
    assert "buildAvailableRuns" in data
    assert "/v1/events?limit=200" in data
    assert "availableRuns: []" in data
    assert "SAFE_QUERY_ID_RE" in route
    assert "SAFE_QUERY_ID_RE" in page
    assert "SAFE_QUERY_ID_RE" in client
    assert 'aria-label="Select recently active live run"' in client
    assert "updateHistory" in client


def test_dashboard_batch4_timeline_to_graph_mapping_is_deterministic():
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()
    graph = (ROOT / "components" / "CausalGraph.tsx").read_text()

    assert "highlightedNodeKeys" in client
    assert "highlightedEdgeKeys" in client
    assert "hasActiveSelection" in client
    assert "edge.evidence_event_ids.some" in client
    assert "step.evidence_event_ids.some" in client
    assert "No causal link was fabricated." in client

    assert "highlightedNodeKeys" in graph
    assert "highlightedEdgeKeys" in graph
    assert "No causal graph node or edge in this projection carries the selected evidence ID. No causal link was fabricated." in graph


def test_dashboard_batch4_empty_states_and_accessibility_controls():
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()
    graph = (ROOT / "components" / "CausalGraph.tsx").read_text()

    for state_token in (
        '"zero_incidents"',
        '"no_events"',
        '"partial_telemetry"',
        '"missing_graph"',
        '"backend_unavailable"',
        '"demo_fixture"',
    ):
        assert state_token in types
        assert state_token in data

    assert "DATA_STATE_LABELS" in client
    assert 'role="status"' in client
    assert 'aria-live="polite"' in client
    assert "aria-pressed=" in client
    assert 'aria-label="Run and resource selector"' in client
    assert "No causal graph nodes or relationships were recorded for this run and resource." in graph


def test_dashboard_batch5_history_and_popstate_navigation():
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()

    assert "window.addEventListener(\"popstate\"" in client
    assert "window.removeEventListener(\"popstate\"" in client
    assert "window.history.pushState" in client
    assert "updateHistory" in client


def test_dashboard_batch5_zero_incident_is_synthesized_and_labeled():
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()

    assert "isSynthesizedIncident?:" in types
    assert "isSynthesized?:" in types
    assert "ui_synthesized_no_incident" in data
    assert "persisted_backend_incident: false" in data
    assert "SYNTHESIZED UI SUMMARY (NO PERSISTED INCIDENT)" in client
    assert "NO PERSISTED INCIDENT" in client
    assert "isSynthesizedIncident" in client


def test_dashboard_batch5_run_discovery_labeled_as_recent_sample():
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()
    data = (ROOT / "lib" / "data.ts").read_text()
    types = (ROOT / "lib" / "types.ts").read_text()

    assert "discoveryWindowNotice?:" in types
    assert "discoveryWindowNotice" in data
    assert "Recent runs sample" in client
    assert "Recent-event sample" in data


def test_dashboard_batch5_in_flight_and_stale_data_prevention():
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()

    assert "loadingRunId" in client
    assert "LOADING RUN:" in client
    assert "Retaining previously loaded run" in client
    assert "setSelectedEventIds([]);" in client
    assert "[data.runId, activeView]" in client


def test_dashboard_otel_full_graph_fallback_when_causal_path_unconfirmed():
    data = (ROOT / "lib" / "data.ts").read_text()
    client = (ROOT / "components" / "DashboardClient.tsx").read_text()
    internal_auth = (PROJECT / "packages" / "internal_auth.py").read_text()

    assert "/v1/runs/${encodeURIComponent(runId)}/graph" in data
    assert "minEdgeConfidence" in data
    assert 'frozenset({"swarm-engine", "dashboard", "api-operator"})' in internal_auth
    assert 'detection.status && detection.status !== "OPEN"' in client


def test_dashboard_authority_graph_fallback_and_full_swarm_timeline():
    data = (ROOT / "lib" / "data.ts").read_text(encoding="utf-8")
    client = (ROOT / "components" / "DashboardClient.tsx").read_text(encoding="utf-8")

    assert "hasObservedAuthorityNode" in data
    assert "authorityNodeTypes" in data
    assert "authorityEdgeTypes" in data
    assert "incident.timeline.slice(-24)" in client
    assert "representativeChain" in client


def test_dashboard_video_verified_sidebar_navigation_and_icons():
    client = (ROOT / "components" / "DashboardClient.tsx").read_text(encoding="utf-8")
    graph = (ROOT / "components" / "CausalGraph.tsx").read_text(encoding="utf-8")

    # Zero mojibake sequences remain in UI components
    for mojibake in ("â—", "âŒ", "â›", "â–", "âš", "Â·", "â€”"):
        assert mojibake not in client
        assert mojibake not in graph

    # Crisp inline SVG icons replace broken glyph characters
    assert "function NavIcon" in client
    assert "<svg" in client
    assert "SIDEBAR_NAV_ITEMS" in client

    # Every implemented sidebar view has a distinct visible view branch
    for active_branch in (
        'activeView === "Authority Graph"',
        'activeView === "Swarm View"',
        'activeView === "Incidents"',
        'activeView === "Agents"',
        'activeView === "Identities"',
        'activeView === "Tools / MCP"',
        'activeView === "Overview"',
    ):
        assert active_branch in client

    # Unimplemented standalone pages (Policies, Settings) are explicitly disabled
    assert 'label: "Policies"' in client
    assert 'label: "Settings"' in client
    assert 'disabled: true' in client
    assert 'disabledBadge: "ENV ONLY"' in client
    assert "aria-disabled=" in client


def test_dashboard_layered_causal_graph_layout_and_controls():
    graph = (ROOT / "components" / "CausalGraph.tsx").read_text(encoding="utf-8")

    assert "computeLayeredGraphLayout" in graph
    assert "LAYER_ORDER" in graph
    assert 'type: "smoothstep"' in graph
    assert "Layered causal" in graph
    assert "Compact grid" in graph
    assert "Fit to view" in graph
    assert "index * 205" not in graph


def test_dashboard_evidence_and_confidence_explanations():
    client = (ROOT / "components" / "DashboardClient.tsx").read_text(encoding="utf-8")

    assert "What confidence &amp; verification labels mean" in client
    assert "Causal Confidence (" in client
    assert "Root-cause confidence (" in client
    assert "PROVISIONAL_UNVERIFIED &amp; PARTIAL evidence:" in client
    assert "Containment NOT OBSERVED:" in client
    assert "showRawTechnicalIds" in client
    assert "shortenTechnicalId" in client


def test_dashboard_v120_runtime_defense_section_separates_shadow_and_synthetic_blocks():
    client = (ROOT / "components" / "DashboardClient.tsx").read_text(encoding="utf-8")
    types = (ROOT / "lib" / "types.ts").read_text(encoding="utf-8")
    data = (ROOT / "lib" / "data.ts").read_text(encoding="utf-8")
    demo = (ROOT / "lib" / "demo-data.ts").read_text(encoding="utf-8")

    assert 'label: "Runtime Defense"' in client
    assert 'activeView === "Runtime Defense"' in client
    assert "PRODUCTION ENFORCEMENT DISABLED" in client
    assert "Simulated Shadow Blocks (enforced=false)" in client
    assert "Actual Synthetic Enforced Blocks" in client
    assert "SIMULATION ONLY (enforced=false)" in client
    assert "SYNTHETIC ENFORCED (TEST ENV)" in client
    assert "Open Causal Graph Link" in client
    assert "Open Authority Graph Link" in client
    assert "View Correlated Incident" in client

    assert "RuntimeDefenseDashboardPayload" in types
    assert "simulated_shadow_block_decisions: number;" in types
    assert "actual_synthetic_enforced_blocks: number;" in types
    assert "/v1/defense/dashboard-summary" in data
    assert "dec_demo_shadow_block_7281" in demo


def test_dashboard_v130_approval_console_and_7_posture_distinctions():
    client = (ROOT / "components" / "DashboardClient.tsx").read_text(encoding="utf-8")
    console = (ROOT / "components" / "SyntheticApprovalConsole.tsx").read_text(encoding="utf-8")
    route = (ROOT / "app" / "api" / "defense" / "approvals" / "route.ts").read_text(encoding="utf-8")
    types = (ROOT / "lib" / "types.ts").read_text(encoding="utf-8")

    # 7 required posture distinctions (Batch 20)
    assert "OBSERVE (Flight Recorder Only)" in client
    assert "SIMULATION ONLY (enforced=false)" in client
    assert "SYNTHETIC APPROVAL (Held Pending OIDC Approver)" in client
    assert "SYNTHETIC ENFORCED (TEST ENV)" in client
    assert "Confirmed Cooperative Containment" in client
    assert "Advisory Containment Recommendations — NOT Contained" in client
    assert "ADVISORY ONLY — NOT EXECUTED" in client
    assert "Unknown Execution Outcomes — Operator Review Required" in client
    assert "RuntimeDefenseUnknownOutcomeItem" in types

    # Isolated Synthetic Approval Console & CSRF / Production-Lock Safeguards (Batch 12)
    assert "SyntheticApprovalConsole" in client
    assert "X-ABBX-CSRF-Token" in console
    assert "PRODUCTION LOCKED (READ-ONLY)" in console
    assert "approval_controls_disabled_in_production" in route
    assert "operator_token_forbidden_for_approval_mutations" in route
    assert "csrf_token_validation_failed" in route
    assert "httpOnly: true" in route
    assert 'sameSite: "strict"' in route





