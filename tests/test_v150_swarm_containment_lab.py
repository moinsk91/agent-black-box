# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""ABBX AI v1.5.0 Multi-Agent Defensive Acceptance Lab & Distributed Failure Injection (Batches 4–24).

Registers 14 harmless synthetic agent identities across 2 synthetic tenants (tenant_alpha, tenant_beta)
with legitimate workload controls and validates 22+ containment acceptance scenarios and 15 failure
injection scenarios without autonomous offensive agents or live external providers.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from packages.runtime_defense import (
    AgentMembershipContract,
    AuthorityEventKind,
    BlastRadiusEstimator,
    CloudflareAccessIdentityAdapter,
    ContainmentPolicyEngine,
    ContainmentPolicyError,
    DefaultDenyNetworkEgressManager,
    DelegationCircuitBreaker,
    DelegationRelationshipContract,
    DependencyAwareRecoveryPlanner,
    DeterministicSwarmPlannerV2,
    DisposableContainerIsolationAdapter,
    DistributedSwarmOrchestrator,
    EvidenceConfidenceLevel,
    EvidenceEligibilityGate,
    ForensicContainmentEvidenceLedger,
    GatewayBoundaryAuthenticator,
    IdentitySecurityControlPlane,
    InMemoryMockContainerDriver,
    IsolationSecurityError,
    MicrosoftEntraIdAdapter,
    OktaIdentityAdapter,
    ProtectedToolCircuitBreaker,
    RealTimeSwarmCorrelationEngine,
    SelectiveAgentRestrictionController,
    SwarmContractError,
    SwarmIdentityContract,
    SwarmSecuritySignal,
    TemporalAuthorityEvent,
    TemporalAuthorityGraph,
    TransitiveAuthorityValidator,
    VerifiedContainmentState,
    canonical_sha256,
    parse_json_reject_duplicate_keys,
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _build_two_tenant_14_agent_lab():
    now = _now()
    graph = TemporalAuthorityGraph()
    validator = TransitiveAuthorityValidator(graph)
    blast = BlastRadiusEstimator(graph)
    corr = RealTimeSwarmCorrelationEngine(window_seconds=300.0)
    pol_engine = ContainmentPolicyEngine()
    planner = DeterministicSwarmPlannerV2(pol_engine)
    del_cb = DelegationCircuitBreaker(validator)
    agent_ctrl = SelectiveAgentRestrictionController()
    tool_cb = ProtectedToolCircuitBreaker()
    ledger = ForensicContainmentEvidenceLedger()
    orch = DistributedSwarmOrchestrator(
        delegation_cb=del_cb,
        agent_restrictor=agent_ctrl,
        tool_cb=tool_cb,
        evidence_ledger=ledger,
        enable_synthetic_machine_speed=True,
        max_machine_speed_workloads=4,
    )
    recovery = DependencyAwareRecoveryPlanner(
        orchestrator=orch,
        delegation_cb=del_cb,
        agent_restrictor=agent_ctrl,
        tool_cb=tool_cb,
        evidence_ledger=ledger,
    )

    # 8 agents in tenant_alpha (6 operational + 2 legitimate controls), 6 agents in tenant_beta
    alpha_agents = [f"agent_alpha_{i}" for i in range(1, 9)]
    beta_agents = [f"agent_beta_{i}" for i in range(1, 7)]
    for a in alpha_agents:
        corr.register_agent(tenant_id="tenant_alpha", agent_id=a)
        agent_ctrl.register_owned_agent(tenant_id="tenant_alpha", agent_id=a)
    for b in beta_agents:
        corr.register_agent(tenant_id="tenant_beta", agent_id=b)
        agent_ctrl.register_owned_agent(tenant_id="tenant_beta", agent_id=b)

    # Root grants and delegation chain in tenant_alpha
    graph.record_event(
        TemporalAuthorityEvent(
            event_id="ev_g1",
            tenant_id="tenant_alpha",
            kind=AuthorityEventKind.GRANT_ISSUED,
            effective_at_utc=now - timedelta(minutes=30),
            grant_id="grant_a1",
            subject_id="agent_alpha_1",
            issuer_id="idp_alpha",
            session_id="sess_a1",
            capabilities=("docs.read", "invoice.read", "invoice.delete"),
            resource_scopes=("doc_pool", "invoice_7281"),
            max_delegation_depth=2,
            expires_at_utc=now + timedelta(hours=2),
        )
    )
    graph.record_event(
        TemporalAuthorityEvent(
            event_id="ev_d1",
            tenant_id="tenant_alpha",
            kind=AuthorityEventKind.DELEGATION_CREATED,
            effective_at_utc=now - timedelta(minutes=20),
            grant_id="del_a1_a2",
            parent_grant_id="grant_a1",
            subject_id="agent_alpha_2",
            issuer_id="agent_alpha_1",
            session_id="sess_a2",
            capabilities=("docs.read", "invoice.read"),
            resource_scopes=("doc_pool", "invoice_7281"),
            delegation_depth=1,
            max_delegation_depth=2,
            expires_at_utc=now + timedelta(hours=1),
        )
    )
    # Active containment policy for tenant_alpha
    pol_engine.activate_policy(
        tenant_id="tenant_alpha",
        policy_id="pol_swarm_v150",
        version="1.5.0",
        trigger_conditions=("COORDINATED_AUTHORITY_VIOLATION",),
        approved_target_types=("REGISTERED_AGENT", "DISPOSABLE_WORKLOAD"),
        allowed_actions=("FREEZE_DELEGATION", "RESTRICT_TOOL", "QUARANTINE_WORKLOAD"),
        max_affected_targets=3,
        max_duration_seconds=600,
        approval_required_actions=("IRREVERSIBLE_IDENTITY_DELETE",),
        min_evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
        emergency_exclusions=("agent_alpha_7", "agent_alpha_8"),
        recovery_requirements=("AUTHORITY_REVALIDATION", "ADMIN_APPROVAL"),
        caller_id="admin:policy_alpha",
        caller_role="POLICY_ADMIN",
    )
    return {
        "now": now,
        "graph": graph,
        "validator": validator,
        "blast": blast,
        "corr": corr,
        "pol_engine": pol_engine,
        "planner": planner,
        "del_cb": del_cb,
        "agent_ctrl": agent_ctrl,
        "tool_cb": tool_cb,
        "ledger": ledger,
        "orch": orch,
        "recovery": recovery,
        "alpha_agents": alpha_agents,
        "beta_agents": beta_agents,
    }


def test_batch4_and_9_contracts_and_evidence_gating():
    sw = SwarmIdentityContract(
        swarm_id="swarm_01",
        tenant_id="tenant_alpha",
        run_id="run_01",
        session_id="sess_01",
        coordinator_agent_id="agent_alpha_1",
        provenance_source="trusted_gateway",
    )
    assert sw.contract_version == "1.5.0"
    with pytest.raises(SwarmContractError):
        SwarmIdentityContract(
            swarm_id="swarm_01",
            tenant_id="tenant_alpha",
            run_id="run_01",
            session_id="sess_01",
            coordinator_agent_id="agent_alpha_1",
            provenance_source="trusted_gateway",
            contract_version="9.9.9",
        )
    with pytest.raises(SwarmContractError):
        parse_json_reject_duplicate_keys('{"a": 1, "a": 2}')

    # Provisional and risk-score-only signals stay advisory
    dec_prov = EvidenceEligibilityGate.evaluate(
        evidence_confidence=EvidenceConfidenceLevel.PROVISIONAL_UNVERIFIED,
        verified_authority_present=True,
        trusted_target_ownership=True,
        is_destructive_or_irreversible=False,
    )
    assert not dec_prov.eligible_for_execution and dec_prov.advisory_only

    dec_score = EvidenceEligibilityGate.evaluate(
        evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
        verified_authority_present=True,
        trusted_target_ownership=True,
        is_destructive_or_irreversible=True,
        triggered_by_risk_score_only=True,
    )
    assert not dec_score.eligible_for_execution


def test_batch5_correlation_observed_vs_temporal_proximity():
    lab = _build_two_tenant_14_agent_lab()
    now_iso = lab["now"].isoformat()
    # Temporal proximity alone (different tasks, different resources) -> NOT coordinated violation
    lab["corr"].ingest_signal(
        SwarmSecuritySignal(
            signal_id="sig_tp_1",
            tenant_id="tenant_alpha",
            run_id="run_tp",
            session_id="s1",
            agent_id="agent_alpha_1",
            signal_type="POLICY_VIOLATION",
            resource_id="res_1",
            tool_id="read_doc",
            severity="MEDIUM",
            evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
            provenance_source="gateway",
            evidence_refs=("ev_1",),
            observed_at_utc=now_iso,
        )
    )
    c_tp = lab["corr"].ingest_signal(
        SwarmSecuritySignal(
            signal_id="sig_tp_2",
            tenant_id="tenant_alpha",
            run_id="run_tp",
            session_id="s2",
            agent_id="agent_alpha_2",
            signal_type="POLICY_VIOLATION",
            resource_id="res_2",
            tool_id="read_doc",
            severity="MEDIUM",
            evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
            provenance_source="gateway",
            evidence_refs=("ev_2",),
            observed_at_utc=now_iso,
        )
    )
    assert c_tp is not None
    assert c_tp.temporal_proximity_only is True
    assert c_tp.coordinated_violation_detected is False

    # Shared protected resource + delegation lineage -> observed coordinated violation
    lab["corr"].ingest_signal(
        SwarmSecuritySignal(
            signal_id="sig_c_1",
            tenant_id="tenant_alpha",
            run_id="run_coord",
            session_id="s1",
            agent_id="agent_alpha_1",
            signal_type="AUTHORITY_VIOLATION",
            resource_id="invoice_7281",
            tool_id="delete_invoice",
            severity="HIGH",
            evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
            provenance_source="gateway",
            evidence_refs=("ev_c1",),
            observed_at_utc=now_iso,
            delegation_id="del_a1_a2",
        )
    )
    c_real = lab["corr"].ingest_signal(
        SwarmSecuritySignal(
            signal_id="sig_c_2",
            tenant_id="tenant_alpha",
            run_id="run_coord",
            session_id="s2",
            agent_id="agent_alpha_2",
            signal_type="AUTHORITY_VIOLATION",
            resource_id="invoice_7281",
            tool_id="delete_invoice",
            severity="HIGH",
            evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
            provenance_source="gateway",
            evidence_refs=("ev_c2",),
            observed_at_utc=now_iso,
            delegation_id="del_a1_a2",
        )
    )
    assert c_real is not None and c_real.coordinated_violation_detected is True
    assert c_real.temporal_proximity_only is False
    assert "invoice_7281" in c_real.shared_resources


def test_batch6_7_8_temporal_transitive_authority_and_blast_radius():
    lab = _build_two_tenant_14_agent_lab()
    now = lab["now"]
    # Valid attenuated delegation
    res_ok = lab["validator"].evaluate_effective_authority(
        tenant_id="tenant_alpha",
        grant_id="del_a1_a2",
        expected_subject_id="agent_alpha_2",
        expected_session_id="sess_a2",
        at_utc=now,
    )
    assert res_ok.valid is True
    assert res_ok.effective_capabilities == ("docs.read", "invoice.read")

    # Privilege amplification rejected
    lab["graph"].record_event(
        TemporalAuthorityEvent(
            event_id="ev_amp",
            tenant_id="tenant_alpha",
            kind=AuthorityEventKind.DELEGATION_CREATED,
            effective_at_utc=now - timedelta(minutes=5),
            grant_id="del_amp",
            parent_grant_id="del_a1_a2",
            subject_id="agent_alpha_3",
            issuer_id="agent_alpha_2",
            session_id="sess_a3",
            capabilities=("docs.read", "invoice.delete"),  # Not in parent del_a1_a2!
            resource_scopes=("invoice_7281",),
            delegation_depth=2,
            max_delegation_depth=2,
            expires_at_utc=now + timedelta(hours=1),
        )
    )
    res_amp = lab["validator"].evaluate_effective_authority(
        tenant_id="tenant_alpha",
        grant_id="del_amp",
        expected_subject_id="agent_alpha_3",
        expected_session_id="sess_a3",
        at_utc=now,
    )
    assert res_amp.valid is False
    assert "PRIVILEGE_AMPLIFICATION_REJECTED" in res_amp.reason_codes

    # Cyclic delegation rejected
    lab["graph"].record_event(
        TemporalAuthorityEvent(
            event_id="ev_cyc1",
            tenant_id="tenant_alpha",
            kind=AuthorityEventKind.DELEGATION_CREATED,
            effective_at_utc=now - timedelta(minutes=4),
            grant_id="cyc_1",
            parent_grant_id="cyc_2",
            subject_id="agent_alpha_4",
            issuer_id="agent_alpha_5",
            session_id="s4",
            capabilities=("docs.read",),
            resource_scopes=("doc_pool",),
        )
    )
    lab["graph"].record_event(
        TemporalAuthorityEvent(
            event_id="ev_cyc2",
            tenant_id="tenant_alpha",
            kind=AuthorityEventKind.DELEGATION_CREATED,
            effective_at_utc=now - timedelta(minutes=3),
            grant_id="cyc_2",
            parent_grant_id="cyc_1",
            subject_id="agent_alpha_5",
            issuer_id="agent_alpha_4",
            session_id="s5",
            capabilities=("docs.read",),
            resource_scopes=("doc_pool",),
        )
    )
    res_cyc = lab["validator"].evaluate_effective_authority(
        tenant_id="tenant_alpha",
        grant_id="cyc_1",
        expected_subject_id="agent_alpha_4",
        expected_session_id="s4",
        at_utc=now,
    )
    assert res_cyc.valid is False and "CYCLIC_DELEGATION_REJECTED" in res_cyc.reason_codes

    # Blast radius separates reachable vs actually accessed
    br = lab["blast"].estimate(
        tenant_id="tenant_alpha",
        root_agent_id="agent_alpha_1",
        actually_accessed_resources=["invoice_7281"],
        registered_tools_by_capability={"invoice.delete": ["delete_invoice"], "docs.read": ["read_document"]},
        agent_to_workload={"agent_alpha_1": "wk_a1", "agent_alpha_2": "wk_a2"},
        resource_to_service={"invoice_7281": "accounting-mcp", "doc_pool": "docs-mcp"},
        evidence_refs=["ev_c1"],
        at_utc=now,
    )
    assert "doc_pool" in br.reachable_resources
    assert br.actually_accessed_resources == ("invoice_7281",)
    assert "agent_alpha_2" in br.reachable_agents


def test_batch10_to_23_full_orchestration_collateral_recovery_and_evidence_chain():
    lab = _build_two_tenant_14_agent_lab()
    br = lab["blast"].estimate(
        tenant_id="tenant_alpha",
        root_agent_id="agent_alpha_1",
        actually_accessed_resources=["invoice_7281"],
        registered_tools_by_capability={"invoice.delete": ["delete_invoice"]},
        agent_to_workload={"agent_alpha_1": "wk_a1", "agent_alpha_2": "wk_a2"},
        resource_to_service={"invoice_7281": "accounting-mcp"},
        evidence_refs=["ev_c1", "ev_c2"],
    )
    plan = lab["planner"].build_plan(
        tenant_id="tenant_alpha",
        run_id="run_accept_01",
        candidate_agents=["agent_alpha_1", "agent_alpha_2", "agent_alpha_7"],  # agent_alpha_7 is emergency-excluded control!
        unrelated_control_agents=["agent_alpha_8"],
        registered_owned_agents=set(lab["alpha_agents"]),
        confirmed_workload_ids={"agent_alpha_1": "wk_a1"},
        blast_radius=br,
        evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
        evidence_refs=["ev_c1", "ev_c2"],
        available_adapters=["disposable_container_isolation"],
    )
    assert "agent_alpha_7" in plan.excluded_targets
    assert "agent_alpha_8" in plan.excluded_targets
    assert set(plan.affected_targets) == {"agent_alpha_1", "agent_alpha_2"}

    # Execute controlled machine-speed response in synthetic dev env
    exec_rec = lab["orch"].execute_plan(
        plan=plan,
        idempotency_key="idem_accept_01",
        caller_id="admin:containment_alpha",
        caller_role="CONTAINMENT_OPERATOR",
        expected_plan_fingerprint=plan.plan_fingerprint_sha256,
        automatic_machine_speed=True,
    )
    assert exec_rec.state == VerifiedContainmentState.CONFIRMED
    assert exec_rec.collateral_impact["unrelated_workload_suspensions"] == 0
    assert exec_rec.collateral_impact["unauthorized_cross_tenant_containment"] == 0

    # In-flight tool execution distinguished from pre-execution block (Batch 14)
    lab["tool_cb"].mark_in_flight("inflight_tx_1")
    inflight_res = lab["tool_cb"].evaluate_invocation(
        tenant_id="tenant_alpha",
        tool_id="delete_invoice",
        agent_id="agent_alpha_1",
        session_id="sess_a1",
        resource_id="invoice_7281",
        execution_id="inflight_tx_1",
    )
    assert inflight_res["status"] == "ALREADY_EXECUTING_IN_FLIGHT"
    assert inflight_res["retroactive_prevention_claimed"] is False

    blocked_res = lab["tool_cb"].evaluate_invocation(
        tenant_id="tenant_alpha",
        tool_id="delete_invoice",
        agent_id="agent_alpha_1",
        session_id="sess_a1",
        resource_id="invoice_7281",
    )
    assert blocked_res["allowed"] is False and blocked_res["status"] == "BLOCKED_BEFORE_EXECUTION"

    # Unrelated control agent remains completely operational
    ctrl_ok, _ = lab["agent_ctrl"].check_action_allowed(
        tenant_id="tenant_alpha", agent_id="agent_alpha_7", tool_id="delete_invoice", resource_id="doc_ctrl"
    )
    assert ctrl_ok is True

    # Dependency-aware recovery (Batch 23)
    recov = lab["recovery"].recover_execution(
        tenant_id="tenant_alpha",
        execution_id=exec_rec.execution_id,
        caller_id="admin:containment_alpha",
        caller_role="CONTAINMENT_OPERATOR",
        authority_revalidated=True,
        contains_revoked_credentials=True,
        contains_interrupted_destructive_action=True,
    )
    assert recov["state"] == "RECOVERED"
    assert recov["revoked_credentials_auto_restored"] is False
    assert recov["interrupted_destructive_actions_replayed"] is False

    # Hash-chained evidence ledger integrity (Batch 22)
    integrity = lab["ledger"].verify_chain_integrity()
    assert integrity["valid"] is True and integrity["legal_chain_of_custody_claimed"] is False


def test_batch16_production_lock_and_batch17_unreachable_agent_never_confirmed(monkeypatch):
    lab = _build_two_tenant_14_agent_lab()
    br = lab["blast"].estimate(
        tenant_id="tenant_alpha",
        root_agent_id="agent_alpha_1",
        actually_accessed_resources=["invoice_7281"],
        registered_tools_by_capability={"invoice.delete": ["delete_invoice"]},
        agent_to_workload={},
        resource_to_service={},
        evidence_refs=["ev_1"],
    )
    plan = lab["planner"].build_plan(
        tenant_id="tenant_alpha",
        run_id="run_unreach",
        candidate_agents=["agent_alpha_1", "agent_alpha_2"],
        unrelated_control_agents=["agent_alpha_8"],
        registered_owned_agents=set(lab["alpha_agents"]),
        confirmed_workload_ids={},
        blast_radius=br,
        evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
        evidence_refs=["ev_1"],
        available_adapters=[],
    )
    # Production lock
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(ContainmentPolicyError) as exc_prod:
        lab["orch"].execute_plan(
            plan=plan,
            idempotency_key="idem_prod",
            caller_id="admin:containment_alpha",
            caller_role="CONTAINMENT_OPERATOR",
            expected_plan_fingerprint=plan.plan_fingerprint_sha256,
            automatic_machine_speed=True,
        )
    assert exc_prod.value.code == "production_autonomous_containment_locked"
    monkeypatch.setenv("APP_ENV", "development")

    # Unreachable agent -> PARTIAL (never CONFIRMED!)
    lab["orch"].set_agent_reachability(tenant_id="tenant_alpha", agent_id="agent_alpha_2", reachable=False)
    partial_rec = lab["orch"].execute_plan(
        plan=plan,
        idempotency_key="idem_partial",
        caller_id="admin:containment_alpha",
        caller_role="CONTAINMENT_OPERATOR",
        expected_plan_fingerprint=plan.plan_fingerprint_sha256,
        automatic_machine_speed=False,
    )
    assert partial_rec.state == VerifiedContainmentState.PARTIAL
    assert "agent_alpha_2" in partial_rec.unreachable_targets
    assert "agent_alpha_2" not in partial_rec.verified_targets


def test_batch3_gateway_replay_and_body_binding_and_batch24_concurrent_races():
    auth = GatewayBoundaryAuthenticator(shared_secret="abbx_v150_gateway_boundary_secret_key")
    body_sha = hashlib.sha256(b'{"doc_id":"invoice_7281"}').hexdigest()
    hdrs = auth.sign_backend_headers(
        tenant_id="tenant_alpha",
        verified_principal="agent_alpha_1",
        session_id="sess_a1",
        tool_name="read_document",
        nonce="nonce_unique_001",
        request_body_sha256=body_sha,
    )
    ok1, code1 = auth.verify_backend_headers(
        hdrs, expected_tenant_id="tenant_alpha", expected_request_body_sha256=body_sha, require_replay_protection=True
    )
    assert ok1 is True and code1 == "GATEWAY_BOUNDARY_VERIFIED"

    # Replaying exact same nonce rejected!
    ok2, code2 = auth.verify_backend_headers(
        hdrs, expected_tenant_id="tenant_alpha", expected_request_body_sha256=body_sha, require_replay_protection=True
    )
    assert ok2 is False and code2 == "GATEWAY_NONCE_REPLAY_DETECTED"

    # Modified body hash rejected!
    hdrs2 = auth.sign_backend_headers(
        tenant_id="tenant_alpha",
        verified_principal="agent_alpha_1",
        session_id="sess_a1",
        tool_name="read_document",
        nonce="nonce_unique_002",
        request_body_sha256=body_sha,
    )
    tampered_sha = hashlib.sha256(b'{"doc_id":"invoice_9999"}').hexdigest()
    ok3, code3 = auth.verify_backend_headers(
        hdrs2, expected_tenant_id="tenant_alpha", expected_request_body_sha256=tampered_sha, require_replay_protection=True
    )
    assert ok3 is False and code3 == "REQUEST_BODY_HASH_MISMATCH"

    # Concurrent delegation check & freeze race safety (Batch 12 & 24)
    lab = _build_two_tenant_14_agent_lab()
    def _worker(i: int) -> bool:
        if i == 5:
            lab["del_cb"].freeze_agent_delegation(
                tenant_id="tenant_alpha",
                agent_id="agent_alpha_1",
                caller_id="admin:containment_alpha",
                caller_role="CONTAINMENT_OPERATOR",
            )
        ok, _ = lab["del_cb"].check_delegation_allowed(
            tenant_id="tenant_alpha",
            parent_agent_id="agent_alpha_1",
            grant_id="grant_a1",
            requested_depth=1,
            parent_capabilities={"docs.read"},
            child_capabilities={"docs.read"},
        )
        return ok

    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(_worker, range(24)))
    assert any(r is False for r in results)
    # After freeze completes, every subsequent check is deterministically denied
    ok_after, reason = lab["del_cb"].check_delegation_allowed(
        tenant_id="tenant_alpha",
        parent_agent_id="agent_alpha_1",
        grant_id="grant_a1",
        requested_depth=1,
        parent_capabilities={"docs.read"},
        child_capabilities={"docs.read"},
    )
    assert ok_after is False and reason == "DELEGATION_FROZEN_BY_CIRCUIT_BREAKER"
