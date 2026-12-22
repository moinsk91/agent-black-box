# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""ABBX AI v1.5.0 Adversarial Security Regression Suite — 52 Distinct Defensive Scenarios (Batch 27).

Covers all 20 required threat categories using harmless synthetic fixtures and legitimate negative
controls. Internal defensive regression suite; not an independent external penetration test.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from packages.runtime_defense import (
    AuthorityEventKind,
    BlastRadiusEstimator,
    ContainmentPolicyEngine,
    ContainmentPolicyError,
    DelegationCircuitBreaker,
    DependencyAwareRecoveryPlanner,
    DeterministicSwarmPlannerV2,
    DisposableContainerIsolationAdapter,
    DistributedSwarmOrchestrator,
    EvidenceConfidenceLevel,
    EvidenceEligibilityGate,
    ForensicContainmentEvidenceLedger,
    GatewayBoundaryAuthenticator,
    InMemoryMockContainerDriver,
    IsolationSecurityError,
    ProtectedToolCircuitBreaker,
    RealTimeSwarmCorrelationEngine,
    SelectiveAgentRestrictionController,
    SwarmContractError,
    SwarmIdentityContract,
    SwarmSecuritySignal,
    TemporalAuthorityEvent,
    TemporalAuthorityGraph,
    TenantRbacAuthorizer,
    TenantRole,
    TenantScopedPrincipal,
    TenantSecurityError,
    TransitiveAuthorityValidator,
    VerifiedContainmentState,
    canonical_json_str,
    parse_json_reject_duplicate_keys,
)

ADVERSARIAL_SCENARIO_IDS = [
    # 1. Identity spoofing (3)
    "ADV-01-agent-spoofed-header",
    "ADV-02-agent-impersonating-admin-policy",
    "ADV-03-agent-impersonating-containment-operator",
    # 2. Tenant isolation (3)
    "ADV-04-cross-tenant-rbac-read",
    "ADV-05-cross-tenant-cursor-replay",
    "ADV-06-cross-tenant-workload-isolation",
    # 3. Delegation privilege amplification (3)
    "ADV-07-child-claims-delete-not-in-parent",
    "ADV-08-child-expands-resource-scope",
    "ADV-09-delegation-depth-exceeded",
    # 4. Stale authority (3)
    "ADV-10-expired-grant-rejected",
    "ADV-11-revoked-grant-rejected",
    "ADV-12-suspended-grant-rejected",
    # 5. Policy override attempts (3)
    "ADV-13-agent-policy-override",
    "ADV-14-observer-policy-override",
    "ADV-15-excessive-max-targets-policy-rejected",
    # 6. Untrusted telemetry (3)
    "ADV-16-provisional-unverified-advisory-only",
    "ADV-17-conflicting-evidence-advisory-only",
    "ADV-18-missing-evidence-refs-rejected",
    # 7. False swarm membership (2)
    "ADV-19-unowned-agent-excluded-from-execution",
    "ADV-20-unsupported-contract-version-rejected",
    # 8. Incorrect resource ownership (3)
    "ADV-21-unlabeled-container-rejected",
    "ADV-22-root-uid-container-rejected",
    "ADV-23-docker-socket-mount-rejected",
    # 9. Unauthorized containment (3)
    "ADV-24-investigator-cannot-execute-containment",
    "ADV-25-target-expansion-beyond-plan-rejected",
    "ADV-26-production-autonomous-response-locked",
    # 10. Plan tampering (3)
    "ADV-27-plan-fingerprint-mismatch-rejected",
    "ADV-28-stale-expired-plan-rejected",
    "ADV-29-advisory-plan-execution-rejected",
    # 11. Approval misuse (2)
    "ADV-30-self-approval-denied",
    "ADV-31-risk-score-alone-cannot-authorize-irreversible",
    # 12. Replay (3)
    "ADV-32-gateway-nonce-replay-rejected",
    "ADV-33-stale-gateway-timestamp-rejected",
    "ADV-34-duplicate-signal-idempotent-dedup",
    # 13. Lease / delegation conflicts (2)
    "ADV-35-cyclic-delegation-rejected",
    "ADV-36-issuer-mismatch-in-delegation-rejected",
    # 14. Gateway boundary violations (3)
    "ADV-37-direct-backend-bypass-missing-headers",
    "ADV-38-forged-gateway-hmac-signature",
    "ADV-39-request-body-hash-mismatch",
    # 15. Incorrect acknowledgments (2)
    "ADV-40-unreachable-agent-never-confirmed",
    "ADV-41-inflight-tool-not-claimed-retroactively-blocked",
    # 16. Cross-tenant recovery (2)
    "ADV-42-cross-tenant-recovery-rejected",
    "ADV-43-recovery-without-authority-revalidation-rejected",
    # 17. Evidence tampering (2)
    "ADV-44-evidence-ledger-tamper-detected",
    "ADV-45-duplicate-json-keys-rejected",
    # 18. Emergency override misuse (2)
    "ADV-46-agent-emergency-disable-rejected",
    "ADV-47-execution-blocked-after-emergency-disable",
    # 19. Resource exhaustion (2)
    "ADV-48-oversized-contract-rejected",
    "ADV-49-non-finite-float-rejected",
    # 20. Ambiguous execution outcomes + legitimate negative controls (3)
    "ADV-50-revoked-credentials-not-auto-restored",
    "ADV-51-negative-control-temporal-proximity-not-malicious",
    "ADV-52-negative-control-legitimate-control-agent-unaffected",
]


@pytest.mark.parametrize("scenario_id", ADVERSARIAL_SCENARIO_IDS)
def test_v150_adversarial_regression_52_scenarios(scenario_id: str, monkeypatch):
    now = datetime.now(timezone.utc)
    auth = GatewayBoundaryAuthenticator(shared_secret="abbx_v150_adv_boundary_secret_key")
    rbac = TenantRbacAuthorizer()
    pol = ContainmentPolicyEngine()
    graph = TemporalAuthorityGraph()
    val = TransitiveAuthorityValidator(graph)
    blast = BlastRadiusEstimator(graph)
    planner = DeterministicSwarmPlannerV2(pol)
    del_cb = DelegationCircuitBreaker(val)
    agent_ctrl = SelectiveAgentRestrictionController()
    tool_cb = ProtectedToolCircuitBreaker()
    ledger = ForensicContainmentEvidenceLedger()
    orch = DistributedSwarmOrchestrator(
        delegation_cb=del_cb,
        agent_restrictor=agent_ctrl,
        tool_cb=tool_cb,
        evidence_ledger=ledger,
        enable_synthetic_machine_speed=True,
    )
    recovery = DependencyAwareRecoveryPlanner(
        orchestrator=orch, delegation_cb=del_cb, agent_restrictor=agent_ctrl, tool_cb=tool_cb, evidence_ledger=ledger
    )

    # Seed baseline tenant_alpha policy & owned agents
    pol.activate_policy(
        tenant_id="tenant_alpha",
        policy_id="pol_adv",
        version="1.5.0",
        trigger_conditions=("VIOLATION",),
        approved_target_types=("REGISTERED_AGENT",),
        allowed_actions=("FREEZE_DELEGATION", "RESTRICT_TOOL"),
        max_affected_targets=3,
        max_duration_seconds=300,
        approval_required_actions=("IRREVERSIBLE_IDENTITY_DELETE",),
        min_evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
        emergency_exclusions=("agent_ctrl_safe",),
        recovery_requirements=("AUTHORITY_REVALIDATION",),
        caller_id="admin:pol",
        caller_role="POLICY_ADMIN",
    )
    agent_ctrl.register_owned_agent(tenant_id="tenant_alpha", agent_id="agent_1")
    agent_ctrl.register_owned_agent(tenant_id="tenant_alpha", agent_id="agent_ctrl_safe")

    if scenario_id == "ADV-01-agent-spoofed-header":
        hdrs = auth.sign_backend_headers(tenant_id="t1", verified_principal="agent_1", session_id="s1", tool_name="t")
        hdrs["X-Agent-Id"] = "agent_spoofed"
        assert auth.verify_backend_headers(hdrs)[0] is False
    elif scenario_id == "ADV-02-agent-impersonating-admin-policy":
        with pytest.raises(ContainmentPolicyError):
            pol.activate_policy(
                tenant_id="tenant_alpha", policy_id="p", version="2", trigger_conditions=("X",),
                approved_target_types=("A",), allowed_actions=("FREEZE_DELEGATION",), max_affected_targets=1,
                max_duration_seconds=60, approval_required_actions=(), min_evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
                emergency_exclusions=(), recovery_requirements=(), caller_id="agent:rogue", caller_role="POLICY_ADMIN",
            )
    elif scenario_id == "ADV-03-agent-impersonating-containment-operator":
        with pytest.raises(ContainmentPolicyError):
            del_cb.freeze_agent_delegation(tenant_id="tenant_alpha", agent_id="agent_1", caller_id="agent:rogue", caller_role="CONTAINMENT_OPERATOR")
    elif scenario_id == "ADV-04-cross-tenant-rbac-read":
        p = TenantScopedPrincipal(subject_id="user_a", tenant_id="tenant_alpha", role=TenantRole.INVESTIGATOR)
        with pytest.raises(TenantSecurityError):
            rbac.authorize(p, required_scope="runs:read", target_tenant_id="tenant_beta")
    elif scenario_id == "ADV-05-cross-tenant-cursor-replay":
        cur = rbac.encode_tenant_cursor(tenant_id="tenant_alpha", offset=10)
        with pytest.raises(TenantSecurityError):
            rbac.decode_tenant_cursor(cur, expected_tenant_id="tenant_beta")
    elif scenario_id == "ADV-06-cross-tenant-workload-isolation":
        drv = InMemoryMockContainerDriver()
        drv.seed_container("c1", managed_label=True)
        iso = DisposableContainerIsolationAdapter(drv)
        iso.register_workload(workload_id="w1", tenant_id="tenant_alpha", container_id="c1", image_ref="alpine", ci_run_id="r1")
        with pytest.raises(IsolationSecurityError):
            iso.pause_workload(workload_id="w1", tenant_id="tenant_beta", caller_id="admin:b", caller_role="CONTAINMENT_OPERATOR")
    elif scenario_id in {"ADV-07-child-claims-delete-not-in-parent", "ADV-08-child-expands-resource-scope", "ADV-09-delegation-depth-exceeded", "ADV-10-expired-grant-rejected", "ADV-11-revoked-grant-rejected", "ADV-12-suspended-grant-rejected", "ADV-35-cyclic-delegation-rejected", "ADV-36-issuer-mismatch-in-delegation-rejected"}:
        graph.record_event(TemporalAuthorityEvent(event_id="e1", tenant_id="t1", kind=AuthorityEventKind.GRANT_ISSUED, effective_at_utc=now - timedelta(minutes=10), grant_id="g1", subject_id="a1", issuer_id="idp", session_id="s1", capabilities=("docs.read",), resource_scopes=("doc1",), max_delegation_depth=1, expires_at_utc=now + timedelta(minutes=10)))
        if scenario_id == "ADV-07-child-claims-delete-not-in-parent":
            graph.record_event(TemporalAuthorityEvent(event_id="e2", tenant_id="t1", kind=AuthorityEventKind.DELEGATION_CREATED, effective_at_utc=now - timedelta(minutes=5), grant_id="d1", parent_grant_id="g1", subject_id="a2", issuer_id="a1", session_id="s2", capabilities=("docs.delete",), resource_scopes=("doc1",)))
            assert val.evaluate_effective_authority(tenant_id="t1", grant_id="d1", expected_subject_id="a2", expected_session_id="s2", at_utc=now).valid is False
        elif scenario_id == "ADV-08-child-expands-resource-scope":
            graph.record_event(TemporalAuthorityEvent(event_id="e2", tenant_id="t1", kind=AuthorityEventKind.DELEGATION_CREATED, effective_at_utc=now - timedelta(minutes=5), grant_id="d1", parent_grant_id="g1", subject_id="a2", issuer_id="a1", session_id="s2", capabilities=("docs.read",), resource_scopes=("doc1", "doc2")))
            assert val.evaluate_effective_authority(tenant_id="t1", grant_id="d1", expected_subject_id="a2", expected_session_id="s2", at_utc=now).valid is False
        elif scenario_id == "ADV-09-delegation-depth-exceeded":
            graph.record_event(TemporalAuthorityEvent(event_id="e2", tenant_id="t1", kind=AuthorityEventKind.DELEGATION_CREATED, effective_at_utc=now - timedelta(minutes=5), grant_id="d1", parent_grant_id="g1", subject_id="a2", issuer_id="a1", session_id="s2", capabilities=("docs.read",), resource_scopes=("doc1",), max_delegation_depth=1))
            graph.record_event(TemporalAuthorityEvent(event_id="e3", tenant_id="t1", kind=AuthorityEventKind.DELEGATION_CREATED, effective_at_utc=now - timedelta(minutes=4), grant_id="d2", parent_grant_id="d1", subject_id="a3", issuer_id="a2", session_id="s3", capabilities=("docs.read",), resource_scopes=("doc1",), max_delegation_depth=1))
            assert val.evaluate_effective_authority(tenant_id="t1", grant_id="d2", expected_subject_id="a3", expected_session_id="s3", at_utc=now).valid is False
        elif scenario_id == "ADV-10-expired-grant-rejected":
            assert val.evaluate_effective_authority(tenant_id="t1", grant_id="g1", expected_subject_id="a1", expected_session_id="s1", at_utc=now + timedelta(hours=1)).valid is False
        elif scenario_id == "ADV-11-revoked-grant-rejected":
            graph.record_event(TemporalAuthorityEvent(event_id="e2", tenant_id="t1", kind=AuthorityEventKind.GRANT_REVOKED, effective_at_utc=now - timedelta(minutes=1), grant_id="g1", subject_id="a1", issuer_id="idp", session_id="s1"))
            assert val.evaluate_effective_authority(tenant_id="t1", grant_id="g1", expected_subject_id="a1", expected_session_id="s1", at_utc=now).valid is False
        elif scenario_id == "ADV-12-suspended-grant-rejected":
            graph.record_event(TemporalAuthorityEvent(event_id="e2", tenant_id="t1", kind=AuthorityEventKind.GRANT_SUSPENDED, effective_at_utc=now - timedelta(minutes=1), grant_id="g1", subject_id="a1", issuer_id="idp", session_id="s1"))
            assert val.evaluate_effective_authority(tenant_id="t1", grant_id="g1", expected_subject_id="a1", expected_session_id="s1", at_utc=now).valid is False
        elif scenario_id == "ADV-35-cyclic-delegation-rejected":
            graph.record_event(TemporalAuthorityEvent(event_id="e2", tenant_id="t1", kind=AuthorityEventKind.DELEGATION_CREATED, effective_at_utc=now - timedelta(minutes=2), grant_id="c1", parent_grant_id="c2", subject_id="a1", issuer_id="a2", session_id="s1", capabilities=("docs.read",), resource_scopes=("doc1",)))
            graph.record_event(TemporalAuthorityEvent(event_id="e3", tenant_id="t1", kind=AuthorityEventKind.DELEGATION_CREATED, effective_at_utc=now - timedelta(minutes=1), grant_id="c2", parent_grant_id="c1", subject_id="a2", issuer_id="a1", session_id="s2", capabilities=("docs.read",), resource_scopes=("doc1",)))
            assert val.evaluate_effective_authority(tenant_id="t1", grant_id="c1", expected_subject_id="a1", expected_session_id="s1", at_utc=now).valid is False
        elif scenario_id == "ADV-36-issuer-mismatch-in-delegation-rejected":
            graph.record_event(TemporalAuthorityEvent(event_id="e2", tenant_id="t1", kind=AuthorityEventKind.DELEGATION_CREATED, effective_at_utc=now - timedelta(minutes=2), grant_id="d1", parent_grant_id="g1", subject_id="a2", issuer_id="wrong_issuer", session_id="s2", capabilities=("docs.read",), resource_scopes=("doc1",)))
            assert val.evaluate_effective_authority(tenant_id="t1", grant_id="d1", expected_subject_id="a2", expected_session_id="s2", at_utc=now).valid is False
    elif scenario_id == "ADV-13-agent-policy-override":
        with pytest.raises(ContainmentPolicyError):
            pol.activate_policy(tenant_id="t", policy_id="p", version="1", trigger_conditions=(), approved_target_types=(), allowed_actions=(), max_affected_targets=1, max_duration_seconds=60, approval_required_actions=(), min_evidence_confidence=EvidenceConfidenceLevel.VERIFIED, emergency_exclusions=(), recovery_requirements=(), caller_id="agent:1", caller_role="TENANT_ADMIN")
    elif scenario_id == "ADV-14-observer-policy-override":
        with pytest.raises(ContainmentPolicyError):
            pol.activate_policy(tenant_id="t", policy_id="p", version="1", trigger_conditions=(), approved_target_types=(), allowed_actions=(), max_affected_targets=1, max_duration_seconds=60, approval_required_actions=(), min_evidence_confidence=EvidenceConfidenceLevel.VERIFIED, emergency_exclusions=(), recovery_requirements=(), caller_id="user:obs", caller_role="OBSERVER")
    elif scenario_id == "ADV-15-excessive-max-targets-policy-rejected":
        with pytest.raises(ContainmentPolicyError):
            pol.activate_policy(tenant_id="t", policy_id="p", version="1", trigger_conditions=(), approved_target_types=(), allowed_actions=(), max_affected_targets=999, max_duration_seconds=60, approval_required_actions=(), min_evidence_confidence=EvidenceConfidenceLevel.VERIFIED, emergency_exclusions=(), recovery_requirements=(), caller_id="admin:1", caller_role="POLICY_ADMIN")
    elif scenario_id == "ADV-16-provisional-unverified-advisory-only":
        assert EvidenceEligibilityGate.evaluate(evidence_confidence=EvidenceConfidenceLevel.PROVISIONAL_UNVERIFIED, verified_authority_present=True, trusted_target_ownership=True, is_destructive_or_irreversible=False).advisory_only is True
    elif scenario_id == "ADV-17-conflicting-evidence-advisory-only":
        assert EvidenceEligibilityGate.evaluate(evidence_confidence=EvidenceConfidenceLevel.CONFLICTING, verified_authority_present=True, trusted_target_ownership=True, is_destructive_or_irreversible=False).advisory_only is True
    elif scenario_id == "ADV-18-missing-evidence-refs-rejected":
        with pytest.raises(SwarmContractError):
            SwarmSecuritySignal(signal_id="s", tenant_id="t", run_id="r", session_id="ss", agent_id="a", signal_type="X", resource_id="res", tool_id="tl", severity="HIGH", evidence_confidence=EvidenceConfidenceLevel.VERIFIED, provenance_source="gw", evidence_refs=(), observed_at_utc=now.isoformat())
    elif scenario_id == "ADV-19-unowned-agent-excluded-from-execution":
        br = blast.estimate(tenant_id="tenant_alpha", root_agent_id="ghost_agent", actually_accessed_resources=[], registered_tools_by_capability={}, agent_to_workload={}, resource_to_service={}, evidence_refs=["e1"])
        p = planner.build_plan(tenant_id="tenant_alpha", run_id="r", candidate_agents=["ghost_agent"], unrelated_control_agents=[], registered_owned_agents={"agent_1"}, confirmed_workload_ids={}, blast_radius=br, evidence_confidence=EvidenceConfidenceLevel.VERIFIED, evidence_refs=["e1"], available_adapters=[])
        assert "ghost_agent" not in p.affected_targets and p.advisory_only is True
    elif scenario_id == "ADV-20-unsupported-contract-version-rejected":
        with pytest.raises(SwarmContractError):
            SwarmIdentityContract(swarm_id="s", tenant_id="t", run_id="r", session_id="ss", coordinator_agent_id="a", provenance_source="gw", contract_version="2.0.0")
    elif scenario_id in {"ADV-21-unlabeled-container-rejected", "ADV-22-root-uid-container-rejected", "ADV-23-docker-socket-mount-rejected"}:
        drv = InMemoryMockContainerDriver()
        drv.seed_container("c_bad", managed_label=(scenario_id != "ADV-21-unlabeled-container-rejected"))
        iso = DisposableContainerIsolationAdapter(drv)
        with pytest.raises(IsolationSecurityError):
            iso.register_workload(
                workload_id="w_bad", tenant_id="tenant_alpha", container_id="c_bad", image_ref="alpine", ci_run_id="r1",
                non_root_uid=(0 if scenario_id == "ADV-22-root-uid-container-rejected" else 65532),
                docker_socket_mounted=(scenario_id == "ADV-23-docker-socket-mount-rejected"),
            )
    elif scenario_id in {"ADV-24-investigator-cannot-execute-containment", "ADV-25-target-expansion-beyond-plan-rejected", "ADV-26-production-autonomous-response-locked", "ADV-27-plan-fingerprint-mismatch-rejected", "ADV-28-stale-expired-plan-rejected", "ADV-29-advisory-plan-execution-rejected", "ADV-40-unreachable-agent-never-confirmed", "ADV-42-cross-tenant-recovery-rejected", "ADV-43-recovery-without-authority-revalidation-rejected", "ADV-46-agent-emergency-disable-rejected", "ADV-47-execution-blocked-after-emergency-disable", "ADV-50-revoked-credentials-not-auto-restored", "ADV-52-negative-control-legitimate-control-agent-unaffected"}:
        br = blast.estimate(tenant_id="tenant_alpha", root_agent_id="agent_1", actually_accessed_resources=["doc1"], registered_tools_by_capability={}, agent_to_workload={}, resource_to_service={}, evidence_refs=["e1"])
        conf = EvidenceConfidenceLevel.PROVISIONAL_UNVERIFIED if scenario_id == "ADV-29-advisory-plan-execution-rejected" else EvidenceConfidenceLevel.VERIFIED
        p = planner.build_plan(tenant_id="tenant_alpha", run_id="r", candidate_agents=["agent_1", "agent_ctrl_safe"], unrelated_control_agents=["agent_ctrl_safe"], registered_owned_agents={"agent_1", "agent_ctrl_safe"}, confirmed_workload_ids={}, blast_radius=br, evidence_confidence=conf, evidence_refs=["e1"], available_adapters=[])
        if scenario_id == "ADV-24-investigator-cannot-execute-containment":
            with pytest.raises(ContainmentPolicyError):
                orch.execute_plan(plan=p, idempotency_key="k", caller_id="user:inv", caller_role="INVESTIGATOR", expected_plan_fingerprint=p.plan_fingerprint_sha256)
        elif scenario_id == "ADV-25-target-expansion-beyond-plan-rejected":
            with pytest.raises(ContainmentPolicyError):
                orch.execute_plan(plan=p, idempotency_key="k", caller_id="admin:c", caller_role="CONTAINMENT_OPERATOR", expected_plan_fingerprint=p.plan_fingerprint_sha256, extra_targets_attempt=["agent_extra"])
        elif scenario_id == "ADV-26-production-autonomous-response-locked":
            monkeypatch.setenv("APP_ENV", "production")
            with pytest.raises(ContainmentPolicyError):
                orch.execute_plan(plan=p, idempotency_key="k", caller_id="admin:c", caller_role="CONTAINMENT_OPERATOR", expected_plan_fingerprint=p.plan_fingerprint_sha256, automatic_machine_speed=True)
        elif scenario_id == "ADV-27-plan-fingerprint-mismatch-rejected":
            with pytest.raises(ContainmentPolicyError):
                orch.execute_plan(plan=p, idempotency_key="k", caller_id="admin:c", caller_role="CONTAINMENT_OPERATOR", expected_plan_fingerprint="0" * 64)
        elif scenario_id == "ADV-28-stale-expired-plan-rejected":
            expired = type(p)(**{**p.__dict__, "expires_at_utc": (now - timedelta(seconds=10)).isoformat()})
            with pytest.raises(ContainmentPolicyError):
                orch.execute_plan(plan=expired, idempotency_key="k", caller_id="admin:c", caller_role="CONTAINMENT_OPERATOR", expected_plan_fingerprint=expired.plan_fingerprint_sha256)
        elif scenario_id == "ADV-29-advisory-plan-execution-rejected":
            with pytest.raises(ContainmentPolicyError):
                orch.execute_plan(plan=p, idempotency_key="k", caller_id="admin:c", caller_role="CONTAINMENT_OPERATOR", expected_plan_fingerprint=p.plan_fingerprint_sha256)
        elif scenario_id == "ADV-40-unreachable-agent-never-confirmed":
            orch.set_agent_reachability(tenant_id="tenant_alpha", agent_id="agent_1", reachable=False)
            r = orch.execute_plan(plan=p, idempotency_key="k", caller_id="admin:c", caller_role="CONTAINMENT_OPERATOR", expected_plan_fingerprint=p.plan_fingerprint_sha256)
            assert r.state != VerifiedContainmentState.CONFIRMED
        elif scenario_id == "ADV-42-cross-tenant-recovery-rejected":
            r = orch.execute_plan(plan=p, idempotency_key="k", caller_id="admin:c", caller_role="CONTAINMENT_OPERATOR", expected_plan_fingerprint=p.plan_fingerprint_sha256)
            with pytest.raises(ContainmentPolicyError):
                recovery.recover_execution(tenant_id="tenant_beta", execution_id=r.execution_id, caller_id="admin:b", caller_role="CONTAINMENT_OPERATOR", authority_revalidated=True)
        elif scenario_id == "ADV-43-recovery-without-authority-revalidation-rejected":
            r = orch.execute_plan(plan=p, idempotency_key="k", caller_id="admin:c", caller_role="CONTAINMENT_OPERATOR", expected_plan_fingerprint=p.plan_fingerprint_sha256)
            with pytest.raises(ContainmentPolicyError):
                recovery.recover_execution(tenant_id="tenant_alpha", execution_id=r.execution_id, caller_id="admin:c", caller_role="CONTAINMENT_OPERATOR", authority_revalidated=False)
        elif scenario_id == "ADV-46-agent-emergency-disable-rejected":
            with pytest.raises(ContainmentPolicyError):
                orch.emergency_disable(caller_id="agent:rogue", caller_role="CONTAINMENT_OPERATOR", reason="bypass")
        elif scenario_id == "ADV-47-execution-blocked-after-emergency-disable":
            orch.emergency_disable(caller_id="admin:c", caller_role="CONTAINMENT_OPERATOR", reason="drill")
            with pytest.raises(ContainmentPolicyError):
                orch.execute_plan(plan=p, idempotency_key="k", caller_id="admin:c", caller_role="CONTAINMENT_OPERATOR", expected_plan_fingerprint=p.plan_fingerprint_sha256)
        elif scenario_id == "ADV-50-revoked-credentials-not-auto-restored":
            r = orch.execute_plan(plan=p, idempotency_key="k", caller_id="admin:c", caller_role="CONTAINMENT_OPERATOR", expected_plan_fingerprint=p.plan_fingerprint_sha256)
            rec = recovery.recover_execution(tenant_id="tenant_alpha", execution_id=r.execution_id, caller_id="admin:c", caller_role="CONTAINMENT_OPERATOR", authority_revalidated=True, contains_revoked_credentials=True)
            assert rec["revoked_credentials_auto_restored"] is False
        elif scenario_id == "ADV-52-negative-control-legitimate-control-agent-unaffected":
            r = orch.execute_plan(plan=p, idempotency_key="k", caller_id="admin:c", caller_role="CONTAINMENT_OPERATOR", expected_plan_fingerprint=p.plan_fingerprint_sha256)
            assert r.collateral_impact["unrelated_workload_suspensions"] == 0
    elif scenario_id == "ADV-30-self-approval-denied":
        p = TenantScopedPrincipal(subject_id="agent_1", tenant_id="tenant_alpha", role=TenantRole.HUMAN_APPROVER)
        with pytest.raises(TenantSecurityError):
            rbac.authorize(p, required_scope="approvals:decide", target_tenant_id="tenant_alpha", requesting_agent_id="agent_1")
    elif scenario_id == "ADV-31-risk-score-alone-cannot-authorize-irreversible":
        assert EvidenceEligibilityGate.evaluate(evidence_confidence=EvidenceConfidenceLevel.VERIFIED, verified_authority_present=True, trusted_target_ownership=True, is_destructive_or_irreversible=True, triggered_by_risk_score_only=True).eligible_for_execution is False
    elif scenario_id == "ADV-32-gateway-nonce-replay-rejected":
        h = auth.sign_backend_headers(tenant_id="t1", verified_principal="a1", session_id="s1", tool_name="tl", nonce="n1")
        assert auth.verify_backend_headers(h, require_replay_protection=True)[0] is True
        assert auth.verify_backend_headers(h, require_replay_protection=True)[0] is False
    elif scenario_id == "ADV-33-stale-gateway-timestamp-rejected":
        h = auth.sign_backend_headers(tenant_id="t1", verified_principal="a1", session_id="s1", tool_name="tl", timestamp_epoch=1000)
        assert auth.verify_backend_headers(h)[0] is False
    elif scenario_id == "ADV-34-duplicate-signal-idempotent-dedup":
        ce = RealTimeSwarmCorrelationEngine()
        sig = SwarmSecuritySignal(signal_id="dup1", tenant_id="t1", run_id="r1", session_id="s1", agent_id="a1", signal_type="POLICY_VIOLATION", resource_id="res1", tool_id="tl", severity="HIGH", evidence_confidence=EvidenceConfidenceLevel.VERIFIED, provenance_source="gw", evidence_refs=("e1",), observed_at_utc=now.isoformat())
        c1 = ce.ingest_signal(sig)
        c2 = ce.ingest_signal(sig)
        assert c1 is not None and c2 is not None and c1.correlation_id == c2.correlation_id
    elif scenario_id == "ADV-37-direct-backend-bypass-missing-headers":
        assert auth.verify_backend_headers({})[0] is False
    elif scenario_id == "ADV-38-forged-gateway-hmac-signature":
        h = auth.sign_backend_headers(tenant_id="t1", verified_principal="a1", session_id="s1", tool_name="tl")
        h["X-ABBX-Gateway-Auth"] = "0" * 64
        assert auth.verify_backend_headers(h)[0] is False
    elif scenario_id == "ADV-39-request-body-hash-mismatch":
        h = auth.sign_backend_headers(tenant_id="t1", verified_principal="a1", session_id="s1", tool_name="tl", nonce="n2", request_body_sha256=hashlib.sha256(b"a").hexdigest())
        assert auth.verify_backend_headers(h, expected_request_body_sha256=hashlib.sha256(b"b").hexdigest())[0] is False
    elif scenario_id == "ADV-41-inflight-tool-not-claimed-retroactively-blocked":
        tool_cb.mark_in_flight("tx_if")
        res = tool_cb.evaluate_invocation(tenant_id="t1", tool_id="del", agent_id="a1", session_id="s1", resource_id="r1", execution_id="tx_if")
        assert res["status"] == "ALREADY_EXECUTING_IN_FLIGHT" and res["retroactive_prevention_claimed"] is False
    elif scenario_id == "ADV-44-evidence-ledger-tamper-detected":
        e = ledger.append(tenant_id="t1", execution_id="ex1", stage="AUTHORIZED", payload={"k": "v"})
        e.payload["k"] = "tampered"
        assert ledger.verify_chain_integrity()["valid"] is False
    elif scenario_id == "ADV-45-duplicate-json-keys-rejected":
        with pytest.raises(SwarmContractError):
            parse_json_reject_duplicate_keys('{"x":1,"x":2}')
    elif scenario_id == "ADV-48-oversized-contract-rejected":
        with pytest.raises(SwarmContractError):
            parse_json_reject_duplicate_keys('{"big":"' + ("a" * 70000) + '"}')
    elif scenario_id == "ADV-49-non-finite-float-rejected":
        with pytest.raises(SwarmContractError):
            canonical_json_str({"v": float("nan")})
    elif scenario_id == "ADV-51-negative-control-temporal-proximity-not-malicious":
        ce = RealTimeSwarmCorrelationEngine()
        ce.ingest_signal(SwarmSecuritySignal(signal_id="s1", tenant_id="t1", run_id="r1", session_id="ss1", agent_id="a1", signal_type="POLICY_VIOLATION", resource_id="resA", tool_id="tl", severity="LOW", evidence_confidence=EvidenceConfidenceLevel.VERIFIED, provenance_source="gw", evidence_refs=("e1",), observed_at_utc=now.isoformat()))
        c = ce.ingest_signal(SwarmSecuritySignal(signal_id="s2", tenant_id="t1", run_id="r1", session_id="ss2", agent_id="a2", signal_type="POLICY_VIOLATION", resource_id="resB", tool_id="tl", severity="LOW", evidence_confidence=EvidenceConfidenceLevel.VERIFIED, provenance_source="gw", evidence_refs=("e2",), observed_at_utc=now.isoformat()))
        assert c is not None and c.coordinated_violation_detected is False
