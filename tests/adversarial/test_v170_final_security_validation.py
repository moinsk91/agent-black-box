# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""ABBX AI v1.7.0 Final Security Validation, Remediation & Trust-Boundary Regression Suite
(Batches 2, 4–13, 16–17, 21, 23–25).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import time
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
GW_SRC = REPO_ROOT / "services" / "mcp-security-gateway" / "src"
SDK_PY_SRC = REPO_ROOT / "sdks" / "python" / "src"
for _p in (REPO_ROOT, GW_SRC, SDK_PY_SRC):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from apps.api.app.defense_api import admin_defense_router
from apps.api.app.dependencies import (
    get_defense_coordinator,
    get_runtime_swarm_defense_registry,
)
from apps.api.app.main import app
from mcp_security_gateway import (
    CallableToolMcpBackend,
    GenericMcpSecurityGateway,
    McpCallerSecurityContext,
    UpstreamMcpTimeoutOrCrashError,
)
from packages.cloudflare_access import (
    CloudflareAccessError,
    RsaJwkPublicKey,
    _b64url_decode_strict,
    _strict_json_loads,
    get_active_rs256_crypto_backend,
    verify_rs256_jwk_signature,
)
from packages.runtime_defense import (
    AdminPrincipal,
    AgentMembershipContract,
    AuthorityEventKind,
    BrowserApprovalCsrfGuard,
    ContainmentPolicyError,
    DurableReplayProtector,
    DurableSwarmContainmentStore,
    EvidenceConfidenceLevel,
    ExecutionJournalManager,
    ExecutionState,
    HardenedTransactionalOutboxWorker,
    InMemoryRuntimeDefenseStore,
    MockJwksEndpoint,
    OperatingMode,
    ProductionEnforcementBlockedError,
    ProductionEnforcementLockGuard,
    ProductionHardeningError,
    RuntimeDefenseCoordinator,
    RuntimeSwarmDefenseRegistry,
    SecretKeyRotationManager,
    SensitiveToolTier,
    ShadowModeNoninterferenceGuard,
    SignedEvidenceCheckpointLedger,
    SwarmIdentityContract,
    SwarmSecuritySignal,
    SyntheticSignedAgentIdentityProvider,
    TemporalAuthorityEvent,
    TrustedAuthorityGrant,
    TrustedMcpToolRegistry,
    VerifiedContainmentState,
    build_canonical_phase1_to_4_matrix,
    evaluate_held_out_shadow_dataset,
    get_or_create_synthetic_rsa2048_keypair,
    validate_enterprise_identity_adapter_contracts,
)
from packages.runtime_security import is_production


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _build_gateway(
    *,
    mode: OperatingMode = OperatingMode.OBSERVE,
    enable_synth: bool = False,
    strict_proto: bool = False,
    durable_swarm: Any | None = None,
    tenant_id: str = "tenant_alpha",
    gateway_id: str = "gw_v170_1",
) -> tuple[GenericMcpSecurityGateway, CallableToolMcpBackend, RuntimeDefenseCoordinator, McpCallerSecurityContext]:
    store = InMemoryRuntimeDefenseStore()
    coord = RuntimeDefenseCoordinator(
        store,
        mode=mode,
        enable_synthetic_active_enforcement=enable_synth,
        allowed_transport_callers=frozenset({"mcp-v170"}),
        auto_bootstrap=True,
    )
    admin = AdminPrincipal(principal_id="sec-admin", role="policy_admin")
    coord.register_authority_grant(
        TrustedAuthorityGrant(
            grant_id="grant_v170_ok",
            issuer_id="abbx-control-plane",
            subject_identity_id="svc_agent_v170",
            agent_definition_id="finance_agent",
            capabilities=("invoice.read", "invoice.delete"),
            allowed_tools=("accounting.get_invoice", "accounting.delete_invoice"),
            allowed_operations=("read", "delete"),
            resource_scopes=("invoice",),
            issued_at_utc=_now() - timedelta(minutes=5),
            expires_at_utc=_now() + timedelta(hours=1),
        ),
        admin=admin,
    )
    jwks = MockJwksEndpoint("https://idp.synthetic.abbx.local", initial_kid="k170")
    idp = SyntheticSignedAgentIdentityProvider(jwks_sources={jwks.issuer: jwks.fetch_jwks})
    ep = int(time.time())
    tok = jwks.active_key.sign_rs256_jwt(
        {
            "iss": jwks.issuer,
            "aud": "abbx-mcp-runtime-gateway",
            "sub": "agent_v170",
            "jti": f"jti_{gateway_id}_{ep}",
            "principal_type": "session_bound",
            "agent_definition_id": "finance_agent",
            "service_identity_id": "svc_agent_v170",
            "session_id": "sess_v170",
            "runtime_id": "rt_v170",
            "transport_identity": "mcp-v170",
            "mcp_server_id": "mcp_v170",
            "nbf": ep - 5,
            "exp": ep + 600,
        }
    )
    reg = TrustedMcpToolRegistry()
    reg.register_server(
        server_id="mcp_v170",
        display_name="Disposable MCP Fixture",
        transport="both",
        protocol_version="2025-03-26",
        endpoint_or_command="http://127.0.0.1:18500",
        admin=admin,
    )
    schema = {"type": "object", "required": ["doc_id"], "properties": {"doc_id": {"type": "string"}}}
    reg.register_tool(
        server_id="mcp_v170",
        tool_id="accounting.get_invoice",
        input_schema=schema,
        operation="read",
        resource_scope="invoice",
        classification=SensitiveToolTier.READ_ONLY,
        required_capabilities=("invoice.read",),
        policy_id="abbx-default-shadow-policy",
        admin=admin,
    )
    reg.register_tool(
        server_id="mcp_v170",
        tool_id="accounting.delete_invoice",
        input_schema=schema,
        operation="delete",
        resource_scope="invoice",
        classification=SensitiveToolTier.DESTRUCTIVE_CRITICAL,
        required_capabilities=("invoice.delete",),
        policy_id="abbx-default-shadow-policy",
        admin=admin,
    )
    backend = CallableToolMcpBackend("mcp_v170")
    backend.add_tool(
        name="accounting.get_invoice",
        description="Read invoice",
        input_schema=schema,
        handler=lambda args, _meta: {"doc_id": args["doc_id"], "status": "OPEN"},
    )
    backend.add_tool(
        name="accounting.delete_invoice",
        description="Delete invoice",
        input_schema=schema,
        handler=lambda args, _meta: {"deleted": args["doc_id"]},
    )
    gw = GenericMcpSecurityGateway(
        upstream=backend,
        coordinator=coord,
        tool_registry=reg,
        journal=ExecutionJournalManager(),
        identity_provider=idp,
        durable_swarm_store=durable_swarm,
        strict_protocol_version=strict_proto,
        tenant_id=tenant_id,
        gateway_id=gateway_id,
    )
    caller = McpCallerSecurityContext(
        authenticated_transport_identity="mcp-v170",
        service_identity_id="svc_agent_v170",
        runtime_credential_jwt=tok,
        agent_instance_id="agent_v170",
        agent_definition_id="finance_agent",
        grant_id="grant_v170_ok",
        run_id="run_v170",
        session_id="sess_v170",
        runtime_id="rt_v170",
    )
    return gw, backend, coord, caller


def _build_verified_swarm_plan(reg: RuntimeSwarmDefenseRegistry, *, tenant_id: str = "tenant_alpha"):
    reg.policy_engine.activate_policy(
        tenant_id=tenant_id,
        policy_id="pol_v170_p4",
        version="1.0",
        trigger_conditions=("verified_convergence",),
        approved_target_types=("agent", "tool"),
        allowed_actions=("RESTRICT_AGENT", "FREEZE_DELEGATION", "BLOCK_TOOL"),
        max_affected_targets=4,
        max_duration_seconds=600,
        approval_required_actions=("REVOKE_IDENTITY",),
        min_evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
        emergency_exclusions=("agent_emergency_responder",),
        recovery_requirements=("authorized_operator_review",),
        caller_id="human:policy_admin",
        caller_role="POLICY_ADMIN",
    )
    for aid in ("agent_a1", "agent_a2", "agent_emergency_responder", "agent_control_legit"):
        reg.agent_restrictor.register_owned_agent(tenant_id=tenant_id, agent_id=aid)
    est = reg.blast_estimator.estimate(
        tenant_id=tenant_id,
        root_agent_id="agent_a1",
        actually_accessed_resources=["invoice_7281"],
        registered_tools_by_capability={"invoice.delete": ["accounting.delete_invoice"]},
        agent_to_workload={"agent_a1": "wl_a1", "agent_a2": "wl_a2"},
        resource_to_service={"invoice_7281": "accounting-mcp"},
        evidence_refs=["ev_1"],
        at_utc=_now(),
    )
    return reg.planner.build_plan(
        tenant_id=tenant_id,
        run_id="run_v170_p4",
        candidate_agents=["agent_a1", "agent_a2", "agent_emergency_responder", "agent_control_legit"],
        unrelated_control_agents=["agent_control_legit"],
        registered_owned_agents={"agent_a1", "agent_a2", "agent_emergency_responder", "agent_control_legit"},
        confirmed_workload_ids={"agent_a1": "wl_a1", "agent_a2": "wl_a2"},
        blast_radius=est,
        evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
        evidence_refs=["ev_1", "ev_2"],
        available_adapters=["agent_restrictor", "delegation_cb", "tool_cb"],
    )


# ---------------------------------------------------------------------------
# Batch 2: Canonical Phase 1–4 Capability Matrix Integrity
# ---------------------------------------------------------------------------

def test_batch2_canonical_phase1_to_4_matrix_honesty() -> None:
    matrix = build_canonical_phase1_to_4_matrix()
    p4 = matrix["phases"]["phase_4_machine_speed_containment"]
    assert len(p4) == 6
    for row in p4:
        assert row["designed"] is True
        assert row["implemented"] is True
        assert row["integrated"] is True
        assert row["externally_validated"] is False
        assert row["production_validated"] is False


# ---------------------------------------------------------------------------
# Batch 4 & Batch 6: Multi-Signal Production Enforcement Separation (F-04)
# ---------------------------------------------------------------------------

def test_f04_multi_signal_production_lock_across_all_entry_points(monkeypatch: pytest.MonkeyPatch) -> None:
    for env_key, env_val in (
        ("APP_ENV", "production"),
        ("ABB_DEPLOYMENT_PROFILE", "production"),
        ("ABB_DEPLOYMENT_PROFILE", "hosted-prod"),
        ("ABB_PRODUCTION_LOCK_SEAL", "enforced"),
    ):
        monkeypatch.delenv("APP_ENV", raising=False)
        monkeypatch.delenv("ABB_DEPLOYMENT_PROFILE", raising=False)
        monkeypatch.delenv("ABB_PRODUCTION_LOCK_SEAL", raising=False)
        monkeypatch.setenv(env_key, env_val)

        assert is_production() is True
        assert ProductionEnforcementLockGuard.is_production_profile() is True

        # Coordinator cannot enter ENFORCE or APPROVAL in any production profile
        with pytest.raises(ProductionEnforcementBlockedError):
            RuntimeDefenseCoordinator(
                InMemoryRuntimeDefenseStore(),
                mode=OperatingMode.ENFORCE,
                enable_synthetic_active_enforcement=True,
            )

        # Startup validation rejects both ABB_RUNTIME_DEFENSE_DEFAULT_MODE=enforce and test-admin flags
        with pytest.raises(ProductionHardeningError) as exc1:
            ProductionEnforcementLockGuard.validate_startup_posture(
                {env_key: env_val, "ABB_RUNTIME_DEFENSE_DEFAULT_MODE": "enforce"}
            )
        assert exc1.value.code == "production_startup_non_observe_rejected"

        with pytest.raises(ProductionHardeningError) as exc2:
            ProductionEnforcementLockGuard.validate_startup_posture(
                {env_key: env_val, "ABB_ENABLE_TEST_DEFENSE_ADMIN": "true"}
            )
        assert exc2.value.code == "production_startup_test_admin_routes_rejected"

        # Synthetic issuer rejected in production
        with pytest.raises(ProductionHardeningError) as exc3:
            ProductionEnforcementLockGuard.assert_issuer_permitted("https://idp.synthetic.abbx.local")
        assert exc3.value.code == "synthetic_credential_rejected_in_production"

        # DistributedSwarmOrchestrator blocks BOTH manual and automatic execution in production
        reg = RuntimeSwarmDefenseRegistry()
        plan = _build_verified_swarm_plan(reg)
        with pytest.raises(ContainmentPolicyError) as exc4:
            reg.orchestrator.execute_plan(
                plan=plan,
                idempotency_key="idem_prod_manual",
                caller_id="human:secops",
                caller_role="CONTAINMENT_OPERATOR",
                expected_plan_fingerprint=plan.plan_fingerprint_sha256,
                automatic_machine_speed=False,
            )
        assert exc4.value.code == "production_autonomous_containment_locked"

        # Test-admin API route unconditionally returns 403 even if ABB_ENABLE_TEST_DEFENSE_ADMIN=true
        monkeypatch.setenv("ABB_ENABLE_TEST_DEFENSE_ADMIN", "true")
        isolated_admin_app = FastAPI()
        isolated_admin_app.include_router(admin_defense_router)
        isolated_admin_app.dependency_overrides[get_defense_coordinator] = (
            lambda: RuntimeDefenseCoordinator(InMemoryRuntimeDefenseStore(), mode=OperatingMode.OBSERVE)
        )
        client = TestClient(isolated_admin_app)
        resp = client.post(
            "/admin/defense/v1/approvals/apr_1/decide",
            json={"verdict": "APPROVED", "reason": "test"},
            headers={"X-ABBX-Defense-Admin-Token": "local-test-admin-material-token-123456"},
        )
        assert resp.status_code == 403
        monkeypatch.delenv("ABB_ENABLE_TEST_DEFENSE_ADMIN", raising=False)


# ---------------------------------------------------------------------------
# Batch 4, 5 & 25: Duplicate Route Elimination & Live Swarm Operator API (F-01, F-02)
# ---------------------------------------------------------------------------

def test_f01_and_f02_no_duplicate_operator_routes_and_live_swarm_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("ABB_TENANT_ID", "tenant_alpha")
    monkeypatch.setenv("ABB_DEFENSE_STORE_BACKEND", "memory")

    # Verify zero duplicate (method, path) routes on FastAPI app
    seen_routes: set[tuple[str, str]] = set()
    duplicates: list[tuple[str, str]] = []
    for route in app.routes:
        methods = getattr(route, "methods", None) or set()
        path = getattr(route, "path", "")
        for m in methods:
            if m in {"HEAD", "OPTIONS"}:
                continue
            key = (m, path)
            if key in seen_routes:
                duplicates.append(key)
            seen_routes.add(key)
    assert duplicates == [], f"Duplicate FastAPI routes detected: {duplicates}"

    live_reg = RuntimeSwarmDefenseRegistry()
    live_reg.register_swarm(
        SwarmIdentityContract(
            swarm_id="swarm_finance_01",
            tenant_id="tenant_alpha",
            run_id="run_sw_01",
            session_id="sess_sw_01",
            coordinator_agent_id="agent_coord",
            provenance_source="gateway_telemetry",
        )
    )
    live_reg.register_member(
        AgentMembershipContract(
            swarm_id="swarm_finance_01",
            agent_id="agent_worker_01",
            tenant_id="tenant_alpha",
            run_id="run_sw_01",
            session_id="sess_sw_01",
            registered_workload_id="wl_01",
            role_label="worker",
            verified_ownership=True,
            provenance_source="gateway_telemetry",
        )
    )
    live_reg.record_authority_event(
        TemporalAuthorityEvent(
            event_id="tae_01",
            tenant_id="tenant_alpha",
            kind=AuthorityEventKind.GRANT_ISSUED,
            effective_at_utc=_now() - timedelta(minutes=2),
            grant_id="g_alpha_1",
            subject_id="agent_worker_01",
            issuer_id="abbx-control-plane",
            session_id="sess_sw_01",
            capabilities=("invoice.read", "invoice.export"),
            resource_scopes=("invoice_alpha",),
            max_delegation_depth=1,
            expires_at_utc=_now() + timedelta(hours=1),
        )
    )
    live_reg.correlation_engine.register_agent(tenant_id="tenant_alpha", agent_id="agent_worker_01")
    live_reg.ingest_signal(
        SwarmSecuritySignal(
            signal_id="sig_alpha_1",
            tenant_id="tenant_alpha",
            run_id="run_sw_01",
            session_id="sess_sw_01",
            agent_id="agent_worker_01",
            signal_type="target_convergence",
            resource_id="invoice_alpha",
            tool_id="accounting.get_invoice",
            severity="HIGH",
            evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
            provenance_source="detection_engine",
            evidence_refs=("ev_alpha_1",),
            observed_at_utc=_now().isoformat(),
        )
    )
    live_reg.checkpoint_ledger.append_event(
        tenant_id="tenant_alpha",
        category="swarm.signal",
        payload={"event_id": "ev_alpha_1"},
    )
    live_reg.checkpoint_ledger.create_signed_checkpoint(tenant_id="tenant_alpha")

    coord = RuntimeDefenseCoordinator(InMemoryRuntimeDefenseStore(), mode=OperatingMode.OBSERVE)
    app.dependency_overrides[get_runtime_swarm_defense_registry] = lambda: live_reg
    app.dependency_overrides[get_defense_coordinator] = lambda: coord
    try:
        client = TestClient(app)
        hdrs = {"X-ABBX-Operator-Token": "operator_dev_readonly"}

        # Merged /defense/identity-providers returns both enterprise items and synthetic/OIDC summaries
        idp_resp = client.get("/operator/v1/defense/identity-providers", headers=hdrs)
        assert idp_resp.status_code == 200
        idp_body = idp_resp.json()
        assert idp_body["count"] == 3
        assert idp_body["posture_label"] == "MOCK_PROVIDER_ACKNOWLEDGMENT_EXTERNALLY_UNVALIDATED"
        assert "agent_identity_provider" in idp_body
        assert "oidc_human_approval_authentication" in idp_body

        # Live swarm inventory & effective authority & blast radius & checkpoints
        inv = client.get("/operator/v1/defense/swarm/inventory", headers=hdrs).json()
        assert len(inv["swarms"]) == 1
        assert inv["swarms"][0]["swarm_id"] == "swarm_finance_01"
        assert inv["posture_classification"] == "OBSERVED"

        eff = client.get(
            "/operator/v1/defense/swarm/effective-authority?agent_id=agent_worker_01",
            headers=hdrs,
        ).json()
        assert "invoice.read" in eff["effective_capabilities"]

        blast = client.get(
            "/operator/v1/defense/swarm/blast-radius?root_agent_id=agent_worker_01",
            headers=hdrs,
        ).json()
        assert "invoice_alpha" in blast["reachable_resources"]
        assert blast["actually_accessed_resources"] == []

        sigs = client.get("/operator/v1/defense/swarm/signals", headers=hdrs).json()
        assert sigs["count"] == 1

        ev_int = client.get("/operator/v1/defense/ops/evidence-integrity", headers=hdrs).json()
        assert ev_int["checkpoint_verification"]["valid"] is True
        assert ev_int["legal_chain_of_custody_claimed"] is False
    finally:
        app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# Batch 7: Tenant Isolation & Legacy Neo4j Shared-DB Rejection (F-03)
# ---------------------------------------------------------------------------

def test_f03_tenant_topology_isolation_and_cross_tenant_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("ABB_TENANT_ID", "tenant_alpha")
    hdrs = {"X-ABBX-Operator-Token": "operator_dev_readonly"}
    client = TestClient(app)

    # 1. Cross-tenant query against an isolated single-tenant instance is rejected with HTTP 403
    cross = client.get("/operator/v1/defense/swarm/inventory?tenant_id=tenant_beta", headers=hdrs)
    assert cross.status_code == 403
    assert cross.json()["error"]["code"] == "cross_tenant_access_denied"

    cross_graph = client.get("/operator/v1/runs/run_1/causal-graph?tenant_id=tenant_beta", headers=hdrs)
    assert cross_graph.status_code == 403
    assert cross_graph.json()["error"]["code"] == "cross_tenant_access_denied"

    # 2. Unsupported shared-database multi-tenant topology fails closed with HTTP 503
    monkeypatch.setenv("ABB_DEPLOYMENT_TOPOLOGY", "shared_multi_tenant")
    shared_resp = client.get("/operator/v1/defense/swarm/inventory", headers=hdrs)
    assert shared_resp.status_code == 503
    assert shared_resp.json()["error"]["code"] == "unsupported_shared_multi_tenant_topology"

    shared_graph = client.get("/operator/v1/runs/run_1/causal-graph", headers=hdrs)
    assert shared_graph.status_code == 503
    assert shared_graph.json()["error"]["code"] == "unsupported_shared_multi_tenant_topology"
    monkeypatch.delenv("ABB_DEPLOYMENT_TOPOLOGY", raising=False)


# ---------------------------------------------------------------------------
# Batch 8: Multi-Gateway Authorization Consistency, Restriction & Linearization
# ---------------------------------------------------------------------------

def test_batch8_multi_gateway_revocation_and_durable_restriction_propagation(tmp_path: Path) -> None:
    shared_sqlite = str(tmp_path / "shared_swarm_v170.sqlite3")
    swarm_store_1 = DurableSwarmContainmentStore(sqlite_path=shared_sqlite)
    swarm_store_2 = DurableSwarmContainmentStore(sqlite_path=shared_sqlite)

    gw1, _, _, _ = _build_gateway(
        mode=OperatingMode.ENFORCE,
        enable_synth=True,
        durable_swarm=swarm_store_1,
        tenant_id="tenant_alpha",
        gateway_id="gw_1",
    )
    gw2, _, _, caller = _build_gateway(
        mode=OperatingMode.ENFORCE,
        enable_synth=True,
        durable_swarm=swarm_store_2,
        tenant_id="tenant_alpha",
        gateway_id="gw_2",
    )

    # Restriction written on gateway 1 immediately blocks execution on gateway 2 (surviving missed pub/sub)
    swarm_store_1.put_restriction(
        tenant_id="tenant_alpha",
        restriction_kind="TOOL_CIRCUIT_BREAKER",
        created_by="human:secops",
        caller_role="CONTAINMENT_OPERATOR",
        target_tool_id="accounting.get_invoice",
        ttl_seconds=300,
    )
    resp, _ = gw2.handle_jsonrpc_object(
        {
            "jsonrpc": "2.0",
            "id": "req_b8_1",
            "method": "tools/call",
            "params": {"name": "accounting.get_invoice", "arguments": {"doc_id": "invoice_1"}},
        },
        caller_context=caller,
    )
    assert resp is not None
    assert resp["result"]["isError"] is True
    assert "DURABLE" in str(resp["result"]["content"]).upper() or "BLOCK" in str(resp["result"]["content"]).upper()


# ---------------------------------------------------------------------------
# Batch 9: Cryptographic Verification, Duplicate-Key JWKS & Browser CSRF Guard
# ---------------------------------------------------------------------------

def test_batch9_rs256_crypto_duplicate_json_keys_and_browser_csrf(monkeypatch: pytest.MonkeyPatch) -> None:
    backend_name = get_active_rs256_crypto_backend()
    assert backend_name in {"cryptography_openssl", "rfc8017_stdlib_fallback"}

    kp = get_or_create_synthetic_rsa2048_keypair("v170-rs256-kid-1")
    jwk_pub = RsaJwkPublicKey.from_jwk_dict(kp.to_public_jwk())
    jwt_str = kp.sign_rs256_jwt({"sub": "human:approver1", "iss": "https://oidc.local"})
    h_b64, p_b64, s_b64 = jwt_str.split(".")
    sig_bytes = _b64url_decode_strict(s_b64, field_name="sig")
    assert verify_rs256_jwk_signature(jwk_pub, f"{h_b64}.{p_b64}".encode("ascii"), sig_bytes) is True
    assert verify_rs256_jwk_signature(jwk_pub, f"{h_b64}.{p_b64}x".encode("ascii"), sig_bytes) is False

    # Duplicate JSON keys rejected fail-closed with valid .message attribute
    with pytest.raises(CloudflareAccessError) as dup_exc:
        _strict_json_loads(b'{"kid":"k1","kid":"k2"}', field_name="header")
    assert dup_exc.value.code == "duplicate_json_key"
    assert "kid" in dup_exc.value.message

    # Browser CSRF protections reject cross-site Sec-Fetch-Site, untrusted Origin, and cookie-only auth
    with pytest.raises(ProductionHardeningError) as csrf1:
        BrowserApprovalCsrfGuard.verify_mutation_headers({"Sec-Fetch-Site": "cross-site"})
    assert csrf1.value.code == "csrf_cross_site_rejected"

    with pytest.raises(ProductionHardeningError) as csrf2:
        BrowserApprovalCsrfGuard.verify_mutation_headers({"Origin": "https://attacker.invalid"})
    assert csrf2.value.code == "csrf_untrusted_origin_rejected"

    with pytest.raises(ProductionHardeningError) as csrf3:
        BrowserApprovalCsrfGuard.verify_mutation_headers({"Cookie": "session=ambient_cookie"})
    assert csrf3.value.code == "csrf_ambient_cookie_auth_rejected"

    # End-to-end HTTP CSRF rejection on /admin/defense/v1/approvals/{id}/decide-oidc
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("ABB_ENABLE_TEST_DEFENSE_ADMIN", "true")
    client = TestClient(app)
    r_csrf = client.post(
        "/admin/defense/v1/approvals/apr_test/decide-oidc",
        json={
            "verdict": "APPROVED",
            "reason": "csrf check",
            "confirmed_action_fingerprint_sha256": "a" * 64,
            "explicit_confirmation": True,
        },
        headers={"Origin": "https://evil-csrf.invalid", "Authorization": "Bearer dummy"},
    )
    assert r_csrf.status_code == 403
    assert r_csrf.json()["detail"]["error"] == "csrf_untrusted_origin_rejected"
    monkeypatch.delenv("ABB_ENABLE_TEST_DEFENSE_ADMIN", raising=False)


# ---------------------------------------------------------------------------
# Batch 10 & Batch 11: Enterprise Adapter Contracts & Gateway Replay/Bypass
# ---------------------------------------------------------------------------

def test_batch10_and_11_enterprise_contracts_and_gateway_replay_boundary(tmp_path: Path) -> None:
    report = validate_enterprise_identity_adapter_contracts()
    assert report["externally_validated"] is False
    assert report["live_provider_accounts_accessed"] is False
    assert set(report["providers"].keys()) == {"microsoft_entra_id", "okta", "cloudflare_access"}

    km = SecretKeyRotationManager(
        active_key_id="gw-k1",
        active_secret="local-gateway-signing-material-v170",
    )
    rp_a = DurableReplayProtector(key_manager=km, sqlite_path=tmp_path / "replay.sqlite3")
    rp_b = DurableReplayProtector(key_manager=km, sqlite_path=tmp_path / "replay.sqlite3")

    body = b'{"tool":"accounting.delete_invoice","invoice_id":"invoice_1"}'
    signed_hdrs = rp_a.sign_request(
        gateway_id="gw_1",
        tenant_id="tenant_alpha",
        principal="svc_agent_1",
        session_id="sess_1",
        http_method="POST",
        destination="/internal/tools/call",
        body_bytes=body,
    )
    # First verification on backend succeeds
    ok1, _ = rp_a.verify_and_consume(
        signed_hdrs,
        expected_method="POST",
        expected_destination="/internal/tools/call",
        actual_body_bytes=body,
    )
    assert ok1 is True

    # Replay across second backend replica fails closed
    ok2, reason2 = rp_b.verify_and_consume(
        signed_hdrs,
        expected_method="POST",
        expected_destination="/internal/tools/call",
        actual_body_bytes=body,
    )
    assert ok2 is False
    assert "REPLAY" in reason2.upper() or "NONCE" in reason2.upper()

    # Tampered body with fresh headers fails closed
    fresh_hdrs = rp_a.sign_request(
        gateway_id="gw_1",
        tenant_id="tenant_alpha",
        principal="svc_agent_1",
        session_id="sess_1",
        http_method="POST",
        destination="/internal/tools/call",
        body_bytes=body,
    )
    ok3, _ = rp_a.verify_and_consume(
        fresh_hdrs,
        expected_method="POST",
        expected_destination="/internal/tools/call",
        actual_body_bytes=b'{"tool":"accounting.delete_invoice","invoice_id":"invoice_999"}',
    )
    assert ok3 is False


# ---------------------------------------------------------------------------
# Batch 12 & Batch 21: MCP Protocol Versions, Degraded OBSERVE & Held-Out SHADOW
# ---------------------------------------------------------------------------

def test_batch12_and_21_mcp_protocol_degraded_observe_and_heldout_shadow() -> None:
    gw_strict, _backend, coord, caller = _build_gateway(mode=OperatingMode.OBSERVE, strict_proto=True)

    # 1. Supported MCP versions succeed
    for ver in ("2025-03-26", "2024-11-05"):
        init_ok, sess_id = gw_strict.handle_jsonrpc_object(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": ver}},
            caller_context=caller,
        )
        assert init_ok is not None and init_ok["result"]["protocolVersion"] == ver
        assert sess_id is not None

    # 2. Unsupported MCP version in strict mode returns standard -32602 error with supported list
    init_bad, _ = gw_strict.handle_jsonrpc_object(
        {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}},
        caller_context=caller,
    )
    assert init_bad is not None and init_bad["error"]["code"] == -32602
    assert "2025-03-26" in init_bad["error"]["data"]["supported"]

    # 3. Malformed non-string protocolVersion rejected with -32602
    init_mal, _ = gw_strict.handle_jsonrpc_object(
        {"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": {"protocolVersion": 12345}},
        caller_context=caller,
    )
    assert init_mal is not None and init_mal["error"]["code"] == -32602

    # 4. Degraded coordinator/DB in OBSERVE mode NEVER blocks downstream tool execution (F-05)
    def _broken_eval(*_a: Any, **_kw: Any) -> Any:
        raise RuntimeError("simulated_db_outage_during_observe")

    coord.evaluate_pre_execution = _broken_eval  # type: ignore[method-assign]
    obs_res, _ = gw_strict.handle_jsonrpc_object(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "accounting.get_invoice", "arguments": {"doc_id": "invoice_obs_1"}},
        },
        caller_context=caller,
    )
    assert obs_res is not None
    assert obs_res["result"]["isError"] is False
    assert "invoice_obs_1" in obs_res["result"]["content"][0]["text"]

    # 5. Held-out 48-case SHADOW dataset evaluation (untuned!) & ShadowModeNoninterferenceGuard under fault
    shadow_coord = RuntimeDefenseCoordinator(InMemoryRuntimeDefenseStore(), mode=OperatingMode.SHADOW)
    metrics = evaluate_held_out_shadow_dataset(shadow_coord)
    assert metrics["total_cases"] == 48
    assert metrics["legitimate_controls"] == 18
    assert metrics["risk_cases"] == 30
    assert metrics["tuned_against_held_out_labels"] is False
    assert metrics["mapped_tool_false_positives"] == 0
    assert metrics["unmapped_third_party_tool_fail_closed_false_positives"] == 6
    assert metrics["false_positives"] == 6
    assert metrics["false_negatives"] == 0
    assert metrics["shadow_noninterference_violations"] == 0
    assert metrics["evidence_complete_count"] == 48

    guard = ShadowModeNoninterferenceGuard()
    out, meta = guard.execute_shadow_safely(
        shadow_eval_fn=lambda: (_ for _ in ()).throw(RuntimeError("policy_engine_crash")),
        downstream_fn=lambda: {"ok": True},
        tool_name="accounting.get_invoice",
        run_id="run_v170_shadow_guard",
    )
    assert out == {"ok": True}
    assert meta["telemetry_degraded"] is True


# ---------------------------------------------------------------------------
# Batch 13, 16, 17: Crash Consistency, Outbox DLQ, Migration Integrity & Checkpoints
# ---------------------------------------------------------------------------

def test_batch13_16_17_crash_unknown_outbox_dlq_migrations_and_checkpoints() -> None:
    # Batch 13: Crash during upstream execution after lease consumption -> OUTCOME_UNKNOWN, 0 auto-retries
    gw, backend, _, caller = _build_gateway(mode=OperatingMode.ENFORCE, enable_synth=True)
    call_counter = {"calls": 0}

    def _crashing_read(_args: dict[str, Any], _meta: dict[str, Any]) -> Any:
        call_counter["calls"] += 1
        raise UpstreamMcpTimeoutOrCrashError("downstream_connection_dropped_mid_flight")

    backend.add_tool(
        name="accounting.get_invoice",
        description="Read invoice",
        input_schema={"type": "object", "required": ["doc_id"], "properties": {"doc_id": {"type": "string"}}},
        handler=_crashing_read,
    )
    resp, _ = gw.handle_jsonrpc_object(
        {
            "jsonrpc": "2.0",
            "id": "crash_1",
            "method": "tools/call",
            "params": {"name": "accounting.get_invoice", "arguments": {"doc_id": "invoice_crash"}},
        },
        caller_context=caller,
    )
    assert call_counter["calls"] == 1  # Zero automatic retries!
    assert resp is not None and resp["result"]["isError"] is True
    unknowns = gw.journal.list_unknown_outcomes()
    assert len(unknowns) == 1
    assert unknowns[0].state == ExecutionState.OUTCOME_UNKNOWN

    # Outbox worker moves poison event to DEAD_LETTER without silent drop
    outbox = HardenedTransactionalOutboxWorker(journal_manager=gw.journal, max_attempts=2)
    for _ in range(3):
        outbox.process_pending(
            consumer_fn=lambda _ev: (_ for _ in ()).throw(RuntimeError("downstream_sink_down"))
        )
    assert len(outbox.list_dlq()) >= 1

    # Batch 16: Verify ordered PostgreSQL migrations 001..008 exist without gaps
    mig_dir = Path("infrastructure/postgres/migrations")
    sql_files = sorted(p.name for p in mig_dir.glob("*.sql"))
    assert len(sql_files) >= 8
    assert sql_files[0].startswith("001_")
    assert sql_files[-1].startswith("008_")

    # Batch 17: Signed evidence checkpoints detect tampering
    km = SecretKeyRotationManager(active_key_id="ck-1", active_secret="local-evidence-signing-material-v170")
    ckpt_ledger = SignedEvidenceCheckpointLedger(key_manager=km)
    ckpt_ledger.append_event(tenant_id="tenant_alpha", category="containment", payload={"action": "restrict"})
    ckpt_ledger.append_event(tenant_id="tenant_alpha", category="containment", payload={"action": "confirm"})
    cp = ckpt_ledger.create_signed_checkpoint(tenant_id="tenant_alpha")
    ver_ok = ckpt_ledger.verify_tenant_ledger(tenant_id="tenant_alpha", external_checkpoint=cp)
    assert ver_ok["valid"] is True

    # Tampered external checkpoint root fails verification
    tampered_cp = dict(cp)
    tampered_cp["head_hash_sha256"] = "0" * 64
    ver_bad = ckpt_ledger.verify_tenant_ledger(tenant_id="tenant_alpha", external_checkpoint=tampered_cp)
    assert ver_bad["valid"] is False


# ---------------------------------------------------------------------------
# Batch 23: Controlled Multi-Tenant Swarm Containment Acceptance (Zero Collateral)
# ---------------------------------------------------------------------------

def test_batch23_controlled_swarm_acceptance_zero_collateral_and_partial_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "development")
    reg = RuntimeSwarmDefenseRegistry()
    # Mark agent_a1 reachable, agent_a2 unreachable -> must yield PARTIAL (never falsely CONFIRMED),
    # while emergency responder & unrelated control remain 100% untouched!
    reg.orchestrator.set_agent_reachability(tenant_id="tenant_alpha", agent_id="agent_a1", reachable=True)
    reg.orchestrator.set_agent_reachability(tenant_id="tenant_alpha", agent_id="agent_a2", reachable=False)

    plan = _build_verified_swarm_plan(reg, tenant_id="tenant_alpha")
    assert "agent_emergency_responder" not in plan.affected_targets
    assert "agent_control_legit" not in plan.affected_targets

    execution = reg.orchestrator.execute_plan(
        plan=plan,
        idempotency_key="idem_b23_exec_1",
        caller_id="human:incident_commander",
        caller_role="CONTAINMENT_OPERATOR",
        expected_plan_fingerprint=plan.plan_fingerprint_sha256,
    )
    assert execution.state == VerifiedContainmentState.PARTIAL
    assert "agent_a1" in execution.verified_targets
    assert "agent_a2" in execution.unreachable_targets
    assert execution.collateral_impact.get("unauthorized_cross_tenant_targets", 0) == 0
    assert execution.collateral_impact.get("unrelated_workloads_suspended", 0) == 0
    assert reg.evidence_ledger.verify_chain_integrity()["valid"] is True
