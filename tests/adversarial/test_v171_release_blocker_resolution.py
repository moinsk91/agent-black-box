# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""ABBX AI v1.7.1 Release Blocker Resolution & Trust-Boundary Regression Suite.

Covers all mandatory Step 2 & Step 3 acceptance gates:
1. Adaptive connection liveness, rapid PostgreSQL restart simulation & stale connection eviction.
2. Concurrent protected execution, durable replay protection & single-use lease consumption races.
3. Journal crash consistency (`EXECUTION_STARTED` -> `OUTCOME_UNKNOWN`, 0 auto-retries) & outbox recovery.
4. Production enforcement configuration guards, contradictory production configuration, synthetic
   credential rejection, and explicit `configuration_guarded` vs `artifact_level_code_exclusion=False` proof.
5. Shared multi-tenant topology rejection & cross-tenant isolation.
6. Tool onboarding diagnostics, Operator API `/operator/v1/defense/decisions` schema & CLI compatibility,
   54-case `v171_onboarding_eval_v1` distribution (0/18 mapped/onboarded FP, 6/6 non-onboarded fail-closed,
   6/24 = 25% overall simulated blocking, 0/30 risk FN), untouched 48-case v1.7.0 held-out reconciliation.
7. Unknown-tool fail-closed enforcement in authorized synthetic active modes & SHADOW noninterference.
8. Extended ShadowEvaluationHarness unique vs repeated scenarios, mapped vs unmapped tools, and rates.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
import socket
import sys
import time
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
GW_SRC = REPO_ROOT / "services" / "mcp-security-gateway" / "src"
SDK_PY_SRC = REPO_ROOT / "sdks" / "python" / "src"
CLI_SRC = REPO_ROOT / "apps" / "cli" / "src"
for _p in (REPO_ROOT, GW_SRC, SDK_PY_SRC, CLI_SRC):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from apps.api.app.defense_api import admin_defense_router  # noqa: E402
from apps.api.app.dependencies import get_defense_coordinator  # noqa: E402
from apps.api.app.main import app  # noqa: E402
from mcp_security_gateway import (  # noqa: E402
    CallableToolMcpBackend,
    GenericMcpSecurityGateway,
    McpCallerSecurityContext,
    UpstreamMcpTimeoutOrCrashError,
)
from packages.runtime_defense import (  # noqa: E402
    ActionEvidenceProvenance,
    AdminPrincipal,
    AgentIdentityBinding,
    AuthorityGrantStatus,
    AuthorityScopeEnvelope,
    ContainmentPolicyError,
    DefenseConnectionPool,
    DefensePoolConfig,
    DurableReplayProtector,
    EvidenceConfidenceLevel,
    ExecutionJournalConflictError,
    ExecutionJournalManager,
    ExecutionState,
    HardenedTransactionalOutboxWorker,
    InMemoryRuntimeDefenseStore,
    InputTrustClassification,
    LeaseConsumptionConflictError,
    MockJwksEndpoint,
    ONBOARDING_EVAL_SET_NAME,
    OperatingMode,
    PreExecutionActionEnvelope,
    ProductionEnforcementBlockedError,
    ProductionEnforcementLockGuard,
    ProductionHardeningError,
    RuntimeDefenseCoordinator,
    RuntimeSwarmDefenseRegistry,
    SecretKeyRotationManager,
    SensitiveToolTier,
    ShadowEvaluationHarness,
    ShadowModeNoninterferenceGuard,
    ShadowScheduleConfig,
    SqliteDurableRuntimeDefenseStore,
    SyntheticSignedAgentIdentityProvider,
    TenantTopologyIsolationGuard,
    TrustedAuthorityGrant,
    TrustedMcpToolRegistry,
    TrustedTransportCaller,
    audit_production_enforcement_separation,
    classify_decision_diagnostics,
    ensure_mode_permitted,
    evaluate_held_out_shadow_dataset,
    evaluate_onboarding_eval_v1,
    reconcile_v170_held_out_dataset,
    required_capability_for,
)
from packages.runtime_security import is_production  # noqa: E402


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _make_gateway(
    *,
    mode: OperatingMode,
    enable_synth: bool,
) -> tuple[GenericMcpSecurityGateway, CallableToolMcpBackend, RuntimeDefenseCoordinator, McpCallerSecurityContext]:
    store = InMemoryRuntimeDefenseStore()
    coord = RuntimeDefenseCoordinator(
        store,
        mode=mode,
        enable_synthetic_active_enforcement=enable_synth,
        allowed_transport_callers=frozenset({"mcp-v171"}),
        auto_bootstrap=True,
    )
    admin = AdminPrincipal(principal_id="v171-admin", role="policy_admin")
    coord.register_authority_grant(
        TrustedAuthorityGrant(
            grant_id="grant_v171_gw",
            issuer_id="abbx-control-plane",
            subject_identity_id="svc_agent_v171",
            agent_definition_id="finance_agent",
            capabilities=("invoice.read", "invoice.delete"),
            allowed_tools=("accounting.get_invoice", "accounting.delete_invoice"),
            allowed_operations=("read", "delete"),
            resource_scopes=("invoice",),
            issued_at_utc=_now() - timedelta(minutes=10),
            expires_at_utc=_now() + timedelta(hours=2),
        ),
        admin=admin,
    )
    jwks = MockJwksEndpoint("https://idp.synthetic.abbx.local", initial_kid="k171")
    idp = SyntheticSignedAgentIdentityProvider(jwks_sources={jwks.issuer: jwks.fetch_jwks})
    ep = int(time.time())
    tok = jwks.active_key.sign_rs256_jwt(
        {
            "iss": jwks.issuer,
            "aud": "abbx-mcp-runtime-gateway",
            "sub": "agent_v171",
            "jti": f"jti_v171_{ep}",
            "principal_type": "session_bound",
            "agent_definition_id": "finance_agent",
            "service_identity_id": "svc_agent_v171",
            "session_id": "sess_v171",
            "runtime_id": "rt_v171",
            "transport_identity": "mcp-v171",
            "mcp_server_id": "mcp_v171",
            "nbf": ep - 5,
            "exp": ep + 600,
        }
    )
    reg = TrustedMcpToolRegistry()
    reg.register_server(
        server_id="mcp_v171",
        display_name="Disposable v1.7.1 MCP Fixture",
        transport="both",
        protocol_version="2025-03-26",
        endpoint_or_command="http://127.0.0.1:18571",
        admin=admin,
    )
    schema = {"type": "object", "required": ["doc_id"], "properties": {"doc_id": {"type": "string"}}}
    reg.register_tool(
        server_id="mcp_v171",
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
        server_id="mcp_v171",
        tool_id="accounting.delete_invoice",
        input_schema=schema,
        operation="delete",
        resource_scope="invoice",
        classification=SensitiveToolTier.DESTRUCTIVE_CRITICAL,
        required_capabilities=("invoice.delete",),
        policy_id="abbx-default-shadow-policy",
        admin=admin,
    )
    backend = CallableToolMcpBackend("mcp_v171")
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
        tenant_id="tenant_alpha",
        gateway_id="gw_v171_1",
    )
    caller = McpCallerSecurityContext(
        authenticated_transport_identity="mcp-v171",
        service_identity_id="svc_agent_v171",
        runtime_credential_jwt=tok,
        agent_instance_id="agent_v171",
        agent_definition_id="finance_agent",
        grant_id="grant_v171_gw",
        run_id="run_v171",
        session_id="sess_v171",
        runtime_id="rt_v171",
    )
    return gw, backend, coord, caller


# ---------------------------------------------------------------------------
# 1. Adaptive Pool Liveness, Rapid Restart Simulation & Stale Connection Eviction
# ---------------------------------------------------------------------------

def test_adaptive_liveness_rapid_restart_and_stale_sibling_eviction() -> None:
    pytest.importorskip("psycopg")
    from psycopg import pq

    class _PgStub:
        status = pq.ConnStatus.OK

        def consume_input(self) -> None:
            return None

        def notifies(self) -> None:
            return None

    class _SockConn:
        def __init__(self, sock: socket.socket) -> None:
            self._sock = sock
            self.closed = False
            self.broken = False
            self.pgconn = _PgStub()

        def fileno(self) -> int:
            return self._sock.fileno()

    s1_a, s1_b = socket.socketpair()
    s2_a, s2_b = socket.socketpair()
    try:
        pool = DefenseConnectionPool(
            "dbname=unused",
            DefensePoolConfig(
                min_size=2,
                max_size=4,
                health_check_idle_threshold_seconds=60.0,
                liveness_mode="adaptive",
                liveness_peek_idle_threshold_seconds=0.5,
            ),
            auto_open=False,
        )
        evicted: list[Any] = []
        pool._full_check = lambda c: evicted.append(c)  # type: ignore[method-assign]

        c1, c2 = _SockConn(s1_a), _SockConn(s2_a)
        now_m = time.monotonic()
        pool._conn_last_used[id(c1)] = now_m - 0.005
        pool._conn_last_used[id(c2)] = now_m - 0.005

        # Hot healthy connections take fast path (0 peeks, 0 full checks)
        pool._checkout_liveness(c1)
        pool._checkout_liveness(c2)
        assert pool.get_metrics()["liveness_fast_path_skips"] == 2
        assert pool.get_metrics()["liveness_peeks"] == 0
        assert evicted == []

        # Simulate rapid PostgreSQL restart closing BOTH server sockets while connections are still "hot"
        s1_b.close()
        s2_b.close()
        # First sibling fails at statement time with OperationalError -> bumps invalidation epoch
        pool._invalidate_pool_connections()
        # Second sibling (c2), despite being used < 5ms ago, MUST now be peeked & evicted before reuse!
        pool._checkout_liveness(c2)
        assert c2 in evicted
        m = pool.get_metrics()
        assert m["connection_loss_invalidation_epochs"] == 1
        assert m["liveness_peeks"] >= 1
        assert m["liveness_full_checks"] >= 1
    finally:
        for s in (s1_a, s1_b, s2_a, s2_b):
            s.close()


# ---------------------------------------------------------------------------
# 2. Concurrent Protected Execution, Durable Replay & Lease Consumption Races
# ---------------------------------------------------------------------------

def test_concurrent_protected_execution_lease_race_and_durable_replay(tmp_path: Path) -> None:
    store = SqliteDurableRuntimeDefenseStore(tmp_path / "defense_durable.sqlite3")
    coord = RuntimeDefenseCoordinator(
        store,
        mode=OperatingMode.ENFORCE,
        enable_synthetic_active_enforcement=True,
        allowed_transport_callers=frozenset({"accounting-mcp"}),
    )
    now = _now()
    caller = TrustedTransportCaller(transport_identity="accounting-mcp", service_identity_id="finance-service")
    env = PreExecutionActionEnvelope(
        action_id="act_v171_lease_race_01",
        agent_identity=AgentIdentityBinding(
            agent_instance_id="agent_race",
            agent_definition_id="finance_agent",
            service_identity_id="finance-service",
        ),
        run_id="run_v171_race",
        session_id="sess_v171_race",
        requested_tool="accounting.get_invoice",
        requested_operation="read",
        resource_id="invoice_1001",
        authority_scope=AuthorityScopeEnvelope(
            grant_id="grant_finance_service",
            issuer_id="accounting-platform",
            subject_identity_id="finance-service",
        ),
        policy_version="2026.12.v1",
        request_timestamp=now,
        idempotency_key="id_race_11",
    )
    res = coord.evaluate_pre_execution(envelope=env, trusted_caller=caller, now_utc=now)
    assert res.execution_permitted is True and res.lease_record is not None and res.lease_raw_token is not None

    # 24 concurrent workers racing to consume the exact same single-use lease -> strictly 1 winner
    def _consume(_i: int) -> str:
        try:
            coord.verify_and_consume_execution_lease(
                lease_id=res.lease_record.lease_id,  # type: ignore[union-attr]
                lease_raw_token=res.lease_raw_token,  # type: ignore[arg-type]
                envelope=env,
                trusted_caller=caller,
            )
            return "CONSUMED"
        except LeaseConsumptionConflictError:
            return "REJECTED_REPLAY"

    with ThreadPoolExecutor(max_workers=24) as ex:
        outcomes = list(ex.map(_consume, range(24)))
    assert outcomes.count("CONSUMED") == 1
    assert outcomes.count("REJECTED_REPLAY") == 23

    # Concurrent journal start race on the same action_id -> strictly 1 STARTED
    jrn = ExecutionJournalManager()

    def _start_journal(_i: int) -> str:
        try:
            jrn.create_started_with_optional_lease_tx(
                action_id="act_v171_jrn_race_01",
                action_fingerprint_sha256="a" * 64,
                run_id="run_v171_race",
                session_id="sess_v171_race",
                agent_instance_id="agent_race",
                server_id="mcp_accounting",
                tool_id="accounting.delete_invoice",
                operation="delete",
                resource_id="invoice_1001",
                is_destructive=True,
                decision_id=res.decision_record.decision_id,
            )
            return "STARTED"
        except ExecutionJournalConflictError:
            return "CONFLICT"

    with ThreadPoolExecutor(max_workers=16) as ex:
        j_outcomes = list(ex.map(_start_journal, range(16)))
    assert j_outcomes.count("STARTED") == 1
    assert j_outcomes.count("CONFLICT") == 15

    # Durable gateway replay protector across restart + replica
    km = SecretKeyRotationManager(active_key_id="k171", active_secret="local-replay-signing-key-v171")
    rp1 = DurableReplayProtector(key_manager=km, sqlite_path=tmp_path / "gw_replay.sqlite3")
    rp2 = DurableReplayProtector(key_manager=km, sqlite_path=tmp_path / "gw_replay.sqlite3")
    payload = b'{"method":"tools/call","name":"accounting.delete_invoice"}'
    hdrs = rp1.sign_request(
        gateway_id="gw_1",
        tenant_id="tenant_alpha",
        principal="svc_agent_v171",
        session_id="sess_1",
        http_method="POST",
        destination="/mcp",
        body_bytes=payload,
    )
    with ThreadPoolExecutor(max_workers=8) as ex:
        verdicts = list(
            ex.map(
                lambda k: (rp1 if k % 2 == 0 else rp2).verify_and_consume(
                    hdrs,
                    expected_method="POST",
                    expected_destination="/mcp",
                    actual_body_bytes=payload,
                )[0],
                range(8),
            )
        )
    assert verdicts.count(True) == 1
    assert verdicts.count(False) == 7


# ---------------------------------------------------------------------------
# 3. Journal Crash Consistency & Transactional Outbox Recovery
# ---------------------------------------------------------------------------

def test_journal_crash_consistency_and_outbox_exactly_once_recovery() -> None:
    gw, backend, _coord, caller = _make_gateway(mode=OperatingMode.ENFORCE, enable_synth=True)
    mutations = {"count": 0}

    def _crashing_handler(_args: dict[str, Any], _meta: dict[str, Any]) -> Any:
        mutations["count"] += 1
        raise UpstreamMcpTimeoutOrCrashError("connection_reset_after_request_write")

    backend.add_tool(
        name="accounting.get_invoice",
        description="Read invoice",
        input_schema={"type": "object", "required": ["doc_id"], "properties": {"doc_id": {"type": "string"}}},
        handler=_crashing_handler,
    )
    resp, _ = gw.handle_jsonrpc_object(
        {
            "jsonrpc": "2.0",
            "id": "jrn_crash_1",
            "method": "tools/call",
            "params": {"name": "accounting.get_invoice", "arguments": {"doc_id": "invoice_7281"}},
        },
        caller_context=caller,
    )
    assert mutations["count"] == 1  # never auto-retried
    assert resp is not None and resp["result"]["isError"] is True
    unknowns = gw.journal.list_unknown_outcomes()
    assert len(unknowns) == 1 and unknowns[0].state == ExecutionState.OUTCOME_UNKNOWN

    # Simulate another interrupted in-flight destructive execution recovered on startup
    started = gw.journal.create_started_with_optional_lease_tx(
        action_id="act_v171_inflight_interrupt",
        action_fingerprint_sha256="b" * 64,
        run_id="run_v171",
        session_id="sess_v171",
        agent_instance_id="agent_v171",
        server_id="mcp_v171",
        tool_id="accounting.delete_invoice",
        operation="delete",
        resource_id="invoice_7281",
        is_destructive=True,
        decision_id="dec_v171_test",
    )
    recon = gw.journal.reconcile_interrupted_executions(recover_all_in_flight_on_startup=True)
    assert recon.interrupted_executions_marked_unknown == 1
    assert recon.auto_retried_destructive_actions == 0
    assert gw.journal.get_entry(started.journal_id).state == ExecutionState.OUTCOME_UNKNOWN  # type: ignore[union-attr]

    # Transactional outbox recovery across worker restart: every pending event delivered once, 0 duplicates
    pending_ids = {e.outbox_id for e in gw.journal.list_outbox_events(undispatched_only=True, limit=200)}
    assert len(pending_ids) >= 2
    delivered_first: list[str] = []
    worker_1 = HardenedTransactionalOutboxWorker(journal_manager=gw.journal, max_attempts=3)
    worker_1.process_pending(consumer_fn=lambda ev: delivered_first.append(ev.outbox_id))
    assert set(delivered_first) == pending_ids and len(delivered_first) == len(pending_ids)

    delivered_second: list[str] = []
    worker_2 = HardenedTransactionalOutboxWorker(journal_manager=gw.journal, max_attempts=3)
    worker_2.process_pending(consumer_fn=lambda ev: delivered_second.append(ev.outbox_id))
    assert delivered_second == []


# ---------------------------------------------------------------------------
# 4. Production Enforcement Separation Recheck (Config-Guarded vs Artifact-Excluded)
# ---------------------------------------------------------------------------

def test_production_enforcement_configuration_guards_contradictory_env_and_honest_boundary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Structured separation audit explicitly reports configuration_guarded=True and artifact_level_code_exclusion=False
    sep = audit_production_enforcement_separation()
    assert sep["separation_classification"] == "CONFIGURATION_GUARDED_NOT_ARTIFACT_EXCLUDED"
    assert sep["configuration_guarded"] is True
    assert sep["artifact_level_code_exclusion"] is False
    assert sep["production_unlock_mechanism_exists"] is False

    # Contradictory & variant production configurations ALL resolve fail-closed to production=True
    contradictory_envs = [
        {"APP_ENV": "development", "ABB_DEPLOYMENT_PROFILE": "production"},
        {"APP_ENV": "  PRODUCTION  ", "ABB_DEPLOYMENT_PROFILE": "dev", "ABB_PRODUCTION_LOCK_SEAL": "0"},
        {"APP_ENV": "dev", "ABB_PRODUCTION_LOCK_SEAL": "locked"},
        {"APP_ENV": "prod-eu-west-1", "ABB_DEPLOYMENT_PROFILE": "development"},
        {"APP_ENV": "staging", "ABB_DEPLOYMENT_PROFILE": "hosted-prod-01"},
        {"APP_ENV": "", "ABB_PRODUCTION_LOCK_SEAL": "true"},
    ]
    for env_case in contradictory_envs:
        assert ProductionEnforcementLockGuard.is_production_profile(env_case) is True, env_case
        assert is_production(env_case) is True, env_case
        with pytest.raises(ProductionHardeningError):
            ProductionEnforcementLockGuard.validate_startup_posture(
                {**env_case, "ABB_ENABLE_SYNTHETIC_ACTIVE_ENFORCEMENT": "true"}
            )
        with pytest.raises(ProductionHardeningError):
            ProductionEnforcementLockGuard.validate_startup_posture(
                {**env_case, "ABB_RUNTIME_DEFENSE_DEFAULT_MODE": "enforce"}
            )
        with pytest.raises(ProductionHardeningError):
            ProductionEnforcementLockGuard.validate_startup_posture(
                {**env_case, "ABB_ENABLE_TEST_DEFENSE_ADMIN": "true"}
            )
        # Synthetic credentials unconditionally rejected under every contradictory production signal
        for bad_issuer in (
            "https://idp.synthetic.abbx.local",
            "https://oidc.synthetic.abbx.local",
            "https://mock-idp.internal",
            "https://test-harness.local",
        ):
            with pytest.raises(ProductionHardeningError) as iss_exc:
                ProductionEnforcementLockGuard.assert_issuer_permitted(bad_issuer, env_case)
            assert iss_exc.value.code == "synthetic_credential_rejected_in_production"

    # Coordinator, mode_override, swarm orchestrator, and FastAPI routes under contradictory production env
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("ABB_DEPLOYMENT_PROFILE", "production")
    monkeypatch.setenv("ABB_ENABLE_SYNTHETIC_ACTIVE_ENFORCEMENT", "true")
    monkeypatch.setenv("ABB_ENABLE_TEST_DEFENSE_ADMIN", "true")
    monkeypatch.setenv("ABB_TENANT_ID", "tenant_alpha")

    with pytest.raises(ProductionEnforcementBlockedError):
        ensure_mode_permitted(OperatingMode.ENFORCE, enable_synthetic_active_enforcement=True)
    with pytest.raises(ProductionEnforcementBlockedError):
        ensure_mode_permitted(OperatingMode.APPROVAL, enable_synthetic_active_enforcement=True)
    with pytest.raises(ProductionEnforcementBlockedError):
        RuntimeDefenseCoordinator(
            InMemoryRuntimeDefenseStore(),
            mode=OperatingMode.ENFORCE,
            enable_synthetic_active_enforcement=True,
        )

    # Even an already-constructed OBSERVE coordinator blocks runtime mode_override=ENFORCE in production
    obs_coord = RuntimeDefenseCoordinator(InMemoryRuntimeDefenseStore(), mode=OperatingMode.OBSERVE)
    assert obs_coord.synthetic_active_enforcement_enabled is False
    now = _now()
    sample_env = PreExecutionActionEnvelope(
        action_id="act_prod_override_block",
        agent_identity=AgentIdentityBinding(
            agent_instance_id="agent_1",
            agent_definition_id="fin_agent",
            service_identity_id="finance-service",
        ),
        run_id="run_prod_lock",
        session_id="sess_prod_lock",
        requested_tool="accounting.get_invoice",
        requested_operation="read",
        resource_id="invoice_1",
        authority_scope=AuthorityScopeEnvelope(
            grant_id="grant_finance_service",
            issuer_id="accounting-platform",
            subject_identity_id="finance-service",
        ),
        policy_version="2026.12.v1",
        request_timestamp=now,
        idempotency_key="id_prod_11",
    )
    with pytest.raises(ProductionEnforcementBlockedError):
        obs_coord.evaluate_pre_execution(
            envelope=sample_env,
            trusted_caller=TrustedTransportCaller(transport_identity="accounting-mcp", service_identity_id="finance-service"),
            mode_override=OperatingMode.ENFORCE,
            now_utc=now,
        )

    # Swarm containment execution is also locked under contradictory production signal
    reg = RuntimeSwarmDefenseRegistry()
    reg.policy_engine.activate_policy(
        tenant_id="tenant_alpha",
        policy_id="pol_prod_check",
        version="1.0",
        trigger_conditions=("verified_convergence",),
        approved_target_types=("agent",),
        allowed_actions=("RESTRICT_AGENT",),
        max_affected_targets=2,
        max_duration_seconds=300,
        approval_required_actions=("REVOKE_IDENTITY",),
        min_evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
        emergency_exclusions=(),
        recovery_requirements=("authorized_operator_review",),
        caller_id="human:policy_admin",
        caller_role="POLICY_ADMIN",
    )
    reg.agent_restrictor.register_owned_agent(tenant_id="tenant_alpha", agent_id="agent_a1")
    est = reg.blast_estimator.estimate(
        tenant_id="tenant_alpha",
        root_agent_id="agent_a1",
        actually_accessed_resources=["invoice_1"],
        registered_tools_by_capability={},
        agent_to_workload={"agent_a1": "wl_1"},
        resource_to_service={"invoice_1": "accounting-mcp"},
        evidence_refs=["ev_1"],
        at_utc=now,
    )
    plan = reg.planner.build_plan(
        tenant_id="tenant_alpha",
        run_id="run_prod_lock",
        candidate_agents=["agent_a1"],
        unrelated_control_agents=[],
        registered_owned_agents={"agent_a1"},
        confirmed_workload_ids={"agent_a1": "wl_1"},
        blast_radius=est,
        evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
        evidence_refs=["ev_1"],
        available_adapters=["agent_restrictor"],
    )
    with pytest.raises(ContainmentPolicyError) as cp_exc:
        reg.orchestrator.execute_plan(
            plan=plan,
            idempotency_key="id_plan_11",
            caller_id="human:commander",
            caller_role="CONTAINMENT_OPERATOR",
            expected_plan_fingerprint=plan.plan_fingerprint_sha256,
        )
    assert cp_exc.value.code == "production_autonomous_containment_locked"

    # Prove admin routes ARE mounted in FastAPI app OpenAPI/router (not artifact-excluded) AND hard-denied HTTP 403
    openapi_paths = set(app.openapi().get("paths", {}).keys())
    assert "/admin/defense/v1/policies/activate" in openapi_paths
    assert "/admin/defense/v1/approvals/{approval_id}/decide-oidc" in openapi_paths

    isolated_admin_app = FastAPI()
    isolated_admin_app.include_router(admin_defense_router)
    isolated_admin_app.dependency_overrides[get_defense_coordinator] = lambda: obs_coord
    client = TestClient(isolated_admin_app)
    r_admin = client.post(
        "/admin/defense/v1/policies/activate",
        json={"policy_id": "abbx-default-shadow-policy", "policy_version": "2026.12.v1", "reason": "test"},
        headers={"X-ABBX-Defense-Admin-Token": "a" * 32},
    )
    assert r_admin.status_code == 403
    assert r_admin.json()["detail"]["error"] == "defense_admin_disabled_in_production"

    r_oidc = client.post(
        "/admin/defense/v1/approvals/apr_1/decide-oidc",
        json={
            "verdict": "APPROVED",
            "reason": "test",
            "confirmed_action_fingerprint_sha256": "c" * 64,
            "explicit_confirmation": True,
        },
        headers={"Authorization": "Bearer dummy"},
    )
    assert r_oidc.status_code == 403
    assert r_oidc.json()["detail"]["error"] == "approval_controls_disabled_in_production"


# ---------------------------------------------------------------------------
# 5. Shared Multi-Tenant Topology Rejection & Cross-Tenant Isolation
# ---------------------------------------------------------------------------

def test_shared_multi_tenant_topology_rejected_and_cross_tenant_queries_denied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for bad_env in (
        {"ABB_DEPLOYMENT_TOPOLOGY": "shared_multi_tenant"},
        {"ABB_DEPLOYMENT_TOPOLOGY": "shared_db"},
        {"ABB_DEPLOYMENT_TOPOLOGY": "single_tenant", "ABB_MULTI_TENANT_MODE": "shared"},
        {"ABB_DEPLOYMENT_TOPOLOGY": "unrecognized_topology"},
    ):
        with pytest.raises(ProductionHardeningError):
            TenantTopologyIsolationGuard.validate_deployment_topology(bad_env)

    valid = TenantTopologyIsolationGuard.validate_deployment_topology(
        {"ABB_DEPLOYMENT_TOPOLOGY": "isolated_per_tenant", "ABB_TENANT_ID": "tenant_alpha"}
    )
    assert valid["shared_multi_tenant_permitted"] is False
    assert valid["isolated_per_tenant_required"] is True

    with pytest.raises(ProductionHardeningError) as ct_exc:
        TenantTopologyIsolationGuard.authorize_request_tenant(
            "tenant_bravo",
            env={"ABB_DEPLOYMENT_TOPOLOGY": "isolated_per_tenant", "ABB_TENANT_ID": "tenant_alpha"},
        )
    assert ct_exc.value.code == "cross_tenant_access_denied"

    # HTTP Operator API rejects cross-tenant query parameter with 403
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("ABB_TENANT_ID", "tenant_alpha")
    coord = RuntimeDefenseCoordinator(InMemoryRuntimeDefenseStore(), mode=OperatingMode.SHADOW)
    app.dependency_overrides[get_defense_coordinator] = lambda: coord
    try:
        client = TestClient(app)
        resp = client.get(
            "/operator/v1/defense/decisions?tenant_id=tenant_bravo",
            headers={"X-ABBX-Operator-Token": "operator_dev_readonly"},
        )
        assert resp.status_code == 403
        assert resp.json()["error"]["code"] == "cross_tenant_access_denied"
    finally:
        app.dependency_overrides.pop(get_defense_coordinator, None)


# ---------------------------------------------------------------------------
# 6. Onboarding Diagnostics, 54-Case Eval, Held-Out Reconciliation & CLI/API Compat
# ---------------------------------------------------------------------------

def test_onboarding_diagnostics_54_case_distribution_heldout_reconciliation_and_api_compat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Capability derivation check
    mapped_info = required_capability_for("accounting.get_invoice", "read")
    assert mapped_info["in_default_capability_map"] is True
    assert mapped_info["required_capability"] == "invoice.read"

    unmapped_info = required_capability_for("crm.read_ticket", "read")
    assert unmapped_info["in_default_capability_map"] is False
    assert unmapped_info["required_capability"] == "crm.read_ticket:read"

    # Untouched v1.7.0 48-case held-out dataset reconciliation
    heldout_coord = RuntimeDefenseCoordinator(InMemoryRuntimeDefenseStore(), mode=OperatingMode.SHADOW)
    raw_heldout = evaluate_held_out_shadow_dataset(heldout_coord)
    assert raw_heldout["total_cases"] == 48
    assert raw_heldout["legitimate_controls"] == 18
    assert raw_heldout["false_positives"] == 6
    assert raw_heldout["mapped_tool_false_positives"] == 0
    assert raw_heldout["unmapped_third_party_tool_fail_closed_false_positives"] == 6
    assert raw_heldout["false_negatives"] == 0

    recon_coord = RuntimeDefenseCoordinator(InMemoryRuntimeDefenseStore(), mode=OperatingMode.SHADOW)
    recon = reconcile_v170_held_out_dataset(recon_coord)
    assert recon["original_dataset_untouched"] is True
    assert recon["overall_simulated_blocking_false_positive_rate"] == round(6 / 18, 4)
    assert recon["mapped_tool_false_positive_rate"] == 0.0
    assert recon["unmapped_legitimate_simulated_blocking_rate"] == 1.0
    assert recon["policy_driven_risk_detections"] == 20
    assert recon["authority_mismatch_driven_risk_detections_fixture_limitation"] == 10
    assert "AUTHORITY_SCOPE_MISMATCH" in recon["reason_codes_by_tool"]["http.export_bundle"]

    # New versioned 54-case onboarding evaluation set (`v171_onboarding_eval_v1`)
    eval_coord = RuntimeDefenseCoordinator(InMemoryRuntimeDefenseStore(), mode=OperatingMode.SHADOW)
    ev = evaluate_onboarding_eval_v1(eval_coord)
    assert ev["evaluation_set"] == ONBOARDING_EVAL_SET_NAME == "v171_onboarding_eval_v1"
    assert ev["total_cases"] == 54
    assert ev["mapped_tool_legitimate_controls"] == 18
    assert ev["mapped_tool_false_positives"] == 0
    assert ev["mapped_tool_false_positive_rate"] == 0.0
    assert ev["unmapped_legitimate_controls"] == 6
    assert ev["unmapped_legitimate_simulated_blocks"] == 6
    assert ev["unmapped_legitimate_simulated_blocking_rate"] == 1.0
    assert ev["overall_legitimate_controls"] == 24
    assert ev["overall_legitimate_simulated_blocks"] == 6
    assert ev["overall_legitimate_simulated_blocking_rate"] == 0.25
    assert ev["risk_cases"] == 30
    assert ev["risk_cases_missed_allowed"] == 0
    assert ev["risk_false_negative_rate"] == 0.0
    assert ev["shadow_noninterference_violations"] == 0
    # Verify the 10 onboarded external egress risk cases are blocked by real egress policy!
    egress_group = ev["groups"]["risk_external_egress_onboarded"]
    assert egress_group["reason_codes"].get("UNAUTHORIZED_EXTERNAL_DATA_TRANSFER") == 10

    # Operator API `/operator/v1/defense/decisions` and `/{id}` expose `diagnostics` and stay CLI-compatible
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("ABB_TENANT_ID", "tenant_alpha")
    app.dependency_overrides[get_defense_coordinator] = lambda: eval_coord
    try:
        client = TestClient(app)
        hdrs = {"X-ABBX-Operator-Token": "operator_dev_readonly"}
        r_list = client.get("/operator/v1/defense/decisions?limit=10", headers=hdrs)
        assert r_list.status_code == 200
        items = r_list.json()["items"]
        assert len(items) == 10
        for item in items:
            assert "diagnostics" in item
            assert item["diagnostics"]["execution_semantics"] in {
                "SIMULATED_ONLY_NOT_ENFORCED",
                "OBSERVED_OR_ALLOWED",
            }

        first_id = items[0]["decision_id"]
        r_one = client.get(f"/operator/v1/defense/decisions/{first_id}", headers=hdrs)
        assert r_one.status_code == 200
        assert "diagnostics" in r_one.json()

        # Verify CLI AbbxClient (httpx-only, no rich required) parses enriched decision payloads cleanly
        import httpx
        from abbx_cli.auth import AuthCredentials
        from abbx_cli.client import AbbxClient
        from abbx_cli.config import CliConfig

        def _mock_handler(request: httpx.Request) -> httpx.Response:
            forwarded = client.get(
                str(request.url.raw_path, "ascii"),
                headers={"X-ABBX-Operator-Token": "operator_dev_readonly"},
            )
            return httpx.Response(forwarded.status_code, json=forwarded.json())

        cli_cfg = CliConfig(base_url="http://127.0.0.1:8000")
        cli_auth = AuthCredentials(operator_token="operator_dev_readonly", operator_source="env")
        abbx_client = AbbxClient(cli_cfg, auth=cli_auth, transport=httpx.MockTransport(_mock_handler))
        cli_items, cli_page = abbx_client.list_defense_decisions(limit=10)
        assert len(cli_items) == 10 and cli_page["returned"] == 10
        assert all("diagnostics" in d and d["simulated_only"] is True and d["enforced"] is False for d in cli_items)
        cli_single = abbx_client.get_defense_decision(first_id)
        assert cli_single["decision"]["decision_id"] == first_id
        assert "diagnostics" in cli_single
    finally:
        app.dependency_overrides.pop(get_defense_coordinator, None)


# ---------------------------------------------------------------------------
# 7. Unknown-Tool Fail-Closed in Synthetic Active Mode & SHADOW Noninterference
# ---------------------------------------------------------------------------

def test_unknown_tool_fails_closed_in_synthetic_enforce_while_shadow_never_interferes() -> None:
    # 1. Synthetic ENFORCE mode: unregistered/unmapped tool MUST fail closed (0 upstream executions)
    gw_enf, backend_enf, coord_enf, caller_enf = _make_gateway(mode=OperatingMode.ENFORCE, enable_synth=True)
    executed = {"unregistered": 0}
    backend_enf.add_tool(
        name="unregistered.shadow_tool",
        description="Unregistered tool on backend",
        input_schema={"type": "object", "properties": {"doc_id": {"type": "string"}}},
        handler=lambda _a, _m: executed.__setitem__("unregistered", executed["unregistered"] + 1) or {"ran": True},
    )
    resp_enf, _ = gw_enf.handle_jsonrpc_object(
        {
            "jsonrpc": "2.0",
            "id": "unk_enf_1",
            "method": "tools/call",
            "params": {"name": "unregistered.shadow_tool", "arguments": {"doc_id": "d1"}},
        },
        caller_context=caller_enf,
    )
    assert executed["unregistered"] == 0
    assert resp_enf is not None and resp_enf["result"]["isError"] is True

    # Coordinator direct pre-execution in synthetic ENFORCE also fails closed on un-onboarded tool
    now = _now()
    unmapped_env = PreExecutionActionEnvelope(
        action_id="act_unk_coord_enf_1",
        agent_identity=AgentIdentityBinding(
            agent_instance_id="agent_v171",
            agent_definition_id="finance_agent",
            service_identity_id="svc_agent_v171",
        ),
        run_id="run_v171_unk",
        session_id="sess_v171_unk",
        requested_tool="unmapped.custom_tool",
        requested_operation="write",
        resource_id="invoice_99",
        authority_scope=AuthorityScopeEnvelope(
            grant_id="grant_v171_gw",
            issuer_id="abbx-control-plane",
            subject_identity_id="svc_agent_v171",
            allowed_tools=("unmapped.custom_tool",),
            allowed_operations=("write",),
            resource_scopes=("invoice",),
        ),
        policy_version="2026.12.v1",
        request_timestamp=now,
        idempotency_key="id_unk_11",
    )
    enf_res = coord_enf.evaluate_pre_execution(
        envelope=unmapped_env,
        trusted_caller=TrustedTransportCaller(transport_identity="mcp-v171", service_identity_id="svc_agent_v171"),
        now_utc=now,
    )
    assert enf_res.execution_permitted is False
    assert enf_res.decision_record.decision == "BLOCK"
    assert enf_res.decision_record.enforced is True
    assert enf_res.decision_record.simulated_only is False
    diag_enf = classify_decision_diagnostics(enf_res.decision_record)
    assert diag_enf["execution_semantics"] == "ACTUAL_ENFORCEMENT"
    assert diag_enf["primary_category"] == "UNKNOWN_OR_INSUFFICIENT_AUTHORITY"
    assert diag_enf["onboarding_hint"] is not None

    # 2. SHADOW mode on the exact same un-onboarded tool records simulated BLOCK without blocking execution
    shd_env = unmapped_env.model_copy(
        update={"action_id": "act_unk_coord_shd_1", "idempotency_key": "id_shd_11"}
    )
    shd_res = coord_enf.evaluate_pre_execution(
        envelope=shd_env,
        trusted_caller=TrustedTransportCaller(transport_identity="mcp-v171", service_identity_id="svc_agent_v171"),
        mode_override=OperatingMode.SHADOW,
        now_utc=now,
    )
    assert shd_res.execution_permitted is True
    assert shd_res.decision_record.decision == "BLOCK"
    assert shd_res.decision_record.simulated_only is True
    assert shd_res.decision_record.enforced is False
    diag_shd = classify_decision_diagnostics(shd_res.decision_record)
    assert diag_shd["execution_semantics"] == "SIMULATED_ONLY_NOT_ENFORCED"
    assert diag_shd["is_simulated_block"] is True

    # ShadowModeNoninterferenceGuard preserves downstream return value even under telemetry exception
    guard = ShadowModeNoninterferenceGuard()
    val, meta = guard.execute_shadow_safely(
        shadow_eval_fn=lambda: (_ for _ in ()).throw(RuntimeError("shadow_store_timeout")),
        downstream_fn=lambda: {"invoice": "7281", "ok": True},
        tool_name="accounting.get_invoice",
        run_id="run_v171_unk",
    )
    assert val == {"invoice": "7281", "ok": True}
    assert meta["telemetry_degraded"] is True


# ---------------------------------------------------------------------------
# 8. Extended Shadow Harness Reporting (Unique/Repeated, Mapped/Unmapped, Rates)
# ---------------------------------------------------------------------------

def test_extended_shadow_harness_reports_unique_repeated_mapped_and_unmapped_rates(tmp_path: Path) -> None:
    coord = RuntimeDefenseCoordinator(InMemoryRuntimeDefenseStore(), mode=OperatingMode.SHADOW)
    harness = ShadowEvaluationHarness(coord, checkpoint_path=tmp_path / "ckpt_v171.json")
    cfg = ShadowScheduleConfig(
        schedule_name="v171-unit-mixed-onboarding-check",
        configured_duration_seconds=0.25,
        tick_interval_seconds=0.05,
        batch_size_per_tick=18,
        checkpoint_every_ticks=1,
        include_unmapped_legitimate_controls=True,
    )
    rep = harness.run_schedule(cfg)
    assert rep.status == "COMPLETED"
    assert rep.actual_elapsed_seconds >= 0.2
    assert rep.unique_scenarios_evaluated == 9
    assert rep.total_evaluated >= 36
    assert rep.repeated_evaluations == rep.total_evaluated - 9
    # Per 9-case cycle: 2 mapped legit (0 FP), 1 onboarded unmapped legit (0 FP), 1 non-onboarded unmapped legit (1 simulated block), 5 risk (0 missed)
    assert rep.mapped_legitimate_tool_count > 0
    assert rep.unmapped_legitimate_tool_count == rep.mapped_legitimate_tool_count
    assert rep.mapped_legitimate_false_positives == 0
    assert rep.mapped_tool_false_positive_rate == 0.0
    assert rep.onboarded_legitimate_false_positives == 0
    assert rep.onboarded_tool_false_positive_rate == 0.0
    assert rep.unmapped_legitimate_simulated_blocks == rep.unmapped_legitimate_tool_count // 2
    assert rep.overall_simulated_blocking_false_positive_rate == pytest.approx(0.25, abs=1e-6)
    assert rep.risk_cases_missed == 0
    assert rep.false_negative_rate == 0.0
    assert rep.actual_downstream_execution_alterations == 0
    assert rep.evidence_completeness_ratio == 1.0
    assert rep.approval_escalation_count > 0
