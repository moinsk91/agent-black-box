# Licensed under the Apache License, Version 2.0 (the "License");
# Comprehensive test suite for ABBX AI v1.4.0 Batches 3–20 & Batch 24 (Failure Injection).

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import os
import pytest
import httpx

from packages.runtime_defense import (
    CloudflareAccessIdentityAdapter,
    DefenseConnectionPool,
    DefensePoolConfig,
    DefaultDenyNetworkEgressManager,
    DeterministicSwarmContainmentPlanner,
    DisposableContainerIsolationAdapter,
    DistributedAuthorityCache,
    DistributedContainmentCoordinator,
    DistributedContainmentError,
    DistributedContainmentStatus,
    EmergencySafetyController,
    ExecutionJournalManager,
    ExecutionState,
    GatewayBoundaryAuthenticator,
    IdentityControlPlaneError,
    IdentityOperationStatus,
    IdentityOperationType,
    IdentityPrincipalKind,
    IdentitySecurityControlPlane,
    InMemoryMockContainerDriver,
    IsolationSecurityError,
    MicrosoftEntraIdAdapter,
    OktaIdentityAdapter,
    PostgresGenerationBackend,
    SharedDistributedRateLimiter,
    SharedGenerationBackend,
    TenantRbacAuthorizer,
    TenantRole,
    TenantScopedPrincipal,
    TenantSecurityError,
)


def _make_mock_entra_transport() -> httpx.MockTransport:
    state = {"sp_enabled": True, "user_revoked_at": None, "pw_removed": False}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "POST" and path.endswith("/revokeSignInSessions"):
            state["user_revoked_at"] = datetime.now(timezone.utc).isoformat()
            return httpx.Response(200, json={"value": True}, headers={"request-id": "entra-req-1"})
        if request.method == "PATCH" and "/servicePrincipals/" in path:
            body = json.loads(request.content.decode("utf-8"))
            state["sp_enabled"] = bool(body.get("accountEnabled", True))
            return httpx.Response(204, headers={"request-id": "entra-req-2"})
        if request.method == "POST" and path.endswith("/removePassword"):
            state["pw_removed"] = True
            return httpx.Response(204, headers={"request-id": "entra-req-3"})
        if request.method == "GET" and "/servicePrincipals/" in path:
            return httpx.Response(200, json={"accountEnabled": state["sp_enabled"], "passwordRemoved": state["pw_removed"]})
        if request.method == "GET" and "/users/" in path:
            return httpx.Response(200, json={"signInSessionsValidFromDateTime": state["user_revoked_at"]})
        return httpx.Response(404, json={"error": "not_found"})

    return httpx.MockTransport(handler)


def _make_mock_okta_transport() -> httpx.MockTransport:
    state = {"status": "ACTIVE", "sessions": 2, "rl_hits": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "DELETE" and path.endswith("/sessions"):
            if state["rl_hits"] == 0:
                state["rl_hits"] += 1
                return httpx.Response(429, headers={"Retry-After": "0.01", "X-Rate-Limit-Remaining": "0"})
            state["sessions"] = 0
            return httpx.Response(204, headers={"x-okta-request-id": "okta-req-1"})
        if request.method == "POST" and path.endswith("/v1/revoke"):
            return httpx.Response(200, json={}, headers={"x-okta-request-id": "okta-req-2"})
        if request.method == "POST" and path.endswith("/lifecycle/suspend"):
            state["status"] = "SUSPENDED"
            return httpx.Response(200, json={}, headers={"x-okta-request-id": "okta-req-3"})
        if request.method == "POST" and path.endswith("/lifecycle/unsuspend"):
            state["status"] = "ACTIVE"
            return httpx.Response(200, json={}, headers={"x-okta-request-id": "okta-req-4"})
        if request.method == "GET" and "/api/v1/users/" in path:
            return httpx.Response(200, json={"status": state["status"], "activeSessions": state["sessions"]})
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def _make_mock_cf_transport() -> httpx.MockTransport:
    state = {"revoked": False, "rotated": False, "deleted": False}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "POST" and path.endswith("/revoke_user"):
            state["revoked"] = True
            return httpx.Response(200, json={"success": True}, headers={"cf-ray": "cf-ray-1"})
        if request.method == "POST" and path.endswith("/revoke_tokens"):
            state["revoked"] = True
            return httpx.Response(200, json={"success": True}, headers={"cf-ray": "cf-ray-2"})
        if request.method == "POST" and path.endswith("/rotate"):
            state["rotated"] = True
            return httpx.Response(200, json={"success": True}, headers={"cf-ray": "cf-ray-3"})
        if request.method == "DELETE" and "/service_tokens/" in path:
            state["deleted"] = True
            return httpx.Response(200, json={"success": True}, headers={"cf-ray": "cf-ray-4"})
        if request.method == "GET" and "/service_tokens/" in path:
            if state["deleted"]:
                return httpx.Response(404, json={"success": False})
            return httpx.Response(200, json={"success": True, "result": {"rotated": state["rotated"]}})
        if request.method == "GET" and "/access/users" in path:
            return httpx.Response(200, json={"success": True, "result": {"sessions_revoked": state["revoked"]}})
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def test_batches_3_to_7_enterprise_identity_adapters_and_control_plane():
    cp = IdentitySecurityControlPlane()
    cp.register_adapter(MicrosoftEntraIdAdapter(transport=_make_mock_entra_transport()))
    cp.register_adapter(OktaIdentityAdapter(transport=_make_mock_okta_transport()))
    cp.register_adapter(CloudflareAccessIdentityAdapter(transport=_make_mock_cf_transport()))

    caps = cp.list_provider_capabilities()
    assert len(caps) == 3
    assert all(c["externally_validated"] is False for c in caps)

    # Entra: user session invalidation returns PROPAGATION_PENDING (never CONFIRMED solely on HTTP 200), then reconciles
    op_entra_user = cp.execute_identity_operation(
        tenant_id="tenant_alpha",
        provider_id="microsoft_entra_id",
        operation_type=IdentityOperationType.INVALIDATE_SESSION,
        principal_id="user_01@synthetic.local",
        principal_kind=IdentityPrincipalKind.USER,
        resource_scope="entra:users",
        requested_by="op:sec_admin",
        requested_role="CONTAINMENT_OPERATOR",
        idempotency_key="idem_entra_u1",
    )
    assert op_entra_user.status == IdentityOperationStatus.PROPAGATION_PENDING
    rec_entra_user = cp.reconcile(
        tenant_id="tenant_alpha",
        operation_id=op_entra_user.operation_id,
        requested_by="op:sec_admin",
        requested_role="CONTAINMENT_OPERATOR",
    )
    assert rec_entra_user.status == IdentityOperationStatus.CONFIRMED

    # Entra: SP suspend + reconcile + explicit approved recovery
    op_sp = cp.execute_identity_operation(
        tenant_id="tenant_alpha",
        provider_id="microsoft_entra_id",
        operation_type=IdentityOperationType.SUSPEND_CREDENTIAL,
        principal_id="sp_workload_01",
        principal_kind=IdentityPrincipalKind.SERVICE_PRINCIPAL,
        resource_scope="entra:sp",
        requested_by="op:sec_admin",
        requested_role="CONTAINMENT_OPERATOR",
        idempotency_key="idem_entra_sp1",
    )
    assert op_sp.status == IdentityOperationStatus.ACCEPTED_BY_PROVIDER
    assert cp.reconcile(
        tenant_id="tenant_alpha", operation_id=op_sp.operation_id, requested_by="op:sec_admin", requested_role="CONTAINMENT_OPERATOR"
    ).status == IdentityOperationStatus.CONFIRMED

    # Recovery requires explicit approval
    with pytest.raises(IdentityControlPlaneError) as exc_rec:
        cp.rollback_or_recover(
            tenant_id="tenant_alpha", operation_id=op_sp.operation_id, requested_by="op:sec_admin", requested_role="CONTAINMENT_OPERATOR"
        )
    assert exc_rec.value.code == "recovery_approval_required"
    restored = cp.rollback_or_recover(
        tenant_id="tenant_alpha",
        operation_id=op_sp.operation_id,
        requested_by="op:sec_admin",
        requested_role="CONTAINMENT_OPERATOR",
        explicit_recovery_approval_id="apr_rec_01",
    )
    assert restored.rolled_back_at_utc is not None

    # Okta: 429 rate-limit retry succeeds cleanly; OAuth /revoke HTTP 200 -> ACCEPTED_BY_PROVIDER (not CONFIRMED)
    op_okta = cp.execute_identity_operation(
        tenant_id="tenant_alpha",
        provider_id="okta",
        operation_type=IdentityOperationType.INVALIDATE_SESSION,
        principal_id="00u_synth_1",
        principal_kind=IdentityPrincipalKind.USER,
        resource_scope="okta:users",
        requested_by="op:sec_admin",
        requested_role="CONTAINMENT_OPERATOR",
        idempotency_key="idem_okta_1",
    )
    assert op_okta.status == IdentityOperationStatus.PROPAGATION_PENDING
    assert cp.reconcile(
        tenant_id="tenant_alpha", operation_id=op_okta.operation_id, requested_by="op:sec_admin", requested_role="CONTAINMENT_OPERATOR"
    ).status == IdentityOperationStatus.CONFIRMED

    op_okta_tok = cp.execute_identity_operation(
        tenant_id="tenant_alpha",
        provider_id="okta",
        operation_type=IdentityOperationType.REVOKE_TOKEN,
        principal_id="00u_synth_1",
        principal_kind=IdentityPrincipalKind.USER,
        resource_scope="okta:oauth",
        requested_by="op:sec_admin",
        requested_role="CONTAINMENT_OPERATOR",
        idempotency_key="idem_okta_tok1",
        approval_id="apr_tok_1",
        parameters={"token": "synth_refresh_tok_abc", "token_type_hint": "refresh_token"},
    )
    assert op_okta_tok.status == IdentityOperationStatus.ACCEPTED_BY_PROVIDER

    # Cloudflare Access: DELETE_SERVICE_TOKEN requires destructive approval and CANNOT be auto-restored
    with pytest.raises(IdentityControlPlaneError) as exc_cf:
        cp.execute_identity_operation(
            tenant_id="tenant_alpha",
            provider_id="cloudflare_access",
            operation_type=IdentityOperationType.DELETE_SERVICE_TOKEN,
            principal_id="cf_st_01",
            principal_kind=IdentityPrincipalKind.SERVICE_TOKEN,
            resource_scope="cf:service_tokens",
            requested_by="op:sec_admin",
            requested_role="CONTAINMENT_OPERATOR",
            idempotency_key="idem_cf_del1",
        )
    assert exc_cf.value.code == "destructive_operation_approval_required"

    op_cf_del = cp.execute_identity_operation(
        tenant_id="tenant_alpha",
        provider_id="cloudflare_access",
        operation_type=IdentityOperationType.DELETE_SERVICE_TOKEN,
        principal_id="cf_st_01",
        principal_kind=IdentityPrincipalKind.SERVICE_TOKEN,
        resource_scope="cf:service_tokens",
        requested_by="op:sec_admin",
        requested_role="CONTAINMENT_OPERATOR",
        idempotency_key="idem_cf_del1",
        approval_id="apr_destr_cf_01",
    )
    assert op_cf_del.status == IdentityOperationStatus.ACCEPTED_BY_PROVIDER
    assert cp.reconcile(
        tenant_id="tenant_alpha", operation_id=op_cf_del.operation_id, requested_by="op:sec_admin", requested_role="CONTAINMENT_OPERATOR"
    ).status == IdentityOperationStatus.CONFIRMED

    with pytest.raises(IdentityControlPlaneError) as exc_irrev:
        cp.rollback_or_recover(
            tenant_id="tenant_alpha",
            operation_id=op_cf_del.operation_id,
            requested_by="op:sec_admin",
            requested_role="CONTAINMENT_OPERATOR",
            explicit_recovery_approval_id="apr_try_restore",
        )
    assert exc_irrev.value.code == "irreversible_operation_cannot_auto_restore"


def test_batches_8_10_12_container_network_and_gateway_boundary():
    driver = InMemoryMockContainerDriver()
    driver.seed_container("cid_target", managed_label=True, ci_run_id="r1", networks=["abbx-ci-egress"])
    driver.seed_container("cid_ctrl", managed_label=True, ci_run_id="r1", networks=["abbx-ci-egress"])
    driver.seed_container("cid_unmanaged", managed_label=False, ci_run_id="other")

    iso = DisposableContainerIsolationAdapter(driver=driver)
    iso.register_workload(workload_id="wl_t", tenant_id="tenant_alpha", container_id="cid_target", image_ref="py:3.12", ci_run_id="r1")
    iso.register_workload(workload_id="wl_c", tenant_id="tenant_alpha", container_id="cid_ctrl", image_ref="py:3.12", ci_run_id="r1")

    with pytest.raises(IsolationSecurityError):
        iso.register_workload(workload_id="wl_bad", tenant_id="tenant_alpha", container_id="cid_unmanaged", image_ref="py:3.12", ci_run_id="r1")

    assert iso.pause_workload(workload_id="wl_t", tenant_id="tenant_alpha", caller_id="op:1", caller_role="CONTAINMENT_OPERATOR").status == "CONFIRMED_DISPOSABLE_CONTAINER_ISOLATION"
    assert not iso.is_task_admitted(workload_id="wl_t", tenant_id="tenant_alpha")
    assert iso.is_task_admitted(workload_id="wl_c", tenant_id="tenant_alpha")
    assert iso.resume_workload(workload_id="wl_t", tenant_id="tenant_alpha", caller_id="op:1", caller_role="CONTAINMENT_OPERATOR").status == "CONFIRMED_RECOVERY"

    net = DefaultDenyNetworkEgressManager(container_adapter=iso, driver=driver)
    net.set_egress_policy(
        tenant_id="tenant_alpha", workload_id="wl_t", allowed_destinations=["approved.synth:8080"], caller_id="op:1", caller_role="CONTAINMENT_OPERATOR"
    )
    assert net.evaluate_egress_destination(tenant_id="tenant_alpha", workload_id="wl_t", destination="approved.synth:8080")["allowed"] is True
    assert net.evaluate_egress_destination(tenant_id="tenant_alpha", workload_id="wl_t", destination="evil.synth:443")["allowed"] is False
    assert net.quarantine_workload_egress(tenant_id="tenant_alpha", workload_id="wl_t", caller_id="op:1", caller_role="CONTAINMENT_OPERATOR")["confirmed"] is True
    assert net.evaluate_egress_destination(tenant_id="tenant_alpha", workload_id="wl_t", destination="approved.synth:8080")["allowed"] is False

    gw_auth = GatewayBoundaryAuthenticator(shared_secret="abbx_gw_secret_0123456789abcdef")
    hdrs = gw_auth.sign_backend_headers(
        tenant_id="tenant_alpha", verified_principal="agent:w1", session_id="s1", tool_name="read_doc"
    )
    assert gw_auth.verify_backend_headers(hdrs, expected_tenant_id="tenant_alpha", expected_session_binding=("tenant_alpha", "agent:w1", "s1"))[0] is True
    assert gw_auth.verify_backend_headers({}, expected_tenant_id="tenant_alpha")[0] is False
    assert gw_auth.verify_backend_headers(hdrs, expected_tenant_id="tenant_beta")[0] is False
    assert gw_auth.verify_backend_headers(hdrs, expected_session_binding=("tenant_alpha", "agent:w2", "s1"))[0] is False


def test_batches_13_to_20_multitenant_rbac_distributed_cache_rate_limit_containment():
    rbac = TenantRbacAuthorizer()
    inv_a = TenantScopedPrincipal(subject_id="user:inv_a", tenant_id="tenant_alpha", role=TenantRole.INVESTIGATOR)
    apr_a = TenantScopedPrincipal(subject_id="user:apr_a", tenant_id="tenant_alpha", role=TenantRole.HUMAN_APPROVER)
    plat = TenantScopedPrincipal(subject_id="user:plat", tenant_id="platform", role=TenantRole.RESTRICTED_PLATFORM_ADMIN)

    rbac.authorize(inv_a, required_scope="incidents:read", target_tenant_id="tenant_alpha")
    with pytest.raises(TenantSecurityError) as exc_xt:
        rbac.authorize(inv_a, required_scope="incidents:read", target_tenant_id="tenant_beta")
    assert exc_xt.value.code == "cross_tenant_access_denied"

    with pytest.raises(TenantSecurityError) as exc_esc:
        rbac.authorize(inv_a, required_scope="policy:write", target_tenant_id="tenant_alpha", requested_role_override="TENANT_ADMIN")
    assert exc_esc.value.code == "role_escalation_denied"

    with pytest.raises(TenantSecurityError) as exc_self:
        rbac.authorize(apr_a, required_scope="approvals:decide", target_tenant_id="tenant_alpha", requesting_agent_id="user:apr_a")
    assert exc_self.value.code == "self_approval_denied"

    with pytest.raises(TenantSecurityError) as exc_plat:
        rbac.authorize(plat, required_scope="incidents:read", target_tenant_id="tenant_alpha")
    assert exc_plat.value.code == "platform_admin_scope_restricted"

    # Cross-tenant pagination cursor replay blocked
    cur_a = rbac.encode_tenant_cursor(tenant_id="tenant_alpha", offset=50)
    assert rbac.decode_tenant_cursor(cur_a, expected_tenant_id="tenant_alpha") == 50
    with pytest.raises(TenantSecurityError) as exc_cur:
        rbac.decode_tenant_cursor(cur_a, expected_tenant_id="tenant_beta")
    assert exc_cur.value.code == "cross_tenant_cursor_replay_denied"

    # Batch 16: Multi-instance distributed cache invalidation EVEN WHEN notifications are dropped!
    pg_dsn = os.getenv("ABB_TEST_POSTGRES_DSN", "").strip()
    pg_pool = None
    if pg_dsn:
        pg_pool = DefenseConnectionPool(pg_dsn, DefensePoolConfig(min_size=2, max_size=8), auto_open=True)
        backend: object = PostgresGenerationBackend(pg_pool)
        rl = SharedDistributedRateLimiter(pg_pool=pg_pool, window_seconds=60, default_limit=5)
    else:
        backend = SharedGenerationBackend()
        rl = SharedDistributedRateLimiter(window_seconds=60, default_limit=5)

    try:
        cache_a = DistributedAuthorityCache(instance_id="api_a", backend=backend, ttl_seconds=30.0)
        cache_b = DistributedAuthorityCache(instance_id="api_b", backend=backend, ttl_seconds=30.0)
        cache_a.put(tenant_id="tenant_alpha", scope_name="authority", key="grant_1", value="ACTIVE")
        cache_b.put(tenant_id="tenant_alpha", scope_name="authority", key="grant_1", value="ACTIVE")
        assert cache_b.get(tenant_id="tenant_alpha", scope_name="authority", key="grant_1", revocation_sensitive=True)[0] is True

        if isinstance(backend, SharedGenerationBackend):
            backend.set_drop_notifications(True)  # Simulate lost NOTIFY!
        cache_a.invalidate(tenant_id="tenant_alpha", scope_name="authority")
        # Instance B MUST NOT serve stale authorization even with dropped notification!
        assert cache_b.get(tenant_id="tenant_alpha", scope_name="authority", key="grant_1", revocation_sensitive=True)[0] is False

        # Batch 17: Shared rate limiting across concurrent synthetic clients
        ep = f"ep_test_{datetime.now(timezone.utc).timestamp()}"
        with ThreadPoolExecutor(max_workers=8) as ex:
            results = list(
                ex.map(
                    lambda _: rl.check_and_consume(
                        tenant_id="tenant_alpha", identity_key="agent:burst", endpoint_group=ep
                    ).allowed,
                    range(12),
                )
            )
        assert results.count(True) == 5
        assert results.count(False) == 7
    finally:
        if pg_pool is not None:
            pg_pool.close()

    # Batches 18–20: Distributed containment, Swarm planning & Emergency disable
    dc = DistributedContainmentCoordinator()
    dc.register_gateway(gateway_id="gw_1", tenant_id="tenant_alpha", integrated_agents=["agent:a1"], operating_mode="ENFORCE")
    dc.register_gateway(gateway_id="gw_2", tenant_id="tenant_alpha", integrated_agents=["agent:a1"], operating_mode="ENFORCE")
    dc.set_gateway_reachability("gw_2", False)

    # Partial containment when gw_2 unreachable + advisory for unintegrated agent:ext
    intent = dc.dispatch_containment(
        tenant_id="tenant_alpha",
        idempotency_key="dc_idem_1",
        scope_type="RUN_SCOPED_SWARM_CLUSTER",
        target_agent_ids=["agent:a1", "agent:ext_unintegrated"],
        requested_by="op:containment",
        requested_role="CONTAINMENT_OPERATOR",
    )
    assert intent.status == DistributedContainmentStatus.PARTIAL
    assert intent.confirmed_gateways == ["gw_1"]
    assert intent.unreachable_gateways == ["gw_2"]
    assert intent.advisory_unintegrated_targets == ["agent:ext_unintegrated"]

    planner = DeterministicSwarmContainmentPlanner()
    plan = planner.build_plan(
        tenant_id="tenant_alpha",
        run_id="run_swarm_01",
        delegation_lineage=["agent:a1", "agent:ext_unintegrated"],
        registered_gateway_agents={"agent:a1"},
        confirmed_workload_ids={"agent:a1": "wl_t"},
        resource_sensitivity="CRITICAL",
        evidence_confidence="PROVISIONAL_UNVERIFIED",
        available_adapters=["disposable_container_isolation"],
    )
    assert plan.advisory_only is True
    assert plan.requires_explicit_admin_authorization is True

    emg = EmergencySafetyController(dc)
    with pytest.raises(DistributedContainmentError):
        emg.trigger_emergency_disable(tenant_id="tenant_alpha", requested_by="agent:a1", requested_role="CONTAINMENT_OPERATOR", reason="spoof")
    emg_rec = emg.trigger_emergency_disable(
        tenant_id="tenant_alpha", requested_by="op:containment", requested_role="CONTAINMENT_OPERATOR", reason="emergency_drill"
    )
    assert emg_rec["forensic_records_preserved"] is True
    assert emg_rec["irreversible_idp_ops_auto_reversed"] is False
    assert "gw_1" in emg_rec["gateways_rolled_back_to_observe"]
    assert "gw_2" in emg_rec["gateways_failed_rollback"]


def test_batch24_failure_injection_and_distributed_recovery():
    # 1. Identity provider timeout -> OUTCOME_UNKNOWN
    def timeout_handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated_idp_timeout")

    cp = IdentitySecurityControlPlane()
    cp.register_adapter(MicrosoftEntraIdAdapter(transport=httpx.MockTransport(timeout_handler)))
    op_to = cp.execute_identity_operation(
        tenant_id="tenant_alpha",
        provider_id="microsoft_entra_id",
        operation_type=IdentityOperationType.SUSPEND_CREDENTIAL,
        principal_id="sp_to",
        principal_kind=IdentityPrincipalKind.SERVICE_PRINCIPAL,
        resource_scope="entra:sp",
        requested_by="op:sec",
        requested_role="CONTAINMENT_OPERATOR",
        idempotency_key="idem_timeout_1",
    )
    assert op_to.status == IdentityOperationStatus.OUTCOME_UNKNOWN

    # 2. Duplicate provider acknowledgment (idempotent replay)
    dup = cp.execute_identity_operation(
        tenant_id="tenant_alpha",
        provider_id="microsoft_entra_id",
        operation_type=IdentityOperationType.SUSPEND_CREDENTIAL,
        principal_id="sp_to",
        principal_kind=IdentityPrincipalKind.SERVICE_PRINCIPAL,
        resource_scope="entra:sp",
        requested_by="op:sec",
        requested_role="CONTAINMENT_OPERATOR",
        idempotency_key="idem_timeout_1",
    )
    assert dup.operation_id == op_to.operation_id
    assert dup.duplicate_ack_count == 1

    # 3. Failed network isolation & failed recovery never falsely report success
    driver = InMemoryMockContainerDriver()
    driver.seed_container("cid_fail", managed_label=True, ci_run_id="r_fail", networks=["abbx-ci-egress"])
    iso = DisposableContainerIsolationAdapter(driver=driver)
    iso.register_workload(workload_id="wl_f", tenant_id="tenant_alpha", container_id="cid_fail", image_ref="py:3.12", ci_run_id="r_fail")
    net = DefaultDenyNetworkEgressManager(container_adapter=iso, driver=driver)
    net.set_egress_policy(tenant_id="tenant_alpha", workload_id="wl_f", allowed_destinations=["ok:80"], caller_id="op:1", caller_role="CONTAINMENT_OPERATOR")
    driver.fail_next_action = True
    q_fail = net.quarantine_workload_egress(tenant_id="tenant_alpha", workload_id="wl_f", caller_id="op:1", caller_role="CONTAINMENT_OPERATOR")
    assert q_fail["status"] == "FAILED" and q_fail["confirmed"] is False

    # 4. Ambiguous downstream execution crash -> OUTCOME_UNKNOWN with 0 auto-retries
    jm = ExecutionJournalManager()
    rec = jm.create_received_entry(
        action_id="act_fi_1",
        run_id="run_fi_1",
        agent_instance_id="agent:fi",
        server_id="mcp_fi",
        tool_id="delete_record",
        operation="delete",
        resource_id="rec_99",
        action_fingerprint_sha256="a" * 64,
        session_id="sess_fi_1",
        is_destructive=True,
    )
    jm.reserve_execution(journal_id=rec.journal_id, decision_id="dec_fi_1", lease_id="lease_fi_1")
    jm.begin_downstream_execution(journal_id=rec.journal_id)
    summary = jm.reconcile_interrupted_executions(recover_all_in_flight_on_startup=True)
    assert summary.interrupted_executions_marked_unknown == 1
    assert summary.auto_retried_destructive_actions == 0
    after = jm.get_entry(rec.journal_id)
    assert after is not None and after.state == ExecutionState.OUTCOME_UNKNOWN
    assert after.auto_retry_permitted is False
    assert after.attempt_count == 1

    # 5. DB error on shared rate limiter fails closed cleanly
    class BrokenPool:
        def connection(self):
            raise RuntimeError("simulated_db_interruption")

    rl_broken = SharedDistributedRateLimiter(pg_pool=BrokenPool(), fail_closed_on_db_error=True)
    dec = rl_broken.check_and_consume(tenant_id="tenant_alpha", identity_key="agent:1", endpoint_group="admin")
    assert dec.allowed is False and dec.degraded is True
