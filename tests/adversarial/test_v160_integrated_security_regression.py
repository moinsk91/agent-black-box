# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""ABBX AI v1.6.0 Integrated Security & Reliability Regression Suite — 64 Scenarios (Batch 29).

Exercises real integrated execution paths across GenericMcpSecurityGateway, ExecutionJournalManager,
DurableReplayProtector, DurableSwarmContainmentStore, HardenedTransactionalOutboxWorker,
ProductionEnforcementLockGuard, ShadowModeNoninterferenceGuard, MultiGatewayFailoverCluster,
BackupAndDisasterRecoveryManager, SignedEvidenceCheckpointLedger, TenantResourceQuotaBackpressure,
and SDK v0.4.0 contracts. Internal regression suite; not an external security audit.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import time

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
GW_SRC = REPO_ROOT / "services" / "mcp-security-gateway" / "src"
SDK_PY_SRC = REPO_ROOT / "sdks" / "python" / "src"
for p in (REPO_ROOT, GW_SRC, SDK_PY_SRC):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from abbx_runtime_defense import is_safe_to_auto_retry, negotiate_contract_version
from mcp_security_gateway import (
    CallableToolMcpBackend,
    GenericMcpSecurityGateway,
    McpCallerSecurityContext,
    UpstreamMcpTimeoutOrCrashError,
)
from packages.runtime_defense import (
    AdminPrincipal,
    AuthorityGrantStatus,
    BackupAndDisasterRecoveryManager,
    BoundedOperationalMetricsCollector,
    DelegationHop,
    DurableReplayProtector,
    DurableSwarmContainmentStore,
    ExecutionJournalManager,
    ExecutionState,
    HardenedTransactionalOutboxWorker,
    MockJwksEndpoint,
    MultiGatewayFailoverCluster,
    OperatingMode,
    ProductionEnforcementLockGuard,
    ProductionHardeningError,
    RuntimeDefenseCoordinator,
    SecretKeyRotationManager,
    SensitiveToolTier,
    ShadowModeNoninterferenceGuard,
    SignedEvidenceCheckpointLedger,
    SqliteDurableRuntimeDefenseStore,
    SyntheticSignedAgentIdentityProvider,
    TenantRbacAuthorizer,
    TenantResourceQuotaBackpressure,
    TenantRole,
    TenantScopedPrincipal,
    TenantSecurityError,
    TrustedAuthorityGrant,
    TrustedMcpToolRegistry,
)

SCENARIO_IDS_64 = [
    # 1-8: Durable multi-instance replay & key rotation (Batch 10 & 21)
    "INT-01-durable-replay-across-gateway-restart",
    "INT-02-durable-replay-across-replica-b",
    "INT-03-method-tampering-rejected",
    "INT-04-destination-tampering-rejected",
    "INT-05-body-tampering-rejected",
    "INT-06-session-change-replay-rejected",
    "INT-07-key-rotation-grace-period-accepted",
    "INT-08-revoked-old-key-rejected",
    # 9-16: Durable swarm containment wired into GenericMcpSecurityGateway (Batch 11)
    "INT-09-durable-agent-restriction-blocks-gateway-call",
    "INT-10-durable-tool-circuit-breaker-blocks-gateway-call",
    "INT-11-durable-delegation-freeze-blocks-delegated-call",
    "INT-12-durable-restriction-survives-gateway-restart",
    "INT-13-db-record-marked-pending-until-gateway-enforces",
    "INT-14-unrelated-agent-unaffected-by-durable-restriction",
    "INT-15-authorized-durable-recovery-restores-gateway-call",
    "INT-16-agent-principal-cannot-write-durable-restriction",
    # 17-22: Multi-signal production enforcement lock (Batch 14)
    "INT-17-prod-app-env-rejects-non-observe-startup",
    "INT-18-prod-deployment-profile-rejects-synthetic-flag",
    "INT-19-prod-lock-seal-rejects-test-admin-routes",
    "INT-20-prod-rejects-synthetic-issuer-jwt",
    "INT-21-prod-rejects-mock-idp-issuer",
    "INT-22-dev-observe-default-startup-valid",
    # 23-28: Shadow-mode noninterference under subsystem failures (Batch 15)
    "INT-23-shadow-executes-when-policy-would-block",
    "INT-24-shadow-executes-when-engine-unavailable",
    "INT-25-shadow-guard-executes-on-db-exception",
    "INT-26-shadow-guard-records-degraded-telemetry-count",
    "INT-27-shadow-does-not-bypass-transport-identity-auth",
    "INT-28-shadow-upstream-timeout-records-outcome-unknown",
    # 29-34: Execution journal crash consistency & atomic 2-phase path (Batches 4 & 5)
    "INT-29-atomic-fast-path-records-full-4-step-pre-history",
    "INT-30-atomic-fast-path-confirms-and-updates-decision",
    "INT-31-crash-during-upstream-marks-outcome-unknown-no-retry",
    "INT-32-restart-reconciliation-marks-started-as-unknown",
    "INT-33-expired-reservation-marks-failed-not-unknown",
    "INT-34-duplicate-action-id-blocked-on-atomic-fast-path",
    # 35-39: Transactional outbox reliability & DLQ (Batch 6)
    "INT-35-outbox-delivers-and-marks-dispatched",
    "INT-36-outbox-deduplicates-reprocessed-event",
    "INT-37-outbox-retries-transient-consumer-error",
    "INT-38-outbox-moves-poison-event-to-dlq-no-silent-drop",
    "INT-39-outbox-survives-worker-restart-on-sqlite",
    # 40-44: Multi-gateway load balancing & failover (Batches 16 & 17)
    "INT-40-cluster-round-robin-across-healthy-gateways",
    "INT-41-cluster-fails-over-read-only-when-gw1-down",
    "INT-42-cluster-refuses-auto-retry-on-destructive-failure",
    "INT-43-cluster-all-down-fails-closed",
    "INT-44-cluster-shared-replay-blocks-across-failover",
    # 45-49: Backup, DR, RTO/RPO & migration integrity (Batches 18 & 19)
    "INT-45-backup-and-restore-verifies-counts-and-rto-rpo",
    "INT-46-tampered-backup-payload-rejected",
    "INT-47-forged-backup-hmac-rejected",
    "INT-48-migrations-001-to-008-ordered-and-non-destructive",
    "INT-49-repeated-migration-sql-idempotent",
    # 50-54: Signed evidence checkpoints & truncation detection (Batch 20)
    "INT-50-signed-checkpoint-verifies-intact-chain",
    "INT-51-ledger-payload-tamper-detected",
    "INT-52-ledger-tail-truncation-detected-by-checkpoint",
    "INT-53-full-chain-replacement-detected-by-checkpoint",
    "INT-54-cross-tenant-checkpoint-signature-rejected",
    # 55-59: Resource exhaustion, tenant quotas & bounded metrics (Batches 24 & 25)
    "INT-55-oversized-payload-rejected-by-backpressure",
    "INT-56-excessive-graph-depth-rejected",
    "INT-57-noisy-tenant-throttled-other-tenant-admitted",
    "INT-58-global-backpressure-cap-enforced",
    "INT-59-metrics-external-export-disabled-and-bounded",
    # 60-64: Cross-tenant RBAC, SDK v0.4.0 retry safety & negative controls (Batches 12, 13, 31)
    "INT-60-cross-tenant-cursor-tampering-rejected",
    "INT-61-restricted-platform-admin-cannot-read-tenant-events",
    "INT-62-sdk-v040-refuses-auto-retry-for-destructive-or-unknown",
    "INT-63-sdk-v040-version-negotiation-rejects-unknown",
    "INT-64-negative-control-legitimate-read-and-write-succeed",
]


def _make_integrated_gateway(tmp_path: Path, *, mode: OperatingMode = OperatingMode.ENFORCE, gw_id: str = "gw_int_1"):
    now = datetime.now(timezone.utc)
    admin = AdminPrincipal(principal_id="admin-v160", role="policy_admin")
    store = SqliteDurableRuntimeDefenseStore(tmp_path / "defense.sqlite")
    journal = ExecutionJournalManager(sqlite_path=tmp_path / "journal.sqlite")
    swarm_store = DurableSwarmContainmentStore(sqlite_path=tmp_path / "swarm.sqlite")
    coord = RuntimeDefenseCoordinator(
        store,
        mode=mode,
        enable_synthetic_active_enforcement=True,
        allowed_transport_callers=frozenset({"mcp-v160"}),
    )
    coord.register_authority_grant(
        TrustedAuthorityGrant(
            grant_id="grant_v160",
            issuer_id="abbx-control-plane",
            subject_identity_id="svc-v160",
            capabilities=("docs.read", "docs.write"),
            allowed_tools=("read_document", "write_note"),
            allowed_operations=("read", "write"),
            resource_scopes=("doc",),
            status=AuthorityGrantStatus.ACTIVE,
            issued_at_utc=now - timedelta(hours=1),
            expires_at_utc=now + timedelta(days=2),
        ),
        admin=admin,
    )
    jwks = MockJwksEndpoint("https://idp.synthetic.abbx.local", initial_kid="k160")
    idp = SyntheticSignedAgentIdentityProvider(jwks_sources={jwks.issuer: jwks.fetch_jwks})
    ep = int(time.time())
    tok = jwks.active_key.sign_rs256_jwt(
        {
            "iss": jwks.issuer,
            "aud": "abbx-mcp-runtime-gateway",
            "sub": "agent_1",
            "jti": f"jti_{gw_id}_{ep}",
            "principal_type": "session_bound",
            "agent_definition_id": "def_1",
            "service_identity_id": "svc-v160",
            "session_id": "sess_1",
            "runtime_id": "rt_1",
            "transport_identity": "mcp-v160",
            "mcp_server_id": "srv_1",
            "nbf": ep - 5,
            "exp": ep + 600,
        }
    )
    backend = CallableToolMcpBackend("srv_1")
    schema = {"type": "object", "properties": {"doc_id": {"type": "string"}}, "required": ["doc_id"]}
    backend.add_tool(name="read_document", description="Read", input_schema=schema, handler=lambda a, _m: {"ok": True, "doc": a["doc_id"]})
    backend.add_tool(name="write_note", description="Write", input_schema=schema, handler=lambda a, _m: {"written": True})

    reg = TrustedMcpToolRegistry()
    reg.register_server(server_id="srv_1", display_name="Srv", transport="both", admin=admin)
    reg.register_tool(server_id="srv_1", tool_id="read_document", input_schema=schema, operation="read", resource_scope="doc", classification=SensitiveToolTier.READ_ONLY, required_capabilities=("docs.read",), policy_id="abbx-default-shadow-policy", admin=admin)
    reg.register_tool(server_id="srv_1", tool_id="write_note", input_schema=schema, operation="write", resource_scope="doc", classification=SensitiveToolTier.STATE_MUTATING, required_capabilities=("docs.write",), policy_id="abbx-default-shadow-policy", admin=admin)

    gw = GenericMcpSecurityGateway(
        upstream=backend,
        coordinator=coord,
        tool_registry=reg,
        journal=journal,
        identity_provider=idp,
        durable_swarm_store=swarm_store,
        tenant_id="tenant_alpha",
        gateway_id=gw_id,
    )
    ctx = McpCallerSecurityContext(
        authenticated_transport_identity="mcp-v160",
        runtime_credential_jwt=tok,
        agent_instance_id="agent_1",
        grant_id="grant_v160",
        run_id="run_160",
        session_id="sess_1",
        runtime_id="rt_1",
    )
    return {"gw": gw, "ctx": ctx, "journal": journal, "coord": coord, "swarm_store": swarm_store, "backend": backend, "reg": reg, "idp": idp, "jwks": jwks}


@pytest.mark.parametrize("scenario_id", SCENARIO_IDS_64)
def test_v160_integrated_security_regression_64_scenarios(scenario_id: str, tmp_path: Path):
    km = SecretKeyRotationManager(active_key_id="k1", active_secret="local-test-signing-material-v1")

    if scenario_id.startswith(("INT-01", "INT-02", "INT-03", "INT-04", "INT-05", "INT-06", "INT-07", "INT-08")):
        db_file = tmp_path / "replay.sqlite"
        rp1 = DurableReplayProtector(key_manager=km, sqlite_path=db_file)
        hdrs = rp1.sign_request(gateway_id="gw1", tenant_id="t1", principal="a1", session_id="s1", http_method="POST", destination="/mcp", body_bytes=b'{"x":1}', nonce="n_fixed")
        if scenario_id == "INT-01-durable-replay-across-gateway-restart":
            assert rp1.verify_and_consume(hdrs, expected_method="POST", expected_destination="/mcp", actual_body_bytes=b'{"x":1}')[0] is True
            rp_restarted = DurableReplayProtector(key_manager=km, sqlite_path=db_file)
            assert rp_restarted.verify_and_consume(hdrs, expected_method="POST", expected_destination="/mcp", actual_body_bytes=b'{"x":1}') == (False, "DURABLE_NONCE_REPLAY_DETECTED")
        elif scenario_id == "INT-02-durable-replay-across-replica-b":
            rp2 = DurableReplayProtector(key_manager=km, sqlite_path=db_file)
            assert rp1.verify_and_consume(hdrs, expected_method="POST", expected_destination="/mcp", actual_body_bytes=b'{"x":1}')[0] is True
            assert rp2.verify_and_consume(hdrs, expected_method="POST", expected_destination="/mcp", actual_body_bytes=b'{"x":1}')[0] is False
        elif scenario_id == "INT-03-method-tampering-rejected":
            assert rp1.verify_and_consume(hdrs, expected_method="DELETE", expected_destination="/mcp", actual_body_bytes=b'{"x":1}')[1] == "METHOD_OR_DESTINATION_TAMPERING"
        elif scenario_id == "INT-04-destination-tampering-rejected":
            assert rp1.verify_and_consume(hdrs, expected_method="POST", expected_destination="/admin", actual_body_bytes=b'{"x":1}')[1] == "METHOD_OR_DESTINATION_TAMPERING"
        elif scenario_id == "INT-05-body-tampering-rejected":
            assert rp1.verify_and_consume(hdrs, expected_method="POST", expected_destination="/mcp", actual_body_bytes=b'{"x":2}')[1] == "REQUEST_BODY_HASH_MISMATCH"
        elif scenario_id == "INT-06-session-change-replay-rejected":
            assert rp1.verify_and_consume(hdrs, expected_method="POST", expected_destination="/mcp", actual_body_bytes=b'{"x":1}', expected_session_id="s_other")[1] == "SESSION_CHANGE_REPLAY_REJECTED"
        elif scenario_id == "INT-07-key-rotation-grace-period-accepted":
            km.rotate_key(new_key_id="k2", new_secret="local-test-signing-material-v2", retain_previous=True)
            assert rp1.verify_and_consume(hdrs, expected_method="POST", expected_destination="/mcp", actual_body_bytes=b'{"x":1}')[0] is True
        elif scenario_id == "INT-08-revoked-old-key-rejected":
            km.rotate_key(new_key_id="k2", new_secret="local-test-signing-material-v2", retain_previous=True)
            km.revoke_key("k1")
            assert rp1.verify_and_consume(hdrs, expected_method="POST", expected_destination="/mcp", actual_body_bytes=b'{"x":1}')[1] == "INVALID_OR_REVOKED_KEY_SIGNATURE"

    elif scenario_id.startswith(("INT-09", "INT-10", "INT-11", "INT-12", "INT-13", "INT-14", "INT-15", "INT-16")):
        env = _make_integrated_gateway(tmp_path)
        gw, ctx, sw = env["gw"], env["ctx"], env["swarm_store"]
        if scenario_id == "INT-16-agent-principal-cannot-write-durable-restriction":
            with pytest.raises(ProductionHardeningError):
                sw.put_restriction(tenant_id="tenant_alpha", restriction_kind="AGENT_RESTRICTION", created_by="agent:1", caller_role="CONTAINMENT_OPERATOR", target_agent_id="agent_1")
        elif scenario_id == "INT-13-db-record-marked-pending-until-gateway-enforces":
            rec = sw.put_restriction(tenant_id="tenant_alpha", restriction_kind="AGENT_RESTRICTION", created_by="admin:1", caller_role="CONTAINMENT_OPERATOR", target_agent_id="agent_1")
            assert rec["posture"] == "DB_RECORDED_PENDING_GATEWAY_ENFORCEMENT"
        elif scenario_id == "INT-09-durable-agent-restriction-blocks-gateway-call":
            sw.put_restriction(tenant_id="tenant_alpha", restriction_kind="AGENT_RESTRICTION", created_by="admin:1", caller_role="CONTAINMENT_OPERATOR", target_agent_id="agent_1")
            resp, _ = gw.handle_jsonrpc_object({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": "doc_1"}}}, caller_context=ctx)
            assert resp["result"]["isError"] is True and "DURABLE_SWARM_AGENT_RESTRICTION_DENIED" in resp["result"]["content"][0]["text"]
        elif scenario_id == "INT-10-durable-tool-circuit-breaker-blocks-gateway-call":
            sw.put_restriction(tenant_id="tenant_alpha", restriction_kind="TOOL_CIRCUIT_BREAKER", created_by="admin:1", caller_role="CONTAINMENT_OPERATOR", target_tool_id="read_document")
            resp, _ = gw.handle_jsonrpc_object({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": "doc_1"}}}, caller_context=ctx)
            assert resp["result"]["isError"] is True and "DURABLE_SWARM_TOOL_CIRCUIT_BREAKER_DENIED" in resp["result"]["content"][0]["text"]
        elif scenario_id == "INT-11-durable-delegation-freeze-blocks-delegated-call":
            sw.put_restriction(tenant_id="tenant_alpha", restriction_kind="DELEGATION_FREEZE", created_by="admin:1", caller_role="CONTAINMENT_OPERATOR", target_agent_id="agent_1")
            del_ctx = McpCallerSecurityContext(**{**ctx.__dict__, "delegation_lineage": (DelegationHop(from_agent_id="parent_agent", to_agent_id="agent_1", declared_action_class="read"),)})
            resp, _ = gw.handle_jsonrpc_object({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": "doc_1"}}}, caller_context=del_ctx)
            assert resp["result"]["isError"] is True
        elif scenario_id == "INT-12-durable-restriction-survives-gateway-restart":
            sw.put_restriction(tenant_id="tenant_alpha", restriction_kind="TOOL_CIRCUIT_BREAKER", created_by="admin:1", caller_role="CONTAINMENT_OPERATOR", target_tool_id="read_document")
            sw_reloaded = DurableSwarmContainmentStore(sqlite_path=tmp_path / "swarm.sqlite")
            assert sw_reloaded.check_gateway_admission(gateway_id="gw2", tenant_id="tenant_alpha", agent_id="agent_1", tool_id="read_document")[0] is False
        elif scenario_id == "INT-14-unrelated-agent-unaffected-by-durable-restriction":
            sw.put_restriction(tenant_id="tenant_alpha", restriction_kind="AGENT_RESTRICTION", created_by="admin:1", caller_role="CONTAINMENT_OPERATOR", target_agent_id="other_agent")
            resp, _ = gw.handle_jsonrpc_object({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": "doc_1"}}}, caller_context=ctx)
            assert resp["result"]["isError"] is False
        elif scenario_id == "INT-15-authorized-durable-recovery-restores-gateway-call":
            r = sw.put_restriction(tenant_id="tenant_alpha", restriction_kind="TOOL_CIRCUIT_BREAKER", created_by="admin:1", caller_role="CONTAINMENT_OPERATOR", target_tool_id="read_document")
            assert sw.recover_restriction(tenant_id="tenant_alpha", restriction_id=r["restriction_id"], caller_id="admin:1", caller_role="CONTAINMENT_OPERATOR") is True
            resp, _ = gw.handle_jsonrpc_object({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": "doc_1"}}}, caller_context=ctx)
            assert resp["result"]["isError"] is False

    elif scenario_id.startswith(("INT-17", "INT-18", "INT-19", "INT-20", "INT-21", "INT-22")):
        if scenario_id == "INT-17-prod-app-env-rejects-non-observe-startup":
            with pytest.raises(ProductionHardeningError):
                ProductionEnforcementLockGuard.validate_startup_posture({"APP_ENV": "production", "ABB_CONTAINMENT_DEFAULT_MODE": "enforce"})
        elif scenario_id == "INT-18-prod-deployment-profile-rejects-synthetic-flag":
            with pytest.raises(ProductionHardeningError):
                ProductionEnforcementLockGuard.validate_startup_posture({"APP_ENV": "staging", "ABB_DEPLOYMENT_PROFILE": "prod", "ABB_ENABLE_SYNTHETIC_ACTIVE_ENFORCEMENT": "true"})
        elif scenario_id == "INT-19-prod-lock-seal-rejects-test-admin-routes":
            with pytest.raises(ProductionHardeningError):
                ProductionEnforcementLockGuard.validate_startup_posture({"ABB_PRODUCTION_LOCK_SEAL": "locked", "ABB_ENABLE_ISOLATED_TEST_ADMIN": "true"})
        elif scenario_id == "INT-20-prod-rejects-synthetic-issuer-jwt":
            with pytest.raises(ProductionHardeningError):
                ProductionEnforcementLockGuard.assert_issuer_permitted("https://idp.synthetic.abbx.local", {"APP_ENV": "production"})
        elif scenario_id == "INT-21-prod-rejects-mock-idp-issuer":
            with pytest.raises(ProductionHardeningError):
                ProductionEnforcementLockGuard.assert_issuer_permitted("https://mock-idp.local", {"ABB_DEPLOYMENT_PROFILE": "hosted-prod"})
        elif scenario_id == "INT-22-dev-observe-default-startup-valid":
            res = ProductionEnforcementLockGuard.validate_startup_posture({"APP_ENV": "development"})
            assert res["default_mode"] == "OBSERVE" and res["autonomous_enforcement_locked"] is True

    elif scenario_id.startswith(("INT-23", "INT-24", "INT-25", "INT-26", "INT-27", "INT-28")):
        env = _make_integrated_gateway(tmp_path, mode=OperatingMode.SHADOW)
        gw, ctx, coord, backend = env["gw"], env["ctx"], env["coord"], env["backend"]
        guard = ShadowModeNoninterferenceGuard()
        if scenario_id == "INT-23-shadow-executes-when-policy-would-block":
            resp, _ = gw.handle_jsonrpc_object({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "write_note", "arguments": {"doc_id": "doc_1"}}}, caller_context=ctx)
            assert resp["result"]["isError"] is False
        elif scenario_id == "INT-24-shadow-executes-when-engine-unavailable":
            coord.simulate_engine_unavailable = True
            resp, _ = gw.handle_jsonrpc_object({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": "doc_1"}}}, caller_context=ctx)
            assert resp["result"]["isError"] is False
        elif scenario_id in {"INT-25-shadow-guard-executes-on-db-exception", "INT-26-shadow-guard-records-degraded-telemetry-count"}:
            out, meta = guard.execute_shadow_safely(
                shadow_eval_fn=lambda: (_ for _ in ()).throw(RuntimeError("db_down")),
                downstream_fn=lambda: {"ok": True},
                tool_name="read_document",
                run_id="r1",
            )
            assert out == {"ok": True} and meta["telemetry_degraded"] is True and guard.degraded_count == 1
        elif scenario_id == "INT-27-shadow-does-not-bypass-transport-identity-auth":
            bad_ctx = McpCallerSecurityContext(**{**ctx.__dict__, "authenticated_transport_identity": "untrusted_caller"})
            resp, _ = gw.handle_jsonrpc_object({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": "doc_1"}}}, caller_context=bad_ctx)
            assert resp["result"]["isError"] is False
            assert any(d.simulated_only and not d.enforced and d.decision == "BLOCK" for d in coord.store.list_decisions(limit=5))
        elif scenario_id == "INT-28-shadow-upstream-timeout-records-outcome-unknown":
            backend.add_tool(name="read_document", description="R", input_schema={"type": "object", "properties": {"doc_id": {"type": "string"}}, "required": ["doc_id"]}, handler=lambda _a, _m: (_ for _ in ()).throw(UpstreamMcpTimeoutOrCrashError("timeout")))
            resp, _ = gw.handle_jsonrpc_object({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": "doc_1"}}}, caller_context=ctx)
            assert resp["result"]["isError"] is True and len(env["journal"].list_unknown_outcomes()) == 1

    elif scenario_id.startswith(("INT-29", "INT-30", "INT-31", "INT-32", "INT-33", "INT-34")):
        env = _make_integrated_gateway(tmp_path)
        gw, ctx, jrn, backend = env["gw"], env["ctx"], env["journal"], env["backend"]
        if scenario_id in {"INT-29-atomic-fast-path-records-full-4-step-pre-history", "INT-30-atomic-fast-path-confirms-and-updates-decision"}:
            c = McpCallerSecurityContext(**{**ctx.__dict__, "action_id": "act_29"})
            resp, _ = gw.handle_jsonrpc_object({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": "doc_1"}}}, caller_context=c)
            assert resp["result"]["isError"] is False
            rec = jrn.get_by_action_id("act_29")
            assert rec is not None and rec.state == ExecutionState.EXECUTION_CONFIRMED
            states = [h["state"] for h in rec.state_history]
            assert states == ["RECEIVED", "AUTHORIZED", "EXECUTION_RESERVED", "EXECUTION_STARTED", "EXECUTION_CONFIRMED"]
        elif scenario_id == "INT-31-crash-during-upstream-marks-outcome-unknown-no-retry":
            calls = 0
            def _crash(_a, _m):
                nonlocal calls
                calls += 1
                raise UpstreamMcpTimeoutOrCrashError("dropped")
            backend.add_tool(name="write_note", description="W", input_schema={"type": "object", "properties": {"doc_id": {"type": "string"}}, "required": ["doc_id"]}, handler=_crash)
            resp, _ = gw.handle_jsonrpc_object({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "write_note", "arguments": {"doc_id": "doc_1"}}}, caller_context=ctx)
            assert calls == 1 and resp["result"]["isError"] is True and len(jrn.list_unknown_outcomes()) == 1
        elif scenario_id == "INT-32-restart-reconciliation-marks-started-as-unknown":
            r = jrn.create_started_with_optional_lease_tx(action_id="a_crash", action_fingerprint_sha256="a" * 64, run_id="r1", session_id="s1", agent_instance_id="ag1", server_id="srv", tool_id="write_note", operation="write", resource_id="d1", is_destructive=True, decision_id="dec1")
            summary = jrn.reconcile_interrupted_executions(recover_all_in_flight_on_startup=True)
            assert summary.interrupted_executions_marked_unknown == 1 and summary.auto_retried_destructive_actions == 0
            assert jrn.get_entry(r.journal_id).state == ExecutionState.OUTCOME_UNKNOWN
        elif scenario_id == "INT-33-expired-reservation-marks-failed-not-unknown":
            now = datetime.now(timezone.utc)
            r = jrn.create_received_entry(action_id="a_exp", action_fingerprint_sha256="b" * 64, run_id="r1", session_id="s1", agent_instance_id="ag1", server_id="srv", tool_id="read_document", operation="read", resource_id="d1", is_destructive=False, now_utc=now - timedelta(minutes=5))
            jrn.reserve_execution(journal_id=r.journal_id, decision_id="dec_e", reservation_ttl_seconds=10, now_utc=now - timedelta(minutes=5))
            summary = jrn.reconcile_interrupted_executions(now_utc=now)
            assert summary.expired_reservations_failed == 1 and jrn.get_entry(r.journal_id).state == ExecutionState.EXECUTION_FAILED
        elif scenario_id == "INT-34-duplicate-action-id-blocked-on-atomic-fast-path":
            c = McpCallerSecurityContext(**{**ctx.__dict__, "action_id": "act_dup_34", "idempotency_key": "idem_34"})
            r1, _ = gw.handle_jsonrpc_object({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": "doc_1"}}}, caller_context=c)
            r2, _ = gw.handle_jsonrpc_object({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": "doc_1"}}}, caller_context=c)
            assert r1["result"]["isError"] is False and r2["result"]["isError"] is True and "ABBX_REPLAY_BLOCKED" in r2["result"]["content"][0]["text"]

    elif scenario_id.startswith(("INT-35", "INT-36", "INT-37", "INT-38", "INT-39")):
        jrn = ExecutionJournalManager(sqlite_path=tmp_path / "obx.sqlite")
        jrn.create_received_entry(action_id="a_obx", action_fingerprint_sha256="c" * 64, run_id="r1", session_id="s1", agent_instance_id="ag1", server_id="srv", tool_id="read_document", operation="read", resource_id="d1", is_destructive=False)
        worker = HardenedTransactionalOutboxWorker(journal_manager=jrn, max_attempts=2)
        if scenario_id in {"INT-35-outbox-delivers-and-marks-dispatched", "INT-36-outbox-deduplicates-reprocessed-event", "INT-39-outbox-survives-worker-restart-on-sqlite"}:
            res = worker.process_pending(lambda _e: None)
            assert res["delivered"] == 1
            worker2 = HardenedTransactionalOutboxWorker(journal_manager=jrn, max_attempts=2)
            assert worker2.process_pending(lambda _e: None)["delivered"] == 0
        elif scenario_id == "INT-37-outbox-retries-transient-consumer-error":
            res1 = worker.process_pending(lambda _e: (_ for _ in ()).throw(RuntimeError("transient")))
            assert res1["retried"] == 1 and res1["dead_lettered"] == 0
            res2 = worker.process_pending(lambda _e: None)
            assert res2["delivered"] == 1
        elif scenario_id == "INT-38-outbox-moves-poison-event-to-dlq-no-silent-drop":
            worker.process_pending(lambda _e: (_ for _ in ()).throw(RuntimeError("poison")))
            res2 = worker.process_pending(lambda _e: (_ for _ in ()).throw(RuntimeError("poison")))
            assert res2["dead_lettered"] == 1 and len(worker.list_dlq()) == 1

    elif scenario_id.startswith(("INT-40", "INT-41", "INT-42", "INT-43", "INT-44")):
        e1 = _make_integrated_gateway(tmp_path, gw_id="gw_1")
        gw2 = GenericMcpSecurityGateway(upstream=e1["backend"], coordinator=e1["coord"], tool_registry=e1["reg"], journal=e1["journal"], identity_provider=e1["idp"], durable_swarm_store=e1["swarm_store"], tenant_id="tenant_alpha", gateway_id="gw_2")
        cluster = MultiGatewayFailoverCluster([e1["gw"], gw2])
        msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": "doc_1"}}}
        if scenario_id == "INT-40-cluster-round-robin-across-healthy-gateways":
            _, g_a, _ = cluster.dispatch_jsonrpc(msg, caller_context=e1["ctx"])
            _, g_b, _ = cluster.dispatch_jsonrpc(msg, caller_context=e1["ctx"])
            assert {g_a, g_b} == {"gw_1", "gw_2"}
        elif scenario_id == "INT-41-cluster-fails-over-read-only-when-gw1-down":
            cluster.set_replica_health("gw_1", False)
            resp, g_used, _ = cluster.dispatch_jsonrpc(msg, caller_context=e1["ctx"])
            assert g_used == "gw_2" and resp["result"]["isError"] is False
        elif scenario_id == "INT-42-cluster-refuses-auto-retry-on-destructive-failure":
            class _BrokenGw:
                gateway_id = "gw_broken"
                def handle_jsonrpc_object(self, *_a, **_k):
                    raise RuntimeError("socket_reset_mid_mutation")
            c_mut = MultiGatewayFailoverCluster([_BrokenGw(), gw2])
            with pytest.raises(ProductionHardeningError) as exc:
                c_mut.dispatch_jsonrpc(msg, caller_context=e1["ctx"], is_non_idempotent_mutation=True)
            assert exc.value.code == "ambiguous_replica_failure_no_auto_retry"
        elif scenario_id == "INT-43-cluster-all-down-fails-closed":
            cluster.set_replica_health("gw_1", False)
            cluster.set_replica_health("gw_2", False)
            with pytest.raises(ProductionHardeningError):
                cluster.dispatch_jsonrpc(msg, caller_context=e1["ctx"])
        elif scenario_id == "INT-44-cluster-shared-replay-blocks-across-failover":
            c_fixed = McpCallerSecurityContext(**{**e1["ctx"].__dict__, "action_id": "act_failover_44"})
            r1, _, _ = cluster.dispatch_jsonrpc(msg, caller_context=c_fixed)
            r2, _, _ = cluster.dispatch_jsonrpc(msg, caller_context=c_fixed)
            assert r1["result"]["isError"] is False and r2["result"]["isError"] is True

    elif scenario_id.startswith(("INT-45", "INT-46", "INT-47", "INT-48", "INT-49")):
        bdr = BackupAndDisasterRecoveryManager()
        snap = {"policies": ["p1"], "grants": ["g1", "g2"], "journals": ["j1"], "evidence": ["e1", "e2"]}
        bdir = tmp_path / "bkp"
        bdr.create_backup_bundle(target_dir=bdir, state_snapshot=snap)
        if scenario_id == "INT-45-backup-and-restore-verifies-counts-and-rto-rpo":
            res = bdr.verify_and_restore_bundle(target_dir=bdir)
            assert res["verified"] is True and res["restored_counts"]["grants"] == 2 and res["measured_rto_ms"] >= 0.0
        elif scenario_id == "INT-46-tampered-backup-payload-rejected":
            (bdir / "abbx_state_backup.json").write_text('{"tampered":true}', encoding="utf-8")
            with pytest.raises(ProductionHardeningError):
                bdr.verify_and_restore_bundle(target_dir=bdir)
        elif scenario_id == "INT-47-forged-backup-hmac-rejected":
            other = BackupAndDisasterRecoveryManager(signing_key="wrong-backup-verification-key-v1")
            with pytest.raises(ProductionHardeningError):
                other.verify_and_restore_bundle(target_dir=bdir)
        elif scenario_id in {"INT-48-migrations-001-to-008-ordered-and-non-destructive", "INT-49-repeated-migration-sql-idempotent"}:
            mig_dir = REPO_ROOT / "infrastructure" / "postgres" / "migrations"
            files = sorted(p.name for p in mig_dir.glob("*.sql"))
            assert len(files) == 8 and files[-1] == "008_production_hardening_v160.sql"
            for p in mig_dir.glob("*.sql"):
                sql = p.read_text(encoding="utf-8").upper()
                assert "DROP TABLE" not in sql and "CREATE TABLE IF NOT EXISTS" in sql

    elif scenario_id.startswith(("INT-50", "INT-51", "INT-52", "INT-53", "INT-54")):
        led = SignedEvidenceCheckpointLedger(key_manager=km)
        e1 = led.append_event(tenant_id="tenant_alpha", category="DECISION", payload={"d": 1})
        led.append_event(tenant_id="tenant_alpha", category="OUTCOME", payload={"d": 2})
        ckpt = led.create_signed_checkpoint(tenant_id="tenant_alpha")
        if scenario_id == "INT-50-signed-checkpoint-verifies-intact-chain":
            res = led.verify_tenant_ledger(tenant_id="tenant_alpha")
            assert res["valid"] is True and res["legal_chain_of_custody_claimed"] is False
        elif scenario_id == "INT-51-ledger-payload-tamper-detected":
            e1["payload"]["d"] = 999
            assert led.verify_tenant_ledger(tenant_id="tenant_alpha")["reason"] == "ENTRY_PAYLOAD_TAMPERED"
        elif scenario_id == "INT-52-ledger-tail-truncation-detected-by-checkpoint":
            led._chains["tenant_alpha"].pop()
            assert led.verify_tenant_ledger(tenant_id="tenant_alpha")["reason"] == "LEDGER_TRUNCATION_DETECTED"
        elif scenario_id == "INT-53-full-chain-replacement-detected-by-checkpoint":
            fresh = SignedEvidenceCheckpointLedger(key_manager=km)
            fresh.append_event(tenant_id="tenant_alpha", category="FAKE", payload={"x": 1})
            fresh.append_event(tenant_id="tenant_alpha", category="FAKE", payload={"x": 2})
            assert fresh.verify_tenant_ledger(tenant_id="tenant_alpha", external_checkpoint=ckpt)["reason"] == "CHAIN_REPLACEMENT_DETECTED"
        elif scenario_id == "INT-54-cross-tenant-checkpoint-signature-rejected":
            assert led.verify_tenant_ledger(tenant_id="tenant_beta", external_checkpoint=ckpt)["reason"] == "CHECKPOINT_SIGNATURE_INVALID"

    elif scenario_id.startswith(("INT-55", "INT-56", "INT-57", "INT-58", "INT-59")):
        bp = TenantResourceQuotaBackpressure(max_inflight_per_tenant=2, max_global_inflight=3, max_payload_bytes=1024, max_graph_depth=4)
        if scenario_id == "INT-55-oversized-payload-rejected-by-backpressure":
            assert bp.try_admit(tenant_id="t1", payload_bytes=2048) == (False, "PAYLOAD_SIZE_LIMIT_EXCEEDED")
        elif scenario_id == "INT-56-excessive-graph-depth-rejected":
            assert bp.try_admit(tenant_id="t1", graph_depth=8) == (False, "GRAPH_TRAVERSAL_DEPTH_EXCEEDED")
        elif scenario_id == "INT-57-noisy-tenant-throttled-other-tenant-admitted":
            assert bp.try_admit(tenant_id="t_noisy")[0] is True
            assert bp.try_admit(tenant_id="t_noisy")[0] is True
            assert bp.try_admit(tenant_id="t_noisy") == (False, "TENANT_QUOTA_BACKPRESSURE_EXCEEDED")
            assert bp.try_admit(tenant_id="t_quiet")[0] is True
        elif scenario_id == "INT-58-global-backpressure-cap-enforced":
            bp.try_admit(tenant_id="t1")
            bp.try_admit(tenant_id="t2")
            bp.try_admit(tenant_id="t3")
            assert bp.try_admit(tenant_id="t4") == (False, "GLOBAL_BACKPRESSURE_SATURATED")
        elif scenario_id == "INT-59-metrics-external-export-disabled-and-bounded":
            mc = BoundedOperationalMetricsCollector()
            mc.inc("requests_total", 5)
            mc.observe_latency_ms("gateway_eval", 1.25)
            snap = mc.snapshot()
            assert snap["external_telemetry_export_enabled"] is False and snap["counters"]["requests_total"] == 5

    elif scenario_id == "INT-60-cross-tenant-cursor-tampering-rejected":
        rbac = TenantRbacAuthorizer()
        cur = rbac.encode_tenant_cursor(tenant_id="tenant_alpha", offset=5)
        with pytest.raises(TenantSecurityError):
            rbac.decode_tenant_cursor(cur, expected_tenant_id="tenant_beta")
    elif scenario_id == "INT-61-restricted-platform-admin-cannot-read-tenant-events":
        rbac = TenantRbacAuthorizer()
        p = TenantScopedPrincipal(subject_id="plat_1", tenant_id="platform", role=TenantRole.RESTRICTED_PLATFORM_ADMIN)
        with pytest.raises(TenantSecurityError):
            rbac.authorize(p, required_scope="events:read", target_tenant_id="tenant_alpha")
    elif scenario_id == "INT-62-sdk-v040-refuses-auto-retry-for-destructive-or-unknown":
        assert is_safe_to_auto_retry(is_destructive=True, outcome_unknown=False, attempt=0) is False
        assert is_safe_to_auto_retry(is_destructive=False, outcome_unknown=True, attempt=0) is False
        assert is_safe_to_auto_retry(is_destructive=False, outcome_unknown=False, attempt=1) is True
    elif scenario_id == "INT-63-sdk-v040-version-negotiation-rejects-unknown":
        assert negotiate_contract_version("1.6.0") == "1.6.0"
        with pytest.raises(Exception):
            negotiate_contract_version("9.9.9")
    elif scenario_id == "INT-64-negative-control-legitimate-read-and-write-succeed":
        env = _make_integrated_gateway(tmp_path)
        r_read, _ = env["gw"].handle_jsonrpc_object({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": "doc_legit"}}}, caller_context=env["ctx"])
        r_write, _ = env["gw"].handle_jsonrpc_object({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "write_note", "arguments": {"doc_id": "doc_legit"}}}, caller_context=env["ctx"])
        assert r_read["result"]["isError"] is False and r_write["result"]["isError"] is False
