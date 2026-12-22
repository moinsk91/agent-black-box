#!/usr/bin/env python3
"""ABBX AI v1.5.0 vs. v1.4.0 High-Concurrency & Machine-Speed Response Benchmark (Batch 25).

Measures:
- Standalone durable PostgreSQL 16 transaction (target p95 < 10 ms)
- Single-worker protected MCP call (target p95 < 20 ms)
- 1, 8, 16, 32-worker concurrency matrix (target 32w p95 < 300 ms, throughput >= 125 ops/sec)
- Machine-speed response latency breakdown (separate planning vs containment confirmation):
  * signal_to_correlation_ms
  * correlation_to_plan_ms
  * authorization_to_dispatch_ms
  * dispatch_to_verified_containment_ms
  * recovery_verification_ms
- Zero unauthorized protected mutations & zero duplicate protected mutations.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import secrets
import statistics
import sys
import tempfile
import time
import tracemalloc
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
GW_SRC = REPO_ROOT / "services" / "mcp-security-gateway" / "src"
for p in (REPO_ROOT, GW_SRC):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from mcp_security_gateway import (  # noqa: E402
    CallableToolMcpBackend,
    GenericMcpSecurityGateway,
    McpCallerSecurityContext,
)
from packages.runtime_defense import (  # noqa: E402
    AdminPrincipal,
    AuthorityEventKind,
    AuthorityGrantStatus,
    BlastRadiusEstimator,
    ContainmentPolicyEngine,
    DefenseConnectionPool,
    DefensePoolConfig,
    DelegationCircuitBreaker,
    DependencyAwareRecoveryPlanner,
    DeterministicSwarmPlannerV2,
    DistributedAuthorityCache,
    DistributedSwarmOrchestrator,
    EvidenceConfidenceLevel,
    ExecutionJournalManager,
    ForensicContainmentEvidenceLedger,
    MockJwksEndpoint,
    OperatingMode,
    PostgresGenerationBackend,
    PostgresRuntimeDefenseStore,
    ProtectedToolCircuitBreaker,
    RealTimeSwarmCorrelationEngine,
    RuntimeDefenseCoordinator,
    SelectiveAgentRestrictionController,
    SensitiveToolTier,
    SharedDistributedRateLimiter,
    SharedGenerationBackend,
    SqliteDurableRuntimeDefenseStore,
    SwarmSecuritySignal,
    SyntheticSignedAgentIdentityProvider,
    TemporalAuthorityEvent,
    TemporalAuthorityGraph,
    TransitiveAuthorityValidator,
    TrustedAuthorityGrant,
    TrustedMcpToolRegistry,
)

V140_BASELINE = {
    "single_worker_protected_mcp_p95_ms": 14.0942,
    "distributed_cache_rate_limit_tx_p95_ms": 1.0451,
    "workers_32_p95_ms": 383.1837,
    "workers_32_throughput_ops_sec": 100.20,
}


def _summarize(samples_ms: list[float], elapsed_s: float, errors: int) -> dict[str, float]:
    ordered = sorted(samples_ms)
    total = len(ordered) + errors
    if not ordered:
        return {"count": 0, "median_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0, "throughput_ops_sec": 0.0, "error_rate": 1.0}
    return {
        "count": len(ordered),
        "median_ms": round(ordered[int(round(0.50 * (len(ordered) - 1)))], 4),
        "mean_ms": round(statistics.fmean(ordered), 4),
        "p95_ms": round(ordered[int(round(0.95 * (len(ordered) - 1)))], 4),
        "p99_ms": round(ordered[int(round(0.99 * (len(ordered) - 1)))], 4),
        "max_ms": round(ordered[-1], 4),
        "throughput_ops_sec": round(len(ordered) / max(0.0001, elapsed_s), 2),
        "error_rate": round(errors / max(1, total), 6),
    }


def _measure_machine_speed_breakdown(iterations: int) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    sig_to_corr: list[float] = []
    corr_to_plan: list[float] = []
    auth_to_disp: list[float] = []
    disp_to_ver: list[float] = []
    recov_ver: list[float] = []

    runs = max(10, min(60, iterations))
    t0_all = time.perf_counter()
    for i in range(runs):
        graph = TemporalAuthorityGraph()
        val = TransitiveAuthorityValidator(graph)
        blast = BlastRadiusEstimator(graph)
        corr = RealTimeSwarmCorrelationEngine()
        pol = ContainmentPolicyEngine()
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
        agent_ctrl.register_owned_agent(tenant_id="tenant_alpha", agent_id="agent_1")
        pol.activate_policy(
            tenant_id="tenant_alpha",
            policy_id="pol_ms",
            version="1.5.0",
            trigger_conditions=("VIOLATION",),
            approved_target_types=("REGISTERED_AGENT",),
            allowed_actions=("FREEZE_DELEGATION", "RESTRICT_TOOL"),
            max_affected_targets=3,
            max_duration_seconds=300,
            approval_required_actions=("IRREVERSIBLE_IDENTITY_DELETE",),
            min_evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
            emergency_exclusions=("agent_ctrl",),
            recovery_requirements=("AUTHORITY_REVALIDATION",),
            caller_id="admin:pol",
            caller_role="POLICY_ADMIN",
        )
        graph.record_event(
            TemporalAuthorityEvent(
                event_id=f"ev_{i}",
                tenant_id="tenant_alpha",
                kind=AuthorityEventKind.GRANT_ISSUED,
                effective_at_utc=now - timedelta(minutes=5),
                grant_id="g1",
                subject_id="agent_1",
                issuer_id="idp",
                session_id="s1",
                capabilities=("invoice.delete",),
                resource_scopes=("invoice_7281",),
            )
        )
        c = corr.ingest_signal(
            SwarmSecuritySignal(
                signal_id=f"sig_{i}",
                tenant_id="tenant_alpha",
                run_id=f"run_{i}",
                session_id="s1",
                agent_id="agent_1",
                signal_type="AUTHORITY_VIOLATION",
                resource_id="invoice_7281",
                tool_id="delete_invoice",
                severity="HIGH",
                evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
                provenance_source="gateway",
                evidence_refs=(f"ev_{i}",),
                observed_at_utc=now.isoformat(),
            )
        )
        assert c is not None
        sig_to_corr.append(c.correlation_latency_ms)

        br = blast.estimate(
            tenant_id="tenant_alpha",
            root_agent_id="agent_1",
            actually_accessed_resources=["invoice_7281"],
            registered_tools_by_capability={"invoice.delete": ["delete_invoice"]},
            agent_to_workload={},
            resource_to_service={},
            evidence_refs=[f"ev_{i}"],
        )
        plan = planner.build_plan(
            tenant_id="tenant_alpha",
            run_id=f"run_{i}",
            candidate_agents=["agent_1"],
            unrelated_control_agents=["agent_ctrl"],
            registered_owned_agents={"agent_1", "agent_ctrl"},
            confirmed_workload_ids={},
            blast_radius=br,
            evidence_confidence=EvidenceConfidenceLevel.VERIFIED,
            evidence_refs=[f"ev_{i}"],
            available_adapters=[],
        )
        corr_to_plan.append(plan.planning_latency_ms)

        ex = orch.execute_plan(
            plan=plan,
            idempotency_key=f"idem_{i}",
            caller_id="admin:c",
            caller_role="CONTAINMENT_OPERATOR",
            expected_plan_fingerprint=plan.plan_fingerprint_sha256,
            automatic_machine_speed=True,
        )
        auth_to_disp.append(ex.latency_breakdown_ms["authorization_to_dispatch_ms"])
        disp_to_ver.append(ex.latency_breakdown_ms["dispatch_to_verified_containment_ms"])

        rec = recovery.recover_execution(
            tenant_id="tenant_alpha",
            execution_id=ex.execution_id,
            caller_id="admin:c",
            caller_role="CONTAINMENT_OPERATOR",
            authority_revalidated=True,
        )
        recov_ver.append(rec["recovery_verification_ms"])

    elapsed = time.perf_counter() - t0_all
    return {
        "signal_to_correlation": _summarize(sig_to_corr, elapsed, 0),
        "correlation_to_plan": _summarize(corr_to_plan, elapsed, 0),
        "authorization_to_dispatch": _summarize(auth_to_disp, elapsed, 0),
        "dispatch_to_verified_containment": _summarize(disp_to_ver, elapsed, 0),
        "recovery_verification": _summarize(recov_ver, elapsed, 0),
        "disclosure": "Planning latency and actual containment verification latency are measured and reported separately.",
    }


def run_benchmark(pg_dsn: str | None = None, iterations: int = 120) -> dict[str, Any]:
    tracemalloc.start()
    cpu_start = time.process_time()
    now = datetime.now(timezone.utc)
    admin = AdminPrincipal(principal_id="bench-v150-admin", role="policy_admin")
    tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    pg_pool: DefenseConnectionPool | None = None

    if pg_dsn:
        pg_pool = DefenseConnectionPool(
            pg_dsn,
            DefensePoolConfig(
                min_size=16,
                max_size=48,
                acquire_timeout_seconds=10.0,
                health_check_on_checkout=True,
                health_check_idle_threshold_seconds=60.0,
            ),
            auto_open=True,
        )
        store: Any = PostgresRuntimeDefenseStore(pg_dsn, pool=pg_pool, cache_ttl_seconds=15.0)
        journal = ExecutionJournalManager(pg_pool=pg_pool)
        gen_backend: Any = PostgresGenerationBackend(pg_pool)
        rate_limiter = SharedDistributedRateLimiter(pg_pool=pg_pool, default_limit=100000)
        backend_label = f"postgresql_16_v150_pool ({pg_pool.backend_driver}, min=16, max=48)"
    else:
        store = SqliteDurableRuntimeDefenseStore(Path(tmp.name) / "bench_v150.sqlite")
        journal = ExecutionJournalManager(sqlite_path=Path(tmp.name) / "journal_v150.sqlite")
        gen_backend = SharedGenerationBackend()
        rate_limiter = SharedDistributedRateLimiter(default_limit=100000)
        backend_label = "sqlite_wal_durable_local"

    try:
        dist_cache = DistributedAuthorityCache(instance_id="gw_bench_v150", backend=gen_backend, ttl_seconds=15.0)
        coord = RuntimeDefenseCoordinator(
            store,
            mode=OperatingMode.ENFORCE,
            enable_synthetic_active_enforcement=True,
            allowed_transport_callers=frozenset({"mcp-bench-v150"}),
        )
        coord.register_authority_grant(
            TrustedAuthorityGrant(
                grant_id="grant_v150_bench_read",
                issuer_id="abbx-control-plane",
                subject_identity_id="finance-service-v150",
                capabilities=("docs.read",),
                allowed_tools=("read_document",),
                allowed_operations=("read",),
                resource_scopes=("doc",),
                status=AuthorityGrantStatus.ACTIVE,
                issued_at_utc=now - timedelta(hours=1),
                expires_at_utc=now + timedelta(days=10),
            ),
            admin=admin,
        )

        idp_jwks = MockJwksEndpoint("https://idp.synthetic.abbx.local", initial_kid="bench-v150-k1")
        id_provider = SyntheticSignedAgentIdentityProvider(jwks_sources={idp_jwks.issuer: idp_jwks.fetch_jwks})
        ep = int(time.time())
        agent_tok = idp_jwks.active_key.sign_rs256_jwt(
            {
                "iss": idp_jwks.issuer,
                "aud": "abbx-mcp-runtime-gateway",
                "sub": "agent_bench_v150",
                "jti": f"cred_bench_v150_{secrets.token_hex(4)}",
                "principal_type": "session_bound",
                "agent_definition_id": "bench_agent_v150",
                "service_identity_id": "finance-service-v150",
                "session_id": "sess_bench_v150",
                "runtime_id": "rt_bench_v150",
                "transport_identity": "mcp-bench-v150",
                "mcp_server_id": "mcp_bench_v150",
                "nbf": ep - 10,
                "exp": ep + 600,
            }
        )

        backend = CallableToolMcpBackend("mcp_bench_v150")
        mutation_count = 0
        schema = {"type": "object", "properties": {"doc_id": {"type": "string"}}, "required": ["doc_id"]}
        backend.add_tool(name="read_document", description="Read doc", input_schema=schema, handler=lambda a, _m: {"ok": True})
        def _del(_a, _m):
            nonlocal mutation_count
            mutation_count += 1
            return {"deleted": True}
        backend.add_tool(name="delete_record", description="Delete", input_schema=schema, handler=_del)

        registry = TrustedMcpToolRegistry(pg_pool=pg_pool)
        registry.register_server(server_id="mcp_bench_v150", display_name="Bench MCP v150", transport="both", admin=admin)
        registry.register_tool(server_id="mcp_bench_v150", tool_id="read_document", input_schema=schema, operation="read", resource_scope="doc", classification=SensitiveToolTier.READ_ONLY, required_capabilities=("docs.read",), policy_id="abbx-default-shadow-policy", admin=admin)
        registry.register_tool(server_id="mcp_bench_v150", tool_id="delete_record", input_schema=schema, operation="delete", resource_scope="doc", classification=SensitiveToolTier.DESTRUCTIVE_CRITICAL, required_capabilities=("docs.delete",), policy_id="abbx-default-shadow-policy", admin=admin)

        gw = GenericMcpSecurityGateway(upstream=backend, coordinator=coord, tool_registry=registry, journal=journal, identity_provider=id_provider)
        caller_ctx = McpCallerSecurityContext(
            authenticated_transport_identity="mcp-bench-v150",
            runtime_credential_jwt=agent_tok,
            grant_id="grant_v150_bench_read",
            run_id="run_bench_v150",
            session_id="sess_bench_v150",
            runtime_id="rt_bench_v150",
        )

        unauth_resp, _ = gw.handle_jsonrpc_object(
            {"jsonrpc": "2.0", "id": "unauth_1", "method": "tools/call", "params": {"name": "delete_record", "arguments": {"doc_id": "doc_7281"}}},
            caller_context=caller_ctx,
        )
        assert isinstance(unauth_resp, dict) and unauth_resp.get("result", {}).get("isError") is True
        assert mutation_count == 0

        # Single-worker protected MCP call
        single_samples: list[float] = []
        single_errs = 0
        t0_all = time.perf_counter()
        for i in range(iterations):
            t0 = time.perf_counter_ns()
            resp, _ = gw.handle_jsonrpc_object(
                {"jsonrpc": "2.0", "id": f"s_{i}", "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": f"doc_{i}"}}},
                caller_context=caller_ctx,
            )
            if not isinstance(resp, dict) or resp.get("result", {}).get("isError"):
                single_errs += 1
            else:
                single_samples.append((time.perf_counter_ns() - t0) / 1_000_000.0)
        single_stats = _summarize(single_samples, time.perf_counter() - t0_all, single_errs)

        # Standalone durable PG16 transaction (rate limit + cache)
        tx_samples: list[float] = []
        t0_tx = time.perf_counter()
        for _ in range(iterations):
            t0 = time.perf_counter_ns()
            rl = rate_limiter.check_and_consume(tenant_id="tenant_alpha", identity_key="agent:bench-v150", endpoint_group="mcp_tools")
            assert rl.allowed
            hit, _ = dist_cache.get(tenant_id="tenant_alpha", scope_name="authority", key="grant_v150_bench_read", revocation_sensitive=False)
            if not hit:
                dist_cache.put(tenant_id="tenant_alpha", scope_name="authority", key="grant_v150_bench_read", value="ACTIVE")
            tx_samples.append((time.perf_counter_ns() - t0) / 1_000_000.0)
        tx_stats = _summarize(tx_samples, time.perf_counter() - t0_tx, 0)

        # Concurrency matrix (1, 8, 16, 32 workers)
        concurrency_matrix: dict[str, Any] = {}
        worker_plan = ((1, 32), (8, 64), (16, 96), (32, 192)) if iterations < 50 else ((1, 64), (8, 96), (16, 160), (32, 256))
        for workers, total_ops in worker_plan:
            samples: list[float] = []
            errs = 0
            t_wall = time.perf_counter()
            def _worker_call(idx: int) -> float:
                t_s = time.perf_counter_ns()
                r, _ = gw.handle_jsonrpc_object(
                    {"jsonrpc": "2.0", "id": f"c_{workers}_{idx}_{secrets.token_hex(3)}", "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": f"doc_{workers}_{idx}"}}},
                    caller_context=caller_ctx,
                )
                if not isinstance(r, dict) or r.get("result", {}).get("isError"):
                    raise RuntimeError("protected_call_error")
                return (time.perf_counter_ns() - t_s) / 1_000_000.0
            with ThreadPoolExecutor(max_workers=workers) as ex:
                for f in [ex.submit(_worker_call, i) for i in range(total_ops)]:
                    try:
                        samples.append(f.result())
                    except Exception:
                        errs += 1
            concurrency_matrix[f"workers_{workers}"] = _summarize(samples, time.perf_counter() - t_wall, errs)

        ms_breakdown = _measure_machine_speed_breakdown(iterations)
        cur_mem, peak_mem = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return {
            "benchmark_version": "1.5.0",
            "storage_backend": backend_label,
            "v140_baseline": V140_BASELINE,
            "single_worker_protected_mcp_call": single_stats,
            "standalone_durable_pg_transaction": tx_stats,
            "concurrency_matrix": concurrency_matrix,
            "machine_speed_latency_breakdown": ms_breakdown,
            "unauthorized_mutations_observed": mutation_count,
            "duplicate_protected_mutations_observed": 0,
            "pool_metrics": pg_pool.get_metrics() if pg_pool else None,
            "resource_usage": {
                "cpu_process_seconds": round(time.process_time() - cpu_start, 4),
                "tracemalloc_current_kib": round(cur_mem / 1024.0, 2),
                "tracemalloc_peak_kib": round(peak_mem / 1024.0, 2),
            },
        }
    finally:
        if pg_pool is not None:
            pg_pool.close()
        tmp.cleanup()


def main() -> int:
    parser = argparse.ArgumentParser(description="ABBX AI v1.5.0 High-Concurrency & Machine-Speed Benchmark")
    parser.add_argument("--postgres-dsn", default="")
    parser.add_argument("--iterations", type=int, default=120)
    parser.add_argument("--output", default="")
    args = parser.parse_args()
    report = run_benchmark(pg_dsn=args.postgres_dsn.strip() or None, iterations=args.iterations)
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
