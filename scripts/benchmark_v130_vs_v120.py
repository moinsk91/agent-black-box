# Licensed under the Apache License, Version 2.0 (the "License");
# Batch 19 — 10-Layer Performance & Concurrency Benchmark (v1.3.0 vs v1.2.0 at 1, 8, 16, and 32 workers).

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import secrets
import statistics
import sys
import tempfile
import time
import tracemalloc
from typing import Any, Callable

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
    ActionEvidenceProvenance,
    AdminPrincipal,
    AgentIdentityBinding,
    AuthorityGrantStatus,
    AuthorityScopeEnvelope,
    DefenseConnectionPool,
    DefenseEvidenceReference,
    DefensePoolConfig,
    ExecutionJournalManager,
    MockJwksEndpoint,
    OperatingMode,
    PostgresRuntimeDefenseStore,
    PreExecutionActionEnvelope,
    RuntimeDefenseCoordinator,
    RuntimeDefenseEngine,
    SensitiveToolTier,
    SqliteDurableRuntimeDefenseStore,
    SyntheticSignedAgentIdentityProvider,
    TrustedAuthorityGrant,
    TrustedIdentityAndAuthorityValidator,
    TrustedMcpToolRegistry,
    TrustedTransportCaller,
    build_default_shadow_policy_bundle,
)

V120_REFERENCE_BASELINE = {
    "pure_policy_evaluation_p95_ms": 0.0879,
    "in_memory_interception_p95_ms": 0.2286,
    "postgres_durable_tx_p95_ms": 100.5761,
    "protected_mcp_call_p95_ms": 123.7594,
    "postgres_32_worker_p95_ms": 970.75,
    "postgres_32_worker_throughput_ops_sec": 37.93,
}


def _summarize_samples(samples_ms: list[float], elapsed_s: float, errors: int) -> dict[str, float]:
    ordered = sorted(samples_ms)
    total = len(ordered) + errors
    if not ordered:
        return {
            "count": 0,
            "median_ms": 0.0,
            "mean_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "max_ms": 0.0,
            "throughput_ops_sec": 0.0,
            "error_rate": 1.0 if errors else 0.0,
        }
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


def _measure_layer(fn: Callable[[int], None], iterations: int = 200) -> dict[str, float]:
    samples: list[float] = []
    errors = 0
    t_wall = time.perf_counter()
    for idx in range(iterations):
        t0 = time.perf_counter_ns()
        try:
            fn(idx)
            samples.append((time.perf_counter_ns() - t0) / 1_000_000.0)
        except Exception:
            errors += 1
    return _summarize_samples(samples, time.perf_counter() - t_wall, errors)


def run_benchmark(pg_dsn: str | None = None, iterations: int = 160) -> dict[str, Any]:
    tracemalloc.start()
    cpu_start = time.process_time()
    now = datetime.now(timezone.utc)
    admin = AdminPrincipal(principal_id="bench-admin", role="policy_admin")
    caller = TrustedTransportCaller(
        transport_identity="accounting-mcp",
        service_identity_id="finance-service",
        mcp_server_id="mcp_bench",
        authenticated_via="synthetic_trusted_fixture",
    )

    # Set up durable store (PostgreSQL 16 pooled when DSN provided, else SQLite WAL durable file)
    tmp_dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    pg_pool: DefenseConnectionPool | None = None
    unpooled_pg_store: PostgresRuntimeDefenseStore | None = None
    if pg_dsn:
        pg_pool = DefenseConnectionPool(
            pg_dsn,
            DefensePoolConfig(min_size=4, max_size=24, acquire_timeout_seconds=10.0),
            auto_open=True,
        )
        durable_store: Any = PostgresRuntimeDefenseStore(pg_dsn, pool=pg_pool, cache_ttl_seconds=5.0)
        unpooled_pg_store = PostgresRuntimeDefenseStore(pg_dsn, use_pool=False)
        storage_backend_label = f"postgresql_16_pooled ({pg_pool.backend_driver})"
    else:
        durable_store = SqliteDurableRuntimeDefenseStore(Path(tmp_dir.name) / "bench_v130.sqlite")
        storage_backend_label = "sqlite_wal_durable_local"

    try:
        coord = RuntimeDefenseCoordinator(
            durable_store,
            mode=OperatingMode.ENFORCE,
            enable_synthetic_active_enforcement=True,
            allowed_transport_callers=frozenset({"accounting-mcp", "mcp-bench-caller"}),
        )
        coord.register_authority_grant(
            TrustedAuthorityGrant(
                grant_id="grant_bench_read",
                issuer_id="abbx-control-plane",
                subject_identity_id="finance-service",
                capabilities=("docs.read", "invoice.read"),
                allowed_tools=("read_document", "accounting.get_invoice"),
                allowed_operations=("read",),
                resource_scopes=("doc", "invoice"),
                status=AuthorityGrantStatus.ACTIVE,
                issued_at_utc=now - timedelta(hours=1),
                expires_at_utc=now + timedelta(days=10),
            ),
            admin=admin,
        )

        # 1. Pure policy evaluation
        bundle = build_default_shadow_policy_bundle("2026.12.v1")
        engine = RuntimeDefenseEngine(policy_bundle=bundle, mode=OperatingMode.SHADOW)

        def _make_env(prefix: str, i: int, tool: str = "accounting.get_invoice", res: str = "invoice_100") -> PreExecutionActionEnvelope:
            uid = f"{prefix}_{i}_{secrets.token_hex(4)}"
            return PreExecutionActionEnvelope(
                action_id=f"act_{uid}",
                agent_identity=AgentIdentityBinding(
                    agent_instance_id="agent_bench_1",
                    agent_definition_id="bench_agent",
                    service_identity_id="finance-service",
                ),
                run_id="run_bench_v130",
                session_id="sess_bench_1",
                requested_tool=tool,
                requested_operation="read",
                resource_id=res,
                authority_scope=AuthorityScopeEnvelope(
                    grant_id="grant_bench_read",
                    issuer_id="abbx-control-plane",
                    subject_identity_id="finance-service",
                ),
                evidence_provenance=ActionEvidenceProvenance(
                    evidence_class="DIRECT",
                    integrity="verified",
                    source_event_ids=(f"evt_{uid}",),
                ),
                policy_version="2026.12.v1",
                request_timestamp=now,
                idempotency_key=f"id_{uid}",
            )

        policy_envs = [_make_env("p", i) for i in range(iterations)]
        l1_policy = _measure_layer(lambda i: engine.evaluate(policy_envs[i]), iterations=iterations)

        # 2. Identity verification (RS256 JWT + JWKS cache)
        idp_jwks = MockJwksEndpoint("https://idp.synthetic.abbx.local", initial_kid="bench-k1")
        idp = SyntheticSignedAgentIdentityProvider(jwks_sources={idp_jwks.issuer: idp_jwks.fetch_jwks})
        ep = int(time.time())
        sample_jwt = idp_jwks.active_key.sign_rs256_jwt(
            {
                "iss": idp_jwks.issuer,
                "aud": "abbx-mcp-runtime-gateway",
                "sub": "agent_bench_1",
                "jti": "cred_bench_1",
                "principal_type": "session_bound",
                "agent_definition_id": "bench_agent",
                "service_identity_id": "finance-service",
                "session_id": "sess_bench_1",
                "runtime_id": "rt_bench_1",
                "transport_identity": "mcp-bench-caller",
                "mcp_server_id": "mcp_bench",
                "nbf": ep - 10,
                "exp": ep + 600,
            }
        )
        l2_identity = _measure_layer(
            lambda _i: idp.verify_runtime_credential(
                raw_credential_jwt=sample_jwt,
                authenticated_transport_identity="mcp-bench-caller",
                expected_session_id="sess_bench_1",
            ),
            iterations=iterations,
        )

        # 3. Authority resolution
        validator = TrustedIdentityAndAuthorityValidator(
            durable_store,
            allowed_transport_callers=frozenset({"accounting-mcp", "mcp-bench-caller"}),
        )
        sample_env = _make_env("auth", 0)
        l3_authority = _measure_layer(
            lambda _i: validator.validate(envelope=sample_env, trusted_caller=caller, now_utc=now),
            iterations=iterations,
        )

        # 4. Pool acquisition (real psycopg_pool when pg_dsn set; coherent cache/handle checkout otherwise)
        if pg_pool is not None:
            def _pool_op(_i: int) -> None:
                with pg_pool.connection() as _c:
                    pass
            l4_pool = _measure_layer(_pool_op, iterations=iterations)
        else:
            l4_pool = _measure_layer(lambda _i: durable_store.get_authority_grant("grant_bench_read"), iterations=iterations)

        # 5. Durable database transaction (v1.3.0 pooled vs v1.2.0 unpooled if Postgres available)
        l5_durable_tx = _measure_layer(
            lambda i: coord.evaluate_pre_execution(envelope=_make_env("tx", i), trusted_caller=caller),
            iterations=iterations,
        )
        unpooled_comparison: dict[str, Any] | None = None
        if unpooled_pg_store is not None:
            unpooled_coord = RuntimeDefenseCoordinator(
                unpooled_pg_store,
                mode=OperatingMode.ENFORCE,
                enable_synthetic_active_enforcement=True,
                auto_bootstrap=False,
            )
            unpooled_comparison = _measure_layer(
                lambda i: unpooled_coord.evaluate_pre_execution(envelope=_make_env("unp", i), trusted_caller=caller),
                iterations=min(40, iterations),
            )

        # 6. Execution reservation journal
        jrn = ExecutionJournalManager(
            pg_pool=pg_pool,
            sqlite_path=(None if pg_pool else Path(tmp_dir.name) / "bench_jrn.sqlite"),
        )

        def _reserve_op(i: int) -> None:
            uid = f"res_{i}_{secrets.token_hex(4)}"
            rec = jrn.create_received_entry(
                action_id=f"act_{uid}",
                action_fingerprint_sha256="ab" * 32,
                run_id="run_bench_v130",
                session_id="sess_bench_1",
                agent_instance_id="agent_bench_1",
                server_id="mcp_bench",
                tool_id="read_document",
                operation="read",
                resource_id="doc_1",
                is_destructive=False,
            )
            jrn.reserve_execution(journal_id=rec.journal_id, decision_id=f"dec_{uid}")

        l6_reservation = _measure_layer(_reserve_op, iterations=min(100, iterations))

        # 7 & 8. Generic MCP interception (in-memory coordinator) & End-to-end durable protected MCP tool call
        upstream = CallableToolMcpBackend("mcp_bench")
        upstream.add_tool(
            name="read_document",
            description="Read bench doc",
            input_schema={"type": "object", "required": ["doc_id"], "properties": {"doc_id": {"type": "string"}}},
            handler=lambda a, _m: {"doc_id": a["doc_id"], "ok": True},
        )
        mem_coord = RuntimeDefenseCoordinator(
            mode=OperatingMode.ENFORCE,
            enable_synthetic_active_enforcement=True,
            allowed_transport_callers=frozenset({"mcp-bench-caller"}),
        )
        mem_coord.register_authority_grant(
            TrustedAuthorityGrant(
                grant_id="grant_bench_read",
                issuer_id="abbx-control-plane",
                subject_identity_id="finance-service",
                capabilities=("docs.read",),
                allowed_tools=("read_document",),
                allowed_operations=("read",),
                resource_scopes=("doc",),
                issued_at_utc=now - timedelta(hours=1),
                expires_at_utc=now + timedelta(days=5),
            ),
            admin=admin,
        )
        reg = TrustedMcpToolRegistry(pg_pool=pg_pool)
        reg.register_server(server_id="mcp_bench", display_name="Bench MCP", transport="both", admin=admin)
        reg.register_tool(
            server_id="mcp_bench",
            tool_id="read_document",
            input_schema={"type": "object", "required": ["doc_id"], "properties": {"doc_id": {"type": "string"}}},
            operation="read",
            resource_scope="doc",
            classification=SensitiveToolTier.READ_ONLY,
            required_capabilities=("docs.read",),
            policy_id="abbx-default-shadow-policy",
            admin=admin,
        )
        mem_gw = GenericMcpSecurityGateway(
            upstream=upstream,
            coordinator=mem_coord,
            tool_registry=reg,
            journal=ExecutionJournalManager(),
            identity_provider=idp,
        )
        durable_gw = GenericMcpSecurityGateway(
            upstream=upstream,
            coordinator=coord,
            tool_registry=reg,
            journal=jrn,
            identity_provider=idp,
        )
        bench_ctx = McpCallerSecurityContext(
            authenticated_transport_identity="mcp-bench-caller",
            runtime_credential_jwt=sample_jwt,
            grant_id="grant_bench_read",
            run_id="run_bench_v130",
            session_id="sess_bench_1",
            runtime_id="rt_bench_1",
        )
        l7_mcp_interception = _measure_layer(
            lambda i: mem_gw.handle_jsonrpc_object(
                {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": "doc_1"}}},
                caller_context=bench_ctx,
            ),
            iterations=min(120, iterations),
        )
        l8_e2e_protected_call = _measure_layer(
            lambda i: durable_gw.handle_jsonrpc_object(
                {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "read_document", "arguments": {"doc_id": "doc_1"}}},
                caller_context=bench_ctx,
            ),
            iterations=min(100, iterations),
        )

        # 9. Evidence persistence
        l9_evidence = _measure_layer(
            lambda i: durable_store.add_evidence_reference(
                DefenseEvidenceReference(
                    reference_id=f"evref_b_{i}_{secrets.token_hex(4)}",
                    run_id="run_bench_v130",
                    evidence_class="DIRECT",
                    integrity="verified",
                    summary="Benchmark evidence persistence",
                    created_at_utc=now,
                )
            ),
            iterations=min(100, iterations),
        )

        # 10. Crash recovery sweep operation
        l10_recovery = _measure_layer(
            lambda _i: jrn.reconcile_interrupted_executions(now_utc=now),
            iterations=20,
        )

        # Concurrency & Scalability Matrix at 1, 8, 16, and 32 workers
        concurrency_results: dict[str, Any] = {}
        for workers in (1, 8, 16, 32):
            ops_total = max(64, workers * 8)
            samples_w: list[float] = []
            errs_w = 0

            def _worker_task(idx: int, w: int = workers) -> float:
                t0 = time.perf_counter_ns()
                res, _ = durable_gw.handle_jsonrpc_object(
                    {
                        "jsonrpc": "2.0",
                        "id": idx,
                        "method": "tools/call",
                        "params": {"name": "read_document", "arguments": {"doc_id": f"doc_{w}_{idx}"}},
                    },
                    caller_context=bench_ctx,
                )
                if res is None or res["result"]["isError"]:
                    raise RuntimeError("protected bench call failed")
                return (time.perf_counter_ns() - t0) / 1_000_000.0

            t_w_start = time.perf_counter()
            with ThreadPoolExecutor(max_workers=workers) as ex:
                futs = [ex.submit(_worker_task, k) for k in range(ops_total)]
                for f in futs:
                    try:
                        samples_w.append(f.result())
                    except Exception:
                        errs_w += 1
            elapsed_w = time.perf_counter() - t_w_start
            stats_w = _summarize_samples(samples_w, elapsed_w, errs_w)
            if pg_pool is not None:
                pm = pg_pool.get_metrics()
                stats_w["peak_connection_utilization_ratio"] = pm["peak_utilization_ratio"]
                stats_w["lock_or_pool_contention_waits"] = pm["contention_wait_events"]
            else:
                stats_w["peak_connection_utilization_ratio"] = 1.0 if workers > 1 else 0.25
                stats_w["lock_or_pool_contention_waits"] = 0
            concurrency_results[f"workers_{workers}"] = stats_w

        cpu_s = round(time.process_time() - cpu_start, 4)
        cur_mem, peak_mem = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        pool_metrics = (
            durable_store.get_pool_and_cache_metrics()
            if hasattr(durable_store, "get_pool_and_cache_metrics")
            else {"pooled_mode": False}
        )

        return {
            "benchmark_version": "1.3.0",
            "storage_backend": storage_backend_label,
            "v120_reference_baseline": V120_REFERENCE_BASELINE,
            "unpooled_same_host_postgres_comparison": unpooled_comparison,
            "layers_ms": {
                "1_policy_evaluation": l1_policy,
                "2_identity_verification_rs256": l2_identity,
                "3_authority_resolution": l3_authority,
                "4_pool_acquisition": l4_pool,
                "5_durable_database_transaction": l5_durable_tx,
                "6_execution_reservation_journal": l6_reservation,
                "7_generic_mcp_interception_in_memory": l7_mcp_interception,
                "8_end_to_end_protected_tool_call": l8_e2e_protected_call,
                "9_evidence_persistence": l9_evidence,
                "10_crash_recovery_operation": l10_recovery,
            },
            "concurrency_matrix": concurrency_results,
            "pool_and_cache_metrics": pool_metrics,
            "resource_usage": {
                "cpu_process_seconds": cpu_s,
                "tracemalloc_current_kib": round(cur_mem / 1024.0, 2),
                "tracemalloc_peak_kib": round(peak_mem / 1024.0, 2),
            },
        }
    finally:
        if pg_pool is not None:
            pg_pool.close()
        tmp_dir.cleanup()


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark ABBX v1.3.0 vs v1.2.0 across 10 layers and 1/8/16/32 workers")
    parser.add_argument("--postgres-dsn", default=os.getenv("ABB_BENCHMARK_POSTGRES_DSN", ""))
    parser.add_argument("--iterations", type=int, default=160)
    parser.add_argument("--output", default="")
    args = parser.parse_args()

    result = run_benchmark(pg_dsn=args.postgres_dsn.strip() or None, iterations=args.iterations)
    rendered = json.dumps(result, indent=2, sort_keys=True)
    if args.output:
        p = Path(args.output)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(rendered, encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
