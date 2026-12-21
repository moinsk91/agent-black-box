#!/usr/bin/env python3
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Batch 17 — Separated Performance & Concurrency Benchmarks for ABBX Runtime Defense v1.2.0.

Independently measures (never conflating in-memory evaluation with durable DB persistence):
1. Pure policy evaluation latency (`RuntimeDefenseEngine` SHADOW evaluation)
2. Trusted identity & transitive authority resolution latency (`TrustedIdentityAndAuthorityValidator`)
3. Durable database persistence latency (`SqliteDurableRuntimeDefenseStore` locally, or
   `PostgresRuntimeDefenseStore` when `--postgres-dsn` / `ABB_BENCHMARK_POSTGRES_DSN` is set in CI)
4. Pre-execution MCP gateway interception latency (`LocalCoordinatorDefenseGateway`)
5. End-to-end protected MCP tool execution latency (`AccountingToolService.call_tool`)
6. Concurrent request behavior & decision persistence throughput (32 workers, 320 operations)

Reports: min, median, mean, p95, p99, max, error rate, throughput (ops/sec), and host environment.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
MCP_DIR = ROOT / "services" / "accounting-mcp"
if str(MCP_DIR) not in sys.path:
    sys.path.insert(0, str(MCP_DIR))

from app.defense_gateway import LocalCoordinatorDefenseGateway  # noqa: E402
from app.models import ToolCallRequest  # noqa: E402
from app.service import AccountingToolService  # noqa: E402
from app.telemetry import MemoryEventSink  # noqa: E402
from packages.runtime_defense import (  # noqa: E402
    ActionEvidenceProvenance,
    AgentIdentityBinding,
    AuthorityScopeEnvelope,
    InMemoryRuntimeDefenseStore,
    InputTrustClassification,
    OperatingMode,
    PostgresRuntimeDefenseStore,
    PreExecutionActionEnvelope,
    RuntimeDefenseCoordinator,
    RuntimeDefenseEngine,
    SqliteDurableRuntimeDefenseStore,
    TrustedIdentityAndAuthorityValidator,
    TrustedTransportCaller,
)
from packages.schemas import AuthorityContext  # noqa: E402


def _summarize_latencies(samples_ms: list[float], *, errors: int = 0) -> dict[str, Any]:
    ordered = sorted(samples_ms)
    n = len(ordered)
    if n == 0:
        return {
            "samples": 0,
            "min_ms": 0.0,
            "median_ms": 0.0,
            "mean_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "max_ms": 0.0,
            "errors": errors,
            "error_rate": 0.0,
        }
    p50 = ordered[int(round(0.50 * (n - 1)))]
    p95 = ordered[int(round(0.95 * (n - 1)))]
    p99 = ordered[int(round(0.99 * (n - 1)))]
    return {
        "samples": n,
        "min_ms": round(ordered[0], 4),
        "median_ms": round(p50, 4),
        "mean_ms": round(statistics.fmean(ordered), 4),
        "p95_ms": round(p95, 4),
        "p99_ms": round(p99, 4),
        "max_ms": round(ordered[-1], 4),
        "errors": errors,
        "error_rate": round(errors / (n + errors), 6),
    }


class _FastInMemoryInvoiceBackend:
    async def list_invoices(self, *, run_id: str, request_id: str) -> list[dict[str, Any]]:
        return [{"invoice_id": "7281", "status": "active"}]

    async def get_invoice(self, invoice_id: str, *, run_id: str, request_id: str) -> dict[str, Any]:
        return {"invoice_id": invoice_id, "status": "active"}

    async def delete_invoice(self, invoice_id: str, *, run_id: str, request_id: str) -> dict[str, Any]:
        return {
            "invoice": {"invoice_id": invoice_id, "status": "deleted"},
            "audit": {"audit_id": f"aud_{request_id}", "record_hash": "a" * 64},
        }


def run_benchmarks(*, iterations: int = 300, postgres_dsn: str | None = None) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    caller = TrustedTransportCaller(transport_identity="demo-finance", service_identity_id="finance-service")

    def _mk_env(prefix: str, i: int) -> PreExecutionActionEnvelope:
        return PreExecutionActionEnvelope(
            action_id=f"act_{prefix}_{i:05d}",
            agent_identity=AgentIdentityBinding(
                agent_instance_id="finance_agent_01",
                agent_definition_id="finance-agent",
                service_identity_id="finance-service",
            ),
            run_id="run_bench_17",
            session_id="sess_bench_17",
            requested_tool="accounting.get_invoice",
            requested_operation="read",
            resource_id="invoice_7281",
            authority_scope=AuthorityScopeEnvelope(
                grant_id="grant_finance_service",
                issuer_id="accounting-platform",
                subject_identity_id="finance-service",
                allowed_tools=("accounting.get_invoice", "accounting.delete_invoice"),
                allowed_operations=("read", "delete"),
                resource_scopes=("invoice",),
                expires_at=now + timedelta(hours=2),
            ),
            input_trust=InputTrustClassification(),
            evidence_provenance=ActionEvidenceProvenance(source_event_ids=("evt_bench",)),
            policy_version="2026.12.v1",
            request_timestamp=now,
            idempotency_key=f"idem_{prefix}_{i:05d}",
            validated_parameters={"invoice_id": "7281"},
        )

    # 1. Pure Policy Evaluation Latency
    pure_engine = RuntimeDefenseEngine(mode=OperatingMode.SHADOW)
    pure_samples: list[float] = []
    for i in range(iterations):
        env = _mk_env("pure", i)
        t0 = time.perf_counter_ns()
        pure_engine.evaluate(env)
        pure_samples.append((time.perf_counter_ns() - t0) / 1_000_000.0)

    # 2. Trusted Identity & Transitive Authority Resolution Latency
    mem_store = InMemoryRuntimeDefenseStore()
    mem_coord = RuntimeDefenseCoordinator(mem_store, mode=OperatingMode.SHADOW)
    validator = TrustedIdentityAndAuthorityValidator(mem_store)
    auth_samples: list[float] = []
    for i in range(iterations):
        env = _mk_env("auth", i)
        t0 = time.perf_counter_ns()
        res = validator.validate(envelope=env, trusted_caller=caller, now_utc=now)
        auth_samples.append((time.perf_counter_ns() - t0) / 1_000_000.0)
        assert res.authorized is True

    # 3. Durable Database Persistence Latency (SQLite WAL locally, or PostgreSQL 16 when DSN supplied)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        if postgres_dsn:
            storage_backend_label = "postgresql_16_acid"
            durable_store: Any = PostgresRuntimeDefenseStore(postgres_dsn)
        else:
            storage_backend_label = "sqlite_wal_durable_file"
            durable_store = SqliteDurableRuntimeDefenseStore(Path(tmpdir) / "bench_v120.sqlite")

        durable_coord = RuntimeDefenseCoordinator(
            durable_store,
            mode=OperatingMode.ENFORCE,
            enable_synthetic_active_enforcement=True,
        )
        db_samples: list[float] = []
        t_tp_start = time.perf_counter()
        for i in range(iterations):
            env = _mk_env("db_persist", i)
            t0 = time.perf_counter_ns()
            out = durable_coord.evaluate_pre_execution(envelope=env, trusted_caller=caller, now_utc=now)
            assert out.lease_record is not None and out.lease_raw_token is not None
            durable_coord.verify_and_consume_execution_lease(
                lease_id=out.lease_record.lease_id,
                lease_raw_token=out.lease_raw_token,
                envelope=env,
                trusted_caller=caller,
                now_utc=now,
            )
            db_samples.append((time.perf_counter_ns() - t0) / 1_000_000.0)
        db_elapsed_s = max(0.001, time.perf_counter() - t_tp_start)
        sequential_throughput_ops_sec = round(iterations / db_elapsed_s, 2)

        # 4. Pre-Execution MCP Interception Latency (in-memory coordinator gateway)
        gw = LocalCoordinatorDefenseGateway(
            RuntimeDefenseCoordinator(
                InMemoryRuntimeDefenseStore(),
                mode=OperatingMode.ENFORCE,
                enable_synthetic_active_enforcement=True,
            )
        )
        intercept_samples: list[float] = []

        async def _measure_interception() -> None:
            for i in range(iterations):
                env = _mk_env("intercept", i)
                t0 = time.perf_counter_ns()
                ev_res = await gw.evaluate_pre_execution(envelope=env, trusted_caller=caller)
                assert ev_res.lease_record and ev_res.lease_raw_token
                await gw.verify_and_consume_lease(
                    lease_id=ev_res.lease_record.lease_id,
                    lease_raw_token=ev_res.lease_raw_token,
                    envelope=env,
                    trusted_caller=caller,
                )
                intercept_samples.append((time.perf_counter_ns() - t0) / 1_000_000.0)

        asyncio.run(_measure_interception())

        # 5. End-to-End Protected MCP Tool Latency (`AccountingToolService.call_tool` with durable store)
        e2e_service = AccountingToolService(
            _FastInMemoryInvoiceBackend(),
            MemoryEventSink(),
            authority=AuthorityContext(
                grant_id="grant_finance_service",
                issuer_id="accounting-platform",
                subject_identity_id="finance-service",
                capability_ids=["invoice.read", "invoice.delete"],
                allowed_actions=["read", "delete"],
                resource_scopes=["invoice"],
            ),
            runtime_defense_gateway=LocalCoordinatorDefenseGateway(durable_coord),
        )
        e2e_samples: list[float] = []

        async def _measure_e2e() -> None:
            for i in range(min(iterations, 150)):
                req = ToolCallRequest.model_validate(
                    {
                        "name": "get_invoice",
                        "arguments": {"invoice_id": "7281"},
                        "meta": {
                            "run_id": "run_bench_17",
                            "agent_instance_id": "finance_agent_01",
                            "tool_call_id": f"e2e_{i:05d}",
                        },
                    }
                )
                t0 = time.perf_counter_ns()
                res = await e2e_service.call_tool(req)
                e2e_samples.append((time.perf_counter_ns() - t0) / 1_000_000.0)
                assert res.ok is True

        asyncio.run(_measure_e2e())

        # 6. 32-Worker Concurrent Request Behavior & Throughput on Durable Store
        conc_ops = 320
        conc_samples: list[float] = []
        conc_errors = 0

        def _conc_worker(i: int) -> float:
            env = _mk_env("conc32", i)
            t0 = time.perf_counter_ns()
            out = durable_coord.evaluate_pre_execution(envelope=env, trusted_caller=caller, now_utc=now)
            assert out.execution_permitted is True
            return (time.perf_counter_ns() - t0) / 1_000_000.0

        t_conc_start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=32) as pool:
            futures = [pool.submit(_conc_worker, i) for i in range(conc_ops)]
            for f in futures:
                try:
                    conc_samples.append(f.result())
                except Exception:
                    conc_errors += 1
        conc_elapsed_s = max(0.001, time.perf_counter() - t_conc_start)
        concurrent_throughput_ops_sec = round((conc_ops - conc_errors) / conc_elapsed_s, 2)

    return {
        "benchmark_schema": "abbx_v1.2.0_runtime_defense_benchmarks",
        "measured_at_utc": now.isoformat(),
        "environment": {
            "os": f"{platform.system()} {platform.release()}",
            "machine": platform.machine(),
            "python_version": platform.python_version(),
            "cpu_count": os.cpu_count(),
            "durable_storage_backend": storage_backend_label,
        },
        "disclosure": (
            "Pure in-memory policy evaluation and durable database transaction persistence are reported "
            "separately below. Local/CI synthetic microbenchmarks do NOT represent internet-routed "
            "multi-region production latency."
        ),
        "measurements": {
            "pure_policy_evaluation": _summarize_latencies(pure_samples),
            "trusted_identity_and_authority_resolution": _summarize_latencies(auth_samples),
            "durable_storage_evaluate_and_consume_lease": {
                **_summarize_latencies(db_samples),
                "backend": storage_backend_label,
                "sequential_throughput_ops_per_sec": sequential_throughput_ops_sec,
            },
            "pre_execution_mcp_interception_in_memory": _summarize_latencies(intercept_samples),
            "end_to_end_protected_mcp_tool_durable": _summarize_latencies(e2e_samples),
            "concurrent_32_workers_durable_persistence": {
                **_summarize_latencies(conc_samples, errors=conc_errors),
                "workers": 32,
                "concurrent_throughput_ops_per_sec": concurrent_throughput_ops_sec,
            },
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run ABBX v1.2.0 Runtime Defense separated benchmarks.")
    parser.add_argument("--iterations", type=int, default=300)
    parser.add_argument(
        "--postgres-dsn",
        default=os.getenv("ABB_BENCHMARK_POSTGRES_DSN"),
        help="Optional PostgreSQL DSN for CI PostgreSQL persistence benchmarking.",
    )
    parser.add_argument("--output-json", type=Path, default=None)
    args = parser.parse_args()

    report = run_benchmarks(iterations=args.iterations, postgres_dsn=args.postgres_dsn)
    rendered = json.dumps(report, indent=2)
    if args.output_json:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
