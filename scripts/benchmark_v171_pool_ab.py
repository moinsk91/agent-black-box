#!/usr/bin/env python3
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""ABBX AI v1.7.1 controlled same-host pool-liveness A/B benchmark (Batches 3, 4, 5).

Runs on ONE host against ONE PostgreSQL instance, identical dataset, pool sizing and workload:

  legacy_v160  v1.6.0 behaviour (no socket peek)                        -> performance baseline
  always       v1.7.0 behaviour (select + consume_input per checkout)   -> suspected regression
  adaptive     v1.7.1 behaviour (peek only for idle/new/post-loss conns) -> candidate

Method:
  1. Micro-benchmark: isolates the CHECKOUT CODE-PATH overhead (no protected work) single-threaded
     and under 32-thread contention for each mode.
  2. Macro-benchmark: N repetitions x 3 modes, rotated order, each run in a fresh subprocess
     (tracemalloc OFF, warm-up executed) via scripts/benchmark_v160_same_host_comparison.py.
  3. Aggregation reports EVERY repetition plus min/median/max. A target is only REPRODUCIBLE_PASS
     if it passes in all repetitions; mixed results are INCONSISTENT and never counted as PASS.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MODES = ("legacy_v160", "always", "adaptive")
TARGETS = {
    "durable_pg_tx_p95_ms_lt_10": ("standalone_durable_pg_transaction", "p95_ms", "lt", 10.0),
    "single_worker_protected_mcp_p95_ms_lt_20": ("v160_single_worker_protected_mcp_call", "p95_ms", "lt", 20.0),
    "workers_32_p95_ms_lt_300": ("concurrency_matrix.workers_32", "p95_ms", "lt", 300.0),
    "workers_32_throughput_ge_125": ("concurrency_matrix.workers_32", "throughput_ops_sec", "ge", 125.0),
}


def _pct(vals: list[float], q: float) -> float:
    ordered = sorted(vals)
    return ordered[int(round(q * (len(ordered) - 1)))] if ordered else 0.0


def _environment(dsn: str) -> dict[str, Any]:
    import psycopg

    env: dict[str, Any] = {
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "cpu_count": os.cpu_count(),
    }
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                env["cpu_model"] = line.split(":", 1)[1].strip()
                break
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal"):
                env["mem_total_kib"] = int(line.split()[1])
                break
        env["loadavg_at_start"] = os.getloadavg()
    except Exception:
        pass
    with psycopg.connect(dsn) as conn, conn.cursor() as cur:
        cur.execute("SHOW server_version")
        env["postgres_version"] = cur.fetchone()[0]
        settings = {}
        for name in ("max_connections", "shared_buffers", "fsync", "synchronous_commit", "wal_level", "max_wal_size"):
            cur.execute(f"SHOW {name}")  # noqa: S608
            settings[name] = cur.fetchone()[0]
        env["postgres_settings"] = settings
    return env


def micro_checkout_overhead(dsn: str, *, per_thread: int = 1500) -> dict[str, Any]:
    """Pure pool-checkout cost (no SQL in body) per liveness mode: single-thread and 32-thread."""
    from packages.runtime_defense import DefenseConnectionPool, DefensePoolConfig

    out: dict[str, Any] = {}
    for mode in MODES:
        pool = DefenseConnectionPool(
            dsn,
            DefensePoolConfig(
                min_size=16,
                max_size=64,
                acquire_timeout_seconds=15.0,
                health_check_on_checkout=True,
                health_check_idle_threshold_seconds=60.0,
                liveness_mode=mode,
            ),
            auto_open=True,
        )
        try:
            for _ in range(200):  # warm-up
                with pool.connection():
                    pass
            single: list[float] = []
            for _ in range(per_thread * 4):
                t = time.perf_counter_ns()
                with pool.connection():
                    pass
                single.append((time.perf_counter_ns() - t) / 1000.0)

            def _worker(_: int) -> list[float]:
                s: list[float] = []
                for _i in range(per_thread):
                    t = time.perf_counter_ns()
                    with pool.connection():
                        pass
                    s.append((time.perf_counter_ns() - t) / 1000.0)
                return s

            t_wall = time.perf_counter()
            with ThreadPoolExecutor(max_workers=32) as ex:
                multi = [x for r in ex.map(_worker, range(32)) for x in r]
            wall = time.perf_counter() - t_wall
            m = pool.get_metrics()
            out[mode] = {
                "single_thread_checkout_us": {
                    "mean": round(statistics.fmean(single), 2),
                    "p50": round(_pct(single, 0.5), 2),
                    "p95": round(_pct(single, 0.95), 2),
                    "p99": round(_pct(single, 0.99), 2),
                },
                "threads_32_checkout_us": {
                    "mean": round(statistics.fmean(multi), 2),
                    "p50": round(_pct(multi, 0.5), 2),
                    "p95": round(_pct(multi, 0.95), 2),
                    "p99": round(_pct(multi, 0.99), 2),
                    "checkouts_per_sec": round(len(multi) / max(wall, 1e-9), 1),
                },
                "liveness_peeks": m["liveness_peeks"],
                "liveness_fast_path_skips": m["liveness_fast_path_skips"],
                "liveness_full_checks": m["liveness_full_checks"],
            }
        finally:
            pool.close()
    return out


def _dig(doc: dict[str, Any], path: str) -> Any:
    cur: Any = doc
    for part in path.split("."):
        cur = cur[part]
    return cur


def run_macro(dsn: str, *, reps: int, iterations: int, warmup: int) -> dict[str, Any]:
    runs: dict[str, list[dict[str, Any]]] = {m: [] for m in MODES}
    script = ROOT / "scripts" / "benchmark_v160_same_host_comparison.py"
    for rep in range(reps):
        order = list(MODES[rep % 3:]) + list(MODES[: rep % 3])  # rotate to cancel ordering bias
        for mode in order:
            with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
                out_path = tf.name
            env = dict(os.environ)
            env["PYTHONPATH"] = str(ROOT)
            subprocess.run(
                [
                    sys.executable, str(script),
                    "--postgres-dsn", dsn,
                    "--iterations", str(iterations),
                    "--warmup-iterations", str(warmup),
                    "--liveness-mode", mode,
                    "--no-tracemalloc",
                    "--skip-v150-baseline",
                    "--output", out_path,
                ],
                check=True, capture_output=True, text=True, env=env, timeout=900,
            )
            doc = json.loads(Path(out_path).read_text(encoding="utf-8"))
            Path(out_path).unlink(missing_ok=True)
            doc["_rep"] = rep + 1
            doc["_loadavg_after"] = os.getloadavg() if hasattr(os, "getloadavg") else None
            runs[mode].append(doc)
            print(f"[rep {rep + 1}/{reps}] {mode} 32w p95={doc['concurrency_matrix']['workers_32']['p95_ms']} "
                  f"tput={doc['concurrency_matrix']['workers_32']['throughput_ops_sec']}", flush=True)
    return runs


def aggregate(runs: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    agg: dict[str, Any] = {}
    for mode, docs in runs.items():
        entry: dict[str, Any] = {"repetitions": len(docs), "per_repetition": [], "targets": {}}
        for d in docs:
            entry["per_repetition"].append({
                "rep": d["_rep"],
                "durable_pg_tx_p95_ms": d["standalone_durable_pg_transaction"]["p95_ms"],
                "single_worker_protected_mcp": {k: d["v160_single_worker_protected_mcp_call"][k] for k in ("median_ms", "p95_ms", "p99_ms", "max_ms", "throughput_ops_sec")},
                "concurrency": {
                    w: {k: v[k] for k in ("median_ms", "p95_ms", "p99_ms", "max_ms", "throughput_ops_sec", "error_rate")}
                    for w, v in d["concurrency_matrix"].items()
                },
                "pool_acquire_latency_ms": d["pool_metrics"]["acquire_latency_ms"],
                "pool_contention_wait_events": d["pool_metrics"]["contention_wait_events"],
                "pool_driver_requests_wait_ms": d["pool_metrics"]["driver_stats"].get("requests_wait_ms"),
                "pool_liveness": {k: d["pool_metrics"].get(k) for k in ("liveness_peeks", "liveness_fast_path_skips", "liveness_full_checks")},
                "db_acquisitions_per_call": d["db_round_trips_comparison"]["v160_pool_acquisitions_per_call"],
                "cpu_process_seconds": d["resource_usage"]["cpu_process_seconds"],
                "unauthorized_mutations": d["unauthorized_mutations_observed"],
                "duplicate_protected_mutations": d["duplicate_protected_mutations_observed"],
                "lost_committed_execution_records": d["lost_committed_execution_records"],
                "loadavg_after": d.get("_loadavg_after"),
            })
        for tname, (path, field, op, limit) in TARGETS.items():
            vals = [float(_dig(d, path)[field] if "." in path else d[path][field]) for d in docs]
            passes = [(v < limit) if op == "lt" else (v >= limit) for v in vals]
            verdict = "REPRODUCIBLE_PASS" if all(passes) else ("REPRODUCIBLE_FAIL" if not any(passes) else "INCONSISTENT")
            entry["targets"][tname] = {
                "limit": limit, "values": vals,
                "min": min(vals), "median": round(statistics.median(vals), 4), "max": max(vals),
                "passes": f"{sum(passes)}/{len(passes)}", "verdict": verdict,
            }
        entry["correctness"] = {
            "unauthorized_mutations_total": sum(p["unauthorized_mutations"] for p in entry["per_repetition"]),
            "duplicate_protected_mutations_total": sum(p["duplicate_protected_mutations"] for p in entry["per_repetition"]),
            "lost_committed_execution_records_total": sum(p["lost_committed_execution_records"] for p in entry["per_repetition"]),
            "error_rate_max": max(v["error_rate"] for p in entry["per_repetition"] for v in p["concurrency"].values()),
        }
        agg[mode] = entry
    return agg


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--postgres-dsn", required=True)
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--iterations", type=int, default=120)
    ap.add_argument("--warmup", type=int, default=30)
    ap.add_argument("--output", default="")
    args = ap.parse_args()

    report: dict[str, Any] = {
        "benchmark": "v1.7.1 controlled same-host pool liveness A/B",
        "modes": {
            "legacy_v160": "no socket peek (v1.6.0 baseline)",
            "always": "v1.7.0 select+consume_input+notifies on every checkout",
            "adaptive": "v1.7.1 peek only for idle>=0.25s, new, or post-confirmed-loss connections",
        },
        "environment": _environment(args.postgres_dsn),
        "workload": {"iterations": args.iterations, "warmup_iterations": args.warmup, "repetitions": args.reps,
                     "pool": "min=16 max=64 acquire_timeout=15s idle_health_threshold=60s", "tracemalloc": False},
    }
    report["micro_checkout_overhead"] = micro_checkout_overhead(args.postgres_dsn)
    runs = run_macro(args.postgres_dsn, reps=args.reps, iterations=args.iterations, warmup=args.warmup)
    report["macro"] = aggregate(runs)
    rendered = json.dumps(report, indent=2, sort_keys=True, default=str)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    print("AB_BENCHMARK_REPORT_BEGIN")
    print(rendered)
    print("AB_BENCHMARK_REPORT_END")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
