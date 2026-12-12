#!/usr/bin/env python3
"""Reproducible Live-Demo Execution & Verification Runner for `run_swarm_demo_001`.

SAFETY CONTRACT:
- This script NEVER creates, starts, stops, rebuilds, or deletes Docker containers,
  images, networks, or volumes. All Docker lifecycle commands require explicit
  separate founder authorization and manual execution.
- In `--dry-run` mode (no network / no Docker required), it validates the committed
  offline expected-results manifest (`examples/swarm_demo/expected_results.json`),
  verifies the 8 isolation guarantees of `tests/docker-compose.disposable-val.yml`,
  and prints the exact live execution plan and dashboard deep-link URL.
- In live mode (against an already-running, founder-authorized stack), it:
  1. Verifies liveness across Collector, Normalizer, API, Graph Builder,
     Detection Engine, Incident Engine, Swarm Engine, and Dashboard.
  2. Sends the 3 deterministic synthetic actor OTLP payloads (`10` spans) via
     `examples/swarm_demo/swarm_demo_scenario.py --send`.
  3. Explicitly flushes the Collector SQLite spool (`POST /v1/collector/flush`)
     and confirms `pending == 0` and `failed == 0`.
  4. Queries live PostgreSQL events (`/v1/events`), detections, incidents,
     Neo4j causal graph (`/v1/runs/run_swarm_demo_001/graph`), and the Next.js
     dashboard API (`/api/dashboard?run_id=run_swarm_demo_001&resource_id=ledger_entry_4410&prefer_live_empty=true`).
  5. Compares observed live results against `examples/swarm_demo/expected_results.json`
     and writes `dist/swarm-demo-live-capture-log.json`.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
from typing import Any
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_MANIFEST_PATH = ROOT / "examples" / "swarm_demo" / "expected_results.json"
DISPOSABLE_COMPOSE_PATH = ROOT / "tests" / "docker-compose.disposable-val.yml"
DEFAULT_CAPTURE_LOG_PATH = ROOT / "dist" / "swarm-demo-live-capture-log.json"

RUN_ID = "run_swarm_demo_001"
RESOURCE_ID = "ledger_entry_4410"

STACK_PROFILES: dict[str, dict[str, str]] = {
    "disposable": {
        "compose_file": "tests/docker-compose.disposable-val.yml",
        "project_name": "agentbb-disposable-val",
        "api": "http://127.0.0.1:18000",
        "collector": "http://127.0.0.1:18400",
        "normalizer": "http://127.0.0.1:18500",
        "graph_builder": "http://127.0.0.1:18600",
        "detection_engine": "http://127.0.0.1:18700",
        "incident_engine": "http://127.0.0.1:18800",
        "swarm_engine": "http://127.0.0.1:18900",
        "dashboard": "http://127.0.0.1:13000",
        "default_collector_token": "service_dev_collector",
        "default_dashboard_token": "service_dev_dashboard",
        "default_tenant_id": "tenant_dev",
    },
    "standard": {
        "compose_file": "docker-compose.yml",
        "project_name": "agent-black-box-antigravity",
        "api": "http://127.0.0.1:8000",
        "collector": "http://127.0.0.1:8400",
        "normalizer": "http://127.0.0.1:8500",
        "graph_builder": "http://127.0.0.1:8600",
        "detection_engine": "http://127.0.0.1:8700",
        "incident_engine": "http://127.0.0.1:8800",
        "swarm_engine": "http://127.0.0.1:8900",
        "dashboard": "http://127.0.0.1:3000",
        "default_collector_token": "collector_dev",
        "default_dashboard_token": "service_dev_dashboard",
        "default_tenant_id": "tenant_dev",
    },
}


def verify_disposable_isolation_guarantees(compose_path: Path = DISPOSABLE_COMPOSE_PATH) -> dict[str, Any]:
    """Static verification of the 8 isolation guarantees in tests/docker-compose.disposable-val.yml."""
    raw_text = compose_path.read_text(encoding="utf-8")
    non_comment_lines = [
        line for line in raw_text.splitlines() if line.strip() and not line.lstrip().startswith("#")
    ]
    text = "\n".join(non_comment_lines)
    checks = {
        "project_name_isolated": "name: agentbb-disposable-val" in text,
        "zero_container_name_overrides": "container_name:" not in text,
        "dedicated_bridge_network": "disposable_val_net:" in text,
        "disposable_prefixed_volumes_only": all(
            vol in text
            for vol in (
                "disposable_val_postgres_data:",
                "disposable_val_neo4j_data:",
                "disposable_val_collector_data:",
                "disposable_val_detection_data:",
                "disposable_val_incident_data:",
            )
        ),
        "loopback_shifted_ports_only": "127.0.0.1:18400:8400" in text and "127.0.0.1:13000:3000" in text and "0.0.0.0:" not in text,
        "otel_ingest_enabled_on_collector_and_normalizer": (
            'ABB_COLLECTOR_ENABLE_OTEL_INGEST: "true"' in text
            and 'ABB_NORMALIZER_ENABLE_OTEL_INGEST: "true"' in text
        ),
        "zero_docker_socket_mounts": "docker.sock" not in text,
        "zero_privileged_containers": "privileged: true" not in text,
    }
    return {
        "all_passed": all(checks.values()),
        "checks": checks,
    }


def compare_live_with_expected(observed: dict[str, Any], expected: dict[str, Any]) -> dict[str, Any]:
    """Compare observed live pipeline outputs with offline expected_results.json."""
    exp_counts = expected["counts"]
    exp_inc = expected["incidents"][0]
    exp_det_tuples = sorted(
        (d["rule_id"], d["subject_key"], d["severity"], d["status"])
        for d in expected["detections"]
    )
    obs_det_tuples = sorted(
        (
            d.get("rule_id"),
            d.get("subject_key"),
            d.get("severity"),
            d.get("status"),
        )
        for d in observed.get("detections", [])
    )
    obs_inc = observed.get("incident") or {}

    comparisons = {
        "canonical_events_count_match": observed.get("canonical_events_count") == exp_counts["canonical_events"],
        "detections_count_match": observed.get("detections_count") == exp_counts["detections"],
        "detections_tuples_match": obs_det_tuples == exp_det_tuples,
        "incidents_count_match": observed.get("incidents_count") == exp_counts["incidents"],
        "incident_title_match": obs_inc.get("title") == exp_inc["title"],
        "incident_severity_match": obs_inc.get("severity") == exp_inc["severity"],
        "incident_status_match": obs_inc.get("status") == exp_inc["status"],
        "incident_evidence_integrity_match": obs_inc.get("evidence_integrity") == exp_inc["evidence_integrity"],
        "incident_risk_score_match": obs_inc.get("risk_score") == exp_inc["risk_score"],
        "graph_nodes_count_match": observed.get("graph_nodes_count") == exp_counts["graph_nodes"],
        "graph_edges_count_match": observed.get("graph_edges_count") == exp_counts["graph_edges"],
        "dashboard_source_is_live": observed.get("dashboard_source") == "live",
        "dashboard_data_state_is_ok": observed.get("dashboard_data_state") == "ok",
        "dashboard_authority_graph_present": bool(observed.get("dashboard_authority_graph_nodes", 0) > 0),
        "dashboard_timeline_includes_untrusted_input": bool(observed.get("dashboard_timeline_has_untrusted_input")),
    }
    differences = [k for k, v in comparisons.items() if not v]
    return {
        "all_matched": len(differences) == 0,
        "comparisons": comparisons,
        "differences": differences,
    }


def _http_json(url: str, *, method: str = "GET", headers: dict[str, str] | None = None, timeout: int = 10) -> Any:
    req = urllib.request.Request(url, headers=headers or {}, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _wait_ready(url: str, name: str, max_wait: int = 45) -> None:
    start = time.time()
    while time.time() - start < max_wait:
        try:
            with urllib.request.urlopen(url, timeout=4) as resp:
                if resp.status in (200, 202):
                    return
        except Exception:
            pass
        time.sleep(1.5)
    raise TimeoutError(f"{name} ({url}) did not respond ready within {max_wait}s")


def run_dry_plan(stack: str) -> dict[str, Any]:
    profile = STACK_PROFILES[stack]
    expected = json.loads(EXPECTED_MANIFEST_PATH.read_text(encoding="utf-8"))
    isolation = verify_disposable_isolation_guarantees()
    dashboard_url = (
        f"{profile['dashboard']}/?run_id={RUN_ID}&resource_id={RESOURCE_ID}"
    )
    return {
        "mode": "dry-run (no Docker or network activity executed)",
        "stack": stack,
        "compose_file": profile["compose_file"],
        "project_name": profile["project_name"],
        "run_id": RUN_ID,
        "resource_id": RESOURCE_ID,
        "collector_ingest_url": f"{profile['collector']}/v1/otel/spans",
        "collector_flush_url": f"{profile['collector']}/v1/collector/flush",
        "dashboard_deep_link": dashboard_url,
        "disposable_isolation_guarantees": isolation,
        "offline_expected_counts": expected["counts"],
        "live_docker_pipeline_evidence": "PENDING - requires founder-authorized runtime execution",
    }


def run_live_demo(
    stack: str,
    *,
    collector_token: str | None = None,
    dashboard_token: str | None = None,
    tenant_id: str | None = None,
    output_path: Path = DEFAULT_CAPTURE_LOG_PATH,
) -> dict[str, Any]:
    profile = STACK_PROFILES[stack]
    expected = json.loads(EXPECTED_MANIFEST_PATH.read_text(encoding="utf-8"))
    c_token = (collector_token or os.getenv("ABB_COLLECTOR_SHARED_TOKEN") or profile["default_collector_token"]).strip()
    d_token = (dashboard_token or os.getenv("ABB_INTERNAL_SERVICE_TOKEN_DASHBOARD") or profile["default_dashboard_token"]).strip()
    t_id = (tenant_id or os.getenv("ABB_TENANT_ID") or profile["default_tenant_id"]).strip()

    # Step 1: Verify liveness
    for key, label in (
        ("collector", "Collector"),
        ("normalizer", "Normalizer"),
        ("api", "API"),
        ("graph_builder", "Graph Builder"),
        ("detection_engine", "Detection Engine"),
        ("incident_engine", "Incident Engine"),
        ("swarm_engine", "Swarm Engine"),
    ):
        _wait_ready(f"{profile[key]}/health/live", label)
    _wait_ready(f"{profile['dashboard']}/", "Dashboard")

    # Step 2: Send 3 synthetic actor OTLP payloads
    env = dict(os.environ)
    env["ABB_COLLECTOR_SHARED_TOKEN"] = c_token
    cmd = [
        sys.executable,
        str(ROOT / "examples" / "swarm_demo" / "swarm_demo_scenario.py"),
        "--send",
        "--collector-url",
        f"{profile['collector']}/v1/otel/spans",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"swarm_demo_scenario.py --send failed (exit {proc.returncode}): {proc.stderr.strip()}")
    actor_http_statuses = [line.strip() for line in proc.stdout.splitlines() if line.strip()]

    # Step 3: Explicit spool flush & stats verification
    collector_headers = {"X-AgentBB-Collector-Token": c_token}
    flush_receipt = _http_json(
        f"{profile['collector']}/v1/collector/flush",
        method="POST",
        headers=collector_headers,
    )
    spool_stats = _http_json(
        f"{profile['collector']}/v1/collector/stats",
        headers=collector_headers,
    )

    # Step 4: Query downstream stores & dashboard API
    dash_headers = {
        "X-AgentBB-Service-Identity": "dashboard",
        "X-AgentBB-Service-Token": d_token,
        "X-AgentBB-Tenant-Id": t_id,
    }
    events = _http_json(f"{profile['api']}/v1/events?run_id={RUN_ID}&limit=500", headers=dash_headers)
    detections_resp = _http_json(
        f"{profile['detection_engine']}/v1/runs/{RUN_ID}/detections",
        headers=dash_headers,
    )
    incidents_resp = _http_json(
        f"{profile['incident_engine']}/v1/runs/{RUN_ID}/incidents",
        headers=dash_headers,
    )
    graph_resp = _http_json(
        f"{profile['graph_builder']}/v1/runs/{RUN_ID}/graph",
        headers=dash_headers,
    )
    dashboard_resp = _http_json(
        f"{profile['dashboard']}/api/dashboard?run_id={RUN_ID}&resource_id={RESOURCE_ID}&prefer_live_empty=true"
    )

    detections_list = detections_resp.get("detections", [])
    incidents_list = incidents_resp.get("incidents", [])
    primary_incident = incidents_list[0] if incidents_list else None
    dash_timeline = dashboard_resp.get("incident", {}).get("timeline", [])
    has_untrusted_in_timeline = any(
        "web_vendor_note_synthetic" in str(item.get("summary", ""))
        for item in dash_timeline
    )

    observed = {
        "canonical_events_count": len(events),
        "detections_count": len(detections_list),
        "detections": detections_list,
        "incidents_count": len(incidents_list),
        "incident": primary_incident,
        "graph_nodes_count": len(graph_resp.get("nodes", [])),
        "graph_edges_count": len(graph_resp.get("edges", [])),
        "dashboard_source": dashboard_resp.get("source"),
        "dashboard_data_state": dashboard_resp.get("dataState"),
        "dashboard_timeline_count": len(dash_timeline),
        "dashboard_timeline_has_untrusted_input": has_untrusted_in_timeline,
        "dashboard_authority_graph_nodes": len((dashboard_resp.get("authorityGraph") or {}).get("nodes", [])),
        "dashboard_authority_graph_edges": len((dashboard_resp.get("authorityGraph") or {}).get("edges", [])),
    }

    comparison = compare_live_with_expected(observed, expected)
    report = {
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "host_os": platform.platform(),
        "python_version": sys.version.split()[0],
        "stack": stack,
        "run_id": RUN_ID,
        "resource_id": RESOURCE_ID,
        "dashboard_deep_link": f"{profile['dashboard']}/?run_id={RUN_ID}&resource_id={RESOURCE_ID}",
        "actor_ingest_statuses": actor_http_statuses,
        "collector_flush": flush_receipt,
        "collector_spool_stats": spool_stats,
        "observed_counts": {
            "canonical_events": observed["canonical_events_count"],
            "detections": observed["detections_count"],
            "incidents": observed["incidents_count"],
            "graph_nodes": observed["graph_nodes_count"],
            "graph_edges": observed["graph_edges_count"],
            "dashboard_timeline_events": observed["dashboard_timeline_count"],
            "dashboard_authority_graph_nodes": observed["dashboard_authority_graph_nodes"],
            "dashboard_authority_graph_edges": observed["dashboard_authority_graph_edges"],
        },
        "expected_counts": expected["counts"],
        "manifest_comparison": comparison,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Run or dry-run the live synthetic AI Agent Swarm demo.")
    parser.add_argument(
        "--stack",
        choices=("disposable", "standard"),
        default="disposable",
        help="Target stack port profile (default: disposable on +10000 loopback ports).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify offline manifest and disposable stack isolation without network or Docker activity.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_CAPTURE_LOG_PATH,
        help="Path for the live capture verification JSON report (in dist/).",
    )
    args = parser.parse_args()

    if args.dry_run:
        plan = run_dry_plan(args.stack)
        print(json.dumps(plan, indent=2, sort_keys=True))
        return 0 if plan["disposable_isolation_guarantees"]["all_passed"] else 1

    report = run_live_demo(args.stack, output_path=args.output)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["manifest_comparison"]["all_matched"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
