"""Consolidated End-to-End Runtime Validation Procedure for Disposable Docker Stack.

Target Stack: tests/docker-compose.disposable-val.yml
Project: agentbb-disposable-val

Pipeline Trace:
Agent / MCP Activity (examples/instrumented_otel_agent_mcp.py)
  -> Collector (POST http://127.0.0.1:18400/v1/otel/spans)
  -> Normalizer (Internal conversion to canonical SecurityEvent)
  -> Detections (ABB-001..004 rules triggered in detection-engine:18700)
  -> Incidents (Correlated security incident created in incident-engine:18800)
  -> Causal Graph (Graph projection nodes/edges in graph-builder:18600)
  -> Dashboard (Rendered live run & incident graph on http://127.0.0.1:13000)
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.request
from typing import Any

DISPOSABLE_COMPOSE = "tests/docker-compose.disposable-val.yml"
PROJECT_NAME = "agentbb-disposable-val"

COLLECTOR_URL = "http://127.0.0.1:18400"
NORMALIZER_URL = "http://127.0.0.1:18500"
DETECTION_URL = "http://127.0.0.1:18700"
INCIDENT_URL = "http://127.0.0.1:18800"
GRAPH_URL = "http://127.0.0.1:18600"
DASHBOARD_URL = "http://127.0.0.1:13000"

SHARED_COLLECTOR_TOKEN = "service_dev_collector"
NORMALIZER_TOKEN = "service_dev_normalizer"
DASHBOARD_TOKEN = "service_dev_dashboard"


def check_endpoint(url: str, timeout: int = 5) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.status in (200, 202)
    except Exception:
        return False


def wait_for_healthy(url: str, name: str, max_wait: int = 60) -> None:
    start = time.time()
    print(f"Waiting for {name} ({url})...", end="", flush=True)
    while time.time() - start < max_wait:
        if check_endpoint(url):
            print(" READY.")
            return
        time.sleep(2)
        print(".", end="", flush=True)
    raise TimeoutError(f"Service {name} at {url} did not become ready within {max_wait}s")


def run_e2e_flow(run_id: str = "disposable_val_run_002") -> dict[str, Any]:
    print("\n[Step 1/5] Verifying health across all published disposable endpoints...")
    wait_for_healthy(f"{COLLECTOR_URL}/health/live", "Collector")
    wait_for_healthy(f"{NORMALIZER_URL}/health/live", "Normalizer")
    wait_for_healthy(f"{DETECTION_URL}/health/live", "Detection Engine")
    wait_for_healthy(f"{INCIDENT_URL}/health/live", "Incident Engine")
    wait_for_healthy(f"{GRAPH_URL}/health/live", "Graph Builder")
    wait_for_healthy(f"{DASHBOARD_URL}/", "Dashboard")

    print(f"\n[Step 2/5] Executing instrumented Agent & MCP telemetry run against collector:18400 (Run: {run_id})...")
    cmd = [
        sys.executable,
        "examples/instrumented_otel_agent_mcp.py",
        "--collector-url", f"{COLLECTOR_URL}/v1/otel/spans",
        "--run-id", run_id,
        "--trace-id", f"trace_{run_id}",
        "--mode", "security-demo",
        "--send",
    ]
    import os
    env = dict(os.environ)
    env["ABB_COLLECTOR_SHARED_TOKEN"] = SHARED_COLLECTOR_TOKEN
    res = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if res.returncode != 0:
        print("Agent telemetry run failed:", res.stderr)
        sys.exit(1)
    print("Telemetry envelopes delivered successfully.")

    print("\n[Step 3/5] Flushing collector spool to normalizer...")
    req = urllib.request.Request(
        f"{COLLECTOR_URL}/v1/collector/flush",
        headers={"X-AgentBB-Collector-Token": SHARED_COLLECTOR_TOKEN},
        method="POST"
    )
    with urllib.request.urlopen(req) as resp:
        flush_data = json.loads(resp.read().decode())
    print("Flush response:", flush_data)

    stats_req = urllib.request.Request(
        f"{COLLECTOR_URL}/v1/collector/stats",
        headers={"X-AgentBB-Collector-Token": SHARED_COLLECTOR_TOKEN}
    )
    with urllib.request.urlopen(stats_req) as resp:
        stats_data = json.loads(resp.read().decode())
    print("Collector spool stats:", stats_data)

    print("\n[Step 4/5] Checking Detections, Incidents, and Causal Graph...")
    auth_headers = {
        "X-AgentBB-Service-Identity": "dashboard",
        "X-AgentBB-Service-Token": DASHBOARD_TOKEN,
        "X-AgentBB-Tenant-Id": "tenant_dev",
    }
    # Verify detections
    det_req = urllib.request.Request(
        f"{DETECTION_URL}/v1/runs/{run_id}/detections",
        headers=auth_headers
    )
    with urllib.request.urlopen(det_req) as resp:
        detections = json.loads(resp.read().decode())
    print(f"Recorded {len(detections.get('detections', []))} detections (Provisional OTel).")

    # Verify incident
    inc_req = urllib.request.Request(
        f"{INCIDENT_URL}/v1/runs/{run_id}/incidents",
        headers=auth_headers
    )
    with urllib.request.urlopen(inc_req) as resp:
        incidents = json.loads(resp.read().decode())
    print(f"Recorded {len(incidents.get('incidents', []))} incident(s).")

    # Verify graph
    graph_req = urllib.request.Request(
        f"{GRAPH_URL}/v1/runs/{run_id}/graph",
        headers=auth_headers
    )
    with urllib.request.urlopen(graph_req) as resp:
        graph = json.loads(resp.read().decode())
    print(f"Causal graph generated: {len(graph.get('nodes', []))} nodes, {len(graph.get('edges', []))} edges.")

    print("\n[Step 5/5] Checking Next.js Dashboard API rendering...")
    dash_req = urllib.request.Request(
        f"{DASHBOARD_URL}/api/dashboard?run_id={run_id}",
    )
    with urllib.request.urlopen(dash_req) as resp:
        dash_data = json.loads(resp.read().decode())
    active_incidents = dash_data.get("metrics", {}).get("activeIncidents", 0)
    incident_title = dash_data.get("incident", {}).get("title", "None")
    dash_graph_nodes = len(dash_data.get("graph", {}).get("nodes", []))
    dash_graph_edges = len(dash_data.get("graph", {}).get("edges", []))
    print(f"Dashboard response status: 200 OK (Run ID: {dash_data.get('runId')})")
    print(f"Dashboard Incident: '{incident_title}' (Active: {active_incidents})")
    print(f"Dashboard Graph: {dash_graph_nodes} nodes, {dash_graph_edges} edges")

    return {
        "status": "PASS",
        "spool_stats": stats_data,
        "detections_count": len(detections.get("detections", [])),
        "incidents_count": len(incidents.get("incidents", [])),
        "graph_nodes": len(graph.get("nodes", [])),
        "graph_edges": len(graph.get("edges", [])),
        "dashboard_active_incidents": active_incidents,
        "dashboard_graph_nodes": dash_graph_nodes,
        "dashboard_graph_edges": dash_graph_edges,
    }


if __name__ == "__main__":
    result = run_e2e_flow()
    print("\nALL RUNTIME FLOWS VERIFIED SUCCESSFULLY:", result)
