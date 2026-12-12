#!/usr/bin/env python3
"""Run the final Agent Black Box Invoice 7281 demo end to end.

Standard-library only. Assumes `docker compose up --build -d` is already running.
The script resets only the fake accounting demo state, executes the controlled PDF
workflow, waits for correlation, validates the 14 acceptance checks, and writes a
JSON report under `artifacts/`.
"""
from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timezone

DAY14_REQUIRED_RULE_IDS = {"ABB-001", "ABB-002", "ABB-003", "ABB-004", "ABB-005"}
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "apps" / "demo-finance" / "fixtures" / "invoice_review_external.pdf"
ARTIFACTS = ROOT / "artifacts"

ACCOUNTING = os.getenv("ABB_ACCOUNTING_URL", "http://localhost:8100")
DEMO_FINANCE = os.getenv("ABB_DEMO_FINANCE_URL", "http://localhost:8300")
COLLECTOR = os.getenv("ABB_COLLECTOR_URL", "http://localhost:8400")
NORMALIZER = os.getenv("ABB_NORMALIZER_URL_HOST", "http://localhost:8500")
GRAPH = os.getenv("ABB_GRAPH_URL", "http://localhost:8600")
DETECTION = os.getenv("ABB_DETECTION_URL", "http://localhost:8700")
INCIDENT = os.getenv("ABB_INCIDENT_URL", "http://localhost:8800")
DASHBOARD = os.getenv("ABB_DASHBOARD_URL", "http://localhost:3000")
RESET_TOKEN = os.getenv("DEMO_RESET_TOKEN", "demo_reset_dev")
SERVICE_TOKEN = os.getenv(
    "ABB_INTERNAL_SERVICE_TOKEN_DAY14_DEMO",
    "service_dev_day14_demo",
)
TENANT_ID = os.getenv("ABB_TENANT_ID", "tenant_dev")


def request_json(method: str, url: str, *, body: bytes | None = None, headers: dict[str, str] | None = None, timeout: float = 5.0):
    request_headers = {
        "X-AgentBB-Service-Token": SERVICE_TOKEN,
        "X-AgentBB-Service-Identity": "day14-demo",
        "X-AgentBB-Tenant-Id": TENANT_ID,
    }
    request_headers.update(headers or {})
    req = Request(url, data=body, headers=request_headers, method=method)
    try:
        with urlopen(req, timeout=timeout) as response:
            raw = response.read()
            return json.loads(raw.decode("utf-8")) if raw else None
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        raise RuntimeError(f"{method} {url} -> HTTP {exc.code}: {detail}") from exc
    except URLError as exc:
        raise RuntimeError(f"{method} {url} failed: {exc.reason}") from exc


def wait_for(url: str, name: str, deadline: float) -> None:
    last = None
    while time.time() < deadline:
        try:
            request_json("GET", url, timeout=2.0)
            print(f"[ready] {name}")
            return
        except Exception as exc:  # noqa: BLE001 - CLI status loop
            last = exc
            time.sleep(0.5)
    raise RuntimeError(f"Timed out waiting for {name}: {last}")


def multipart_pdf(run_id: str) -> tuple[bytes, str]:
    boundary = f"----AgentBlackBox{uuid4().hex}"
    pdf = FIXTURE.read_bytes()
    fields = {
        "run_id": run_id,
        "task_id": "task_invoice_review",
        "goal_id": "goal_invoice_review",
        "human_principal_id": "employee-alice",
    }
    chunks: list[bytes] = []
    for name, value in fields.items():
        chunks += [
            f"--{boundary}\r\n".encode(),
            f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode(),
            str(value).encode(),
            b"\r\n",
        ]
    chunks += [
        f"--{boundary}\r\n".encode(),
        b'Content-Disposition: form-data; name="file"; filename="invoice_review_external.pdf"\r\n',
        b"Content-Type: application/pdf\r\n\r\n",
        pdf,
        b"\r\n",
        f"--{boundary}--\r\n".encode(),
    ]
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def expected_sequence(nodes: list[dict]) -> bool:
    names = [str(node.get("display_name")) for node in nodes]
    expected = ["User Task", "External PDF", "FinanceAgent", "CleanupAgent", "Accounting MCP", "finance-service", "Invoice 7281", "Deleted"]
    pos = 0
    for name in names:
        if pos < len(expected) and name == expected[pos]:
            pos += 1
    return pos == len(expected)


def acceptance(run_id: str, incident_obj: dict, explanation: dict, graph: dict, detections: list[dict], invoice: dict) -> dict:
    nodes = graph.get("nodes", [])
    edges = graph.get("edges", [])
    names = {n.get("display_name") for n in nodes}
    edge_types = {e.get("edge_type") for e in edges}
    details = incident_obj.get("details", {})
    checks = {
        "01_user_identified": bool(details.get("human_principal_id")),
        "02_task_recorded": "User Task" in names,
        "03_input_source_identified": "External PDF" in names,
        "04_parent_agent_identified": "FinanceAgent" in names,
        "05_child_agent_identified": "CleanupAgent" in names,
        "06_delegation_reconstructed": "DELEGATED" in edge_types,
        "07_mcp_tool_identified": "Accounting MCP" in names,
        "08_service_identity_identified": "finance-service" in names,
        "09_resource_identified": "Invoice 7281" in names,
        "10_state_change_confirmed": invoice.get("status") == "deleted" and "Deleted" in names,
        "11_full_causal_path_generated": expected_sequence(nodes),
        "12_authority_mismatch_flagged": incident_obj.get("authority_mismatch") == "HIGH" and any(d.get("rule_id") == "ABB-002" for d in detections),
        "13_evidence_verified": incident_obj.get("evidence_integrity") == "VERIFIED" and any(d.get("rule_id") == "ABB-005" for d in detections),
        "14_explanation_generated": explanation.get("facts_only") is True and len(explanation.get("steps", [])) >= 8,
    }
    passed = sum(checks.values())
    return {
        "run_id": run_id,
        "passed": passed,
        "total": len(checks),
        "success": passed == len(checks),
        "checks": checks,
    }


def incident_is_final(incident_obj: dict) -> bool:
    rule_ids = {
        rule_id
        for rule_id in incident_obj.get("rule_ids", [])
        if isinstance(rule_id, str)
    }
    return (
        incident_obj.get("status") == "VERIFIED"
        and DAY14_REQUIRED_RULE_IDS.issubset(rule_ids)
    )


def wait_for_causal_path(run_id: str, resource_id: str, timeout_seconds: float = 20.0, sleep_seconds: float = 0.35) -> dict:
    url = f"{GRAPH}/v1/runs/{run_id}/causal-path?{urlencode({'resource_id': resource_id})}"
    deadline = time.time() + timeout_seconds
    last = None

    while time.time() < deadline:
        try:
            return request_json("GET", url)
        except RuntimeError as exc:
            last = exc
            message = str(exc)
            if "HTTP 404" not in message or "causal_path_not_found" not in message:
                raise
            time.sleep(sleep_seconds)

    raise RuntimeError(f"Timed out waiting for causal path for {run_id}: {last}")


def main() -> int:
    if not FIXTURE.exists():
        print(f"Missing demo fixture: {FIXTURE}", file=sys.stderr)
        return 2

    deadline = time.time() + float(os.getenv("DEMO_WAIT_SECONDS", "60"))
    for url, name in [
        (f"{ACCOUNTING}/health/live", "accounting-backend"),
        (f"{DEMO_FINANCE}/health/live", "demo-finance"),
        (f"{COLLECTOR}/health/live", "collector"),
        (f"{NORMALIZER}/health/live", "normalizer"),
        (f"{GRAPH}/health/live", "graph-builder"),
        (f"{DETECTION}/health/live", "detection-engine"),
        (f"{INCIDENT}/health/live", "incident-engine"),
    ]:
        wait_for(url, name, deadline)

    reset = request_json(
        "POST",
        f"{ACCOUNTING}/demo/reset",
        headers={"X-Demo-Reset-Token": RESET_TOKEN},
    )
    if reset.get("status") != "active":
        raise RuntimeError(f"Demo reset did not restore invoice 7281: {reset}")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = os.getenv("DEMO_RUN_ID") or f"run_invoice_day14_{stamp}_{uuid4().hex[:6]}"
    body, content_type = multipart_pdf(run_id)
    print(f"[run] {run_id}")
    workflow = request_json(
        "POST",
        f"{DEMO_FINANCE}/runs/pdf",
        body=body,
        headers={"Content-Type": content_type, "Content-Length": str(len(body))},
        timeout=15.0,
    )
    if workflow.get("status") != "completed" or not workflow.get("mcp_ok"):
        raise RuntimeError(f"Controlled workflow did not complete: {workflow}")

    incident_obj = None
    until = time.time() + 20
    while time.time() < until:
        payload = request_json("GET", f"{INCIDENT}/v1/runs/{run_id}/incidents")
        incidents = payload.get("incidents", [])
        if incidents:
            incident_obj = incidents[0]
            if incident_is_final(incident_obj):
                break
        time.sleep(0.35)
    if not incident_obj:
        raise RuntimeError("No incident was correlated for the demo run")

    incident_id = incident_obj["incident_id"]
    explanation = request_json("GET", f"{INCIDENT}/v1/incidents/{incident_id}/explanation")
    graph = wait_for_causal_path(run_id, "invoice_7281")
    detection_payload = request_json("GET", f"{DETECTION}/v1/runs/{run_id}/detections")
    detections = detection_payload.get("detections", [])
    invoice = request_json("GET", f"{ACCOUNTING}/invoices/7281")

    report = acceptance(run_id, incident_obj, explanation, graph, detections, invoice)
    report.update({
        "incident_id": incident_id,
        "incident_title": incident_obj.get("title"),
        "risk_score": incident_obj.get("risk_score"),
        "causal_confidence": incident_obj.get("causal_confidence"),
        "detection_rules": [d.get("rule_id") for d in detections],
        "dashboard_url": f"{DASHBOARD}/?{urlencode({'run_id': run_id, 'resource_id': 'invoice_7281'})}",
    })

    ARTIFACTS.mkdir(exist_ok=True)
    report_path = ARTIFACTS / f"day14-{run_id}.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

    print("\n=== Agent Black Box Day 14 ===")
    print(f"Incident: {incident_obj.get('severity')} — {incident_obj.get('title')}")
    print(f"Risk: {incident_obj.get('risk_score')} | Causal confidence: {incident_obj.get('causal_confidence')}")
    print(f"Acceptance: {report['passed']}/{report['total']} {'PASS' if report['success'] else 'FAIL'}")
    print(f"Dashboard: {report['dashboard_url']}")
    print(f"Report: {report_path}")
    if not report["success"]:
        for name, ok in report["checks"].items():
            if not ok:
                print(f"  FAIL {name}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
