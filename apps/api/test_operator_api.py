from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import httpx
from fastapi.testclient import TestClient

from app.dependencies import get_event_store
from app.event_store import InMemoryEventStore
from app.main import app
from app.operator_api import get_operator_upstream_transport
from packages.schemas import SecurityEvent


def _make_event(
    event_id: str,
    run_id: str,
    *,
    ts: datetime,
    agent_instance_id: str = "cleanup_agent_01",
    agent_definition_id: str = "cleanup-agent",
    integrity: str = "verified",
) -> SecurityEvent:
    return SecurityEvent.model_validate(
        {
            "schema_version": "0.1",
            "event_id": event_id,
            "event_type": "tool.execution",
            "timestamp": ts.isoformat(),
            "execution": {
                "run_id": run_id,
                "task_id": "task_invoice_review",
            },
            "actor": {
                "agent_definition_id": agent_definition_id,
                "agent_instance_id": agent_instance_id,
                "parent_agent_id": "finance_agent_01",
                "human_principal_id": "employee-alice",
            },
            "trace": {
                "trace_id": "trace_invoice_001",
                "span_id": f"span_{event_id}",
            },
            "tool": {
                "tool_id": "accounting.delete_invoice",
                "tool_call_id": f"call_{event_id}",
                "mcp_server_id": "mcp_accounting",
            },
            "action": {
                "action_id": f"act_{event_id}",
                "verb": "delete",
                "resource_id": "invoice_7281",
                "resource_type": "invoice",
                "risk_class": "destructive_write",
            },
            "effect": {"status": "confirmed"},
            "evidence": {
                "source": "mcp",
                "evidence_class": "DIRECT",
                "confidence": 1.0,
                "integrity": integrity,
                "content_stored": False,
            },
            "normalization": {
                "source_format": "canonical_v01",
                "adapter": "mcp_native",
            },
        }
    )


def _mock_upstream_transport() -> httpx.MockTransport:
    def _handler(request: httpx.Request) -> httpx.Response:
        # Verify internal transport uses least-privilege api-operator identity
        if request.url.path.startswith("/v1/"):
            assert request.headers.get("X-AgentBB-Service-Identity") == "api-operator"

        path = request.url.path
        if path == "/health/live":
            return httpx.Response(200, json={"status": "ok"})
        if path == "/v1/detections":
            sev = request.url.params.get("severity")
            items = [
                {
                    "detection_id": "det_001",
                    "run_id": "run_invoice_001",
                    "rule_id": "ABB-004",
                    "title": "Destructive Tool Action Outside Declared Intent",
                    "severity": "HIGH",
                    "status": "OPEN",
                    "confidence": 0.94,
                    "last_seen": "2026-09-03T10:25:00+00:00",
                }
            ]
            if sev and sev != "HIGH":
                items = []
            return httpx.Response(
                200,
                json={
                    "detections": items,
                    "next_cursor": None,
                },
            )
        if path == "/v1/detections/det_001":
            return httpx.Response(
                200,
                json={
                    "detection_id": "det_001",
                    "run_id": "run_invoice_001",
                    "rule_id": "ABB-004",
                    "severity": "HIGH",
                },
            )
        if path == "/v1/incidents":
            return httpx.Response(
                200,
                json={
                    "incidents": [
                        {
                            "incident_id": "inc_invoice_7281",
                            "run_id": "run_invoice_001",
                            "title": "Invoice 7281 Deleted",
                            "severity": "CRITICAL",
                            "status": "OPEN",
                            "evidence_integrity": "VERIFIED",
                            "last_seen": "2026-09-03T10:25:05+00:00",
                        }
                    ],
                    "next_cursor": None,
                },
            )
        if path == "/v1/incidents/inc_invoice_7281":
            return httpx.Response(
                200,
                json={
                    "incident_id": "inc_invoice_7281",
                    "run_id": "run_invoice_001",
                    "title": "Invoice 7281 Deleted",
                    "severity": "CRITICAL",
                    "status": "OPEN",
                    "evidence_integrity": "VERIFIED",
                },
            )
        if path == "/v1/incidents/inc_invoice_7281/explanation":
            return httpx.Response(
                200,
                json={
                    "incident_id": "inc_invoice_7281",
                    "summary": "Indirect prompt injection led to invoice_7281 deletion.",
                    "facts_only": True,
                },
            )
        if path == "/v1/runs/run_invoice_001/graph":
            return httpx.Response(
                200,
                json={
                    "run_id": "run_invoice_001",
                    "nodes": [
                        {"key": "task:task_invoice_review", "node_type": "Task", "display_name": "Invoice Review", "properties": {}},
                        {"key": "agent:cleanup_agent_01", "node_type": "AgentInstance", "display_name": "cleanup_agent_01", "properties": {}},
                        {"key": "grant:grant_737", "node_type": "AuthorityGrant", "display_name": "grant_737", "properties": {}},
                        {"key": "resource:invoice_7281", "node_type": "Resource", "display_name": "invoice_7281", "properties": {"resource_id": "invoice_7281"}},
                    ],
                    "edges": [
                        {
                            "key": "e1",
                            "source": "task:task_invoice_review",
                            "target": "agent:cleanup_agent_01",
                            "edge_type": "DELEGATED_TO",
                            "run_id": "run_invoice_001",
                            "evidence_event_ids": ["evt_001"],
                            "evidence_class": "DIRECT",
                            "confidence": 0.94,
                            "integrity": "verified",
                            "properties": {},
                        },
                        {
                            "key": "e2",
                            "source": "agent:cleanup_agent_01",
                            "target": "grant:grant_737",
                            "edge_type": "AUTHORIZED_BY",
                            "run_id": "run_invoice_001",
                            "evidence_event_ids": ["evt_001"],
                            "evidence_class": "DIRECT",
                            "confidence": 1.0,
                            "integrity": "verified",
                            "properties": {},
                        },
                    ],
                },
            )
        if path == "/v1/runs/run_invoice_001/causal-path":
            return httpx.Response(
                200,
                json={
                    "run_id": "run_invoice_001",
                    "start_key": "task:task_invoice_review",
                    "end_key": "state:invoice_7281:deleted",
                    "confidence": 0.94,
                    "nodes": [],
                    "edges": [],
                },
            )
        if path.startswith("/v1/runs/run_invoice_001/"):
            return httpx.Response(
                200,
                json={
                    "run_id": "run_invoice_001",
                    "assessment": {"status": "observed", "evidence_class": "DERIVED"},
                },
            )
        return httpx.Response(404, json={"detail": "not_found"})

    return httpx.MockTransport(_handler)


def _build_test_client() -> tuple[TestClient, InMemoryEventStore]:
    mem_store = InMemoryEventStore()
    transport = _mock_upstream_transport()
    app.dependency_overrides[get_event_store] = lambda: mem_store
    app.dependency_overrides[get_operator_upstream_transport] = lambda: transport
    return TestClient(app), mem_store


def teardown_function() -> None:
    app.dependency_overrides.pop(get_event_store, None)
    app.dependency_overrides.pop(get_operator_upstream_transport, None)


def test_operator_api_requires_authentication_and_rejects_internal_tokens() -> None:
    client, _ = _build_test_client()

    unauth = client.get("/operator/v1/capabilities")
    assert unauth.status_code == 401
    assert unauth.json()["error"]["code"] == "operator_authentication_required"

    wrong = client.get(
        "/operator/v1/capabilities",
        headers={"X-ABBX-Operator-Token": "wrong_operator_token"},
    )
    assert wrong.status_code == 401
    assert wrong.json()["error"]["code"] == "invalid_operator_token"

    # Attempt privilege boundary confusion using internal service token
    internal_token = "service_dev_" + "dashboard"
    priv_confusion = client.get(
        "/operator/v1/runs",
        headers={"X-ABBX-Operator-Token": internal_token},
    )
    assert priv_confusion.status_code == 403
    assert priv_confusion.json()["error"]["code"] == "operator_privilege_boundary_violation"

    # Attempt sending internal service transport header
    header_confusion = client.get(
        "/operator/v1/runs",
        headers={
            "X-ABBX-Operator-Token": "operator_dev_readonly",
            "X-AgentBB-Service-Identity": "dashboard",
        },
    )
    assert header_confusion.status_code == 403
    assert header_confusion.json()["error"]["code"] == "operator_privilege_boundary_violation"


def test_operator_scoped_tokens_and_production_fail_closed(monkeypatch) -> None:
    client, _ = _build_test_client()
    scoped_tok = "op_scoped_" + ("r" * 26)
    primary_tok = "op_primary_" + ("p" * 25)

    monkeypatch.setenv("ABB_OPERATOR_READ_TOKEN", primary_tok)
    monkeypatch.setenv(
        "ABB_OPERATOR_SCOPED_TOKENS_JSON",
        json.dumps({scoped_tok: ["runs:read", "capabilities:read"]}),
    )

    ok_runs = client.get(
        "/operator/v1/runs",
        headers={"Authorization": f"Bearer {scoped_tok}"},
    )
    assert ok_runs.status_code == 200

    denied_incidents = client.get(
        "/operator/v1/incidents",
        headers={"Authorization": f"Bearer {scoped_tok}"},
    )
    assert denied_incidents.status_code == 403
    assert denied_incidents.json()["error"]["code"] == "insufficient_operator_scope"

    # Reject write scope configuration
    monkeypatch.setenv(
        "ABB_OPERATOR_SCOPED_TOKENS_JSON",
        json.dumps({scoped_tok: ["events:write"]}),
    )
    misconf = client.get(
        "/operator/v1/runs",
        headers={"X-ABBX-Operator-Token": primary_tok},
    )
    assert misconf.status_code == 503
    assert misconf.json()["error"]["code"] == "operator_auth_misconfigured"

    # Production rejects weak default operator_dev_readonly
    monkeypatch.delenv("ABB_OPERATOR_SCOPED_TOKENS_JSON", raising=False)
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("ABB_OPERATOR_READ_TOKEN", "operator_dev_readonly")
    prod_fail = client.get(
        "/operator/v1/capabilities",
        headers={"X-ABBX-Operator-Token": "operator_dev_readonly"},
    )
    assert prod_fail.status_code == 503
    assert prod_fail.json()["error"]["code"] == "operator_auth_not_configured"


def test_historical_cursor_pagination_removes_200_event_cap() -> None:
    client, mem_store = _build_test_client()
    base_ts = datetime(2026, 9, 3, 10, 0, 0, tzinfo=timezone.utc)

    # Insert 245 events across 210 distinct runs (>200 legacy cap)
    for idx in range(245):
        run_id = f"run_hist_{idx % 210:03d}"
        mem_store.save(
            _make_event(
                f"evt_hist_{idx:04d}",
                run_id,
                ts=base_ts + timedelta(seconds=idx),
                agent_instance_id=f"agent_{idx % 5:02d}",
            )
        )

    headers = {"X-ABBX-Operator-Token": "operator_dev_readonly"}

    # Page through all 245 events in pages of 100
    seen_events: list[str] = []
    cursor: str | None = None
    while True:
        params: dict[str, object] = {"limit": 100}
        if cursor:
            params["cursor"] = cursor
        resp = client.get("/operator/v1/events", params=params, headers=headers)
        assert resp.status_code == 200
        body = resp.json()
        seen_events.extend(item["event_id"] for item in body["items"])
        cursor = body["page"]["next_cursor"]
        if not body["page"]["has_more"]:
            break

    assert len(seen_events) == 245
    assert len(set(seen_events)) == 245
    assert seen_events[0] == "evt_hist_0244"
    assert seen_events[-1] == "evt_hist_0000"

    # Page through all 210 runs (proving >200 run discovery works)
    seen_runs: list[str] = []
    run_cursor: str | None = None
    while True:
        params = {"limit": 120}
        if run_cursor:
            params["cursor"] = run_cursor
        resp = client.get("/operator/v1/runs", params=params, headers=headers)
        assert resp.status_code == 200
        body = resp.json()
        seen_runs.extend(item["run_id"] for item in body["items"])
        run_cursor = body["page"]["next_cursor"]
        if not body["page"]["has_more"]:
            break

    assert len(seen_runs) == 210
    assert len(set(seen_runs)) == 210

    # Tampered cursor fails closed with 400 invalid_cursor
    tampered = client.get(
        "/operator/v1/events",
        params={"cursor": "eyJwIjoiYmFkIiwicyI6IjAwMDAifQ"},
        headers=headers,
    )
    assert tampered.status_code == 400
    assert tampered.json()["error"]["code"] == "invalid_cursor"


def test_operator_endpoints_validation_graphs_swarm_and_provenance() -> None:
    client, mem_store = _build_test_client()
    ts = datetime(2026, 9, 3, 10, 24, 29, tzinfo=timezone.utc)
    mem_store.save(_make_event("evt_001", "run_invoice_001", ts=ts, integrity="verified"))
    mem_store.save(
        _make_event(
            "evt_002",
            "run_provisional_001",
            ts=ts + timedelta(seconds=5),
            integrity="unverified",
        )
    )

    headers = {"X-ABBX-Operator-Token": "operator_dev_readonly"}

    caps = client.get("/operator/v1/capabilities", headers=headers)
    assert caps.status_code == 200
    assert caps.json()["api_version"] == "operator.v1"
    assert caps.json()["historical_event_cap_removed"] is True

    agents = client.get("/operator/v1/agents", params={"run_id": "run_invoice_001"}, headers=headers)
    assert agents.status_code == 200
    assert agents.json()["items"][0]["agent_id"] == "cleanup_agent_01"

    ev = client.get("/operator/v1/events/evt_001", headers=headers)
    assert ev.status_code == 200
    assert ev.json()["item"]["event_id"] == "evt_001"

    dets = client.get("/operator/v1/detections", params={"severity": "HIGH"}, headers=headers)
    assert dets.status_code == 200
    assert len(dets.json()["items"]) == 1

    inc = client.get("/operator/v1/incidents/inc_invoice_7281", headers=headers)
    assert inc.status_code == 200
    assert inc.json()["item"]["evidence_integrity"] == "VERIFIED"
    assert inc.json()["explanation"]["facts_only"] is True

    cgraph = client.get("/operator/v1/runs/run_invoice_001/causal-graph", headers=headers)
    assert cgraph.status_code == 200
    assert cgraph.json()["projection_mode"] == "confirmed_causal_path"
    assert cgraph.json()["node_count"] == 4

    agraph = client.get("/operator/v1/runs/run_invoice_001/authority-graph", headers=headers)
    assert agraph.status_code == 200
    assert len(agraph.json()["delegations"]) == 1
    assert len(agraph.json()["authority_artifacts"]) == 1

    swarm = client.get("/operator/v1/runs/run_invoice_001/swarm", headers=headers)
    assert swarm.status_code == 200
    assert swarm.json()["evidence_class"] == "DERIVED"
    assert swarm.json()["swarm_risk_score"] == "Not scored"

    prov_verified = client.get("/operator/v1/runs/run_invoice_001/provenance", headers=headers)
    assert prov_verified.status_code == 200
    assert prov_verified.json()["verification_posture"] == "VERIFIED"

    prov_unverified = client.get("/operator/v1/runs/run_provisional_001/provenance", headers=headers)
    assert prov_unverified.status_code == 200
    assert prov_unverified.json()["verification_posture"] == "PROVISIONAL_UNVERIFIED"

    # Validation checks: pagination abuse, path traversal, reversed time window, OpenAPI presence
    assert client.get("/operator/v1/events", params={"limit": 5000}, headers=headers).status_code == 400
    assert client.get("/operator/v1/events/bad..id", headers=headers).status_code == 400
    assert (
        client.get(
            "/operator/v1/events",
            params={"since": "2026-09-05T00:00:00Z", "until": "2026-09-04T00:00:00Z"},
            headers=headers,
        ).status_code
        == 400
    )

    openapi = client.get("/openapi.json")
    assert openapi.status_code == 200
    assert "/operator/v1/runs" in openapi.json()["paths"]
    assert "/operator/v1/runs/{run_id}/provenance" in openapi.json()["paths"]
