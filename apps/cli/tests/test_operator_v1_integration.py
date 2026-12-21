# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Tests for ABBX CLI v0.2.0 integration with Agent Black Box Operator API v1 (`/operator/v1/*`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from abbx_cli.auth import resolve_auth_credentials
from abbx_cli.client import AbbxClient
from abbx_cli.config import CliConfig
from abbx_cli.errors import (
    EXIT_AUTH_ERROR,
    EXIT_CAPABILITY_UNSUPPORTED,
)
from abbx_cli.main import RuntimeState, app
from tests.conftest import build_synthetic_swarm_dashboard_payload

runner = CliRunner()


def _install_operator_mock(
    monkeypatch: pytest.MonkeyPatch,
    handler: Any,
    *,
    base_url: str = "http://127.0.0.1:3000",
) -> None:
    transport = httpx.MockTransport(handler)

    def _fake_make_client(self: RuntimeState) -> tuple[AbbxClient, CliConfig, Any]:
        cfg, auth = self.load_config_and_auth()
        if not self.base_url_override:
            cfg = CliConfig(
                base_url=base_url,
                timeout_seconds=cfg.timeout_seconds,
                max_response_bytes=cfg.max_response_bytes,
                config_file_path=cfg.config_file_path,
                config_file_exists=cfg.config_file_exists,
            )
        return AbbxClient(cfg, auth, transport=transport), cfg, auth

    monkeypatch.setattr(RuntimeState, "make_client", _fake_make_client)


def test_operator_token_security_rules() -> None:
    # 1. Valid local dev token works on loopback, rejected on remote HTTPS host
    creds = resolve_auth_credentials(env={"ABBX_OPERATOR_TOKEN": "operator_dev_readonly"})
    local_headers = creds.build_headers("http://127.0.0.1:3000/operator/v1/runs")
    assert local_headers["X-ABBX-Operator-Token"] == "operator_dev_readonly"

    with pytest.raises( Exception ) as exc_info:
        creds.build_headers("https://app.abbxai.com/operator/v1/runs")
    assert getattr(exc_info.value, "exit_code", None) == EXIT_AUTH_ERROR

    # 2. Strong operator token works on remote HTTPS, rejected on remote plaintext HTTP
    strong_tok = "op_live_" + ("k" * 30)
    strong_creds = resolve_auth_credentials(env={"ABBX_OPERATOR_TOKEN": strong_tok})
    remote_headers = strong_creds.build_headers("https://app.abbxai.com/operator/v1/runs")
    assert remote_headers["X-ABBX-Operator-Token"] == strong_tok

    with pytest.raises(Exception) as plain_exc:
        strong_creds.build_headers("http://remote.example.com:8000/operator/v1/runs")
    assert getattr(plain_exc.value, "exit_code", None) == EXIT_AUTH_ERROR

    # 3. Internal service tokens are forbidden in ABBX_OPERATOR_TOKEN
    with pytest.raises(Exception) as internal_exc:
        resolve_auth_credentials(env={"ABBX_OPERATOR_TOKEN": "service_dev_dashboard"})
    assert getattr(internal_exc.value, "exit_code", None) == EXIT_AUTH_ERROR


def test_operator_v1_capability_discovery_pagination_and_commands(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected_token = "op_cli_" + ("z" * 28)
    monkeypatch.setenv("ABBX_OPERATOR_TOKEN", expected_token)

    def _op_gateway(req: httpx.Request) -> httpx.Response:
        if req.url.path.startswith("/operator/v1/"):
            if req.headers.get("X-ABBX-Operator-Token") != expected_token:
                return httpx.Response(
                    401,
                    json={"error": {"code": "operator_authentication_required", "message": "Missing operator token"}},
                )

        p = req.url.path
        if p == "/operator/v1/capabilities":
            return httpx.Response(
                200,
                json={
                    "api_version": "operator.v1",
                    "platform_version": "1.1.0",
                    "read_only": True,
                    "historical_event_cap_removed": True,
                },
            )
        if p == "/operator/v1/health":
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "api_version": "operator.v1",
                    "platform_version": "1.1.0",
                    "containment_default_mode": "observe",
                    "granted_scopes": ["operator:read"],
                    "components": {
                        "postgres": True,
                        "neo4j": True,
                        "detection_engine": True,
                        "incident_engine": True,
                        "graph_builder": True,
                        "swarm_engine": True,
                    },
                },
            )
        if p == "/operator/v1/runs":
            cur = req.url.params.get("cursor")
            if not cur:
                items = [
                    {
                        "run_id": f"run_page1_{i:03d}",
                        "event_count": 18,
                        "first_seen": "2026-09-03T10:00:00+00:00",
                        "last_seen": "2026-09-03T10:25:00+00:00",
                        "agent_ids": ["cleanup_agent_01"],
                        "resource_ids": ["invoice_7281"],
                    }
                    for i in range(150)
                ]
                return httpx.Response(
                    200,
                    json={
                        "items": items,
                        "page": {"limit": 150, "returned": 150, "next_cursor": "cur_p2", "has_more": True},
                    },
                )
            items = [
                {
                    "run_id": f"run_page2_{i:03d}",
                    "event_count": 18,
                    "first_seen": "2026-09-02T10:00:00+00:00",
                    "last_seen": "2026-09-02T10:25:00+00:00",
                    "agent_ids": ["finance_agent_01"],
                    "resource_ids": ["invoice_7281"],
                }
                for i in range(75)
            ]
            return httpx.Response(
                200,
                json={"items": items, "page": {"limit": 150, "returned": 75, "next_cursor": None, "has_more": False}},
            )
        if p == "/operator/v1/agents":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "agent_id": "cleanup_agent_01",
                            "agent_definition_id": "cleanup-agent",
                            "event_count": 9,
                            "run_count": 1,
                            "observed_in_runs": ["run_invoice_001"],
                            "parent_agent_ids": ["finance_agent_01"],
                            "first_seen": "2026-09-03T10:24:00+00:00",
                            "last_seen": "2026-09-03T10:24:30+00:00",
                        }
                    ],
                    "page": {"limit": 50, "returned": 1, "next_cursor": None, "has_more": False},
                },
            )
        if p == "/operator/v1/events":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "event_id": "evt_hist_999",
                            "event_type": "tool.execution",
                            "timestamp": "2026-09-03T10:24:29+00:00",
                            "execution": {"run_id": "run_invoice_001"},
                            "actor": {"agent_instance_id": "cleanup_agent_01"},
                            "tool": {"tool_id": "accounting.delete_invoice"},
                            "action": {"verb": "delete", "resource_id": "invoice_7281"},
                            "evidence": {
                            "source": "mcp",
                            "evidence_class": "DIRECT",
                            "integrity": "verified",
                            "confidence": 1.0,
                        },
                            "trace": {"trace_id": "tr_1", "span_id": "sp_1"},
                        }
                    ],
                    "page": {"limit": 100, "returned": 1, "next_cursor": None, "has_more": False},
                },
            )
        if p == "/operator/v1/events/evt_hist_999":
            return httpx.Response(
                200,
                json={
                    "item": {
                        "event_id": "evt_hist_999",
                        "event_type": "tool.execution",
                        "timestamp": "2026-09-03T10:24:29+00:00",
                        "execution": {"run_id": "run_invoice_001"},
                        "actor": {"agent_instance_id": "cleanup_agent_01"},
                        "evidence": {
                            "source": "mcp",
                            "evidence_class": "DIRECT",
                            "integrity": "verified",
                            "confidence": 1.0,
                        },
                    }
                },
            )
        if p == "/operator/v1/detections":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "detection_id": "det_004",
                            "rule_id": "ABB-004",
                            "run_id": "run_invoice_001",
                            "severity": "HIGH",
                            "status": "OPEN",
                            "confidence": 0.94,
                            "title": "Destructive Tool Action Outside Declared Intent",
                        }
                    ],
                    "page": {"limit": 100, "returned": 1, "next_cursor": None, "has_more": False},
                },
            )
        if p == "/operator/v1/incidents":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "incident_id": "inc_invoice_7281",
                            "run_id": "run_invoice_001",
                            "severity": "CRITICAL",
                            "status": "OPEN",
                            "risk_score": 0.899,
                            "evidence_integrity": "VERIFIED",
                            "title": "Invoice 7281 Deleted",
                        }
                    ],
                    "page": {"limit": 50, "returned": 1, "next_cursor": None, "has_more": False},
                },
            )
        if p == "/operator/v1/incidents/inc_invoice_7281":
            return httpx.Response(
                200,
                json={
                    "item": {
                        "incident_id": "inc_invoice_7281",
                        "run_id": "run_invoice_001",
                        "severity": "CRITICAL",
                        "status": "OPEN",
                        "risk_score": 0.899,
                        "causal_confidence": 0.94,
                        "evidence_integrity": "VERIFIED",
                        "title": "Invoice 7281 Deleted",
                        "timeline": [
                            {
                                "event_id": "evt_hist_999",
                                "timestamp": "2026-09-03T10:24:29+00:00",
                                "event_type": "tool.execution",
                                "integrity": "verified",
                                "summary": "delete invoice_7281",
                            }
                        ],
                    },
                    "explanation": {
                        "incident_id": "inc_invoice_7281",
                        "summary": "Confirmed deletion of invoice_7281.",
                        "facts_only": True,
                        "steps": [],
                    },
                },
            )
        if p == "/operator/v1/runs/run_invoice_001/causal-graph":
            return httpx.Response(
                200,
                json={
                    "run_id": "run_invoice_001",
                    "projection_mode": "confirmed_causal_path",
                    "node_count": 2,
                    "edge_count": 1,
                    "min_edge_confidence": 0.94,
                    "nodes": [
                        {"key": "task:t1", "node_type": "Task", "display_name": "Task"},
                        {
                            "key": "agent:cleanup_agent_01",
                            "node_type": "AgentInstance",
                            "display_name": "cleanup_agent_01",
                        },
                    ],
                    "edges": [
                        {
                            "key": "e1",
                            "source": "task:t1",
                            "target": "agent:cleanup_agent_01",
                            "edge_type": "DELEGATED_TO",
                            "evidence_class": "DIRECT",
                            "integrity": "verified",
                            "confidence": 0.94,
                            "evidence_event_ids": ["evt_hist_999"],
                        }
                    ],
                    "causal_path": {"confidence": 0.94},
                },
            )
        if p == "/operator/v1/runs/run_invoice_001/authority-graph":
            return httpx.Response(
                200,
                json={
                    "run_id": "run_invoice_001",
                    "node_count": 2,
                    "edge_count": 1,
                    "nodes": [],
                    "edges": [],
                    "delegations": [],
                },
            )
        if p == "/operator/v1/runs/run_invoice_001/swarm":
            return httpx.Response(
                200,
                json={
                    "run_id": "run_invoice_001",
                    "evidence_class": "DERIVED",
                    "swarm_risk_score": "Not scored",
                    "assessments": {
                        "swarm_assessment": {
                            "assessment_type": "swarm_coordination",
                            "evidence_class": "DERIVED",
                            "coordinated_activity_observed": True,
                            "confidence": 0.88,
                            "summary": "Observed delegation from finance_agent_01 to cleanup_agent_01.",
                        }
                    },
                },
            )
        if p == "/operator/v1/runs/run_invoice_001/provenance":
            return httpx.Response(
                200,
                json={
                    "run_id": "run_invoice_001",
                    "event_count": 18,
                    "truncated": False,
                    "verification_posture": "VERIFIED",
                    "evidence_classes": {"DIRECT": 17, "CORROBORATED": 1},
                    "integrity_counts": {"verified": 18},
                    "sources": ["mcp"],
                    "source_formats": ["canonical_v01"],
                    "adapters": ["mcp_native"],
                    "trace_ids": ["tr_1"],
                    "span_count": 18,
                    "containment_events": [],
                    "ledger": [
                        {
                            "event_id": "evt_hist_999",
                            "event_type": "tool.execution",
                            "timestamp": "2026-09-03T10:24:29+00:00",
                            "source": "mcp",
                            "evidence_class": "DIRECT",
                            "integrity": "verified",
                            "confidence": 1.0,
                            "trace_id": "tr_1",
                            "span_id": "sp_1",
                        }
                    ],
                },
            )
        return httpx.Response(404, json={"error": {"code": "not_found", "message": "not found"}})

    _install_operator_mock(monkeypatch, _op_gateway)
    cfg = tmp_path / "cfg.toml"

    # 1. Status & Doctor via Operator API v1
    r_status = runner.invoke(app, ["--config", str(cfg), "--format", "json", "status", "--no-probe-local-services"])
    assert r_status.exit_code == 0
    assert json.loads(r_status.stdout)["api_contract"] == "operator.v1"

    r_doc = runner.invoke(app, ["--config", str(cfg), "--format", "json", "doctor"])
    assert r_doc.exit_code == 0
    assert json.loads(r_doc.stdout)["healthy"] is True

    # 2. Multi-page historical runs (>200 runs via --all-pages)
    r_runs = runner.invoke(app, ["--config", str(cfg), "--format", "json", "runs", "list", "--all-pages"])
    assert r_runs.exit_code == 0
    runs_body = json.loads(r_runs.stdout)
    assert runs_body["count"] == 225
    assert runs_body["page"]["pages_fetched"] == 2

    # 3. Direct historical event lookup without --run-id
    r_ev = runner.invoke(app, ["--config", str(cfg), "--format", "json", "events", "get", "evt_hist_999"])
    assert r_ev.exit_code == 0
    assert json.loads(r_ev.stdout)["contract_source"] == "/operator/v1/events/{event_id}"

    # 4. Direct incident investigation & provenance inspection
    r_inv = runner.invoke(app, ["--config", str(cfg), "--format", "json", "investigate", "inc_invoice_7281"])
    assert r_inv.exit_code == 0
    assert json.loads(r_inv.stdout)["incident"]["evidence_integrity"] == "VERIFIED"

    r_prov = runner.invoke(app, ["--config", str(cfg), "--format", "json", "provenance", "inspect", "run_invoice_001"])
    assert r_prov.exit_code == 0
    assert json.loads(r_prov.stdout)["verification_posture"] == "VERIFIED"

    # 5. Missing operator token fails closed (no fallback to /api/dashboard!)
    monkeypatch.delenv("ABBX_OPERATOR_TOKEN", raising=False)
    r_unauth = runner.invoke(app, ["--config", str(cfg), "--format", "json", "runs", "list"])
    assert r_unauth.exit_code == EXIT_AUTH_ERROR


def test_v10_legacy_gateway_rejects_v11_only_capabilities_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    legacy_payload = build_synthetic_swarm_dashboard_payload()

    def _legacy_gateway(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/operator/v1/capabilities":
            return httpx.Response(404, json={"error": "not_found"})
        if req.url.path == "/api/dashboard":
            return httpx.Response(200, json=legacy_payload)
        return httpx.Response(404, json={"error": "not_found"})

    _install_operator_mock(monkeypatch, _legacy_gateway)
    cfg = tmp_path / "cfg.toml"

    # Standard command falls back cleanly to v1.0.0 /api/dashboard
    r_runs = runner.invoke(app, ["--config", str(cfg), "--format", "json", "runs", "list"])
    assert r_runs.exit_code == 0
    assert json.loads(r_runs.stdout)["count"] == 2

    # v1.1.0-only command returns EXIT_CAPABILITY_UNSUPPORTED (6)
    r_prov = runner.invoke(
        app,
        ["--config", str(cfg), "--format", "json", "provenance", "inspect", "run_swarm_demo_001"],
    )
    assert r_prov.exit_code == EXIT_CAPABILITY_UNSUPPORTED

    # v1.1.0-only --cursor flag returns EXIT_CAPABILITY_UNSUPPORTED (6)
    r_cur = runner.invoke(app, ["--config", str(cfg), "--format", "json", "events", "list", "--cursor", "abc"])
    assert r_cur.exit_code == EXIT_CAPABILITY_UNSUPPORTED
