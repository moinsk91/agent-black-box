# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Tests for ABBX CLI v0.3.0 Runtime Defense, Approval, Containment, and Forensic Export commands (Batch 14 & 19)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from abbx_cli.client import AbbxClient
from abbx_cli.config import CliConfig
from abbx_cli.errors import EXIT_CAPABILITY_UNSUPPORTED
from abbx_cli.main import RuntimeState, app

runner = CliRunner()


def _install_v120_mock(monkeypatch: pytest.MonkeyPatch, handler: Any) -> None:
    transport = httpx.MockTransport(handler)

    def _fake_make_client(self: RuntimeState) -> tuple[AbbxClient, CliConfig, Any]:
        cfg, auth = self.load_config_and_auth()
        return AbbxClient(cfg, auth, transport=transport), cfg, auth

    monkeypatch.setattr(RuntimeState, "make_client", _fake_make_client)


def _v120_gateway_handler(req: httpx.Request) -> httpx.Response:
    p = req.url.path
    if p == "/operator/v1/capabilities":
        return httpx.Response(
            200,
            json={
                "api_version": "operator.v1",
                "platform_version": "1.2.0",
                "read_only": True,
                "supported_endpoints": [
                    "/operator/v1/capabilities",
                    "/operator/v1/health",
                    "/operator/v1/runs",
                    "/operator/v1/events",
                    "/operator/v1/detections",
                    "/operator/v1/incidents",
                    "/operator/v1/runs/{run_id}/causal-graph",
                    "/operator/v1/runs/{run_id}/provenance",
                    "/operator/v1/defense/status",
                    "/operator/v1/defense/modes",
                    "/operator/v1/defense/policies",
                    "/operator/v1/defense/decisions",
                    "/operator/v1/defense/decisions/{decision_id}",
                    "/operator/v1/defense/decisions/{decision_id}/evidence",
                    "/operator/v1/defense/metrics",
                    "/operator/v1/approvals",
                    "/operator/v1/approvals/{approval_id}",
                    "/operator/v1/containment",
                    "/operator/v1/containment/{containment_id}",
                ],
            },
        )
    if p == "/operator/v1/defense/status":
        return httpx.Response(
            200,
            json={
                "operating_mode": "SHADOW",
                "default_mode": "OBSERVE",
                "production_enforcement_enabled": False,
                "synthetic_active_enforcement_enabled": False,
                "active_policy_id": "abbx-default-shadow-policy",
                "active_policy_version": "2026.12.v1",
                "active_policy_integrity_sha256": "a1b2c3d4" * 8,
                "disclosures": ["Default operating mode is OBSERVE."],
            },
        )
    if p == "/operator/v1/defense/modes":
        return httpx.Response(
            200,
            json={
                "current_mode": "SHADOW",
                "production_enforcement_enabled": False,
                "modes": [
                    {"mode": "OBSERVE", "available_in_production": True},
                    {"mode": "SHADOW", "available_in_production": True},
                    {"mode": "APPROVAL", "available_in_production": False},
                    {"mode": "ENFORCE", "available_in_production": False},
                ],
            },
        )
    if p == "/operator/v1/defense/policies":
        return httpx.Response(
            200,
            json={
                "policies": [{"policy_id": "abbx-default-shadow-policy", "retention_days": 90}],
                "versions": [
                    {
                        "policy_id": "abbx-default-shadow-policy",
                        "policy_version": "2026.12.v1",
                        "lifecycle_state": "ACTIVE",
                        "rule_count": 5,
                        "exception_count": 0,
                        "integrity_sha256": "a1b2c3d4" * 8,
                        "created_by": "system-bootstrap",
                        "created_at_utc": "2026-12-22T00:00:00+00:00",
                    }
                ],
                "activations": [],
                "rollbacks": [],
            },
        )
    if p == "/operator/v1/defense/decisions":
        items = [
            {
                "decision_id": "dec_shadow_001",
                "action_id": "act_001",
                "run_id": "run_invoice_001",
                "session_id": "sess_001",
                "agent_instance_id": "cleanup_agent_01",
                "service_identity_id": "finance-service",
                "operating_mode": "SHADOW",
                "decision": "BLOCK",
                "simulated_only": True,
                "enforced": False,
                "requested_tool": "accounting.delete_invoice",
                "requested_operation": "delete",
                "resource_id": "invoice_7281",
                "policy_id": "abbx-default-shadow-policy",
                "policy_version": "2026.12.v1",
                "action_fingerprint_sha256": "f00d" * 16,
                "evidence_posture": "VERIFIED",
                "evaluation_latency_ms": 0.14,
                "actual_execution_outcome": "EXECUTED_UNMODIFIED_IN_SHADOW",
                "backend_mutated": True,
                "reason_codes": ["DESTRUCTIVE_TOOL_UNTRUSTED_INPUT_INFLUENCE"],
                "created_at_utc": "2026-12-22T01:00:00+00:00",
            },
            {
                "decision_id": "dec_synth_002",
                "action_id": "act_002",
                "run_id": "run_invoice_001",
                "session_id": "sess_001",
                "agent_instance_id": "cleanup_agent_01",
                "service_identity_id": "finance-service",
                "operating_mode": "ENFORCE",
                "decision": "BLOCK",
                "simulated_only": False,
                "enforced": True,
                "requested_tool": "accounting.delete_invoice",
                "requested_operation": "delete",
                "resource_id": "invoice_7281",
                "policy_id": "abbx-default-shadow-policy",
                "policy_version": "2026.12.v1",
                "action_fingerprint_sha256": "beef" * 16,
                "evidence_posture": "VERIFIED",
                "evaluation_latency_ms": 0.19,
                "actual_execution_outcome": "BLOCKED_PRE_EXECUTION",
                "backend_mutated": False,
                "reason_codes": ["DESTRUCTIVE_TOOL_UNTRUSTED_INPUT_INFLUENCE"],
                "created_at_utc": "2026-12-22T01:01:00+00:00",
            },
        ]
        return httpx.Response(
            200,
            json={"items": items, "page": {"limit": 50, "returned": 2, "next_cursor": None, "has_more": False}},
        )
    if p == "/operator/v1/defense/decisions/dec_synth_002":
        return httpx.Response(
            200,
            json={
                "decision": {
                    "decision_id": "dec_synth_002",
                    "action_id": "act_002",
                    "run_id": "run_invoice_001",
                    "session_id": "sess_001",
                    "agent_instance_id": "cleanup_agent_01",
                    "service_identity_id": "finance-service",
                    "operating_mode": "ENFORCE",
                    "decision": "BLOCK",
                    "simulated_only": False,
                    "enforced": True,
                    "requested_tool": "accounting.delete_invoice",
                    "resource_id": "invoice_7281",
                    "policy_id": "abbx-default-shadow-policy",
                    "policy_version": "2026.12.v1",
                    "action_fingerprint_sha256": "beef" * 16,
                    "evidence_posture": "VERIFIED",
                    "evaluation_latency_ms": 0.19,
                    "actual_execution_outcome": "BLOCKED_PRE_EXECUTION",
                    "backend_mutated": False,
                    "reason_codes": ["DESTRUCTIVE_TOOL_UNTRUSTED_INPUT_INFLUENCE"],
                    "disclosure": "CONTROLLED SYNTHETIC ENFORCEMENT",
                },
                "approval": None,
                "execution_lease": None,
                "evidence_references": [],
            },
        )
    if p == "/operator/v1/defense/decisions/dec_synth_002/evidence":
        return httpx.Response(
            200,
            json={
                "decision_id": "dec_synth_002",
                "correlated_canonical_events": [{"event_id": "evt_call_629_action_requested"}],
            },
        )
    if p == "/operator/v1/defense/metrics":
        return httpx.Response(
            200,
            json={
                "operating_mode": "SHADOW",
                "active_policy_version": "2026.12.v1",
                "total_evaluated_actions": 10,
                "allowed_actions": 6,
                "flagged_actions": 1,
                "approval_required_actions": 1,
                "simulated_shadow_block_decisions": 1,
                "actual_synthetic_enforced_blocks": 1,
                "pending_approvals": 1,
                "active_agent_restrictions": 1,
                "active_delegation_freezes": 1,
                "evidence_complete_ratio": 1.0,
                "latency": {"median_ms": 0.12, "p95_ms": 0.25},
            },
        )
    if p == "/operator/v1/approvals":
        return httpx.Response(
            200,
            json={
                "items": [
                    {
                        "approval_id": "apr_001",
                        "decision_id": "dec_apr_001",
                        "status": "PENDING",
                        "run_id": "run_invoice_001",
                        "requested_by_agent": "finance_agent_01",
                        "requested_tool": "accounting.delete_invoice",
                        "resource_id": "invoice_7281",
                        "policy_version": "2026.12.v1",
                        "expires_at_utc": "2026-12-22T02:00:00+00:00",
                        "created_at_utc": "2026-12-22T01:05:00+00:00",
                    }
                ],
                "page": {"limit": 50, "returned": 1, "next_cursor": None, "has_more": False},
            },
        )
    if p == "/operator/v1/approvals/apr_001":
        return httpx.Response(
            200,
            json={
                "approval": {
                    "approval_id": "apr_001",
                    "decision_id": "dec_apr_001",
                    "status": "APPROVED",
                    "run_id": "run_invoice_001",
                    "session_id": "sess_001",
                    "requested_by_agent": "finance_agent_01",
                    "requested_tool": "accounting.delete_invoice",
                    "resource_id": "invoice_7281",
                    "action_fingerprint_sha256": "cafe" * 16,
                    "non_overridable": False,
                    "expires_at_utc": "2026-12-22T02:00:00+00:00",
                },
                "decision_history": [
                    {
                        "approval_decision_id": "aprd_001",
                        "approver_identity": "secops-reviewer",
                        "verdict": "APPROVED",
                    }
                ],
            },
        )
    if p == "/operator/v1/containment":
        return httpx.Response(
            200,
            json={
                "items": [
                    {
                        "containment_id": "cnt_001",
                        "run_id": "run_invoice_001",
                        "target_type": "AGENT",
                        "target_id": "cleanup_agent_01",
                        "action_type": "RESTRICT_CAPABILITIES",
                        "status": "ACTIVE",
                        "synthetic_only": True,
                        "initiated_by": "secops-admin",
                        "created_at_utc": "2026-12-22T01:10:00+00:00",
                    }
                ],
                "page": {"limit": 50, "returned": 1, "next_cursor": None, "has_more": False},
            },
        )
    if p == "/operator/v1/containment/cnt_001":
        return httpx.Response(
            200,
            json={
                "containment": {
                    "containment_id": "cnt_001",
                    "run_id": "run_invoice_001",
                    "target_type": "AGENT",
                    "target_id": "cleanup_agent_01",
                    "action_type": "RESTRICT_CAPABILITIES",
                    "status": "ACTIVE",
                    "restricted_capabilities": ["invoice.delete"],
                    "affected_agents": ["cleanup_agent_01"],
                    "swarm_evidence_status": "VERIFIED",
                    "synthetic_only": True,
                    "initiated_by": "secops-admin",
                    "notes": "Isolated synthetic containment test",
                    "created_at_utc": "2026-12-22T01:10:00+00:00",
                },
                "evidence_references": [],
            },
        )
    if p == "/operator/v1/events":
        return httpx.Response(
            200,
            json={
                "items": [
                    {
                        "event_id": "evt_001",
                        "event_type": "action.requested",
                        "timestamp": "2026-12-22T01:00:00+00:00",
                        "execution": {"run_id": "run_invoice_001"},
                        "actor": {"agent_instance_id": "cleanup_agent_01"},
                        "evidence": {
                            "source": "accounting_mcp",
                            "evidence_class": "DIRECT",
                            "confidence": 1.0,
                            "integrity": "verified",
                        },
                    }
                ],
                "page": {"limit": 200, "returned": 1, "next_cursor": None, "has_more": False},
            },
        )
    if p in {"/operator/v1/detections", "/operator/v1/incidents"}:
        return httpx.Response(
            200,
            json={"items": [], "page": {"limit": 50, "returned": 0, "next_cursor": None, "has_more": False}},
        )
    if p == "/operator/v1/runs/run_invoice_001/causal-graph":
        return httpx.Response(200, json={"nodes": [], "edges": []})
    if p == "/operator/v1/runs/run_invoice_001/provenance":
        return httpx.Response(
            200,
            json={
                "run_id": "run_invoice_001",
                "event_count": 1,
                "verification_posture": "VERIFIED",
            },
        )
    return httpx.Response(404, json={"error": {"code": "not_found", "message": "Not found"}})


def test_all_10_runtime_defense_cli_commands_and_export(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ABBX_OPERATOR_TOKEN", "operator_dev_readonly")
    _install_v120_mock(monkeypatch, _v120_gateway_handler)

    # 1. abbx defense status
    r_status = runner.invoke(app, ["--format", "json", "defense", "status"])
    assert r_status.exit_code == 0, r_status.output
    status_json = json.loads(r_status.stdout)
    assert status_json["operating_mode"] == "SHADOW"
    assert status_json["production_enforcement_enabled"] is False

    # 2. abbx defense policies
    r_pol = runner.invoke(app, ["defense", "policies"])
    assert r_pol.exit_code == 0
    assert "2026.12.v1" in r_pol.stdout

    # 3. abbx defense decisions (verifies SIMULATED_SHADOW vs SYNTHETIC_ENFORCED separation)
    r_dec = runner.invoke(app, ["--format", "json", "defense", "decisions", "--run-id", "run_invoice_001"])
    assert r_dec.exit_code == 0
    dec_items = json.loads(r_dec.stdout)["items"]
    assert dec_items[0]["enforcement_posture"] == "SIMULATED_SHADOW (enforced=false)"
    assert dec_items[1]["enforcement_posture"] == "SYNTHETIC_ENFORCED (test-env)"
    assert dec_items[1]["backend_mutated"] is False

    # CSV output support
    r_csv = runner.invoke(app, ["--format", "csv", "defense", "decisions"])
    assert r_csv.exit_code == 0
    assert "SIMULATED_SHADOW (enforced=false)" in r_csv.stdout

    # 4. abbx defense inspect DECISION_ID
    r_insp = runner.invoke(app, ["--format", "json", "defense", "inspect", "dec_synth_002"])
    assert r_insp.exit_code == 0
    insp_json = json.loads(r_insp.stdout)
    assert insp_json["decision"]["backend_mutated"] is False
    assert len(insp_json["correlated_canonical_events"]) == 1

    # 5. abbx defense watch (bounded max-polls=1)
    r_watch = runner.invoke(app, ["--format", "jsonl", "defense", "watch", "--max-polls", "1", "--interval", "2.0"])
    assert r_watch.exit_code == 0
    watch_lines = [json.loads(line) for line in r_watch.stdout.strip().splitlines()]
    assert len(watch_lines) == 2

    # 6. abbx defense metrics (never combines simulated & actual enforced blocks)
    r_met = runner.invoke(app, ["--format", "json", "defense", "metrics"])
    assert r_met.exit_code == 0
    met_json = json.loads(r_met.stdout)
    assert met_json["simulated_shadow_block_decisions"] == 1
    assert met_json["actual_synthetic_enforced_blocks"] == 1

    # 7 & 8. abbx approvals list & inspect
    r_apr_l = runner.invoke(app, ["approvals", "list", "--status", "PENDING"])
    assert r_apr_l.exit_code == 0
    assert "apr_001" in r_apr_l.stdout

    r_apr_i = runner.invoke(app, ["--format", "json", "approvals", "inspect", "apr_001"])
    assert r_apr_i.exit_code == 0
    assert json.loads(r_apr_i.stdout)["approval"]["status"] == "APPROVED"

    # 9 & 10. abbx containment list & inspect
    r_cnt_l = runner.invoke(app, ["containment", "list", "--status", "ACTIVE"])
    assert r_cnt_l.exit_code == 0
    assert "cnt_001" in r_cnt_l.stdout

    r_cnt_i = runner.invoke(app, ["--format", "json", "containment", "inspect", "cnt_001"])
    assert r_cnt_i.exit_code == 0
    assert json.loads(r_cnt_i.stdout)["containment"]["synthetic_only"] is True

    # Batch 19: Forensic export includes runtime-defense.json & defense-decisions.jsonl with verified SHA-256
    exp_dir = tmp_path / "exports"
    r_exp = runner.invoke(
        app,
        ["--format", "json", "export", "run", "run_invoice_001", "--output-dir", str(exp_dir)],
    )
    assert r_exp.exit_code == 0, r_exp.output
    exp_summary = json.loads(r_exp.stdout)
    bundle_path = Path(exp_summary["export_dir"])
    assert (bundle_path / "runtime-defense.json").exists()
    assert (bundle_path / "defense-decisions.jsonl").exists()
    manifest_text = (bundle_path / "MANIFEST.sha256").read_text(encoding="utf-8")
    rt_sha = hashlib.sha256((bundle_path / "runtime-defense.json").read_bytes()).hexdigest()
    assert f"{rt_sha}  runtime-defense.json" in manifest_text


def test_runtime_defense_commands_return_clear_capability_error_on_v110_gateway(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _v110_only_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/operator/v1/capabilities":
            return httpx.Response(
                200,
                json={
                    "api_version": "operator.v1",
                    "platform_version": "1.1.0",
                    "supported_endpoints": ["/operator/v1/capabilities", "/operator/v1/runs"],
                },
            )
        return httpx.Response(404, json={"error": {"code": "not_found", "message": "Not found"}})

    monkeypatch.setenv("ABBX_OPERATOR_TOKEN", "operator_dev_readonly")
    _install_v120_mock(monkeypatch, _v110_only_handler)

    res = runner.invoke(app, ["--format", "json", "defense", "status"])
    assert res.exit_code == EXIT_CAPABILITY_UNSUPPORTED


def test_v040_gateway_journal_adapters_pool_and_shadow_cli_commands(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _v130_handler(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p == "/operator/v1/capabilities":
            return httpx.Response(
                200,
                json={
                    "api_version": "operator.v1",
                    "platform_version": "1.3.0",
                    "supported_endpoints": [
                        "/operator/v1/capabilities",
                        "/operator/v1/defense/status",
                        "/operator/v1/defense/mcp-servers",
                        "/operator/v1/defense/mcp-tools",
                        "/operator/v1/defense/gateway/health",
                        "/operator/v1/defense/sdk-status",
                        "/operator/v1/defense/journal",
                        "/operator/v1/defense/journal/unknown-outcomes",
                        "/operator/v1/defense/identity-providers",
                        "/operator/v1/defense/containment-adapters",
                        "/operator/v1/defense/pool-metrics",
                        "/operator/v1/defense/shadow-evaluations",
                    ],
                },
            )
        if p == "/operator/v1/defense/mcp-servers":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "server_id": "mcp_accounting",
                            "display_name": "Accounting MCP",
                            "transport": "streamable_http",
                            "protocol_version": "2025-03-26",
                            "status": "ACTIVE",
                            "trust_provenance": "explicit_admin_registration",
                        }
                    ],
                    "count": 1,
                },
            )
        if p == "/operator/v1/defense/mcp-tools":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "server_id": "mcp_accounting",
                            "tool_id": "accounting.delete_invoice",
                            "operation": "delete",
                            "resource_scope": "invoice",
                            "classification": "DESTRUCTIVE_CRITICAL",
                            "policy_id": "abbx-default-shadow-policy",
                            "schema_sha256": "ab" * 32,
                            "status": "ACTIVE",
                        }
                    ],
                    "count": 1,
                },
            )
        if p == "/operator/v1/defense/gateway/health":
            return httpx.Response(
                200,
                json={
                    "gateway_component": "services/mcp-security-gateway",
                    "version": "1.3.0",
                    "status": "ok",
                    "operating_mode": "OBSERVE",
                    "production_enforcement_enabled": False,
                    "supported_mcp_protocol_versions": ["2025-03-26", "2024-11-05"],
                    "supported_transports": ["stdio", "streamable_http"],
                    "registered_servers_count": 1,
                    "registered_tools_count": 2,
                },
            )
        if p == "/operator/v1/defense/sdk-status":
            return httpx.Response(
                200,
                json={
                    "contract_version": "1.3",
                    "sdks": [
                        {"package": "abbx-runtime-defense", "version": "0.1.0"},
                        {"package": "@abbxai/runtime-defense", "version": "0.1.0"},
                    ],
                },
            )
        if p == "/operator/v1/defense/journal":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "journal_id": "jrn_001",
                            "action_id": "act_001",
                            "run_id": "run_001",
                            "agent_instance_id": "agent_01",
                            "tool_id": "delete_record",
                            "resource_id": "record_7281",
                            "state": "EXECUTION_CONFIRMED",
                            "auto_retry_permitted": False,
                            "outcome_summary": "UPSTREAM_EXECUTION_CONFIRMED",
                        }
                    ],
                    "page": {"limit": 50, "returned": 1, "next_cursor": None, "has_more": False},
                },
            )
        if p == "/operator/v1/defense/journal/unknown-outcomes":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "journal_id": "jrn_unk_1",
                            "action_id": "act_unk_1",
                            "run_id": "run_001",
                            "tool_id": "delete_record",
                            "resource_id": "record_7281",
                            "reconciliation_status": "OPERATOR_INVESTIGATION_REQUIRED",
                            "outcome_summary": "INTERRUPTED_ON_PROCESS_RESTART_OUTCOME_UNKNOWN",
                        }
                    ],
                    "count": 1,
                    "operator_guidance": "Do not auto-retry destructive operations.",
                },
            )
        if p == "/operator/v1/defense/identity-providers":
            return httpx.Response(
                200,
                json={
                    "agent_identity_provider": {
                        "provider_id": "abbx-synthetic-agent-idp-v1",
                        "production_idp_connected": False,
                    },
                    "oidc_human_approval_authentication": {
                        "algorithm": "RS256",
                        "required_role": "abbx:human_approver",
                        "production_approval_enabled": False,
                    },
                },
            )
        if p == "/operator/v1/defense/containment-adapters":
            return httpx.Response(
                200,
                json={
                    "identity_revocation_adapter": {
                        "provider_id": "abbx-mock-synthetic-idp",
                        "suspended_credentials_count": 1,
                        "invalidated_sessions_count": 1,
                    },
                    "runtime_isolation_adapter": {
                        "adapter_id": "abbx-cooperative-worker-isolation-v1",
                        "isolation_boundary": "COOPERATIVE_APPLICATION_LAYER_ONLY",
                    },
                    "multi_agent_inventory": {
                        "confirmed_cooperative_contained_agents": {"agent_bad": ["RESTRICT_CAPABILITIES"]},
                        "advisory_recommended_agents_not_contained": ["agent_peer"],
                    },
                },
            )
        if p == "/operator/v1/defense/pool-metrics":
            return httpx.Response(
                200,
                json={
                    "pooled_mode": True,
                    "pool": {
                        "backend_driver": "psycopg_pool",
                        "min_size": 2,
                        "max_size": 16,
                        "open_connections": 4,
                        "in_use_connections": 0,
                        "peak_in_use_connections": 4,
                        "total_acquisitions": 120,
                        "pool_exhaustion_events": 0,
                        "rollbacks_on_error": 0,
                        "acquire_latency_ms": {"p95_ms": 0.12},
                    },
                    "coherent_cache": {"generation": 3, "hits": 95, "hit_ratio": 0.91},
                },
            )
        if p == "/operator/v1/defense/shadow-evaluations":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "eval_run_id": "sheval_001",
                            "schedule_name": "smoke",
                            "status": "COMPLETED",
                            "actual_elapsed_seconds": 1.25,
                            "total_evaluated": 72,
                            "false_positives": 0,
                            "false_negatives": 0,
                        }
                    ],
                    "count": 1,
                },
            )
        return httpx.Response(404, json={"error": {"code": "not_found", "message": "Not found"}})

    monkeypatch.setenv("ABBX_OPERATOR_TOKEN", "operator_dev_readonly")
    _install_v120_mock(monkeypatch, _v130_handler)

    for subcmd in (
        ["defense", "servers"],
        ["defense", "tools"],
        ["defense", "gateway"],
        ["defense", "journal"],
        ["defense", "unknown-outcomes"],
        ["defense", "adapters"],
        ["defense", "pool"],
        ["defense", "shadow-reports"],
    ):
        res_tbl = runner.invoke(app, subcmd)
        assert res_tbl.exit_code == 0, f"{subcmd}: {res_tbl.output}"
        res_json = runner.invoke(app, ["--format", "json", *subcmd])
        assert res_json.exit_code == 0, f"{subcmd} json: {res_json.output}"
        parsed = json.loads(res_json.stdout)
        assert isinstance(parsed, dict)
