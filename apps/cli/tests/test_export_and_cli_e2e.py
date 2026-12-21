# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""End-to-end CLI command, output format, SHA-256 forensic export, and security guard tests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from tests.conftest import build_synthetic_swarm_dashboard_payload
from typer.testing import CliRunner

from abbx_cli import __version__
from abbx_cli.client import AbbxClient
from abbx_cli.config import CliConfig
from abbx_cli.errors import (
    EXIT_AUTH_ERROR,
    EXIT_EXPORT_CONFLICT,
    EXIT_NOT_FOUND,
    EXIT_USAGE_OR_VALIDATION,
)
from abbx_cli.main import RuntimeState, app

runner = CliRunner()


def _install_mock_gateway(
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


def test_cli_help_and_version_commands() -> None:
    res_help = runner.invoke(app, ["--help"])
    assert res_help.exit_code == 0
    assert "Read-only security forensics" in res_help.stdout
    for cmd in (
        "version",
        "init",
        "config",
        "status",
        "doctor",
        "agents",
        "runs",
        "events",
        "detections",
        "incidents",
        "investigate",
        "trace",
        "swarm",
        "export",
    ):
        assert cmd in res_help.stdout

    res_flag = runner.invoke(app, ["--version"])
    assert res_flag.exit_code == 0
    assert __version__ in res_flag.stdout

    res_json = runner.invoke(app, ["--format", "json", "version"])
    assert res_json.exit_code == 0
    parsed = json.loads(res_json.stdout)
    assert parsed["cli_version"] == __version__
    assert parsed["license"] == "Apache-2.0"


def test_cli_init_and_config_show_redaction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = tmp_path / "config.toml"
    monkeypatch.setenv("ABBX_BEARER_TOKEN", "op_secret_token_00112233445566778899aabb")

    res_init = runner.invoke(app, ["--config", str(cfg_file), "--format", "json", "init"])
    assert res_init.exit_code == 0
    assert cfg_file.is_file()
    assert "op_secret_token" not in cfg_file.read_text(encoding="utf-8")

    res_show = runner.invoke(app, ["--config", str(cfg_file), "--format", "json", "config", "show"])
    assert res_show.exit_code == 0
    shown = json.loads(res_show.stdout)
    assert shown["auth"]["bearer_token"] == "[SET (redacted)]"
    assert "op_secret_token" not in res_show.stdout


def test_all_core_read_commands_and_output_formats(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = build_synthetic_swarm_dashboard_payload()

    def _gateway(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/api/dashboard":
            return httpx.Response(200, json=payload)
        return httpx.Response(200, json={"status": "ok"})

    _install_mock_gateway(monkeypatch, _gateway)
    cfg_path = tmp_path / "cfg.toml"

    # status & doctor
    r_status = runner.invoke(
        app, ["--config", str(cfg_path), "--format", "json", "status", "--no-probe-local-services"]
    )
    assert r_status.exit_code == 0
    assert json.loads(r_status.stdout)["gateway_reachable"] is True

    r_doc = runner.invoke(app, ["--config", str(cfg_path), "--format", "json", "doctor"])
    assert r_doc.exit_code == 0
    assert json.loads(r_doc.stdout)["healthy"] is True

    # runs list (JSON + pagination)
    r_runs = runner.invoke(
        app, ["--config", str(cfg_path), "--format", "json", "runs", "list", "--limit", "1", "--offset", "0"]
    )
    assert r_runs.exit_code == 0
    runs_doc = json.loads(r_runs.stdout)
    assert runs_doc["count"] == 1
    assert runs_doc["total_discovered"] == 2
    assert runs_doc["items"][0]["run_id"] == "run_swarm_demo_001"

    # agents list (JSON — stdout stays valid JSON even with capability notice on stderr)
    r_agents = runner.invoke(
        app, ["--config", str(cfg_path), "--format", "json", "agents", "list", "--run-id", "run_swarm_demo_001"]
    )
    assert r_agents.exit_code == 0
    agents_doc = json.loads(r_agents.stdout)
    assert agents_doc["count"] == 2

    # events list (CSV & JSONL) & events get
    r_ev_csv = runner.invoke(
        app, ["--config", str(cfg_path), "--format", "csv", "events", "list", "--run-id", "run_swarm_demo_001"]
    )
    assert r_ev_csv.exit_code == 0
    assert "event_id,run_id,timestamp" in r_ev_csv.stdout
    assert "evt_swarm_003" in r_ev_csv.stdout

    r_ev_get = runner.invoke(
        app,
        [
            "--config",
            str(cfg_path),
            "--format",
            "json",
            "events",
            "get",
            "evt_swarm_002",
            "--run-id",
            "run_swarm_demo_001",
        ],
    )
    assert r_ev_get.exit_code == 0
    assert json.loads(r_ev_get.stdout)["event_type"] == "agent_delegated"

    r_ev_missing = runner.invoke(
        app,
        [
            "--config",
            str(cfg_path),
            "--format",
            "json",
            "events",
            "get",
            "evt_does_not_exist",
            "--run-id",
            "run_swarm_demo_001",
        ],
    )
    assert r_ev_missing.exit_code == EXIT_NOT_FOUND

    # detections list preserves PROVISIONAL_UNVERIFIED distinction
    r_det_tbl = runner.invoke(
        app, ["--config", str(cfg_path), "--no-color", "detections", "list", "--run-id", "run_swarm_demo_001"]
    )
    assert r_det_tbl.exit_code == 0
    assert "PROVISIONAL_UNVERIFIED" in r_det_tbl.stdout

    # incidents list, incidents get, investigate, trace, swarm inspect
    r_inc_list = runner.invoke(
        app, ["--config", str(cfg_path), "--format", "json", "incidents", "list", "--run-id", "run_swarm_demo_001"]
    )
    assert r_inc_list.exit_code == 0
    assert json.loads(r_inc_list.stdout)["items"][0]["evidence_integrity"] == "PARTIAL"

    r_inc_get = runner.invoke(
        app,
        [
            "--config",
            str(cfg_path),
            "--format",
            "json",
            "incidents",
            "get",
            "inc_swarm_ledger_4410",
            "--run-id",
            "run_swarm_demo_001",
        ],
    )
    assert r_inc_get.exit_code == 0
    assert json.loads(r_inc_get.stdout)["incident_id"] == "inc_swarm_ledger_4410"

    r_inv = runner.invoke(
        app,
        [
            "--config",
            str(cfg_path),
            "--no-color",
            "investigate",
            "inc_swarm_ledger_4410",
            "--run-id",
            "run_swarm_demo_001",
        ],
    )
    assert r_inv.exit_code == 0
    assert "PARTIAL (UNCORROBORATED SPANS)" in r_inv.stdout
    assert "observation-only" in r_inv.stdout

    r_trace = runner.invoke(app, ["--config", str(cfg_path), "--format", "json", "trace", "run_swarm_demo_001"])
    assert r_trace.exit_code == 0
    trace_doc = json.loads(r_trace.stdout)
    assert trace_doc["node_count"] == 4
    assert trace_doc["edge_count"] == 3

    r_swarm = runner.invoke(
        app, ["--config", str(cfg_path), "--format", "json", "swarm", "inspect", "run_swarm_demo_001"]
    )
    assert r_swarm.exit_code == 0
    swarm_doc = json.loads(r_swarm.stdout)
    assert swarm_doc["signal_count"] == 2
    assert swarm_doc["signals"][0]["evidence_class"] == "DERIVED"


def test_synthesized_zero_incident_is_never_listed_as_real_incident(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    synth = build_synthetic_swarm_dashboard_payload(
        incident_id="inc_none_run_clean",
        is_synthesized=True,
        data_state="zero_incidents",
    )
    _install_mock_gateway(monkeypatch, lambda _r: httpx.Response(200, json=synth))
    cfg_path = tmp_path / "cfg.toml"

    res = runner.invoke(
        app, ["--config", str(cfg_path), "--format", "json", "incidents", "list", "--run-id", "run_swarm_demo_001"]
    )
    assert res.exit_code == 0
    assert json.loads(res.stdout)["count"] == 0


def test_forensic_export_sha256_verification_traversal_and_overwrite_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = build_synthetic_swarm_dashboard_payload()
    _install_mock_gateway(monkeypatch, lambda _r: httpx.Response(200, json=payload))
    cfg_path = tmp_path / "cfg.toml"
    export_root = tmp_path / "exports"

    # 1. Valid incident forensic export
    res_exp = runner.invoke(
        app,
        [
            "--config",
            str(cfg_path),
            "--format",
            "json",
            "export",
            "incident",
            "inc_swarm_ledger_4410",
            "--run-id",
            "run_swarm_demo_001",
            "--output-dir",
            str(export_root),
        ],
    )
    assert res_exp.exit_code == 0
    exp_doc = json.loads(res_exp.stdout)
    bundle_dir = Path(exp_doc["export_dir"])
    assert bundle_dir.is_dir()
    assert "does NOT establish legal chain of custody" in exp_doc["disclaimer"]

    # Verify every file against MANIFEST.sha256
    manifest_text = (bundle_dir / "MANIFEST.sha256").read_text(encoding="utf-8")
    assert "does NOT establish legal chain of custody" in manifest_text
    verified_files = 0
    for line in manifest_text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        expected_hash, fname = line.split("  ", 1)
        actual_hash = hashlib.sha256((bundle_dir / fname).read_bytes()).hexdigest()
        assert actual_hash == expected_hash
        verified_files += 1
    assert verified_files == 6  # incident.json, events.jsonl/csv, detections.jsonl/csv, export-metadata.json

    # 2. Second export without --overwrite fails with EXIT_EXPORT_CONFLICT (7)
    res_conflict = runner.invoke(
        app,
        [
            "--config",
            str(cfg_path),
            "--format",
            "json",
            "export",
            "incident",
            "inc_swarm_ledger_4410",
            "--run-id",
            "run_swarm_demo_001",
            "--output-dir",
            str(export_root),
        ],
    )
    assert res_conflict.exit_code == EXIT_EXPORT_CONFLICT

    # 3. With --overwrite, export succeeds
    res_overwrite = runner.invoke(
        app,
        [
            "--config",
            str(cfg_path),
            "--format",
            "json",
            "export",
            "incident",
            "inc_swarm_ledger_4410",
            "--run-id",
            "run_swarm_demo_001",
            "--output-dir",
            str(export_root),
            "--overwrite",
        ],
    )
    assert res_overwrite.exit_code == 0

    # 4. Path traversal in --output-dir or RUN_ID is rejected
    res_trav = runner.invoke(
        app,
        [
            "--config",
            str(cfg_path),
            "--format",
            "json",
            "export",
            "run",
            "run_swarm_demo_001",
            "--output-dir",
            "../unsafe-escape",
        ],
    )
    assert res_trav.exit_code == EXIT_USAGE_OR_VALIDATION

    res_bad_id = runner.invoke(
        app,
        [
            "--config",
            str(cfg_path),
            "--format",
            "json",
            "export",
            "run",
            "../etc/passwd",
            "--output-dir",
            str(export_root),
        ],
    )
    assert res_bad_id.exit_code == EXIT_USAGE_OR_VALIDATION


def test_machine_readable_auth_error_on_stderr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_mock_gateway(monkeypatch, lambda _r: httpx.Response(401, json={"error": "unauthorized"}))
    cfg_path = tmp_path / "cfg.toml"
    res = runner.invoke(app, ["--config", str(cfg_path), "--format", "json", "runs", "list"])
    assert res.exit_code == EXIT_AUTH_ERROR
    err_obj = json.loads(res.stderr)
    assert err_obj["ok"] is False
    assert err_obj["error"]["code"] == "authentication_required"
    assert err_obj["error"]["exit_code"] == EXIT_AUTH_ERROR
