#!/usr/bin/env python3
"""Live end-to-end CLI + Operator API v1 integration verifier for CI.

Executed in disposable GitHub Actions Docker environments immediately after
`python3 scripts/day14_demo.py`. Verifies authentication fail-closed behavior,
cursor pagination, all core `abbx` forensic commands, SHA-256 export manifests,
dashboard/CLI data parity, and zero fallback to offline demo fixtures.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


def _run_cli(
    abbx_bin: str,
    args: list[str],
    *,
    token: str | None,
    base_url: str,
    config_path: Path,
    expect_code: int = 0,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.pop("ABBX_BEARER_TOKEN", None)
    env.pop("ABBX_CF_ACCESS_JWT", None)
    if token is None:
        env.pop("ABBX_OPERATOR_TOKEN", None)
    else:
        env["ABBX_OPERATOR_TOKEN"] = token

    cmd = [
        abbx_bin,
        "--base-url",
        base_url,
        "--config",
        str(config_path),
        "--non-interactive",
        "--no-color",
        *args,
    ]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=45)
    if expect_code == 0 and proc.returncode == 5 and "rate_limited" in proc.stderr:
        wait_s = 60 - (int(time.time()) % 60) + 2
        print(f"    [rate-limit window rollover] HTTP 429 observed after burst; waiting {wait_s}s for next window...")
        time.sleep(wait_s)
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=45)
    if proc.returncode != expect_code:
        raise RuntimeError(
            f"Command {' '.join(cmd)} exited with {proc.returncode} (expected {expect_code}).\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def _fetch_dashboard_json(base_url: str, run_id: str) -> dict[str, Any]:
    url = f"{base_url.rstrip('/')}/api/dashboard?run_id={run_id}&prefer_live_empty=true"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            assert resp.status == 200, f"Expected HTTP 200 from /api/dashboard, got {resp.status}"
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            wait_s = 60 - (int(time.time()) % 60) + 2
            time.sleep(wait_s)
            with urllib.request.urlopen(req, timeout=15) as resp:
                assert resp.status == 200
                return json.loads(resp.read().decode("utf-8"))
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify live ABBX CLI integration against running Docker stack.")
    parser.add_argument("--abbx-bin", default="abbx", help="Path to installed abbx executable.")
    parser.add_argument("--base-url", default="http://127.0.0.1:3000", help="Gateway base URL.")
    parser.add_argument("--operator-token", default="operator_dev_readonly", help="Operator read token.")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="abbx-live-ci-") as tmp:
        tmp_path = Path(tmp)
        cfg_file = tmp_path / "config.toml"
        export_dir = tmp_path / "exports"

        print("[1/7] Verifying authentication fail-closed and privilege boundary checks...")
        _run_cli(
            args.abbx_bin,
            ["--format", "json", "runs", "list"],
            token=None,
            base_url=args.base_url,
            config_path=cfg_file,
            expect_code=3,
        )
        _run_cli(
            args.abbx_bin,
            ["--format", "json", "runs", "list"],
            token="service_dev_dashboard",
            base_url=args.base_url,
            config_path=cfg_file,
            expect_code=3,
        )

        print("[2/7] Verifying `abbx status` and `abbx doctor` via /operator/v1/*...")
        st_out = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "status"],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        assert st_out["gateway_reachable"] is True
        assert st_out["api_contract"] == "operator.v1", st_out
        assert st_out["data_state"] == "ok", st_out

        doc_out = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "doctor"],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        assert doc_out["healthy"] is True, doc_out

        print("[3/7] Verifying `abbx runs list`, `agents list`, and cursor-paginated `events list`...")
        runs_out = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "runs", "list", "--all-pages"],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        assert runs_out["count"] >= 1, runs_out
        run_ids = [r["run_id"] for r in runs_out["items"]]
        target_run = "run_invoice_001" if "run_invoice_001" in run_ids else run_ids[0]

        agents_out = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "agents", "list", "--run-id", target_run],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        assert agents_out["count"] >= 1, agents_out

        ev_p1 = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "events", "list", "--run-id", target_run, "--limit", "3"],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        assert ev_p1["count"] == 3, ev_p1
        next_cur = ev_p1["page"]["next_cursor"]
        assert ev_p1["page"]["has_more"] is True and next_cur, ev_p1
        ev_p2 = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "events", "list", "--run-id", target_run, "--limit", "3", "--cursor", next_cur],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        assert ev_p2["count"] >= 1, ev_p2
        ids_p1 = {e["event_id"] for e in ev_p1["items"]}
        ids_p2 = {e["event_id"] for e in ev_p2["items"]}
        assert ids_p1.isdisjoint(ids_p2), "Cursor pagination returned duplicate event IDs!"

        print("[4/7] Verifying `detections list`, `incidents list`, and `investigate`...")
        dets_out = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "detections", "list", "--run-id", target_run],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        assert dets_out["count"] >= 1, dets_out

        incs_out = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "incidents", "list", "--run-id", target_run],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        assert incs_out["count"] >= 1, incs_out
        target_inc = incs_out["items"][0]
        incident_id = target_inc["incident_id"]
        assert target_inc["evidence_integrity"] == "VERIFIED", target_inc

        inv_out = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "investigate", incident_id],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        assert inv_out["incident"]["incident_id"] == incident_id
        assert inv_out["explanation"]["facts_only"] is True
        assert inv_out["telemetry_provenance"]["verification_posture"] == "VERIFIED"

        print("[5/7] Verifying `trace`, `swarm inspect`, and `provenance inspect`...")
        trace_out = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "trace", target_run],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        assert trace_out["node_count"] > 0 and trace_out["edge_count"] > 0

        swarm_out = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "swarm", "inspect", target_run],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        assert swarm_out["signal_count"] >= 1
        assert swarm_out["swarm_risk"] == "Not scored"

        prov_out = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "provenance", "inspect", target_run],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        assert prov_out["verification_posture"] == "VERIFIED"

        print("[6/7] Verifying `export incident` and SHA-256 manifest integrity...")
        exp_out = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "export", "incident", incident_id, "--output-dir", str(export_dir)],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        bundle_dir = Path(exp_out["export_dir"])
        manifest_path = bundle_dir / "MANIFEST.sha256"
        assert manifest_path.is_file()
        checked = 0
        for line in manifest_path.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.startswith("#"):
                continue
            digest, fname = line.split("  ", 1)
            actual = hashlib.sha256((bundle_dir / fname).read_bytes()).hexdigest()
            assert actual == digest, f"SHA-256 mismatch for {fname}: {actual} != {digest}"
            checked += 1
        assert checked == 8, f"Expected 8 exported forensic + runtime defense files, got {checked}"
        assert (bundle_dir / "runtime-defense.json").is_file()
        assert (bundle_dir / "defense-decisions.jsonl").is_file()

        print("[6b/8] Verifying Runtime Defense Operator API v1.2 CLI commands...")
        def_status = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "defense", "status"],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        assert def_status["operating_mode"] == "OBSERVE", def_status
        assert def_status["production_enforcement_enabled"] is False, def_status

        def_pol = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "defense", "policies"],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        assert len(def_pol["versions"]) >= 1, def_pol

        _run_cli(
            args.abbx_bin,
            ["--format", "json", "defense", "decisions"],
            token=args.operator_token,
            base_url=args.base_url,
            config_path=cfg_file,
        )
        def_met = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "defense", "metrics"],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        assert "simulated_shadow_block_decisions" in def_met
        assert "actual_synthetic_enforced_blocks" in def_met

        _run_cli(
            args.abbx_bin,
            ["--format", "json", "approvals", "list"],
            token=args.operator_token,
            base_url=args.base_url,
            config_path=cfg_file,
        )
        _run_cli(
            args.abbx_bin,
            ["--format", "json", "containment", "list"],
            token=args.operator_token,
            base_url=args.base_url,
            config_path=cfg_file,
        )

        print("[6c/8] Verifying Generic MCP Runtime Defense v1.3 CLI v0.4.0 commands...")
        gw_out = json.loads(
            _run_cli(
                args.abbx_bin,
                ["--format", "json", "defense", "gateway"],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            ).stdout
        )
        assert gw_out["gateway"]["production_enforcement_enabled"] is False, gw_out
        assert gw_out["sdks"]["contract_version"] == "1.3", gw_out

        for sub in (
            ["defense", "servers"],
            ["defense", "tools"],
            ["defense", "journal"],
            ["defense", "unknown-outcomes"],
            ["defense", "adapters"],
            ["defense", "pool"],
            ["defense", "shadow-reports"],
        ):
            _run_cli(
                args.abbx_bin,
                ["--format", "json", *sub],
                token=args.operator_token,
                base_url=args.base_url,
                config_path=cfg_file,
            )

        print("[7/8] Verifying Dashboard <-> CLI consistency and zero demo fallback...")
        dash = _fetch_dashboard_json(args.base_url, target_run)
        assert dash.get("source") != "demo" and dash.get("dataState") != "demo_fixture"
        assert dash["incident"]["incident_id"] == incident_id
        assert dash["incident"]["evidence_integrity"] == target_inc["evidence_integrity"]
        assert len(dash["detections"]) == dets_out["count"]

    print("LIVE_CLI_INTEGRATION_PASS: All 12 commands, auth enforcement, pagination, SHA-256 export, and dashboard parity verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
