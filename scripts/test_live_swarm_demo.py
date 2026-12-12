"""Unit tests for scripts/run_live_swarm_demo.py (offline, zero Docker/network)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import run_live_swarm_demo as runner  # noqa: E402


def test_disposable_isolation_guarantees_pass():
    res = runner.verify_disposable_isolation_guarantees()
    assert res["all_passed"] is True
    assert all(res["checks"].values())


def test_dry_run_plan_disposable_and_standard():
    disp = runner.run_dry_plan("disposable")
    assert disp["run_id"] == "run_swarm_demo_001"
    assert disp["resource_id"] == "ledger_entry_4410"
    assert disp["collector_ingest_url"] == "http://127.0.0.1:18400/v1/otel/spans"
    assert disp["dashboard_deep_link"] == "http://127.0.0.1:13000/?run_id=run_swarm_demo_001&resource_id=ledger_entry_4410"
    assert disp["offline_expected_counts"] == {
        "canonical_events": 18,
        "detections": 5,
        "graph_edges": 21,
        "graph_nodes": 15,
        "incidents": 1,
        "spans": 10,
    }

    std = runner.run_dry_plan("standard")
    assert std["collector_ingest_url"] == "http://127.0.0.1:8400/v1/otel/spans"
    assert std["dashboard_deep_link"] == "http://127.0.0.1:3000/?run_id=run_swarm_demo_001&resource_id=ledger_entry_4410"


def test_compare_live_with_expected_matches_and_detects_drift():
    expected = json.loads(runner.EXPECTED_MANIFEST_PATH.read_text(encoding="utf-8"))
    matching_observed = {
        "canonical_events_count": 18,
        "detections_count": 5,
        "detections": expected["detections"],
        "incidents_count": 1,
        "incident": expected["incidents"][0],
        "graph_nodes_count": 15,
        "graph_edges_count": 21,
        "dashboard_source": "live",
        "dashboard_data_state": "ok",
        "dashboard_authority_graph_nodes": 7,
        "dashboard_timeline_has_untrusted_input": True,
    }
    cmp_ok = runner.compare_live_with_expected(matching_observed, expected)
    assert cmp_ok["all_matched"] is True
    assert cmp_ok["differences"] == []

    drifted_observed = {
        **matching_observed,
        "graph_nodes_count": 14,
        "dashboard_authority_graph_nodes": 0,
    }
    cmp_drift = runner.compare_live_with_expected(drifted_observed, expected)
    assert cmp_drift["all_matched"] is False
    assert "graph_nodes_count_match" in cmp_drift["differences"]
    assert "dashboard_authority_graph_present" in cmp_drift["differences"]


def test_cli_dry_run_exits_zero():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "run_live_swarm_demo.py"), "--dry-run"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload["disposable_isolation_guarantees"]["all_passed"] is True
