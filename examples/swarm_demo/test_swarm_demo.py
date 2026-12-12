"""Targeted tests for the synthetic swarm demo (offline; no Docker, HTTP, database or network)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for p in (str(ROOT), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

import derive_expected_results as derive  # noqa: E402
import swarm_demo_scenario as sc  # noqa: E402


def test_three_actors_ten_spans_and_deterministic_payloads() -> None:
    first, second = sc.build_all(), sc.build_all()
    assert [label for label, _ in first] == ["research_agent", "mcp_tool_agent", "security_scenario_agent"]
    counts = [len(p["resourceSpans"][0]["scopeSpans"][0]["spans"]) for _, p in first]
    assert counts == [4, 3, 3]
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_payloads_never_contain_raw_synthetic_text_only_hashes() -> None:
    blob = json.dumps(sc.build_all(), sort_keys=True)
    assert sc.SYNTHETIC_UNTRUSTED_PAGE[:30] not in blob
    assert sc.SYNTHETIC_INTERNAL_POLICY[:30] not in blob
    assert "ledger.delete_entry on ledger_entry_4410" not in blob.replace("ledger.delete_entry\"", "")  # prose instruction not transmitted
    assert "sha256:" in blob
    assert "Bearer" not in blob


def test_derived_results_are_stable_and_match_committed_manifest() -> None:
    a, b = derive.derive(), derive.derive()
    assert a == b
    assert a == json.loads(derive.MANIFEST_PATH.read_text(encoding="utf-8"))


def test_expected_detection_and_incident_semantics() -> None:
    m = derive.derive()
    rules = [(d["rule_id"], d["subject_key"]) for d in m["detections"]]
    assert ("ABB-001", "ledger_entry_4410") in rules
    assert ("ABB-002", "ledger_entry_4410") in rules
    assert ("ABB-004", "ledger_entry_4410") in rules
    assert ("ABB-003", "security_scenario_agent_01") in rules
    assert not any(r == "ABB-005" for r, _ in rules)
    assert m["counts"] == {
        "spans": 10, "canonical_events": 18, "detections": 5, "incidents": 1, "graph_nodes": 15, "graph_edges": 21,
    }
    (incident,) = m["incidents"]
    assert incident["status"] == "OPEN" and incident["evidence_integrity"] == "PARTIAL"
    assert incident["severity"] == "CRITICAL" and incident["subject_key"] == "ledger_entry_4410"


def test_evidence_boundary_all_direct_unverified_and_provisional() -> None:
    boundary = derive.derive()["evidence_boundaries"]
    assert boundary["evidence_classes"] == ["DIRECT"]
    assert boundary["evidence_integrity_values"] == ["unverified"]
    assert boundary["abb_005_fired"] is False
    assert boundary["all_risk_detections_provisional_unverified"] is True


def test_control_actor_authorized_reads_raise_no_core_detections() -> None:
    control = derive.derive()["control_actor_mcp_tool_agent"]
    assert control["authorized_read_tool_calls_trigger_abb_001_002_004"] == []
    assert control["delegation_findings"] == [{"rule_id": "ABB-003", "severity": "MEDIUM"}]


def test_privacy_flags_in_manifest() -> None:
    privacy = derive.derive()["privacy"]
    assert privacy["raw_synthetic_internal_text_present"] is False
    assert privacy["raw_synthetic_untrusted_text_present"] is False
    assert privacy["sha256_content_hashes_present"] is True


def test_manifest_declares_live_evidence_pending_and_offline_method() -> None:
    derivation = derive.derive()["derivation"]
    assert "PENDING" in derivation["live_docker_pipeline_evidence"]
    assert "no Docker" in derivation["method"]


def test_cli_dry_run_emit_and_send_guard_make_no_network_calls() -> None:
    script = str(HERE / "swarm_demo_scenario.py")
    env = {k: v for k, v in os.environ.items() if k != "ABB_COLLECTOR_SHARED_TOKEN"}
    with tempfile.TemporaryDirectory() as d:
        dry = subprocess.run([sys.executable, script, "--emit-dir", d], capture_output=True, text=True, env=env, timeout=60)
        assert dry.returncode == 0 and "dry-run" in dry.stdout
        assert sorted(p.name for p in Path(d).iterdir()) == [
            "mcp_tool_agent.otlp.json", "research_agent.otlp.json", "security_scenario_agent.otlp.json",
        ]
    guard = subprocess.run([sys.executable, script, "--send"], capture_output=True, text=True, env=env, timeout=60)
    assert guard.returncode == 2 and "ABB_COLLECTOR_SHARED_TOKEN" in guard.stderr
