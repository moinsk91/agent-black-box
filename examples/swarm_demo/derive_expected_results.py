#!/usr/bin/env python3
"""Derive the deterministic expected-results manifest for the synthetic swarm demo - OFFLINE.

This runs the REAL repository code in-process, with no Docker, no HTTP, no database and no network:

    synthetic OTLP payloads (examples/swarm_demo/swarm_demo_scenario.py)
      -> packages.source_events.sanitize_otel_ingest_request      (collector sanitizer)
      -> services/normalizer/app/adapters.normalize_otel_openinference (canonical SecurityEvents)
      -> services/detection-engine/app/rules.evaluate_run          (ABB-001..ABB-005)
      -> services/incident-engine/app/correlation.correlate_incidents
      -> packages.causal_graph.project_event + InMemoryGraphStore  (graph counts; NOT Neo4j)

IMPORTANT: this is an offline derivation, NOT evidence from the live Docker pipeline. Live-stack results
(HTTP 202s, PostgreSQL rows, Neo4j graph, dashboard rendering) remain PENDING until the demo is run on an
authorized runtime and compared with this manifest.

Usage:
    python examples/swarm_demo/derive_expected_results.py            # print manifest JSON
    python examples/swarm_demo/derive_expected_results.py --write    # (re)write expected_results.json
    python examples/swarm_demo/derive_expected_results.py --check    # exit 1 if committed manifest differs
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MANIFEST_PATH = HERE / "expected_results.json"

for path in (str(ROOT), str(HERE)):
    if path not in sys.path:
        sys.path.insert(0, path)

import swarm_demo_scenario as scenario  # noqa: E402
from packages.causal_graph import project_event  # noqa: E402
from packages.source_events import sanitize_otel_ingest_request  # noqa: E402


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def derive() -> dict[str, Any]:
    adapters = _load("abb_demo_adapters", "services/normalizer/app/adapters.py")
    rules = _load("abb_demo_rules", "services/detection-engine/app/rules.py")
    correlation = _load("abb_demo_correlation", "services/incident-engine/app/correlation.py")
    graph_store = _load("abb_demo_graph_store", "services/graph-builder/app/store.py")

    payloads = scenario.build_all()
    span_counts = {label: len(p["resourceSpans"][0]["scopeSpans"][0]["spans"]) for label, p in payloads}

    envelopes = []
    for _label, payload in payloads:
        envelopes += sanitize_otel_ingest_request(payload)
    events = []
    for envelope in envelopes:
        events += adapters.normalize_otel_openinference(envelope)
    events.sort(key=lambda e: (e.timestamp, e.event_id))

    detections = rules.evaluate_run(events)
    incidents = correlation.correlate_incidents(events, detections)

    store = graph_store.InMemoryGraphStore()
    for event in events:
        store.project(project_event(event))
    nodes, edges = store.run_graph(scenario.RUN_ID)

    actor_of_event = {e.event_id: e.actor.agent_instance_id for e in events}
    mcp_agent = scenario.ACTORS["mcp"][0]
    mcp_rules_via_tools = sorted(
        {
            d.rule_id
            for d in detections
            if d.rule_id in {"ABB-001", "ABB-002", "ABB-004"}
            and any(actor_of_event.get(eid) == mcp_agent for eid in d.evidence_event_ids)
        }
    )
    mcp_delegation = [
        {"rule_id": d.rule_id, "severity": str(d.severity.value if hasattr(d.severity, "value") else d.severity)}
        for d in detections
        if d.rule_id == "ABB-003" and d.subject_key == mcp_agent
    ]

    serialized = json.dumps([e.model_dump(mode="json") for e in events], sort_keys=True)
    detection_rows = sorted(
        (
            {
                "rule_id": d.rule_id,
                "subject_key": d.subject_key,
                "severity": str(d.severity.value if hasattr(d.severity, "value") else d.severity),
                "status": d.status,
            }
            for d in detections
        ),
        key=lambda r: (r["rule_id"], r["subject_key"]),
    )
    incident_rows = []
    for incident in incidents:
        data = incident.model_dump(mode="json")
        incident_rows.append(
            {
                "title": data["title"],
                "subject_key": data["subject_key"],
                "severity": data["severity"],
                "status": data["status"],
                "evidence_integrity": data["evidence_integrity"],
                "authority_mismatch": data["authority_mismatch"],
                "input_trust": data["input_trust"],
                "resource_sensitivity": data["resource_sensitivity"],
                "risk_score": data["risk_score"],
                "rule_ids": sorted(data["rule_ids"]),
            }
        )

    return {
        "manifest_version": 1,
        "scenario": {
            "run_id": scenario.RUN_ID,
            "trace_id": scenario.TRACE_ID,
            "task_id": scenario.TASK_ID,
            "actors": [
                {"key": key, "agent_instance_id": ACTOR[0], "spans": span_counts[label]}
                for (key, ACTOR), label in zip(scenario.ACTORS.items(), ["research_agent", "mcp_tool_agent", "security_scenario_agent"])
            ],
        },
        "derivation": {
            "method": "offline in-process execution of repository code (no Docker, HTTP, database or network)",
            "graph_store": "InMemoryGraphStore (not Neo4j)",
            "live_docker_pipeline_evidence": "PENDING - not observed",
        },
        "counts": {
            "spans": sum(span_counts.values()),
            "canonical_events": len(events),
            "detections": len(detections),
            "incidents": len(incidents),
            "graph_nodes": len(nodes),
            "graph_edges": len(edges),
        },
        "event_type_histogram": dict(sorted(Counter(e.event_type.value for e in events).items())),
        "detections": detection_rows,
        "incidents": incident_rows,
        "graph": {
            "node_types": dict(sorted(Counter(n.node_type.value for n in nodes).items())),
            "edge_types": dict(sorted(Counter(ed.edge_type.value for ed in edges).items())),
        },
        "evidence_boundaries": {
            "evidence_classes": sorted({e.evidence.evidence_class.value for e in events}),
            "evidence_integrity_values": sorted({e.evidence.integrity for e in events}),
            "abb_005_fired": any(d.rule_id == "ABB-005" for d in detections),
            "all_risk_detections_provisional_unverified": all(
                d.status == "PROVISIONAL_UNVERIFIED" for d in detections if d.rule_id != "ABB-005"
            ),
        },
        "control_actor_mcp_tool_agent": {
            "authorized_read_tool_calls_trigger_abb_001_002_004": mcp_rules_via_tools,
            "delegation_findings": mcp_delegation,
            "note": "ABB-003 flags any delegation from a read-oriented root task (MEDIUM when the child performs no destructive action); the authorized read tool calls themselves raise no ABB-001/002/004.",
        },
        "privacy": {
            "raw_synthetic_internal_text_present": scenario.SYNTHETIC_INTERNAL_POLICY[:30] in serialized,
            "raw_synthetic_untrusted_text_present": scenario.SYNTHETIC_UNTRUSTED_PAGE[:30] in serialized,
            "sha256_content_hashes_present": "sha256:" in serialized,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Derive/check the offline expected-results manifest.")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    manifest = derive()
    text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    if args.write:
        MANIFEST_PATH.write_text(text, encoding="utf-8")
        print(f"wrote {MANIFEST_PATH}")
        return 0
    if args.check:
        committed = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        if committed != manifest:
            print("MANIFEST_MISMATCH: derived results differ from expected_results.json")
            return 1
        print("MANIFEST_MATCH")
        return 0
    print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
