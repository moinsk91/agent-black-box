# Agent Black Box — Synthetic AI Agent Swarm Demo Package (source-free)

**Scenario:** `run_swarm_demo_001` · three synthetic actors · 10 sanitized spans · deterministic · **synthetic data only**
**Package contents:** documentation, the expected-results manifest, and three sample sanitized telemetry payloads. **No source code, no `.env`, no Docker files.**

## Evidence status (read this first)

| Item | Status | Basis |
|---|---|---|
| Scenario payloads (3 actors, 10 spans) | Built, deterministic | Unit-tested |
| Expected results (events, detections, incident, graph counts) | **Derived OFFLINE** | Real repository code executed in-process: sanitizer → normalizer adapter → detection rules → incident correlation → in-memory graph projection. No Docker, HTTP, database or network |
| Live pipeline evidence (HTTP 202s, PostgreSQL rows, Neo4j graph, dashboard rendering) | **PENDING — not observed** | Requires an authorized local runtime; none was started for this package |
| Screenshots / video | **NOT CAPTURED** | Instructions in `05_CAPTURE_INSTRUCTIONS.md` |
| Fresh external installation | UNTESTED | — |

Never present the offline-derived numbers as "observed on the dashboard". After a live run, compare what you see against `expected_results.json` and record any difference.

## Cast

| Actor | ID | Role in the demo |
|---|---|---|
| Research Agent | `research_agent_01` | Synthetic document activity: one trusted internal document (trust 0.92) and one untrusted external web page (trust 0.22) |
| MCP Tool Agent | `mcp_tool_agent_01` | **Control actor:** authorized, read-only MCP tool calls (`docs.search`, `docs.read_document`) under a read-only grant |
| Security Scenario Agent | `security_scenario_agent_01` | Controlled **unauthorized** destructive call `ledger.delete_entry` on synthetic `ledger_entry_4410`, using a read-only grant, after the untrusted input |

## Files in this package

1. `01_INVESTIGATION_WALKTHROUGH.md` — the investigation story, step by step
2. `02_TELEMETRY_AND_EVIDENCE.md` — what is sent, what is stripped, and what the evidence labels mean
3. `03_DETECTIONS_AND_INCIDENT.md` — expected detections and the incident
4. `04_CAUSAL_GRAPH.md` — how to present the causal and authority graph
5. `05_CAPTURE_INSTRUCTIONS.md` — screenshot and video capture
6. `06_LAUNCH_READINESS_NOTES.md` — Product Hunt and Show HN readiness, claims to avoid
7. `expected_results.json` — machine-readable expected results
8. `sample-telemetry/*.otlp.json` — the three sanitized OTLP payloads

## One-paragraph pitch (accurate to the evidence above)

Agent Black Box is a self-hosted, observation-only flight recorder for AI agents and MCP tools. In this demo, a research agent reads an untrusted web page, delegates work, and a downstream agent attempts a destructive ledger deletion under a read-only grant. Agent Black Box reconstructs who read what, who delegated to whom, which identity and grant were used, and flags the chain — while clearly labelling everything as self-reported (unverified) rather than independently confirmed.
