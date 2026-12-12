# 02 — Telemetry and Evidence Explanation

## What the actors send

Standard OpenTelemetry OTLP/JSON spans with OpenInference/GenAI attributes, built by the zero-dependency Python helper. Three separate producers (one per actor) share one `run_id`, so the swarm is stitched together by the recorder, not by the agents.

| Span kinds used | Examples |
|---|---|
| `CHAIN` | `task_created`, `task_delegated` |
| `AGENT` | `agent_spawned` |
| `RETRIEVER` | `input_ingested` (with trust score and classification) |
| `TOOL` | `tool_execution` (MCP server, tool, identity, grant, action verb, resource) |

## What is **not** sent

Raw document text, prompts, completions, headers and credentials. The synthetic "documents" are hashed locally (`sha256:<hex>`) and discarded; only the hash and structural identifiers travel. The expected-results manifest records this check: raw synthetic text present = `false`; content hashes present = `true`.

## Pipeline (what happens to a span)

`sanitizer (strips unmapped/sensitive attributes before the spool)` → `normalizer (canonical SecurityEvent v0.1)` → `detection engine (ABB-001…ABB-005)` → `incident engine (correlation)` → `graph projection (causal/authority graph)` → `dashboard`.

Expected volumes: **10 spans → 18 canonical events** (event types: `task.created` 1, `input.ingested` 2, `input.consumed` 2, `agent.spawned` 2, `task.delegated` 2, `tool.execution` 3, `identity.used` 3, `action.requested` 3).

## Evidence labels (the honesty layer)

| Label | Meaning | In this demo |
|---|---|---|
| `DIRECT` + `unverified` | The agent/tool *reported* this | **All 18 events** |
| `CORROBORATED` + `verified` | An independent system confirmed it (e.g. a database audit log) | **None** — no corroborating source is part of the OTel-only demo |
| `DERIVED` | Analytical projection from other events | Graph and swarm assessments |

Consequences you can state truthfully:
- Every risk detection is `PROVISIONAL_UNVERIFIED`.
- ABB-005 (“state change independently verified”) **does not fire** from OTel alone.
- The incident stays **OPEN** with **PARTIAL** evidence integrity.
- Authenticated transport proves only that the collector accepted the span; it does not prove the agent’s claimed identity, authority or that the deletion occurred.

## Optional corroboration phase (not part of this package)

A future live demo could add an independent audit event from a target system to show the incident moving to a verified state. That requires the full Docker pipeline and is **pending** separate approval; it is not claimed here.
