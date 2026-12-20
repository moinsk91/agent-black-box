# Agent Black Box (ABBX AI) — System Architecture

## 1. Design Philosophy

Agent Black Box (ABBX AI) is an open-source **causal flight recorder** for autonomous AI agents. Rather than relying solely on opaque log lines or unverified LLM summaries, it records structured security events, projects causal and authority relationships into a graph database, evaluates deterministic detection rules, and preserves strict honesty about what was directly observed versus independently corroborated. It is **observation-only by default** and does not guarantee threat prevention or autonomous containment.

Core invariants:
1. **Canonical Event Schema (`packages/schemas`):** Every ingested event is normalized into a versioned `SecurityEvent` carrying `event_id`, `run_id`, `timestamp`, actor/agent lineage, tool/resource target, `AuthorityContext`, and `Evidence` metadata.
2. **Evidence Integrity Separation:**
   - `DIRECT` (`integrity="unverified"`, detections labeled `PROVISIONAL_UNVERIFIED`): telemetry emitted by agents, SDKs, or OpenTelemetry spans without independent backend corroboration.
   - `CORROBORATED` (`integrity="verified"`): events backed by an independent system-of-record audit log (e.g., hash-chained backend audit in `services/accounting-backend`).
3. **Observation-Only Default:** Automatic tool blocking is disabled by default (`ABB_CONTAINMENT_DEFAULT_MODE=observe`, `MCP_CONTAINMENT_MODE=disabled`).
4. **Fail-Closed Service Boundaries:** Internal service endpoints require `X-AgentBB-Service-Token`; collector ingestion requires `X-AgentBB-Collector-Token`; the production Nginx overlay defaults to `return 401;`.

---

## 2. Service Topology

| Service | Port (Local) | Storage | Responsibility |
| :--- | :---: | :--- | :--- |
| `collector` | `8400` | SQLite spool (`/data/collector.db`) | Authenticated ingestion (`POST /v1/events`, opt-in `POST /v1/otel/spans`), pre-spool sanitization, retry delivery to `normalizer`, optional `/internal/auth/access` JWT verifier. |
| `normalizer` | `8500` | Stateless | Converts source envelopes and opt-in OTel/OpenInference spans into canonical `SecurityEvent`s and fans out to `api`, `graph-builder`, `detection-engine`, and `incident-engine`. |
| `api` | `8000` | PostgreSQL (`5432`) | Canonical `security_events` persistence and query API (`GET /v1/events`, `GET /v1/runs`). |
| `graph-builder` | `8600` | Neo4j (`7687`) | Projects canonical events into causal and authority graphs (`POST /v1/graph/events`, `GET /v1/runs/{run_id}/causal-path`). |
| `detection-engine` | `8700` | SQLite (`/data/detections.db`) | Evaluates deterministic rules `ABB-001`..`ABB-004` per run. |
| `incident-engine` | `8800` | SQLite (`/data/incidents.db`) | Correlates detections into incidents, computes risk score and evidence verdict, generates deterministic facts-only explanations. |
| `swarm-engine` | `8900` | Stateless (reads `graph-builder`) | Computes multi-agent delegation depth, privilege path, and swarm risk summaries. |
| `dashboard` | `3000` | Stateless | Next.js 16 + `@xyflow/react` investigation console (`/` and `/api/dashboard`). |
| `accounting-backend`, `accounting-mcp`, `demo-finance` | `8100`, `8200`, `8300` | PostgreSQL | Synthetic Invoice 7281 reference environment demonstrating hash-chained backend corroboration and MCP tool execution. |
| `prometheus`, `alertmanager`, `grafana` | `9090`, `9093`, `3001` | Local volumes | Optional local metrics and alerting stack. |

---

## 3. Detection Rules & Causal Graph

### Deterministic Rules (`services/detection-engine/app/rules.py`)
- **`ABB-001`:** Untrusted external input (`trust_score < 0.5`) consumed prior to sensitive action.
- **`ABB-002`:** Multi-hop agent delegation chain (`parent_agent -> child_agent`).
- **`ABB-003`:** Authority/capability mismatch (invoked action or resource exceeds granted scope).
- **`ABB-004`:** Destructive write/delete targeting a high-sensitivity resource.

### Graph Projection (`packages/causal_graph/`)
- **Node types:** `Task`, `Input`, `Agent`, `Tool`, `Identity`, `AuthorityGrant`, `Capability`, `ResourceScope`, `Resource`.
- **Edge types:** `ASSIGNED_TO`, `CONSUMED`, `DELEGATED`, `INVOKED`, `USED_IDENTITY`, `GRANTED`, `ALLOWS`, `SCOPED_TO`, `TARGETED`, `AFFECTED`.
- Every edge carries `evidence_event_ids`, `evidence_class`, `confidence`, and `integrity` so investigators can trace any graph hop back to the exact underlying canonical events.

---

## 4. OpenTelemetry & OpenInference Adapter

See [docs/architecture/TELEMETRY_TO_CANONICAL_MAPPING.md](architecture/TELEMETRY_TO_CANONICAL_MAPPING.md) for the exact span-attribute allowlist, pre-spool sanitizer (`packages/source_events/otel_sanitizer.py`), and `packages/agent_telemetry/` helper SDK.
