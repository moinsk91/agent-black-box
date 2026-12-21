# Agent Black Box (ABBX AI) — System Architecture (`v1.1.0`)

## 1. Design Philosophy

**Agent Black Box** (by **ABBX AI**) is an open-source **causal flight recorder** for autonomous AI agents. Rather than relying on opaque text logs or unverified LLM summaries, it normalizes structured security telemetry into canonical events, projects causal and authority lineage into Neo4j, evaluates deterministic detection rules, and enforces strict honesty between directly observed telemetry (`DIRECT` / `PROVISIONAL_UNVERIFIED`), independently corroborated backend audit records (`CORROBORATED` / `VERIFIED`), and analytical swarm projections (`DERIVED`).

Core architectural invariants:
1. **Canonical Event Schema (`packages/schemas`):** Every ingested record is validated into a versioned `SecurityEvent` v0.1 carrying `event_id`, `run_id`, `timestamp`, actor lineage, tool/action metadata, `AuthorityContext`, and `Evidence` provenance.
2. **Dedicated Read-Only Operator API (`/operator/v1/*`):** Introduced in `v1.1.0` on `apps/api` (and proxied read-only via `apps/dashboard` `/operator/v1/[...slug]`), enabling least-privilege `X-ABBX-Operator-Token` authentication, explicit read-only scopes, and HMAC-signed keyset cursor pagination across the full historical `security_events`, `detections`, and `incidents` stores without the legacy 200-event discovery cap.
3. **Privilege Separation:** Internal microservices communicate using per-service `X-AgentBB-Service-Identity` + `X-AgentBB-Service-Token` headers. `api` queries downstream engines on behalf of `/operator/v1/*` using the strictly `GET`-only `"api-operator"` transport identity, while `/operator/v1/*` rejects any attempt to authenticate with internal service credentials.
4. **Observation-Only Default:** Automatic tool blocking is disabled by default (`ABB_CONTAINMENT_DEFAULT_MODE=observe`, `MCP_CONTAINMENT_MODE=disabled`).

---

## 2. Service Topology

| Service | Local Port | Storage | Responsibility |
| :--- | :---: | :--- | :--- |
| `collector` | `8400` | SQLite (`/data/collector.db`) | Authenticated ingestion (`POST /v1/events`, opt-in `POST /v1/otel/spans`), pre-spool sanitizer, retry delivery to `normalizer`, optional `/internal/auth/access` Cloudflare Access JWT verifier. |
| `normalizer` | `8500` | Stateless | Normalizes source events and opt-in OTel spans into canonical `SecurityEvent`s and fans out to `api`, `graph-builder`, `detection-engine`, and `incident-engine`. |
| `api` | `8000` | PostgreSQL (`5432`) | Canonical `security_events` store (`/v1/events`) and dedicated read-only **Operator API** (`/operator/v1/*`) with rate limiting and OpenAPI schema (`/openapi.json`). |
| `graph-builder` | `8600` | Neo4j (`7687`) | Projects canonical events into causal and authority graphs (`/v1/runs/{run_id}/graph`, `causal-path`, `authority-path`). |
| `detection-engine` | `8700` | SQLite (`/data/detections.db`) | Evaluates deterministic rules `ABB-001`..`ABB-004` per run and serves cursor-paginated `/v1/detections`. |
| `incident-engine` | `8800` | SQLite (`/data/incidents.db`) | Correlates detections into incidents, computes evidence integrity verdicts, serves cursor-paginated `/v1/incidents` and facts-only `/explanation`. |
| `swarm-engine` | `8900` | Stateless | Computes 13 `DERIVED` structural multi-agent coordination, convergence, and transfer assessments from Neo4j run graphs. |
| `dashboard` | `3000` | Stateless | Next.js 16 + `@xyflow/react` investigation UI (`/`, `/api/dashboard`) and read-only `/operator/v1/*` gateway forwarder. |
| `accounting-backend`, `accounting-mcp`, `demo-finance` | `8100`–`8300` | PostgreSQL | Controlled synthetic `Invoice 7281` reference environment with hash-chained backend corroboration. |

---

## 3. Architectural Diagrams

### 3.1 End-to-End Operator & Ingestion Topology

```mermaid
flowchart TD
    Agents["AI Agents / MCP Servers / OTel Producers"] -->|"POST /v1/events or /v1/otel/spans"| Collector["Collector (:8400)"]
    Collector --> Normalizer["Normalizer (:8500)"]
    Normalizer --> API["API (:8000)"]
    Normalizer --> Graph["Graph Builder (:8600)"]
    Normalizer --> Detect["Detection Engine (:8700)"]
    Normalizer --> Incident["Incident Engine (:8800)"]
    API --> PG[("PostgreSQL 16")]
    Graph --> Neo[("Neo4j 5")]
    Swarm["Swarm Engine (:8900)"] --> Graph
    Dashboard["Dashboard Gateway (:3000)"] -->|"GET /operator/v1/*"| API
    CLI["ABBX CLI (abbx)"] -->|"X-ABBX-Operator-Token"| Dashboard
```

### 3.2 Operator API v1 Authorization & Cursor Pagination Flow

```mermaid
flowchart LR
    Req["CLI GET /operator/v1/events?limit=100&cursor=..."] --> Guard["operator_auth.py"]
    Guard -->|"Rejects X-AgentBB-Service-Token (403)"| DenyPriv["operator_privilege_boundary_violation"]
    Guard -->|"Verifies X-ABBX-Operator-Token + Scope"| CursorCheck["HMAC-SHA256 Cursor Verifier"]
    CursorCheck -->|"Keyset Query (event_timestamp DESC, event_id DESC)"| Store["PostgresEventStore / InMemoryEventStore"]
    Store --> Resp["JSON Envelope {items, page: {next_cursor, has_more}}"]
```

### 3.3 Proposed Phase 4 Runtime Defense Architecture *(Proposed Roadmap — Not Active in v1.1.0)*

```mermaid
flowchart LR
    Call["Requested Agent Tool Action"] --> Env["Typed Pre-Execution Action Envelope"]
    Env --> Eval["Proposed ABBX Runtime Defense Engine"]
    Eval -->|"OBSERVE (Active Default)"| Obs["Audit Telemetry Only"]
    Eval -->|"SHADOW (Proposed Simulation)"| Shadow["Counterfactual Decision Log (enforced=false)"]
    Eval -.->|"APPROVAL / ENFORCE (Future Phase)"| Gate["Cooperative MCP / Tool Gateway"]
```

---

## 4. Operator API (`/operator/v1/*`) Contract Summary

All `/operator/v1/*` routes are strictly read-only (`GET`), rate-limited, documented in `/openapi.json`, and return structured errors `{"error": {"code": "...", "message": "...", "details": {...}}}`:

| Endpoint | Required Read Scope | Description |
| :--- | :--- | :--- |
| `GET /operator/v1/capabilities` | `capabilities:read` (or `operator:read`) | Platform version, supported endpoints, scopes, pagination limits, and observation-only disclosures. |
| `GET /operator/v1/health` | `health:read` | Liveness across `postgres`, `neo4j`, `detection_engine`, `incident_engine`, `graph_builder`, `swarm_engine`. |
| `GET /operator/v1/runs` | `runs:read` | Cursor-paginated historical run catalog (`agent_id`, `since`, `until`, `cursor`, `limit`). |
| `GET /operator/v1/agents` | `agents:read` | Cursor-paginated agents observed in canonical telemetry (`run_id`, `since`, `until`, `cursor`, `limit`). |
| `GET /operator/v1/events` | `events:read` | Cursor-paginated historical `SecurityEvent` query (`run_id`, `agent_id`, `event_type`, `since`, `until`, `cursor`, `limit`). |
| `GET /operator/v1/events/{event_id}` | `events:read` | Direct historical `SecurityEvent` lookup by ID. |
| `GET /operator/v1/detections` | `detections:read` | Cursor-paginated detections (`run_id`, `severity`, `rule_id`, `since`, `until`, `cursor`, `limit`). |
| `GET /operator/v1/detections/{detection_id}` | `detections:read` | Direct detection lookup by ID. |
| `GET /operator/v1/incidents` | `incidents:read` | Cursor-paginated correlated incidents (`run_id`, `severity`, `status`, `since`, `until`, `cursor`, `limit`). |
| `GET /operator/v1/incidents/{incident_id}` | `incidents:read` | Direct incident + facts-only explanation lookup (`include_explanation=true`). |
| `GET /operator/v1/runs/{run_id}/causal-graph` | `graphs:read` | Run causal graph and confirmed causal path (`resource_id` optional). |
| `GET /operator/v1/runs/{run_id}/authority-graph` | `graphs:read` | Transitive authority subgraph, delegations, grants, and optional `authority-path`. |
| `GET /operator/v1/runs/{run_id}/swarm` | `swarm:read` | Derived multi-agent swarm behavioral assessments (`evidence_class="DERIVED"`, `swarm_risk_score="Not scored"`). |
| `GET /operator/v1/runs/{run_id}/provenance` | `provenance:read` | Complete per-run evidence provenance summary, verification posture, trace/span counts, and event ledger. |

---

## 5. OpenTelemetry & OpenInference Adapter

See [docs/architecture/TELEMETRY_TO_CANONICAL_MAPPING.md](architecture/TELEMETRY_TO_CANONICAL_MAPPING.md) for the span-attribute allowlist, pre-spool sanitizer (`packages/source_events/otel_sanitizer.py`), and `packages/agent_telemetry/` SDK.
