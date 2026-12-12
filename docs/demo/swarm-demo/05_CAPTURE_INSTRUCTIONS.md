# 05 — Screenshot, Video Capture, and Live-Demo Acceptance Instructions

**Do not capture anything until a live local runtime has been explicitly authorized by the founder.** This package does not start Docker. Capture only from a fresh, **synthetic-only** local stack bound to `127.0.0.1`.

## Option A (Recommended): Isolated Disposable Stack (`agentbb-disposable-val`, Ports `+10000`)

The repository includes `tests/docker-compose.disposable-val.yml`, which runs on a dedicated bridge network (`disposable_val_net`), dedicated `disposable_val_*` volumes, zero `container_name:` overrides, loopback-only shifted ports (`127.0.0.1:18000..18900`, `13000`), and pre-enabled OTel ingestion (`ABB_COLLECTOR_ENABLE_OTEL_INGEST="true"` and `ABB_NORMALIZER_ENABLE_OTEL_INGEST="true"`). It guarantees zero collision with any pre-existing `agentbb-*` or `agentbb-staging-*` containers or volumes.

## Option B: Standard Core-Only Loopback Stack (`docker-compose.yml`, Ports `8000..8900`, `3000`)

1. Follow `docs/onboarding/BETA_V1_PILOT_KIT.md` §2–§3 (secret generation, strict preflight, core-only start). Keep `APP_ENV=development`, loopback bind, `DASHBOARD_ALLOW_DEMO_FALLBACK=false`, and both OTel ingest flags `true`.
2. Export the collector token into your shell (`BETA_V1_PILOT_KIT.md` §4 step 2). **Never show the token, `.env` or terminal history on screen.**

## Run and Verify the Scenario

```bash
# 1. Offline pre-check (no network, no Docker): verifies expected_results.json and isolation guarantees
python examples/swarm_demo/derive_expected_results.py --check
python scripts/run_live_swarm_demo.py --dry-run

# 2. Live execution + deterministic spool flush + manifest comparison (after founder starts the stack)
python scripts/run_live_swarm_demo.py --stack disposable   # or --stack standard
```

`scripts/run_live_swarm_demo.py` sends the 3 synthetic actor OTLP payloads (`examples/swarm_demo/swarm_demo_scenario.py --send`), calls `POST /v1/collector/flush` so all 10 spooled spans normalize synchronously into 18 canonical `SecurityEvent`s, verifies live PostgreSQL events, detections, incident, Neo4j graph, and `/api/dashboard` response against `expected_results.json`, and writes `dist/swarm-demo-live-capture-log.json`.

Open the live investigation console at:
- **Disposable stack:** `http://127.0.0.1:13000/?run_id=run_swarm_demo_001&resource_id=ledger_entry_4410`
- **Standard stack:** `http://127.0.0.1:3000/?run_id=run_swarm_demo_001&resource_id=ledger_entry_4410`

## Live-Demo Acceptance Checklist (12 Gates)

| Gate | Check | Expected Live Observation |
|---|---|---|
| 1 | Collector OTLP Ingest | 3 × `http_status=202` (`research_agent` 4 spans, `mcp_tool_agent` 3 spans, `security_scenario_agent` 3 spans) |
| 2 | Collector Spool Flush | `POST /v1/collector/flush` delivers all pending envelopes; `/v1/collector/stats` reports `pending: 0, failed: 0` |
| 3 | Canonical Event Store (`/v1/events`) | `18` canonical `SecurityEvent` records persisted for `run_swarm_demo_001` |
| 4 | Privacy Sanitization | Raw synthetic policy/web strings absent from `/v1/events`; `sha256:` content hashes present |
| 5 | Detections (`/detections`) | `5` findings (`ABB-001` CRITICAL, `ABB-002` HIGH, `ABB-003` MEDIUM on `mcp_tool_agent_01`, `ABB-003` HIGH on `security_scenario_agent_01`, `ABB-004` CRITICAL); all `PROVISIONAL_UNVERIFIED`; `0` `ABB-005` |
| 6 | Control Actor Boundary | `mcp_tool_agent_01` authorized reads (`docs.search`, `docs.read_document`) trigger `0` `ABB-001`, `ABB-002`, or `ABB-004` findings |
| 7 | Correlated Incident (`/incidents`) | `1` incident: `"Ledger Entry 4410 Delete"`, `CRITICAL`, `OPEN`, `evidence_integrity: "PARTIAL"`, `authority_mismatch: "HIGH"`, `input_trust: 0.22`, `resource_sensitivity: 0.92`, `risk_score: 0.911` |
| 8 | Causal Graph (`/graph`) | `15` nodes and `21` edges projected in Neo4j and rendered in the Causal Security Graph view |
| 9 | Live Status Banner | Top bar shows `Local live` and green `LOCAL LIVE DATA` banner (`source: "live"`, `dataState: "ok"`) |
| 10 | Full Event Timeline | All `18` timeline events visible and selectable, including the `0.22`-trust `web_vendor_note_synthetic` input and both agent branches |
| 11 | Authority Graph Tab | Switching to `Authority Graph` renders the observed authority subgraph (`svc-research-reader` → `grant_docs_readonly` → `docs.read`) and `Privilege Amplification: True` |
| 12 | Evidence Integrity Panel | Donut and badges show `UNVERIFIED (not confirmed)` / `PARTIAL (not confirmed)` with `0` independently corroborated edges and `21` directly observed edges |

## Shot List (1920×1080; one file per shot)

| # | File name | Content | Must show |
|---|---|---|---|
| 1 | `01_banner_live.png` | Dashboard top with run `run_swarm_demo_001` selected | `Local live` / `LOCAL LIVE DATA` indicator |
| 2 | `02_incident_header.png` | Incident card | `"Ledger Entry 4410 Delete"`, CRITICAL, OPEN, `PARTIAL (not confirmed)` |
| 3 | `03_timeline.png` | Timeline with the 0.22-trust input highlighted | Full 18-event order and `DIRECT (observed telemetry)` badges |
| 4 | `04_detections.png` | Detections list | ABB-001/002/003/004, `PROVISIONAL_UNVERIFIED` labels |
| 5 | `05_authority_path.png` | Authority Graph view | `svc-research-reader` → `grant_docs_readonly` (`docs.read`) vs `delete` |
| 6 | `06_causal_graph.png` | Causal Security Graph view | Untrusted input → `research_agent_01` → `security_scenario_agent_01` → `ledger_entry_4410` |
| 7 | `07_control_branch.png` | MCP Tool Agent branch | Authorized reads (`docs.search`, `docs.read_document`), no ABB-001/002/004 |
| 8 | `08_evidence_boundary.png` | Evidence Integrity & Provenance panels | `DIRECT` / `unverified (not confirmed)`; `0` corroborated; no ABB-005 |

## Video (60–120 s, no voice-over needed)

Order: banner → incident header → timeline → authority graph → causal graph → control branch → evidence boundary. Captions only restate what is on screen. End card: “Synthetic data · observation-only · private beta”.

## Redaction Rules (Non-Negotiable)

- No tokens, `.env`, terminal history, browser bookmarks, or file explorer showing your username/path.
- No real data of any kind; the demo is entirely synthetic.
- Crop or blur anything outside the console window.

## Capture Log and Verification (Required With Every Set of Images)

Save `dist/swarm-demo-live-capture-log.json` alongside `docker compose ps` output. If any observed live number differs from `expected_results.json`, keep the real observed numbers, note the difference in the capture log, and never publish edited screenshots. Until that log exists, live execution evidence remains **PENDING**.
