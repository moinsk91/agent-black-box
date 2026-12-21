# ABBX CLI — Command Reference, Output Formats & API Contract Mapping

## 1. Global Options

| Option | Default | Description |
| :--- | :--- | :--- |
| `--base-url URL` | `http://127.0.0.1:3000` | Target Agent Black Box gateway URL (remote hosts require `https://`). |
| `--config PATH` | OS user config path | Path to `config.toml` (overrides `ABBX_CONFIG_PATH`). |
| `--timeout FLOAT` | `10.0` | HTTP request timeout in seconds (`1.0`–`60.0`). |
| `--ca-bundle PATH` | System trust store | Custom PEM CA bundle for TLS certificate verification. |
| `--format, -f` | `table` | Output format: `table`, `json`, `jsonl`, or `csv`. |
| `--no-color` | `false` | Disable all ANSI color codes and Rich terminal styling. |
| `--non-interactive` | `false` | Disable terminal detection/animations for CI & scripts. |
| `--version, -V` | — | Print `abbx-cli 0.2.0` and exit `0`. |

**`stdout` vs. `stderr` Contract:**
- `stdout` receives **only** requested command output (`table`, `json`, `jsonl`, `csv`).
- `stderr` receives operational notices (discovery window notes, polling notices) and structured error messages (`{"ok": false, "error": {...}}` when `--format json` or `jsonl`).

---

## 2. Implemented Commands (`v0.2.0`) & Verified Operator API v1 Mapping

When connected to an Agent Black Box `v1.1.0` gateway, `abbx` automatically discovers `GET /operator/v1/capabilities` and executes against the dedicated read-only `/operator/v1/*` endpoints (with cursor pagination via `--cursor` and `--all-pages`, removing the legacy 200-event discovery cap). When connected to a `v1.0.0` gateway (`HTTP 404` on `/operator/v1/capabilities`), `abbx` transparently falls back to `GET /api/dashboard`.

| Command | Primary `v1.1.0` Contract (`v1.0.0` Fallback) | Output Formats | Notes & Boundaries |
| :--- | :--- | :--- | :--- |
| `abbx version` | Local package metadata | `table`, `json`, `jsonl`, `csv` | Reports CLI `0.2.0`, baseline `v1.0.0`, target `v1.1.0`, Python, OS, arch. |
| `abbx init [--force]` | Local user `config.toml` | `table`, `json`, `jsonl` | Writes secret-free `config.toml` (`0600` on POSIX); refuses overwrite unless `--force`. |
| `abbx config show` | Local config + env/keyring | `table`, `json`, `jsonl` | Redacts all credential fields (`[SET (redacted)]` / `[NOT SET]`). |
| `abbx status` | `GET /operator/v1/health` (`GET /api/dashboard`) | `table`, `json`, `jsonl` | Reports per-component liveness, scopes, and observation-only containment mode. |
| `abbx doctor` | Runtime + TLS + `GET /operator/v1/health` | `table`, `json`, `jsonl`, `csv` | Exits `0` when all checks pass, `5` if live gateway check fails. |
| `abbx runs list` | `GET /operator/v1/runs` (`availableRuns`) | `table`, `json`, `jsonl`, `csv` | Supports `--agent-id`, `--since`, `--until`, `--cursor`, `--all-pages` (no 200-event cap). |
| `abbx agents list` | `GET /operator/v1/agents` (`graph.nodes` + `timeline`) | `table`, `json`, `jsonl`, `csv` | Lists observed agents across all telemetry with `--run-id`, `--since`, `--until`, `--cursor`. |
| `abbx events list` | `GET /operator/v1/events` (`incident.timeline`) | `table`, `json`, `jsonl`, `csv` | Supports `--run-id`, `--agent-id`, `--event-type`, `--since`, `--until`, `--cursor`, `--all-pages`. |
| `abbx events get EVENT_ID` | `GET /operator/v1/events/{id}` (`incident.timeline`) | `table`, `json`, `jsonl`, `csv` | Direct historical `SecurityEvent` lookup by `EVENT_ID` on `v1.1.0`. |
| `abbx events watch` | Bounded HTTP polling (`/operator/v1/events`) | `table`, `json`, `jsonl`, `csv` | Interval `2.0`–`300.0s`, deduplicates by `event_id`, bounded backoff, `Ctrl+C` safe. |
| `abbx detections list` | `GET /operator/v1/detections` (`detections`) | `table`, `json`, `jsonl`, `csv` | Preserves `PROVISIONAL_UNVERIFIED` vs. `VERIFIED`; supports `--severity`, `--rule-id`, `--cursor`. |
| `abbx incidents list` | `GET /operator/v1/incidents` (`incident`) | `table`, `json`, `jsonl`, `csv` | Supports `--run-id`, `--severity`, `--status`, `--since`, `--until`, `--cursor`, `--all-pages`. |
| `abbx incidents get INCIDENT_ID` | `GET /operator/v1/incidents/{id}` (`incident`) | `table`, `json`, `jsonl`, `csv` | Direct historical incident lookup without requiring `--run-id`. |
| `abbx incidents watch` | Bounded HTTP polling (`/operator/v1/incidents`) | `table`, `json`, `jsonl`, `csv` | Deduplicates by `incident_id`, bounded backoff, `Ctrl+C` safe. |
| `abbx investigate INCIDENT_ID` | `GET /operator/v1/incidents/{id}` + `detections` + `provenance` | `table`, `json`, `jsonl` | Full analyst dossier with facts-only explanation and evidence provenance disclosures. |
| `abbx trace RUN_ID` | `GET /operator/v1/runs/{id}/causal-graph` + `authority-graph` | `table`, `json`, `jsonl`, `csv` | Causal graph, confirmed causal path, and transitive authority delegations/grants. |
| `abbx swarm inspect RUN_ID` | `GET /operator/v1/runs/{id}/swarm` | `table`, `json`, `jsonl`, `csv` | Labels all swarm assessments `DERIVED` (`swarm_risk_score="Not scored"`). |
| `abbx provenance inspect RUN_ID` | `GET /operator/v1/runs/{id}/provenance` (`v1.1.0` only) | `table`, `json`, `jsonl`, `csv` | Complete evidence class, integrity posture, trace/span count, and canonical event ledger. |
| `abbx export incident INCIDENT_ID` | `/operator/v1/*` -> local forensic bundle | `table`, `json`, `jsonl`, `csv` | Writes JSON, JSONL, CSV, `export-metadata.json`, `MANIFEST.sha256`. |
| `abbx export run RUN_ID` | `/operator/v1/*` -> local forensic bundle | `table`, `json`, `jsonl`, `csv` | Exports full paginated run events, detections, graph, provenance, and `MANIFEST.sha256`. |

---

## 3. Intentional Boundaries & Non-Capabilities

1. **Server-Sent Events (SSE) / WebSocket Streaming:** Not exposed by `v1.1.0`; `watch` commands use rate-bounded HTTP polling (`2.0`–`300.0s`).
2. **Mutating / Administrative Commands (Omitted by Security Design):** Event deletion, incident mutation, live tool blocking, and demo resets are intentionally excluded from both `/operator/v1/*` and `abbx`.
3. **Single-Tenant Scope:** Operator tokens authenticate read-only access for the configured deployment tenant; multi-tenant RBAC isolation is not claimed.

---

## 4. Documented Exit Codes

| Exit Code | Constant | Meaning |
| :---: | :--- | :--- |
| `0` | `EXIT_OK` | Command succeeded (or `watch` stopped cleanly via `Ctrl+C`). |
| `2` | `EXIT_USAGE_OR_VALIDATION` | Invalid identifier, forbidden remote plaintext HTTP URL, path traversal attempt, or bad CLI flag/config. |
| `3` | `EXIT_AUTH_ERROR` | HTTP `401`/`403`, unexpected login redirect (`302`), forbidden internal service token, or unsafe auth transport. |
| `4` | `EXIT_NOT_FOUND` | Requested `INCIDENT_ID`, `RUN_ID`, `EVENT_ID`, or endpoint not found. |
| `5` | `EXIT_NETWORK_OR_UPSTREAM` | Connection failure, timeout, HTTP `429` rate limit, HTTP `5xx`, malformed/oversized JSON, or offline `demo_fixture` rejected. |
| `6` | `EXIT_CAPABILITY_UNSUPPORTED` | Requested capability is not supported by the connected platform version. |
| `7` | `EXIT_EXPORT_CONFLICT` | Forensic export target already exists without `--overwrite` or unsafe symlink/file target. |
