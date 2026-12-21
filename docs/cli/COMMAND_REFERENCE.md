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
| `--version, -V` | — | Print `abbx-cli 0.1.0` and exit `0`. |

**`stdout` vs. `stderr` Contract:**
- `stdout` receives **only** requested command output (`table`, `json`, `jsonl`, `csv`).
- `stderr` receives operational notices (discovery window notes, polling notices) and structured error messages (`{"ok": false, "error": {...}}` when `--format json` or `jsonl`).

---

## 2. Implemented Commands (`v0.1.0`) & Verified API Mapping

All read-only queries execute against the verified `GET /api/dashboard` operator gateway (`?prefer_live_empty=true`, plus optional unauthenticated loopback `/health` checks on `127.0.0.1`). **No internal service tokens (`X-AgentBB-Service-Token`) or direct database connections are used.**

| Command | Verified Backend Contract | Output Formats | Notes & Boundaries |
| :--- | :--- | :--- | :--- |
| `abbx version` | Local package metadata | `table`, `json`, `jsonl`, `csv` | Reports CLI `0.1.0`, baseline `v1.0.0`, target `v1.1.0`, Python, OS, arch. |
| `abbx init [--force]` | Local user `config.toml` | `table`, `json`, `jsonl` | Writes secret-free `config.toml` (`0600` on POSIX); refuses overwrite unless `--force`. |
| `abbx config show` | Local config + env/keyring | `table`, `json`, `jsonl` | Redacts all credential fields (`[SET (redacted)]` / `[NOT SET]`). |
| `abbx status` | `GET /api/dashboard` (+ optional `127.0.0.1` `/health`) | `table`, `json`, `jsonl` | Rejects offline `demo_fixture` fallback if live backend is down. |
| `abbx doctor` | Runtime + TLS + `GET /api/dashboard` | `table`, `json`, `jsonl`, `csv` | Exits `0` when all checks pass, `5` if live gateway check fails. |
| `abbx runs list` | `GET /api/dashboard` -> `availableRuns` | `table`, `json`, `jsonl`, `csv` | Discovered from recent 200 canonical events; supports `--limit` / `--offset`. |
| `abbx agents list` | `GET /api/dashboard` -> `graph.nodes` (`Agent`) + `timeline.actor` | `table`, `json`, `jsonl`, `csv` | Derived from observed runs (`v1.0.0` has no standalone `/v1/agents` catalog). |
| `abbx events list` | `GET /api/dashboard` -> `incident.timeline` | `table`, `json`, `jsonl`, `csv` | Preserves `DIRECT`/`CORROBORATED` and `verified`/`unverified` integrity. |
| `abbx events get EVENT_ID` | `GET /api/dashboard` -> `incident.timeline` | `table`, `json`, `jsonl`, `csv` | Scoped by `--run-id` or recent discovered runs. |
| `abbx events watch` | Bounded HTTP polling (`GET /api/dashboard`) | `table`, `json`, `jsonl`, `csv` | Interval `2.0`–`300.0s`, deduplicates by `event_id`, bounded backoff, `Ctrl+C` safe. |
| `abbx detections list` | `GET /api/dashboard` -> `detections` | `table`, `json`, `jsonl`, `csv` | Preserves `PROVISIONAL_UNVERIFIED` vs. `VERIFIED`; optional `--severity`. |
| `abbx incidents list` | `GET /api/dashboard` -> `incident` | `table`, `json`, `jsonl`, `csv` | Filters out synthesized zero-incident placeholders (`isSynthesizedIncident`). |
| `abbx incidents get INCIDENT_ID` | `GET /api/dashboard` -> `incident` | `table`, `json`, `jsonl`, `csv` | Returns correlated incident fields (`--run-id` optional). |
| `abbx incidents watch` | Bounded HTTP polling (`GET /api/dashboard`) | `table`, `json`, `jsonl`, `csv` | Deduplicates by `incident_id`, bounded backoff, `Ctrl+C` safe. |
| `abbx investigate INCIDENT_ID` | `GET /api/dashboard` -> `incident` + `explanation` + `detections` | `table`, `json`, `jsonl` | Full analyst dossier with provisional evidence & observation-only disclosures. |
| `abbx trace RUN_ID` | `GET /api/dashboard` -> `graph` + `authorityGraph` | `table`, `json`, `jsonl`, `csv` | Nodes, causal edges, authority graph, and evidence event IDs. |
| `abbx swarm inspect RUN_ID` | `GET /api/dashboard` -> 13 derived swarm assessments | `table`, `json`, `jsonl`, `csv` | Labels all swarm signals `DERIVED (ANALYTICAL)`. |
| `abbx export incident INCIDENT_ID` | `GET /api/dashboard` -> local bundle | `table`, `json`, `jsonl`, `csv` | Writes JSON, JSONL, CSV, `export-metadata.json`, `MANIFEST.sha256`. |
| `abbx export run RUN_ID` | `GET /api/dashboard` -> local bundle | `table`, `json`, `jsonl`, `csv` | Writes JSON, JSONL, CSV, `export-metadata.json`, `MANIFEST.sha256`. |

---

## 3. Unsupported / Deferred Capabilities (Target Platform `v1.1.0`)

Because `abbx-cli v0.1.0` strictly honors `v1.0.0` backend boundaries without inventing routes or reusing internal service identities:
1. **Direct Raw Event Store Pagination & Arbitrary Historical Lookup (`> 200` events without `--run-id`):** `apps/api` (`GET /v1/events`, `GET /v1/events/{id}`) currently authorizes only internal service identity `dashboard`. Dedicated read-only operator API tokens with server-side cursor pagination are planned for `v1.1.0`.
2. **Global Standalone `/v1/agents`, `/v1/incidents`, and `/v1/detections` Catalogs:** `v1.0.0` indexes detections and incidents by `run_id`. `abbx` aggregates across discovered `availableRuns` (bounded by `max_discovered_runs`, default `10`).
3. **Server-Sent Events (SSE) / WebSocket Streaming:** Not exposed by `v1.0.0`; `watch` commands use rate-bounded HTTP polling.
4. **Mutating / Administrative Commands (Intentionally Omitted):** Event deletion, incident status mutation, containment policy toggling, and demo resets are excluded by security design.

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
