# Agent Black Box (ABBX AI) — Installation, Demos, and Troubleshooting Guide

> **Scope Note (`v1.0.0`):** Default bindings are strictly local (`127.0.0.1`), default containment mode is **observation-only**, and bundled demos (`Invoice 7281` and `run_swarm_demo_001`) use **synthetic demonstration data**.

## 1. Prerequisites & Version Compatibility

- **Docker Engine** 24+ and **Docker Compose v2** (`docker compose version`)
- **Python 3.12+** (container runtime: `python:3.12-alpine`; used for local demo scripts, preflight checks, and unit tests)
- **Node.js 22+** (optional; only needed if building/developing `apps/dashboard` outside Docker — `next@16.3.8`, `react@19.2.0`)
- **Databases (managed via Docker Compose):** PostgreSQL 16 (`postgres:16-alpine`) and Neo4j 5 Community Edition (digest-pinned)
- **Recommended resources:** 4+ GB free RAM for the core 10-service stack (`postgres`, `neo4j`, `api`, `graph-builder`, `detection-engine`, `incident-engine`, `normalizer`, `collector`, `swarm-engine`, `dashboard`).

---

## 2. Clean Local Installation

```bash
# 1. Copy the safe local environment template
cp .env.example .env

# 2. (Optional) Run static preflight checks
python3 scripts/preflight_config.py

# 3. Validate the Compose configuration
docker compose config -q

# 4. Build and start the core stack (all ports bound to 127.0.0.1)
docker compose up --build -d \
  postgres neo4j api graph-builder detection-engine \
  incident-engine normalizer collector swarm-engine dashboard
```

To also include the Invoice 7281 synthetic accounting demo services:
```bash
docker compose up --build -d accounting-backend accounting-mcp demo-finance
```

Open the Investigation Dashboard at:
- `http://127.0.0.1:3000`

---

## 3. Running the Synthetic Demonstrations

### Demo A — Controlled Invoice 7281 Incident (`scripts/day14_demo.py`)
```bash
# Requires accounting-backend, accounting-mcp, and demo-finance running
python3 scripts/day14_demo.py
```
This triggers a controlled soft-delete against a seeded synthetic invoice (`invoice_7281`), verifies 14 acceptance checks (including `VERIFIED` hash-chained backend corroboration), and prints a scoped dashboard URL.

### Demo B — Multi-Agent Swarm OpenTelemetry Demo (`run_swarm_demo_001`)
1. Enable OTel/OpenInference ingestion in `.env`:
   ```env
   ABB_COLLECTOR_ENABLE_OTEL_INGEST=true
   ABB_NORMALIZER_ENABLE_OTEL_INGEST=true
   ```
2. Restart `collector` and `normalizer`:
   ```bash
   docker compose up -d collector normalizer
   ```
3. Run the deterministic OTel scenario or inspect the sample telemetry files in `docs/demo/swarm-demo/sample-telemetry/`:
   ```bash
   python3 examples/instrumented_otel_agent_mcp.py
   ```
   Expected `run_swarm_demo_001` manifest (`docs/demo/swarm-demo/expected_results.json`): `18` canonical events, `5` `PROVISIONAL_UNVERIFIED` detections (`ABB-001`..`ABB-004`), `1` `CRITICAL`/`PARTIAL` incident (`Ledger Entry 4410 Delete`), `15` graph nodes, and `21` edges.

---

## 4. Running Automated Tests Locally

```bash
# Core Python test suites (install pinned dev/test deps in a virtualenv first)
pytest -q \
  tests/test_internal_auth.py \
  tests/test_runtime_security.py \
  tests/test_cloudflare_access_auth.py \
  tests/test_sqlite_backup_tool.py \
  examples/swarm_demo/test_swarm_demo.py \
  apps/dashboard/test_dashboard_structure.py \
  scripts/test_hosted_ingress_and_backup.py \
  scripts/test_preflight_and_secrets.py

# Secret scanning (requires gitleaks CLI)
gitleaks dir . --config .gitleaks.toml --redact
```

---

## 5. Backups & Data Hygiene

- **PostgreSQL backup & scratch-DB restore verification:**
  ```bash
  python3 scripts/postgres_backup_restore.py backup --output-dir ./backups
  python3 scripts/postgres_backup_restore.py verify ./backups/<dump-file>.dump
  ```
- **SQLite online backup (`detection-engine` / `incident-engine`):**
  ```bash
  python3 scripts/sqlite_backup.py --source /path/to/detections.db --destination /tmp/detections.backup.db
  ```

---

## 6. Troubleshooting

| Symptom | Cause & Resolution |
| :--- | :--- |
| Dashboard shows `DEMO FIXTURE` instead of live data | Backend services are still warming up or no run has been ingested yet. Wait for `neo4j` and `api` healthchecks (`docker compose ps`), then ingest a demo run and reload with `?run_id=<id>&prefer_live_empty=true`. |
| `POST /v1/otel/spans` returns `404` or `403` | Experimental OTel ingestion is disabled by default. Set `ABB_COLLECTOR_ENABLE_OTEL_INGEST=true` and `ABB_NORMALIZER_ENABLE_OTEL_INGEST=true` in `.env` and recreate `collector` and `normalizer`. |
| `401 Unauthorized` on internal API calls | Ensure `X-AgentBB-Service-Token` matches the corresponding `ABB_INTERNAL_SERVICE_TOKEN_*` variable in `.env`, and `X-AgentBB-Collector-Token` matches `ABB_COLLECTOR_SHARED_TOKEN`. |
| `Neo4j` takes 20–40s to become healthy | Normal on first boot while Neo4j initializes its database. `graph-builder` waits automatically via `depends_on: condition: service_healthy`. |
| Port conflict on `127.0.0.1:3000` or `5432` | Stop conflicting local services or override port mappings in a local `docker-compose.override.yml`. |
