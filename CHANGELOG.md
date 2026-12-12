# Changelog

All notable public changes to **Agent Black Box** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.0-rc1] — 2026-12-12 (Initial Apache-2.0 Open-Source Release Candidate)

### Added
- **Apache License 2.0 Release:** Added root `LICENSE`, `NOTICE` (with complete Python, Node.js, and container third-party attributions), `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `docs/ARCHITECTURE.md`, and `docs/INSTALLATION_AND_TROUBLESHOOTING.md`.
- **Complete Core Pipeline:**
  - `services/collector`: Durable SQLite-spooled telemetry collector with `X-AgentBB-Collector-Token` authentication, opt-in sanitized OpenTelemetry/OpenInference ingestion (`POST /v1/otel/spans`), and optional Cloudflare Access RS256 JWT ingress verification (`packages/cloudflare_access.py`, `GET /internal/auth/access`).
  - `services/normalizer`: Canonical `SecurityEvent` v0.1 normalization with opt-in OTel/OpenInference preview and live ingestion adapters.
  - `apps/api`: FastAPI canonical event store backed by PostgreSQL (`infrastructure/postgres/migrations/`).
  - `services/graph-builder`: Causal and authority graph projection into Neo4j.
  - `services/detection-engine`: Deterministic detection rules (`ABB-001`..`ABB-004`) with explicit `VERIFIED` vs. `PROVISIONAL_UNVERIFIED` evidence labeling.
  - `services/incident-engine`: Incident correlation, risk scoring, evidence integrity verdicts (`VERIFIED`, `PARTIAL`, `UNVERIFIED`), and facts-only explanations.
  - `services/swarm-engine`: Multi-agent delegation and authority-path risk assessment.
  - `apps/dashboard`: Next.js 16 + `@xyflow/react` investigation console with layered causal graph layout, authority graph view, timeline-to-graph linking, and run discovery.
- **Synthetic Reference Demos:**
  - Controlled Invoice 7281 MCP demo (`apps/demo-finance`, `services/accounting-mcp`, `services/accounting-backend`, `scripts/day14_demo.py`).
  - Multi-agent swarm OpenTelemetry demo (`examples/swarm_demo/`, `docs/demo/swarm-demo/`, `run_swarm_demo_001`).
- **Security & Operations Tooling:**
  - Local-only default bindings (`127.0.0.1`) in `docker-compose.yml` and `.env.example`.
  - Fail-closed production ingress overlay (`docker-compose.production.yml`, `infrastructure/ingress/nginx.conf`, `scripts/check_production_exposure.py`).
  - Secret generator (`scripts/generate_local_secrets.py`), preflight checks (`scripts/preflight_config.py`, `scripts/production_preflight.py`), Gitleaks guardrail (`.gitleaks.toml`), and PostgreSQL/SQLite backup utilities.
