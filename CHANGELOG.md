# Changelog

All notable public changes to **Agent Black Box (ABBX AI)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.1.0-rc1] — 2026-12-21 (Platform Integration & Operator API v1 Release Candidate)

### Added
- **Dedicated Read-Only Operator API (`/operator/v1/*`):**
  - Added `apps/api/app/operator_auth.py` and `apps/api/app/operator_api.py` providing versioned, rate-limited, OpenAPI-documented read-only endpoints for `capabilities`, `health`, `runs`, `agents`, `events`, `detections`, `incidents`, `causal-graph`, `authority-graph`, `swarm`, and `provenance`.
  - Added least-privilege operator authentication (`ABB_OPERATOR_READ_TOKEN` and optional scoped `ABB_OPERATOR_SCOPED_TOKENS_JSON`) via `X-ABBX-Operator-Token` or `Bearer` auth, explicitly rejecting internal microservice transport credentials (`service_dev_*`, `X-AgentBB-Service-Token`).
  - Added strictly `GET`-only internal transport identity `"api-operator"` in `packages/internal_auth.py` and read-only Next.js gateway proxy `apps/dashboard/app/operator/v1/[...slug]/route.ts` so internal microservices remain unexposed.
  - Removed the 200-event run/event discovery limitation via deterministic keyset pagination (`(timestamp DESC, id DESC)`) and HMAC-SHA256 integrity-checked opaque cursors across PostgreSQL (`apps/api/app/event_store.py`), `detection-engine`, and `incident-engine`.
- **ABBX CLI (`abbx-cli` v0.2.0):**
  - Added cross-platform Python 3.11+ terminal client under `apps/cli` (`abbx` / `python -m abbx_cli`) with 20 read-only commands including `provenance inspect`, `investigate`, `trace`, `swarm inspect`, bounded `events/incidents watch`, and `export incident/run` with `MANIFEST.sha256` verification.
  - Added automatic `/operator/v1/capabilities` discovery with transparent backward-compatible fallback to `v1.0.0` `/api/dashboard` and `ABBX_OPERATOR_TOKEN` authentication.
- **Auditable Linux & WSL CLI Installers:**
  - Added user-space, root-free `scripts/install-cli.sh` and `scripts/uninstall-cli.sh` (`pipx` + isolated `venv` fallback, zero automatic `sudo`, zero silent shell-profile edits).
- **Interactive Architecture Documentation & Live CLI CI:**
  - Added nine native GitHub Mermaid diagrams across `README.md` and `docs/ARCHITECTURE.md` and extended `.github/workflows/ci.yml` + `.github/workflows/cli-ci.yml` with live backend CLI integration and multi-OS (`ubuntu-latest`, `windows-latest`, `macos-latest`) validation.

## [1.0.0] — 2026-12-20 (First Stable Open-Source Release)

### Changed & Verified
- **Independent Clean-Host CI Validation (`Clean-host validation`):** Verified fresh-host `docker compose up --build` installation on clean GitHub Actions `ubuntu-latest` runners, live synthetic `Invoice 7281` acceptance (`14/14` PASS), independently executed service test suites (`196` PASS), dashboard fixture verification (`8/8` PASS), Next.js production build (PASS), and both Gitleaks scans (PASS).
- **Community & Governance Templates:** Added GitHub issue templates (`.github/ISSUE_TEMPLATE/bug_report.md`, `.github/ISSUE_TEMPLATE/feature_request.md`) and pull request template (`.github/PULL_REQUEST_TEMPLATE.md`).
- **Stable Release Documentation:** Updated `README.md`, `docs/INSTALLATION_AND_TROUBLESHOOTING.md`, `docs/ARCHITECTURE.md`, `SECURITY.md`, and `CONTRIBUTING.md` with consistent `Agent Black Box (ABBX AI)` branding, version compatibility matrix, clear CI vs. local validation distinctions, and observation-only / synthetic-demo disclosures.
- **Canonical SPDX License Detection:** Normalized root `LICENSE` to verbatim Apache License 2.0 text so GitHub SPDX detection reports `Apache-2.0`.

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
