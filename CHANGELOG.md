# Changelog

All notable public changes to **Agent Black Box (ABBX AI)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.7.1-dev / v2.0.0-rc1-candidate-v171] — 2026-12-22 (`feature/v1.7.1-release-blocker-resolution` — Final Release Blocker Resolution & Unified `v2.0.0-rc1` Readiness)

### Performance, Container Security & Reporting Remediations
- **Adaptive PostgreSQL Checkout Liveness & Same-Host A/B Validation (`packages/runtime_defense/pool.py`, `scripts/benchmark_v171_pool_ab.py`):** Replaced unconditional per-checkout socket peeks with adaptive liveness (`liveness_mode="adaptive"`), skipping redundant peeks on hot connections while peeking idle (`>=0.25s`), new (`key not in _conn_last_used`, fixing low-uptime monotonic boot edge case `F-10`), and post-connection-loss-epoch connections. Confirmed `5/5` `REPRODUCIBLE_PASS` repetitions across durable PostgreSQL p95 (`~1.60 ms`), single-worker protected MCP p95 (`~7.26 ms`), 32-worker p95 (`~229.08 ms < 300 ms`), and 32-worker throughput (`~185.35 ops/sec >= 125 ops/sec`), plus rapid `docker restart -t 1` failover safety (`S1`–`S5`).
- **PostgreSQL 16 & Full Release Image Vulnerability Remediation (`infrastructure/postgres/Dockerfile.p8-osfix`, `infrastructure/ingress/Dockerfile`, `services/mcp-security-gateway/Dockerfile`, `apps/demo-finance/requirements.lock`, `docker-compose*.yml`):** Remediated all 33 original `postgres:16-alpine` HIGH/CRITICAL findings by digest-pinning `postgres:16-alpine` (`16.16`), running `apk upgrade --no-cache` (`CVE-2026-124747`), and multi-stage rebuilding official SHA-256-verified `tianon/gosu` `1.20` with digest-pinned `golang:1.27-alpine` (unstripped buildinfo symbols for transparent Trivy inspection). Upgraded `demo-finance` `pypdf` to `6.21.4`, migrated `mcp-security-gateway` to digest-pinned Alpine Python 3.12, upgraded `ingress` to digest-pinned `nginx:stable-alpine` (`1.30.9`) with `apk upgrade --no-cache`, digest-pinned upgraded `prometheus` (`v3.17.0`), `alertmanager` (`v0.35.1`), and `grafana` (`12.4.18` LTS), and added `scripts/release_image_inventory_and_scan.py` (pinned `trivy:0.77.0` supporting Red Hat UBI 10 CPE indices on `neo4j`) for complete per-image Trivy scans and deployed-image CycloneDX SBOMs (`F-12`).
- **Production Separation Recheck, OIDC Dependency Guard & Onboarding Diagnostics (`packages/runtime_defense/release_blocker_v171.py`, `apps/api/app/defense_api.py`, `packages/runtime_defense/shadow_harness.py`):** Added prefix-aware production profile matching (`prod-*`, `production-*`, `hosted-prod-*`, `live-*`), first-position `_require_oidc_approval_env_permitted` dependency before `get_oidc_approver_verifier` (`F-11`), read-only `diagnostics` on `/operator/v1/defense/decisions` (preserving ABBX CLI `v0.8.0` compatibility), versioned 54-case `v171_onboarding_eval_v1` (`0/18` mapped/onboarded FP, `6/6` non-onboarded fail-closed, `6/24 = 25.0%` overall simulated blocking, `0/30` risk FN) alongside untouched 48-case v1.7.0 held-out reconciliation (`F-13`), extended `ShadowEvaluationHarness` unique/repeated & mapped/unmapped soak reporting, and switched CLI macOS CI from capacity-starved `macos-latest` arm64 to standard free hosted `macos-15-intel`.

## [1.7.0-dev / v2.0.0-rc1-candidate] — 2026-12-22 (`feature/v1.7.0-final-security-validation` — Final Security Validation, Operational Assurance & Unified `v2.0.0-rc1` Evaluation Candidate)

### Security & Reliability Remediations
- **Unified Multi-Signal Production Enforcement Separation (`packages/runtime_security.py`, `packages/runtime_defense/{production_hardening_v160,coordinator,verified_orchestrator}.py`, `services/mcp-security-gateway`):** Unified production detection across `APP_ENV`, `ABB_DEPLOYMENT_PROFILE`, and `ABB_PRODUCTION_LOCK_SEAL`; aligned `ABB_RUNTIME_DEFENSE_DEFAULT_MODE` + `ABB_CONTAINMENT_DEFAULT_MODE` and `ABB_ENABLE_TEST_DEFENSE_ADMIN` + `ABB_ENABLE_ISOLATED_TEST_ADMIN` startup guards; blocked all swarm containment execution (`automatic_machine_speed` true and false) in production profiles.
- **Tenant Topology Isolation Guard & Legacy Neo4j Boundary Enforcement (`packages/runtime_defense/final_validation_v170.py`, `apps/api/app/{operator_api,defense_api}.py`):** Explicitly rejects unsupported shared-database multi-tenant configurations (`ABB_DEPLOYMENT_TOPOLOGY=shared_multi_tenant` -> HTTP 503) and cross-tenant query parameters (`HTTP 403 cross_tenant_access_denied`), requiring isolated per-tenant deployments due to legacy single-tenant Neo4j `:Entity` uniqueness constraints.
- **Eliminated Duplicate Operator Route & Connected Live Swarm/Ops State (`apps/api/app/defense_api.py`):** Merged duplicate `/operator/v1/defense/identity-providers` definitions into a single backward-compatible endpoint and wired all 11 `/operator/v1/defense/swarm/*` and `/operator/v1/defense/ops/{evidence-integrity,backup-verification}` routes to `RuntimeSwarmDefenseRegistry`.
- **Maintained OpenSSL RS256 Verification, Duplicate-Key JWKS Fix & Browser CSRF Guard (`packages/cloudflare_access.py`, `packages/runtime_defense/final_validation_v170.py`):** Preferred `cryptography` (OpenSSL RSA PKCS#1 v1.5 SHA-256) for RS256 JWK verification, fixed `CloudflareAccessError.message` handling on duplicate JWKS JSON keys, and added `BrowserApprovalCsrfGuard` (`Sec-Fetch-Site`, `Origin`, ambient `Cookie` rejection) on `/admin/defense/v1/*`.
- **Degraded `OBSERVE` Noninterference & Strict MCP Protocol Validation (`services/mcp-security-gateway`):** Guaranteed `OBSERVE` mode never blocks downstream tool calls when telemetry/DB is degraded, and added malformed/strict `protocolVersion` JSON-RPC `-32602` validation.

### Operational Assurance & Supply Chain
- **Actual Database DR & Failover CI (`scripts/verify_ci_actual_db_backup_restore_and_failover.py`):** Added disposable Linux Docker verification using real PostgreSQL 16 `pg_dump -Fc` / `pg_restore` and Neo4j 5 `neo4j-admin database dump` / `load` into fresh containers across 8 entity categories, historical `v1.0.0` migration upgrade validation, and multi-replica PostgreSQL restart reconnection/reconciliation.
- **Full Supply Chain, Per-Component CycloneDX 1.5 SBOMs & Trivy Container OS Scans (`scripts/generate_v170_sbom_and_supply_chain.py`):** Added pinned `pip-audit==2.7.3`, `npm audit`, and `aquasecurity/trivy:0.58.2` container image OS CVE & CycloneDX SBOM generation, plus upgraded **ABBX CLI `v0.8.0`** and **Python/TypeScript SDKs `v0.5.0`** (local candidate artifacts only; not published to PyPI/npm or merged to `main`).

## [1.6.0-dev] — 2026-12-22 (`feature/v1.6.0-production-hardening` — Atomic 2-Phase PostgreSQL Batching, Durable Replay/Swarm State, Outbox DLQ & Signed Checkpoints)

### Added
- Added 2-phase atomic pre-dispatch/post-dispatch PostgreSQL 16 journal & lease batching (`journal.py`, `gateway.py`), `008_production_hardening_v160.sql`, `DurableReplayProtector`, `DurableSwarmContainmentStore`, `HardenedTransactionalOutboxWorker`, `SignedEvidenceCheckpointLedger`, `TenantResourceQuotaBackpressure`, 64 integrated security tests, Operator API operational endpoints, ABBX CLI `v0.7.0`, and SDKs `v0.4.0`.

## [1.5.0-dev] — 2026-12-22 (`feature/v1.5.0-machine-speed-swarm-containment` — Temporal Authority Intelligence, Verified 13-State Swarm Containment & 60-Minute Shadow Soak)

### Added
- Added `swarm_contracts.py`, `authority_intelligence.py`, `swarm_containment_engine.py`, `verified_orchestrator.py`, `007_swarm_containment_v150.sql`, 14-agent 2-tenant defensive lab, 52 adversarial scenarios, 60-minute CI shadow soak (`6,480` actions), ABBX CLI `v0.6.0`, and SDKs `v0.3.0`.

## [1.4.0-dev] — 2026-12-22 (`feature/v1.4.0-distributed-runtime-defense` — Enterprise Identity Adapters, Disposable Container & Network Isolation, Multi-Tenant RBAC & Distributed Defense)

### Added
- **Enterprise Identity Adapter Contract & Optional Mock-Validated Providers (`packages/runtime_defense/identity_adapters.py`):** Added provider-independent `EnterpriseIdentityAdapter` (`REQUESTED`, `ACCEPTED_BY_PROVIDER`, `PROPAGATION_PENDING`, `CONFIRMED`, `FAILED`, `UNSUPPORTED`, `OUTCOME_UNKNOWN`), `MicrosoftEntraIdAdapter`, `OktaIdentityAdapter`, `CloudflareAccessIdentityAdapter`, and durable `IdentitySecurityControlPlane`. Live external IdP integrations remain externally unvalidated.
- **Disposable Container Isolation, Default-Deny Network Egress & Gateway Bypass Prevention (`packages/runtime_defense/isolation_network.py` & `scripts/verify_ci_container_network_isolation.py`):** Added ownership-labeled (`abbx.managed=true`) container pause/resume/admission controls, isolated `--internal` test-network egress quarantine/recovery, and HMAC-SHA256 `GatewayBoundaryAuthenticator`.
- **Multi-Tenant RBAC, Distributed Cache Invalidation, Shared Rate Limiting & Distributed Containment (`006_distributed_enterprise_v140.sql`, `multitenant_distributed.py`, `distributed_containment.py`):** Added non-destructive tenant evolution, 7 least-privilege roles with HMAC tenant-bound cursors, PostgreSQL durable generation cache invalidation + `NOTIFY` + dropped-notification recovery, shared PostgreSQL atomic rate limiting, multi-gateway containment coordination, advisory deterministic swarm planning, and emergency rollback to `OBSERVE`.
- **High-Concurrency Pool Optimization & 32-Scenario Adversarial Suite (`pool.py`, `benchmark_v140_vs_v130.py`, `tests/adversarial/test_v140_adversarial_regression.py`):** Added idle-threshold-aware `psycopg_pool` checkout checks preserving full ACID `SELECT ... FOR UPDATE` durability, plus 32 adversarial scenarios and 14 failure-injection checks.
- **Operator API (45 endpoints), ABBX CLI v0.5.0 (46 commands), SDKs v0.2.0 (`v1.4` contracts) & 12 Architecture Mermaid Diagrams (`docs/architecture/DISTRIBUTED_RUNTIME_DEFENSE_V140.md`).** Production autonomous enforcement remains strictly locked off (`OBSERVE` default).

## [1.3.0-dev] — 2026-12-22 (`feature/v1.3.0-generic-runtime-defense` — Generic MCP Security Gateway, Python & TypeScript SDKs, `psycopg_pool`, Crash-Consistent Journal & Cooperative Adapters)

### Added
- **PostgreSQL Connection Pooling & Transaction Optimization (`005_runtime_defense_v130.sql` & `packages/runtime_defense/pool.py`):**
  - Added bounded `psycopg_pool.ConnectionPool` management (`DefenseConnectionPool` with acquisition timeouts, health checks, rollback-on-error, graceful restart, and utilization metrics), `InvalidationCoherentCache`, and single-roundtrip replay/lease checks in `PostgresRuntimeDefenseStore`.
- **Crash-Consistent 9-State Execution Journal & Transactional Outbox (`packages/runtime_defense/journal.py`):**
  - Added durable tracking across `RECEIVED`, `AUTHORIZED`, `AWAITING_APPROVAL`, `EXECUTION_RESERVED`, `EXECUTION_STARTED`, `EXECUTION_CONFIRMED`, `EXECUTION_FAILED`, `OUTCOME_UNKNOWN`, and `DENIED`, propagating `downstream_idempotency_key` and guaranteeing zero automatic retries on ambiguous interrupted destructive operations (`OUTCOME_UNKNOWN`).
- **Generic MCP Security Gateway & Tool Schema/Policy Binding (`services/mcp-security-gateway` & `packages/runtime_defense/tool_registry.py`):**
  - Added cooperative MCP Policy Enforcement Point supporting standard MCP JSON-RPC `2.0` (`2025-03-26` and `2024-11-05`) over both `stdio` and `Streamable HTTP` (`application/json` & `text/event-stream` SSE), canonical JSON Schema SHA-256 drift detection (`TOOL_SCHEMA_FINGERPRINT_DRIFT`), untrusted tool metadata sanitization, and `OBSERVE` default mode with locked production enforcement.
- **Python & TypeScript Runtime Defense SDKs & Shared `v1.3` Contracts (`sdks/python`, `sdks/typescript`, `contracts/runtime-defense/v1.3`):**
  - Added `abbx-runtime-defense` `v0.1.0` (sync & async Python 3.11+ clients and MCP tool adapter) and `@abbxai/runtime-defense` `v0.1.0` (zero-runtime-dependency Node.js/TypeScript client with `AbortSignal` timeouts and MCP tool wrapper) verified for byte-identical canonical JSON and SHA-256 fingerprint parity across all 9 versioned contracts (`not` published to PyPI or npm).
- **Trusted Agent Identity, OIDC/JWKS Human Approval Auth & Isolated Approval Console (`packages/runtime_defense/identity_oidc.py` & `apps/dashboard`):**
  - Added RS256 signed runtime identity verification, OIDC/JWKS RS256 human approver validation (`abbx:human_approver`, key rotation, anti-self-approval, single-use `jti` replay ledger, `action_fingerprint_sha256` binding), and the `HttpOnly; SameSite=Strict` CSRF-protected Synthetic Approval Console (hard-disabled in `APP_ENV=production`).
- **Multi-Agent Containment Scopes/Expiry, Synthetic Identity Revocation & Cooperative Runtime Isolation (`packages/runtime_defense/containment_adapters.py`):**
  - Added scoped containment directives with TTL auto-expiry and rollback, `MockSyntheticIdentityProviderAdapter`, and `SyntheticWorkerRuntimeIsolationAdapter` (explicitly distinguished from OS/network isolation), plus the checkpointed `ShadowEvaluationHarness`, 18-vector independent adversarial suite, 35-endpoint Operator API, ABBX CLI `v0.4.0` (`38` read-only commands), developer integration guide, and 10 native GitHub Mermaid diagrams.

## [1.2.0-dev] — 2026-12-22 (`feature/v1.2.0-runtime-defense` — Persistent Shadow Telemetry & Controlled Synthetic Active Enforcement)

### Added
- **Persistent PostgreSQL Runtime Defense Storage (`004_runtime_defense.sql` & `packages/runtime_defense/storage.py`):**
  - Added non-destructive idempotent PostgreSQL 16 schema covering 13 tables (`abb_defense_policies`, `abb_defense_policy_versions`, `abb_defense_policy_activations`, `abb_defense_policy_rollbacks`, `abb_authority_grants`, `abb_authority_revocations`, `abb_defense_decisions`, `abb_defense_idempotency_ledger`, `abb_defense_approval_requests`, `abb_defense_approval_decisions`, `abb_defense_execution_leases`, `abb_defense_containment_actions`, and `abb_defense_evidence_references`) with `PostgresRuntimeDefenseStore` (`SELECT ... FOR UPDATE`), `SqliteDurableRuntimeDefenseStore`, and `InMemoryRuntimeDefenseStore`.
- **Trusted Identity, Transitive Capability Attenuation & Policy Lifecycle (`packages/runtime_defense/{authority,coordinator}.py`):**
  - Added independent server-side caller resolution, trusted issuer verification, run/session/agent bindings, delegation depth limits, transitive capability attenuation (`CAPABILITY_AMPLIFICATION_DENIED`), SHA-256 policy lifecycle (`DRAFT` -> `VALIDATED` -> `ACTIVE` / `DISABLED` + `ROLLBACK`), durable action deduplication, single-use TOCTOU execution leases, and human approval workflow (`PENDING`, `APPROVED`, `REJECTED`, `EXPIRED`, `CANCELLED`, `CONSUMED` with self-approval & non-overridable guards).
- **Cooperative Synthetic Accounting MCP Pre-Execution Gateway (`services/accounting-mcp/app/defense_gateway.py`):**
  - Integrated `SHADOW` counterfactual evaluation (`simulated_only=true`, `enforced=false`) and test-only synthetic `APPROVAL` / `ENFORCE` interception (`ABB_ENABLE_SYNTHETIC_ACTIVE_ENFORCEMENT=true`). `OBSERVE` remains the default, and `APP_ENV=production` unconditionally rejects active enforcement startup (`ProductionEnforcementBlockedError`).
- **Cooperative Synthetic Containment & Swarm Defense Correlation:**
  - Added synthetic agent capability restrictions, grant suspension/revocation, delegation freezes, authorized resumption, and Phase 3 swarm correlation preserving `VERIFIED`, `PARTIAL`, `DERIVED`, and `PROVISIONAL_UNVERIFIED` distinctions without standalone uncertain `BLOCK` triggers.
- **Runtime Defense Operator API (`/operator/v1/defense/*`, `/approvals*`, `/containment*`), ABBX CLI `v0.3.0` (`30` commands), & Runtime Defense Dashboard:**
  - Added 11 read-only `/operator/v1` endpoints, 10 new read-only CLI commands (`abbx defense status/policies/decisions/inspect/watch/metrics`, `abbx approvals list/inspect`, `abbx containment list/inspect`), forensic export correlation (`runtime-defense.json`, `defense-decisions.jsonl`), and the dedicated `"Runtime Defense"` Next.js dashboard workspace with strictly separated shadow vs. synthetic enforcement metrics.
- **Expanded 1,200-Case Workload, 20-Scenario Prevention Acceptance, 15-Condition Failure Recovery & 8 Native Mermaid Diagrams:**
  - Added `tests/test_v120_synthetic_prevention_acceptance.py`, `tests/test_v120_expanded_workload.py`, `tests/test_v120_failure_and_recovery.py`, `tests/test_v120_postgres_persistence.py`, `scripts/benchmark_v120_runtime_defense.py`, and `docs/architecture/RUNTIME_DEFENSE_V120_ARCHITECTURE_AND_OPERATIONS.md`.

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
