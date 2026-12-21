# Agent Black Box (ABBX AI)

**Open-source AI agent security forensics, causal observability, MCP tool action monitoring, and multi-agent incident investigation.**

Licensed under the [Apache License 2.0](LICENSE) · Official Website: [https://abbxai.com](https://abbxai.com) · Releases: [`v1.0.0`](https://github.com/moinsk91/agent-black-box/releases/tag/v1.0.0)

Agent Black Box records structured security telemetry across multi-agent delegations, Model Context Protocol (MCP) tool calls, external untrusted inputs, and backend state changes—then projects them into a **Neo4j causal & authority graph**, runs deterministic **security detections**, correlates **incidents**, and renders an interactive **Next.js investigation console**.

> **Important Release Disclosures (`v1.0.0` Stable Open-Source Release):**
> - **Stable Open-Source Release vs. Production-Readiness:** `v1.0.0` is a stable, reproducible open-source software release for self-hosted evaluation, research, and local/controlled deployments. It does **not** carry enterprise certifications or production-readiness guarantees for multi-tenant or internet-exposed environments without additional operational hardening (see [SECURITY.md](SECURITY.md)).
> - **Observation-Only Default:** Default mode is strictly **observation-only** (`ABB_CONTAINMENT_DEFAULT_MODE=observe`, `MCP_CONTAINMENT_MODE=disabled`). Agent Black Box does **not** guarantee threat prevention, real-time blocking, or autonomous containment.
> - **Synthetic Demonstrations:** All bundled walkthroughs, screenshots, and acceptance demos (`Invoice 7281` and `run_swarm_demo_001`) use **synthetic demonstration data**, not real customer incidents.

---

## Visual Walkthrough (Synthetic Demonstration)

The media below comes from a real Agent Black Box V1 dashboard screenshot showing **synthetic demonstration data** (`docs/media/`). The detail views are crops of that same synthetic investigation screen.

![Agent Black Box (ABBX AI) synthetic investigation overview](docs/media/abb-overview-synthetic.jpg)

| Causal graph detail | Incident investigation detail |
| --- | --- |
| ![Causal graph detail crop](docs/media/abb-causal-graph-crop.jpg) | ![Incident detail crop](docs/media/abb-incident-detail-crop.jpg) |

![Authority mismatch detail crop](docs/media/abb-authority-mismatch-crop.jpg)

- **[Watch the 28-second screenshot tour](docs/media/abb-v1-screenshot-tour.mp4)** *(silent screenshot-based orientation, not a live customer recording)* · See [docs/OVERVIEW.md](docs/OVERVIEW.md) and [docs/EVALUATION.md](docs/EVALUATION.md).

---

## Architecture Overview

```text
Agent / MCP / OTel Telemetry Producers
                │
                ▼
         Collector (:8400)         [SQLite durable spool, pre-spool sanitizer]
                │
                ▼
        Normalizer (:8500)         [Canonical SecurityEvent v0.1]
     ┌──────────┼──────────┬───────────────┐
     ▼          ▼          ▼               ▼
 API (:8000)  Graph      Detection      Incident
     │        Builder    Engine (:8700) Engine (:8800)
     ▼        (:8600)         │               │
 PostgreSQL     │             └───────┬───────┘
                ▼                     │
              Neo4j                   │
                │                     │
         Swarm Engine (:8900)         │
                │                     │
                └──────────┬──────────┘
                           ▼
               Investigation Dashboard (:3000)
```

For full component details, canonical event schemas, evidence integrity tiers, and security boundaries, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Verification Summary (CI vs. Local Validation)

Agent Black Box distinguishes independently executed GitHub Actions CI checks from historical local staged test runs:

| Verification Layer | Scope | Recorded Result |
| :--- | :--- | :--- |
| **GitHub Actions CI (`Clean-host validation`)** | Fresh-host Docker Compose build & startup (`docker compose up --build`), live synthetic `Invoice 7281` acceptance (`14/14`), service unit test suites (`196` tests), dashboard fixture (`8/8`), Next.js production build, and Gitleaks scans (config + default rules) | **PASS** (independently executed on clean `ubuntu-latest` runners) |
| **Historical Local Staged Validation (`v1.0.0-rc1`)** | Extended local Python test suites (`325` tests across core security, auth, Cloudflare Access JWT verifier, SQLite backup, preflight/secrets, swarm demo, dashboard structure, and all 10 service/app suites) | **325 PASS** (local staged validation prior to `v1.0.0-rc1`) |

---

## Implemented Capabilities vs. Future Roadmap

### Implemented Today (`v1.0.0`)
- **Canonical Security Telemetry (`packages/schemas`, `packages/source_events`):** Durable SQLite-spooled collector (`:8400`) and normalizer (`:8500`) producing canonical `SecurityEvent` records stored in PostgreSQL (`:8000`).
- **OpenTelemetry / OpenInference Adapter (Opt-In):** Pre-spool attribute sanitizer (`packages/source_events/otel_sanitizer.py`) and reusable `packages.agent_telemetry` helper (`AgentRunTracer`) that reject raw prompt/secret smuggling while mapping spans to canonical events (`ABB_COLLECTOR_ENABLE_OTEL_INGEST=true`, `ABB_NORMALIZER_ENABLE_OTEL_INGEST=true`).
- **Causal & Authority Graph Projection (`services/graph-builder`, Neo4j):** Deterministic projection of `Task`, `Input`, `Agent`, `Tool`, `Identity`, `AuthorityGrant`, `Capability`, `ResourceScope`, and `Resource` nodes and edges.
- **Deterministic Detection Rules (`services/detection-engine`):** `ABB-001` (untrusted external input influence), `ABB-002` (multi-hop delegation chain), `ABB-003` (authority/capability mismatch), and `ABB-004` (destructive action on sensitive resource), clearly distinguishing `VERIFIED` corroborated findings from `PROVISIONAL_UNVERIFIED` telemetry-only findings.
- **Incident Correlation & Facts-Only Explanation (`services/incident-engine`):** Correlates detections into structured incidents with risk score, authority mismatch rating, evidence integrity verdict (`VERIFIED` / `PARTIAL` / `UNVERIFIED`), and deterministic facts-only explanations.
- **Swarm Risk Assessment (`services/swarm-engine`):** Graph-based multi-agent delegation and authority-path risk analysis.
- **Investigation Console (`apps/dashboard`):** Dark-mode Next.js 16 + React Flow (`@xyflow/react`) console with layered causal graph layout, authority graph view, timeline-to-graph highlighting, run discovery, and honest evidence-provenance badges.
- **Synthetic Reference Demos:**
  1. **Invoice 7281 MCP Demo** (`apps/demo-finance`, `services/accounting-mcp`, `services/accounting-backend`, `scripts/day14_demo.py`) — end-to-end corroborated destructive delete with hash-chained backend audit (`14/14` acceptance checks).
  2. **Multi-Agent Swarm OTel Demo** (`examples/swarm_demo/`, `docs/demo/swarm-demo/`) — 18-event, 5-detection (`PROVISIONAL_UNVERIFIED`), 1-incident (`CRITICAL` / `PARTIAL`), 15-node / 21-edge causal graph scenario (`run_swarm_demo_001`).
- **Security Hardening Primitives:** Per-service `X-AgentBB-Service-Token` middleware, collector `X-AgentBB-Collector-Token`, fail-closed Nginx ingress overlay (`docker-compose.production.yml`), optional Cloudflare Access RS256 JWT verifier (`packages/cloudflare_access.py`), Gitleaks guardrail (`.gitleaks.toml`), and PostgreSQL/SQLite backup utilities.

### Future Roadmap (Not Yet Implemented)
- Built-in multi-tenant RBAC, tenant-scoped query isolation, and native browser SSO/OIDC login UI.
- Optional opt-in runtime guardrails and human-in-the-loop approval policies (current release is **observation-only by default**).
- Distributed message broker ingestion (Kafka/NATS) and horizontal multi-node clustering.
- Native Cloud KMS / external secrets-manager integrations.

---

## Version Compatibility

| Component | Supported / Validated Version |
| :--- | :--- |
| **Docker Engine & Compose** | Docker Engine 24+ with Docker Compose v2 |
| **Python Runtime** | Python 3.12+ (container base: `python:3.12-alpine`) |
| **Node.js / Dashboard** | Node.js 22+ (`next@16.3.8`, `react@19.2.0`, `@xyflow/react@12.3.6`) |
| **PostgreSQL** | PostgreSQL 16 (`postgres:16-alpine`) |
| **Neo4j** | Neo4j 5 Community Edition (pinned digest in `docker-compose.yml`) |
| **Observability (Optional)** | Prometheus, Alertmanager `v0.28.1`, Grafana `11.6.0` |

---

## Quick Start (Local-Only)

All services in `docker-compose.yml` bind exclusively to `127.0.0.1`.

```bash
# 1. Create your local .env from the safe placeholder template
cp .env.example .env

# 2. Start the stack
docker compose up --build -d

# 3. Open the Investigation Dashboard
#    http://127.0.0.1:3000
```

### Run the Synthetic Demos

1. **Controlled Invoice 7281 Demo (14-point acceptance):**
   ```bash
   python3 scripts/day14_demo.py
   ```
2. **Multi-Agent Swarm OTel Demo (`run_swarm_demo_001`):**
   Enable `ABB_COLLECTOR_ENABLE_OTEL_INGEST=true` and `ABB_NORMALIZER_ENABLE_OTEL_INGEST=true` in `.env`, restart `collector` and `normalizer`, and follow [docs/demo/swarm-demo/README.md](docs/demo/swarm-demo/README.md) or run `python3 examples/instrumented_otel_agent_mcp.py`.

See [docs/INSTALLATION_AND_TROUBLESHOOTING.md](docs/INSTALLATION_AND_TROUBLESHOOTING.md) for detailed setup, core-only startup, backups, and troubleshooting.

---

## ABBX CLI (`abbx-cli` v0.1.0 — Cross-Platform Terminal Client)

`apps/cli` provides **`abbx`**, a lightweight, **read-only** Python 3.11+ terminal client for investigating runs, detections, incidents, causal graphs, and derived swarm signals, and exporting SHA-256 forensic evidence bundles.

> **CLI vs. Backend & Compatibility Notes:**
> - Installing `abbx-cli` installs **only** the terminal client (not the Docker backend stack).
> - By default, `abbx` connects to a **local self-hosted** gateway (`http://127.0.0.1:3000`). Remote gateways require `https://` with TLS verification and operator credentials (`ABBX_BEARER_TOKEN` or `ABBX_CF_ACCESS_JWT`); invite-only ABBX AI hosted beta access remains separate from open-source availability.
> - **Tested in CI:** Ubuntu LTS, Windows PowerShell, and macOS (`Python 3.11–3.13`). **Target pure-Python (`pipx` / `venv`) compatible:** Debian, Kali Linux, Arch Linux, and Windows WSL2 (`x86_64` & `ARM64`; dedicated distro CI planned). Never use `sudo pip`.

```bash
# Install in an isolated user environment (no root / no sudo pip)
pipx install ./apps/cli
# Or inside a virtual environment:
# python3 -m venv .venv-abbx && source .venv-abbx/bin/activate && pip install ./apps/cli

abbx init
abbx status
abbx runs list
abbx incidents list
abbx investigate <INCIDENT_ID>
abbx trace <RUN_ID>
abbx swarm inspect <RUN_ID>
abbx export incident <INCIDENT_ID> --output-dir ./abbx-exports
```

Full CLI documentation:
- [CLI Installation & Linux Distro Examples](docs/cli/INSTALLATION.md)
- [Quickstart & Synthetic Investigation Walkthrough](docs/cli/QUICKSTART_AND_WALKTHROUGH.md)
- [Command Reference, API Mapping & Exit Codes](docs/cli/COMMAND_REFERENCE.md)
- [Configuration & Authentication Guide](docs/cli/CONFIGURATION_AND_AUTH.md)
- [CLI Security Model & Troubleshooting](docs/cli/SECURITY_AND_TROUBLESHOOTING.md)

---

## Security, Contributing & License

- **Observation-Only Default:** Automatic blocking is disabled by default (`ABB_CONTAINMENT_DEFAULT_MODE=observe`, `MCP_CONTAINMENT_MODE=disabled`).
- **Local-Only Bindings:** Never expose port `3000` directly to the internet; `apps/dashboard` does not include built-in user authentication.
- **Vulnerability Reporting:** See [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **License & Third-Party Notices:** [LICENSE](LICENSE) (Apache License 2.0) and [NOTICE](NOTICE).
