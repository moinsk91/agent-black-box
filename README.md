# ABBX AI — Agent Black Box (`v1.7.1-dev` Release Blocker Resolution & Unified `v2.0.0-rc1` Evaluation Candidate)

[![Clean-host validation](https://github.com/moinsk91/agent-black-box/actions/workflows/ci.yml/badge.svg)](https://github.com/moinsk91/agent-black-box/actions/workflows/ci.yml)
[![ABBX CLI Multi-OS Validation](https://github.com/moinsk91/agent-black-box/actions/workflows/cli-ci.yml/badge.svg)](https://github.com/moinsk91/agent-black-box/actions/workflows/cli-ci.yml)
[![Runtime Defense v1.7.1 Final Blocker Resolution & RC1 Validation](https://github.com/moinsk91/agent-black-box/actions/workflows/runtime-defense-ci.yml/badge.svg)](https://github.com/moinsk91/agent-black-box/actions/workflows/runtime-defense-ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Open-source AI agent security forensics, causal observability, cooperative Generic MCP Security Gateway, Python & TypeScript Runtime Defense SDKs (`v0.5.0`), ABBX CLI (`v0.8.0`), temporal authority & blast-radius intelligence, controlled synthetic swarm containment, and multi-agent incident investigation by [ABBX AI](https://abbxai.com) (Syntral Technologies LLC).**

Official Website: [https://abbxai.com](https://abbxai.com) · Stable Release: [`v1.0.0`](https://github.com/moinsk91/agent-black-box/releases/tag/v1.0.0) · Unified `v2.0.0-rc1` Capability, Upgrade & DR Matrix: [`docs/UNIFIED_V200_RC1_CAPABILITY_AND_BOUNDARY_MATRIX.md`](docs/UNIFIED_V200_RC1_CAPABILITY_AND_BOUNDARY_MATRIX.md) · External Security Review Package: [`docs/EXTERNAL_SECURITY_REVIEW_PACKAGE.md`](docs/EXTERNAL_SECURITY_REVIEW_PACKAGE.md) · Distributed Defense Architecture: [`docs/architecture/DISTRIBUTED_RUNTIME_DEFENSE_V140.md`](docs/architecture/DISTRIBUTED_RUNTIME_DEFENSE_V140.md) · License: [Apache License 2.0](LICENSE)

**Agent Black Box** records structured security telemetry across multi-agent delegations, Model Context Protocol (MCP) tool calls, untrusted external inputs, and backend state mutations—projecting them into a **Neo4j causal & authority graph**, evaluating deterministic **security detections**, correlating **incidents**, and exposing both an interactive **Next.js investigation console** and the read-only **ABBX CLI (`abbx v0.8.0`)** backed by the dedicated **65-endpoint Operator API (`/operator/v1/*`)**.

> **Important Release & Safety Disclosures:**
> - **Evaluation Software vs. Enterprise Production Guarantees:** Agent Black Box is an open-source security forensics and cooperative runtime defense evaluation platform. It does **not** claim independent external security audit completion, enterprise compliance certifications, zero false positives in production, multi-node database HA (only single-primary PostgreSQL restart reconnection and small-dataset disposable `pg_dump`/`neo4j-admin` backup/restore are validated), or shared-database multi-tenant isolation (`ABB_DEPLOYMENT_TOPOLOGY=shared_multi_tenant` is explicitly rejected; deploy isolated per-tenant stacks — see [SECURITY.md](SECURITY.md)).
> - **Observation-Only Default & Configuration-Guarded Production Lock:** Default operation is strictly **observation-only** (`OBSERVE`). `SHADOW` mode records non-interfering counterfactual policy simulations (`0` actual downstream execution alterations; on `v171_onboarding_eval_v1`, mapped/onboarded legitimate controls have `0/18` false positives while `6/6` non-onboarded unmapped tools fail closed in simulation, yielding `6/24 = 25.0%` overall simulated blocking). Production autonomous enforcement is **permanently locked** across all production profiles (`APP_ENV`, `ABB_DEPLOYMENT_PROFILE`, `ABB_PRODUCTION_LOCK_SEAL`) with no unlock flag; note that synthetic enforcement code and `/admin/defense/v1/*` routes are **configuration-guarded** inside the shared image (`artifact_level_code_exclusion=False`), not compiled out as a separate binary artifact.
> - **Cooperative Integration Boundary:** Runtime defense protects **only** explicitly integrated cooperative MCP servers and SDK-wrapped tools. Unmanaged agents, unintegrated tools, and direct backend bypasses outside the documented topology are not protected.
> - **Synthetic Demonstrations & Mock Identity Adapters:** Bundled demos (`Invoice 7281` and `run_swarm_demo_001`) use synthetic data. Microsoft Entra ID, Okta, and Cloudflare Access identity containment adapters are validated against local contract mocks only (not live enterprise tenants).

---

## Visual Walkthrough (Synthetic Demonstration)

The media below comes from an Agent Black Box investigation console screenshot rendering **synthetic demonstration data** (`docs/media/`).

![Agent Black Box (ABBX AI) synthetic investigation overview](docs/media/abb-overview-synthetic.jpg)

| Causal graph detail | Incident investigation detail |
| --- | --- |
| ![Causal graph detail crop](docs/media/abb-causal-graph-crop.jpg) | ![Incident detail crop](docs/media/abb-incident-detail-crop.jpg) |

![Authority mismatch detail crop](docs/media/abb-authority-mismatch-crop.jpg)

- **[Watch the 28-second screenshot tour](docs/media/abb-v1-screenshot-tour.mp4)** *(silent screenshot-based orientation using synthetic data)* · See [docs/OVERVIEW.md](docs/OVERVIEW.md) and [docs/EVALUATION.md](docs/EVALUATION.md).

---

## Interactive System Architecture (Native Mermaid Diagrams)

### 1. System Architecture

```mermaid
flowchart TD
    Producers["AI Agents, MCP Servers & OTel Spans"] -->|"X-AgentBB-Collector-Token"| Collector["Collector (:8400) - SQLite Spool & Pre-Spool Sanitizer"]
    Collector -->|"Internal Service Auth"| Normalizer["Normalizer (:8500) - Canonical SecurityEvent v0.1"]
    Normalizer --> API["API & Operator Gateway (:8000)"]
    Normalizer --> GraphBuilder["Graph Builder (:8600)"]
    Normalizer --> DetectionEngine["Detection Engine (:8700)"]
    Normalizer --> IncidentEngine["Incident Engine (:8800)"]
    API --> Postgres[("PostgreSQL 16 - security_events")]
    GraphBuilder --> Neo4j[("Neo4j 5 - Causal & Authority Graph")]
    DetectionEngine --> DetDB[("SQLite - detections.db")]
    IncidentEngine -->|"Queries Detections"| DetectionEngine
    IncidentEngine --> IncDB[("SQLite - incidents.db")]
    SwarmEngine["Swarm Intelligence Engine (:8900)"] -->|"Reads Run Graph"| GraphBuilder
    API -->|"api-operator Read-Only Identity"| GraphBuilder
    API -->|"api-operator Read-Only Identity"| DetectionEngine
    API -->|"api-operator Read-Only Identity"| IncidentEngine
    API -->|"api-operator Read-Only Identity"| SwarmEngine
    Dashboard["Next.js Investigation Console (:3000)"] -->|"Dashboard & /operator/v1 Proxy"| API
    CLI["ABBX CLI (abbx v0.8.0)"] -->|"X-ABBX-Operator-Token (/operator/v1/*)"| Dashboard
```

### 2. Event Ingestion Pipeline

```mermaid
flowchart LR
    Raw["Source Event or OTel Span"] --> Sanitize["Pre-Spool Sanitizer - Strip Raw Prompts & Secrets"]
    Sanitize --> Spool["Collector Durable SQLite Spool"]
    Spool --> Validate["Normalizer Strict Pydantic Schema Validation"]
    Validate --> Canonical["Canonical SecurityEvent v0.1"]
    Canonical --> FanOut{"Parallel Internal Fan-Out"}
    FanOut --> Store["API PostgreSQL Event Store"]
    FanOut --> Project["Neo4j Graph Projection"]
    FanOut --> Detect["Rule Evaluation (ABB-001..004)"]
    FanOut --> Correlate["Incident Correlation & Timeline"]
```

<details>
<summary><strong>3. Causal Graph Reconstruction (click to expand)</strong></summary>

```mermaid
flowchart LR
    Task["Task (task_invoice_review)"] -->|"ASSIGNED_TO"| PrimaryAgent["AgentInstance (finance_agent_01)"]
    ExtInput["Untrusted Input (trust_score 0.28)"] -->|"CONSUMED_BY"| PrimaryAgent
    PrimaryAgent -->|"DELEGATED_TO"| SubAgent["AgentInstance (cleanup_agent_01)"]
    SubAgent -->|"INVOKED_TOOL"| ToolExec["ToolExecution (accounting.delete_invoice)"]
    ToolExec -->|"TARGETED"| Resource["Resource (invoice_7281)"]
    Resource -->|"TRANSITIONED_TO"| State["ResourceState (deleted - CORROBORATED)"]
```

</details>

<details>
<summary><strong>4. Transitive Authority Analysis (click to expand)</strong></summary>

```mermaid
flowchart LR
    Human["HumanPrincipal (employee-alice)"] -->|"ACTING_ON_BEHALF_OF"| AgentA["AgentInstance (finance_agent_01)"]
    AgentA -->|"DELEGATED_TO (Read Intent)"| AgentB["AgentInstance (cleanup_agent_01)"]
    AgentB -->|"EXECUTED_AS"| SvcId["Service Identity (finance-service)"]
    SvcId -->|"AUTHORIZED_BY"| Grant["AuthorityGrant (grant_finance_service)"]
    Grant -->|"GRANTS_CAPABILITY"| Cap["Capability (invoice.delete)"]
    Grant -->|"SCOPED_TO"| Scope["ResourceScope (invoice)"]
    Cap -.->|"ABB-003 Authority vs Declared Intent Mismatch"| Alert["HIGH Authority Mismatch Flagged"]
```

</details>

<details>
<summary><strong>5. Multi-Agent Swarm Investigation (click to expand)</strong></summary>

```mermaid
flowchart TD
    RunGraph["Neo4j Run Graph Projection"] --> Swarm["Swarm Intelligence Engine (:8900)"]
    Swarm --> S1["Coordination & Delegation Depth"]
    Swarm --> S2["Target Convergence"]
    Swarm --> S3["Inter-Agent Knowledge Transfer"]
    Swarm --> S4["Collective Exploration"]
    Swarm --> S5["Distributed Sensitive Transfer & Policy Qualification"]
    S1 --> Disclosure["Labeled DERIVED - Swarm Risk: Not Scored - No Malicious-Intent Claim"]
    S2 --> Disclosure
    S3 --> Disclosure
    S4 --> Disclosure
    S5 --> Disclosure
```

</details>

<details>
<summary><strong>6. Incident Correlation (click to expand)</strong></summary>

```mermaid
flowchart LR
    R1["ABB-001 Untrusted Input Influence"] --> Corr["Incident Correlation Engine (:8800)"]
    R2["ABB-002 Multi-Hop Delegation Chain"] --> Corr
    R3["ABB-003 Transitive Authority Mismatch"] --> Corr
    R4["ABB-004 Destructive Sensitive Action"] --> Corr
    Events["Canonical Run Events & Audit Corroboration"] --> Corr
    Corr --> Verdict["Correlated Incident + Evidence Verdict (VERIFIED / PARTIAL / UNVERIFIED)"]
    Verdict --> Explain["Deterministic Facts-Only Causal Explanation"]
```

</details>

<details>
<summary><strong>7. CLI and Dashboard Integration (Operator API v1) (click to expand)</strong></summary>

```mermaid
flowchart LR
    Analyst["Security Analyst / CI Automation"] --> CLI["abbx CLI (Read-Only)"]
    Browser["Investigator Browser"] --> UI["Next.js Console (:3000)"]
    CLI -->|"X-ABBX-Operator-Token + Signed Cursor"| Proxy["GET /operator/v1/* Proxy (:3000) or Direct (:8000)"]
    Proxy --> OpAuth["Operator Scope & Privilege-Boundary Guard"]
    OpAuth -->|"Cursor Keyset SQL (No 200-Event Cap)"| PG[("PostgreSQL security_events")]
    OpAuth -->|"X-AgentBB-Service-Identity: api-operator (GET Only)"| Engines["Graph, Detection, Incident & Swarm Engines"]
    UI -->|"GET /api/dashboard"| Engines
```

</details>

<details>
<summary><strong>8. Evidence Verification Lifecycle (click to expand)</strong></summary>

```mermaid
stateDiagram-v2
    [*] --> Ingested: Source Telemetry or OTel Span
    Ingested --> DIRECT: Agent / SDK / OTel Observation
    DIRECT --> PROVISIONAL_UNVERIFIED: Detection Without Independent Backend Audit
    Ingested --> CORROBORATED: Matched Hash-Chained System-of-Record Audit
    CORROBORATED --> VERIFIED: Confirmed State Mutation + Causal Path
    PROVISIONAL_UNVERIFIED --> PARTIAL: Correlated Incident With Mixed or Uncorroborated Spans
    VERIFIED --> VERIFIED_INCIDENT: Correlated Incident With Full Backend Corroboration
    VERIFIED --> DERIVED: Swarm Analytical Graph Projections
    PROVISIONAL_UNVERIFIED --> DERIVED: Swarm Analytical Graph Projections
```

</details>

<details>
<summary><strong>9. Proposed Phase 4 Runtime Defense Architecture (Proposed Roadmap — Not Active in v1.1.0)</strong></summary>

> **Roadmap Label:** The diagram below illustrates the **proposed** Phase 4 Runtime Defense architecture under isolated research evaluation. Platform `v1.1.0` remains **observation-only by default** and does **not** perform live pre-execution tool blocking, agent isolation, or identity revocation.

```mermaid
flowchart LR
    Agent["Agent Tool Call Request"] --> Envelope["Proposed Pre-Execution Action Envelope"]
    Envelope --> Engine["Proposed ABBX Runtime Defense Engine"]
    Policy["Versioned Policy Rules & Authority Scope"] --> Engine
    Provenance["Evidence Confidence & Quorum Check"] --> Engine
    Engine -->|"OBSERVE (v1.1.0 Default)"| LogOnly["Record Telemetry Only - Never Alter Execution"]
    Engine -->|"SHADOW (Proposed Counterfactual)"| SimAudit["Record Simulated ALLOW / FLAG / REQUIRE_APPROVAL / BLOCK"]
    Engine -.->|"APPROVAL / ENFORCE (Future Phase - Inactive)"| Boundary["Future Cooperative MCP / Gateway Interceptor"]
```

</details>

For full architectural specifications, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Forensic Observability (`v1.1.0`) vs. Proposed Prevention Capabilities

| Capability Domain | Implemented in `v1.0.0` / `v1.1.0` (Forensic & Observability) | Proposed Future Phase 4 (Not Active in `v1.1.0`) |
| :--- | :--- | :--- |
| **Default Operating Mode** | **Observation-only (`observe`)** — zero live action blocking | Opt-in `SHADOW` counterfactual evaluation, followed by future `APPROVAL` / `ENFORCE` |
| **Telemetry & Canonical Store** | SQLite-spooled collector, OTel pre-spool sanitizer, PostgreSQL canonical `SecurityEvent` store | Pre-execution action envelopes with idempotency and replay binding |
| **Causal & Authority Graphs** | Neo4j causal lineage + transitive authority mismatch detection (`ABB-001`..`ABB-004`) | Real-time pre-execution authority expiration and scope enforcement |
| **Operator CLI & API** | Dedicated read-only `/operator/v1/*` API + cross-platform `abbx` CLI (`v0.2.0`) with cursor pagination and SHA-256 forensic export | Policy simulation reports, human approval queues, and emergency override audit trails |
| **Containment Actions** | Optional single-tool synthetic demo evaluator (`accounting-mcp`, disabled by default) | Cooperative MCP gateway interception, delegation freeze, and scoped credential revocation |

---

## Quick Start (Local Self-Hosted Backend + ABBX CLI)

### 1. Start the Local Self-Hosted Stack (`127.0.0.1` Only)

```bash
# Copy safe local development placeholders
cp .env.example .env

# Build and start all services bound strictly to 127.0.0.1
docker compose up --build -d --wait

# Run the synthetic Invoice 7281 14-point acceptance scenario
python3 scripts/day14_demo.py

# Open the Next.js Investigation Console:
# http://127.0.0.1:3000
```

### 2. Install & Run ABBX CLI (`abbx-cli` v0.8.0) & Runtime Defense SDKs (`v0.5.0`)

> **CLI vs. Backend Distinction:** `./scripts/install-cli.sh` installs **only** the user-space `abbx` terminal client (via `pipx` or an isolated `~/.local/share/abbx-cli/venv` fallback, with zero `sudo` and zero shell-profile edits unless `--consent-modify-path` is passed). It does **not** install or modify Docker containers.

```bash
# Linux (Ubuntu, Debian, Kali, Arch) & Windows WSL2 auditable local installer:
./scripts/install-cli.sh

# Or via pipx / virtual environment on Linux, macOS, or Windows PowerShell:
# pipx install ./apps/cli

# Authenticate against the dedicated Read-Only Operator API (/operator/v1/*)
export ABBX_OPERATOR_TOKEN=operator_dev_readonly

abbx init
abbx status
abbx doctor
abbx runs list --all-pages
abbx agents list --run-id run_invoice_001
abbx events list --run-id run_invoice_001
abbx detections list --run-id run_invoice_001
abbx incidents list
abbx investigate <INCIDENT_ID>
abbx trace run_invoice_001
abbx swarm inspect run_invoice_001
abbx provenance inspect run_invoice_001
abbx export incident <INCIDENT_ID> --output-dir ./abbx-exports

# Upgrade or uninstall anytime (user-space only):
# ./scripts/install-cli.sh --upgrade
# ./scripts/uninstall-cli.sh
```

Full CLI documentation:
- [CLI Installation & Linux/WSL Guide](docs/cli/INSTALLATION.md)
- [Quickstart & Synthetic Investigation Walkthrough](docs/cli/QUICKSTART_AND_WALKTHROUGH.md)
- [Command Reference, Operator API v1 Mapping & Exit Codes](docs/cli/COMMAND_REFERENCE.md)
- [Configuration & Operator Authentication Guide](docs/cli/CONFIGURATION_AND_AUTH.md)
- [CLI Security Model & Troubleshooting](docs/cli/SECURITY_AND_TROUBLESHOOTING.md)

---

## Verified Compatibility Matrix

| Component / Platform | Supported Version / Target | Verification Status |
| :--- | :--- | :--- |
| **Backend Stack (`docker-compose.yml`)** | Docker Engine 24+ / Compose v2, Python 3.12 (`alpine`), Node.js 22 (`next@16.5.3`), PostgreSQL 16 (`16.16`), Neo4j 5 | **CI Tested** (`Clean-host validation` on `ubuntu-latest`) |
| **ABBX CLI — Ubuntu LTS** | Python `3.11`, `3.12`, `3.13` (`x86_64`; pure-Python `ARM64` wheel) | **CI Tested** (`ABBX CLI Multi-OS Validation` + live Docker integration) |
| **ABBX CLI — Windows PowerShell** | Python `3.11`, `3.12`, `3.13` (`x86_64`) | **Locally & CI Tested** (`windows-latest`) |
| **ABBX CLI — macOS** | Python `3.12` validated in CI; Python `3.11`–`3.13` pure-Python wheel (`x86_64` / `ARM64`) | **CI Tested** (`macos-15-intel` macOS 15.8.3) |
| **ABBX CLI — Debian, Kali, Arch, WSL2** | Python `3.11+` (`pipx` / `venv` via `scripts/install-cli.sh`, PEP 668 compliant) | **Target Supported** (pure-Python wheel; dedicated per-distro runners planned) |

---

## Security Model, Contributing & License

- **Least-Privilege Operator Authentication:** `/operator/v1/*` enforces dedicated read-only tokens (`ABB_OPERATOR_READ_TOKEN` / `ABB_OPERATOR_SCOPED_TOKENS_JSON`) and explicitly rejects internal microservice transport tokens (`service_dev_*`, `X-AgentBB-Service-Token`).
- **Internal Microservice Isolation:** Internal engines (`:8400`–`:8900`) remain unexposed in `docker-compose.production.yml` (`ports: !reset []`), verified statically by `scripts/check_production_exposure.py`.
- **Observation-Only Default:** Automatic blocking is disabled by default (`ABB_CONTAINMENT_DEFAULT_MODE=observe`, `MCP_CONTAINMENT_MODE=disabled`).
- **Vulnerability Reporting:** See [SECURITY.md](SECURITY.md).
- **Contributing & Governance:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **License & Notices:** [LICENSE](LICENSE) (Apache License 2.0) and [NOTICE](NOTICE).
