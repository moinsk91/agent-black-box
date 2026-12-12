# Agent Black Box — Beta V1 Installation & Onboarding Guide

**Status:** Beta V1 Operator Guide (Planning Target: Jan 2027)  
**Security Baseline:** Observation Only · Local Loopback (`127.0.0.1`) · Zero External Cloud Spend

---

## 1. System Requirements & Prerequisites

- **Operating System:** Linux (Ubuntu 22.04+ recommended), macOS, or Windows 10/11 with WSL2.
- **Hardware:** 4 CPU cores, 8 GB RAM minimum (Neo4j and Postgres run simultaneously).
- **Container Engine:** Docker Engine 24.0+ and Docker Compose v2.20+.
- **Python:** Python 3.11+ (for local scripts and telemetry tools).
- **Network Ports:** Local ports `3000` (Dashboard), `5432` (Postgres), `7474`/`7687` (Neo4j), `8000` (API), `8400` (Collector), `8500` (Normalizer), `8600` (Graph), `8700` (Detection), `8800` (Incident), `8900` (Swarm).

> **Distribution Format Notice:** The Beta V1 distribution archive is a **clean developer source snapshot** intended for local developer evaluation using Docker Compose (`docker compose up -d --build`). It is **not** a pre-compiled binary installer or one-click executable. Evaluators build container images locally from the verified source.

---

## 2. Deployment Architecture: Single-Tenant Self-Hosted vs. Future Hosted Beta

To avoid security confusion, understand the operational model:

| Capability | Current Reality (Beta V1 Self-Hosted) | Future Invited Hosted Beta (Target Jan 2027) | Future Commercial (Backlog) |
| :--- | :--- | :--- | :--- |
| **Hosting Model** | Local workstation or private VM under tester control | Managed staging server with TLS & ingress gate | Cloud SaaS / Multi-region |
| **Tenant Isolation** | **Single-tenant only.** All local containers share `ABB_TENANT_ID`. | Strict per-user/organization logical isolation | Multi-tenant RBAC / Organizations |
| **Authentication** | Shared static tokens (`X-AgentBB-*-Token`) configured in `.env` | Documented per-tester secure login / session tokens | Full Enterprise SSO / SAML / MFA |
| **Destructive Blocking**| **Disabled (Observation only).** Pre-effect guards record decisions only. | Observation only by default | Policy-driven enforcement |
| **Telemetry Privacy** | 100% on-premises / local. No telemetry phone-home. | Sanitized / synthetic test data with explicit consent | Enterprise retention & audit log |

> **Warning:** Do not attempt to expose the current local Beta V1 stack to the public internet. It lacks public ingress TLS, rate-limiting edge proxies, and multi-tenant authentication.

---

## 3. Step-by-Step Installation

### Step 1: Environment Setup
> **Pilot evaluators:** use the consolidated runbook [BETA_V1_PILOT_KIT.md](BETA_V1_PILOT_KIT.md). Instead of copying the template with default secrets, run `python scripts/generate_local_secrets.py` to write a `.env` with unique random secrets (fresh install only).

Copy the environment template:
```powershell
cp .env.example .env
```

### Step 2: Configuration Preflight Check
Run the static configuration preflight tool to verify safe defaults:
```powershell
python scripts/preflight_config.py --env-file .env
```
Ensure that:
- `HOST_BIND_ADDRESS` is set to `127.0.0.1` (not `0.0.0.0`).
- `ABB_CONTAINMENT_DEFAULT_MODE` is set to `observe`.
- No high-severity warnings are reported.

### Step 3: Starting Core Application Services (Pilot Evaluation)
*(Note: Initial pilot evaluators start only the required core security and investigation services. Do not run unrestricted `docker compose up -d --build` without arguments; auxiliary observability services `grafana` and `alertmanager` carry unpatched upstream dependencies and remain unreviewed for pilot use.)*

```powershell
docker compose up -d --build api collector normalizer detection-engine incident-engine graph-builder swarm-engine dashboard postgres neo4j
```

### Step 4: Verify Service Health
Check core service readiness:
- API Liveness: `curl -s http://127.0.0.1:8000/health/live` (returns `{"status":"ok"}`)
- Collector Ingress: `curl -s http://127.0.0.1:8400/health/live` (returns `{"status":"ok"}`)
- Normalizer Ingress: `curl -s http://127.0.0.1:8500/health/live` (returns `{"status":"ok"}`)
- Incident Engine: `curl -s http://127.0.0.1:8800/health/live` (returns `{"status":"ok"}`)

### Step 5: Accessing the Dashboard
Open your web browser and navigate to:
```
http://127.0.0.1:3000
```

---

## 4. Understanding Truthful Dashboard Status Indicators

Agent Black Box never falsifies operational telemetry. The top status banner indicates the exact data mode:

1. **`LOCAL LIVE DATA` (Green Indicator):**
   - Live local services responded within `DASHBOARD_UPSTREAM_TIMEOUT_MS`.
   - The displayed incidents, causal graph, authority path, and timeline reflect real events ingested into PostgreSQL and Neo4j.
2. **`OFFLINE DEMO` (Yellow/Warning Indicator):**
   - Upstream local services timed out or reported no correlated incident for the run.
   - The dashboard falls back to displaying the deterministic, offline **Invoice 7281 demo fixture**.
   - **Do not mistake the offline demo fixture for live agent monitoring.** Click "Check local data" once containers have completed initial database migration.

---

## 5. Troubleshooting Common Issues

1. **Cold Start Timeouts / Dashboard shows Demo Banner:**
   - On initial start, PostgreSQL and Neo4j may take 15–30 seconds to initialize schemas and constraints.
   - If the dashboard displays `Timed out while contacting local services`, wait 20 seconds and click **Refresh** / **Check local data**.
   - You can increase the timeout in `.env`: `DASHBOARD_UPSTREAM_TIMEOUT_MS=15000`.
2. **Port Conflicts (`bind: address already in use`):**
   - If local PostgreSQL (`5432`) or Neo4j (`7474`) is already running on the host, adjust the external port bindings in `docker-compose.yml` or stop host database daemons.
3. **Collector Rejection (`collector_auth_failed`):**
   - Ensure external agents pass the header: `X-AgentBB-Collector-Token: <token>` matching `ABB_COLLECTOR_SHARED_TOKEN` in `.env`.
4. **OTel Adapter Preview & Ingestion Rejections (`otel_ingest_disabled` / `source_payload_invalid`):**
   - By default, both experimental OpenTelemetry preview and live OTel ingestion are disabled (`ABB_COLLECTOR_ENABLE_OTEL_INGEST=false`, `ABB_NORMALIZER_ENABLE_OTEL_INGEST=false`, `ABB_NORMALIZER_ENABLE_OTEL_PREVIEW=false`).
   - Only enable `ABB_COLLECTOR_ENABLE_OTEL_INGEST=true` and `ABB_NORMALIZER_ENABLE_OTEL_INGEST=true` together during controlled local validation.

---

## 6. Instrumenting a Python AI Agent & MCP Tool (`packages.agent_telemetry`)

Developers do not need to construct proprietary `SourceEventEnvelope` or `SecurityEvent` objects manually. Use the local `packages.agent_telemetry` helper (`AgentRunTracer`, `TelemetryConfig`, `sha256_content_hash`) to emit standard OpenTelemetry OTLP/JSON (`resourceSpans -> scopeSpans -> spans`) to `POST /v1/otel/spans`.

### Minimal Safe Usage Example

```python
from packages.agent_telemetry import AgentRunTracer, TelemetryConfig

# Safe default: dry_run=True validates and builds OTLP JSON locally without network I/O.
# Set dry_run=False only when sending to a local collector with OTel ingest enabled.
config = TelemetryConfig(
    collector_url="http://127.0.0.1:8400/v1/otel/spans",
    collector_token="service_dev_collector",  # Never serialized into span attributes
    service_name="my-python-agent",
    dry_run=True,
)

tracer = AgentRunTracer(
    run_id="run_local_agent_001",
    task_id="task_invoice_review",
    human_principal_id="employee-alice",
    config=config,
)

# 1. Record root task / agent start (intent fields are optional; omit if unknown)
root_span = tracer.record_task_created(
    agent_instance_id="finance_agent_01",
    agent_definition_id="finance_agent",
    declared_action_class="read_financial_data",
)

# 2. Record untrusted input ingestion (raw_content is hashed locally via SHA-256 and discarded)
input_span = tracer.record_input_ingested(
    input_source_id="pdf_vendor_invoice_7281",
    input_source_type="application/pdf",
    input_trust_score=0.28,
    input_classification="external_untrusted",
    agent_instance_id="finance_agent_01",
    raw_content=b"<raw untrusted document bytes hashed locally, never transmitted>",
    consumed_by_agent=True,
    parent_span_id=root_span,
)

# 3. Record MCP tool execution (authority and resource fields are optional)
tracer.record_mcp_tool_call(
    tool_id="accounting.delete_invoice",
    agent_instance_id="cleanup_agent_01",
    parent_agent_id="finance_agent_01",
    mcp_server_id="mcp_accounting",
    tool_call_id="call_delete_7281",
    identity_id="finance-service",
    action_verb="delete",
    resource_id="invoice_7281",
    resource_type="invoice",
    risk_class="destructive_write",
    parent_span_id=input_span,
)

result = tracer.flush()
```

### Important Telemetry Trust & Privacy Rules

1. **Missing Signals Stay Unknown:** Generic OpenTelemetry spans do not automatically provide security-specific trust scores, authority grants, or declared intent classes. When a caller omits optional fields, `AgentRunTracer` leaves them `None` (unknown) rather than fabricating values.
2. **Caller-Supplied Telemetry Is Not Corroborated Evidence:** Authenticated transport proves only that the collector accepted the span from an authorized client. It does **not** independently verify the agent's claimed identity, authority grant, input trust score, or downstream state mutation:
   - Normalized OTel spans always carry `evidence.evidence_class = "DIRECT"` and `evidence.integrity = "unverified"`.
   - Risk detections (`ABB-001`..`ABB-004`) derived from unverified OTel spans are labeled `status = "PROVISIONAL_UNVERIFIED"` (`details.provisional = True`).
   - Rule `ABB-005` (`State Change Independently Verified`) never triggers from OTel spans alone, and correlated incidents remain `status = "OPEN"` with `evidence_integrity = "PARTIAL"` until an independent corroborated audit event (`CORROBORATED` + `verified`) is ingested.

---

## 7. Known Beta V1 Limitations

- **No Multi-Tenant UI:** The dashboard represents the local workspace; user switching and organization views are out of scope.
- **Single Active Incident Focus:** The dashboard correlates the highest-risk incident for the selected `run_id`.
- **Read-Only Swarm Assessments:** Swarm coordination signals (target convergence, knowledge transfer) represent structural observations only; they do not calculate speculative "swarm risk scores."
- **Observation Only:** Containment decisions are recorded for audit and review; automatic blocking of agent actions is disabled.
