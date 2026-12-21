# ABBX AI — Developer Integration, Generic MCP Gateway & Runtime Defense SDK Guide (v1.3.0)

**Brand:** ABBX AI · **Product:** Agent Black Box · **Organization:** Syntral Technologies LLC · **License:** Apache-2.0

> [!IMPORTANT]
> **Observation-Only Default & Production Enforcement Lock:** Default runtime mode is `OBSERVE` (passive forensic telemetry, zero interception). `SHADOW` mode records persistent counterfactual policy evaluations (`simulated_only=true`, `enforced=false`) without altering tool execution. `APPROVAL` and `ENFORCE` modes are restricted strictly to isolated cooperative synthetic test environments (`ABB_ENABLE_SYNTHETIC_ACTIVE_ENFORCEMENT=true`) and are unconditionally rejected when `APP_ENV=production`.

---

## 1. Supported MCP Protocol Versions & Transports

| Capability | Supported Values | Notes |
| --- | --- | --- |
| **MCP Wire Protocol** | `2025-03-26`, `2024-11-05` | Standard JSON-RPC `2.0` (`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`). Negotiates requested version cleanly without proprietary protocol extensions. |
| **Stdio Transport** | `process_stdio_jsonrpc_lines` / `SubprocessStdioUpstreamMcpBackend` | Framing via newline-delimited UTF-8 JSON-RPC `2.0` on `stdin`/`stdout`; diagnostics written exclusively to `stderr`. Wraps only explicitly configured cooperative child commands. |
| **Streamable HTTP Transport** | `POST /mcp` (`application/json` & `text/event-stream` SSE) | Correlates sessions via `Mcp-Session-Id`, enforces `X-AgentBB-Service-Token` transport authentication, and binds `127.0.0.1` by default. |
| **SDK Control Plane** | `POST /v1/sdk/evaluate`, `/v1/sdk/lease/consume`, `/v1/sdk/journal/{id}/outcome` | Shared `v1.3` JSON contract (`contracts/runtime-defense/v1.3/schemas.json`) across Python and TypeScript SDKs. |

---

## 2. Transparent Local Installation (No Sudo, No Auto-Publish, No Remote Scripts)

None of these installation commands invoke `sudo`, modify firewall or DNS rules, execute remote shell scripts, emit outbound telemetry, or publish packages to PyPI or npm.

### 2.1 Python Runtime Defense SDK (`abbx-runtime-defense` v0.1.0)

```bash
python3 -m venv .venv-abbx-sdk
source .venv-abbx-sdk/bin/activate
python -m pip install ./sdks/python
```

### 2.2 TypeScript Runtime Defense SDK (`@abbxai/runtime-defense` v0.1.0)

Requires Node.js `>= 20.0.0` (zero third-party runtime dependencies):

```bash
npm install ./sdks/typescript
```

### 2.3 ABBX CLI (`abbx-cli` v0.4.0 — 38 Read-Only Commands)

```bash
# Auditable local installer (uses pipx or ~/.local/share/abbx-cli/venv without sudo)
./scripts/install-cli.sh
abbx version
abbx defense gateway
```

### 2.4 Generic MCP Security Gateway & Runtime Defense Development Environment

```bash
# Run isolated local gateway, contract parity, and synthetic fixture suites
PYTHONPATH=. pytest tests/test_v130_generic_gateway_and_contracts.py sdks/python/tests/test_python_sdk.py
node --test sdks/typescript/tests/sdk.test.mjs
```

---

## 3. Trusted Execution Boundary & Bypass Limitations

Agent Black Box v1.3.0 enforces a **cooperative Policy Enforcement Point (PEP)** architecture:

1. **Untrusted Agent Assertions:** Agent-supplied headers (`X-Agent-Id`), prompt annotations (`policy_override=ALLOW`), and third-party MCP tool descriptions or `annotations` (`readOnlyHint: true`, `autoApprove: true`) are treated as **untrusted metadata** and never grant authority or bypass policy evaluation.
2. **Trusted Caller Context:** Identity is established from authenticated transport credentials (`X-AgentBB-Service-Token`) plus short-lived RS256-signed runtime tokens verified by `AgentIdentityProvider` against pinned JWKS issuers, `aud`, `exp`/`nbf`, `session_id`, `runtime_id`, and live revocation status.
3. **Explicit Cooperative Boundary Limitation:** Protection applies **only** to tool calls routed through `GenericMcpSecurityGateway` or wrapped with `abbx-runtime-defense` / `@abbxai/runtime-defense`. Unwrapped direct network calls, raw host shell execution, or unintegrated MCP servers bypass the cooperative gateway. Cooperative runtime isolation operates at the application worker/gateway layer and is **not** OS-process, container-runtime, or host-firewall isolation.

---

## 4. Tool Registration, Policy Binding & Identity Setup

Protected mutation tools (`STATE_MUTATING`, `DESTRUCTIVE_CRITICAL`, `EXTERNAL_DATA_EGRESS`) **require** explicit administrative registration and policy binding in `TrustedMcpToolRegistry`:

```python
from packages.runtime_defense import AdminPrincipal, SensitiveToolTier, TrustedMcpToolRegistry

admin = AdminPrincipal(principal_id="secops-policy-admin", role="policy_admin")
registry = TrustedMcpToolRegistry()
registry.register_server(
    server_id="mcp_records",
    display_name="Records Cooperative MCP Server",
    transport="streamable_http",
    admin=admin,
)
registry.register_tool(
    server_id="mcp_records",
    tool_id="delete_record",
    input_schema={
        "type": "object",
        "required": ["record_id"],
        "properties": {"record_id": {"type": "string"}},
        "additionalProperties": False,
    },
    operation="delete",
    resource_scope="record",
    classification=SensitiveToolTier.DESTRUCTIVE_CRITICAL,
    required_capabilities=("records.delete",),
    policy_id="abbx-default-shadow-policy",
    admin=admin,
)
```

- **Schema Drift Detection:** `TrustedMcpToolRegistry` computes a canonical JSON Schema SHA-256 digest (`schema_sha256`). If an upstream MCP server alters a tool's `inputSchema` without administrative re-registration, invocations fail closed with `TOOL_SCHEMA_FINGERPRINT_DRIFT` and quarantine the tool (`DRIFT_QUARANTINED`).
- **Local Synthetic Identity & OIDC Human Approval Fixtures:**
  - `SyntheticSignedAgentIdentityProvider` (`packages/runtime_defense/identity_oidc.py`) verifies short-lived RS256 runtime tokens (`aud="abbx-mcp-runtime-gateway"`).
  - `OidcHumanApproverVerifier` verifies RS256 OIDC human approver tokens (`aud="abbx-human-approval-console"`, `roles=["abbx:human_approver"]`), enforces JWKS key rotation (`kid`), rejects agent self-approval, prevents `jti` replay via `abb_oidc_approval_jti_ledger`, and binds decisions to `action_fingerprint_sha256`.
  - *Optional Future Cloudflare Access Integration (Documented Only):* Future self-hosted operators may map Cloudflare Access application `iss` (`https://<team>.cloudflareaccess.com`) and `aud` to `OidcHumanApproverVerifier` once production approval workflows are separately reviewed and authorized. Existing Cloudflare resources remain untouched in v1.3.0.

---

## 5. Minimal Working Cooperative MCP Examples

### 5.1 Python SDK (`sdks/python/examples/minimal_mcp_server.py`)

```python
from abbx_runtime_defense import ProtectedMcpToolAdapter, RuntimeDefenseClient, SdkDefenseConfig

config = SdkDefenseConfig(
    gateway_url="http://127.0.0.1:8550",
    service_token="<configured-gateway-service-token>",
    server_id="mcp_python_example",
    service_identity_id="doc-service",
    default_mode="SHADOW",  # OBSERVE default; SHADOW for counterfactual logging
)
client = RuntimeDefenseClient(config)
adapter = ProtectedMcpToolAdapter(client)

@adapter.register_and_wrap(
    tool_id="read_document",
    operation="read",
    resource_scope="doc",
    classification="READ_ONLY",
    required_capabilities=["docs.read"],
    input_schema={"type": "object", "required": ["doc_id"], "properties": {"doc_id": {"type": "string"}}},
)
def read_document(arguments: dict[str, str], *, downstream_idempotency_key: str) -> dict[str, str]:
    return {"doc_id": arguments["doc_id"], "idempotency_key": downstream_idempotency_key}
```

### 5.2 TypeScript SDK (`sdks/typescript/examples/minimal-mcp-server.mjs`)

```javascript
import { ProtectedMcpToolWrapper, RuntimeDefenseClient } from "@abbxai/runtime-defense";

const client = new RuntimeDefenseClient({
  gatewayUrl: "http://127.0.0.1:8550",
  serviceToken: process.env.ABB_MCP_GATEWAY_SERVICE_TOKEN,
  serverId: "mcp_typescript_example",
  serviceIdentityId: "doc-service-ts",
  defaultMode: "SHADOW",
  timeoutMs: 5000,
});
const wrapper = new ProtectedMcpToolWrapper(client);

export const readDocument = wrapper.wrapTool(
  {
    toolId: "read_document",
    operation: "read",
    resourceScope: "doc",
    classification: "READ_ONLY",
    requiredCapabilities: ["docs.read"],
    inputSchema: { type: "object", required: ["doc_id"], properties: { doc_id: { type: "string" } } },
  },
  async (args, downstreamIdempotencyKey) => ({
    docId: args.doc_id,
    downstreamIdempotencyKey,
  }),
);
```

---

## 6. Failure Behavior, Crash Consistency & Integration Limitations

1. **Risk-Tiered Degraded Mode:**
   - In `OBSERVE` and `SHADOW` modes, policy engine or storage outages never block downstream tool execution.
   - In isolated synthetic `APPROVAL` / `ENFORCE` modes, mutating, destructive, and external-egress tools **fail closed** (`BLOCK`) when the policy store or integrity check fails.
2. **Crash Consistency & Ambiguous Outcomes (`OUTCOME_UNKNOWN`):**
   - Every invocation transitions through the 9-state `ExecutionJournalManager` (`RECEIVED -> AUTHORIZED / AWAITING_APPROVAL / DENIED -> EXECUTION_RESERVED -> EXECUTION_STARTED -> EXECUTION_CONFIRMED / EXECUTION_FAILED / OUTCOME_UNKNOWN`).
   - If the gateway or SDK crashes/times out **after** `EXECUTION_STARTED`, the record transitions to **`OUTCOME_UNKNOWN`** (`auto_retry_permitted=false`). Ambiguous destructive operations are **never automatically retried** and surface in `abbx defense unknown-outcomes` and the dashboard for operator reconciliation.
   - ABBX does **not** claim arbitrary cross-system exactly-once execution; end-to-end deduplication requires downstream tools to honor the propagated `downstream_idempotency_key`.

---

## 7. Uninstallation

```bash
# Uninstall ABBX CLI
./scripts/uninstall-cli.sh

# Uninstall Python SDK from virtual environment
python -m pip uninstall -y abbx-runtime-defense

# Uninstall TypeScript SDK from Node project
npm uninstall @abbxai/runtime-defense
```
