# Phase 4 Active Runtime Enforcement — Implementation-Ready Architecture Design

**Project:** Agent Black Box (ABBX AI) · **Status:** **PROPOSED DESIGN (NOT ACTIVE IN `v1.1.0`)** · **License:** Apache-2.0

> **Non-Activation & Honesty Disclosure:**
> - No live blocking, human approval interception, identity revocation, or agent isolation is active in Agent Black Box `v1.1.0`.
> - On `feature/runtime-defense-foundation`, `OperatingMode.APPROVAL` and `OperatingMode.ENFORCE` are intentionally disabled (`ModeUnavailableError`).
> - Agent Black Box does **not** claim universal interception of arbitrary third-party AI agents. Active enforcement applies **only** across tool gateways, MCP servers, and agent runtimes that explicitly integrate as cooperative Policy Enforcement Points (PEPs).

---

## 1. End-to-End Cooperative Enforcement Architecture

```mermaid
flowchart LR
    Runtime["Cooperative Agent Runtime / SDK"] -->|"PreExecutionActionEnvelope + mTLS/Token"| PEP["Trusted MCP Gateway Interceptor (PEP)"]
    PEP -->|"Synchronous Check"| PDP["ABBX Runtime Defense Engine (PDP)"]
    PDP -->|"ALLOW + Short-Lived Execution Lease"| PEP
    PDP -->|"REQUIRE_APPROVAL"| Queue["Human Approval Queue (Time-Bounded)"]
    Queue -->|"Cryptographically Bound Approval Token"| PEP
    PDP -->|"BLOCK"| Deny["Fail-Closed Rejection + Forensic Event"]
    PEP -->|"Atomic Lease Verification"| Tool["Protected Backend Resource / API"]
    PDP -->|"Immutable Audit"| Store[("PostgreSQL security_events")]
```

---

## 2. Detailed Engineering Specification (17 Required Subsystems)

### 2.1 Trusted MCP Execution Boundary
- **Trust Rule:** An untrusted or prompt-injected LLM process cannot enforce security policy on itself. The enforcement boundary **must** reside outside the agent process inside a trusted Model Context Protocol (MCP) server, tool proxy, or API gateway (`PEP`) holding the downstream backend credentials.
- Agents never receive raw database or SaaS credentials; they hold only short-lived caller tokens valid at the MCP gateway.

### 2.2 Pre-Execution Policy Interceptor
- Intercepts `tools/call` requests before the tool handler executes.
- Constructs a `PreExecutionActionEnvelope` from verified transport identity (mTLS SAN or signed service token), server-tracked delegation lineage, and canonicalized tool arguments—never trusting self-asserted `policy_override` fields in LLM arguments.

### 2.3 Scoped Authorization
- Enforces intersection of:
  1. `HumanPrincipal` origin scope,
  2. `AuthorityGrant` (`allowed_tools`, `allowed_operations`, `resource_scopes`, `allowed_destinations`, `expires_at`), and
  3. Transitive delegation attenuation (a child agent cannot exercise capabilities omitted from the parent's `declared_action_class`).

### 2.4 Human Approval Lifecycle (`OperatingMode.APPROVAL`)
- When `RuntimeDefenseEngine` returns `REQUIRE_APPROVAL`:
  1. The MCP interceptor suspends execution (or returns HTTP `202` / MCP pending-approval token) without mutating target state.
  2. An immutable `ApprovalRequest` record is persisted with `approval_id`, `action_id`, `run_id`, `action_fingerprint_sha256`, `reason_codes`, and `expires_at`.
  3. An authenticated human reviewer (distinct from the acting agent service account) approves or rejects via signed operator action.

### 2.5 Approval Expiration
- Every `ApprovalRequest` carries a strict TTL (default `300s`, maximum `900s` for critical actions).
- Expired pending requests transition deterministically to `EXPIRED_DENIED` and cannot be resurrected; the agent must submit a fresh action request.

### 2.6 Replay Protection
- Two-tier anti-replay ledger backed by PostgreSQL (`UNIQUE (tenant_id, idempotency_key)` + TTL index):
  1. Rejects reuse of an `idempotency_key` with altered parameters (`IDEMPOTENCY_KEY_PARAMETER_TAMPERING_REPLAY`).
  2. Marks single-use approval tokens `CONSUMED` atomically (`UPDATE approval_leases SET status='CONSUMED' WHERE lease_id=%s AND status='ISSUED'`) so a single human approval cannot be replayed to delete two invoices.

### 2.7 Action-to-Approval Cryptographic Binding
- An approval token signs `HMAC-SHA256(approval_signing_key, approval_id || action_id || run_id || canonical_arguments_sha256 || grant_id || expires_at)`.
- Changing even a single character of `resource_id` (e.g., `invoice_7281` -> `invoice_7282`) invalidates the binding digest and aborts execution with `APPROVAL_BINDING_MISMATCH`.

### 2.8 Time-of-Check / Time-of-Use (TOCTOU) Protections
- Between policy check (`T_check`) and tool execution (`T_use`), an authority grant could expire/revoke or resource classification could change.
- **Mitigations:**
  1. Execution leases expire within `<= 5 seconds` of issuance.
  2. At `T_use`, the MCP gateway re-verifies lease expiry, revocation epoch counter, and target resource version/ETag inside the same atomic wrapper before committing the downstream call.

### 2.9 Atomic Authorization and Execution
- For database/stateful tools, lease consumption and audit-event staging occur in one transaction boundary (`SERIALIZABLE` or `SELECT ... FOR UPDATE` on lease state) prior to downstream invocation, emitting paired `containment.decision` and `containment.enforced` events.

### 2.10 Explicit Fail-Open / Fail-Closed Matrix by Action Risk

| Sensitive Tool Tier | Example Operations | PDP Timeout / Unavailable Behavior | Rationale |
| :--- | :--- | :--- | :--- |
| `READ_ONLY` | `list`, `read` (non-restricted internal metadata) | **Configurable (`FAIL_OPEN_WITH_HIGH_ALERT` or `FAIL_CLOSED`)** — default `FAIL_CLOSED` in strict environments | Preserves observability read continuity when configured while logging degraded audit alerts. |
| `STATE_MUTATING` | `create`, `update`, `patch` | **FAIL_CLOSED (`BLOCK` / `503`)** | Prevents unreviewed state tampering during policy outage. |
| `DESTRUCTIVE_CRITICAL` | `delete`, `drop`, `purge`, `revoke` | **STRICT FAIL_CLOSED (`BLOCK`)** | Never allow irreversible deletion when policy engine is degraded. |
| `EXTERNAL_DATA_EGRESS` | `transfer`, `export`, `upload` to external hosts | **STRICT FAIL_CLOSED (`BLOCK`)** | Prevents exfiltration during policy outage. |

### 2.11 Emergency Override (Break-Glass) with Immutable Audit Logging
- Break-glass bypass requires a dedicated out-of-band operator break-glass credential, mandatory ticket/justification string, and maximum TTL (`<= 15 minutes`), emitting a high-severity `containment.emergency_override` `SecurityEvent` forwarded immediately to Alertmanager.

### 2.12 Rollback and Recovery
- Runtime containment modes are hot-switchable per MCP server back to `SHADOW` or `OBSERVE` via signed configuration reload without container deletion or database schema rollback.
- Soft-delete / compensating-transaction hooks are recommended on cooperative backends where domain semantics permit, while recognizing external third-party APIs (e.g., sent emails or external webhooks) cannot be rolled back post-execution.

### 2.13 Agent Capability Restriction
- Dynamic capability attenuation injects a restricted `AuthorityScopeEnvelope` into the session state (`revoked_capabilities += {"invoice.delete"}`), limiting a flagged agent instance to `READ_ONLY` tools for the remainder of `run_id`.

### 2.14 Delegation Freeze
- When `ABB-002`/`ABB-003` or unauthorized delegation depth is triggered, the cooperative orchestrator checks `GET /defense/v1/runs/{run_id}/delegation-freeze` (or pushed lease revocation) and denies further `agent.delegated` spawns from the flagged parent agent.

### 2.15 Identity Revocation
- ABBX maintains an internal monotonic revocation list for ABBX-issued session grants (`revoked_grant_ids`) and emits structured webhook/SCIM revocation signals for external identity providers.

### 2.16 Swarm Cluster Isolation
- When multiple agents in a `run_id` cross corroborated exfiltration + unauthorized-transfer thresholds, cluster isolation freezes inter-agent message passing / shared memory keys within cooperative multi-agent orchestrators and blocks `EXTERNAL_DATA_EGRESS` tools across all participating `agent_instance_id`s in the run.

### 2.17 Forensic Evidence Preservation
- Every `ALLOW`, `FLAG`, `REQUIRE_APPROVAL`, `BLOCK`, timeout, or break-glass override emits a canonical `SecurityEvent` containing the full `action_fingerprint_sha256`, `policy_version`, `matched_rule_ids`, `evaluation_latency_ms`, and `evidence_posture`, exportable via `abbx export run <RUN_ID>` with `MANIFEST.sha256`.

---

## 3. External Cooperation Boundaries (What ABBX Can vs. Cannot Enforce Alone)

| Enforcement Action | Enforceable Inside ABBX-Controlled MCP Gateway Alone? | External Cooperation Required |
| :--- | :---: | :--- |
| **Block MCP tool execution (`tools/call`)** | **Yes** | Tool calls must route through the cooperative MCP server/gateway rather than direct unproxied SDK HTTP calls. |
| **Human approval hold & TOCTOU lease check** | **Yes** | Caller agent runtime must handle pending/denied tool responses gracefully without infinite retry storms. |
| **Forensic evidence & counterfactual logging** | **Yes** | None (persisted directly in ABBX PostgreSQL / Collector spool). |
| **Restrict agent internal prompt/memory tools** | **Partial** | Requires cooperation from the **agent framework/orchestrator** (e.g., LangGraph, CrewAI, AutoGen, custom runner) for tools not routed via MCP. |
| **Freeze sub-agent delegation (`agent.delegated`)** | **No (Requires Orchestrator)** | Requires a pre-delegation hook in the **agent orchestrator** to consult ABBX before spawning sub-agents. |
| **Revoke OAuth / Cloud IAM / IdP credentials** | **No (Requires IdP / IAM)** | Requires integration with the external **Identity Provider / Cloud IAM / Vault** (e.g., Okta, Entra ID, AWS IAM, SPIFFE) to revoke non-ABBX tokens. |
| **Isolate arbitrary network egress of unproxied agents** | **No (Requires Network / Egress Gateway)** | Requires OS/container network policies, Kubernetes NetworkPolicy, or an explicit **egress proxy / firewall**. |

---

## 4. Prerequisites Before Enabling Active Enforcement (`GO/NO-GO` Gates)

Active `APPROVAL` and `ENFORCE` modes must remain **NO-GO** for live activation until:
1. Shadow-mode evaluation (`OperatingMode.SHADOW`) has run against representative multi-run workloads with measured false-positive rate (`FPR`) reviewed by operators.
2. Persistent PostgreSQL idempotency & approval-lease tables are migrated and load-tested under concurrent TOCTOU contention.
3. Cooperative MCP gateway middleware is integration-tested with explicit fail-closed/fail-open per-tier timeouts.
