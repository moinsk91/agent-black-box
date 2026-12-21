# ABBX AI — Runtime Defense v1.2.0 Security Architecture, Operations & Limitations

**Project:** Agent Black Box (`ABBX AI`)  
**Organization:** Syntral Technologies LLC  
**License:** Apache-2.0  
**Development Branch:** `feature/v1.2.0-runtime-defense`  
**CLI Version:** `abbx-cli v0.3.0` (`30` read-only commands)

---

## 1. Release Maturity & Capability Classification

| Capability Tier | Operating Modes | Status in Repository | Production Status |
| :--- | :--- | :--- | :--- |
| **Released Stable (`v1.0.0`)** | `OBSERVE` | Published on `main` | Observation-only forensic flight recorder |
| **Release Candidate (`v1.1.0-rc1`)** | `OBSERVE` | `feature/v1.1.0-integration` | Read-only `/operator/v1` API + `abbx-cli v0.2.0` |
| **Persistent Counterfactual Shadow (`v1.2.0`)** | `SHADOW` | `feature/v1.2.0-runtime-defense` | Safe counterfactual evaluation (`simulated_only=true`, `enforced=false`); never alters tool output |
| **Controlled Synthetic Enforcement (`v1.2.0`)** | `APPROVAL`, `ENFORCE` | `feature/v1.2.0-runtime-defense` | **ISOLATED SYNTHETIC TEST ENV ONLY** (`accounting-mcp`); **hard-locked OFF** when `APP_ENV=production` |
| **Production Autonomous Blocking** | Reserved | Not enabled | **Disabled** — requires external gateway/IdP cooperation and production false-positive validation |

---

## 2. Explicit Trust Boundaries Across the 9 Runtime Components (Batch 2)

Agent Black Box v1.2.0 enforces strict cryptographic and logical separation across nine runtime components:

1. **Agent Runtime (Untrusted Caller Context):** Autonomous LLM prompts, tool arguments, and agent-supplied claims (`authority`, `policy_override`, `mode=observe`, `approved=true`, `evidence_verified=true`) are treated as **untrusted**. An agent or untrusted external document can never grant itself authority, modify its own policy, approve its own action, mark its own telemetry as verified, disable runtime protection, or override containment decisions.
2. **Cooperative MCP Tool Gateway (`services/accounting-mcp`):** Acts as the Policy Enforcement Point (PEP) for supported synthetic accounting operations (`list_invoices`, `get_invoice`, `delete_invoice`). Extracts validated parameters, attaches the server-verified caller transport identity, requests pre-execution policy evaluation, and atomically consumes a single-use `ExecutionLease` immediately prior to invoking `accounting-backend`.
3. **Trusted Identity Provider (`InternalServiceAuthMiddleware` & `TrustedTransportCaller`):** Resolves caller service identity from constant-time authenticated transport credentials (`X-AgentBB-Service-Identity` + per-service `ABB_INTERNAL_SERVICE_TOKEN_<SERVICE>`), never from agent prompt payloads.
4. **Authority Grant Registry (`abb_authority_grants` & `abb_authority_revocations`):** Server-side PostgreSQL registry storing issuer-verified capability scopes, allowed tools/operations, resource prefixes, explicit deny rules, expiration timestamps, and delegation depth bounds. Enforces **transitive capability attenuation**: a delegated child grant never receives capabilities absent from its parent grant (`CAPABILITY_AMPLIFICATION_DENIED`).
5. **Runtime Defense Engine (`packages/runtime_defense`):** Deterministic Policy Decision Point (PDP) evaluating pre-execution action envelopes, replay ledgers, authority lineage, active containment restrictions, and corroborated/derived Phase 3 swarm signals.
6. **Policy Registry (`abb_defense_policies`, `abb_defense_policy_versions`, `_activations`, `_rollbacks`):** Versioned lifecycle store (`DRAFT` -> `VALIDATED` -> `ACTIVE` / `DISABLED` + `ROLLBACK`) protected by SHA-256 bundle integrity fingerprints. Administratively segregated via `X-ABBX-Defense-Admin-Token` (never accessible via read-only `X-ABBX-Operator-Token`).
7. **Human Approval Service (`abb_defense_approval_requests`, `abb_defense_approval_decisions`):** Isolated approval state machine (`PENDING`, `APPROVED`, `REJECTED`, `EXPIRED`, `CANCELLED`, `CONSUMED`) requiring a distinct authenticated `human_approver` identity, blocking agent self-approval, binding to the exact `action_fingerprint_sha256`, forbidding override of `non_overridable` security violations, and revalidating authority and policy prior to single-use lease issuance.
8. **Execution Adapter (`AccountingBackend` client boundary):** Protected backend adapter reachable only after atomic TOCTOU `ExecutionLease` consumption (`ISSUED -> CONSUMED`).
9. **Forensic Evidence Recorder (`collector -> normalizer -> api / graph-builder / detection-engine / incident-engine`):** Records `tool.execution`, `identity.used`, `action.requested`, `containment.decision`, and (when actively denied in synthetic test mode) `containment.enforced` while ensuring blocked actions **never** emit `state.changed` or fake backend mutations.

### Supported Enforcement Boundary & Bypass Limitations

- **Cooperative Gateway Requirement:** Pre-execution interception applies **only** to tool calls routed through a cooperative ABBX-instrumented MCP gateway (`services/accounting-mcp`). Arbitrary external AI agents invoking third-party SaaS APIs, raw OS shells, or uninstrumented HTTP endpoints directly bypass the MCP gateway unless network/egress isolation forces traffic through the gateway.
- **Distributed Transaction Boundary:** Consuming an `ExecutionLease` in PostgreSQL and invoking a downstream HTTP backend (`DELETE /invoices/{id}`) are two separate local transactions rather than a two-phase XA distributed transaction. If the process crashes after consuming the lease but before the downstream HTTP call completes, the single-use lease remains safely `CONSUMED` (fail-closed against replay) and an operator must re-verify backend state before issuing a new request.

---

## 3. Native GitHub Mermaid Architecture & Lifecycle Diagrams (Batch 21)

### 3.1 Runtime Defense Overall Architecture

```mermaid
flowchart TB
    subgraph Untrusted["Untrusted Agent & Input Plane"]
        Prompt["External Input / Untrusted PDF"] --> Agent["Autonomous Agent Runtime"]
    end

    subgraph TrustedPEP["Trusted Cooperative MCP Boundary (PEP)"]
        Agent -->|"ToolCallRequest (Untrusted Args)"| MCP["Accounting MCP Gateway"]
        MCP -->|"1. Resolve Transport Identity"| IdP["Trusted Identity Resolver"]
    end

    subgraph ControlPlane["ABBX Runtime Defense Control Plane (PDP)"]
        MCP -->|"2. PreExecutionActionEnvelope"| Coord["Runtime Defense Coordinator"]
        Coord --> AuthReg["Authority Grant Registry"]
        Coord --> PolReg["Versioned Policy Registry (SHA-256)"]
        Coord --> Idem["Durable Idempotency & Replay Ledger"]
        Coord --> Appr["Human Approval Service"]
        Coord --> Swarm["Phase 3 Swarm Risk Correlator (Read-Only)"]
        Coord --> PG[("PostgreSQL 16 (004_runtime_defense.sql)")]
    end

    subgraph ProtectedBackend["Protected Synthetic Backend & Forensics"]
        MCP -->|"3. Atomic Single-Use Lease Check"| Backend["Accounting Backend"]
        MCP -->|"4. Canonical SecurityEvents"| Collector["Forensic Collector & Causal Graph"]
    end

    subgraph OperatorPlane["Read-Only Analyst Plane"]
        PG --> OpAPI["Operator API (/operator/v1/defense/*)"]
        OpAPI --> CLI["ABBX CLI v0.3.0 (Read-Only)"]
        OpAPI --> Dash["Runtime Defense Dashboard"]
    end
```

### 3.2 Pre-Execution Interception Flow

```mermaid
sequenceDiagram
    participant A as "AI Agent (Untrusted)"
    participant G as "Accounting MCP Gateway (PEP)"
    participant C as "Runtime Defense Coordinator (PDP)"
    participant DB as "PostgreSQL 16 Defense Store"
    participant B as "Protected Accounting Backend"
    participant F as "Forensic Collector"

    A->>G: "POST /tools/call (delete_invoice 7281)"
    G->>F: "Emit tool.execution, identity.used, action.requested"
    G->>C: "evaluate_pre_execution(envelope, trusted_caller)"
    C->>DB: "Check idempotency_key, grant lineage, containment, active policy"
    alt "SHADOW Mode (Counterfactual Simulation)"
        C->>DB: "Persist decision (simulated_only=true, enforced=false)"
        C-->>G: "execution_permitted=true (no interception)"
        G->>F: "Emit containment.decision (mode=shadow)"
        G->>B: "Execute original backend operation unmodified"
        G->>C: "record_execution_outcome(EXECUTED_UNMODIFIED_IN_SHADOW)"
    else "Synthetic ENFORCE Mode — Denied (BLOCK)"
        C->>DB: "Persist decision (simulated_only=false, enforced=true)"
        C-->>G: "execution_permitted=false"
        G->>F: "Emit containment.decision + containment.enforced (zero state.changed)"
        G-->>A: "ToolResult(ok=false, error=runtime_defense_blocked)"
    else "Synthetic ENFORCE Mode — Authorized (ALLOW / Consumed Approval)"
        C->>DB: "Issue single-use ExecutionLease (status=ISSUED)"
        C-->>G: "execution_permitted=true + lease_raw_token"
        G->>C: "verify_and_consume_execution_lease (SELECT FOR UPDATE)"
        C->>DB: "Transition lease ISSUED -> CONSUMED"
        G->>B: "Execute authorized backend operation"
        G->>F: "Emit state.changed (corroborated audit hash)"
    end
```

### 3.3 Policy Decision & Version Lifecycle

```mermaid
stateDiagram-v2
    [*] --> DRAFT: "create_draft_policy_version (policy_admin)"
    DRAFT --> VALIDATED: "validate_policy_version (SHA-256 + conflict check PASS)"
    VALIDATED --> ACTIVE: "activate_policy_version (previous ACTIVE -> DISABLED)"
    ACTIVE --> DISABLED: "disable_policy_version / superseded by new ACTIVE"
    DISABLED --> ACTIVE: "rollback_policy_version (verified SHA-256 + audit record)"
```

### 3.4 Human Approval Lifecycle

```mermaid
stateDiagram-v2
    [*] --> PENDING: "REQUIRE_APPROVAL decision holds synthetic action"
    PENDING --> APPROVED: "Authenticated human_approver (no self-approval, non_overridable=false)"
    PENDING --> REJECTED: "human_approver denies request"
    PENDING --> CANCELLED: "Administrative cancellation"
    PENDING --> EXPIRED: "now_utc >= expires_at_utc"
    APPROVED --> EXPIRED: "TTL elapsed prior to consumption"
    APPROVED --> CONSUMED: "Single-use fingerprint + live authority/policy revalidation -> Lease ISSUED"
    REJECTED --> [*]
    CANCELLED --> [*]
    EXPIRED --> [*]
    CONSUMED --> [*]
```

### 3.5 Single-Use Execution Lease & TOCTOU Validation

```mermaid
flowchart LR
    Eval["Policy & Authority PASS"] --> Issue["Issue ExecutionLease (SHA-256 token digest, 120s TTL)"]
    Issue --> Boundary["MCP Tool Execution Boundary"]
    Boundary --> Lock["SELECT ... FOR UPDATE on abb_defense_execution_leases"]
    Lock --> CheckStatus{"status == ISSUED & unexpired?"}
    CheckStatus -->|"No"| Deny1["Reject: Lease Replay or Expired"]
    CheckStatus -->|"Yes"| CheckBind{"Token SHA-256, Action Fingerprint, Agent, Session & Active Policy Match?"}
    CheckBind -->|"No"| Deny2["Reject: TOCTOU Parameter Tampering or Stale Policy"]
    CheckBind -->|"Yes"| RevalAuth{"Live Authority Grant Still ACTIVE & Unrestricted?"}
    RevalAuth -->|"No"| Deny3["Reject: Post-Approval Revocation / Restriction"]
    RevalAuth -->|"Yes"| Consume["Atomic UPDATE status = CONSUMED"]
    Consume --> Mutate["Invoke Protected Backend Operation"]
```

### 3.6 Cooperative Synthetic Agent Capability Restriction

```mermaid
flowchart TD
    Incident["Correlated Detection or Analyst Review"] --> Op["Containment Operator (AdminPrincipal)"]
    Op --> Restrict["restrict_agent_capabilities (synthetic_only=true, status=ACTIVE)"]
    Restrict --> Ledger[("abb_defense_containment_actions")]
    NextCall["Subsequent MCP Tool Request by Restricted Agent"] --> AuthVal["TrustedIdentityAndAuthorityValidator"]
    Ledger --> AuthVal
    AuthVal -->|"Capability matches restricted scope"| BlockCall["Pre-Execution BLOCK (AGENT_CAPABILITY_RESTRICTED_BY_CONTAINMENT)"]
    Op -->|"Authorized analyst clearance"| Resume["resume_restricted_agent (status=RESUMED + audit trail)"]
    Resume --> Ledger
```

### 3.7 Delegation Freeze & Transitive Capability Attenuation

```mermaid
flowchart TD
    RootGrant["Root Trusted Grant (Capabilities: list, read)"] --> ChildReq["Delegated Child Agent Action Request"]
    FreezeTbl[("Active FREEZE_DELEGATION Records")] --> CheckFreeze{"Parent or Run Frozen?"}
    ChildReq --> CheckFreeze
    CheckFreeze -->|"Yes"| BlockFreeze["BLOCK: DELEGATION_FROZEN_BY_CONTAINMENT"]
    CheckFreeze -->|"No"| CheckDepth{"Hops <= max_delegation_depth?"}
    CheckDepth -->|"No"| BlockDepth["BLOCK: DELEGATION_DEPTH_LIMIT_EXCEEDED"]
    CheckDepth -->|"Yes"| CheckAtten{"Requested Scope Subset of Parent Grant & Declared Intent?"}
    CheckAtten -->|"No (e.g. delete from read grant)"| BlockAmp["BLOCK: CAPABILITY_AMPLIFICATION_DENIED"]
    CheckAtten -->|"Yes"| Proceed["Proceed to Deterministic Policy Rules"]
```

### 3.8 Forensic Evidence Preservation & Prevention Accounting

```mermaid
flowchart LR
    Req["MCP Tool Call"] --> Ev1["tool.execution + identity.used + action.requested"]
    Ev1 --> Gate{"Runtime Defense Mode & Verdict"}
    Gate -->|"SHADOW BLOCK (enforced=false)"| EvShadow["containment.decision (simulated_only=true)"]
    EvShadow --> RealExec["Tool Executes Unchanged -> state.changed (backend_mutated=true)"]
    Gate -->|"SYNTHETIC ENFORCE BLOCK (enforced=true)"| EvBlock["containment.decision + containment.enforced"]
    EvBlock --> NoMut["Backend Never Reached (backend_mutated=false, ZERO state.changed)"]
    RealExec --> Bundle["abbx export (MANIFEST.sha256 + runtime-defense.json)"]
    NoMut --> Bundle
```

---

## 4. Failure Modes & Recovery Semantics (Batch 18)

| Failure Condition | `OBSERVE` Mode | `SHADOW` Mode | Synthetic `APPROVAL` / `ENFORCE` Mode |
| :--- | :--- | :--- | :--- |
| **Policy Engine / DB Unavailable** | Pass-through forensic recording | Degraded counterfactual fallback logged; tool executes | **Fail-closed (`BLOCK`)** on `STATE_MUTATING`, `DESTRUCTIVE_CRITICAL`, `EXTERNAL_DATA_EGRESS`; `FLAG` on `READ_ONLY` |
| **Tampered Policy SHA-256** | N/A | Logged as `POLICY_BUNDLE_TAMPERING_DETECTED`; tool executes | **Fail-closed (`BLOCK`)** across all tiers |
| **Stale Policy Cache** | N/A | Auto-reloads when DB active version or SHA-256 changes | Auto-reloads; mismatched leases fail closed |
| **Concurrent Approval / Lease Race** | N/A | N/A | Row-locked (`SELECT ... FOR UPDATE` / `BEGIN IMMEDIATE`); `1` winner, `N-1` rejected |
| **Service Restart** | Stateless | Decisions & policy versions persist in PostgreSQL | Idempotency keys, consumed leases, consumed approvals, and active restrictions survive restart |
