# ABBX AI v1.4.0 — Enterprise Identity Security, Runtime Isolation & Distributed Defense Architecture

> **Honest Scope & Production Boundary Disclosure:**
> Default mode remains **`OBSERVE`**. `APP_ENV=production` unconditionally locks off autonomous enforcement.
> Enterprise Identity adapters (Microsoft Entra ID, Okta, Cloudflare Access) are **mock-provider contract validated only** (live external tenants are **externally unvalidated**). Container and network egress isolation are validated on **disposable, explicitly labeled CI test workloads only** and do not constitute universal host/kernel isolation or production enterprise certification.

## 1. Overall Distributed Architecture

```mermaid
flowchart TB
  subgraph Clients["Agent & Operator Clients"]
    A["AI Agents (Python / TS SDK v0.2.0)"]
    O["Operators (ABBX CLI v0.5.0 / Dashboard)"]
  end
  subgraph Edge["Distributed Policy Enforcement & APIs"]
    GW1["Generic MCP Gateway #1"]
    GW2["Generic MCP Gateway #2"]
    API["Operator API (45 read-only endpoints)"]
  end
  subgraph Control["v1.4.0 Distributed Security Plane"]
    RBAC["Tenant RBAC (7 Roles)"]
    CACHE["Distributed Authority Cache"]
    RL["Shared Rate Limiter"]
    IDCP["Identity Control Plane"]
    ISO["Disposable Container & Egress Adapters"]
    DC["Distributed Containment & Emergency Controller"]
  end
  PG[("PostgreSQL 16 (Migrations 001..006)")]
  A --> GW1 & GW2
  O --> API
  GW1 & GW2 & API --> RBAC & CACHE & RL
  RBAC & CACHE & RL & IDCP & ISO & DC --> PG
```

## 2. Enterprise Identity Adapter Boundary

```mermaid
flowchart LR
  CP["IdentitySecurityControlPlane (Tenant + RBAC + Idempotency)"]
  CP --> ENTRA["MicrosoftEntraIdAdapter (Mock-Validated)"]
  CP --> OKTA["OktaIdentityAdapter (Mock-Validated)"]
  CP --> CF["CloudflareAccessIdentityAdapter (Mock-Validated)"]
  ENTRA -.->|"Externally Unvalidated"| G1["Microsoft Graph v1.0"]
  OKTA -.->|"Externally Unvalidated"| G2["Okta API v1 / OAuth2"]
  CF -.->|"Externally Unvalidated (No ABBX Acct Touch)"| G3["Cloudflare Access API v4"]
```

## 3. Identity Operation Lifecycle

```mermaid
stateDiagram-v2
  [*] --> REQUESTED
  REQUESTED --> ACCEPTED_BY_PROVIDER : HTTP 200/204
  REQUESTED --> PROPAGATION_PENDING : Async IdP Revocation
  REQUESTED --> UNSUPPORTED : Capability Absent
  REQUESTED --> FAILED : HTTP 4xx/5xx
  REQUESTED --> OUTCOME_UNKNOWN : Transport Timeout
  ACCEPTED_BY_PROVIDER --> CONFIRMED : Reconciled State Match
  PROPAGATION_PENDING --> CONFIRMED : Reconciled State Match
  ACCEPTED_BY_PROVIDER --> PROPAGATION_PENDING : State Not Yet Propagated
```

## 4. Disposable Container Isolation

```mermaid
flowchart TD
  OP["CONTAINMENT_OPERATOR"] --> ISO["DisposableContainerIsolationAdapter"]
  ISO -->|"Verify abbx.managed=true + ci_run_id"| CHK{"Ownership Verified?"}
  CHK -->|"No"| REJ["REJECT (Arbitrary/Unlabeled Container)"]
  CHK -->|"Yes"| ACT["Pause / Resume + Deny Admission"]
  ACT --> INSP["Independent Runtime Inspect Verification"]
  INSP --> ACK["CONFIRMED_DISPOSABLE_CONTAINER_ISOLATION"]
```

## 5. Network Egress Containment

```mermaid
flowchart LR
  WL["Managed Disposable Workload"] -->|"Default DENY Policy"| NET["Isolated CI Egress Network (--internal)"]
  NET -->|"Allowlisted"| OK["Approved Synthetic Destination"]
  WL -.->|"Unattached / Blocked"| BAD["Unauthorized Synthetic Destination"]
  Q["Quarantine Action"] -->|"Disconnect Egress Net"| WL
```

## 6. Gateway Bypass Prevention Topology

```mermaid
sequenceDiagram
  participant Agent
  participant Gateway as Generic MCP Gateway
  participant Backend as Protected Synthetic Backend
  Agent->>Backend: Direct HTTP Request (No Gateway Auth)
  Backend-->>Agent: 403 DIRECT_BACKEND_BYPASS_MISSING_GATEWAY_AUTH
  Agent->>Gateway: Authenticated MCP tools/call
  Gateway->>Backend: Request + HMAC X-ABBX-Gateway-Auth + Tenant + Session
  Backend-->>Gateway: 200 Authorized Execution
  Gateway-->>Agent: JSON-RPC 2.0 Result + Evidence Ref
```

## 7. Tenant RBAC Separation (7 Roles)

```mermaid
flowchart TB
  T["TenantScopedPrincipal (tenant_id + role)"]
  T --> R1["OBSERVER (health/metrics)"]
  T --> R2["INVESTIGATOR (read-only forensics)"]
  T --> R3["POLICY_ADMIN (policy/tool registry)"]
  T --> R4["HUMAN_APPROVER (OIDC decide; no self-approve)"]
  T --> R5["CONTAINMENT_OPERATOR (containment/isolation/emergency)"]
  T --> R6["TENANT_ADMIN (tenant-scoped admin)"]
  T --> R7["RESTRICTED_PLATFORM_ADMIN (diagnostics/kill-switch only)"]
```

## 8. Distributed Cache Invalidation

```mermaid
sequenceDiagram
  participant InstA as API / Gateway Instance A
  participant PG as PostgreSQL (abb_distributed_cache_generations)
  participant InstB as API / Gateway Instance B
  InstA->>PG: Revoke Grant + Bump Generation + pg_notify
  PG-->>InstB: NOTIFY abbx_cache_invalidation (best-effort)
  Note over InstB: Even if NOTIFY is dropped:
  InstB->>PG: Reconcile Authoritative Generation Epoch
  PG-->>InstB: New Generation -> Evict Stale Entry (Zero Stale Auth)
```

## 9. Shared Rate Limiting

```mermaid
flowchart LR
  C1["Client via Gateway #1"] --> RL["SharedDistributedRateLimiter"]
  C2["Client via Gateway #2"] --> RL
  RL --> PG[("PostgreSQL abb_distributed_rate_limits (Atomic Upsert)")]
  PG -->|"count <= limit"| ALLOW["200 Allowed"]
  PG -->|"count > limit"| DENY["429 Retry-After"]
  PG -->|"DB Error"| FC["Fail-Closed (Degraded=true)"]
```

## 10. Distributed Containment Coordination

```mermaid
flowchart TD
  DC["DistributedContainmentCoordinator"] --> GW1["Gateway #1 (Reachable -> CONFIRMED)"]
  DC --> GW2["Gateway #2 (Unreachable -> UNREACHABLE)"]
  DC --> EXT["Unintegrated Agent (-> ADVISORY_ONLY)"]
  GW1 & GW2 & EXT --> RES["Intent Status: PARTIAL (Never Falsely CONFIRMED)"]
```

## 11. Emergency Recovery & Kill-Switch

```mermaid
flowchart LR
  OP["Authorized Operator"] --> EMG["EmergencySafetyController"]
  EMG -->|"Rollback All Reachable Gateways"| OBS["OperatingMode.OBSERVE"]
  EMG -->|"Preserve 100%"| EV["Forensic Evidence & Audit Ledgers"]
  EMG -->|"Never Auto-Reverse"| IDP["Irreversible IdP Operations"]
```

## 12. Forensic Evidence Correlation

```mermaid
flowchart LR
  ACT["Pre-Execution Action Envelope"] --> DEC["Persisted Defense Decision"]
  DEC --> JRN["9-State Execution Journal"]
  DEC --> IDOP["Identity / Isolation / Containment Acks"]
  JRN & IDOP --> HASH["Canonical SHA-256 Evidence Ledger"]
  HASH --> CLI["ABBX CLI v0.5.0 & Dashboard"]
```
