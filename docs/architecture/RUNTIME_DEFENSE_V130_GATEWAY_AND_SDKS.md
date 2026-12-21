# ABBX AI — Runtime Defense v1.3.0 Architecture, Threat Model & Diagrams

**Brand:** ABBX AI · **Product:** Agent Black Box · **Organization:** Syntral Technologies LLC · **License:** Apache-2.0

> [!NOTE]
> **Scope & Honest Capability Disclosure:** Agent Black Box v1.3.0 extends the forensic observability platform with a cooperative Generic MCP Security Gateway, Python and TypeScript Runtime Defense SDKs, `psycopg_pool` PostgreSQL connection pooling, a 9-state crash-consistent execution journal, RS256 trusted agent identity bindings, OIDC/JWKS synthetic human approval workflows, and cooperative containment/revocation/isolation adapters. **Default mode remains `OBSERVE`, and production autonomous enforcement remains intentionally locked (`APP_ENV=production` rejects active enforcement and approval mutations).** ABBX AI does not claim universal agent protection, OS/network-level process isolation, arbitrary external exactly-once execution, or real-world attack detection rates from synthetic evaluations.

---

## 1. Generic MCP Security Gateway Architecture

```mermaid
flowchart LR
    Client["MCP Client / Agent Runtime"]
    Stdio["Stdio JSON-RPC 2.0 Runner"]
    Http["Streamable HTTP /mcp + SSE"]
    PEP["GenericMcpSecurityGateway (Cooperative PEP)"]
    Reg["TrustedMcpToolRegistry (Schema SHA-256 & Policy Binding)"]
    Coord["RuntimeDefenseCoordinator (OBSERVE / SHADOW / Synthetic ENFORCE)"]
    Jrn["ExecutionJournalManager (9-State Crash Journal)"]
    Up["Explicit Cooperative Upstream MCP Server"]

    Client --> Stdio
    Client --> Http
    Stdio --> PEP
    Http --> PEP
    PEP --> Reg
    PEP --> Coord
    PEP --> Jrn
    PEP -->|"Authorized + Single-Use Lease Consumed"| Up
```

---

## 2. Python & TypeScript Runtime Defense SDK Integration

```mermaid
flowchart TD
    PyApp["Cooperative Python MCP Server"]
    TsApp["Cooperative TypeScript / Node.js MCP Server"]
    PySdk["abbx-runtime-defense v0.1.0 (Sync & Async)"]
    TsSdk["@abbxai/runtime-defense v0.1.0 (Fetch + AbortSignal)"]
    Contract["Shared Contract v1.3 (Canonical UTF-8 JSON & SHA-256 Fingerprint)"]
    EvalEP["POST /v1/sdk/evaluate"]
    LeaseEP["POST /v1/sdk/lease/consume"]
    OutEP["POST /v1/sdk/journal/id/outcome"]

    PyApp --> PySdk
    TsApp --> TsSdk
    PySdk --> Contract
    TsSdk --> Contract
    Contract --> EvalEP
    EvalEP -->|"Permitted + Lease Token"| LeaseEP
    LeaseEP -->|"downstream_idempotency_key"| OutEP
```

---

## 3. Trusted Agent Identity Resolution

```mermaid
sequenceDiagram
    participant Agent as Agent / MCP Caller
    participant Trans as Authenticated Gateway Transport
    participant IdP as SyntheticSignedAgentIdentityProvider
    participant JWKS as Pinned RS256 JWKS Cache
    participant Rev as IdentityRevocationAdapter
    participant Auth as AuthorityGrantRegistry

    Agent->>Trans: tools/call + Service Token + Short-Lived RS256 Runtime JWT
    Note over Trans: Untrusted X-Agent-Id headers ignored or spoof-checked
    Trans->>IdP: verify_runtime_credential(jwt, transport_identity)
    IdP->>JWKS: Resolve public JWK by iss + kid
    JWKS-->>IdP: Verified RsaJwkPublicKey
    IdP->>Rev: Check credential suspended or session invalidated
    Rev-->>IdP: Active (not suspended/invalidated)
    IdP-->>Trans: VerifiedAgentCallerContext
    Trans->>Auth: Validate transitive grant lineage & capability attenuation
```

---

## 4. OIDC Human Approval Lifecycle

```mermaid
sequenceDiagram
    participant Agent as Cooperative MCP Tool Call
    participant GW as GenericMcpSecurityGateway
    participant UI as Isolated Synthetic Approval Console
    participant API as POST /admin/defense/v1/approvals/id/decide-oidc
    participant OIDC as OidcHumanApproverVerifier (JWKS + JTI Ledger)

    Agent->>GW: tools/call (sensitive mutation)
    GW-->>Agent: ABBX_APPROVAL_REQUIRED (approval_id, action_fingerprint_sha256)
    UI->>API: Approve + HttpOnly SameSite=Strict CSRF + OIDC RS256 Bearer JWT
    Note over API: Rejects APP_ENV=production and X-ABBX-Operator-Token
    API->>OIDC: Verify RS256 JWKS, kid rotation, aud, exp, role=abbx:human_approver
    Note over OIDC: Enforce sub != acting agent & consume single-use jti in ledger
    OIDC-->>API: VerifiedOidcApprover (fingerprint matched)
    API-->>UI: Approval status -> APPROVED
    Agent->>GW: Resume tools/call with approval_id
    GW-->>Agent: Atomically consume approval -> issue single-use lease -> execute once
```

---

## 5. Crash-Consistent 9-State Execution Journal

```mermaid
stateDiagram-v2
    [*] --> RECEIVED
    RECEIVED --> DENIED: Policy BLOCK / Drift / Unauthorized
    RECEIVED --> AWAITING_APPROVAL: REQUIRE_APPROVAL Hold
    RECEIVED --> AUTHORIZED: ALLOW / FLAG / SHADOW
    AWAITING_APPROVAL --> AUTHORIZED: OIDC Approver Verified
    AWAITING_APPROVAL --> DENIED: Rejected / Expired / Cancelled
    AUTHORIZED --> EXECUTION_RESERVED: Issue downstream_idempotency_key + Outbox
    EXECUTION_RESERVED --> EXECUTION_FAILED: Reservation Expired Before Start
    EXECUTION_RESERVED --> EXECUTION_STARTED: Atomic Single-Use Lease Consumed
    EXECUTION_STARTED --> EXECUTION_CONFIRMED: Upstream Confirmed
    EXECUTION_STARTED --> EXECUTION_FAILED: Deterministic Upstream Error
    EXECUTION_STARTED --> OUTCOME_UNKNOWN: Crash / Timeout In-Flight (Auto-Retry Forbidden)
    OUTCOME_UNKNOWN --> EXECUTION_CONFIRMED: Operator Verified Executed
    OUTCOME_UNKNOWN --> EXECUTION_FAILED: Operator Verified Not Executed
```

---

## 6. PostgreSQL Connection Pooling & Invalidation-Coherent Cache

```mermaid
flowchart LR
    Coord["RuntimeDefenseCoordinator"]
    Cache["InvalidationCoherentCache (Generation + Short TTL)"]
    Store["PostgresRuntimeDefenseStore"]
    Pool["DefenseConnectionPool (psycopg_pool.ConnectionPool)"]
    PG["PostgreSQL 16 (SELECT ... FOR UPDATE ACID)"]

    Coord -->|"Read Policy / Grant / Active Containment"| Cache
    Cache -->|"Cache Miss"| Store
    Coord -->|"Single-Roundtrip Replay + Transactional Write"| Store
    Coord -->|"Revocation / Policy Activation / Containment"| Cache
    Store -->|"Bounded Checkout + Health Check + Rollback Guard"| Pool
    Pool --> PG
```

---

## 7. Multi-Agent Containment Coordination

```mermaid
flowchart TD
    Swarm["Phase 3 Swarm Signal (VERIFIED / PARTIAL / DERIVED / PROVISIONAL_UNVERIFIED)"]
    MCoord["MultiAgentContainmentCoordinator"]
    Adv["ADVISORY_ONLY Recommendation (Never Shown as Contained)"]
    Scoped["Scoped Active Directive (agent / session / run / swarm_cluster + TTL)"]
    Sweep["TTL Auto-Expiry Sweeper"]
    Rbk["Authorized Operator Rollback"]

    Swarm --> MCoord
    MCoord -->|"Uncertain / Uncorroborated Score"| Adv
    MCoord -->|"Authorized Operator + Corroborated Scope"| Scoped
    Scoped -->|"expires_at_utc Reached"| Sweep
    Scoped -->|"Operator Rollback"| Rbk
```

---

## 8. Synthetic Identity Revocation Adapter

```mermaid
sequenceDiagram
    participant Op as Authorized Containment Operator
    participant Adapter as MockSyntheticIdentityProviderAdapter
    participant Store as AuthorityGrantRegistry + Coherent Cache
    participant Log as abb_identity_revocation_adapter_records

    Op->>Adapter: suspend_credential / revoke_grant / invalidate_session
    Note over Adapter: Rejects APP_ENV=production & agent callers
    Adapter->>Store: Atomic grant status update + immediate cache invalidation
    Adapter->>Log: Record ack_id, acknowledged_at_utc, propagation_status=PROPAGATED
    Adapter-->>Op: IdentityRevocationRecord (synthetic_only=true)
```

---

## 9. Cooperative Runtime Isolation Adapter

```mermaid
flowchart LR
    Op["Containment Operator"]
    Iso["SyntheticWorkerRuntimeIsolationAdapter"]
    Pause["Pause Cooperative Task Loop"]
    Deny["Deny New Protected Tool Calls"]
    Freeze["Freeze Outbound Delegation"]
    Quar["Quarantine Task Queue Snapshot"]
    Ev["Forensic Evidence Reference Preserved"]

    Op --> Iso
    Iso --> Pause
    Iso --> Deny
    Iso --> Freeze
    Iso --> Quar
    Quar --> Ev
```

---

## 10. End-to-End Forensic Evidence & Runtime Defense Flow

```mermaid
flowchart LR
    MCP["Cooperative MCP Gateway / SDK"]
    Dec["PersistedDefenseDecision + ExecutionJournal"]
    EvRef["DefenseEvidenceReference"]
    Canon["Canonical Security Events (PostgreSQL)"]
    Graph["Neo4j Causal & Authority Graphs"]
    DetInc["Detection & Incident Engines"]
    Out["Operator API (35 Endpoints) / CLI v0.4.0 (38 Commands) / Dashboard"]

    MCP --> Dec
    Dec --> EvRef
    MCP --> Canon
    Canon --> Graph
    Canon --> DetInc
    Dec --> Out
    EvRef --> Out
    Graph --> Out
    DetInc --> Out
```

---

## 11. Threat Model & Known Limitations (v1.3.0)

| Threat / Failure Area | v1.3.0 Mitigation | Explicit Residual Limitation |
| --- | --- | --- |
| **Untrusted Agent / Tool Metadata** | Strips ANSI escapes, ignores `readOnlyHint`/`autoApprove`, rejects `X-Agent-Id` spoofing, enforces canonical JSON Schema SHA-256 bindings. | Only protects tools routed through the cooperative gateway or SDK wrappers. |
| **Replay & TOCTOU Substitution** | Single-use `SELECT ... FOR UPDATE` execution leases bound to canonical SHA-256 parameter fingerprints + durable OIDC `jti` replay ledger. | Downstream external APIs without idempotency support cannot be rolled back once an external side effect completes. |
| **Gateway Crash Mid-Execution** | 9-state journal transitions interrupted `EXECUTION_STARTED` entries to `OUTCOME_UNKNOWN` (`auto_retry_permitted=false`). | Requires operator inspection of external systems to reconcile `OUTCOME_UNKNOWN`; does not provide arbitrary cross-system 2PC/exactly-once execution. |
| **Containment & Runtime Isolation** | Cooperative worker task pause, tool denial, delegation freeze, task queue quarantine, and mock synthetic IdP revocation. | Application-layer cooperative boundary only — not OS kernel, process `SIGKILL`, container, or host firewall isolation, and no live external IdP revocation. |
| **Production Autonomous Blocking** | Hard-disabled (`ProductionEnforcementBlockedError` & HTTP `403` when `APP_ENV=production`). | Intentional safety gate pending multi-week shadow soak on real workloads and external security audit. |
