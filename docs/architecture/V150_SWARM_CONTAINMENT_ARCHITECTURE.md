# ABBX AI v1.5.0 — Machine-Speed Swarm Containment, Dynamic Authority Intelligence & Verified Distributed Response

> **Scope & Safety Disclosure:** `OBSERVE` remains the default operating mode. Production autonomous enforcement is permanently locked (`APP_ENV=production`). Mock enterprise identity adapters are externally unvalidated. Disposable Linux Docker isolation tests validate allowlisted synthetic containers only and do not claim universal host or swarm protection.

## 1. Swarm Defense Architecture
```mermaid
flowchart TD
  Signals["Verified Security Signals"] --> Corr["Real-Time Correlation Engine"]
  Auth["Temporal Authority Graph"] --> Trans["Transitive Authority Validator"]
  Trans --> Blast["Bounded Blast Radius Estimator"]
  Corr --> Planner["Deterministic Swarm Planner V2"]
  Blast --> Planner
  Policy["Containment Policy Engine"] --> Planner
  Planner --> Gate["Evidence Confidence & Risk Gate"]
  Gate --> Orch["Verified Distributed Orchestrator"]
  Orch --> CB["Delegation / Agent / Tool Circuit Breakers"]
  Orch --> Iso["Disposable Container & Network Adapters"]
  Orch --> IdP["Mock Enterprise Identity Adapters"]
  Orch --> Ledger["Hash-Chained Forensic Ledger"]
```

## 2. Real-Time Security Correlation
```mermaid
flowchart LR
  S1["Signal Ingest (Tenant+Run Scoped)"] --> Dedup["Idempotent Signal Dedup"]
  Dedup --> Win["Bounded Sliding Window"]
  Win --> Obs["Observed Relationships (Task / Delegation / Resource / Incident)"]
  Win --> Inf["Inferred Temporal Proximity (Not Proof)"]
  Obs --> Clust["CorrelatedSwarmCluster"]
  Inf --> Clust
```

## 3. Temporal Authority Graph
```mermaid
flowchart TD
  Ev["Authority Events (Issued / Expired / Revoked / Suspended / Delegated)"] --> Sort["Deterministic UTC Ordering"]
  Sort --> Snap["Point-in-Time Snapshot (at_utc)"]
  Snap --> Missing["Missing Telemetry Notes (No Invented Authority)"]
  Snap --> View["Tenant-Scoped Historical & Current View"]
```

## 4. Transitive Authority Validation
```mermaid
flowchart LR
  Leaf["Child Delegation Grant"] --> Walk["Walk Child -> Root"]
  Walk --> Cyc{"Cycle Detected?"}
  Cyc -->|Yes| Rej1["CYCLIC_DELEGATION_REJECTED"]
  Cyc -->|No| Atten{"Subset of Parent Caps & Scopes?"}
  Atten -->|No| Rej2["PRIVILEGE_AMPLIFICATION_REJECTED"]
  Atten -->|Yes| Depth{"Depth <= Max & Active?"}
  Depth -->|No| Rej3["FAIL_CLOSED_DENIED"]
  Depth -->|Yes| Ok["TRANSITIVE_AUTHORITY_VERIFIED"]
```

## 5. Blast Radius Estimation
```mermaid
flowchart TD
  Root["Root Agent"] --> BFS["Active Grant & Delegation BFS"]
  BFS --> Reach["Reachable Agents / Tools / Resources (Theoretical Exposure)"]
  Obs["Observed Telemetry"] --> Acc["Actually Accessed Resources"]
  Reach --> Est["BlastRadiusEstimate + Uncertainty Disclosure"]
  Acc --> Est
```

## 6. Containment Planning
```mermaid
flowchart LR
  Inputs["Verified Evidence + Blast Radius + Active Policy"] --> Excl["Apply Emergency Exclusions & Control Agents"]
  Excl --> Cap["Enforce max_affected_targets & Ownership Check"]
  Cap --> Scope["Smallest Effective Scope Actions"]
  Scope --> FP["Deterministic plan_fingerprint_sha256"]
```

## 7. Delegation Circuit Breaker
```mermaid
flowchart TD
  Req["Delegation Request"] --> Scope{"Child Subset of Parent?"}
  Scope -->|No| Block1["DELEGATION_SCOPE_EXPANSION_BLOCKED"]
  Scope -->|Yes| CB{"Active Freeze / Grant Suspended / Depth Cap?"}
  CB -->|Yes| Block2["DELEGATION_FROZEN_BY_CIRCUIT_BREAKER"]
  CB -->|No| Allow["DELEGATION_ALLOWED"]
```

## 8. Distributed Orchestration
```mermaid
sequenceDiagram
  participant Admin as Authorized Operator
  participant Orch as DistributedSwarmOrchestrator
  participant GW as Registered Gateways
  participant Ledger as Forensic Evidence Ledger
  Admin->>Orch: execute_plan(fingerprint, idempotency_key)
  Orch->>Ledger: append(AUTHORIZED)
  Orch->>GW: dispatch_containment(targets)
  GW-->>Orch: ack(reachable_targets)
  Orch->>GW: independent_verify_probe()
  Orch->>Ledger: append(CONFIRMED / PARTIAL / OUTCOME_UNKNOWN)
```

## 9. Verified Containment State Machine
```mermaid
stateDiagram-v2
  [*] --> PLANNED
  PLANNED --> AUTHORIZATION_PENDING
  AUTHORIZATION_PENDING --> AUTHORIZED
  AUTHORIZED --> DISPATCHED
  DISPATCHED --> ACKNOWLEDGED
  ACKNOWLEDGED --> VERIFICATION_PENDING
  VERIFICATION_PENDING --> CONFIRMED
  VERIFICATION_PENDING --> PARTIAL
  VERIFICATION_PENDING --> FAILED
  VERIFICATION_PENDING --> OUTCOME_UNKNOWN
  CONFIRMED --> EXPIRED
  CONFIRMED --> RECOVERY_PENDING
  PARTIAL --> RECOVERY_PENDING
  RECOVERY_PENDING --> RECOVERED
  RECOVERY_PENDING --> OUTCOME_UNKNOWN
```

## 10. Evidence Preservation
```mermaid
flowchart LR
  E1["Seq 1: AUTHORIZED (prev=0000...)"] --> E2["Seq 2: CONFIRMED (prev=hash1)"]
  E2 --> E3["Seq 3: RECOVERED (prev=hash2)"]
  E3 --> Ver["verify_chain_integrity() -> Tamper Detection (Not Legal Chain-of-Custody)"]
```

## 11. Recovery and Reconciliation
```mermaid
flowchart TD
  Req["Authorized Recovery Request"] --> Reval{"Authority Revalidated?"}
  Reval -->|No| Deny["AUTHORITY_REVALIDATION_REQUIRED"]
  Reval -->|Yes| Rev["Recover Reversible Restrictions"]
  Rev --> Irrev["Revoked Credentials NOT Auto-Restored"]
  Rev --> Destr["Interrupted Destructive Actions NOT Replayed"]
  Rev --> State["RECOVERED or OUTCOME_UNKNOWN"]
```

## 12. Tenant Security Boundaries
```mermaid
flowchart LR
  T1["Tenant Alpha Principal + HMAC Cursor"] --> RBAC["TenantRbacAuthorizer (7 Least-Privilege Roles)"]
  T2["Tenant Beta Principal"] --> RBAC
  RBAC --> GWA["GatewayBoundaryAuthenticator (HMAC + Nonce + Request SHA-256)"]
  GWA --> Data["Tenant-Isolated Storage, Graphs & Workloads"]
```
