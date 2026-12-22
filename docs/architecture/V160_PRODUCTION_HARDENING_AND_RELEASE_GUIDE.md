# ABBX AI v1.6.0 — Production Hardening, Scalability, Reliability & Consolidated Release Architecture

> **Production Hardening vs. Production Validation Disclosure:** `v1.6.0` hardens transaction atomicity, crash consistency, durable replay protection, multi-signal production locks, shadow noninterference, HA gateway failover, backup/DR, and signed evidence checkpoints. **Production hardening is NOT authorization for production deployment.** `OBSERVE` remains the default mode, and production autonomous enforcement remains permanently locked.

## 1. Optimized Two-Phase Atomic Execution Path
```mermaid
flowchart LR
  Req["MCP tools/call"] --> ID["Trusted JWT + Durable Swarm Admission"]
  ID --> Tx1["Pre-Execution Eval & Lease Issue (Tx 1)"]
  Tx1 --> Tx2["Atomic Lease Consume + Journal EXECUTION_STARTED (Tx 2)"]
  Tx2 --> Ext["External Upstream Tool Call (ZERO DB Locks Open)"]
  Ext --> Tx3["Atomic Journal Terminal + Decision Outcome (Tx 3)"]
```

## 2. Transaction and External Execution Boundaries
```mermaid
sequenceDiagram
  participant GW as Security Gateway
  participant PG as PostgreSQL 16 (psycopg_pool)
  participant Tool as Upstream MCP Tool
  GW->>PG: BEGIN -> Consume Lease FOR UPDATE + Insert STARTED Journal -> COMMIT
  Note over GW,PG: Connection returned to pool before external I/O
  GW->>Tool: Invoke downstream tool (downstream_idempotency_key)
  Tool-->>GW: Tool result or timeout
  GW->>PG: BEGIN -> Update Journal CONFIRMED/UNKNOWN + Decision Outcome -> COMMIT
```

## 3. Execution Journal Crash Recovery
```mermaid
stateDiagram-v2
  [*] --> RECEIVED
  RECEIVED --> EXECUTION_RESERVED
  EXECUTION_RESERVED --> EXECUTION_FAILED: Reservation TTL Expired Before Start
  EXECUTION_RESERVED --> EXECUTION_STARTED
  EXECUTION_STARTED --> EXECUTION_CONFIRMED: Normal Completion
  EXECUTION_STARTED --> OUTCOME_UNKNOWN: Crash / Timeout (Zero Auto-Retry)
  OUTCOME_UNKNOWN --> EXECUTION_CONFIRMED: Authorized Operator Reconciliation
  OUTCOME_UNKNOWN --> EXECUTION_FAILED: Authorized Operator Reconciliation
```

## 4. Distributed Authorization Consistency
```mermaid
flowchart TD
  Rev["Admin Revocation / Policy Activation"] --> Bump["Bump abb_distributed_cache_generations + pg_notify"]
  Bump --> GW1["Gateway Replica A"]
  Bump --> GW2["Gateway Replica B (Missed Notify -> Reconciles Epoch)"]
  GW1 --> Lin["Linearization Point: Atomic Lease FOR UPDATE"]
  GW2 --> Lin
```

## 5. Multi-Instance Durable Replay Protection
```mermaid
flowchart LR
  Sig["HMAC Bound Headers (Method+Dest+BodySHA256+Tenant+Session+KeyId+Ts+Nonce)"] --> Key["SecretKeyRotationManager (Active + Grace Key IDs)"]
  Key --> Nonce["INSERT INTO abb_gateway_replay_nonces ON CONFLICT DO NOTHING"]
  Nonce -->|Inserted| Ok["VERIFIED_DURABLE_NONCE_CONSUMED"]
  Nonce -->|Conflict| Rej["DURABLE_NONCE_REPLAY_DETECTED"]
```

## 6. Defense-in-Depth Tenant Isolation
```mermaid
flowchart TD
  P["TenantScopedPrincipal"] --> RBAC["7 Least-Privilege Roles"]
  RBAC --> Cur["HMAC Tenant-Bound Cursors"]
  Cur --> Quota["Per-Tenant Quota Backpressure"]
  Quota --> Store["Tenant-Keyed PG16 Tables & Signed Evidence Chains"]
```

## 7. Multi-Instance Stateless Deployment
```mermaid
flowchart TD
  LB["Load Balancer"] --> API1["Stateless Operator API 1"]
  LB --> API2["Stateless Operator API 2"]
  LB --> GW1["MCP Gateway Replica 1"]
  LB --> GW2["MCP Gateway Replica 2"]
  GW1 --> PG["Authoritative PostgreSQL 16 (Requires Dedicated DB HA)"]
  GW2 --> PG
  API1 --> PG
  API2 --> PG
```

## 8. Gateway Failover & Safe Retry Boundary
```mermaid
flowchart LR
  Call["Incoming Request"] --> R1{"Replica 1 Healthy?"}
  R1 -->|Down Before Dispatch| R2["Failover to Replica 2"]
  R1 -->|Failed Mid-Mutation| NoRetry["Refuse Auto-Retry -> OUTCOME_UNKNOWN"]
```

## 9. Backup and Disaster Recovery
```mermaid
flowchart LR
  State["PG16 + Policies + Grants + Journals + Evidence"] --> Snap["Canonical Backup Bundle"]
  Snap --> Manifest["SHA-256 + HMAC Integrity Manifest (+ Off-Host KMS Encryption Guidance)"]
  Manifest --> Restore["Disposable Restore Verifier (Counts + Measured RTO & RPO)"]
```

## 10. Signed Evidence Checkpoints
```mermaid
flowchart LR
  E1["Seq 1..N Hash Chain"] --> Ckpt["Signed Checkpoint (tenant_id | up_to_seq | head_hash)"]
  Ckpt --> Det1["Detects Payload Tampering"]
  Ckpt --> Det2["Detects Tail Truncation"]
  Ckpt --> Det3["Detects Full-Chain Replacement"]
```

## 11. Bounded Operational Monitoring
```mermaid
flowchart TD
  Ops["Pool Saturation / Outbox DLQ / Unknown Outcomes / Latencies"] --> Bound["Bounded Cardinality & Secret Redaction"]
  Bound --> API["Read-Only /operator/v1/defense/ops/* & ABBX CLI v0.7.0"]
  Bound --> NoTel["External Telemetry Export Disabled by Default"]
```

## 12. Multi-Signal Production Enforcement Separation
```mermaid
flowchart TD
  Env["APP_ENV / ABB_DEPLOYMENT_PROFILE / ABB_PRODUCTION_LOCK_SEAL"] --> Check{"Production Profile?"}
  Check -->|Yes| Lock["Force OBSERVE + Block Synthetic Issuers + Disable Test-Admin Routes (No Unlock Flag)"]
  Check -->|No| Lab["Isolated Synthetic Lab Modes Permitted"]
```
