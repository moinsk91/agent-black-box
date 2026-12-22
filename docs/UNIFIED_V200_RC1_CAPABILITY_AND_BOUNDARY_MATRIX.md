# ABBX AI — Unified `v2.0.0-rc1` Product Capability, Boundary, Upgrade & Recovery Matrix (`v1.7.0`)

## 1. What ABBX AI Protects vs. Cannot Protect

| Boundary | Covered / Protected | Not Protected / Out of Scope |
| --- | --- | --- |
| **Telemetry & Causal Forensics (Phases 1–3)** | Structured OTel/source agent spans, MCP tool events, causal lineage in Neo4j, transitive & temporal authority paths, deterministic detections (`ABB-001..004`), incident timelines, DERIVED swarm coordination signals | Uninstrumented external SaaS actions, encrypted raw network payloads outside telemetry adapters, or legal chain-of-custody certification |
| **Cooperative Runtime Defense (Phase 4)** | Explicitly integrated MCP servers behind `GenericMcpSecurityGateway` (`stdio` and `Streamable HTTP`, MCP `2025-03-26` & `2024-11-05`) and Python/TypeScript SDK (`v0.5.0`) tool wrappers | Unmanaged agents, unintegrated tools, OS kernel syscalls, or downstream backends left network-accessible without `DurableReplayProtector` / internal service auth |
| **Operating Modes** | `OBSERVE` (default, non-interfering), `SHADOW` (non-interfering counterfactual evaluation), and isolated synthetic `APPROVAL` / `ENFORCE` (`enable_synthetic_active_enforcement=True` in non-production environments) | Production autonomous enforcement (`APP_ENV=production`, `ABB_DEPLOYMENT_PROFILE=production`, or `ABB_PRODUCTION_LOCK_SEAL=enforced` permanently locks active enforcement) |
| **Tenant Topology** | Single-tenant or isolated per-tenant deployments (`ABB_DEPLOYMENT_TOPOLOGY=single_tenant` or `isolated_per_tenant`) | Shared-database multi-tenant deployments (`shared_multi_tenant` is rejected fail-closed with `HTTP 503` due to single-tenant Neo4j `:Entity` constraint and SQLite detection/incident engines) |
| **Identity & Containment Adapters** | Durable PostgreSQL grant revocation, durable gateway tool/agent/delegation restrictions, and disposable labeled container/network quarantine (`abbx.managed=true`) | Live Microsoft Entra ID, Okta, or Cloudflare Access account revocation (contract-tested against local mocks only; `externally_validated=False`) and retroactive cancellation of already-dispatched downstream mutations |

---

## 2. Canonical Phase 1–4 Capability Matrix

| Phase & Capability | Designed | Implemented | Integrated | Durable | Unit Tested | Synthetic Integration Tested | Disposable Infra Verified | Externally Validated | Production Validated |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Phase 1:** Causal Agent Security Graph | Yes | Yes | Yes | Yes (PG16 + Neo4j 5) | Yes | Yes | Yes | No | No |
| **Phase 2:** Transitive & Temporal Authority Engine | Yes | Yes | Yes | Yes (PG16) | Yes | Yes | Yes | No | No |
| **Phase 3:** Swarm Intelligence & Signal Correlation | Yes | Yes | Yes | Yes | Yes | Yes | Yes | No | No |
| **Phase 4.1:** Restrict Agent | Yes | Yes | Yes (`GenericMcpSecurityGateway`) | Yes (`abb_durable_swarm_restrictions`) | Yes | Yes | Yes | No | No |
| **Phase 4.2:** Freeze Delegation | Yes | Yes | Yes (`GenericMcpSecurityGateway`) | Yes (`abb_durable_swarm_restrictions`) | Yes | Yes | Yes | No | No |
| **Phase 4.3:** Revoke Identity | Yes | Yes | Yes (Internal PG16 + Mock IdP) | Yes (`abb_defense_authority_revocations`) | Yes | Yes | Internal PG16 only | **No (Mock IdP only)** | No |
| **Phase 4.4:** Block Protected Tool | Yes | Yes | Yes (`GenericMcpSecurityGateway`) | Yes (`abb_durable_swarm_restrictions`) | Yes | Yes | Yes | No | No |
| **Phase 4.5:** Isolate Swarm Cluster | Yes | Yes | Yes (Disposable Docker/Network) | Yes | Yes | Yes | Yes (CI Linux Docker) | No | No |
| **Phase 4.6:** Preserve Forensic Evidence | Yes | Yes | Yes (Hash Ledger + Signed Checkpoints + CLI Export) | Yes (`abb_signed_evidence_checkpoints`) | Yes | Yes | Yes | No | No |

---

## 3. Supported Upgrade, Backup & Disaster Recovery Procedures

### Supported Upgrade Paths
- **Supported Forward Upgrades:** `v1.0.0` (`001_initial_security_events.sql`) -> `v1.2.0` -> `v1.3.0` -> `v1.4.0` -> `v1.5.0` -> `v1.6.0` / `v1.7.0` (`008_production_hardening_v160.sql`) via `python3 scripts/postgres_migrate.py --dsn "$DATABASE_URL" --directory infrastructure/postgres/migrations`.
- **Mandatory Pre-Upgrade Prerequisite:** Complete and verify both a PostgreSQL `pg_dump -Fc` backup and a Neo4j `neo4j-admin database dump` backup prior to running migrations.
- **Unsupported Downgrades:** Automated in-place SQL schema downgrades are **not** supported; rollback to an earlier minor/major schema requires restoring the pre-upgrade `pg_dump` and `neo4j-admin` backups into clean database instances.

### Actual Database Backup & Restore Commands
1. **PostgreSQL 16 Backup & Restore:**
   ```bash
   pg_dump -Fc -U agentbb -d agent_black_box -f abbx_pg16.dump
   pg_restore -U agentbb -d agent_black_box --no-owner --no-privileges abbx_pg16.dump
   ```
2. **Neo4j 5 Offline Consistent Dump & Load:**
   ```bash
   # Stop graph-builder and neo4j cleanly before offline dump/load in Neo4j Community Edition
   neo4j-admin database dump neo4j --to-path=/backups
   neo4j-admin database load neo4j --from-path=/backups --overwrite-destination=true
   ```
3. **Post-Restore Integrity Verification:**
   - Verify `/health` returns `HTTP 200` (`{"postgres": true, "neo4j": true}`).
   - Verify `/operator/v1/defense/ops/evidence-integrity` confirms `checkpoint_verification.valid == true` using the out-of-band checkpoint signing key.
   - Reconcile any interrupted in-flight journal rows via `ExecutionJournalManager.reconcile_interrupted_executions()` (`EXECUTION_STARTED -> OUTCOME_UNKNOWN`, zero automatic destructive retries).

---

## 4. Enterprise Identity Sandbox Validation Runbook (Requires Separate Founder Authorization — Gate `G15`)

> **STOP GATE:** Do **not** execute against live Microsoft Entra ID, Okta, or Cloudflare Access tenants without explicit written founder authorization and an isolated non-production sandbox tenant.

1. Provision a dedicated disposable non-production sandbox directory containing **only** synthetic test service principals / tokens.
2. Configure least-privilege sandbox credentials in an isolated secret store (never committed to Git):
   - **Entra ID:** `User.RevokeSessions.All`, `Application.ReadWrite.All` scoped to a dedicated test Administrative Unit.
   - **Okta:** Custom Admin Role (`okta.users.lifecycle.suspend`, `okta.users.sessions.manage`) scoped strictly to a `abbx-sandbox-agents` group.
   - **Cloudflare Access:** Scoped Account API Token with `Access: Service Tokens Write` on a disposable test account.
3. Measure actual token propagation latency (CAE vs. non-CAE JWT expiry window), HTTP `429 Retry-After` throttling, and manual credential re-issuance recovery.

---

## 5. Proposed Production-Representative Extended Shadow Evaluation Plan (Requires Separate Founder Authorization — Gate `G14`)

- Configuration templates prepared (not auto-started):
  - 14-day staging shadow evaluation: `configs/shadow-eval/staging-14d-template.json`
  - 30-day staging shadow evaluation: `configs/shadow-eval/staging-30d-template.json`
- Exit criteria before reconsidering production `OBSERVE` / `SHADOW` gates:
  1. Zero downstream tool outcome alterations (`shadow_noninterference_violations == 0`) across 14+ continuous days, including injected DB/network restarts.
  2. Complete tool-to-capability onboarding for all integrated MCP tools (eliminating unmapped-tool fail-closed false positives observed on held-out `crm.read_ticket` controls).
  3. Bounded memory, WAL, and disk retention growth verified across checkpoint restarts.
