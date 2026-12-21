# Runtime Defense PostgreSQL Schema & Rollback Guide (`004_runtime_defense.sql`)

**Project:** Agent Black Box (ABBX AI) — `v1.2.0` Runtime Defense Branch (`feature/v1.2.0-runtime-defense`)  
**License:** Apache-2.0

## 1. Overview & Non-Destructive Guarantee

Migration `004_runtime_defense.sql` adds persistent storage for the ABBX Runtime Defense Engine in PostgreSQL 16+ while leaving all existing forensic and synthetic accounting tables (`security_events`, `invoices`, `audit_events`, `edge_rate_limit_buckets`, and `agentbb_schema_migrations`) completely untouched:

1. `abb_defense_policies` — Logical policy containers and retention configuration (`retention_days`, default `90`).
2. `abb_defense_policy_versions` — Immutable policy bundle snapshots (`DRAFT`, `VALIDATED`, `ACTIVE`, `DISABLED`) with SHA-256 integrity hashes.
3. `abb_defense_policy_activations` — Append-only audit log of policy activations and deactivations.
4. `abb_defense_policy_rollbacks` — Append-only audit log of administrative policy version rollbacks.
5. `abb_authority_grants` — Trusted authority grant registry with delegation depth limits, capability/tool/resource scopes, and explicit deny rules.
6. `abb_authority_revocations` — Append-only audit log of grant revocations, suspensions, and resumptions.
7. `abb_defense_decisions` — Persistent counterfactual (`SHADOW`) and controlled synthetic enforcement (`APPROVAL` / `ENFORCE`) decision ledger with separate `simulated_only`, `enforced`, `actual_execution_outcome`, and `backend_mutated` fields.
8. `abb_defense_idempotency_ledger` — Transactional action-deduplication and replay-protection ledger (`UNIQUE (action_id)`, `PRIMARY KEY (idempotency_key)`).
9. `abb_defense_approval_requests` — Human approval lifecycle queue (`PENDING`, `APPROVED`, `REJECTED`, `EXPIRED`, `CANCELLED`, `CONSUMED`) bound to `action_fingerprint_sha256`.
10. `abb_defense_approval_decisions` — Append-only human approver verdict audit records.
11. `abb_defense_execution_leases` — Single-use, short-lived pre-execution authorization leases (`lease_token_sha256` unique hash).
12. `abb_defense_containment_actions` — Cooperative synthetic agent capability restrictions, grant suspensions, delegation freezes, resumptions, and swarm containment recommendations.
13. `abb_defense_evidence_references` — Cross-references linking runtime defense decisions, approvals, and containment actions to canonical forensic `event_id`, `incident_id`, and `audit_id` records.

## 2. Applying the Migration (Isolated Dev / CI Only)

```bash
python3 scripts/postgres_migrate.py --dsn "$POSTGRES_DSN"
```

Every statement in `004_runtime_defense.sql` uses `CREATE TABLE IF NOT EXISTS` and `CREATE INDEX IF NOT EXISTS`, making re-execution idempotent.

## 3. Bounded Retention Policy

- Operational runtime defense tables (`abb_defense_idempotency_ledger`, expired `abb_defense_execution_leases`) support bounded retention cleanup (`retention_days` configured per policy, default `90` days) via explicit administrative maintenance calls.
- Historical forensic evidence in `security_events`, `abb_defense_decisions`, `abb_defense_approval_decisions`, `abb_defense_policy_activations`, `abb_defense_policy_rollbacks`, and `abb_authority_revocations` is **never automatically purged**.

## 4. Controlled Rollback Procedure (Isolated Dev / CI Environments)

Because `v1.2.0` adds new `abb_*` tables without altering existing `v1.0.0` / `v1.1.0` columns or foreign keys:

1. **Zero-Downtime Application Rollback (Recommended):**
   - Revert application containers to `v1.0.0` or `v1.1.0` (`MCP_RUNTIME_DEFENSE_MODE=observe` / `MCP_CONTAINMENT_MODE=disabled`).
   - Existing `v1.0.0` / `v1.1.0` services ignore the `abb_*` tables completely, preserving recorded shadow/test audit history for post-mortem inspection.
2. **Isolated Test Schema Teardown (Disposable CI Databases Only):**
   - In disposable CI environments, destroy the isolated Compose stack (`docker compose down -v --remove-orphans`) rather than running destructive schema teardown against shared databases.
