-- ABBX AI v1.4.0 Enterprise Identity, Multi-Tenant RBAC, Distributed Cache,
-- Shared Rate Limiting, Disposable Container/Network Isolation & Distributed Containment
-- Non-destructive, backward-compatible migration (preserves all v1.0–v1.3 forensic & defense rows).

-- 1. Tenants & Workspace Registry (Batch 13)
CREATE TABLE IF NOT EXISTS abb_tenants (
    tenant_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    legacy_single_tenant_migrated BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb
);

INSERT INTO abb_tenants (tenant_id, display_name, status, legacy_single_tenant_migrated)
VALUES ('tenant_default_eval', 'Default Single-Tenant Evaluation Workspace', 'ACTIVE', TRUE)
ON CONFLICT (tenant_id) DO NOTHING;

-- Non-destructive additive tenant_id columns on existing v1.2/v1.3 defense tables
ALTER TABLE IF EXISTS abb_defense_policies ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'tenant_default_eval';
ALTER TABLE IF EXISTS abb_defense_policy_versions ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'tenant_default_eval';
ALTER TABLE IF EXISTS abb_authority_grants ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'tenant_default_eval';
ALTER TABLE IF EXISTS abb_defense_decisions ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'tenant_default_eval';
ALTER TABLE IF EXISTS abb_defense_approval_requests ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'tenant_default_eval';
ALTER TABLE IF EXISTS abb_defense_execution_leases ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'tenant_default_eval';
ALTER TABLE IF EXISTS abb_defense_idempotency_ledger ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'tenant_default_eval';
ALTER TABLE IF EXISTS abb_defense_containment_actions ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'tenant_default_eval';
ALTER TABLE IF EXISTS abb_defense_evidence_references ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'tenant_default_eval';
ALTER TABLE IF EXISTS abb_execution_journal ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'tenant_default_eval';
ALTER TABLE IF EXISTS abb_mcp_servers ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'tenant_default_eval';
ALTER TABLE IF EXISTS abb_mcp_tool_bindings ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'tenant_default_eval';
ALTER TABLE IF EXISTS abb_shadow_eval_runs ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'tenant_default_eval';

CREATE INDEX IF NOT EXISTS idx_abb_decisions_tenant ON abb_defense_decisions (tenant_id, created_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_abb_grants_tenant ON abb_authority_grants (tenant_id, subject_identity_id);
CREATE INDEX IF NOT EXISTS idx_abb_journal_tenant ON abb_execution_journal (tenant_id, updated_at_utc DESC);

-- 2. Durable Tenant-Scoped Distributed Cache Generations (Batch 16)
CREATE TABLE IF NOT EXISTS abb_distributed_cache_generations (
    tenant_id TEXT NOT NULL,
    scope_name TEXT NOT NULL,
    generation BIGINT NOT NULL DEFAULT 1,
    updated_by_instance TEXT NOT NULL DEFAULT 'bootstrap',
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, scope_name)
);

-- 3. Durable Shared Distributed Rate-Limit Buckets (Batch 17)
CREATE TABLE IF NOT EXISTS abb_distributed_rate_limits (
    tenant_id TEXT NOT NULL,
    identity_key TEXT NOT NULL,
    endpoint_group TEXT NOT NULL,
    window_start_epoch BIGINT NOT NULL,
    request_count INTEGER NOT NULL DEFAULT 0,
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, identity_key, endpoint_group, window_start_epoch)
);

CREATE INDEX IF NOT EXISTS idx_abb_dist_rl_window ON abb_distributed_rate_limits (window_start_epoch);

-- 4. Enterprise Identity Security Operations Control Plane (Batch 7)
CREATE TABLE IF NOT EXISTS abb_identity_operations (
    operation_id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    operation_type TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    principal_kind TEXT NOT NULL,
    resource_scope TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    requested_role TEXT NOT NULL,
    approval_id TEXT,
    status TEXT NOT NULL,
    reversible BOOLEAN NOT NULL DEFAULT FALSE,
    provider_ack_id TEXT,
    propagation_note TEXT NOT NULL,
    externally_validated BOOLEAN NOT NULL DEFAULT FALSE,
    evidence_hash_sha256 TEXT NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at_utc TIMESTAMPTZ,
    UNIQUE (tenant_id, idempotency_key)
);

-- 5. Registered Disposable Workloads & Container/Network Isolation (Batches 8–11)
CREATE TABLE IF NOT EXISTS abb_managed_workloads (
    workload_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    container_id TEXT NOT NULL,
    image_ref TEXT NOT NULL,
    ownership_label TEXT NOT NULL,
    isolation_state TEXT NOT NULL DEFAULT 'ACTIVE',
    egress_policy_version INTEGER NOT NULL DEFAULT 1,
    registered_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS abb_network_egress_policies (
    policy_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    workload_id TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    default_action TEXT NOT NULL DEFAULT 'DENY',
    allowed_destinations_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_protocols_json JSONB NOT NULL DEFAULT '["tcp"]'::jsonb,
    expires_at_utc TIMESTAMPTZ,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. Distributed Multi-Gateway Containment Intents & Acknowledgments (Batches 18–20)
CREATE TABLE IF NOT EXISTS abb_distributed_containment_intents (
    intent_id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    scope_type TEXT NOT NULL,
    target_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    requested_by TEXT NOT NULL,
    requested_role TEXT NOT NULL,
    status TEXT NOT NULL,
    ack_summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    expires_at_utc TIMESTAMPTZ,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, idempotency_key)
);
