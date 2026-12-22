-- ABBX AI v1.5.0: Machine-Speed Swarm Containment, Temporal Authority & Verified Response Schema
-- Non-destructive additive migration preserving all v1.0.0-v1.4.0 forensic and runtime defense tables.

CREATE TABLE IF NOT EXISTS abb_swarm_correlations (
    correlation_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    involved_agents_json JSONB NOT NULL,
    observed_relationships_json JSONB NOT NULL,
    inferred_relationships_json JSONB NOT NULL,
    coordinated_violation_detected BOOLEAN NOT NULL DEFAULT FALSE,
    evidence_confidence TEXT NOT NULL,
    evidence_refs_json JSONB NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_abb_swarm_corr_tenant_run ON abb_swarm_correlations (tenant_id, run_id, created_at_utc DESC);

CREATE TABLE IF NOT EXISTS abb_temporal_authority_events (
    event_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    effective_at_utc TIMESTAMPTZ NOT NULL,
    grant_id TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    issuer_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    recorded_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_abb_temp_auth_tenant_time ON abb_temporal_authority_events (tenant_id, effective_at_utc ASC);

CREATE TABLE IF NOT EXISTS abb_swarm_containment_policies (
    policy_id TEXT NOT NULL,
    version TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    policy_json JSONB NOT NULL,
    policy_hash_sha256 TEXT NOT NULL,
    activated_by TEXT NOT NULL,
    activated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, policy_id, version)
);

CREATE TABLE IF NOT EXISTS abb_verified_containment_executions (
    execution_id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    plan_id TEXT NOT NULL,
    plan_fingerprint_sha256 TEXT NOT NULL,
    state TEXT NOT NULL,
    state_history_json JSONB NOT NULL,
    target_agents_json JSONB NOT NULL,
    verified_targets_json JSONB NOT NULL,
    unreachable_targets_json JSONB NOT NULL,
    collateral_impact_json JSONB NOT NULL,
    latency_breakdown_json JSONB NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_abb_vcex_tenant_state ON abb_verified_containment_executions (tenant_id, state, updated_at_utc DESC);

CREATE TABLE IF NOT EXISTS abb_containment_evidence_chain (
    seq BIGSERIAL PRIMARY KEY,
    entry_id TEXT UNIQUE NOT NULL,
    tenant_id TEXT NOT NULL,
    execution_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    prev_hash_sha256 TEXT NOT NULL,
    entry_hash_sha256 TEXT NOT NULL,
    recorded_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_abb_evchain_tenant_exec ON abb_containment_evidence_chain (tenant_id, execution_id, seq ASC);
