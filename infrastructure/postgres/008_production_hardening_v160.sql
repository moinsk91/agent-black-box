-- ABBX AI v1.6.0: Production Hardening, Durable Replay, Durable Swarm State, Outbox DLQ, Indexes & Signed Checkpoints
-- Non-destructive additive migration preserving all v1.0.0-v1.5.0 forensic and runtime defense tables.

-- Batch 8: Composite hot-path indexes for tenant-scoped queries, journal reconciliation, and outbox processing
CREATE INDEX IF NOT EXISTS idx_abb_decisions_run_agent_created
    ON abb_defense_decisions (run_id, agent_instance_id, created_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_abb_journal_state_reservation
    ON abb_execution_journal (state, reservation_expires_at_utc);
CREATE INDEX IF NOT EXISTS idx_abb_outbox_pending_created
    ON abb_execution_outbox (dispatched, created_at_utc ASC) WHERE dispatched = FALSE;
CREATE INDEX IF NOT EXISTS idx_abb_leases_action_status
    ON abb_defense_execution_leases (action_id, status);

-- Batch 6: Transactional Outbox Dead-Letter Queue (never silently drops security-critical events)
CREATE TABLE IF NOT EXISTS abb_execution_outbox_dlq (
    dlq_id TEXT PRIMARY KEY,
    outbox_id TEXT UNIQUE NOT NULL,
    journal_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    attempt_count INTEGER NOT NULL,
    last_error TEXT NOT NULL,
    dead_lettered_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_abb_outbox_dlq_created ON abb_execution_outbox_dlq (dead_lettered_at_utc DESC);

-- Batch 10: Multi-Instance Durable Gateway Replay Nonce Store
CREATE TABLE IF NOT EXISTS abb_gateway_replay_nonces (
    tenant_id TEXT NOT NULL,
    gateway_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    key_id TEXT NOT NULL DEFAULT 'k1',
    http_method TEXT NOT NULL,
    destination TEXT NOT NULL,
    request_body_sha256 TEXT NOT NULL,
    verified_principal TEXT NOT NULL,
    issued_at_epoch BIGINT NOT NULL,
    expires_at_utc TIMESTAMPTZ NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, gateway_id, nonce)
);
CREATE INDEX IF NOT EXISTS idx_abb_replay_nonces_expires ON abb_gateway_replay_nonces (expires_at_utc);

-- Batch 11: Durable Shared Swarm Restrictions (Delegation Freeze, Agent Restriction, Tool Circuit Breaker)
CREATE TABLE IF NOT EXISTS abb_durable_swarm_restrictions (
    restriction_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    restriction_kind TEXT NOT NULL,
    target_agent_id TEXT,
    target_tool_id TEXT,
    target_session_id TEXT,
    target_resource_id TEXT,
    payload_json JSONB NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    enforced_by_gateways_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    expires_at_utc TIMESTAMPTZ NOT NULL,
    created_by TEXT NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_abb_durable_swarm_rest_lookup
    ON abb_durable_swarm_restrictions (tenant_id, restriction_kind, active, expires_at_utc);

-- Batch 20: Verifiable Signed Evidence Checkpoints (detects truncation and full-chain replacement)
CREATE TABLE IF NOT EXISTS abb_signed_evidence_checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    up_to_seq BIGINT NOT NULL,
    head_hash_sha256 TEXT NOT NULL,
    key_id TEXT NOT NULL,
    signature_alg TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_abb_evidence_ckpt_tenant_seq
    ON abb_signed_evidence_checkpoints (tenant_id, up_to_seq DESC);
