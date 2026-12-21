-- Agent Black Box v1.3.0 Generic MCP Runtime Defense Gateway, Execution Journal & Adapter Schema
-- Non-destructive, idempotent forward migration (PostgreSQL 16+).
-- Preserves all historical forensic tables and v1.2.0 runtime defense tables.

ALTER TABLE abb_defense_containment_actions
    ADD COLUMN IF NOT EXISTS containment_scope TEXT NOT NULL DEFAULT 'run';

ALTER TABLE abb_defense_containment_actions
    ADD COLUMN IF NOT EXISTS expires_at_utc TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_abb_defense_containment_active_expires
    ON abb_defense_containment_actions (status, expires_at_utc);

CREATE INDEX IF NOT EXISTS idx_abb_defense_leases_status_expires
    ON abb_defense_execution_leases (lease_id, status, expires_at_utc);

CREATE TABLE IF NOT EXISTS abb_mcp_servers (
    server_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    transport TEXT NOT NULL CHECK (transport IN ('stdio', 'streamable_http', 'both')),
    protocol_version TEXT NOT NULL DEFAULT '2025-03-26',
    endpoint_or_command TEXT NOT NULL DEFAULT '',
    trust_provenance TEXT NOT NULL DEFAULT 'explicit_admin_registration',
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
    registered_by TEXT NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS abb_mcp_tools (
    server_id TEXT NOT NULL REFERENCES abb_mcp_servers(server_id),
    tool_id TEXT NOT NULL,
    schema_sha256 TEXT NOT NULL,
    input_schema_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    operation TEXT NOT NULL,
    resource_scope TEXT NOT NULL,
    classification TEXT NOT NULL CHECK (
        classification IN ('READ_ONLY', 'STATE_MUTATING', 'DESTRUCTIVE_CRITICAL', 'EXTERNAL_DATA_EGRESS')
    ),
    required_capabilities_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    policy_id TEXT NOT NULL,
    bound_policy_version TEXT,
    registration_version INTEGER NOT NULL DEFAULT 1 CHECK (registration_version >= 1),
    trust_provenance TEXT NOT NULL DEFAULT 'explicit_admin_registration',
    sanitized_description TEXT NOT NULL DEFAULT '',
    untrusted_metadata_flags_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DRIFT_QUARANTINED', 'DISABLED')),
    registered_by TEXT NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (server_id, tool_id)
);

CREATE INDEX IF NOT EXISTS idx_abb_mcp_tools_policy_status
    ON abb_mcp_tools (policy_id, status);

CREATE TABLE IF NOT EXISTS abb_execution_journal (
    journal_id TEXT PRIMARY KEY,
    action_id TEXT NOT NULL UNIQUE,
    decision_id TEXT,
    approval_id TEXT,
    lease_id TEXT,
    downstream_idempotency_key TEXT NOT NULL UNIQUE,
    action_fingerprint_sha256 TEXT NOT NULL,
    run_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    agent_instance_id TEXT NOT NULL,
    server_id TEXT NOT NULL,
    tool_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (
        state IN (
            'RECEIVED',
            'AUTHORIZED',
            'AWAITING_APPROVAL',
            'EXECUTION_RESERVED',
            'EXECUTION_STARTED',
            'EXECUTION_CONFIRMED',
            'EXECUTION_FAILED',
            'OUTCOME_UNKNOWN',
            'DENIED'
        )
    ),
    is_destructive BOOLEAN NOT NULL DEFAULT FALSE,
    auto_retry_permitted BOOLEAN NOT NULL DEFAULT FALSE,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    reservation_expires_at_utc TIMESTAMPTZ,
    started_at_utc TIMESTAMPTZ,
    completed_at_utc TIMESTAMPTZ,
    outcome_summary TEXT NOT NULL DEFAULT '',
    reconciliation_status TEXT NOT NULL DEFAULT 'NONE',
    reconciliation_notes TEXT NOT NULL DEFAULT '',
    state_history_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_abb_execution_journal_state_updated
    ON abb_execution_journal (state, updated_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_abb_execution_journal_run_created
    ON abb_execution_journal (run_id, created_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_abb_execution_journal_reservation_exp
    ON abb_execution_journal (state, reservation_expires_at_utc);

CREATE TABLE IF NOT EXISTS abb_execution_outbox (
    outbox_id TEXT PRIMARY KEY,
    journal_id TEXT NOT NULL REFERENCES abb_execution_journal(journal_id),
    action_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    dispatched BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    dispatched_at_utc TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_abb_execution_outbox_undispatched
    ON abb_execution_outbox (dispatched, created_at_utc ASC);

CREATE TABLE IF NOT EXISTS abb_oidc_approval_jti_ledger (
    jti TEXT PRIMARY KEY,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    approval_id TEXT NOT NULL,
    action_fingerprint_sha256 TEXT NOT NULL,
    expires_at_utc TIMESTAMPTZ NOT NULL,
    consumed_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_abb_oidc_jti_expires
    ON abb_oidc_approval_jti_ledger (expires_at_utc);

CREATE TABLE IF NOT EXISTS abb_identity_revocation_adapter_records (
    adapter_record_id TEXT PRIMARY KEY,
    provider_id TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('CREDENTIAL', 'GRANT', 'SESSION')),
    target_id TEXT NOT NULL,
    subject_identity_id TEXT NOT NULL,
    action_type TEXT NOT NULL CHECK (
        action_type IN ('SUSPEND_CREDENTIAL', 'REVOKE_GRANT', 'INVALIDATE_SESSION', 'RECOVER_IDENTITY')
    ),
    ack_id TEXT NOT NULL UNIQUE,
    propagation_status TEXT NOT NULL CHECK (propagation_status IN ('ACKNOWLEDGED', 'PROPAGATED', 'RECOVERED')),
    actor_identity TEXT NOT NULL,
    reason TEXT NOT NULL,
    synthetic_only BOOLEAN NOT NULL DEFAULT TRUE,
    acknowledged_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    propagated_at_utc TIMESTAMPTZ,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_abb_identity_revocation_adapter_subject
    ON abb_identity_revocation_adapter_records (subject_identity_id, created_at_utc DESC);

CREATE TABLE IF NOT EXISTS abb_runtime_isolation_records (
    isolation_id TEXT PRIMARY KEY,
    adapter_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    worker_id TEXT NOT NULL,
    agent_instance_id TEXT NOT NULL,
    action_type TEXT NOT NULL CHECK (
        action_type IN (
            'PAUSE_TASKS',
            'DENY_PROTECTED_TOOLS',
            'FREEZE_DELEGATION',
            'QUARANTINE_TASK_QUEUE',
            'RESUME_EXECUTION'
        )
    ),
    status TEXT NOT NULL CHECK (status IN ('ISOLATED', 'RESUMED')),
    ack_id TEXT NOT NULL UNIQUE,
    quarantined_queue_id TEXT,
    actor_identity TEXT NOT NULL,
    reason TEXT NOT NULL,
    cooperative_only BOOLEAN NOT NULL DEFAULT TRUE,
    evidence_summary TEXT NOT NULL DEFAULT '',
    acknowledged_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resumed_at_utc TIMESTAMPTZ,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_abb_runtime_isolation_worker_status
    ON abb_runtime_isolation_records (worker_id, status, created_at_utc DESC);

CREATE TABLE IF NOT EXISTS abb_shadow_evaluation_runs (
    eval_run_id TEXT PRIMARY KEY,
    schedule_name TEXT NOT NULL,
    configured_duration_seconds DOUBLE PRECISION NOT NULL,
    actual_elapsed_seconds DOUBLE PRECISION NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('RUNNING', 'PAUSED_CHECKPOINT', 'COMPLETED')),
    total_evaluated INTEGER NOT NULL DEFAULT 0,
    legitimate_count INTEGER NOT NULL DEFAULT 0,
    violation_count INTEGER NOT NULL DEFAULT 0,
    fp_count INTEGER NOT NULL DEFAULT 0,
    fn_count INTEGER NOT NULL DEFAULT 0,
    approval_escalations INTEGER NOT NULL DEFAULT 0,
    policy_drift_events INTEGER NOT NULL DEFAULT 0,
    evidence_complete_count INTEGER NOT NULL DEFAULT 0,
    checkpoint_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    started_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_abb_shadow_eval_runs_updated
    ON abb_shadow_evaluation_runs (updated_at_utc DESC);
