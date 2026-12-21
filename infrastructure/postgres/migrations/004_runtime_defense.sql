-- Agent Black Box v1.2.0 Runtime Defense Persistent Storage Schema
-- Non-destructive, idempotent forward migration (PostgreSQL 16+).
-- Preserves all historical forensic tables (security_events, invoices, audit_events).

CREATE TABLE IF NOT EXISTS abb_defense_policies (
    policy_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL,
    retention_days INTEGER NOT NULL DEFAULT 90 CHECK (retention_days >= 1 AND retention_days <= 3650),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS abb_defense_policy_versions (
    policy_id TEXT NOT NULL REFERENCES abb_defense_policies(policy_id),
    policy_version TEXT NOT NULL,
    lifecycle_state TEXT NOT NULL CHECK (lifecycle_state IN ('DRAFT', 'VALIDATED', 'ACTIVE', 'DISABLED')),
    integrity_sha256 TEXT NOT NULL,
    bundle_json JSONB NOT NULL,
    created_by TEXT NOT NULL,
    validated_at_utc TIMESTAMPTZ,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (policy_id, policy_version)
);

CREATE INDEX IF NOT EXISTS idx_abb_defense_policy_versions_state
    ON abb_defense_policy_versions (policy_id, lifecycle_state);

CREATE TABLE IF NOT EXISTS abb_defense_policy_activations (
    activation_id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    previous_version TEXT,
    action_type TEXT NOT NULL CHECK (action_type IN ('ACTIVATE', 'DISABLE')),
    actor_identity TEXT NOT NULL,
    reason TEXT NOT NULL,
    activated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (policy_id, policy_version) REFERENCES abb_defense_policy_versions(policy_id, policy_version)
);

CREATE INDEX IF NOT EXISTS idx_abb_defense_policy_activations_policy_ts
    ON abb_defense_policy_activations (policy_id, activated_at_utc DESC);

CREATE TABLE IF NOT EXISTS abb_defense_policy_rollbacks (
    rollback_id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL REFERENCES abb_defense_policies(policy_id),
    from_version TEXT NOT NULL,
    to_version TEXT NOT NULL,
    actor_identity TEXT NOT NULL,
    reason TEXT NOT NULL,
    rolled_back_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_abb_defense_policy_rollbacks_policy_ts
    ON abb_defense_policy_rollbacks (policy_id, rolled_back_at_utc DESC);

CREATE TABLE IF NOT EXISTS abb_authority_grants (
    grant_id TEXT PRIMARY KEY,
    issuer_id TEXT NOT NULL,
    subject_identity_id TEXT NOT NULL,
    agent_definition_id TEXT,
    run_scope TEXT,
    session_scope TEXT,
    capabilities_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_tools_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_operations_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    resource_scopes_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_destinations_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    explicit_deny_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    parent_grant_id TEXT REFERENCES abb_authority_grants(grant_id),
    max_delegation_depth INTEGER NOT NULL DEFAULT 1 CHECK (max_delegation_depth >= 0 AND max_delegation_depth <= 10),
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
    issued_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at_utc TIMESTAMPTZ NOT NULL,
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_abb_authority_grants_subject_status
    ON abb_authority_grants (subject_identity_id, status);

CREATE TABLE IF NOT EXISTS abb_authority_revocations (
    revocation_id TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL REFERENCES abb_authority_grants(grant_id),
    action_type TEXT NOT NULL CHECK (action_type IN ('REVOKE', 'SUSPEND', 'RESUME')),
    actor_identity TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_abb_authority_revocations_grant_ts
    ON abb_authority_revocations (grant_id, created_at_utc DESC);

CREATE TABLE IF NOT EXISTS abb_defense_decisions (
    decision_id TEXT PRIMARY KEY,
    action_id TEXT NOT NULL UNIQUE,
    idempotency_key TEXT NOT NULL,
    run_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    agent_instance_id TEXT NOT NULL,
    agent_definition_id TEXT NOT NULL,
    service_identity_id TEXT,
    grant_id TEXT,
    requested_tool TEXT NOT NULL,
    requested_operation TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    tool_sensitivity_tier TEXT NOT NULL,
    operating_mode TEXT NOT NULL CHECK (operating_mode IN ('OBSERVE', 'SHADOW', 'APPROVAL', 'ENFORCE')),
    decision TEXT NOT NULL CHECK (decision IN ('ALLOW', 'FLAG', 'REQUIRE_APPROVAL', 'BLOCK', 'OBSERVED_ONLY')),
    simulated_only BOOLEAN NOT NULL DEFAULT TRUE,
    enforced BOOLEAN NOT NULL DEFAULT FALSE,
    non_overridable BOOLEAN NOT NULL DEFAULT FALSE,
    policy_id TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    policy_integrity_sha256 TEXT NOT NULL,
    action_fingerprint_sha256 TEXT NOT NULL,
    matched_rule_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    reason_codes_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    authority_provenance_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    swarm_context_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    evidence_posture TEXT NOT NULL,
    evidence_complete BOOLEAN NOT NULL DEFAULT TRUE,
    is_duplicate_replay BOOLEAN NOT NULL DEFAULT FALSE,
    engine_degraded BOOLEAN NOT NULL DEFAULT FALSE,
    evaluation_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    actual_execution_outcome TEXT NOT NULL DEFAULT 'PENDING',
    backend_mutated BOOLEAN NOT NULL DEFAULT FALSE,
    approval_id TEXT,
    lease_id TEXT,
    incident_id TEXT,
    disclosure TEXT NOT NULL DEFAULT '',
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_abb_defense_decisions_created_id
    ON abb_defense_decisions (created_at_utc DESC, decision_id DESC);
CREATE INDEX IF NOT EXISTS idx_abb_defense_decisions_run_ts
    ON abb_defense_decisions (run_id, created_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_abb_defense_decisions_agent_ts
    ON abb_defense_decisions (agent_instance_id, created_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_abb_defense_decisions_mode_decision
    ON abb_defense_decisions (operating_mode, decision, created_at_utc DESC);

CREATE TABLE IF NOT EXISTS abb_defense_idempotency_ledger (
    idempotency_key TEXT PRIMARY KEY,
    action_id TEXT NOT NULL UNIQUE,
    decision_id TEXT NOT NULL REFERENCES abb_defense_decisions(decision_id),
    action_fingerprint_sha256 TEXT NOT NULL,
    agent_instance_id TEXT NOT NULL,
    service_identity_id TEXT,
    session_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    requested_tool TEXT NOT NULL,
    requested_operation TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    expires_at_utc TIMESTAMPTZ NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_abb_defense_idempotency_expires
    ON abb_defense_idempotency_ledger (expires_at_utc);

CREATE TABLE IF NOT EXISTS abb_defense_approval_requests (
    approval_id TEXT PRIMARY KEY,
    decision_id TEXT NOT NULL REFERENCES abb_defense_decisions(decision_id),
    action_id TEXT NOT NULL UNIQUE,
    run_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    requested_by_agent TEXT NOT NULL,
    service_identity_id TEXT,
    requested_tool TEXT NOT NULL,
    requested_operation TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    action_fingerprint_sha256 TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    grant_id TEXT,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED', 'CONSUMED')),
    non_overridable BOOLEAN NOT NULL DEFAULT FALSE,
    reason_codes_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    envelope_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    expires_at_utc TIMESTAMPTZ NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_abb_defense_approvals_status_ts
    ON abb_defense_approval_requests (status, created_at_utc DESC, approval_id DESC);
CREATE INDEX IF NOT EXISTS idx_abb_defense_approvals_run_ts
    ON abb_defense_approval_requests (run_id, created_at_utc DESC);

CREATE TABLE IF NOT EXISTS abb_defense_approval_decisions (
    approval_decision_id TEXT PRIMARY KEY,
    approval_id TEXT NOT NULL REFERENCES abb_defense_approval_requests(approval_id),
    approver_identity TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('APPROVED', 'REJECTED', 'CANCELLED')),
    reason TEXT NOT NULL,
    action_fingerprint_sha256 TEXT NOT NULL,
    decided_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_abb_defense_approval_decisions_approval
    ON abb_defense_approval_decisions (approval_id, decided_at_utc DESC);

CREATE TABLE IF NOT EXISTS abb_defense_execution_leases (
    lease_id TEXT PRIMARY KEY,
    decision_id TEXT NOT NULL REFERENCES abb_defense_decisions(decision_id),
    approval_id TEXT REFERENCES abb_defense_approval_requests(approval_id),
    action_id TEXT NOT NULL,
    action_fingerprint_sha256 TEXT NOT NULL,
    agent_instance_id TEXT NOT NULL,
    service_identity_id TEXT,
    session_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    requested_tool TEXT NOT NULL,
    requested_operation TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    lease_token_sha256 TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('ISSUED', 'CONSUMED', 'EXPIRED', 'REVOKED')),
    issued_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at_utc TIMESTAMPTZ NOT NULL,
    consumed_at_utc TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_abb_defense_leases_action_status
    ON abb_defense_execution_leases (action_id, status);

CREATE TABLE IF NOT EXISTS abb_defense_containment_actions (
    containment_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('AGENT', 'GRANT', 'DELEGATION', 'SWARM_CLUSTER')),
    target_id TEXT NOT NULL,
    action_type TEXT NOT NULL CHECK (
        action_type IN (
            'RESTRICT_CAPABILITIES',
            'SUSPEND_GRANT',
            'FREEZE_DELEGATION',
            'RESUME_AGENT',
            'RECOMMEND_CONTAINMENT'
        )
    ),
    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'RESUMED', 'ADVISORY')),
    restricted_capabilities_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    affected_agents_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    reason_codes_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    swarm_evidence_status TEXT NOT NULL DEFAULT 'VERIFIED',
    initiated_by TEXT NOT NULL,
    synthetic_only BOOLEAN NOT NULL DEFAULT TRUE,
    notes TEXT NOT NULL DEFAULT '',
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resumed_at_utc TIMESTAMPTZ,
    resumed_by TEXT
);

CREATE INDEX IF NOT EXISTS idx_abb_defense_containment_target_status
    ON abb_defense_containment_actions (target_type, target_id, status, created_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_abb_defense_containment_run_ts
    ON abb_defense_containment_actions (run_id, created_at_utc DESC, containment_id DESC);

CREATE TABLE IF NOT EXISTS abb_defense_evidence_references (
    reference_id TEXT PRIMARY KEY,
    decision_id TEXT REFERENCES abb_defense_decisions(decision_id),
    approval_id TEXT REFERENCES abb_defense_approval_requests(approval_id),
    containment_id TEXT REFERENCES abb_defense_containment_actions(containment_id),
    run_id TEXT NOT NULL,
    event_id TEXT,
    incident_id TEXT,
    audit_id TEXT,
    evidence_class TEXT NOT NULL,
    integrity TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_abb_defense_evidence_decision
    ON abb_defense_evidence_references (decision_id, created_at_utc ASC);
CREATE INDEX IF NOT EXISTS idx_abb_defense_evidence_run
    ON abb_defense_evidence_references (run_id, created_at_utc ASC);
