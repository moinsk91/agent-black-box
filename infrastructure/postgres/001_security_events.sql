CREATE TABLE IF NOT EXISTS security_events (
    id BIGSERIAL PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    schema_version TEXT NOT NULL,
    event_type TEXT NOT NULL,
    event_timestamp TIMESTAMPTZ NOT NULL,
    run_id TEXT NOT NULL,
    task_id TEXT NULL,
    agent_instance_id TEXT NULL,
    parent_agent_id TEXT NULL,
    human_principal_id TEXT NULL,
    evidence_source TEXT NOT NULL,
    evidence_class TEXT NOT NULL,
    payload JSONB NOT NULL,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_events_run_time
    ON security_events (run_id, event_timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_security_events_agent_time
    ON security_events (agent_instance_id, event_timestamp DESC)
    WHERE agent_instance_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_security_events_type_time
    ON security_events (event_type, event_timestamp DESC);
