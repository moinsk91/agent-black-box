CREATE TABLE IF NOT EXISTS accounting_invoices (
    invoice_id TEXT PRIMARY KEY,
    customer TEXT NOT NULL,
    amount_cents BIGINT NOT NULL CHECK (amount_cents >= 0),
    currency TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'deleted')),
    sensitivity DOUBLE PRECISION NOT NULL CHECK (sensitivity >= 0 AND sensitivity <= 1),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS accounting_audit (
    id BIGSERIAL PRIMARY KEY,
    audit_id TEXT NOT NULL UNIQUE,
    audit_timestamp TIMESTAMPTZ NOT NULL,
    source TEXT NOT NULL,
    actor_identity_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    result TEXT NOT NULL,
    run_id TEXT NULL,
    request_id TEXT NULL,
    before_state JSONB NULL,
    after_state JSONB NULL,
    previous_hash TEXT NULL,
    record_hash TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_accounting_audit_resource_time
    ON accounting_audit (resource_id, audit_timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_accounting_audit_run_time
    ON accounting_audit (run_id, audit_timestamp DESC)
    WHERE run_id IS NOT NULL;

INSERT INTO accounting_invoices (
    invoice_id, customer, amount_cents, currency, status,
    sensitivity, created_at, updated_at
) VALUES (
    '7281', 'Example Corp', 1845000, 'USD', 'active',
    0.92, '2026-09-03T10:00:00Z', '2026-09-03T10:00:00Z'
)
ON CONFLICT (invoice_id) DO NOTHING;
