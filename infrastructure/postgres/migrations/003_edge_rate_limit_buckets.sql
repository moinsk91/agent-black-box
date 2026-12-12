-- F04 hardening: schema ownership belongs to explicit migrations, not runtime startup.
-- Extracted from the previously validated rate-limit runtime DDL.

CREATE TABLE IF NOT EXISTS edge_rate_limit_buckets (
                    scope TEXT NOT NULL,
                    bucket_hash TEXT NOT NULL,
                    window_start BIGINT NOT NULL,
                    request_count INTEGER NOT NULL,
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (scope, bucket_hash)
                );

CREATE INDEX IF NOT EXISTS idx_edge_rate_limit_window
                ON edge_rate_limit_buckets (window_start);
