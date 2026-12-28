-- Observability (Phase 5): metrics and alert routing.
--
-- Prometheus evaluates the alert rules and Alertmanager routes them; the
-- control plane receives the notifications (POST /v1/alerts/alertmanager)
-- and keeps one row per alert occurrence: the Alertmanager fingerprint
-- (its label set) and when it started. Alerts with audience 'tenant' are
-- shown to the tenant and audited under it, which delivers them to the
-- tenant's webhooks; 'platform' alerts are for platform operators only.

CREATE TABLE alerts (
    id uuid PRIMARY KEY,
    fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{1,64}$'),
    starts_at timestamptz NOT NULL,
    tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
    audience text NOT NULL CHECK (audience IN ('platform', 'tenant')),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    severity text NOT NULL CHECK (severity IN ('critical', 'warning', 'info')),
    status text NOT NULL CHECK (status IN ('firing', 'resolved')),
    summary text CHECK (summary IS NULL OR char_length(summary) <= 1000),
    description text CHECK (description IS NULL OR char_length(description) <= 4000),
    labels jsonb NOT NULL DEFAULT '{}'::jsonb,
    ends_at timestamptz,
    resolved_at timestamptz,
    notifications integer NOT NULL DEFAULT 1 CHECK (notifications > 0),
    last_received_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (fingerprint, starts_at),
    CHECK (audience = 'platform' OR tenant_id IS NOT NULL),
    CHECK ((status = 'resolved') = (resolved_at IS NOT NULL))
);

CREATE INDEX alerts_tenant_idx ON alerts (tenant_id, starts_at DESC) WHERE tenant_id IS NOT NULL;
CREATE INDEX alerts_firing_idx ON alerts (starts_at DESC) WHERE status = 'firing';
CREATE INDEX alerts_resolved_idx ON alerts (resolved_at) WHERE status = 'resolved';

-- Metrics count jobs that failed recently without scanning every job.
CREATE INDEX jobs_failed_recent_idx ON jobs (updated_at) WHERE status = 'failed';
