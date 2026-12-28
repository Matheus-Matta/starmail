-- Optimistic concurrency: every mutable aggregate carries a monotonically
-- increasing version that is exposed as an ETag and checked via If-Match.
ALTER TABLE tenants ADD COLUMN version bigint NOT NULL DEFAULT 1;
ALTER TABLE tenants DROP CONSTRAINT tenants_status_check;
ALTER TABLE tenants ADD CONSTRAINT tenants_status_check
    CHECK (status IN ('provisioning', 'active', 'suspended', 'deleting', 'deleted', 'failed'));

ALTER TABLE domains ADD COLUMN version bigint NOT NULL DEFAULT 1;
ALTER TABLE domains ADD COLUMN verified_at timestamptz;
ALTER TABLE domains ADD COLUMN last_checked_at timestamptz;
ALTER TABLE domains ADD COLUMN cell_object_id text;
ALTER TABLE domains DROP CONSTRAINT domains_status_check;
ALTER TABLE domains ADD CONSTRAINT domains_status_check
    CHECK (status IN ('pending_verification', 'verified', 'active', 'failed', 'disabled'));

-- Jobs may target a specific resource and carry an opaque payload. Secrets
-- inside a payload are sealed with the control-plane master key and bound to
-- the owning tenant; they are wiped when the job reaches a terminal state.
ALTER TABLE jobs ADD COLUMN resource_id uuid;
ALTER TABLE jobs ADD COLUMN payload jsonb NOT NULL DEFAULT '{}'::jsonb;
CREATE INDEX jobs_tenant_active_idx
    ON jobs (tenant_id, created_at, id)
    WHERE status IN ('pending', 'running');

CREATE TABLE mailboxes (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    domain_id uuid NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    local_part text NOT NULL,
    address text NOT NULL,
    display_name text,
    status text NOT NULL DEFAULT 'provisioning'
        CHECK (status IN ('provisioning', 'active', 'disabled', 'deleting', 'deleted', 'failed')),
    quota_bytes bigint NOT NULL CHECK (quota_bytes > 0),
    used_bytes bigint CHECK (used_bytes IS NULL OR used_bytes >= 0),
    usage_observed_at timestamptz,
    cell_object_id text,
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (address = lower(address)),
    CHECK (local_part = lower(local_part))
);

CREATE UNIQUE INDEX mailboxes_live_address_idx
    ON mailboxes (address) WHERE status <> 'deleted';
CREATE INDEX mailboxes_tenant_idx ON mailboxes (tenant_id, created_at, id);
CREATE INDEX mailboxes_domain_idx ON mailboxes (domain_id);

-- Per-tenant secrets (for example the cell administrator credential), sealed
-- with XChaCha20-Poly1305. The tenant id and purpose are authenticated data,
-- so a ciphertext cannot be replayed into another tenant.
CREATE TABLE tenant_secrets (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    purpose text NOT NULL CHECK (purpose IN ('cell_admin')),
    sealed text NOT NULL,
    generation integer NOT NULL DEFAULT 1 CHECK (generation > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    rotated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, purpose)
);

CREATE TABLE tenant_quotas (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    max_domains integer NOT NULL CHECK (max_domains >= 0),
    max_mailboxes integer NOT NULL CHECK (max_mailboxes >= 0),
    max_storage_bytes bigint NOT NULL CHECK (max_storage_bytes >= 0),
    default_mailbox_quota_bytes bigint NOT NULL CHECK (default_mailbox_quota_bytes > 0),
    soft_limit_percent integer NOT NULL DEFAULT 80
        CHECK (soft_limit_percent BETWEEN 1 AND 100),
    version bigint NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO tenant_quotas
    (tenant_id, max_domains, max_mailboxes, max_storage_bytes, default_mailbox_quota_bytes)
SELECT id,
       CASE plan WHEN 'enterprise' THEN 100 WHEN 'business' THEN 10 ELSE 3 END,
       CASE plan WHEN 'enterprise' THEN 5000 WHEN 'business' THEN 250 ELSE 25 END,
       CASE plan WHEN 'enterprise' THEN 21990232555520 WHEN 'business' THEN 1099511627776
                 ELSE 53687091200 END,
       CASE plan WHEN 'enterprise' THEN 26843545600 WHEN 'business' THEN 5368709120
                 ELSE 2147483648 END
FROM tenants
ON CONFLICT DO NOTHING;

-- Append-only usage samples collected from the data plane. Only metadata
-- (counters and byte totals) is stored; message content is never read.
CREATE TABLE usage_samples (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    mailbox_id uuid,
    metric text NOT NULL CHECK (metric IN ('mailbox_storage_bytes', 'tenant_storage_bytes')),
    value bigint NOT NULL CHECK (value >= 0),
    observed_at timestamptz NOT NULL,
    job_id uuid,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX usage_samples_tenant_idx ON usage_samples (tenant_id, metric, observed_at DESC);
CREATE UNIQUE INDEX usage_samples_job_dedupe_idx
    ON usage_samples (job_id, metric, mailbox_id) NULLS NOT DISTINCT
    WHERE job_id IS NOT NULL;

CREATE FUNCTION starmail_reject_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER usage_samples_append_only
    BEFORE UPDATE OR DELETE ON usage_samples
    FOR EACH ROW EXECUTE FUNCTION starmail_reject_mutation();

-- Audit events are immutable. Tenants are tombstoned, never hard-deleted, so
-- the ON DELETE SET NULL foreign key never needs to rewrite history.
CREATE TRIGGER audit_events_append_only
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION starmail_reject_mutation();
