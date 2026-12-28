-- Backups, restores, legal holds and backup retention (Phase 5).
--
-- `backup_policy` holds the tenant's schedule and retention
-- (`model::BackupPolicy`); `{}` means the defaults (no schedule, 30 days).
--
-- A backup row's `sealed_key` is the only copy of the key its file is
-- encrypted with. Deleting a backup erases that key in the same transaction
-- (cryptographic erasure); the worker removes the file afterwards and
-- clears `storage_key` once it is gone.

ALTER TABLE tenants
    ADD COLUMN backup_policy jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(backup_policy) = 'object');

CREATE TABLE backups (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    trigger text NOT NULL CHECK (trigger IN ('manual', 'scheduled', 'pre_restore')),
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'running', 'completed', 'failed', 'deleted')),
    requested_by text NOT NULL,
    -- The restore job that took this safety backup, so a retried restore
    -- does not take another one.
    source_job_id uuid,
    storage_key text,
    sealed_key text,
    size_bytes bigint CHECK (size_bytes IS NULL OR size_bytes >= 0),
    plaintext_bytes bigint CHECK (plaintext_bytes IS NULL OR plaintext_bytes >= 0),
    sha256 text CHECK (sha256 IS NULL OR sha256 ~ '^[0-9a-f]{64}$'),
    image text,
    error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    completed_at timestamptz,
    expires_at timestamptz,
    deleted_at timestamptz,
    deleted_by text,
    restored_at timestamptz,
    CHECK (status <> 'completed' OR (sealed_key IS NOT NULL AND storage_key IS NOT NULL
        AND sha256 IS NOT NULL AND completed_at IS NOT NULL)),
    CHECK (status <> 'deleted' OR sealed_key IS NULL)
);

CREATE INDEX backups_tenant_created_idx ON backups (tenant_id, created_at DESC, id DESC);
CREATE INDEX backups_expiry_idx ON backups (expires_at) WHERE status = 'completed';
CREATE INDEX backups_files_to_remove_idx ON backups (deleted_at)
    WHERE status IN ('deleted', 'failed') AND storage_key IS NOT NULL;
CREATE UNIQUE INDEX backups_one_safety_backup_per_job_idx ON backups (source_job_id)
    WHERE source_job_id IS NOT NULL;

CREATE TABLE legal_holds (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    -- NULL: the whole tenant. Otherwise one mailbox, which cannot be
    -- deleted while the hold is active. No foreign key: a released hold
    -- stays on record after its mailbox (or the tenant) is gone.
    mailbox_id uuid,
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
    case_reference text CHECK (case_reference IS NULL OR char_length(case_reference) BETWEEN 1 AND 120),
    placed_by text NOT NULL,
    -- Placed by a platform administrator: only one can release it.
    placed_by_platform boolean NOT NULL DEFAULT false,
    placed_at timestamptz NOT NULL DEFAULT now(),
    released_by text,
    released_at timestamptz,
    release_reason text CHECK (release_reason IS NULL OR char_length(release_reason) BETWEEN 1 AND 500),
    CHECK ((released_at IS NULL) = (released_by IS NULL))
);

CREATE INDEX legal_holds_tenant_idx ON legal_holds (tenant_id, placed_at DESC, id DESC);
CREATE INDEX legal_holds_active_idx ON legal_holds (tenant_id) WHERE released_at IS NULL;
