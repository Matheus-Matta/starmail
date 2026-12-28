-- Bulk import and migration (Phase 5).
--
-- A mail migration copies one external IMAP account into one mailbox of
-- the tenant. The worker runs it in slices (job `migrate_mailbox`), so a
-- long copy never holds the tenant's job queue, and records a checkpoint
-- per source folder (UIDVALIDITY and the last UID copied) after every
-- batch: a restart resumes where it stopped.
--
-- The source password is sealed with the master key, bound to the tenant,
-- and kept only while the migration can still run: it is removed as soon
-- as the migration succeeds, fails or is cancelled.

CREATE TABLE mail_migrations (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    mailbox_id uuid NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    status text NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    source_host text NOT NULL CHECK (char_length(source_host) BETWEEN 1 AND 253),
    source_port integer NOT NULL CHECK (source_port BETWEEN 1 AND 65535),
    source_security text NOT NULL CHECK (source_security IN ('tls', 'starttls', 'none')),
    source_username text NOT NULL CHECK (char_length(source_username) BETWEEN 1 AND 256),
    sealed_password text,
    exclude_folders jsonb NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(exclude_folders) = 'array'),
    checkpoint jsonb NOT NULL DEFAULT '{}'::jsonb,
    folders_total integer NOT NULL DEFAULT 0 CHECK (folders_total >= 0),
    folders_done integer NOT NULL DEFAULT 0 CHECK (folders_done >= 0),
    messages_imported bigint NOT NULL DEFAULT 0 CHECK (messages_imported >= 0),
    messages_skipped bigint NOT NULL DEFAULT 0 CHECK (messages_skipped >= 0),
    bytes_imported bigint NOT NULL DEFAULT 0 CHECK (bytes_imported >= 0),
    error text CHECK (error IS NULL OR char_length(error) <= 1000),
    requested_by text NOT NULL,
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz,
    CHECK ((status IN ('queued', 'running')) = (sealed_password IS NOT NULL)),
    CHECK ((status IN ('succeeded', 'failed', 'cancelled')) = (finished_at IS NOT NULL))
);

-- One running migration per mailbox at a time.
CREATE UNIQUE INDEX mail_migrations_active_idx
    ON mail_migrations (mailbox_id) WHERE status IN ('queued', 'running');
CREATE INDEX mail_migrations_tenant_idx ON mail_migrations (tenant_id, created_at DESC);
