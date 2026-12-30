-- Cell volume keys per host (R10). A cell's encrypted data volume is
-- formatted on one host with a key of that host's own: a cell moved to
-- another host is restored into a volume under a new key, which the host
-- it left never sees, and that host's key is deleted when it releases the
-- cell (its old image can no longer be opened).
--
-- The key is sealed under the tenant's data key with the purpose
-- `cell_volume_key:<host>`. A host's database role reads and writes only
-- its own host's keys.
--
-- The tenant-wide key (`tenant_secrets`, purpose `cell_volume_key`) of
-- earlier releases still opens the volumes made with it: the host running
-- such a volume moves its key here on first use, and a move deletes it.
CREATE TABLE cell_volume_keys (
    tenant_id uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    host text NOT NULL,
    sealed text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, host)
);

ALTER TABLE cell_volume_keys ENABLE ROW LEVEL SECURITY;

-- Every sealed value of a tenant (the re-seal sources of `crate::keys`).
CREATE OR REPLACE FUNCTION starmail_tenant_sealed_values(uuid) RETURNS SETOF text
LANGUAGE sql STABLE SET search_path = public AS $$
    SELECT sealed FROM tenant_secrets WHERE tenant_id = $1
    UNION ALL
    SELECT sealed FROM cell_volume_keys WHERE tenant_id = $1
    UNION ALL
    SELECT sealed_key FROM backups WHERE tenant_id = $1 AND sealed_key IS NOT NULL
    UNION ALL
    SELECT sealed_password FROM mail_migrations
    WHERE tenant_id = $1 AND sealed_password IS NOT NULL
    UNION ALL
    SELECT payload->>'sealedPassword' FROM jobs
    WHERE tenant_id = $1 AND payload ? 'sealedPassword'
$$;

DO $migration$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'starmail_cell_host') THEN
        RAISE NOTICE 'starmail_cell_host does not exist: per-host volume keys need per-host database roles';
        RETURN;
    END IF;
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON cell_volume_keys TO starmail_cell_host';
    EXECUTE 'CREATE POLICY host_volume_keys ON cell_volume_keys TO starmail_cell_host
             USING (host = starmail_scoped_host() AND tenant_id IN (SELECT starmail_host_tenants()))
             WITH CHECK (host = starmail_scoped_host() AND tenant_id IN (SELECT starmail_host_tenants()))';
END
$migration$;
