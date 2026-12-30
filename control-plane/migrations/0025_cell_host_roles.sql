-- Per-host database access (R10). A cell host's worker can connect as a
-- PostgreSQL role of its own, a member of `starmail_cell_host`, mapped to
-- its host in `cell_host_roles`. Row-level security then shows that role
-- only the tenants on its host (and a tenant moving off it), the jobs of
-- those tenants or naming the host, and its own host row and periodic
-- tasks. It has no access at all to platform secrets, webhook endpoints,
-- SCIM tokens, idempotency keys, rate limits or the audit archive.
--
-- The tables' owner (the API and fleet workers' role) is not subject to
-- row-level security, so nothing changes for it.

-- One role names one host; a host may have several (rotation).
CREATE TABLE cell_host_roles (
    role name PRIMARY KEY,
    host text NOT NULL REFERENCES cell_hosts (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- A relay certificate is one host's credential.
CREATE UNIQUE INDEX cell_hosts_relay_fingerprint_key
    ON cell_hosts (relay_fingerprint) WHERE relay_fingerprint IS NOT NULL;

-- The host of the connected role: session_user, which SET ROLE does not
-- change. NULL for any other role.
CREATE FUNCTION starmail_scoped_host() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT host FROM cell_host_roles WHERE role = session_user
$$;

-- The tenants the connected host role may see: on its host, moving off
-- it, or with work queued for it (releasing a cell it no longer runs),
-- until ten minutes after that work ends: a job's completion and its audit
-- event are written together. Security definer, so the policies do not
-- recurse.
CREATE FUNCTION starmail_host_tenants() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT id FROM tenants
    WHERE cell_host = starmail_scoped_host()
       OR cell_host_previous = starmail_scoped_host()
    UNION
    SELECT tenant_id FROM jobs
    WHERE cell_host = starmail_scoped_host()
      AND (status IN ('pending', 'running') OR updated_at > now() - interval '10 minutes')
$$;

-- Audit events still reach webhooks when a host role writes them: the
-- trigger reads endpoints and queues deliveries with the owner's rights.
ALTER FUNCTION queue_webhook_deliveries() SECURITY DEFINER;
ALTER FUNCTION queue_webhook_deliveries() SET search_path = public;

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE cells ENABLE ROW LEVEL SECURITY;
ALTER TABLE domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE mailboxes ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_quotas ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE backups ENABLE ROW LEVEL SECURITY;
ALTER TABLE legal_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE mail_migrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage_samples ENABLE ROW LEVEL SECURITY;
ALTER TABLE role_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE cell_upgrades ENABLE ROW LEVEL SECURITY;
ALTER TABLE cell_upgrade_cells ENABLE ROW LEVEL SECURITY;
ALTER TABLE cell_hosts ENABLE ROW LEVEL SECURITY;
ALTER TABLE worker_task_runs ENABLE ROW LEVEL SECURITY;

-- The group role, its rights and its policies. Creating a role needs
-- CREATEROLE: a migrating role without it skips this part (and says so);
-- run this migration's body as a role with it to enable host roles.
DO $migration$
DECLARE
    can_create boolean;
    tenant_table text;
BEGIN
    SELECT rolsuper OR rolcreaterole INTO can_create
    FROM pg_roles WHERE rolname = current_user;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'starmail_cell_host') THEN
        IF NOT can_create THEN
            RAISE NOTICE 'starmail_cell_host not created: the migrating role lacks CREATEROLE; per-host database roles are unavailable';
            RETURN;
        END IF;
        CREATE ROLE starmail_cell_host NOLOGIN;
    END IF;

    EXECUTE 'GRANT USAGE ON SCHEMA public TO starmail_cell_host';
    EXECUTE 'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO starmail_cell_host';
    EXECUTE 'GRANT EXECUTE ON FUNCTION starmail_scoped_host() TO starmail_cell_host';
    EXECUTE 'GRANT EXECUTE ON FUNCTION starmail_host_tenants() TO starmail_cell_host';

    -- Tenants: read and update its own; never create or remove one.
    -- An update may hand a tenant to another host (a move rolled back), so
    -- only the row before it is checked.
    EXECUTE 'GRANT SELECT, UPDATE ON tenants TO starmail_cell_host';
    EXECUTE 'CREATE POLICY host_tenants ON tenants TO starmail_cell_host
             USING (id IN (SELECT starmail_host_tenants())) WITH CHECK (true)';

    -- The tables of a tenant's own data.
    FOREACH tenant_table IN ARRAY ARRAY['cells', 'domains', 'mailboxes', 'tenant_quotas',
        'tenant_secrets', 'backups', 'mail_migrations', 'cell_upgrade_cells']
    LOOP
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO starmail_cell_host', tenant_table);
        EXECUTE format('CREATE POLICY host_tenant_rows ON %I TO starmail_cell_host
                        USING (tenant_id IN (SELECT starmail_host_tenants()))
                        WITH CHECK (tenant_id IN (SELECT starmail_host_tenants()))', tenant_table);
    END LOOP;
    EXECUTE 'GRANT SELECT ON legal_holds TO starmail_cell_host';
    EXECUTE 'CREATE POLICY host_tenant_rows ON legal_holds TO starmail_cell_host
             USING (tenant_id IN (SELECT starmail_host_tenants()))';
    EXECUTE 'GRANT SELECT, INSERT ON usage_samples TO starmail_cell_host';
    EXECUTE 'CREATE POLICY host_tenant_rows ON usage_samples TO starmail_cell_host
             USING (tenant_id IN (SELECT starmail_host_tenants()))
             WITH CHECK (tenant_id IN (SELECT starmail_host_tenants()))';
    -- Deleting a tenant removes its access.
    EXECUTE 'GRANT SELECT, DELETE ON role_bindings TO starmail_cell_host';
    EXECUTE 'CREATE POLICY host_tenant_rows ON role_bindings TO starmail_cell_host
             USING (tenant_id IN (SELECT starmail_host_tenants()))';

    -- Audit events: written, never read back. Platform events only about
    -- cell upgrades, which a host's worker reports.
    EXECUTE 'GRANT INSERT ON audit_events TO starmail_cell_host';
    EXECUTE 'CREATE POLICY host_audit ON audit_events FOR INSERT TO starmail_cell_host
             WITH CHECK (tenant_id IN (SELECT starmail_host_tenants())
                         OR (tenant_id IS NULL AND resource_type = ''cell_upgrade''))';

    -- Jobs of its tenants, and jobs that name its host; new jobs only for
    -- its tenants.
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON jobs TO starmail_cell_host';
    EXECUTE 'CREATE POLICY host_jobs ON jobs TO starmail_cell_host
             USING (tenant_id IN (SELECT starmail_host_tenants())
                    OR cell_host = starmail_scoped_host())
             WITH CHECK (tenant_id IN (SELECT starmail_host_tenants()))';

    -- Upgrades its cells take part in.
    EXECUTE 'GRANT SELECT, UPDATE ON cell_upgrades TO starmail_cell_host';
    EXECUTE 'CREATE POLICY host_upgrades ON cell_upgrades TO starmail_cell_host
             USING (EXISTS (SELECT 1 FROM cell_upgrade_cells c WHERE c.upgrade_id = cell_upgrades.id))
             WITH CHECK (true)';

    -- Hosts: every host readable (placement data), its own row written.
    EXECUTE 'GRANT SELECT, INSERT, UPDATE ON cell_hosts TO starmail_cell_host';
    EXECUTE 'CREATE POLICY host_read ON cell_hosts FOR SELECT TO starmail_cell_host USING (true)';
    EXECUTE 'CREATE POLICY host_insert ON cell_hosts FOR INSERT TO starmail_cell_host
             WITH CHECK (id = starmail_scoped_host())';
    EXECUTE 'CREATE POLICY host_update ON cell_hosts FOR UPDATE TO starmail_cell_host
             USING (id = starmail_scoped_host()) WITH CHECK (id = starmail_scoped_host())';

    -- Its own periodic tasks.
    EXECUTE 'GRANT SELECT, INSERT, UPDATE ON worker_task_runs TO starmail_cell_host';
    EXECUTE 'CREATE POLICY host_tasks ON worker_task_runs TO starmail_cell_host
             USING (task = ''host:'' || starmail_scoped_host())
             WITH CHECK (task = ''host:'' || starmail_scoped_host())';
END
$migration$;
