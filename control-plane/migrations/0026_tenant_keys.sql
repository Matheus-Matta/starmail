-- Per-tenant data keys and per-host sealing keys (R10, the master key).
--
-- Every tenant's sealed values (cell keys and passwords, backup keys,
-- mailbox and migration passwords) are sealed under a data key of that
-- tenant. The data key is stored twice over:
--
-- * in `tenant_keys`, sealed under the master key, for the API and the
--   fleet's workers;
-- * in `tenant_key_grants`, once per host that runs (or is releasing) the
--   tenant's cell, sealed under that host's own sealing key.
--
-- A host-scoped worker given its sealing key (`STARMAIL_HOST_SEALING_KEY`)
-- needs no master key: it opens its grants, and through them only its own
-- tenants' values. A host's sealing key is random, issued by the API and
-- kept here sealed under the master key; host roles cannot read it.
-- Host roles read their tenants' rows of `tenant_keys` (useful only to a
-- host still given the master key) and their own grants.

CREATE TABLE tenant_keys (
    tenant_id uuid PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    sealed text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE cell_host_sealing_keys (
    host text PRIMARY KEY REFERENCES cell_hosts (id) ON DELETE CASCADE,
    -- Raised on each issue: grants under an older key are replaced.
    generation integer NOT NULL CHECK (generation > 0),
    -- Public id of the key (`v2.<key id>.` prefixes what it seals).
    key_id text NOT NULL,
    sealed text NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tenant_key_grants (
    tenant_id uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    host text NOT NULL REFERENCES cell_hosts (id) ON DELETE CASCADE,
    generation integer NOT NULL,
    wrapped text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, host)
);
CREATE INDEX tenant_key_grants_host ON tenant_key_grants (host);

-- Reported by each host's workers at check-in: whether they hold the
-- master key. NULL until a worker of this version checks in.
ALTER TABLE cell_hosts ADD COLUMN holds_master_key boolean;

-- The tenants a host may see: placed there, moving off it, or with work
-- queued for it until ten minutes after that work ends. Used for the
-- connected host role's policies and to decide which grants a host gets.
-- Not callable by host roles: it would list other hosts' tenants.
CREATE FUNCTION starmail_tenants_of_host(text) RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT id FROM tenants
    WHERE cell_host = $1 OR cell_host_previous = $1
    UNION
    SELECT tenant_id FROM jobs
    WHERE cell_host = $1
      AND (status IN ('pending', 'running') OR updated_at > now() - interval '10 minutes')
$$;
REVOKE EXECUTE ON FUNCTION starmail_tenants_of_host(text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION starmail_host_tenants() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT starmail_tenants_of_host(starmail_scoped_host())
$$;

-- The public id of the connected host role's sealing key, so its worker
-- can tell at start whether it was given the current one.
CREATE FUNCTION starmail_host_sealing_key_id() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT key_id FROM cell_host_sealing_keys WHERE host = starmail_scoped_host()
$$;

ALTER TABLE tenant_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE cell_host_sealing_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_key_grants ENABLE ROW LEVEL SECURITY;

DO $migration$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'starmail_cell_host') THEN
        RAISE NOTICE 'starmail_cell_host does not exist: host sealing keys need per-host database roles';
        RETURN;
    END IF;
    EXECUTE 'GRANT EXECUTE ON FUNCTION starmail_host_sealing_key_id() TO starmail_cell_host';

    -- Its own grants, read only. The hosts' sealing keys: no access.
    EXECUTE 'GRANT SELECT ON tenant_key_grants TO starmail_cell_host';
    EXECUTE 'CREATE POLICY host_grants ON tenant_key_grants FOR SELECT TO starmail_cell_host
             USING (host = starmail_scoped_host())';
    -- Its tenants' data keys under the master key, for a host still given
    -- the master key; without it they open nothing.
    EXECUTE 'GRANT SELECT, INSERT ON tenant_keys TO starmail_cell_host';
    EXECUTE 'CREATE POLICY host_tenant_rows ON tenant_keys TO starmail_cell_host
             USING (tenant_id IN (SELECT starmail_host_tenants()))
             WITH CHECK (tenant_id IN (SELECT starmail_host_tenants()))';

    -- Its own host row: only what a check-in reports. Its state, capacity,
    -- zone and relay credential are the platform's to set.
    EXECUTE 'REVOKE INSERT, UPDATE ON cell_hosts FROM starmail_cell_host';
    EXECUTE 'GRANT INSERT (id, last_seen_at, last_worker, guard_applied_at, guard_resolvers,
                           cell_resolvers, holds_master_key) ON cell_hosts TO starmail_cell_host';
    EXECUTE 'GRANT UPDATE (last_seen_at, last_worker, guard_applied_at, guard_resolvers,
                           cell_resolvers, holds_master_key) ON cell_hosts TO starmail_cell_host';
END
$migration$;
