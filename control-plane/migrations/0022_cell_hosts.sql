-- Cells across several hosts.
--
-- Each host runs its own workers (`STARMAIL_CELL_HOST`) and mail edge. A
-- tenant's cell lives on one host (`tenants.cell_host`), chosen when the
-- tenant is created, and only that host's workers claim the tenant's jobs.
-- A job can name another host (`jobs.cell_host`): moving a cell ends with
-- releasing its old resources on the host it left.
CREATE TABLE cell_hosts (
    id text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    -- `cordoned`: no new cells are placed there; its cells keep running.
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'cordoned')),
    -- The most cells placed on the host; NULL is no limit.
    capacity integer CHECK (capacity IS NULL OR capacity BETWEEN 0 AND 100000),
    zone text CHECK (zone IS NULL OR zone ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    -- The host's mail edge relay (`host:port`) and the SHA-256 of its
    -- certificate: edges on other hosts reach this host's cells through it.
    relay_address text CHECK (relay_address IS NULL OR char_length(relay_address) BETWEEN 3 AND 255),
    relay_fingerprint text CHECK (relay_fingerprint IS NULL OR relay_fingerprint ~ '^[0-9a-f]{64}$'),
    -- Workers of the host check in; a host none has seen lately gets no new cells.
    last_seen_at timestamptz,
    last_worker text,
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE tenants
    ADD COLUMN cell_host text REFERENCES cell_hosts(id),
    -- Set while a move is under way: the host the cell left, whose
    -- resources are released at the end.
    ADD COLUMN cell_host_previous text REFERENCES cell_hosts(id);

CREATE INDEX tenants_cell_host_idx ON tenants (cell_host);

ALTER TABLE jobs ADD COLUMN cell_host text REFERENCES cell_hosts(id);

-- Existing cells ran on the one host there was, `default`.
INSERT INTO cell_hosts (id)
SELECT 'default' WHERE EXISTS (SELECT 1 FROM tenants);
UPDATE tenants SET cell_host = 'default' WHERE EXISTS (SELECT 1 FROM cell_hosts WHERE id = 'default');

-- A cell being moved: its mail is deferred and nothing else touches it.
ALTER TABLE cells DROP CONSTRAINT cells_status_check;
ALTER TABLE cells ADD CONSTRAINT cells_status_check
    CHECK (status IN ('planned', 'provisioning', 'ready', 'suspended', 'failed', 'deleting', 'moving'));

ALTER TABLE backups DROP CONSTRAINT backups_trigger_check;
ALTER TABLE backups ADD CONSTRAINT backups_trigger_check
    CHECK (trigger IN ('manual', 'scheduled', 'pre_restore', 'pre_upgrade', 'pre_move'));

-- The host whose worker wrote the backup: a backup in local storage is only
-- on that host (its files are removed there, and only there can it be read).
ALTER TABLE backups ADD COLUMN cell_host text;
UPDATE backups SET cell_host = 'default' WHERE EXISTS (SELECT 1 FROM cell_hosts WHERE id = 'default');
