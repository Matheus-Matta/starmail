-- Upgrade canaries: every cell is pinned to the image it runs, and a new
-- image reaches the fleet only through a staged upgrade (canary cells
-- first, then the rest on promotion), each cell backed up beforehand and
-- rolled back to its previous image when it fails its health check.
--
-- `STARMAIL_DOCKER_IMAGE` is only the image of cells created from now on:
-- changing it no longer recreates every existing cell at once.
ALTER TABLE tenants
    ADD COLUMN cell_image text
        CHECK (cell_image IS NULL OR char_length(cell_image) BETWEEN 1 AND 255);

-- Existing cells keep the image they were created with.
UPDATE tenants t
SET cell_image = c.metadata->>'image'
FROM cells c
WHERE c.tenant_id = t.id
  AND c.metadata ? 'image'
  AND char_length(c.metadata->>'image') BETWEEN 1 AND 255;

ALTER TABLE backups DROP CONSTRAINT backups_trigger_check;
ALTER TABLE backups ADD CONSTRAINT backups_trigger_check
    CHECK (trigger IN ('manual', 'scheduled', 'pre_restore', 'pre_upgrade'));

CREATE TABLE cell_upgrades (
    id uuid PRIMARY KEY,
    target_image text NOT NULL CHECK (char_length(target_image) BETWEEN 1 AND 255),
    status text NOT NULL DEFAULT 'canary'
        CHECK (status IN ('canary', 'awaiting_promotion', 'rolling', 'completed',
                          'halted', 'rolling_back', 'rolled_back')),
    -- Each cell is backed up (and stopped) before its image changes.
    safety_backup boolean NOT NULL DEFAULT true,
    -- How long the canaries run on the new image before promotion is allowed.
    soak_seconds integer NOT NULL CHECK (soak_seconds BETWEEN 0 AND 604800),
    requested_by text NOT NULL,
    error text CHECK (error IS NULL OR char_length(error) <= 2000),
    canary_completed_at timestamptz,
    promoted_at timestamptz,
    finished_at timestamptz,
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- One upgrade at a time: a halted one is rolled back before the next.
CREATE UNIQUE INDEX cell_upgrades_one_open_idx ON cell_upgrades ((true))
    WHERE status IN ('canary', 'awaiting_promotion', 'rolling', 'halted', 'rolling_back');

CREATE TABLE cell_upgrade_cells (
    upgrade_id uuid NOT NULL REFERENCES cell_upgrades(id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    stage text NOT NULL CHECK (stage IN ('canary', 'fleet')),
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'upgrading', 'upgraded', 'failed', 'skipped',
                          'rolling_back', 'rolled_back', 'rollback_failed')),
    -- The image the cell ran before; a rollback returns it there.
    from_image text,
    backup_id uuid REFERENCES backups(id) ON DELETE SET NULL,
    error text CHECK (error IS NULL OR char_length(error) <= 2000),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (upgrade_id, tenant_id)
);

CREATE INDEX cell_upgrade_cells_tenant_idx ON cell_upgrade_cells (tenant_id);
