-- Tenant data-key rotation (R10).
--
-- A tenant's data key gets a new generation when its cell leaves a sealed
-- host (the host's grant is dropped), when a host it was granted to has its
-- sealing key revoked, or on request. Values name the generation that
-- sealed them (`t2.<generation>.<hex>`; `t1.<hex>` is generation 1). The
-- previous key is kept, sealed and granted, until no value of the tenant
-- is under it any more and an hour has passed (processes with the old key
-- loaded finish what they were sealing); then it is dropped. A host that
-- lost the tenant never receives the new key.

ALTER TABLE tenant_keys
    ADD COLUMN generation integer NOT NULL DEFAULT 1 CHECK (generation > 0),
    ADD COLUMN previous_generation integer,
    ADD COLUMN previous_sealed text,
    ADD COLUMN rotated_at timestamptz,
    -- Set when a rotation is due; cleared when it starts.
    ADD COLUMN rotation_requested_at timestamptz,
    ADD COLUMN rotation_reason text,
    ADD CONSTRAINT tenant_keys_previous_pair
        CHECK ((previous_generation IS NULL) = (previous_sealed IS NULL));

ALTER TABLE tenant_key_grants
    ADD COLUMN tenant_generation integer NOT NULL DEFAULT 1,
    ADD COLUMN previous_generation integer,
    ADD COLUMN previous_wrapped text;

CREATE INDEX tenant_keys_rotation ON tenant_keys (rotation_requested_at)
    WHERE rotation_requested_at IS NOT NULL OR previous_sealed IS NOT NULL;

-- The prefix of a tenant's values under its current data key; NULL before
-- it has one.
CREATE FUNCTION starmail_tenant_value_prefix(uuid) RETURNS text
LANGUAGE sql STABLE SET search_path = public AS $$
    SELECT 't2.' || generation || '.' FROM tenant_keys WHERE tenant_id = $1
$$;

-- Every sealed value of a tenant (the re-seal sources of `crate::keys`).
CREATE FUNCTION starmail_tenant_sealed_values(uuid) RETURNS SETOF text
LANGUAGE sql STABLE SET search_path = public AS $$
    SELECT sealed FROM tenant_secrets WHERE tenant_id = $1
    UNION ALL
    SELECT sealed_key FROM backups WHERE tenant_id = $1 AND sealed_key IS NOT NULL
    UNION ALL
    SELECT sealed_password FROM mail_migrations
    WHERE tenant_id = $1 AND sealed_password IS NOT NULL
    UNION ALL
    SELECT payload->>'sealedPassword' FROM jobs
    WHERE tenant_id = $1 AND payload ? 'sealedPassword'
$$;
