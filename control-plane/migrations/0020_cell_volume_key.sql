-- Per-tenant encryption at rest (R6): each tenant's cell data volume key,
-- a random 256-bit key sealed under the master key, sent to
-- starmail-cellcrypt only to open the volume. Deleting the tenant deletes
-- it with its other secrets, which makes its volume unrecoverable.
ALTER TABLE tenant_secrets DROP CONSTRAINT tenant_secrets_purpose_check;
ALTER TABLE tenant_secrets ADD CONSTRAINT tenant_secrets_purpose_check
    CHECK (purpose IN ('cell_admin', 'cell_tls', 'cell_volume_key'));
