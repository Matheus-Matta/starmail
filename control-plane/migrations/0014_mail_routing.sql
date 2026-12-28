-- DKIM public keys each cell signs a domain's mail with, as TXT records
-- ({name, value}), refreshed by the worker; shown to tenants with the other
-- DNS records their domain needs.
ALTER TABLE domains
    ADD COLUMN dkim_records jsonb NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(dkim_records) = 'array'),
    ADD COLUMN dkim_observed_at timestamptz;
