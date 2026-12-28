-- SCIM 2.0 provisioning (RFC 7643, RFC 7644).
--
-- A tenant's identity provider provisions its users as mailboxes through
-- /scim/v2/tenants/{tenantId}, authenticated by a tenant SCIM token. Tokens
-- are derived from the master key and the token id, never stored: a row
-- only records who created the token, when it expires and whether it was
-- revoked.

CREATE TABLE scim_tokens (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    description text NOT NULL CHECK (char_length(description) BETWEEN 1 AND 120),
    created_by text NOT NULL,
    expires_at timestamptz NOT NULL,
    last_used_at timestamptz,
    revoked_at timestamptz,
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX scim_tokens_tenant_idx ON scim_tokens (tenant_id, created_at, id);

-- Attributes the identity provider owns. `external_id` is the provider's
-- own identifier for the user (RFC 7643 3.1), unique among a tenant's live
-- mailboxes.
ALTER TABLE mailboxes
    ADD COLUMN external_id text CHECK (char_length(external_id) BETWEEN 1 AND 255),
    ADD COLUMN given_name text CHECK (char_length(given_name) BETWEEN 1 AND 120),
    ADD COLUMN family_name text CHECK (char_length(family_name) BETWEEN 1 AND 120);

CREATE UNIQUE INDEX mailboxes_live_external_id_idx
    ON mailboxes (tenant_id, external_id)
    WHERE external_id IS NOT NULL AND status <> 'deleted';
