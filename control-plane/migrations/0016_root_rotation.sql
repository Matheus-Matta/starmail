-- Derivation-root rotation. During a rotation the previous root is kept
-- sealed beside the current one, so secrets issued under it keep working
-- until it is retired.
ALTER TABLE platform_secrets DROP CONSTRAINT platform_secrets_purpose_check;
ALTER TABLE platform_secrets ADD CONSTRAINT platform_secrets_purpose_check
    CHECK (purpose IN ('derivation_root', 'derivation_root_previous'));

-- The root (by public id) each webhook secret and SCIM token was derived
-- from. Filled in for existing rows when the control plane starts.
ALTER TABLE webhook_endpoints ADD COLUMN secret_root text;
ALTER TABLE scim_tokens ADD COLUMN root_id text;
CREATE INDEX webhook_endpoints_secret_root_idx ON webhook_endpoints (secret_root);
CREATE INDEX scim_tokens_root_idx ON scim_tokens (root_id);

-- Every audit-export verifying key the platform has signed with, public by
-- design, so exports signed before a root rotation stay verifiable.
CREATE TABLE audit_signing_keys (
    kid text PRIMARY KEY,
    public_key bytea NOT NULL CHECK (length(public_key) = 32),
    created_at timestamptz NOT NULL DEFAULT now()
);
