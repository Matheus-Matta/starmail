-- Tenant SSO federation (Phase 5): the tenant's OpenID provider, applied to
-- its cell as an OIDC directory.
--
-- `sso` holds the configuration (`model::SsoConfig`). Every change
-- increments `sso_generation`; the worker records the generation it applied
-- to the cell. Both start at 0, so existing tenants have nothing to apply.

ALTER TABLE tenants
    ADD COLUMN sso jsonb NOT NULL DEFAULT '{"enabled": false}'::jsonb
        CHECK (jsonb_typeof(sso) = 'object'),
    ADD COLUMN sso_generation bigint NOT NULL DEFAULT 0,
    ADD COLUMN sso_applied_generation bigint NOT NULL DEFAULT 0;
