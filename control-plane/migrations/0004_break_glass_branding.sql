-- Break-glass access: platform support staff hold no standing tenant
-- access. They open a time-bound, audited binding on one tenant, giving a
-- reason; it stops granting anything when it expires, and the worker then
-- removes it and records the expiry.
ALTER TABLE role_bindings DROP CONSTRAINT role_bindings_role_check;
ALTER TABLE role_bindings ADD CONSTRAINT role_bindings_role_check
    CHECK (role IN ('platform_admin', 'platform_support',
                    'tenant_admin', 'tenant_operator', 'tenant_auditor'));
ALTER TABLE role_bindings DROP CONSTRAINT role_bindings_check;
ALTER TABLE role_bindings ADD CONSTRAINT role_bindings_scope_check
    CHECK (
        (role IN ('platform_admin', 'platform_support') AND tenant_id IS NULL)
        OR (role NOT IN ('platform_admin', 'platform_support') AND tenant_id IS NOT NULL)
    );

ALTER TABLE role_bindings
    ADD COLUMN kind text NOT NULL DEFAULT 'standard'
        CHECK (kind IN ('standard', 'break_glass')),
    ADD COLUMN expires_at timestamptz,
    ADD COLUMN reason text;
ALTER TABLE role_bindings ADD CONSTRAINT role_bindings_break_glass_check
    CHECK (
        (kind = 'standard' AND expires_at IS NULL AND reason IS NULL)
        OR (kind = 'break_glass' AND tenant_id IS NOT NULL
            AND expires_at IS NOT NULL AND char_length(reason) BETWEEN 10 AND 500)
    );
CREATE INDEX role_bindings_expiry_idx ON role_bindings (expires_at)
    WHERE expires_at IS NOT NULL;

-- Every authorization read goes through this view, so an expired binding
-- grants nothing even before the worker removes it.
CREATE VIEW effective_role_bindings AS
    SELECT * FROM role_bindings
    WHERE expires_at IS NULL OR expires_at > now();

-- Per-tenant branding shown in the console (and available to clients).
-- Colours are #rrggbb; the logo must be an https URL.
ALTER TABLE tenants ADD COLUMN branding jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(branding) = 'object');
