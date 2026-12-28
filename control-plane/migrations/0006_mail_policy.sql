-- Per-tenant mail policy (Phase 4): maximum message size, recipients per
-- message, sending rate per authenticated user and trash retention.
--
-- `mail_policy` holds only the tenant's overrides; plan defaults fill the
-- rest (see `model::plan_mail_policy`). Every change increments
-- `mail_policy_generation`; the worker records the generation it applied to
-- the cell, so the console can show whether the cell has caught up.

ALTER TABLE tenants
    ADD COLUMN mail_policy jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(mail_policy) = 'object'),
    ADD COLUMN mail_policy_generation bigint NOT NULL DEFAULT 1,
    ADD COLUMN mail_policy_applied_generation bigint NOT NULL DEFAULT 0;

-- Cells that already run get the plan defaults applied once.
INSERT INTO jobs (id, tenant_id, kind, payload)
SELECT gen_random_uuid(), id, 'apply_mail_policy', '{}'::jsonb
FROM tenants
WHERE status IN ('active', 'provisioning');
