-- R3: a derivation-root rotation records why it happened. A rotation
-- because the root may have leaked ('compromise') has a short default
-- deadline and its notices are marked urgent.
--
-- Like `retire_by`, the reason sits on the previous root's row, so
-- retiring that root clears it.
ALTER TABLE platform_secrets ADD COLUMN rotation_reason text;
ALTER TABLE platform_secrets ADD CONSTRAINT platform_secrets_rotation_reason_check
    CHECK (rotation_reason IS NULL
           OR (purpose = 'derivation_root_previous'
               AND rotation_reason IN ('routine', 'compromise')));
