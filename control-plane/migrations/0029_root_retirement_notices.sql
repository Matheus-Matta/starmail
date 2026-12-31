-- R3: a derivation-root rotation has a deadline, and tenant administrators
-- are told by e-mail.
--
-- `retire_by` sits on the previous root's row, so retiring that root (which
-- deletes the row) clears it. When it passes, the fleet's worker retires the
-- previous root with force.
ALTER TABLE platform_secrets ADD COLUMN retire_by timestamptz;
ALTER TABLE platform_secrets ADD CONSTRAINT platform_secrets_retire_by_check
    CHECK (retire_by IS NULL OR purpose = 'derivation_root_previous');

-- Where a tenant wants security notices sent: set by its administrators.
-- Role bindings name OIDC subjects, which are not addresses.
CREATE TABLE tenant_security_contacts (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email text NOT NULL CHECK (char_length(email) BETWEEN 3 AND 254 AND email = lower(email)),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, email)
);

-- E-mail the fleet's workers send, written in the transaction that decides
-- it (an outbox): `dedupe_key` keeps a notice from being queued twice. The
-- recipients are copied when it is queued. Host-scoped roles get no grant.
CREATE TABLE notification_emails (
    id uuid PRIMARY KEY,
    tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (char_length(kind) BETWEEN 1 AND 64),
    dedupe_key text NOT NULL UNIQUE,
    recipients text[] NOT NULL CHECK (cardinality(recipients) BETWEEN 1 AND 10),
    subject text NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 200),
    body text NOT NULL CHECK (char_length(body) BETWEEN 1 AND 20000),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
    attempts integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    sent_at timestamptz
);

CREATE INDEX notification_emails_due_idx ON notification_emails (next_attempt_at)
    WHERE status = 'pending';
CREATE INDEX notification_emails_tenant_idx ON notification_emails (tenant_id, created_at);
