-- Tenant webhooks (Phase 5).
--
-- A tenant registers HTTPS endpoints and the audit actions they receive.
-- Fan-out happens in the database: an AFTER INSERT trigger on audit_events
-- queues one delivery per matching endpoint in the same transaction as the
-- event, so an event can never be committed without its deliveries or the
-- other way round. The worker sends them, signed, and retries failures.
--
-- Endpoint secrets are not stored: they are derived from the master key, the
-- endpoint id and `secret_generation`, which rotation increments.

CREATE TABLE webhook_endpoints (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    url text NOT NULL CHECK (char_length(url) BETWEEN 8 AND 2048),
    description text CHECK (description IS NULL OR char_length(description) <= 200),
    event_types text[] NOT NULL CHECK (cardinality(event_types) BETWEEN 1 AND 32),
    enabled boolean NOT NULL DEFAULT true,
    secret_generation integer NOT NULL DEFAULT 1 CHECK (secret_generation >= 1),
    version bigint NOT NULL DEFAULT 1,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX webhook_endpoints_tenant_idx ON webhook_endpoints (tenant_id, created_at);

CREATE TABLE webhook_deliveries (
    id uuid PRIMARY KEY,
    endpoint_id uuid NOT NULL REFERENCES webhook_endpoints(id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    event_id uuid NOT NULL,
    event_type text NOT NULL,
    payload jsonb NOT NULL,
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'delivered', 'failed')),
    attempts integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    locked_until timestamptz,
    last_status_code integer,
    last_error text,
    delivered_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (endpoint_id, event_id)
);

CREATE INDEX webhook_deliveries_due_idx
    ON webhook_deliveries (next_attempt_at)
    WHERE status = 'pending';
CREATE INDEX webhook_deliveries_endpoint_idx
    ON webhook_deliveries (endpoint_id, created_at DESC);

-- Patterns are '*', an exact action ('mailbox.created') or a prefix
-- ('mailbox.*'); the API validates their shape.
CREATE FUNCTION queue_webhook_deliveries() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.tenant_id IS NULL THEN
        RETURN NULL;
    END IF;
    INSERT INTO webhook_deliveries
        (id, endpoint_id, tenant_id, event_id, event_type, payload)
    SELECT gen_random_uuid(), endpoint.id, NEW.tenant_id, NEW.id, NEW.action,
           jsonb_build_object(
               'id', NEW.id,
               'type', NEW.action,
               'tenantId', NEW.tenant_id,
               'occurredAt', NEW.created_at,
               'actorId', NEW.actor_id,
               'resource', jsonb_build_object(
                   'type', NEW.resource_type, 'id', NEW.resource_id),
               'data', NEW.metadata)
    FROM webhook_endpoints AS endpoint
    WHERE endpoint.tenant_id = NEW.tenant_id
      AND endpoint.enabled
      AND EXISTS (
          SELECT 1 FROM unnest(endpoint.event_types) AS pattern
          WHERE pattern = '*'
             OR pattern = NEW.action
             OR (right(pattern, 2) = '.*'
                 AND starts_with(NEW.action, left(pattern, -1))))
    ON CONFLICT (endpoint_id, event_id) DO NOTHING;
    RETURN NULL;
END
$$;

CREATE TRIGGER audit_events_webhooks
    AFTER INSERT ON audit_events
    FOR EACH ROW EXECUTE FUNCTION queue_webhook_deliveries();
