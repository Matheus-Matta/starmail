CREATE TABLE role_bindings (
    id uuid PRIMARY KEY,
    actor_id text NOT NULL,
    tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
    role text NOT NULL
        CHECK (role IN ('platform_admin', 'tenant_admin', 'tenant_operator', 'tenant_auditor')),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE NULLS NOT DISTINCT (actor_id, tenant_id, role),
    CHECK (
        (role = 'platform_admin' AND tenant_id IS NULL)
        OR (role <> 'platform_admin' AND tenant_id IS NOT NULL)
    )
);

CREATE INDEX role_bindings_actor_idx ON role_bindings (actor_id, tenant_id);
CREATE INDEX role_bindings_tenant_idx ON role_bindings (tenant_id, actor_id);

CREATE TABLE cells (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL UNIQUE REFERENCES tenants(id) ON DELETE CASCADE,
    provider text NOT NULL CHECK (provider IN ('mock', 'docker')),
    status text NOT NULL DEFAULT 'planned'
        CHECK (status IN ('planned', 'provisioning', 'ready', 'suspended', 'failed', 'deleting')),
    hostname text NOT NULL UNIQUE,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX cells_status_idx ON cells (status, updated_at);

