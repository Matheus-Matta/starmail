# StarMail Enterprise implementation plan

## Architecture decision

Start with a separate StarMail control plane and one isolated community
Stalwart data-plane instance per tenant. A tenant owns its domains, users,
policies, secrets, storage and audit stream. This gives strong isolation and a
small, testable blast radius without using the SEL multi-tenancy code.

When scale justifies it, multiple tenants may share a Kubernetes/Docker
"cell", but only after isolation tests and explicit namespace support exist.
Do not begin by adding tenant filters throughout the Stalwart database: a
single missed query can leak mail across customers.

```text
StarMail Admin/Bulwark
          |
          v
  StarMail Control Plane ---- PostgreSQL (tenant metadata/audit/jobs)
          |
          +---- Tenant A cell: Stalwart OSS + volumes + secrets
          +---- Tenant B cell: Stalwart OSS + volumes + secrets
          +---- Tenant C cell: Stalwart OSS + volumes + secrets
```

## Phase 0 — reproducible OSS baseline (current)

Deliverables:

- Pin both upstream repositories and record their exact commits.
- Maintain StarMail branches separate from upstream `main`.
- Remove SEL-only Stalwart code with the upstream `ossify.py` tool.
- Disable the Stalwart `enterprise` default feature.
- Establish local toolchains, dependency installs and environment checks.
- Add CI gates for licence headers, forbidden Cargo features and clean builds.

Exit criteria: both projects build/test from a clean checkout and the licence
gate fails if an SEL-only file enters the StarMail build context.

## Phase 1 — tenant control-plane MVP

Create a new service (recommended: Rust/Axum to share the server toolchain, or
TypeScript/Fastify if delivery speed is the priority) with PostgreSQL.

Core model:

- `Tenant`: id, slug, status, plan, locale, branding and lifecycle state.
- `Domain`: verified domain, DNS state and owning tenant.
- `User`: external identity, mailbox mapping, state and tenant membership.
- `Role`/`Permission`: platform admin, tenant admin, support and auditor.
- `Cell`: runtime endpoint, capacity, health and version.
- `Quota`: mailbox count, storage, send rate and domain limits.
- `Job` and `AuditEvent`: idempotent provisioning and immutable history.

Required API operations: create/suspend/delete tenant, verify domain, create or
disable mailbox, rotate credentials, report usage and read audit events.
Mutating requests require an idempotency key and optimistic concurrency.

Exit criteria: an admin can create two tenants, provision one domain and two
users in each, and no credential/API request from one tenant reaches the other.

## Phase 2 — provisioning and lifecycle automation

- Implement a reconciler/worker instead of provisioning inside HTTP requests.
- Generate per-tenant secrets and encrypted configuration.
- Create isolated volumes/databases, networks and backup policies.
- Use supported Stalwart admin endpoints/CLI for domains and principals.
- Support desired-state reconciliation, retry with backoff, rollback and
  orphan detection.
- Add suspend, restore, export and cryptographic erasure workflows.

Start with Docker Compose for development; use Kubernetes operators/jobs only
when production orchestration requirements are known.

Exit criteria: provisioning is repeatable, survives worker restarts, and a
failed step resumes without duplicate domains/users.

## Phase 3 — identity, RBAC and tenant administration

- Platform OIDC with MFA enforced by the identity provider.
- Tenant-scoped sessions carrying `tenant_id`, actor and permissions.
- Deny-by-default authorization in both route and repository layers.
- Tenant admin screens in the Bulwark fork for users, domains, roles, quotas,
  branding and audit events.
- Short-lived service credentials between control plane and each cell.
- Support impersonation only as an audited, time-bound break-glass flow.

Exit criteria: a permission matrix is covered by automated tests, including
cross-tenant object IDs, stale sessions and suspended tenants.

## Phase 4 — quotas, metering and policy

- Collect mailbox/storage/message metrics without reading message content.
- Enforce hard limits at provisioning boundaries and soft limits with alerts.
- Add per-tenant sending policies, rate limits and retention configuration.
- Track usage using append-only events and periodic reconciliation against the
  data plane.
- Expose tenant health and capacity to the admin UI.

Exit criteria: quota decisions remain correct after retries, delayed metrics
and concurrent provisioning.

## Phase 5 — enterprise integrations

Implement in this order, driven by customer need:

1. Custom branding and per-domain login discovery.
2. Webhooks and signed audit export.
3. SCIM 2.0 provisioning implemented from the public RFCs.
4. Tenant SSO/OIDC federation and domain-based routing.
5. Backup/restore, legal hold and retention policies.
6. Prometheus/OpenTelemetry dashboards and alert routing.
7. Bulk import/export and migration tooling.

Each feature must be original and must not use the SEL implementation as source.

## Phase 6 — production hardening

- Threat model control plane, admin UI and data-plane boundaries.
- Cross-tenant fuzz/property tests for every identifier and query path.
- Secret rotation, encrypted backups and disaster-recovery exercises.
- HA control plane and cell placement/capacity strategy.
- Upgrade canaries with pinned Stalwart/Bulwark versions and rollback.
- External penetration test and independent licence review.
- SLOs for provisioning, authentication, mail availability and recovery.

Exit criteria: production readiness review passes with measured restore time,
documented incident response and zero known isolation bypasses.

## First two implementation sprints

Sprint 1:

- Add CI for Bulwark lint/typecheck/tests and Stalwart OSS build.
- Create the control-plane skeleton, migrations and tenant/domain models.
- Add OIDC development authentication and platform-admin RBAC.
- Define an OpenAPI contract and idempotent job model.

Sprint 2:

- Build the Docker provisioning adapter and reconciler.
- Provision tenant cells, domains and users through supported Stalwart APIs.
- Add audit events, health checks and destroy/suspend flows.
- Run an end-to-end isolation test with two tenants.

## Decisions needed before Sprint 1 ends

- Control-plane language: Rust/Axum or TypeScript/Fastify.
- Production orchestrator: Docker hosts, Kubernetes, or both.
- Isolation target: instance per tenant (recommended first) or shared cell.
- Identity provider(s) and whether customer-managed OIDC is required at MVP.
- AGPL distribution/source-publication strategy reviewed by counsel.

