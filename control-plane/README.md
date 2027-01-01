# StarMail Control Plane

Original tenant orchestration service for StarMail. It does not enable or use
Stalwart's SEL `enterprise` feature.

## Run locally

From the workspace root:

```powershell
docker compose -f compose.control-plane.yml --profile image-build build stalwart-oss-image
docker compose -f compose.control-plane.yml up -d --build
```

The first command builds the pinned `starmail/stalwart-oss:1.3.2` image from
the local, ossified Stalwart checkout. The Dockerfile explicitly excludes the
`enterprise` feature. The second command starts PostgreSQL, an API process and
a separate provisioning worker.

The API listens on <http://localhost:8088>, with its contract at
<http://localhost:8088/openapi.yaml>. The development bearer token and master
key are defined in Compose and must never be used outside a local environment.

### Source offer (AGPL)

The cells run Stalwart and the webmail runs Bulwark, both AGPL-3.0 programs
with StarMail's changes, so their users must be offered the corresponding
source. Build it with `scripts/source-bundle.sh <dir>`, publish it, and set
`STARMAIL_SOURCE_URL` to that place on the API and the edges (by default,
this public repository: https://github.com/Matheus-Matta/starmail): the API
serves the offer at `GET /source` (public; JSON with `Accept:
application/json`) and the edges name it in their SMTP, IMAP, submission and
POP3 greetings. Point Bulwark's `SOURCE_CODE_URL` there too. The image
carries the notices of the control plane's own dependencies at
`/usr/share/doc/starmail/THIRD_PARTY_NOTICES.md`. See LICENSE_BOUNDARY.md,
"Commercial deployment".

### Personal data (LGPD)

[LGPD.md](../LGPD.md) has the roles (StarMail is its tenants' processor),
the data inventory and the operator's checklist. The control plane:

- publishes who answers for personal data at `GET /privacy` (public; HTML
  in Portuguese, or JSON): `STARMAIL_PRIVACY_CONTROLLER`,
  `STARMAIL_DPO_NAME`, `STARMAIL_DPO_EMAIL`, `STARMAIL_PRIVACY_POLICY_URL`,
  and the retention in force. The API warns at start-up without a DPO
  e-mail;
- reports what it holds about one address of a tenant, for a data
  subject's request: `GET /v1/tenants/{id}/personal-data?address=`
  (`manage_access`; in the console, Access > "Data subject request"). It
  covers:
  - the mailbox record, legal holds and migrations;
  - whether the address is a security contact;
  - the audit events about it;
  - where the mail is, and how it is exported and erased.
  Each report is audited as `tenant.personal_data_reported` under a
  SHA-256 of the address;
- prunes records past their retention, on the fleet's worker:
  - idempotency records (`STARMAIL_IDEMPOTENCY_RETENTION_DAYS`, 7);
  - sent or failed notice e-mails (`STARMAIL_NOTICE_RETENTION_DAYS`, 30);
  - optionally, audit events (`STARMAIL_AUDIT_RETENTION_DAYS`, unset: kept).
    With the audit archive on, only events of segments already verified
    against the bucket leave the database. The segment is marked
    `pruned_at`, and later checks compare it with the bucket only. Audit
    events stay append-only: an update is always refused, and a delete
    only inside the retention sweep's transaction.

Example:

```powershell
$headers = @{
  Authorization = 'Bearer dev-platform-admin-token-change-me-000000000000'
  'Idempotency-Key' = 'tenant-acme-001'
}
$body = @{ slug = 'acme'; displayName = 'Acme Ltda' } | ConvertTo-Json
Invoke-RestMethod http://localhost:8088/v1/tenants `
  -Method Post -Headers $headers -ContentType application/json -Body $body
```

Typical flow. Every mutation needs an `Idempotency-Key`; mutations of an
existing resource also need `If-Match: "<version>"`, taken from the resource's
`version` field or `ETag`.

1. `POST /v1/tenants`: a worker provisions the tenant cell.
2. `POST /v1/tenants/{id}/domains`: publish the returned TXT record
   (`_starmail-verification.<domain>`). The worker polls DNS, marks the domain
   `verified` and creates it in the cell (`active`).
3. `POST /v1/tenants/{id}/mailboxes` with `domainId`, `localPart` and
   `password`: the account is created in the cell.
4. `POST .../mailboxes/{id}/disable|enable|rotate-credentials` and
   `DELETE .../mailboxes/{id}`.
5. `POST /v1/tenants/{id}/suspend|resume|rotate-credentials` and
   `DELETE /v1/tenants/{id}` (platform administrators only).
6. `GET /v1/tenants/{id}/usage` and `GET|PUT /v1/tenants/{id}/quota`.
7. `POST /v1/role-bindings` and `DELETE /v1/role-bindings/{id}`: tenant
   administrators grant and remove roles on their own tenant; only platform
   administrators grant `platform_admin`. Nobody can remove their own binding,
   and a binding the actor may not manage answers `404`.
8. `GET /v1/me`: the actor, its tenant roles and the permissions they grant.
   Clients use it to choose which controls to show; it authorizes nothing.
9. `PUT /v1/tenants/{id}/branding` (with `If-Match`): tenant administrators
   set the colour, https logo URL and support address of their tenant.
10. `POST /v1/tenants/{id}/break-glass`: an actor holding `platform_support`
    (granted by a platform administrator; no standing tenant access) opens
    time-bound access to one tenant for 5-240 minutes, with a reason. The
    tenant sees the session in its role bindings and audit log; every event
    the actor causes meanwhile carries `breakGlassBindingId`. The holder, a
    tenant admin or a platform admin can end it with
    `DELETE /v1/role-bindings/{id}`. It stops granting at `expiresAt`, and the
    worker then removes it and audits `break_glass.expired`.
11. `POST /v1/tenants/{id}/webhooks`: tenant administrators register up to
    ten https endpoints and the audit actions each receives (`*`,
    `mailbox.created`, `mailbox.*`). The response shows the signing secret
    once; `rotate-secret`, `test`, `deliveries` and `.../retry` complete the
    set. See "Webhooks" below.
12. `GET /v1/tenants/{id}/audit-export`: the tenant's audit log as signed
    NDJSON, paged with `after`. Verify it with the key from
    `GET /v1/audit-export/keys` or offline:
    `starmail-control-plane verify-audit-export export.ndjson <key>`.
13. `GET|PUT /v1/tenants/{id}/mail-policy` (PUT with `If-Match`): message
    size, recipients per message, sending rate and Trash retention within
    the plan's limits. See "Mail policy" below.
14. `GET /v1/login-discovery?domain=` (no authentication): the cell an
    address signs in at, for sign-in pages and mail clients. See "Login
    discovery" below.
15. `POST /v1/tenants/{id}/scim-tokens`: tenant administrators issue a SCIM
    token; the tenant's identity provider then manages mailboxes at
    `/scim/v2/tenants/{id}/Users`. See "SCIM provisioning" below.
16. `GET|PUT /v1/tenants/{id}/sso` (PUT with `If-Match`): the tenant's
    OpenID provider; users then sign in to the cell with the provider's
    access tokens. See "Single sign-on" below.
17. `POST /v1/tenants/{id}/backups`, `GET|PUT /v1/tenants/{id}/backup-policy`
    and `POST /v1/tenants/{id}/backups/{backupId}/restore` (with `If-Match`):
    encrypted backups, their schedule and retention, and restores.
    `POST /v1/tenants/{id}/legal-holds` and `.../legal-holds/{holdId}/release`
    place and release legal holds. See "Backups, restores and legal holds"
    below.
18. `GET /metrics` (bearer `STARMAIL_METRICS_TOKEN`) for Prometheus,
    `POST /v1/alerts/alertmanager` (bearer `STARMAIL_ALERTMANAGER_TOKEN`)
    for Alertmanager, and `GET /v1/alerts` / `GET /v1/tenants/{id}/alerts`
    to read the alerts. See "Metrics and alert routing" below.
19. `POST /v1/tenants/{id}/mailbox-imports` (CSV or JSON, with a dry run) and
    `GET /v1/tenants/{id}/mailbox-export` (CSV or JSON): bulk mailbox import
    and export. `POST /v1/tenants/{id}/migrations` copies an external IMAP
    account into a mailbox; `.../migrations/{migrationId}/cancel` and
    `.../retry` (with `If-Match`). See "Bulk import, export and mail
    migration" below.

The StarMail console in the Bulwark fork (`/starmail`, see
`bulwark/.env.example`) is the admin UI over these endpoints.

For local tests with domains you do not control, start the stack with
`STARMAIL_DOMAIN_VERIFICATION=accept-all`. It is refused unless
`STARMAIL_AUTH_MODE=dev`.

## Current security boundary

`STARMAIL_AUTH_MODE` has no default: it must be `dev` or `oidc`, so a
deployment cannot fall back to development tokens by omission. The bearer
token is intentionally development-only. `STARMAIL_AUTH_MODE=oidc`
enables OIDC discovery, asymmetric JWT signature verification, exact
issuer/audience checks and database-backed RBAC. Configure
`STARMAIL_OIDC_ISSUER` and `STARMAIL_OIDC_AUDIENCE`; HTTP issuers are rejected
unless explicitly allowed for a local identity-provider test.

All mutation endpoints require an idempotency key and record an audit event in
the same transaction as the requested state change. Mutations of existing
resources use optimistic concurrency: `428` without `If-Match`, `412` on a
stale version. Audit events and usage samples are append-only, enforced by
database triggers. The local `mock` provisioner is accepted only with
development authentication. It exercises job leases, retries and cell
lifecycle without gaining access to the Docker daemon.

Outside `dev`, the control plane also refuses to start with a secret this
public repository publishes:
- the development master key, current or previous;
- any token containing `change-me` (metrics, Alertmanager, edge, cellcrypt);
- a `DATABASE_URL` with the `starmail:starmail` credentials.

The first platform administrator of an OIDC deployment is created once from
the command line. It writes the binding and its audit event together:

```sh
starmail-control-plane bootstrap-platform-admin '<oidc subject>'
```

It needs only `DATABASE_URL`, and refuses when any platform administrator
exists. Later administrators are granted with `POST /v1/role-bindings`.
See [PRODUCTION.md](../PRODUCTION.md).

`STARMAIL_DEV_ACTOR_TOKENS` (development only) maps extra static tokens to
actor ids whose permissions come from role bindings, exactly like OIDC
subjects, so the permission matrix can be exercised locally.

### Rate limits

The API meters every request (except `/health/*`) with token buckets kept
in Postgres and shared by every API replica:

| Budget | Default | Key |
|---|---|---|
| `STARMAIL_RATE_LIMIT_PER_IP` | `1200/m` | client address |
| `STARMAIL_RATE_LIMIT_PER_TOKEN` | `600/m` | bearer token (by digest) |
| `STARMAIL_RATE_LIMIT_EXPENSIVE` | `30/m` | bearer token, for audit and mailbox exports, imports, backups, restores, migrations, job retries, domain verification and live DNS checks |
| `STARMAIL_RATE_LIMIT_AUTH_FAILURES` | `20/m` | client address, per `401` answered |

A rate `N/s`, `N/m` or `N/h` allows bursts of `N` and refills over the
period. A spent budget answers `429 rate_limited` with `Retry-After` and
`details.scope`, and counts `starmail_http_rate_limited_total{scope}`.

Once an address has spent its failure budget, it is refused before its
token is even checked, so guessing tokens costs one budget per address.
Tokens that authenticated in the last 15 minutes, and the configured
machine tokens (metrics, Alertmanager, mail edge), still pass: a guesser
on a shared address does not lock out the people behind it.

The client address is the TCP peer. `X-Forwarded-For` is believed only from
`STARMAIL_TRUSTED_PROXIES` (CIDRs, comma-separated), read right to left up
to the first untrusted hop. The StarMail console forwards its user's address,
so list the console's address there, and any reverse proxy in front of the
API. `STARMAIL_RATE_LIMIT=off` disables metering, for example behind a
gateway that does its own.

The buckets live in two unlogged tables (`rate_limit_buckets`,
`rate_limit_known_good`). One call of `rate_limit_take` per request takes
from all of the request's buckets at once, under row locks, on the
database clock: replicas spend one budget between them, concurrent
requests never overspend it, and restarting a replica forgets nothing.
The worker prunes buckets that are full again. If the store fails, the
replica keeps metering with buckets of its own rather than refusing or
waiving every request, and counts
`starmail_rate_limit_store_errors_total{operation}`. A Postgres crash
empties the unlogged tables, which only hands every client a full
allowance. `STARMAIL_RATE_LIMIT_STORE=memory` keeps the buckets in the
process instead (one replica only: with several, the limits multiply).

### High availability

The API and the worker run as several replicas on one Postgres:

- **API.** Replicas keep no state of their own: requests, idempotency keys
  and rate budgets (above) are all in Postgres, so any replica answers any
  request and a load balancer may send each request anywhere.
- **Workers.** Jobs are claimed with `FOR UPDATE SKIP LOCKED` under a
  lease that a heartbeat extends (`locked_by` is the worker id); a worker
  that dies leaves its job to be recovered when the lease lapses (5
  minutes), and per-tenant order holds across workers. The periodic tasks
  (break-glass expiry, alert and rate-limit pruning, re-sealing, stale-job
  recovery, usage, reconciliation, volume unlocks, scheduled backups and
  their retention sweep) run under one advisory lock: whichever worker
  holds it runs each task when it is due, once per interval across the
  fleet (`worker_task_runs`), and another takes over within seconds when
  it dies. Without `STARMAIL_WORKER_ID` a worker names itself after its
  host plus a random suffix; replicas must never share an id.
- **Tenant networks.** Every worker joins the tenant networks it works on,
  and a tenant's network is emptied of every worker and of the edge before
  it is removed.

`compose.ha.yml` is the overlay for one host:

```bash
docker compose -f compose.control-plane.yml -f compose.ha.yml up -d
```

It adds a second API replica and a second worker, and `api-gateway`
(nginx, `http://127.0.0.1:8089`, `STARMAIL_API_GATEWAY_PUBLISH`), which balances the replicas and fails
over when one stops answering. It overwrites `X-Forwarded-For` with the
client it saw and is the only proxy the replicas trust, at a fixed address
on its own network (`STARMAIL_API_GATEWAY_IP`, `STARMAIL_API_FRONT_SUBNET`).
The mail edge reads its routes through the gateway. Prometheus scrapes
every replica (`observability/prometheus/targets-ha/`), so a replica that
dies shows as down instead of vanishing.

Not covered yet: Postgres stays one instance in Compose (use a managed or
replicated one in production). Spreading cells over several hosts is
described next.

### Cells across hosts

Cells can run on several Docker hosts. Each host runs its own workers,
docker-proxy, netguard, cellcrypt and mail edge; all of them share the
control plane's Postgres and API.

- **Hosts.** A worker started with `STARMAIL_CELL_HOST=<id>` (default
  `default`; lowercase letters, digits, dashes) registers its host and
  checks in every 30 seconds. `GET /v1/platform/cell-hosts` lists the
  hosts, their cells, their capacity and whether a worker checked in
  within two minutes (`online`). `PATCH /v1/platform/cell-hosts/{host}`
  (with `If-Match`) sets:
  - `state`: `active` or `cordoned`;
  - `capacity`: the most cells, or `null` for no limit;
  - `zone`;
  - the edge relay, `relayAddress` and `relayFingerprint` (below).

  `DELETE` forgets a host that has no cells and no queued work. Platform
  administrators only; every change is audited.
- **Placement.** A new tenant's cell goes to the active, online host with
  the fewest cells that is below its capacity. `cellHost` or `zone` in
  `POST /v1/tenants` narrows the choice. When no host can take the cell,
  the request fails with `409 no_cell_host_available`. Before any host has
  checked in (a single host starting up), the first worker to claim the
  tenant takes it.
- **Jobs.** A worker claims only the jobs of tenants placed on its host,
  plus the jobs that name its host. Periodic tasks that touch cells or
  local files (volume unlocks, removing local backup files) run once per
  host. The cell metrics targets list only the cells of the worker's
  host, so each host's worker serves its own cells to Prometheus.
- **Moves.** `POST /v1/tenants/{id}/move` (with `If-Match`; optional
  `cellHost`, otherwise the placement chooses) moves a cell to another
  host. The cell is marked `moving` and its mail is deferred. Then:
  1. On the old host, `move_tenant` stops the cell and takes an offline
     backup (trigger `pre_move`).
  2. On the new host, `move_tenant_in` restores that backup into a new
     cell and starts it.
  3. On the old host, `release_cell` removes the old cell's resources.
  4. On the new host, `rotate_cell_credentials` replaces what the old
     host knew: the cell administrator credential, the token encryption
     key (signing out every session) and the TLS identity, with the
     edge's pin (audited `tenant.credentials_rotated`, reason `moved`).
     The edge pins the new certificate at its next route refresh, so
     logins may be refused for those seconds. A tenant suspended during
     the move is not rotated; run `rotate-credentials` once it resumes.

  Work queued during the move runs on the new host once the cell is
  there. If either of the first two steps fails for good, the tenant goes
  back to its old host, where its data still is, and its cell is started
  again (`tenant.move_rolled_back`). The target host must be able to read
  the backup: use the S3 location, or mount the same backup directory on
  every host and set `STARMAIL_BACKUP_DIR_SHARED=true`. Otherwise the move
  is refused before the cell stops. A backup in another host's local
  directory is not restored on this one (`backup_on_another_host`).
- **Draining.** `POST /v1/platform/cell-hosts/{host}/drain` cordons the
  host and moves each of its cells to the host the placement chooses. It
  lists the cells it could not move now (busy, not provisioned, no room);
  draining again later moves them.
- **Mail.** Each host's edge joins only that host's tenant networks, so a
  mail session that lands on the wrong host's edge is relayed:
  - `STARMAIL_EDGE_CELL_HOST` names the edge's host. Its route table then
    names, for a cell on another host, that host's relay (`via`).
  - The edge serves its relay on `STARMAIL_EDGE_RELAY_BIND` (TLS) with
    the certificate `STARMAIL_EDGE_RELAY_CERT`/`STARMAIL_EDGE_RELAY_KEY`.
    Both are generated, self-signed, when neither file exists; keep them
    on a volume. The edge logs the certificate's SHA-256 at start:
    register it with the relay's address on the host (`PATCH`, above).
  - An edge opens TLS to another host's relay, accepts only the
    registered certificate, and presents its own relay certificate
    (mutual TLS). The relay accepts only a certificate registered as
    another host's relay (`relayPeers` in its route table) and knows which
    host is asking. `STARMAIL_EDGE_RELAY_TOKEN` is optional on top, the
    same on every edge. The relay connects only to its own host's cells,
    on their SMTP and client ports. What crosses it is what the edge would send the cell directly:
    the PROXY header with the client's address, then SMTP, or TLS pinned
    to the cell's certificate for mail clients. The relay is on the
    cell's tenant network, which the cell trusts PROXY headers from, so
    it checks the asking edge's header before writing its own: it must
    be a PROXY v2 header for TCP, name the cell the relay connected to,
    and name a client address that a client of another host's edge can
    have. Loopback, link-local, multicast and the cell's own address are
    always refused; with `STARMAIL_EDGE_RELAY_SOURCES=public` (the
    default) private and reserved addresses too. Set `any` on hosts whose
    edges see private addresses (behind a load balancer or NAT without
    PROXY, or in development). A refused connection is closed, logged
    with the asking host and counted
    (`starmail_edge_relay_proxy_refused_total{host,reason}`, alert
    StarMailEdgeRelayProxyRefused).
  - A cell on a host with no relay registered is deferred by the other
    hosts' edges.
  - Point MX and the client host name at any or every edge.
- **Metrics and alerts.** The API exports per host:
  - `starmail_cell_host_info{host,state,zone}`;
  - `starmail_cell_host_last_seen_age_seconds`;
  - `starmail_cell_host_cells` and `starmail_cell_host_capacity`;
  - `starmail_cell_moves_in_progress` and
    `starmail_cell_move_oldest_age_seconds`.

  Edges count relayed connections
  (`starmail_edge_relayed_total{host,outcome}`,
  `starmail_edge_relay_connections_total{outcome}`,
  `starmail_edge_relay_peer_connections_total{host}`). The alerts are
  StarMailCellHostDown, StarMailCellMoveStuck and
  StarMailCellHostNearlyFull, with runbooks.

#### Per-host credentials

Each cell host can hold credentials that reach only its own tenants:

- **Relay.** Each edge's relay certificate is its credential towards the
  other hosts' relays. Registering it (`relayFingerprint`) admits it; a
  certificate names one host only (`409 relay_fingerprint_in_use`).
  Clearing it (`{"relayFingerprint": null}`) or removing the host revokes
  it within one route refresh (15 s).
- **Database.** A host's worker can connect with a PostgreSQL role of its
  own, a member of `starmail_cell_host` mapped to the host in
  `cell_host_roles` (`compose.cell-host.yml` shows the SQL). Row-level
  security shows that role only:
  - the tenants on its host, a tenant moving off it, and a tenant whose
    job names the host (releasing a cell it no longer runs) until ten
    minutes after that job, with their cells, domains, mailboxes, secrets,
    backups, migrations and jobs;
  - jobs that name its host, its own host row (of which it writes only
    what a check-in reports) and periodic tasks;
  - audit events written, never read (platform events only about cell
    upgrades).

  It has no access to platform secrets, audit keys, webhook endpoints,
  SCIM tokens, idempotency keys, rate limits, alerts or the audit
  archive. The tables' owner, which the API and fleet workers use, is not
  subject to row-level security. Migration `0025` creates the group role
  when the migrating role may create roles; otherwise it says so and host
  roles stay unavailable.
- **Host-scoped worker** (`STARMAIL_WORKER_SCOPE=host`, worker mode only):
  - checks at start that its role maps to `STARMAIL_CELL_HOST`, and
    refuses to run otherwise;
  - runs no migrations, no fleet-wide sweeps or schedulers, no webhook
    deliveries and no audit archive: run at least one fleet worker;
  - never loads the derivation root. Its cells' metrics credentials come
    from a key of its own (`STARMAIL_HOST_KEY_FILE`, made when missing).
    Cells it takes over are reconfigured at their next usage run, until
    then their metrics are unreadable.
- **Sealing key** (no master key on the host). Every tenant value is
  sealed under a data key of its tenant (`t1.` values, migration `0026`),
  kept sealed under the master key (`tenant_keys`) and, per host, under
  that host's own sealing key (`tenant_key_grants`):
  - `POST /v1/platform/cell-hosts/{host}/sealing-key` issues the host a
    random key, returned once; give it to the host's worker as
    `STARMAIL_HOST_SEALING_KEY`, with no `STARMAIL_MASTER_KEY` there (both
    together are refused). Issuing again replaces it; `DELETE` revokes it.
  - The fleet's maintenance (every 5 s) grants a tenant's data key to each
    sealed host that may see the tenant (the same rule as the row-level
    security above) and drops every other grant: a cell moved there waits
    seconds; ten minutes after its last work on a tenant, a host loses the
    grant.
  - Such a worker checks at start that its key is the host's current one,
    claims only jobs of tenants granted to it, and seals what it makes
    under their data keys. Its role reads its own grants and its tenants'
    rows of `tenant_keys` (sealed under the master key, so of use only to
    a host still given it), never the hosts' keys.
  - The fleet re-seals tenant values still under the master key into their
    data keys (on upgrade, and as soon as a key is issued). A master-key
    rotation then re-seals only the data keys, the hosts' keys and the
    platform's own secrets.
  - Data keys rotate (migration `0027`). When a sealed host loses a tenant
    (its grant dropped after a move), when a host's sealing key is revoked
    (for each tenant it was granted), or on
    `POST /v1/tenants/{id}/data-key/rotate`, the fleet makes a new key
    generation within seconds (values name theirs: `t2.<generation>.`),
    grants it only to the hosts that may see the tenant now, and moves the
    tenant's values to it. The previous key is kept, and granted with it,
    until no value is under it and an hour has passed (processes that
    loaded it before the rotation finish with it); every process reloads
    a tenant's keys when their generation changes. A host that lost the
    tenant never gets the new key, so nothing sealed afterwards opens
    there. `GET /v1/tenants/{id}/data-key` shows the state (never the key);
    `starmail_tenant_data_key_rotations{state}` and
    `starmail_tenant_data_key_rotation_oldest_seconds` (alert
    StarMailTenantKeyRotationStuck). Rotating the key does not change the
    secrets it seals: a host that held them still knows them; rotate the
    cell credentials where that matters.
- Without a sealing key the worker needs the master key, which opens every
  tenant's values; it warns at start, reports it at check-in
  (`holdsMasterKey`), and the API exports
  `starmail_cell_host_holds_master_key{host}` and
  `starmail_cell_host_sealing_key{host}` (alert
  StarMailScopedHostHoldsMasterKey). While the derivation root has never
  been rotated, the root *is* the first master key: rotate it once before
  giving hosts roles (`starmail_derivation_root_is_master_key`,
  `starmail_cell_host_database_scoped{host}`, alert
  StarMailScopedHostsUnrotatedRoot). `GET /v1/platform/cell-hosts` lists
  each host's `databaseRoles`, `sealingKeyGeneration`, `tenantKeyGrants`
  and `holdsMasterKey`.

### Secrets

`STARMAIL_MASTER_KEY` (64 hex characters, required except on a cell host
given its sealing key) seals secrets with XChaCha20-Poly1305 and can be
rotated (below). Tenant values are sealed under their tenant's data key,
itself sealed under the master key ("Per-host credentials" above). The
tenant id and purpose are authenticated data, so a ciphertext cannot be
replayed into another tenant.
Sealed values are:

- the per-tenant cell administrator credential (`tenant_secrets`), injected
  into the cell as `STALWART_RECOVERY_ADMIN` and rotated with
  `POST /v1/tenants/{id}/rotate-credentials`;
- mailbox passwords, kept only inside the job payload until the worker applies
  them and wiped when the job finishes. Idempotency hashes use a keyed
  fingerprint, so passwords never reach idempotency records, responses or
  audit metadata.

Tenant deletion removes the sealed credentials together with the cell volumes,
and erases the keys of the tenant's backups. This is erasure of control-plane
secrets plus volume destruction; mail data in a running cell is not yet
encrypted with a per-tenant key (Phase 6).

#### Rotating the master key

Sealed values name their key (`v2.<key id>.…`, where the key id is a public
fingerprint of the key). Several keys can be configured at once, so the
master key rotates without downtime:

1. Generate a key (`openssl rand -hex 32`). Set it as `STARMAIL_MASTER_KEY`,
   put the old key first in `STARMAIL_MASTER_KEY_PREVIOUS`
   (comma-separated, newest first), and restart the API and the worker
   together. Both keys open values; new values use the new key.
2. The worker re-seals every stored value under the new key within a
   minute, and again every minute after that: the derivation root, cell
   administrator credentials, backup data keys, queued mail-migration
   passwords and passwords in queued jobs. Values no configured key opens
   are logged and left alone.
3. `GET /v1/platform/keys` (platform administrators) counts the values under
   each key. When `previousKeysRetirable` is true, remove the old key from
   `STARMAIL_MASTER_KEY_PREVIOUS` and restart.

Secrets that are derived instead of stored (webhook secrets, SCIM tokens,
idempotency fingerprints, the audit-export signing key and cell metrics
credentials) come from a derivation root: random key material sealed in
`platform_secrets`. The first start of this release keeps their current
values by making the root the key they were derived from (the newest
previous key when the rotation happens in the same upgrade). Rotating the
master key re-seals the root and changes none of them. A process whose
keys cannot open the root refuses to start, instead of running with wrong
secrets.

Master-key rotation protects against a lost or retired key, not a leaked
root: after a suspected compromise of the master key, rotate the master key
and then the derivation root.

#### Rotating the derivation root

`POST /v1/platform/keys/root/rotate` (platform administrators, with an
idempotency key) makes a new random root current and keeps the old one as
previous, sealed beside it. Every API and worker process loads the change
within 30 seconds.

- New webhook secrets, SCIM tokens, cell metrics credentials, idempotency
  fingerprints and audit signatures use the new root.
- What was issued under the old root keeps working: each webhook endpoint
  signs with the root its secret came from, and SCIM tokens issued under the
  old root still authenticate. Tenants move by rotating the webhook secret
  (`rotate-secret`) and by replacing their SCIM tokens.
- The worker reconfigures each cell's metrics credential at its next usage
  run; until then the metrics proxy falls back to the old credential.
- Every audit-export verifying key is kept in `audit_signing_keys` and
  published at `GET /v1/audit-export/keys`, current first, so exports signed
  before the rotation still verify.
- An idempotent retry that carries a password and spans the rotation is
  answered `409 idempotency_key_reused`: its fingerprint changed. Send it
  again with a new key.

`GET /v1/platform/keys` shows `root`: the current and previous root ids,
when the rotation happened, and the webhook endpoints and live SCIM tokens
still depending on the previous root, per tenant (the first 100). Once
`previousRootRetirable` is true, `POST /v1/platform/keys/root/retire`
drops the previous root. Retiring is refused for two minutes after a
rotation (`root_rotation_settling`), so that every process has the new root
first. It is also refused while dependents remain (`root_has_dependents`),
unless the body is `{"force": true}`. With force, those SCIM tokens stop
working, and those endpoints' deliveries fail, saying why, until the tenant
rotates the secret. One rotation runs at a time: retire the previous root
before rotating again. Both steps are audited (`platform.root_rotated`,
`platform.root_retired`).

Tenants are told what to rotate:

- At rotation, every live tenant holding webhook secrets or live SCIM tokens
  issued under the previous root gets a `secrets.rotation_required` audit
  event. Its `data` names them (`webhookEndpointIds`, `scimTokenIds`, at most
  100 each, with counts) and points at the notice. Like any tenant audit
  event it reaches the tenant's webhooks subscribed to `secrets.*`, signed
  with the secret the endpoint still holds.
- A forced retirement sends `secrets.invalidated` the same way, naming what
  stopped working. An endpoint whose own secret stopped working may still
  receive it, signed with its old secret, while the worker has not reloaded
  the roots (up to 30 s); its later deliveries fail. The console still shows
  it.
- `GET /v1/tenants/{tenantId}/secret-notices` lists what is not under the
  current root, each with `reason` `previous_root` (works until retirement)
  or `retired_root` (stopped). `read_tenant` sees the counts; endpoints are
  listed with `view_audit`, tokens with `manage_scim`. The console shows it
  as a banner above the tenant's tabs, with links to the webhook and SCIM
  tabs, until nothing is left.
- Tenants with security contacts are e-mailed too (below). The rotation and
  retirement responses, and their platform audit events, report
  `tenantsNotified` and `tenantsEmailed`.

A rotation has a deadline. `retireBy` in the rotation's body sets it, from
two minutes to a year ahead; the default is 30 days. It is reported by the
rotation, by `GET /v1/platform/keys` (`root.retireBy`) and by each tenant's
secret notice (`rotation.retireBy`). When it passes, the fleet's worker
retires the previous root with force, exactly as the endpoint would. A
leaked root therefore stops being useful at the latest by the deadline,
whether or not anyone remembers to retire it. The retirement's audit event
says `"deadline": true`.

When the root may have leaked, rotate with `{"reason": "compromise"}`:

- the deadline defaults to 24 hours (`retireBy` can still set it, down to
  two minutes);
- the reason is recorded with the previous root and reported by the
  rotation, `GET /v1/platform/keys` (`root.reason`), each tenant's notice
  (`rotation.reason`) and the `secrets.rotation_required` event;
- the e-mails' subjects start `[StarMail] URGENT` and say the key may have
  been exposed, and the console's banner says to rotate now.

A window of a day or less sends no reminders. Retiring by hand earlier
(`force`) is still possible.

#### Security notices by e-mail

Tenant administrators (`manage_access`) set where security notices go with
`PUT /v1/tenants/{tenantId}/security-contacts` (`{"emails": [...]}`, at
most 10; an empty list stops them). Role bindings name OIDC subjects, not
addresses, so this list is separate. Its audit event records counts, not
addresses.

A tenant holding secrets issued under the previous root is e-mailed:

- at rotation, with what to rotate and the deadline;
- a week before the deadline, and a day before it, if it still holds any
  (each reminder needs a window of at least twice its lead time: under
  two weeks skips the first, under two days both);
- after a forced retirement, with what stopped working.

Each notice is written to an outbox (`notification_emails`) in the
transaction that decides it, once per tenant, root and stage, to the
contacts as they are then. The fleet's workers send it through the relay in
`STARMAIL_NOTIFY_SMTP_URL`:

- `smtp://host[:587]` requires STARTTLS; `smtps://host[:465]` is TLS from
  the start. `smtp+plain://` is refused outside development.
- `STARMAIL_NOTIFY_FROM` (required) is the sender.
- `STARMAIL_NOTIFY_SMTP_USERNAME` and `STARMAIL_NOTIFY_SMTP_PASSWORD_FILE`
  are used with AUTH PLAIN, only over TLS.
- `STARMAIL_NOTIFY_SMTP_CA` is a PEM file of certificates to trust instead
  of the system roots.

The relay's certificate is verified. A failed attempt is retried for about
a day; a `5xx` refusal is not retried. Host-scoped workers neither read nor
send the outbox.

Without a relay, notices wait. The API's metrics report them
(`starmail_notification_emails_pending`,
`starmail_notification_email_oldest_pending_age_seconds`,
`starmail_notification_emails_failed_last_day`), and the alerts
`StarMailNotificationEmailsStuck` and `StarMailNotificationEmailsFailed`
fire. The worker counts submissions in
`starmail_notification_emails_total{kind,outcome}`. Notices link to the
tenant's secret notice under `STARMAIL_PUBLIC_API_URL` when it is set.

Values sealed by releases before key ids (`v1.`) stay readable with any
configured key and are re-sealed like the others. Backups are not
rewritten: their data keys are re-sealed, and the files stay encrypted
with the data keys they always had.

### Quotas and metering

Each tenant gets plan defaults (domains, mailboxes, allocated storage, default
mailbox size). Hard limits are enforced when domains and mailboxes are
created, under a row lock on the tenant and from control-plane records only,
so decisions stay correct with retries, concurrency and delayed metrics. A
periodic `collect_usage` job (`STARMAIL_USAGE_INTERVAL_SECS`) reads
`usedDiskQuota` per account from the cell (never message content), appends
`usage_samples`, ignores out-of-order observations and records a
`quota.soft_limit_exceeded` audit event at most once every 24 hours.

### Webhooks

Audit events become webhook deliveries in the database: a trigger on
`audit_events` queues one delivery per matching enabled endpoint in the
transaction that records the event, so there is no event without its
deliveries and no delivery without its event. The worker's dispatcher sends
them (8 at a time, 10 s timeout) and retries anything but a 2xx from 30 s up
to 6 h, 14 attempts in about a day; then the delivery is `failed` and can be
retried by hand. Finished deliveries are kept for 30 days, and response bodies
are never stored. A deleted tenant's endpoints are removed once they have
nothing left to send, so its final `tenant.deleted` event still goes out.

- Signing: `StarMail-Signature: v1=<hex>` is HMAC-SHA-256 under the endpoint
  secret of `"<StarMail-Timestamp>.<raw body>"`. Receivers should compare in
  constant time, reject old timestamps and deduplicate on
  `StarMail-Event-Id`. Secrets are derived from the master key, the endpoint
  id and a generation that rotation increments, so they are never stored;
  they are left out of idempotency records and audit metadata, which name
  only the endpoint's origin (URL paths often carry tokens).
- Network boundary: endpoints must be https on a public host. The resolver
  used for delivery drops every loopback, private, shared, link-local,
  multicast, documentation and reserved address, including IPv4 embedded in
  IPv6, so DNS rebinding cannot reach internal services; redirects and
  proxies are not followed. `STARMAIL_WEBHOOK_ALLOW_PRIVATE=true` lifts this
  for local development and is refused unless `STARMAIL_AUTH_MODE=dev`.

### Signed audit export

`GET /v1/tenants/{id}/audit-export` (`view_audit`) returns up to 5,000 events
per page as newline-delimited JSON: a header, the events oldest first, a
footer with `eventCount`, `complete` and `next`, and a signature line. The
Ed25519 signature covers the SHA-256 of everything before it, so events
cannot be added, dropped or edited, and a partial page cannot pass for a
complete one. The key is derived from the master key and published, without
authentication, at `GET /v1/audit-export/keys` (JWK). Every export is itself
audited as `audit.exported`.

### Audit archive

The append-only trigger stops the application from rewriting the audit log,
but not a database superuser. With `STARMAIL_AUDIT_ARCHIVE_S3_BUCKET` set,
the worker ships the whole audit log (every tenant and the platform) to a
bucket with S3 Object Lock, where no one can change it:

- **On commit.** Each transaction that writes audit events sends a
  notification when it commits (trigger `audit_events_notify`, migration
  `0024`). The worker listens and ships the new events
  `STARMAIL_AUDIT_ARCHIVE_BATCH_MS` later (default 2,000, so a burst makes
  one segment). Events held back by an older transaction that is still open
  are retried every 5 seconds. Every `STARMAIL_AUDIT_ARCHIVE_INTERVAL_SECS`
  (default 300) the worker also ships whatever is waiting, in case a
  notification was missed (a dropped connection is reported and the worker
  listens again). `STARMAIL_AUDIT_ARCHIVE_ON_COMMIT=false` ships on the
  interval only.
- Events are written as segments `audit/000000000001.ndjson`, ... (up to
  5,000 events each). A segment is a signed audit export (the format and
  key above) whose header also carries `archive`
  (`starmail.audit-archive.v1`), its `segment` number and `previous`, the
  SHA-256 of the whole previous segment. Removing, reordering or editing a
  segment breaks the chain.
- Each object is uploaded locked (`x-amz-object-lock-mode`, default
  `COMPLIANCE`: no one, the account root included, can delete or overwrite
  that version before it expires) for `STARMAIL_AUDIT_ARCHIVE_RETENTION_DAYS`
  (default 2557, seven years). The worker reads the lock back before it
  records the segment, so a store that ignores Object Lock ships nothing,
  and a bucket created without Object Lock is reported at start.
- Events are taken in the order of the transaction that wrote them, up to
  the oldest transaction still running (`audit_events.txid`, migration
  `0018`). An event whose transaction commits late is never skipped.
- One worker ships at a time (advisory lock). A segment uploaded by a run
  that stopped before recording it is adopted on the next run, so each key
  holds one version. Something else at the next key stops the archive
  (`segment N is already in the bucket ...`).
- **Checked on a schedule.** Every `STARMAIL_AUDIT_ARCHIVE_VERIFY_SECS`
  (default 3600, `0` turns it off), the worker reads segments back and
  checks them against the database. Each check reads the version recorded
  at upload (`audit_archive_segments.version_id`), not the latest. It
  checks that the object is locked, that its SHA-256 is the recorded one,
  the signature, and that it follows the previous segment. It also checks
  that the database still holds exactly the segment's events in its range,
  unchanged. Each run checks up to 100 segments never checked, then the 20
  checked longest ago, so the whole archive is checked again over time.
  The result is stored on the segment (`verified_at`, `verify_error`). A
  failure is logged and counted in `starmail_audit_archive_verify_failures`,
  and `StarMailAuditArchiveMismatch` pages. `StarMailAuditArchiveUnverified`
  warns when a segment has waited three hours for its first check.

Create the bucket with Object Lock enabled (it cannot be added later on
some stores). Give the credentials `PutObject`, `GetObject` and
`GetObjectVersion` and `GetBucketObjectLockConfiguration` on the prefix, and
nothing else. A superuser can still rewrite events that have not been
shipped yet: a few seconds' worth with notifications on, at most one
interval if they are off or lost. A shipped event that is rewritten or
removed shows at the next check of its segment. `starmail_audit_archive_pending_events`,
`starmail_audit_archive_oldest_pending_age_seconds`,
`starmail_audit_archive_segments` and
`starmail_audit_archive_last_segment_timestamp_seconds` (API `/metrics`, only
when the archive is configured) track the backlog, and
`StarMailAuditArchiveLagging` fires after an hour without shipping.

To check the archive, download every segment's original version and run:

```sh
starmail-control-plane verify-audit-archive <directory> <key>...
```

It checks every signature (give every `x` from `GET /v1/audit-export/keys`,
which keeps earlier keys after a root rotation), the numbering and the
chain, and prints the head digest, which should match the last
`audit_archive_segments.sha256`. Read objects by version
(`list-object-versions`): each key should have exactly one. With write
access to the bucket, someone can put a newer version on top of a segment.
The locked original stays, but a plain download returns the newer version,
which then fails verification.

### Mail policy

Each plan sets defaults and ceilings for four limits that the cell enforces:

| Plan | Largest message | Recipients | Messages per user per hour | Trash kept (days) |
|---|---|---|---|---|
| standard | 25 MiB (max 50) | 50 (max 100) | 200 (max 500) | 30 (max 365) |
| business | 50 MiB (max 100) | 100 (max 500) | 500 (max 2,000) | 30 (max 365) |
| enterprise | 100 MiB (max 150) | 500 (max 1,000) | 2,000 (max 10,000) | 30 (max 365) |

Tenant administrators (`manage_policy`) store overrides; omitted fields
follow the plan, and values outside `[minimum, limit]` are refused with
`mail_policy_out_of_range`. Each change bumps a policy generation and queues
`apply_mail_policy`, which writes the cell's `MtaStageData`, `MtaStageRcpt`
and `DataRetention` settings and one inbound throttle keyed on the
authenticated sender, then hot-reloads the settings without a restart.
Provisioning and credential rotation apply the current policy before the
tenant becomes active again; a suspended tenant gets it on resume. `GET`
reports `applied` once the cell runs the latest generation. Both events are
audited (`tenant.mail_policy_updated`, `tenant.mail_policy_applied`).

### Login discovery

`GET /v1/login-discovery?domain=acme.com` (or `?email=alice@acme.com`) is
public, like an MX record, so a sign-in page can ask it before anyone is
authenticated. It answers `serverUrl`, `sessionUrl`, the tenant's display
name and branding, only for domains that are verified and set up in the cell
(`active`), of active tenants whose cell is ready. Unknown domains, pending
domains and suspended tenants all get the same 404, and answers are cacheable
for 60 seconds.

`STARMAIL_CELL_PUBLIC_URL` says where clients reach a cell, for example
`https://{slug}.mail.example.com` (`{slug}` or `{tenantId}` is required; a
bare https origin; http only in development). Unset in development, the
cell's published HTTP port is answered; unset with OIDC, discovery answers
404 for every domain. The cell is told its address too
(`STALWART_PUBLIC_URL`), so the URLs in its JMAP session and OAuth metadata
name it rather than the container. A new address recreates the cell
container (the volumes keep its data). In development the published port is
only known once the cell has started: a new cell is created once more on
that same port, and keeps it from then on.

`STARMAIL_WEBMAIL_ORIGIN` (for example `https://mail.example.com`; a bare
origin, http only in development) is the webmail that uses cells from the
browser. Stalwart answers CORS preflights by itself but sends no CORS
headers on other responses, its redirect from `/.well-known/jmap` included,
so the worker adds `Access-Control-Allow-Origin` and its companions for that
one origin to the cell's HTTP response headers (`Http.responseHeaders`,
applied with a reload; other headers are kept). It is written when a cell is
provisioned or resumed. Unset, cells send none, which suits a webmail that
reaches cells through its own origin.

The Bulwark sign-in form uses it with `STARMAIL_LOGIN_DISCOVERY=true` and
`ALLOW_CUSTOM_JMAP_ENDPOINT=true`: the server lookup for the typed address
asks the control plane first (sending only the domain) and falls back to the
usual DNS lookup. The address found is checked like any server a user names,
so cells must be reachable at a public address.

### SCIM provisioning

A tenant's identity provider (Okta, Microsoft Entra ID, others) provisions
mailboxes with SCIM 2.0 (RFC 7643, RFC 7644, written from the RFCs) at
`/scim/v2/tenants/{tenantId}`: `Users` (GET with filters and paging, POST,
GET, PUT, PATCH, DELETE), `ServiceProviderConfig`, `ResourceTypes` and
`Schemas`. Bulk, sorting and Groups are not offered.

- A User is a mailbox. `userName` is the address and must be on a verified
  domain of the tenant; it cannot change. `active` enables or disables the
  account in the cell; DELETE deletes the mailbox. `password` sets the
  password; without one the mailbox gets a random password, for accounts that
  sign in through single sign-on. `externalId`, `displayName` and
  `name.givenName/familyName` are kept; attributes the service does not keep
  (titles, phone numbers, the enterprise extension) are accepted and ignored.
- Tokens (`manage_scim`, tenant administrators): at most five live, 1-730
  days, revocable at once, last use recorded. A token is derived from the
  master key and its id, never stored, and works only on its tenant's base
  URL; every failure is the same 401.
- Changes go through the same jobs as the admin API, in order per tenant,
  so a change made while a mailbox is still being provisioned is applied
  after it, and the last enable/disable wins. They are audited with the
  actor `scim:<token id>` and `via: scim`, and count against the tenant
  quota like any mailbox.
- `STARMAIL_PUBLIC_API_URL` (optional) makes the base URL shown to
  administrators and `meta.location` absolute.

### Single sign-on

`PUT /v1/tenants/{id}/sso` (`manage_sso`, tenant administrators) federates
a tenant with its OpenID provider (Microsoft Entra ID, Okta, Keycloak,
others): `issuerUrl` exactly as the provider publishes it, the `clientId`
StarMail's mail apps use there, optional further `audiences`, the
`usernameClaim` that holds the address (default `email`) and whether tokens
must carry mail scopes (`requireScopes`).

- The worker (`apply_sso`) writes it into the cell as a StarMail-owned OIDC
  directory, makes it the default directory, reloads the settings and drops
  cached sign-ins. The cell then accepts the provider's JWT access tokens as
  bearer credentials (verified on JMAP; the cell also offers OAUTHBEARER
  and XOAUTH2 over TLS on IMAP and SMTP) after checking
  the signature against the provider's keys, the issuer, the expiry and the
  audience. Addresses outside the tenant's domains are refused. Display
  names stay the control plane's.
- Mailbox passwords stop working for sign-in while SSO is on, and the cell
  refuses to store them: new mailboxes get no password, and password
  rotation answers 409 `sso_enabled` (SCIM passwords are ignored). App
  passwords keep working. Turning SSO off brings password sign-in back,
  but mailboxes created under SSO need a password set first.
- The cell loads the provider's metadata and keys when the change is
  applied. If it cannot (wrong issuer, provider unreachable), it gets its
  previous configuration back and the job fails, with the reason in
  `lastError`. A provider that later becomes unreachable stops sign-in
  through it, and the cell retries loading it at every settings reload.
- The cell creates an account for any address of its domains that the
  provider vouches for. The control plane is the source of truth, and quotas
  must hold, so every minute the worker (`reconcile_accounts`, ordered with
  the tenant's other jobs) disables cell accounts that are not mailboxes,
  and audits each one as `cell.unknown_account_disabled`. Until then such an
  account works. Creating the mailbox later adopts the account and enables
  it again. A run that finds nothing leaves no job row behind.
- Login discovery adds `sso: {issuer, clientId}` while the cell runs an
  enabled configuration, so a sign-in page can send the user to the
  provider.
- Bulwark, with login discovery on, turns its sign-in form into the
  provider's button for an address whose tenant uses SSO. The sign-in runs on
  the Bulwark server (authorization code with PKCE, public client, no
  secret), keyed by the server id `starmail:<domain>`: the provider, the
  client and the cell are always looked up from that domain through
  discovery, never taken from the browser, and looked up again (at most
  every 5 minutes) when the session renews. A tenant that turns SSO off
  stops renewing its sign-ins within those 5 minutes. The tenant registers
  `<webmail origin>/<locale>/auth/callback` (one per language offered, for
  example `/en/` and `/pt/`) as a redirect URI of its client. Only the
  browser's own sign-in goes this way so far: the installed web app, the
  phone and desktop hand-offs and the pairing step-up refuse a tenant's
  server id.
- `STARMAIL_SSO_ALLOW_HTTP_ISSUER=true` (development only, refused with
  OIDC) accepts http issuers, for a test provider on the host.

### Backups, restores and legal holds

Backups are taken online by default, while the cell keeps serving. The worker
(`backup_tenant`, ordered with the tenant's other cell jobs) has the cell
write a Stalwart store backup: Stalwart's own store-maintenance backup (OSS),
a consistent RocksDB checkpoint copied into chunk files and verified in full.

- **Starting it.** Through the registry API, the worker points the cell's
  `DataRetention.backupTarget` at a directory in the cell's data volume and
  queues a `StoreMaintenance`/`backup` task.
- **Copying it out.** When the task is gone it streams that directory out
  through the Docker archive API, then removes it with `docker exec`.
- **Afterwards.** It sets the target back to `Disabled`, so Stalwart's own
  backup schedule never runs.

The cell is never stopped; in local tests a new cell's backup took 2 seconds
while sign-ins and deliveries went on.

`STARMAIL_BACKUP_MODE=offline` keeps the original method: stop the cell,
copy its whole data volume as a tar archive, start it again (seconds of
downtime, growing with the data). That method is also used for a cell that
is not running (a suspended tenant), and for the safety backup a restore
takes, so no mail arrives between it and the restore. Each backup records
which it is (`online`).

Either archive is encrypted on the fly: each backup
has its own random 256-bit key, and the file is XChaCha20-Poly1305 in 1 MiB
chunks whose nonces number them and mark the last one, with the tenant and
backup ids as associated data. A chunk cannot be reordered, dropped or moved
to another backup, and a truncated file fails. The key is sealed under the
master key and stored only in the database, never next to the file, and
the file's SHA-256 is recorded.

`STARMAIL_BACKUP_DIR` (an absolute path, on the worker) is where backups are
written; the Compose worker mounts the `starmail-control-plane-backups`
volume there. Unset, backup and restore jobs fail with a message naming it.
In production put it on storage apart from the cells, or use an S3 bucket.

Off-site storage: with `STARMAIL_BACKUP_S3_BUCKET` set, new backups go to an
S3 bucket (AWS S3 or any S3-compatible store) instead of the local
directory. Each backup records where its file is (`location`: `local` or
`s3`), so backups written before the bucket was configured stay restorable
while `STARMAIL_BACKUP_DIR` remains set.

- **Upload.** The worker streams the encrypted file up as it is written. A
  backup smaller than one part goes in a single upload; a larger one goes in
  parts of `STARMAIL_BACKUP_S3_PART_MIB` (default 16, 5-512), and becomes
  visible only when complete. A failed or abandoned backup aborts its
  upload. Parts are limited to 10,000, so the largest backup is 10,000
  times the part size (160 GiB at the default).
- **Requests.** They are signed with AWS Signature Version 4 by StarMail's
  own small client (`src/s3.rs`), with the payload hash of every request.
  Throttling, timeouts and server errors are retried with backoff.
- **Restore.** The object is first downloaded into a staging file and its
  SHA-256 checked, so a network failure cannot interrupt the restore once
  it has started. Staging goes into `STARMAIL_BACKUP_DIR` when set, else
  the system's temporary directory, and needs room for the largest backup.
  The staged copy is removed afterwards; copies left by a stopped worker
  are swept after a day.
- **Deletion.** Deleting or expiring a backup deletes its object through
  the same sweep as local files.
- **Start-up check.** At start the worker writes and deletes a probe
  object, and logs an error if it cannot, without stopping.
- **Configuration.**
  - `STARMAIL_BACKUP_S3_REGION` (default `us-east-1`);
  - `STARMAIL_BACKUP_S3_ENDPOINT` (default
    `https://s3.<region>.amazonaws.com`; HTTPS only outside development);
  - `STARMAIL_BACKUP_S3_PATH_STYLE=true` for stores that need path-style
    addressing;
  - `STARMAIL_BACKUP_S3_PREFIX` (key prefix);
  - `STARMAIL_BACKUP_S3_ACCESS_KEY_ID`, `STARMAIL_BACKUP_S3_SECRET_ACCESS_KEY`
    and, for temporary credentials, `STARMAIL_BACKUP_S3_SESSION_TOKEN`.
- **Permissions.** The credentials need `s3:PutObject`, `s3:GetObject`,
  `s3:DeleteObject` and `s3:AbortMultipartUpload` on the prefix.
- **Bucket rules.** Add a lifecycle rule that aborts incomplete multipart
  uploads after a day: a worker killed mid-upload cannot abort its own.
  Do not let a bucket lifecycle rule expire backups. StarMail deletes them
  itself, and must not lose one under a legal hold.
- **What the bucket sees.** Objects are ciphertext (the format above), and
  their keys are only the tenant and backup ids. The data keys stay in the
  database, so a leaked bucket reveals nothing, and deleting a backup
  erases it even where a versioned bucket or a replica keeps a copy.

- `POST /v1/tenants/{id}/backups` (`manage_backups`) takes one now; the
  backup policy (`GET|PUT .../backup-policy`, `enabled`, `intervalHours`
  1-168, `retentionDays` 1-3650) schedules them. The worker queues a
  scheduled backup when no backup was made within the interval (failed ones
  count, so a failing cell is not retried every minute).
- Every backup expires `retentionDays` after it completed; changing the
  retention moves the expiry of existing backups too. The worker's sweep
  (every minute) erases expired keys, audits `tenant.backup_expired`, and
  removes the files of deleted backups.
- `DELETE .../backups/{backupId}` erases the key in the request's own
  transaction (cryptographic erasure: the file is unreadable from then on,
  even from a copy of the disk) and the sweep removes the file.
- `POST .../backups/{backupId}/restore` needs the tenant's `If-Match`, an
  active tenant and no legal hold. Unless `safetyBackup` is false, the worker
  first takes a `pre_restore` backup, so a restore can be undone by restoring
  that one. It checks the file's digest before touching the cell, removes
  the container and the data volume, creates them again with the backup's
  data, and starts the cell. An offline backup is unpacked into the volume.
  An online one is restored by Stalwart itself: a one-off container of the
  cell image, without network and with every capability dropped but the
  binary's own, runs `stalwart --restore-backup` into the empty volume, and
  is then removed. Then the worker applies the current mail policy, SSO
  configuration and webmail origin, and brings the accounts in line with
  the control plane. Mailboxes created after the backup are created again empty with a
  random password, to be replaced by an administrator; accounts the control
  plane does not know (such as mailboxes deleted since) are disabled, not
  deleted. The `tenant.restored` audit event lists both. Passwords and app
  passwords changed after the backup go back to their earlier values, so
  rotate any credential that was changed because it leaked.
- Backups restore into the cell image they were taken from (`image` on the
  backup); restoring across a Stalwart upgrade is not tested yet.

Legal holds (`manage_legal_holds`; auditors with `view_audit` see them) name
the whole tenant or one mailbox, with a reason and a case reference. While
any hold is active the tenant cannot be deleted, backups are neither deleted,
expired nor restored, and the cell stops purging Trash: the mail policy is
applied again with `DataRetention.expungeTrashAfter` cleared, and again with
the plan's value when the last hold is released. A hold of a mailbox, like a
hold of the tenant, also refuses deleting the mailbox through the API and
SCIM. A hold placed by a platform administrator can only be released by one.
Holds stay listed after release, and every step is audited
(`legal_hold.placed`, `legal_hold.released`).

Limits: a user can still empty Trash or destroy a message through IMAP or
JMAP while a hold is active; take backups on a schedule to keep what existed
at each backup. The backup keys live only in the control-plane database, so
that database must be backed up too (and kept apart from the backup volume),
or the backups cannot be read.

### Metrics and alert routing

Every metrics endpoint needs `STARMAIL_METRICS_TOKEN` (32 or more visible
characters) as a bearer token and does not exist without one.

- The API's `GET /metrics`: requests and latency by route template
  (`/v1/tenants/{tenant_id}`, never an id), and, read from the database at
  scrape time so any one API instance answers for the whole control plane:
  tenants by status, jobs waiting or running by kind, queue lag
  (`starmail_jobs_oldest_pending_age_seconds`), jobs that ran out of attempts
  in the last hour, the webhook backlog, firing alerts, and per-tenant gauges
  labelled `tenant` (slug) and `tenant_id`: storage used, quota and soft
  limit, last usage collection, mailboxes and their limit, cell readiness,
  backup schedule and the age of the last completed backup, active legal
  holds and firing tenant alerts (about a dozen series per tenant). If the
  database cannot be read the scrape still succeeds, with
  `starmail_metrics_scrape_error 1`.
- The worker, on `STARMAIL_METRICS_BIND` (Compose: `0.0.0.0:9187`, not
  published on the host), serves `GET /metrics` (job executions by kind and
  outcome, job duration histograms, cell scrapes), `GET /metrics/targets`
  (Prometheus HTTP service discovery: one target per ready cell of an active
  tenant, labelled `tenant` and `tenant_id`) and
  `GET /metrics/cells/{tenantId}`, which fetches that cell's own Stalwart OSS
  metrics (`/metrics/prometheus`) over the tenant network. Each cell serves
  them to a Basic credential derived from the master key and the tenant id,
  never stored, set when the cell starts and checked again at every usage
  collection (so existing cells get it, and a new master key replaces it).
  Cells stay unreachable from Prometheus, and their credentials never leave
  the worker.
- The mail edge, on `STARMAIL_EDGE_METRICS_BIND` (Compose: `mail-edge:9188`,
  bound by name to its Compose-network address because the edge joins every
  tenant network; the token is `STARMAIL_EDGE_METRICS_TOKEN` or
  `STARMAIL_METRICS_TOKEN`), serves `GET /metrics`:
  - inbound recipients by outcome (`accepted`, `refused`, `unknown_domain`,
    `deferred`, `no_routes`, `cell_unavailable`) and messages by outcome
    (`delivered`, `refused`, `failed`);
  - client logins by protocol and result (`accepted`, `refused`,
    `unknown_domain`, `suspended`, `unavailable`, `unpinned`,
    `pin_mismatch`);
  - route refreshes, and the age and size of the route table.

  These are the mail SLIs (`SLO.md`). Every series starts at zero.

Service level objectives (`observability/prometheus/rules/starmail-slo.yml`,
`SLO.md`): error-ratio SLIs for API availability and latency, mail client
logins, inbound mail and provisioning, multi-window burn-rate alerts on
30-day budgets, and symptom alerts for stale edge routes, certificate pin
mismatches and restores slower than the 15-minute recovery objective. Every
alert links its runbook in `INCIDENT_RESPONSE.md`
(`scripts/check-runbooks.py` checks the links in CI).

Alert rules (`observability/prometheus/rules/starmail.yml`, unit-tested with
`promtool test rules`) carry `severity` (critical, warning, info) and
`audience`: `platform` for operators, `tenant` for what the tenant should
know too (its cell down, storage over the soft limit or the quota, the
mailbox quota reached, backups overdue or never completed, many failed
sign-ins). Alertmanager (`observability/alertmanager/alertmanager.yml`) sends
every alert to the control plane, pages the platform on-call for critical
ones and sends other platform alerts to the platform team.

The control plane keeps each alert occurrence (Alertmanager fingerprint and
start) once and audits only its transitions, `alert.firing` and
`alert.resolved` with actor `alertmanager`, so repeats and a highly
available Alertmanager pair change nothing but a notification count. A
tenant alert (label `audience="tenant"` with the `tenant_id` of a live
tenant) is audited under the tenant, which delivers it to the tenant's
webhooks subscribed to `alert.*`, and is listed at
`GET /v1/tenants/{id}/alerts` (`read_tenant`) without its labels, which may
name platform internals. Every alert is listed at `GET /v1/alerts` for
platform administrators, labels included. Resolved alerts are deleted after
90 days. An alert that Alertmanager never resolves (it stopped, or
`send_resolved` is off) stays firing until it is.

See `observability/README.md` for the Compose profiles (Prometheus,
Alertmanager, Grafana, OpenTelemetry Collector).

### Bulk import, export and mail migration

Mailbox import is all or nothing. Every row is checked before anything is
written: an address on one of the tenant's verified domains, no address
twice, a password of 12-256 characters (none when the tenant uses single
sign-on; the cell then gets a random one), and the whole batch within the
tenant's mailbox and storage quota. The mailboxes are then created in one
transaction, each with its provisioning job and a `mailbox.created` audit
event carrying the `importId`, followed by one `mailbox.import_completed`.
A rejected file lists up to 100 problems by row, field and code
(`422 import_invalid`). `dryRun` gives the same verdict without writing;
`onExisting=skip` skips addresses that already exist in the tenant instead
of refusing the file. Up to 1,000 rows per request. Passwords enter the
idempotency fingerprint only as keyed fingerprints and are never stored in
clear.

The body is JSON (`{"mailboxes": [...]}`) or CSV with a header row naming
its columns: `address` (required), `displayName`, `quotaBytes` and
`password`. Other columns are ignored and reported in
`meta.ignoredColumns`. The export writes the import's columns first and
read-only ones after (`status`, `usedBytes`, `createdAt`), so an edited
export imports again, into this tenant or another. Fields a spreadsheet
would run as a formula (`=`, `+`, `-`, `@`) are prefixed with `'`, which
the import removes. Exports are audited as `mailbox.exported` and never
contain passwords.

A mail migration copies one external IMAP account into one mailbox.

- **Reading the source.** The worker uses its own small IMAP4rev1 client
  (`src/imap.rs`), which only reads: folders are opened with EXAMINE and
  bodies fetched with `BODY.PEEK[]`, so not even `\Seen` changes at the
  source.
- **Writing into the cell.** It uses standard JMAP (blob upload, then
  `Email/import`) as the user. It signs in through the cell's recovery
  administrator (`user%starmail-admin`, a Stalwart OSS feature), so the
  user's password is not needed.
- **What is kept.** Folders and their hierarchy are kept, including
  modified-UTF-7 names. Special-use folders, or well-known names such as
  "Sent Items", map onto the cell's roles. Flags become keywords, and the
  internal date becomes `receivedAt`.
- **What is skipped.** Deleted messages and messages over 50 MiB (or over
  the cell's upload limit) are skipped and counted. `excludeFolders` skips
  folders and their subfolders.
- **Slices and resuming.** Each `migrate_mailbox` job copies for at most
  `STARMAIL_MIGRATION_SLICE_SECS` (default 120), then queues the next slice
  behind the tenant's other jobs. After every batch of up to 25 messages or
  16 MiB it records a checkpoint per folder (UIDVALIDITY and the last UID).
  A restart or a retry therefore resumes without copying again; a crash can
  repeat at most the batch in flight.
- **Source rules.** The source must be a public address, using TLS (993)
  or STARTTLS (143) with a certificate that verifies. The address is
  checked at the moment of connecting, so a name that rebinds to a private
  address is refused. `STARMAIL_MIGRATION_ALLOW_INSECURE=true` (development
  only, refused with OIDC) allows private addresses, plain IMAP and
  certificates that do not verify.
- **The source password.** It is sealed under the master key, bound to the
  tenant, never returned, and erased as soon as the migration succeeds,
  fails or is cancelled. A retry asks for it again.
- **When something goes wrong.** Refused credentials, a refused address, a
  certificate that does not verify, or a full mailbox fail the migration at
  once. Other errors retry with the job backoff.
- **Cancelling.** Cancel takes effect at the next batch; what was copied
  stays.
- **One at a time.** Each mailbox has at most one migration queued or
  running.
- **Audit.** Each migration is audited as `mailbox.migration_requested`,
  then `_completed` (with counts) or `_failed`; cancels and retries as
  `_cancelled` and `_retried`.

Metrics: `starmail_mail_migrations{status}` on the API (queued, running,
failed in the last day) and `starmail_worker_migrated_messages_total{outcome}`
on the worker.

### Inbound mail: the mail edge, DNS records and DKIM

Every tenant domain points its MX at one public host,
`STARMAIL_MAIL_HOSTNAME`. There the mail edge (`starmail-edge`, the
`mail-edge` Compose service, same image) accepts SMTP and routes each
transaction to the cell that owns its recipient domain:

- It speaks SMTP itself up to the first recipient. It then connects to that
  cell's port 25 on the tenant network and sends a PROXY protocol v2 header
  with the client's address, so the cell runs SPF, DNSBL and rate limits on
  the real client. It replays EHLO and MAIL, and from then on every reply
  (RCPT, DATA, the final answer) is the cell's own. The edge stores no mail.
- A transaction goes to one cell. Recipients of another tenant get
  `452 4.5.3`, and the sender delivers them in a separate transaction (RFC
  5321). Unknown domains get `550 5.1.2`. A suspended tenant, or a cell that
  is not ready or cannot be reached, gets a `451` so senders retry.
- It advertises SIZE (`STARMAIL_EDGE_MAX_MESSAGE_BYTES`, default 100 MiB),
  8BITMIME, SMTPUTF8, ENHANCEDSTATUSCODES, and STARTTLS when
  `STARMAIL_EDGE_TLS_CERT` and `STARMAIL_EDGE_TLS_KEY` (PEM) are set. It does
  not offer AUTH, PIPELINING or CHUNKING. Commands sent together with
  STARTTLS are refused (no plaintext injection). It accepts at most
  `STARMAIL_EDGE_MAX_CONNECTIONS` connections and 100 recipients per
  transaction, and applies the RFC 5321 timeouts.
- It reads its routes from `GET /internal/v1/mail-routes` on the API every
  `STARMAIL_EDGE_REFRESH_SECS` (15) with `STARMAIL_EDGE_TOKEN`, and keeps the
  last table if a refresh fails. The endpoint lists active domains only; it
  answers 404 without a token configured. The edge has no database or Docker
  access.

The worker attaches the edge container (`STARMAIL_EDGE_CONTAINER`) to each
tenant network when the cell starts, and again at every usage collection,
because a recreated edge container loses its networks. It also sets the
cell's SMTP and client listeners to trust PROXY headers from that network.
That setting is read at start, so the cell restarts once. Ports 25, 465, 993
and 995 then take only connections that carry the header; HTTP is
unchanged. The
cell's name (`STALWART_HOSTNAME`) becomes the mail host, which appears in its
SMTP greeting, its `Received` headers and its HELO when sending.

`GET /v1/tenants/{id}/domains/{domainId}/dns-records` lists what a domain
publishes:

- the verification TXT;
- MX (priority 10) and SPF (`STARMAIL_MAIL_SPF`, default `v=spf1 mx -all`),
  both towards the mail host; they are left out without
  `STARMAIL_MAIL_HOSTNAME`;
- the DKIM keys of the cell;
- DMARC (`STARMAIL_MAIL_DMARC`, default `v=DMARC1; p=quarantine; adkim=s;
  aspf=r`).

With `check=true` each record carries what DNS answers now: `ok`, `missing`,
`mismatch` or `error` (`unchecked` with `accept-all`). For DMARC any policy
counts as `ok`.

DKIM comes from the cell: Stalwart creates an Ed25519 and an RSA-2048 key per
domain when the domain is added, and signs outgoing mail with them. Since
DNS is managed by hand, Stalwart never rotates those keys by itself. The
worker reads them from the zone the cell suggests (`dnsZoneFile`) when the
domain is provisioned and at every usage collection (`meta.dkimObservedAt`).

In production, publish port 25 on a host that keeps client addresses:
iptables port publishing on Linux does, and the userland proxy of Docker
Desktop does not. Port 25 may need to be unblocked by the hosting provider,
and the host's address needs a PTR record matching the mail host. Outbound
mail leaves from each cell through the host's address; SPF `mx` covers it
when the mail host resolves to that address.

### Mail clients: IMAP, submission and POP3 through the edge

The same edge can serve mail apps on the mail host, so one name and one
certificate work for every tenant. Each protocol is turned on by its bind
and uses implicit TLS on `STARMAIL_EDGE_TLS_CERT` and `STARMAIL_EDGE_TLS_KEY`,
which become required:

| Service | Edge bind | Public port | Cell port |
|---|---|---|---|
| IMAP | `STARMAIL_EDGE_IMAPS_BIND` | 993 | `imaps` 993 |
| Submission | `STARMAIL_EDGE_SUBMISSIONS_BIND` | 465 | `submissions` 465 |
| POP3 | `STARMAIL_EDGE_POP3S_BIND` | 995 | `pop3s` 995 |

How a session goes:

- The edge terminates TLS and speaks the protocol itself until the login:
  IMAP `LOGIN` and `AUTHENTICATE` (PLAIN, XOAUTH2, OAUTHBEARER, with
  literals and SASL-IR); SMTP `AUTH` (PLAIN, LOGIN, XOAUTH2, OAUTHBEARER);
  POP3 `USER`/`PASS` and `AUTH`. Submission refuses mail before AUTH.
- The domain of the login name picks the tenant. The edge connects to that
  cell's port on the tenant network, sends a PROXY v2 header with the
  client's address, opens TLS and replays the login as SASL (`LOGIN` and
  `USER`/`PASS` as PLAIN). The cell checks the password or token. Its answer
  goes back to the client, and on success the edge just relays bytes both
  ways. Bearer tokens therefore work as they do on the cell.
- Unknown domains get an authentication failure after a one-second delay,
  so the edge does not reveal which domains exist. A suspended tenant or an
  unreachable cell gets a temporary failure (IMAP `[UNAVAILABLE]`, SMTP
  `454`, POP3 `[SYS/TEMP]`), so apps do not ask the user for a new password.
- Before login: at most three failures, 50 commands, 8 KiB lines and 16 KiB
  literals per connection, with the edge's timeouts. Credentials are never
  logged.

TLS towards the cell is pinned to the cell's own certificate (see "Cell
certificate pinning" below): a login goes to no other server. The worker sets
`overrideProxyTrustedNetworks` on the cell's `smtp`, `submissions`, `imaps`
and `pop3s` listeners, so those ports take only connections that carry the
header (the cell restarts once when that changes). JMAP and the web
interface keep their own HTTPS path.

With `STARMAIL_MAIL_CLIENT_ACCESS=true` on the API, the DNS records of a
domain include SRV records (RFC 6186, RFC 8314) that let apps find the
servers: `_submissions._tcp`, `_imaps._tcp` and `_pop3s._tcp`, each
`0 1 <port> <mail host>`.

In development, Compose publishes the edge's client binds (9993, 9465, 9995
in the container) on 127.0.0.1:19993, 19465 and 19995. Set the three binds
and a certificate to turn them on. In production, publish 993, 465 and 995.
A certificate for the mail host is enough, because every tenant uses that
name. Per-tenant names (`imap.<domain>`) would need a certificate per
domain and are not offered.

### Worker guarantees

- Jobs that change a cell run in creation order per tenant; DNS checks and
  usage collection run outside that queue.
- Leases are extended by a heartbeat and recovered after 5 minutes. A worker
  that lost its lease cannot complete or fail the job.
- Each step is idempotent: domains and accounts are looked up before they are
  created, so a retry after a lost response converges.
- DNS verification is retried for about two days with capped backoff; other
  jobs use `STARMAIL_JOB_MAX_ATTEMPTS` with exponential backoff. Terminal
  failures mark the target resource `failed` and are audited.

## Docker tenant cells

`STARMAIL_PROVISIONER=docker` creates one isolated Stalwart container per
tenant. Resource names are deterministic and every container, network and
volume is labelled with its owning tenant. A cell has separate configuration
and data volumes and a dedicated bridge network. Reconciliation is idempotent:
retries reuse owned resources, while a name collision without matching
ownership labels is rejected.

The worker writes `/etc/stalwart/config.json` (RocksDB on the data volume)
into the configuration volume before first start. Without it Stalwart boots in
bootstrap mode with an ephemeral store and loses all data on restart. Domains
and accounts are managed through Stalwart's supported JMAP registry API
(`x:Domain/*`, `x:Account/*`).

Management calls carry short-lived credentials, not the per-tenant
administrator secret:

- The worker mints an OAuth access token through the cell's own
  authorization-code flow with PKCE: a stateless public client registered on
  the fly, the sign-in endpoint, then the token endpoint. The long-lived secret
  is presented only to the sign-in endpoint, and to set the token settings
  below.
- On provisioning, each cell is set to issue 15-minute tokens. The cell reads
  that setting at start, so the worker restarts it once after a change.
- Jobs of the same tenant share a token for up to 12 minutes, because the cell
  rate-limits the unauthenticated requests that minting needs.
- Rotating the cell credential also replaces the cell's token encryption key
  before the container is recreated. Every token minted before the rotation
  then stops working. The `tenant.credentials_rotated` audit event records
  `tokenKeyRotated`; it is false when the cell could not be reached, in which
  case old tokens stop working within their 15-minute lifetime.

The worker reaches each cell either through the published loopback port
(`STARMAIL_DOCKER_CELL_ACCESS=published`, worker on the host) or by joining
the tenant network and using the internal hostname (`network`, used by
Compose; the worker container is identified by
`STARMAIL_DOCKER_SELF_CONTAINER`, or `HOSTNAME` without it). A recreated
worker container joins the tenant networks again before reaching a cell.

Deletion removes the container, the network and both volumes after checking
the ownership labels of each; a foreign resource aborts the operation.

The generated container runs as the non-root user from the Stalwart image with
a read-only root filesystem, bounded memory/CPU/PIDs, bounded logs,
`no-new-privileges`, all Linux capabilities dropped except
`NET_BIND_SERVICE`, and an `unless-stopped` restart policy. Only the recovery
HTTP port is published, bound to `127.0.0.1` using a dynamic host port. No
mail port of a cell is published: inbound SMTP arrives through the mail edge
on the tenant network (see "Inbound mail"), and mail clients through the
edge's client listeners (see "Mail clients").

### The Docker socket proxy

No StarMail process that runs jobs holds the Docker socket. The worker
reaches the daemon through `starmail-docker-proxy` (`DOCKER_HOST`, Compose
service `docker-proxy`, same image), the only container that mounts the
socket. The proxy forwards just the calls the worker makes, on StarMail's own
resources, and refuses everything else with `403`:

- routes: ping and version; inspecting and pulling the configured images
  (`STARMAIL_DOCKER_PROXY_IMAGES`); create, inspect, start, stop, restart,
  wait, logs, archive upload and download, exec and remove on
  `<prefix>-cell-<tenant>` and its `-restore` helper; create, inspect, remove,
  connect and disconnect on `<prefix>-net-<tenant>`; create, inspect and
  remove on `<prefix>-config-<tenant>` and `<prefix>-data-<tenant>`; inspect
  on the configured peers (`STARMAIL_DOCKER_PROXY_PEERS`: the worker and the
  mail edge, which join tenant networks).
- bodies, checked against an allowlist of keys, so a field Docker adds later
  is refused until reviewed:
  - containers: one of the configured images, `STALWART_*` environment only,
    labels naming the tenant of the container's name, no privilege,
    `CapDrop [ALL]` and only `NET_BIND_SERVICE` added,
    `no-new-privileges`, memory and PID limits, binds of the tenant's own
    volumes only, network `none` or the tenant's own, `json-file` logs;
  - volumes: no driver options (they can bind host paths);
  - networks: plain bridges with labels;
  - attachments: a cell or a peer, no endpoint configuration;
  - execs: no privilege, no user, no stdin. Only exec ids created through
    the proxy can be started or read.
- one request per connection (`Connection: close` upstream), with bodies
  relayed exactly as framed, so an allowed request cannot smuggle another.

Refusals are logged with the method and path, never the body: a cell's
environment carries its administrator credential. The proxy listens only on
`docker-control`, an internal Compose network that only the worker joins; the
API, the cells and the tenant networks cannot reach it.

A compromised worker can therefore still manage StarMail cells (stop them,
read their volumes), but can no longer start a privileged container, mount a
host path or touch any other container. See `THREAT_MODEL.md` (R1). On Linux,
set `DOCKER_GID` to the host Docker group id if the default group `0` cannot
access the socket. In production, pin the cell image by digest.

The worker's metrics listener binds by name (`STARMAIL_METRICS_BIND:
control-plane-worker:9187`), which resolves to its Compose-network address.
The worker also joins every tenant network, but the listener is not on those
addresses, so a cell cannot reach it (R2).

### Cell certificate pinning

The edge decrypts mail-client logins and forwards them over TLS to the
tenant's cell, so it must know that the server on the other end is that
cell. Each cell has its own certificate, and the edge accepts no other:

- On first start the worker generates the cell's identity: an ECDSA P-256
  key and a self-signed certificate for `<tenant>.cell.starmail.internal`,
  valid for 20 years. The pair is sealed in `tenant_secrets` (purpose
  `cell_tls`, re-sealed by master-key rotation like every other secret), so
  a cell rebuilt from a backup or a new runtime keeps the same identity.
- The worker installs it through the cell's registry API as the cell's only
  `Certificate` object (OSS) and reloads the certificates, with no restart.
  Stalwart serves a lone certificate for every name, so `imaps`,
  `submissions` and `pop3s` all present it. Any other certificate in the
  cell is removed.
- The SHA-256 of the certificate (DER) is recorded as the cell's
  `metadata.tlsFingerprint`, and `/internal/v1/mail-routes` hands it to the
  edge with the route. The edge's TLS client accepts only a certificate
  with that digest (no CA, name or validity check: the pin is the identity;
  handshake signatures are still verified).
- No pin, or a different certificate: the login is not sent. The client
  gets a temporary failure (IMAP `[UNAVAILABLE]`, SMTP `454`, POP3
  `[SYS/TEMP]`), and a mismatch is logged as a warning (`cell certificate
  does not match its pin`).
- Provisioning, resume, restore and credential rotation install the
  certificate before the cell is ready. The worker's usage run (every
  `STARMAIL_USAGE_INTERVAL_SECS`) installs it on cells created before
  pinning and puts back a certificate or pin that drifted.

The edge-to-cell SMTP hop (port 25, inbound mail) stays plain on the
tenant's private network: it carries no credentials, and the message is
already public to the sender.

### Encrypted cell volumes

With `STARMAIL_CELL_ENCRYPTION=luks` each cell's mail is encrypted at rest
with a key of its tenant's own (THREAT_MODEL.md, R6):

- The worker keeps a random 256-bit key per tenant and host, sealed under
  the tenant's data key in `cell_volume_keys`. No volume key is ever
  written to a cell host's disk (the only key there is cellcrypt's own TLS
  key, which authenticates it to the worker; TLS 1.3's ephemeral key
  exchange means it opens no recorded traffic). A host's database role reads only its own host's
  keys. A cell moved to another host is restored into a volume formatted
  under a new key of that host, which the host it left never sees, and
  releasing the old cell deletes the old host's key (`volumeKeyDeleted`
  in `tenant.cell_released`), so an image left behind no longer opens.
  The tenant-wide key of earlier releases (`tenant_secrets`, purpose
  `cell_volume_key`) still opens the volume made with it: the host holding
  that volume moves the key to its own row on first use, and a move
  deletes it.
- `starmail-cellcrypt` (`src/cellcrypt.rs`; Compose service `cellcrypt`,
  `--profile encryption`) runs on the cell host, privileged, on the
  internal docker-control network with `STARMAIL_CELLCRYPT_TOKEN`. It
  serves HTTPS with a certificate it makes on first start: the key stays
  in its store (`/store/cellcrypt.key`), the certificate goes to a volume
  the worker mounts read-only (`STARMAIL_CELLCRYPT_TLS_CERT`, worker
  `STARMAIL_CELLCRYPT_CERT`), and the worker accepts only that
  certificate (its SHA-256), reloading it when it changes. Volume keys
  never cross the network in clear. An `http://` `STARMAIL_CELLCRYPT_URL`
  (with `STARMAIL_CELLCRYPT_TLS_CERT=off` on cellcrypt) still works, with a
  warning. For each
  data volume it keeps a sparse LUKS2 image (aes-xts-plain64, 512-bit key)
  of `STARMAIL_CELL_VOLUME_BYTES` (default 20 GiB; raising it grows images
  on their next opening) in `/var/lib/starmail-cellcrypt`, and mounts its
  ext4 filesystem over the Docker volume's directory. It touches only
  volumes named like cell data volumes.
- Before starting a cell, the worker sends the key to open its volume.
  The cell is stopped while the volume opens; the directory underneath is
  left empty and closed (mode 000). So a cell that Docker starts before
  its volume is open (after a host reboot) fails instead of writing
  plaintext. Every minute the worker reconciles active cells whose volume
  is not mounted: it opens the volume and starts the cell again.
- Turning encryption on moves existing cells: each one is stopped, its
  data copied into a new encrypted volume, the plaintext removed and the
  cell started again. On flash storage the removed blocks may linger until
  the device reuses them.
- A restore replaces the image with a fresh one. Deleting a tenant
  unmounts its volume, erases the LUKS header's key slots, deletes the
  image and the key: the data cannot be recovered (crypto-shredding).
  Backups are encrypted separately (see "Backups").
- Cells record `volumeEncryption: luks2` in their metadata; with
  encryption on, `starmail_cell_volumes{encryption}` counts cells by state
  and `StarMailCellVolumeUnencrypted` fires for a cell left plain.

This protects mail on a host that is powered off, a disk removed or
discarded, and a deleted tenant's data. While a host runs, the keys of its
open volumes are in its kernel's memory. Encryption needs a Linux host
with dm-crypt and loop devices, and the Docker volumes directory
(`/var/lib/docker/volumes`) shared into the service (mount propagation
`rshared`); rootless Docker is not supported.

### Cell upgrades

Every cell is pinned to the image it runs (`tenants.cell_image`, set
when the cell first starts). `STARMAIL_DOCKER_IMAGE` is only the image
of new cells: changing it no longer recreates every cell at once. A new
Stalwart release reaches existing cells through a cell upgrade, canaries
first:

1. Build and tag the release with a fixed tag or digest, and list it in
   `STARMAIL_CELL_UPGRADE_IMAGES` (API and worker; Compose also adds it
   to docker-proxy's `STARMAIL_DOCKER_PROXY_IMAGES`, which refuses any
   other image). `GET /v1/platform/cell-images` shows the allowed images
   and how many cells run each.
2. `POST /v1/platform/cell-upgrades` with `targetImage`,
   `canaryTenantIds` (1-10 active tenants), `safetyBackup` (default
   true) and `soakSeconds` (default 900). For each canary the worker
   takes a `pre_upgrade` safety backup (the cell is stopped meanwhile,
   so no mail arrives in between: the edge defers it), pins the cell to
   the new image, recreates the container on the same volumes, applies
   its configuration and certificate, and checks it: the container must
   become healthy, accept the configuration, and still hold every
   account the control plane gave it.
3. A cell that fails is returned to its previous image (and checked
   again) automatically, and the upgrade halts: nothing else is upgraded
   and no other upgrade starts until it is rolled back
   (`StarMailCellUpgradeHalted`).
4. When every canary is done the upgrade awaits promotion.
   `POST .../{id}/promote` is refused until the canaries have run for the
   soak and while a critical alert fires for a canary tenant or the
   platform (`force` overrides both). It then upgrades every other
   active cell not on the target image; suspended cells keep their image.
5. When it completes, set `STARMAIL_DOCKER_IMAGE` to the new image so
   new cells start on it, and drop images no cell runs any more from the
   allowed lists.

`POST .../{id}/rollback` returns every upgraded cell (of a canary,
rolling, halted or completed upgrade) to the image it ran before. A
rollback keeps the data as the new version left it; if the previous
version cannot read it, restore the cell's `pre_upgrade` backup
(`INCIDENT_RESPONSE.md`, "A cell upgrade goes wrong"). One upgrade runs
at a time. Every step is audited: `cell_upgrade.*` under the platform,
`tenant.cell_upgraded`, `tenant.cell_upgrade_failed`,
`tenant.cell_upgrade_rolled_back` and `tenant.cell_upgrade_skipped`
under each tenant. Metrics: `starmail_cells_by_image`,
`starmail_cell_upgrades{status}` and
`starmail_cell_upgrade_rollback_failed_cells`
(`StarMailCellRollbackFailed`).

The Bulwark console and webmail are stateless and deployed by the
operator, not by the control plane: run them from a pinned image tag
(`bulwark/VERSION`, never `latest`) and roll a new version out the same
way, one instance first, keeping the previous tag to return to.

### Tenant network guard

Docker keeps tenant networks apart from each other, but not from the host.
A cell could otherwise reach the bridge gateway, any host service listening
on all interfaces (in Docker Desktop, the Windows or macOS host through
`host.docker.internal`), ports published there, and private networks the
host routes to.

- **One pool.** Tenant networks take a /28 each from
  `STARMAIL_TENANT_SUBNETS` (Compose: `10.240.0.0/12`, room for 65,536
  tenants). The first slot tried is spread by tenant id, and the next is
  tried while Docker reports a subnet as taken. The Docker proxy refuses
  any tenant network that is not on exactly one subnet of the pool.
- **`netguard`** (`starmail-netguard`, same image) runs in the host's network
  namespace with `NET_ADMIN` only. It keeps its own nftables table,
  `inet starmail_netguard`, replaced atomically and re-applied every 30 s.
  For traffic coming from the pool:
  - to the host itself, only DNS and replies pass;
  - to private, loopback, link-local, shared, multicast and reserved
    addresses, only replies, DNS, the pool itself and
    `STARMAIL_TENANT_EGRESS_ALLOW` pass;
  - the public internet is untouched (cells send mail), except DNS below.
- **DNS to the configured resolvers only.** `STARMAIL_TENANT_DNS` (up to
  three IPv4 addresses; Compose default `1.1.1.1,1.0.0.1`) names the
  resolvers cells use. The worker gives each cell those resolvers (Docker's
  embedded DNS forwards to them from the cell's network), and the Docker
  proxy refuses a cell with any other resolver. The guard lets port 53
  reach only those addresses: DNS to any other address, private or public,
  is dropped, before the pool and the allowlist are considered. To use an
  internal resolver, name it here, not in `STARMAIL_TENANT_EGRESS_ALLOW`.
  Use the same value for the worker, the Docker proxy and netguard. When
  the value changes, the host's worker re-provisions its running cells at
  its next periodic pass (each cell is recreated, with its volumes kept).
  Leave it empty to leave DNS unrestricted, and the host is reported.
- **Reported per host.** After each successful application the guard
  writes its status (`STARMAIL_NETGUARD_STATUS`, on a volume it shares with
  the worker). Each worker check-in reports it:
  `GET /v1/platform/cell-hosts/{host}` shows `guardAppliedAt`, `guarded`
  (applied within two minutes), `guardResolvers`, `cellResolvers` and
  `dnsRestricted`. The metrics are `starmail_cell_host_guarded`,
  `starmail_cell_host_guard_age_seconds` and
  `starmail_cell_host_guard_dns_restricted`. `StarMailCellHostUnguarded`
  pages when a host with cells has no fresh guard status, and
  `StarMailTenantDnsUnrestricted` warns when DNS is open on a host or the
  worker and the guard name different resolvers.

  The pool itself stays open because the worker and the edge sit on each
  tenant network; Docker still drops traffic between two tenant networks.
  Docker's iptables rules and this table are evaluated independently, so
  nothing Docker accepts gets past a drop here.
- **Fails closed.** The table stays when the guard stops, and the worker
  waits for a healthy guard before it starts (Compose `depends_on`).
- **Existing networks.** A tenant network created before the pool existed
  is moved at the tenant's next reconcile (provision, resume or credential
  rotation): the cell container and the network are removed and created
  again inside the pool, with the volumes kept. The cell is down for those
  moments. Suspend and resume a tenant to move it on purpose.

In production run the guard on every Docker host with cells, as the
Compose service or as a host service (`starmail-netguard`, root or
`CAP_NET_ADMIN`, with `nft` installed). `starmail-netguard print` shows the
ruleset without applying it. Tenant networks are IPv4 only. If the host
needs an IPv6 path into a cell network, extend the guard first.

Useful commands:

```powershell
docker compose -f compose.control-plane.yml ps
docker compose -f compose.control-plane.yml logs -f control-plane-worker
docker ps --filter label=com.starmail.managed=true
```

## Tests

The integration tests truncate every table, so use a dedicated database:

```powershell
docker exec starmail-control-plane-postgres-1 psql -U starmail -d starmail -c "CREATE DATABASE starmail_test"
cargo test
$env:TEST_DATABASE_URL='postgres://starmail:starmail@localhost:54329/starmail_test'
cargo test --test api -- --ignored
cargo clippy --all-targets -- -D warnings
```

They cover the Phase 1 isolation criterion (two tenants, one domain and two
mailboxes each, cross-tenant ids, role limits, revoked bindings), lifecycle,
optimistic concurrency, quotas under concurrent creation, append-only tables,
tenant deletion and recovery of jobs abandoned by a crashed worker.

`every_operation_is_isolated_between_tenants` is the cross-tenant matrix
(Phase 6). It seeds two tenants with one resource of every kind, then probes
every operation of `openapi.yaml`, over 1,100 requests:

- another tenant's path, and another tenant's id under one's own path, must
  answer exactly like an id that exists nowhere: same status, same body
  with ids masked, a client error;
- malformed ids must never cause a server error;
- successful answers must contain none of the other tenant's identifiers;
- the other tenant's rows must be unchanged.

`tests/routes.rs` (no database) fails when a route is missing from
`openapi.yaml` or the document lists a route that does not exist, so every
route is in the matrix. See `THREAT_MODEL.md` at the repository root.
