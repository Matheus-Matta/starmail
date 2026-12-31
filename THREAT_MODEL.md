# StarMail threat model

Scope: the control plane (API and worker), the mail edge, the StarMail
console in the Bulwark fork, and the boundary to the tenant cells (one
Stalwart OSS instance per tenant). Stalwart's own code is out of scope
except where StarMail configures or reaches it.

Last reviewed: 2026-12-28. Review again when a trust boundary, an
authentication path or a stored secret changes.

## Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Mail and mailbox data | cell volumes, backups | the customer's data |
| Mailbox credentials | cells (hashed by Stalwart); sealed in queued jobs | account takeover |
| Cell administrator credential | `tenant_secrets` (sealed); cell environment | full control of one cell |
| Master key and derivation root | environment; `platform_secrets` (sealed) | opens every sealed secret, derives integration secrets |
| Backup data keys | `backups.sealed_key` | decrypt a tenant's backups |
| SCIM tokens, webhook secrets | derived from the root, never stored | identity provisioning; event integrity |
| Audit log | `audit_events` (append-only) | accountability, legal holds |
| Docker daemon | host socket, mounted only in `docker-proxy` | root-equivalent on the host |

## Actors

- **Platform administrator**: operates StarMail; all tenants.
- **Tenant roles**: admin, operator and auditor, bound per tenant. Break-glass
  grants are time-bound and audited.
- **Machine clients**: an identity provider (SCIM token), Prometheus
  (metrics token), Alertmanager (alertmanager token) and the mail edge (edge
  token).
- **Mail users**: authenticate to their cell, through the edge or the cell's
  web interface.
- **Internet senders**: unauthenticated SMTP to the MX.
- **Attackers**: anyone above acting beyond their rights, a compromised
  tenant cell, or a network attacker.

## Trust boundaries

```
 Internet ──25/465/993/995──▶ mail edge ──PROXY v2 (+TLS)──▶ cell (tenant network)
 Internet ──HTTPS──▶ Bulwark console ──bearer──▶ control-plane API ──▶ PostgreSQL
 IdP ──SCIM token──▶ API          Prometheus/Alertmanager ──tokens──▶ API / worker
 worker ──docker-control──▶ docker-proxy ──socket──▶ Docker daemon ──▶ cells, networks, volumes
 worker ──cell admin credential──▶ cell management API (tenant network)
 worker ──HTTPS──▶ webhook receivers, S3, IMAP migration sources (internet)
 cell ──SMTP──▶ internet (outbound mail)
 edge (host A) ──TLS, pinned, relay token──▶ edge relay (host B) ──▶ cell on host B
```

B1 internet ↔ edge · B2 browser ↔ console ↔ API · B3 machine clients ↔ API ·
B4 API/worker ↔ database · B5 worker ↔ Docker · B6 worker/edge ↔ cells ·
B7 worker ↔ outside services · B8 tenant ↔ tenant · B9 cell host ↔ cell host.

## Threats and controls

Each line gives the STRIDE category (S, T, R, I, D, E), the control in
place and the test that holds it.

### B8 — one tenant reaching another (the core property)

- **I/E — another tenant's resources through the API.** Every tenant-scoped
  query filters on the tenant id from the path. RBAC is checked against role
  bindings for that tenant (`rbac::require_tenant`). *Test:*
  `every_operation_is_isolated_between_tenants` generates over 1,100 probes
  from `openapi.yaml`, covering every operation. Each probe compares
  another tenant's ids with ids that exist nowhere: same status, same body
  (ids masked), never a success or a server error. Malformed ids never
  cause a server error, the other tenant's rows are unchanged afterwards,
  and successful answers contain none of its identifiers.
  `tests/routes.rs` fails if a route is missing from the document, so no
  route escapes the matrix.
- **I — data-plane separation.** Each tenant has its own Stalwart process,
  volumes and bridge network (`starmail-net-<tenant>`), with no shared store.
  *Test:* `two_tenants_are_provisioned_and_fully_isolated`; live E2Es check
  cross-tenant mail delivery and credentials.
- **S — replaying one tenant's sealed secret into another.** The tenant id
  and purpose are AEAD associated data (`crypto.rs`). *Test:*
  `sealed_secrets_are_bound_to_tenant_and_purpose`.
- **I — mail edge misrouting.** Routes are keyed by verified, active domains;
  a transaction goes to one cell, and other tenants' recipients get `452`.
  Client logins route by the login's domain, and the cell checks the
  password. *Tests:* edge unit tests; `e2e_mail`, `e2e_clients`.

### B1 — internet ↔ mail edge

- **S — forged client addresses.** Cells trust PROXY headers only from the
  tenant network's subnet; direct connections without a header are
  refused (live E2E). A relay on that subnet does not pass another host's
  header through: it checks it (destination, no internal and, by default,
  no private client address) and writes its own (live `e2e_relay_proxy`).
- **D — connection and command floods.** Connection cap, line and message
  limits, recipient cap, RFC 5321 timeouts, pre-auth command, failure and
  literal limits. Per-IP rate limits are Stalwart's, applied to the real
  client address.
- **I — credential exposure.** Credentials are never logged (live check of
  edge logs). TLS 1.2+ with the operator's certificate; commands sent
  together with STARTTLS are refused.
- **I — domain enumeration.** Unknown login domains get the same failure as a
  wrong password, after a delay. Unknown recipient domains get `550` at RCPT,
  as any MX answers.

### B2 — browser ↔ console ↔ API

- **S — stolen session.** The operator's bearer token is sealed in an
  httpOnly, SameSite=Strict cookie scoped to the console's API routes; page
  script never sees it. The console forwards only allow-listed routes, and
  the API checks every request itself.
- **S — weak or default authentication.** OIDC with asymmetric signatures and
  exact issuer and audience checks. `STARMAIL_AUTH_MODE` has no default (set
  in this review), development tokens must be at least 32 characters, and the
  unsafe development switches (mock provisioner, `accept-all` domains,
  private webhooks) are refused outside `dev`.
- **T — lost updates and replays.** `If-Match` on mutations (`428`/`412`) and
  idempotency keys bound to a hash of the request.
- **R — repudiation.** The audit event is written in the same transaction as
  the change; triggers make it append-only; exports are signed (Ed25519,
  `verify-audit-export`).
- **D — request floods and guessing.** Token buckets per client address, per
  token, for expensive operations, and for failed authentications per
  address; `X-Forwarded-For` only from trusted proxies (the console forwards
  its user's address). *Tests:*
  `requests_are_rate_limited_per_token_address_and_failure`, unit tests in
  `rate_limit.rs`.

### B3 — machine clients

- **S — token guessing or reuse.** SCIM tokens are 256-bit MACs compared in
  constant time, and a token of one tenant is refused on another (matrix).
  The metrics, Alertmanager and edge tokens are bearer secrets; without one
  configured, those endpoints answer 404.
- **E — SCIM beyond its tenant.** SCIM writes only mailboxes of verified
  domains of its own tenant, within quota.

### B4 — database

- **I — database dump.** Every secret is sealed (XChaCha20-Poly1305) or
  derived. A dump without the master key yields no credential. Mailbox
  passwords live only in queued jobs and are wiped when the job finishes.
- **T — tampering with audit.** Append-only triggers. A database superuser
  can still bypass them, so the worker ships the log to a bucket with S3
  Object Lock: signed, chained segments, locked in Compliance mode, with
  the lock checked before each segment is recorded. Events are shipped
  when their transaction commits (a notification, then a 2-second batch),
  so the window in which a superuser can rewrite an event unseen is
  seconds long. The worker checks the archive against the database on a
  schedule. It reads each segment at the version uploaded, so a newer
  version placed on top changes nothing. It checks hash, signature and
  chain, and finds a shipped event that was rewritten or deleted, which
  `StarMailAuditArchiveMismatch` pages on. *Tests:*
  `audit_archive_ships_every_event_write_once` (late commits, unlocked
  store refused, interrupted run adopted, foreign object refused) and
  `audit_archive_ships_on_commit_and_checks_itself` (shipped within
  seconds, held-back events, a newer version on top, rewritten and deleted
  events, an altered object); `audit_archive` unit tests (chain, key
  rotation, tampering, event comparison); live `e2e_archive` and
  `e2e_archive_check`.
- **Key loss or rotation.** The master key rotates with retired keys kept
  readable; the worker re-seals; a wrong key refuses to start. *Tests:*
  `master_key_rotation_reseals_and_keeps_integrations`, live `e2e_rotation`.
- **Leaked derivation root.** The root rotates; the previous one is retired
  once its webhook secrets and SCIM tokens have moved, or by force. Audit
  verifying keys are kept, so old exports still verify. *Tests:*
  `derivation_root_rotation_keeps_issued_secrets_until_retired`, unit
  tests in `crypto.rs`.

### B5 — worker ↔ Docker

- **E — Docker socket.** Only `starmail-docker-proxy` mounts it. The
  worker reaches the daemon through the proxy (`DOCKER_HOST`), over an
  internal network that nothing else joins. The proxy allows only the
  worker's own calls, on resources named like StarMail's. It checks creation
  bodies against key allowlists: configured image, no privilege, capabilities
  and security options fixed, the tenant's own volumes and network, limits
  required, no volume driver options. Only execs it created can be used, and
  it carries one request per connection. A compromised worker can still
  stop, read or delete StarMail cells, but cannot obtain a privileged
  container, a host mount or any other container. *Tests:* `docker_proxy`
  unit tests (routes, bodies, smuggling, chunked framing, exec ids); live
  `e2e_proxy`, which runs ten attack attempts from the worker container, and
  every cell lifecycle path through the proxy.
- **E — container escape from a cell.** Cells run with all capabilities
  dropped except NET_BIND_SERVICE, no-new-privileges, a read-only root
  filesystem, noexec tmpfs, and memory, CPU and PID limits.
- **I — a cell host's disk.** With `STARMAIL_CELL_ENCRYPTION=luks`, each
  cell's data volume is a LUKS2 image keyed per tenant
  (`starmail-cellcrypt`); keys are sealed in the database and sent to the
  host only to open a volume. A powered-off or discarded disk, or a deleted
  tenant's image, gives nothing without the database and the master key.
  *Tests:* `cellcrypt` unit tests (name allow-list, key on stdin, no
  reformat on reopening, wrong key, migration, crypto-shred, token); live
  `e2e_crypt` (migration of a plain cell, no plaintext in the image, reboot
  recovery without plaintext written, backup and restore, deletion).
- **T/D — a bad cell image.** A new Stalwart image (compromised or just
  broken) reaches cells only through a cell upgrade. The image must be
  pinned to a tag or digest and listed in `STARMAIL_CELL_UPGRADE_IMAGES`,
  which only a platform administrator starts an upgrade towards, and the
  proxy refuses any image not on its own list. The upgrade goes to canary
  cells first, each after a safety backup. A cell that fails its health
  and account check goes back to its previous image and halts the
  upgrade. The rest of the fleet follows only on promotion, after a soak
  and with no critical alert firing. Every step is audited. Changing
  `STARMAIL_DOCKER_IMAGE` no longer recreates existing cells. *Tests:*
  `cell_upgrades_canary_promote_halt_and_rollback`; live `e2e_upgrade`
  (a crashing image halts on its canary and is rolled back automatically).
  `scripts/check-pins.py` (CI) keeps every deployed image pinned.

### B6 — worker and edge ↔ cells

- **S — impersonating a cell.** The edge sends a mail client's login only
  to a server that presents the cell's own certificate: each cell has a
  key generated by the worker (sealed in `tenant_secrets`), and the edge
  pins the certificate's SHA-256 digest, carried with the mail route.
  Without a pin, or with another certificate, the login is withheld with a
  temporary failure, a warning is logged, and `StarMailEdgePinMismatch`
  pages the on-call (runbook in `INCIDENT_RESPONSE.md`). The SMTP hop (no credentials)
  stays plain on the tenant's private network, where only the cell, the
  worker and the edge are attached. *Tests:* `edge::client` unit tests
  (pinned handshake, wrong pin, no pin); integration `mail_routes`; live
  `e2e_pin` (wrong pin, no pin, worker repair, credential rotation) and
  `e2e_clients`.
- **E — a compromised cell attacking the platform.** A cell can reach the
  internet (it must send mail), its configured resolvers, and the worker
  and edge on its own network. Tenant networks come from one pool (`STARMAIL_TENANT_SUBNETS`,
  enforced by the Docker proxy), and `starmail-netguard` drops everything
  else the pool opens: to the host (the bridge gateway, services on all
  interfaces, published ports, `host.docker.internal`) and to private
  addresses. Replies to connections made to the cell still pass. DNS goes
  only to the resolvers in `STARMAIL_TENANT_DNS`: cells are given them
  (the Docker proxy refuses any other), and the guard drops port 53 to
  every other address, private or public. The guard writes a status after
  each successful application, each host's worker reports it, and
  `StarMailCellHostUnguarded` pages when a host with cells has no fresh
  guard status (`StarMailTenantDnsUnrestricted` warns when DNS is open).
  *Tests:* `netguard` and `docker_proxy` unit tests; integration
  `cell_hosts_report_their_network_guard`; live `e2e_netguard` (blocked
  with the guard on and open with it off, proxy refusals, an old network
  moved into the pool) and `e2e_dns` (resolvers only, status reported,
  existing cells re-provisioned). PostgreSQL and the API are on the Compose network
  and published on loopback only. The worker and the edge sit on every tenant network and
  listen on all interfaces, so a compromised cell reaches the edge's public
  ports (no more than any internet client can). The worker's metrics
  listener binds its Compose-network address by name
  (`control-plane-worker:9187`), so it is not reachable from tenant
  networks (live `e2e_proxy`).
- **I — the cell administrator credential.** It is passed to the cell as an
  environment variable, readable to anyone with Docker access (already
  root-equivalent). It is rotated with `rotate-credentials`, and on the
  new host after every move, together with the token key and the cell's
  TLS identity (2026-12-30).

### B7 — worker ↔ outside services

- **SSRF via webhooks and mail migration.** HTTPS (TLS for IMAP) is
  required. Every resolved address must be public, checked again at connect
  time (no DNS rebinding), and redirects are never followed. Private targets
  are allowed only in development.
- **I — backups off site.** Files are encrypted before upload with
  per-backup data keys sealed under the master key; the S3 store sees only
  ciphertext and SHA-256 digests.

### B9 — cell host ↔ cell host

Cells can run on several hosts; each host's edge joins only its own
tenant networks, and reaches other hosts' cells through their edge relay.

- **S — a false relay.** An edge opens TLS to another host's relay and
  accepts only the certificate whose SHA-256 is registered for that host
  (`cell_hosts.relay_fingerprint`, set by a platform administrator). A
  route naming a relay without a valid pin is deferred, never used
  unpinned. *Tests:* `edge::relay` unit test (wrong pin refused).
- **S — a false edge.** TLS to a relay is mutual: the asking edge presents
  its own relay certificate, and the relay accepts only a certificate
  registered as another host's relay (`relayPeers` in its route table), so
  it knows which host asks. A certificate names one host
  (`relay_fingerprint_in_use`); clearing it or removing the host revokes
  it within a route refresh. The shared token, when set, is required on
  top. *Tests:* `edge::relay` (no certificate, an unregistered one, the
  relay's own, a revoked one, a wrong token); live `e2e_r10`.
- **E — the relay as a pivot.** A relay connects only to its own host's
  cells (routes it holds without a relay), and only to their SMTP and
  client ports, never the management port or anything else on the
  network. *Tests:* `edge::relay` (other hosts' cells, other ports and
  other services refused).
- **I/T — mail between hosts.** Inside the relay's TLS the bytes are
  what the edge would send the cell directly: plain SMTP (no credentials),
  or TLS pinned to the cell's own certificate for mail clients, so a relay
  never sees a client's password.
- **Tenant isolation across hosts.** A tenant's cell, network, volumes and
  key are on one host at a time. Only the workers of that host claim its
  jobs. A move stops the cell before it copies the data, and removes the
  old resources only once the new cell runs. *Tests:* integration
  `cells_are_placed_on_hosts_and_move_between_them`; live `e2e_hosts`
  (two Docker daemons).
- **E — a compromised host and the database.** A host's worker can
  connect with a role of its own (`cell_host_roles`). Row-level security
  shows it only its host's tenants and their rows, and the jobs naming its
  host; it cannot read platform secrets, audit keys, webhook endpoints,
  SCIM tokens or other tenants' secrets, nor write for other tenants. Such
  a worker checks its role at start, does no fleet work and never loads
  the derivation root. Given the host's sealing key, it holds no master
  key either: tenant values are sealed under per-tenant data keys, and the
  host opens only the data keys granted to it (`tenant_key_grants`, kept by
  the fleet to the tenants it may see, dropped after moves, revocable).
  A host still given the master key is reported and alerted on
  (StarMailScopedHostHoldsMasterKey), and the root must have been rotated
  once (StarMailScopedHostsUnrotatedRoot).
  A tenant's data key rotates when a sealed host loses it, and the host
  never receives the new one.
  *Tests:* integration `host_scoped_workers_see_only_their_hosts_tenants`,
  `sealed_hosts_hold_no_master_key`; live `e2e_r10`, `e2e_sealed`.

## Residual risks

Ranked by impact. Each is tracked until closed.

| Id | Risk | Next step |
|---|---|---|
| R1 | *Mitigated 2026-12-28.* The worker no longer holds the Docker socket; `starmail-docker-proxy` does. Remaining: a compromised worker can still stop, read or delete StarMail cells, and a flaw in the proxy (small, reachable only from the worker) would expose the socket. | Run the proxy and the daemon on dedicated hosts; a rootless or user-namespaced daemon for cells. |
| R2 | *Closed 2026-12-28.* The worker's metrics listener is bound to its Compose-network address, out of reach of tenant networks. | — |
| R3 | *Mitigated 2026-12-28; tenants notified 2026-12-30.* The derivation root rotates with a grace period: what was issued under the previous root keeps working until it is retired, and retirement waits for its dependents (or is forced). Each affected tenant gets a `secrets.rotation_required` event (to its webhooks) naming what to rotate, a `secrets.invalidated` event after a forced retirement, and a console banner from `GET /v1/tenants/{id}/secret-notices`. *Deadline and e-mail 2026-12-30:* every rotation has a deadline (`retireBy`, default 30 days, at most a year), after which the fleet's worker retires the previous root with force; tenants' security contacts are e-mailed at rotation, a week and a day before the deadline, and after a forced retirement, through an outbox and a relay whose certificate is verified. A rotation because the root may have leaked (`reason: compromise`, 2026-12-31) defaults to a 24-hour deadline, and its notices, events and e-mails are marked urgent. Remaining: tenants must still act; a leaked root stays useful until the deadline (a day by default after a known leak); notices reach only tenants that set security contacts, and only while a relay is configured (alerted otherwise). | Accepted: the deadline trades exposure against breaking tenants' integrations, and is the operator's call per incident. |
| R4 | *Mitigated 2026-12-28; budgets shared 2026-12-29.* The API meters requests per address, per token, for expensive operations, and failed authentications per address (`429` with `Retry-After`). The budgets live in Postgres and every API replica spends the same ones, atomically and on the database clock, so adding replicas does not multiply them and a restart forgets nothing. Remaining: if Postgres fails, each replica falls back to budgets of its own (counted in `starmail_rate_limit_store_errors_total`); a spread flood from many addresses still costs one bucket row per address until pruned; and a token that has not yet authenticated is refused from an address that has spent its failure budget, until it refills. | Volumetric floods belong in front of the API (a CDN or the load balancer's own limits). |
| R5 | *Mitigated 2026-12-28; DNS and reporting 2026-12-29.* Tenant networks come from one pool that `starmail-netguard` (nftables, host network namespace) keeps away from the host and private networks, except replies; the Docker proxy refuses tenant networks outside the pool. DNS reaches only the resolvers in `STARMAIL_TENANT_DNS`: cells are given them (the proxy refuses any other) and the guard drops port 53 to every other address. Each host reports its guard (status file → worker check-in → API and metrics), and `StarMailCellHostUnguarded` pages when a host with cells has no fresh guard status. Remaining: DNS itself can still carry data out through the allowed resolvers (as through any public resolver), an empty `STARMAIL_TENANT_DNS` leaves DNS open (warned), and IPv6 is not guarded (tenant networks are IPv4 only). | Extend the guard before giving tenant networks IPv6. |
| R6 | *Mitigated 2026-12-29.* With `STARMAIL_CELL_ENCRYPTION=luks`, each cell's data volume is a LUKS2 image keyed by a random key per tenant and host sealed in the database (per host since 2026-12-30: a move formats the new volume under a new key, and releasing the old cell deletes the old key), never on the host's disk; a cell cannot write plaintext before its volume is open; deleting a tenant erases its header and key (crypto-shredding). Since 2026-12-30 the worker reaches cellcrypt over TLS, pinned to the certificate cellcrypt made (its key never leaves cellcrypt's store), so the key no longer crosses the docker-control network in clear. Remaining: while a host runs, its open volumes' keys are in kernel memory; cellcrypt is privileged; no integrity protection (dm-integrity) against an attacker who writes to the disk. | Authenticated encryption (dm-integrity) when its write cost is acceptable. |
| R7 | *Closed 2026-12-28.* The edge pins each cell's certificate (SHA-256, recorded when the worker installs the cell's own key) and withholds logins from any other server. The SMTP hop carries no credentials and stays plain on the private network. | — |
| R8 | *Mitigated 2026-12-28; on commit and checked 2026-12-29.* The worker ships the audit log in signed, chained segments to a bucket with S3 Object Lock (Compliance mode), checking each lock. Events go out when their transaction commits (NOTIFY, then a short batch window), the interval remaining as a fallback. On a schedule, each segment is read back at its recorded version and checked against the database, and a mismatch pages. Remaining: events can still be rewritten in the seconds before they ship, or for one interval if notifications are off or lost. A superuser who controls the worker, too, can stop both shipping and checks, which shows as `StarMailAuditArchiveLagging`, `StarMailAuditArchiveUnverified` or `StarMailWorkerDown`. | Logical replication to a separate archiver would close the remaining seconds. |
| R9 | No external penetration test or independent licence review yet. | Phase 6 exit criterion. |
| R10 | *Mitigated 2026-12-30; no master key on hosts 2026-12-30.* Each host's edge has its own relay credential (mutual TLS, a registered certificate, revocable per host), and a host's worker can use a database role that row-level security limits to its own tenants, with no access to platform secrets or other tenants' integrations, and without the derivation root. Given its sealing key, it holds no master key: it opens only the data keys of tenants granted to its host, and losing a tenant (a move, ten minutes after its last work) or a revoked key takes the grant away. A tenant's data key rotates when a sealed host loses the tenant or has its key revoked, so what is sealed afterwards never opens there (2026-12-30). A moved cell gets a new administrator credential, token key and TLS identity on its new host, and its volume is formatted under a volume key of that host's own, which other hosts' roles cannot read; the old host's key is deleted with its cell (2026-12-30). Remaining: mailbox passwords and backup keys that a host once opened stay known to it until they are rotated, and the previous data key lives on for at least an hour after a rotation; a registered host's edge can still claim another public client address in the PROXY header; the relay now refuses loopback, link-local, the cell's own address, another destination and (by default) private or reserved addresses, logs and counts each refusal against the asking host, and alerts (2026-12-30); hosts left on the owner role (`STARMAIL_WORKER_SCOPE=fleet`) or given the master key stay fully trusted (alerted). | Attested client addresses (signed by the receiving edge, checked against the connection it saw) need a party other than that edge; none planned. |

## How to keep this current

- A new route must appear in `openapi.yaml` (`tests/routes.rs`), which puts it
  in the cross-tenant matrix automatically. A new path parameter needs a
  seeded resource in `seed_tenant` and a request body in `body_for`.
- A new stored secret must be sealed with its tenant and purpose, and added
  to the re-seal sources in `src/keys.rs`.
- A new outbound connection must go through the public-address check.
- A new Docker call by the worker must be allowed in `src/docker_proxy.rs`,
  with its body fields reviewed, or the proxy refuses it.
