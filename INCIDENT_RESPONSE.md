# StarMail incident response

How the platform team handles incidents: who does what, how to tell
tenants, and what to do for each alert and each kind of incident. Every
alert's `runbook_url` points at its section below
(`scripts/check-runbooks.py` keeps the two in step). Objectives and error
budgets: `SLO.md`. Threats and residual risks: `THREAT_MODEL.md`.

Commands below use `$API` for the control-plane API and `$ADMIN` for a
platform administrator token. Mutations need `Idempotency-Key`, and most
need `If-Match` with the resource version, as in normal use.

## Severity

| Level | Meaning | Examples | Response |
|---|---|---|---|
| SEV1 | Many tenants lose mail or sign-in, data is at risk, or isolation may be broken. | edge down, database down, `StarMailSLOFastBurn` on `mail-*`, `StarMailEdgePinMismatch`, suspected cross-tenant access, leaked master key | Page now. Incident commander within 15 minutes. Tenant notice within 30 minutes. Postmortem required. |
| SEV2 | One tenant is down, or the platform is degraded with workarounds. | one cell not ready, `StarMailSLOSlowBurn`, job queue stalled, backups failing | Page during business hours or for critical alerts. Notify the affected tenants. Postmortem if the budget was spent. |
| SEV3 | No tenant impact yet. | `StarMailSLOBudgetBurn`, usage not collected, webhook backlog | Ticket, next business day. |

Critical alerts page (`platform-oncall` in Alertmanager), warnings go to
`platform-team`. The severity of an incident is the worst impact seen, not
the alert's label. Raise it as soon as it is warranted.

## Roles

- **Incident commander (IC):** owns the incident, sets the severity,
  decides, and keeps the timeline. Hands over explicitly.
- **Operator:** runs the diagnosis and the fixes, says what will run before
  running it, and records every command in the incident channel.
- **Communications:** tenant notices (console banner, status page) and
  updates at a fixed rhythm: every 30 minutes for SEV1, every hour for SEV2.

One person can hold several roles in a small team. In SEV1, the IC does not
operate.

## Flow

1. **Detect:** an alert, a tenant report, or a failed drill. Open an
   incident channel, named with the date and a short title.
2. **Triage:** set the severity and list the tenants affected
   (`GET $API/v1/alerts?status=firing`, the Grafana overview, the SLO row).
3. **Mitigate first:** restore service before finding the root cause
   (restart, roll back, suspend a tenant, restore a backup). Preserve
   evidence before destroying anything (see "Evidence").
4. **Communicate:** first tenant notice within 30 minutes for SEV1, then on
   the rhythm above, and a final notice at resolution.
5. **Resolve:** the alerts clear and the SLIs are back. Watch for one more
   hour.
6. **Learn:** a postmortem within five business days (template below).
   Action items get owners and dates.

## Evidence

Before restarting, deleting or restoring anything implicated in a security
incident:

- **Audit trail:** `GET $API/v1/audit-events` and each tenant's signed
  `audit-export`. The write-once archive (control-plane README, "Audit
  archive") is the copy a database superuser cannot change. Run
  `starmail-control-plane verify-audit-archive` on the original object
  versions.
- **Containers:** `docker inspect` and `docker logs` of the cell, the
  worker, the edge, the Docker proxy and netguard. For a cell, take a
  backup before any restore (`safetyBackup: true` on restore does this).
- **Network:** `nft list table inet starmail_netguard` on the cell host.
- **Database:** a snapshot of the control-plane database before manual
  changes.

Keep evidence out of tenant-visible places. Never paste secrets, tokens or
mail content into the incident channel.

## Tenant communication

Tenant-facing alerts already reach the tenant (console, audit log
`alert.*`, webhooks). For platform incidents, the communications role adds:

> **[Investigating | Identified | Monitoring | Resolved]: <short title>**
> Since <time UTC>, <what tenants notice: e.g. mail clients cannot sign in;
> inbound mail is delayed, not lost: senders retry>. <What we are doing>.
> Next update by <time UTC>.

Inbound mail that the edge defers (`451`/`454`) is retried by the senders
for days. Say "delayed", not "lost", unless a message was accepted and then
lost.

## Postmortem template

```markdown
# <date> <title> (SEV<n>)
- Duration: <start> to <end> UTC; detected by <alert/report> at <time>
- Impact: <tenants, users, SLO budget spent per slo>
- Timeline: <UTC times, decisions, commands>
- Root cause: <technical and contributing causes>
- What went well / what did not
- Action items: <item, owner, due date> (each linked to a ticket)
```

Blameless: describe systems and decisions, not people.

## Game days

Each quarter, in a staging environment that mirrors production:

- **Restore drill:** restore a production-sized tenant from an off-site
  backup and time it against the 15-minute RTO in `SLO.md`. Then restore
  the control-plane database to a scratch instance and start the API
  against it.
- **Key drill:** rotate the master key and the derivation root
  (control-plane README, "Rotating the master key" and "Rotating the
  derivation root").
- **Edge drill:** stop a cell and check that `mail-login` and
  `mail-inbound` page within minutes, that clients get temporary failures,
  and that queued senders deliver after recovery.
- **Archive drill:** download the audit archive and verify it.

The live E2E suites (`e2e_backup`, `e2e_rotation`, `e2e_root`, `e2e_pin`,
`e2e_archive`, `e2e_netguard`, `e2e_proxy`) are the scripted versions.

---

## Scenarios

### Cross-tenant access suspected

SEV1. Something suggests one tenant reached another's data, or a cell
reached the platform.

1. Contain: suspend the tenant suspected of attacking
   (`POST $API/v1/tenants/{id}/suspend`). Its cell stops and its routes
   defer. If a cell escaped, stop the cell host's Docker proxy (the worker
   then cannot create anything) and isolate the host.
2. Preserve evidence (above), in particular `docker inspect` of the cell
   (capabilities, mounts, networks) and the netguard table.
3. Check the boundaries in `THREAT_MODEL.md`: the Docker proxy's refusals in
   its log, netguard counters, the cell's networks (exactly one tenant
   network from the pool), and the edge's pin warnings.
4. Rotate what the attacker could have read: the affected cells' credentials
   (`rotate-credentials`), the derivation root if any platform secret was
   exposed, and the master key if the worker or the database was reached.
5. Notify the affected tenants as a security incident (legal timelines
   apply).

### Master key or derivation root compromised

SEV1. The master key or the database plus key material may have leaked.

1. Rotate the master key, then the derivation root (control-plane README).
   The worker re-seals every stored secret within minutes.
   `GET $API/v1/platform/keys` shows progress.
   Rotate the root as a compromise:
   `POST $API/v1/platform/keys/root/rotate` with `{"reason": "compromise"}`.
   The old root is then retired with force after 24 hours (set
   `retireBy` for less). Tenants' notices, events and e-mails are marked
   urgent.
2. Tenants rotate their webhook secrets and replace their SCIM tokens. Their
   security contacts are e-mailed; tell the others directly. Retire the old
   root as soon as the dependents are gone
   (`POST $API/v1/platform/keys/root/retire`), or with `force` once the
   exposure outweighs breaking their integrations. The deadline retires it
   regardless.
3. Rotate every cell's credentials (`rotate-credentials` per tenant), since
   cell administrator passwords were sealed under the old key.
4. Backups taken before the rotation stay restorable (their data keys are
   re-sealed). Their encryption does not change.

### Database loss or corruption

SEV1. The control-plane database is gone or wrong. Cells keep serving mail
(they do not need the database), but the edge keeps its last routes only
while it runs.

1. Do not restart the mail edge: it routes from memory and refreshes from
   the API.
2. Restore the database from its own backups (point in time, if
   available) to a new instance, and check `sqlx` migrations at API start.
3. Point the API and the worker at it, with the same master keys.
4. Compare the restored audit log with the audit archive. Events after the
   restore point exist only in the archive. Re-run jobs that the restore
   rolled back (tenants created since: resume or recreate them).

### Mail data loss for a tenant

SEV2 (SEV1 if several tenants). Mail is missing or a cell's volume is
damaged.

1. Place a legal hold if the tenant asks, or if a dispute is likely
   (`POST $API/v1/tenants/{id}/legal-holds`).
2. Choose the backup (`GET $API/v1/tenants/{id}/backups`) and restore with
   a safety backup:
   `POST $API/v1/tenants/{id}/backups/{backup}/restore` with
   `{"safetyBackup": true}`. Time it against the RTO.
3. Mail received between the backup and the restore is in the safety
   backup. Recover individual messages from it if needed.

### A cell upgrade goes wrong

SEV3 while the cells are back on their previous image; SEV2 when a cell
is down. Cell upgrades (`control-plane/README.md`, "Cell upgrades") go to
canary cells first; a cell that fails its check is returned to its
previous image automatically and the upgrade halts.

1. `GET $API/v1/platform/cell-upgrades/{id}`: each cell's `status`,
   `error` and `backupId` (its `pre_upgrade` safety backup).
2. Roll back what was upgraded:
   `POST $API/v1/platform/cell-upgrades/{id}/rollback`. Rolled-back cells
   keep their data as the new version left it.
3. A cell whose previous version cannot read that data (it fails again
   after the rollback, `rollback_failed`): restore its safety backup with
   `POST $API/v1/tenants/{tenant}/backups/{backupId}/restore` and
   `{"safetyBackup": true}`. Mail received after the upgrade is in that
   restore's own safety backup.
4. Before retrying the release, reproduce the failure on a staging cell
   restored from the same safety backup.

### Cell host lost, stolen or reimaged

SEV2 when cell data volumes are encrypted (`STARMAIL_CELL_ENCRYPTION=luks`),
SEV1 otherwise. The disk holds each tenant's mail in its own LUKS2 image
whose key is only in the control-plane database, sealed under the master
key: an image is useless without both. A running host holds open keys in
kernel memory, so a host taken while running counts as compromised.

1. Rotate the master key (control-plane/README.md, "Rotating the master
   key") if the database or its backups may have gone too.
2. Cordon the host (`PATCH /v1/platform/cell-hosts/{host}`,
   `{"state": "cordoned"}`) so it gets no new cells. Then restore the
   affected tenants on another host from their backups: create each one
   again there, or bring up a new host with the same id
   (`STARMAIL_CELL_HOST`) and let its workers restore. A move
   (`POST /v1/tenants/{id}/move`) needs the old host's worker for its
   export, so it does not help when the host is gone.
3. A running host's theft or a plain volume: treat as data exposure and
   notify the tenants.

### Credential stuffing against mail clients

SEV2. Many failed logins (`StarMailTenantSignInFailures`, the edge's
`refused` logins).

1. The edge closes connections after three failures and delays answers for
   unknown domains. The cells apply their own limits.
2. Identify the source addresses in the edge log (`client login`, result
   `refused`). Block them at the network edge (firewall, load balancer).
3. Advise the tenant: SSO, password resets for targeted users
   (`mailboxes/{id}/rotate-credentials`).

### Personal data breach (LGPD)

SEV1 when personal data may have been read, changed, lost or exposed:
- mail content;
- mailbox records;
- the audit log;
- backups;
- security contacts.

Most other scenarios here (cross-tenant access, a compromised key, a lost
host) are also this one. LGPD.md has the roles and the data inventory.

1. **Clock.** Record when the team learned that personal data was
   affected. The ANPD and the affected data subjects must be told within
   **3 business days** of that moment, when the breach may bring relevant
   risk or harm (LGPD art. 48; Resolução CD/ANPD nº 15/2024).
2. **Contain** first, with the scenario that fits. Keep the evidence
   (see Evidence): logs, the audit archive segments, affected hosts.
3. **Scope:**
   - which tenants are affected;
   - which categories of data (the inventory in LGPD.md);
   - how many data subjects, and whether the data was encrypted at rest
     (LUKS) and in transit;
   - whether the keys were exposed too.
   `GET /v1/tenants/{id}/personal-data?address=` answers per address.
4. **Tenants first.** For mail and mailbox data StarMail is the processor
   and each tenant the controller. Tell each affected tenant's
   administrators and security contacts without delay, within the time the
   contract sets (the model in `docs/lgpd/contrato-operador.md` says
   24 hours), with what is known. They notify the ANPD and their data
   subjects; help them with facts.
5. **ANPD, for the platform's own data.** The platform is the controller
   of administrator accounts, security contacts and security logs. For
   those, the DPO (`STARMAIL_DPO_*`) files the communication with the ANPD
   through its online form, and tells the affected people. The
   communication covers:
   - the nature of the breach;
   - the data and the data subjects affected;
   - the measures taken, and the risks;
   - the DPO's contact;
   - if late, why.
6. **Record.** Keep a record of the breach for at least 5 years: facts,
   decisions, communications, and the reasons for any decision not to
   notify. The postmortem (template above) is part of it.

---

## Alerts

### SLO burn rate

`StarMailSLOFastBurn`, `StarMailSLOSlowBurn` (critical), and
`StarMailSLOBudgetBurn` (warning). The `slo` label names the objective (see
`SLO.md`).

- `api-availability`, `api-latency`: see
  [StarMailApiErrorRate](#starmailapierrorrate) and
  [StarMailApiLatency](#starmailapilatency).
- `mail-login`: the edge cannot serve logins. Check the
  `starmail_edge_client_logins_total` results:
  - `unavailable`: cells unreachable, so check the cells
    ([StarMailTenantCellNotReady](#starmailtenantcellnotready)) and the
    edge's attachment to tenant networks (edge log `cell unreachable for a
    login`);
  - `unpinned`: cells without a certificate pin, so check that the worker
    runs (it pins at the usage run);
  - `pin_mismatch`: see [Pin mismatch](#pin-mismatch).
- `mail-inbound`: the edge cannot hand mail to cells:
  - `no_routes`: see [Edge routes stale](#edge-routes-stale);
  - `cell_unavailable` or failed messages: the cells or their networks.
  Senders retry, so mail is delayed, not lost.
- `provisioning`: see [StarMailJobsFailing](#starmailjobsfailing).
  Provisioning failures are often the Docker proxy, the cell image or
  resource limits.

A fast burn that stops within minutes still costs budget. Check the SLO row
for what remains.

### Edge routes stale

`StarMailEdgeRoutesStale`. The edge has not fetched routes for 5 minutes
(or never has). New domains, suspensions and moved cells are not followed,
and with no table at all every recipient is deferred.

1. Is the API up ([StarMailControlPlaneDown](#starmailcontrolplanedown))?
2. Edge log: `route refresh failed` names the error. A `401` means
   `STARMAIL_EDGE_TOKEN` differs between the API and the edge.
3. `starmail_edge_route_refreshes_total{outcome="error"}` shows how long it
   has failed. Do not restart the edge while the API is down: it would lose
   the table it routes with.

### Pin mismatch

`StarMailEdgePinMismatch`. SEV1 until explained. A server answering for a
cell did not present the cell's certificate, so logins were withheld.

1. Edge log: `cell certificate does not match its pin` names the cell host.
2. Who answers at that name on the tenant network? Compare
   `docker network inspect` with the cell container. Another container with
   the cell's alias is an impersonation attempt: treat it as cross-tenant
   access (see the scenario above).
3. A cell that lost its certificate (restored from an old volume, edited
   registry) is repaired by the worker's usage run. To force it, restart
   the worker. The pin in `cells.metadata.tlsFingerprint` must not be
   edited by hand.

### Restore slow

`StarMailRestoreSlow`. A restore ran past the 15-minute RTO.

1. Job duration: `GET $API/v1/jobs` (kind `restore_tenant`). The worker log
   shows download, verification and data replacement times.
2. Usual causes: off-site download throughput (S3 region, part size), a
   large cell, or the host's disk. Record the size and duration in
   `SLO.md`. If production cells cannot meet 15 minutes, change the
   objective, not the alert.

### StarMailControlPlaneDown

An API replica does not answer scrapes. With a single replica, tenant
administration, login discovery and SCIM are down, and the edge keeps its
last routes. With several (`compose.ha.yml`), the gateway sends requests to
the others: nothing is down, but there is no redundancy left until it is
back.

1. Container state and log (`docker compose ps`, `docker logs`). Startup
   errors are printed plainly: a wrong master key, the database
   unreachable, an invalid setting.
2. `GET /health/ready` checks the database.
3. Roll back the image if a deploy just happened.

### StarMailWorkerDown

The worker does not answer scrapes. No jobs run (provisioning, backups,
policy, usage), and webhooks and the audit archive stop.

With several workers, the others keep taking jobs and take over the
periodic tasks within seconds; only the jobs the dead worker held wait for
their lease.

1. Container log. Netguard must be healthy before the worker starts.
2. Jobs resume where they were: leases of a crashed worker expire after 5
   minutes, and stale-job recovery (every minute) hands them to a live
   worker. Each worker needs its own `STARMAIL_WORKER_ID`.
3. Cell metrics are discovered through the first worker: while it is down,
   cell scrapes stop even if another worker runs.

### StarMailRateLimitStoreFailing

An API replica cannot use the shared rate-limit budgets in Postgres
(`starmail_rate_limit_store_errors_total{operation}`) and meters with
budgets of its own: requests are still limited, but with several replicas
each one grants the full budget.

1. The replica's log names the error (`shared rate-limit store failed`).
2. Usual causes: the database is down or out of connections
   (`STARMAIL_DATABASE_MAX_CONNECTIONS`), or migration `0021` was not
   applied (the API applies migrations at start).
3. It recovers on its own when the store answers; nothing to replay.

### StarMailCellHostDown

No worker of a cell host has checked in for five minutes
(`starmail_cell_host_last_seen_age_seconds`), and the host has cells. Only
that host's workers claim its tenants' jobs, so they wait. If the host
itself is down, its cells' mail is down too: senders retry, and clients get
a temporary failure.

1. Look at the host's workers (`docker compose ps` on that host) and their
   logs; `GET /v1/platform/cell-hosts` shows `lastSeenAt` and the last
   worker.
2. Workers down, host up: start them again. Their claim queries need the
   database, so check its reachability from the host too.
3. Host gone: see "Cell host lost, stolen or reimaged".

### StarMailCellMoveStuck

A cell move (`move_tenant`, then `move_tenant_in`) has been unfinished for
an hour. The cell's mail is deferred during a move.

1. `GET /v1/jobs?tenantId=...` (or the `jobs` table) shows which step waits
   and its `last_error`. A step that is pending and never claimed means the
   host it names has no worker: see StarMailCellHostDown.
2. A step that keeps failing rolls the move back after its attempts: the
   tenant goes back to the host it left, where its data still is, and its
   cell is started again (`tenant.move_rolled_back` in the audit log).
3. `a cell moves through its backup` errors: the target host cannot read
   the backup. Configure the S3 location, or share the backup directory
   between hosts and set `STARMAIL_BACKUP_DIR_SHARED=true`.

### StarMailCellHostNearlyFull

A host holds 90% of its capacity (`PATCH /v1/platform/cell-hosts/{host}`,
`capacity`). New tenants go to hosts with room; once every host is full,
creating a tenant fails with `no_cell_host_available`. Add a host (start a
worker with a new `STARMAIL_CELL_HOST`), raise the capacity, or move cells
away (`POST /v1/tenants/{id}/move`).

### StarMailCellHostUnguarded

A host with cells is up, but its tenant network guard (`starmail-netguard`)
has not applied its rules for two minutes, or the worker finds no guard
status at all. Treat it as a security incident until shown otherwise: if
the rules are gone, cells can reach the host and private networks (R5).

1. On the host: `nft list table inet starmail_netguard`. If the table is
   there, the guard's rules still hold (it fails closed), and the problem
   is the guard process or its status file.
2. `netguard` container: running and healthy? Its log shows each failed
   re-application (`re-applying the tenant network guard failed`).
3. The worker reads `STARMAIL_NETGUARD_STATUS`, from the volume it shares
   with netguard. A worker without it, or a host that never ran the guard,
   reports no status (`GET /v1/platform/cell-hosts/{host}`:
   `guardAppliedAt` null).
4. If the table is missing and the guard cannot be restarted at once,
   cordon the host (`PATCH /v1/platform/cell-hosts/{host}`,
   `{"state": "cordoned"}`) and stop the cells there, or drain the host to
   another one (`POST /v1/platform/cell-hosts/{host}/drain`).

### StarMailScopedHostsUnrotatedRoot

At least one cell host has its own database role (`cell_host_roles`), but
the derivation root was never rotated: it is still a master key. A host
whose worker holds the master key (no sealing key, see
StarMailScopedHostHoldsMasterKey) can derive any tenant's webhook secrets
and SCIM tokens, and use those tokens on the API, whatever its database
role allows (R10).

1. Rotate the root: `POST /v1/platform/keys/root/rotate`. Every process
   picks it up within 30 seconds; the metric drops to 0 at once.
2. Tenants are told what to rotate (`secrets.rotation_required`, the
   console banner). Retire the previous root once they have
   (`POST /v1/platform/keys/root/retire`); until then it is still the
   master key and still derives what was issued under it.
3. If a host may already be compromised, retire with `force` and treat
   the tenants' webhook secrets and SCIM tokens as exposed.

### StarMailEdgeRelayProxyRefused

A host's relay closed connections from another host's edge (the `host`
label) because of their PROXY header: a malformed header, a destination
other than the cell the relay connected to, or a client address that no
client of that edge can have (`reason`: `malformed`, `destination`,
`internal`, `private`). The asking edge presented its registered relay
certificate, so the connections are that host's.

1. Read the relay's log (`mail edge: relayed PROXY header refused`) for
   the reason and the claimed source.
2. `private` on a fleet whose edges see private client addresses (behind
   a load balancer or NAT without PROXY, or in development): set
   `STARMAIL_EDGE_RELAY_SOURCES=any` on every host's edge and restart it.
3. Otherwise treat the host as compromised: its edge claimed loopback,
   link-local or the cell's own address, or a destination it was not
   given. Clear its relay fingerprint (`PATCH
   /v1/platform/cell-hosts/{host}`, `relayFingerprint: null`) to cut it
   off, cordon and drain it, and follow "Cell host lost, stolen or reimaged".

### StarMailScopedHostHoldsMasterKey

The host's worker connects with the host's own database role, but was
started with `STARMAIL_MASTER_KEY` rather than the host's sealing key. The
master key opens every tenant's data key, so a compromise of that host
reaches any tenant's sealed values it can read, now or after a role change.

1. Issue the host a sealing key: `POST /v1/platform/cell-hosts/{host}/sealing-key`
   (shown once; store it like the master key).
2. On the host set `STARMAIL_HOST_SEALING_KEY` to it, unset
   `STARMAIL_MASTER_KEY` and `STARMAIL_MASTER_KEY_PREVIOUS`, and restart
   the worker. It checks at start that the key is the host's current one.
3. Within seconds the fleet grants the host its tenants' data keys
   (`tenantKeyGrants` in `GET /v1/platform/cell-hosts/{host}`); the
   host's next check-in clears `holdsMasterKey` and the alert resolves.
4. If the host may have been compromised while it held the master key,
   rotate the master key (control-plane README, "Master-key rotation") so
   its copy opens nothing stored afterwards. Its role only ever read its
   own tenants' data keys, but those keys do not change with the master
   key: treat those tenants' sealed values as exposed and rotate their
   cell credentials (`POST /v1/tenants/{id}/rotate-credentials`).

If a host's sealing key leaks, issue a new one (the old one stops opening
grants at once) or revoke it with `DELETE` on the same path.

### StarMailTenantKeyRotationStuck

A tenant's data key was due to rotate (its cell left a sealed host, a
host's sealing key was revoked, or someone asked) more than three hours
ago, and the rotation has not finished. A rotation finishes when every
value of the tenant is under the new key and an hour has passed; until
then the previous key is kept, and a host that lost the tenant still holds
it.

1. `GET /v1/tenants/{id}/data-key` for the tenants with `previousGeneration`
   or `rotationRequestedAt` set (`SELECT tenant_id FROM tenant_keys WHERE
   rotation_requested_at IS NOT NULL OR previous_sealed IS NOT NULL`).
2. `rotationRequestedAt` set: no fleet worker runs the maintenance
   (StarMailWorkerDown?), or a rotation of the same tenant is still
   finishing.
3. `valuesPending` above 0: the fleet worker logs name each value it could
   not move ("sealed value cannot be opened", "the tenant's data key cannot
   be loaded"). A value under a key nobody has must be replaced: rotate
   the cell credentials, or cancel the job or migration holding it.
4. A host's worker still running with the old key only matters while it
   still has the tenant; once moves and their ten-minute window are over,
   it has no grant and its role no longer sees the tenant's rows.

### StarMailTenantDnsUnrestricted

The host's guard is running, but cells may send DNS to any address. Either
the guard allows no resolvers (`STARMAIL_TENANT_DNS` empty), or the worker
gives cells resolvers the guard does not allow: then their DNS is dropped
and outgoing mail is deferred. `GET /v1/platform/cell-hosts/{host}` shows
`guardResolvers` and `cellResolvers`. Set the same `STARMAIL_TENANT_DNS`
for the worker, the Docker proxy and netguard, and restart them. Cells
take the resolvers the next time they are reconciled: the container is
recreated, and the volumes are kept.

### StarMailMetricsDatabaseErrors

The API cannot read the database for metrics. The database is probably
down or saturated (connections, disk). See "Database loss or corruption"
if it is gone.

### StarMailAuditArchiveLagging

Audit events older than an hour are not in the write-once archive.

1. Worker log, `audit archive` lines: a bucket without Object Lock, wrong
   credentials, or `segment N is already in the bucket` (a foreign object
   at the next key: investigate before removing anything; it may be
   tampering).
2. `starmail_audit_archive_pending_events` shows the backlog. Once the
   cause is fixed it drains at up to 20 segments of 5,000 events per
   interval.

### StarMailAuditArchiveMismatch

The scheduled check found an archive segment that does not match. Treat it
as tampering with the audit log until shown otherwise. Do not change
`audit_events` or `audit_archive_segments`: they are evidence.

1. `SELECT seq, object_key, version_id, verified_at, verify_error FROM
   audit_archive_segments WHERE verify_error IS NOT NULL ORDER BY seq;`
2. Read the error:
   - `event <id> was changed in the database` or `is no longer in the
     database`: someone with database superuser rights rewrote or deleted
     an audit event after it was archived. The archived segment holds the
     original. Download that version (`version_id`) and compare.
   - `the object (SHA-256 …) is not the segment recorded`, `carries no
     lock`, `is missing from the bucket`, or a signature or chain error:
     the bucket, or the segment's record in the database, was altered.
     Check the bucket's versions of that key (`list-object-versions`) and
     its access logs, and run `verify-audit-archive` on the original
     versions.
   - `segment N is missing from the database`: a segment record was
     deleted.
3. Open a SEV1 and keep the evidence (see [Evidence](#evidence)): rotate
   the database credentials, and review who holds superuser rights and
   what they ran. If the master key may have been read as well, follow
   [Master key or derivation root
   compromised](#master-key-or-derivation-root-compromised).
4. A segment that checks out again (after a transient store problem, for
   instance) clears its error at its next check.

### StarMailAuditArchiveUnverified

A segment shipped more than three hours ago has never been checked. Either
`STARMAIL_AUDIT_ARCHIVE_VERIFY_SECS` is `0`, or the worker cannot read the
bucket: look for `cannot check a segment now` in the worker log (the
credentials need `GetObjectVersion`), or checks may be running behind a
large backlog (100 new segments per run).

### StarMailCellUpgradeHalted

A cell failed on a new image and is back on its previous one; no other
cell is upgraded. The fleet may run two images (`starmail_cells_by_image`).
See [A cell upgrade goes wrong](#a-cell-upgrade-goes-wrong): read the
cell's `error`, then roll the upgrade back. The alert clears when the
upgrade is rolled back.

### StarMailCellRollbackFailed

SEV2. A cell failed on the new image and again on the image it ran
before: its tenant's mail is likely down. Restore the cell's
`pre_upgrade` safety backup (step 3 of
[A cell upgrade goes wrong](#a-cell-upgrade-goes-wrong)). The alert
clears once a later rollback or upgrade of that cell succeeds.

### StarMailCellVolumeUnencrypted

Cell encryption is on (`STARMAIL_CELL_ENCRYPTION=luks`) but some cells
still have a plain data volume. The worker checks every minute and
reconciles such cells: it stops the cell, copies its data into a new
encrypted volume, removes the plaintext and starts it again.

1. Worker log: `provision_tenant` failures naming `cellcrypt`; cellcrypt
   log (`docker logs starmail-control-plane-cellcrypt-1`).
2. `plaintext_present`: the worker always allows the move, so this means
   another client; `foreign_mount`: something else is mounted on the
   volume, investigate before touching it.
3. Not enough space on the host for the copy: free some, the next
   reconciliation retries.

### StarMailJobQueueLag

Due jobs wait more than 10 minutes. Is the worker running? Is one job
holding it (see [StarMailJobRunningLong](#starmailjobrunninglong))?
Is the Docker proxy slow?

### StarMailJobQueueStalled

Due jobs have not started for an hour. Treat as SEV2: no provisioning,
suspension or backup is happening. See
[StarMailWorkerDown](#starmailworkerdown).

### StarMailJobsFailing

Jobs ran out of attempts in the last hour. `GET $API/v1/jobs` shows
`last_error`. Cell administration errors name the failing properties.
Fix the cause, then re-queue: `resume` a failed tenant, or retry the
operation.

### StarMailJobRunningLong

A job has run for more than an hour. Large backups, restores and
migrations can take long legitimately. Otherwise, check the worker log for
that job and the cell's health.

### StarMailWebhookBacklog

Many webhook deliveries are pending. Usually one tenant's endpoint is down:
its deliveries retry for a day, then fail. Look at the deliveries per
endpoint. The tenant fixes or disables its endpoint.

### StarMailNotificationEmailsStuck

Security notices to tenant security contacts (a root rotation, its
reminders, secrets that stopped working) are waiting in the outbox
(`notification_emails`). Either no relay is set
(`STARMAIL_NOTIFY_SMTP_URL`, `STARMAIL_NOTIFY_FROM` on the fleet's
workers) or every attempt fails: the worker log says why (`notice not
sent`, with the relay's reply). Fix the relay; waiting notices go out on the
next attempt. The same news also reached the tenants' webhooks and console.

### StarMailNotificationEmailsFailed

The relay refused notices (a `5xx` reply: a bad sender, a recipient it does
not accept, refused credentials) or they ran out of retries (about a day).
`SELECT kind, recipients, last_error FROM notification_emails WHERE status =
'failed' ORDER BY updated_at DESC` shows them. Fix the cause, then set them
back to `pending` with `attempts = 0` to resend, or ask the tenant to fix
its contacts.

### StarMailApiErrorRate

More than 5% of API requests answer `5xx`. Check the API log for the error
(database, cell administration). Roll back a recent deploy. Rate limiting
answers `429`, not `5xx`.

### StarMailApiLatency

API p95 above one second. Check the slow routes (Grafana "API latency p95
by route") and the database. Exports and live DNS checks are slow by
nature and rate limited.

### StarMailCellScrapeFailing

The worker cannot fetch a cell's metrics. The cell may be down (see
[StarMailTenantCellNotReady](#starmailtenantcellnotready)), or its metrics
credential not yet set (the next usage run sets it).

### StarMailCellMemoryHigh

A cell is close to its memory limit. Check the tenant's mailbox count and
storage against its plan. Raise `STARMAIL_DOCKER_MEMORY_BYTES` for large
tenants, or move the tenant to a bigger host.

### StarMailTenantFailed

A tenant's provisioning ran out of attempts. The job's `last_error` says
why. `POST $API/v1/tenants/{id}/resume` provisions it again once the cause
is fixed.

### StarMailTenantUsageStale

The tenant's usage has not been collected recently. The worker's usage run
is failing for that cell (worker log, `usage`). Quota decisions use the
last sample meanwhile.

### StarMailTenantCellNotReady

The tenant's cell is not serving (also shown to the tenant). Logins and
inbound mail for that tenant get temporary failures.

1. `GET $API/v1/tenants/{id}/cell` and the cell container's state and log.
2. Out of memory or disk: free resources or raise limits. A broken volume:
   see "Mail data loss for a tenant".
3. `resume` re-runs provisioning without touching the data.

### StarMailTenantStorageSoftLimit

The tenant passed its storage soft limit (shown to the tenant). No action
for the platform unless the tenant asks for a bigger quota.

### StarMailTenantStorageQuotaReached

The tenant's storage quota is full (shown to the tenant). New mail may be
refused by the cell. The tenant cleans up, or its quota is raised
(`PUT $API/v1/tenants/{id}/quota`).

### StarMailTenantMailboxQuotaReached

The tenant reached its mailbox limit (shown to the tenant). New mailboxes
are refused until the plan or quota changes.

### StarMailTenantSignInFailures

Many failed sign-ins for the tenant (shown to the tenant). See "Credential
stuffing against mail clients".

### StarMailTenantBackupOverdue

The last completed backup is older than twice the interval (shown to the
tenant). Check the tenant's backup jobs and the backup store
(`the backup store cannot be written` at worker start, S3 errors). Take a
backup by hand once fixed (`POST $API/v1/tenants/{id}/backups`).

### StarMailTenantBackupMissing

Backups are enabled but none has completed in three hours. Same checks as
[StarMailTenantBackupOverdue](#starmailtenantbackupoverdue).
