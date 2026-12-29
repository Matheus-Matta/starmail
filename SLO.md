# StarMail service level objectives

What StarMail promises its operators and tenants, how each promise is
measured, and what happens when one is at risk. The rules live in
`observability/prometheus/rules/starmail-slo.yml` (unit-tested in
`tests/starmail-slo.test.yml`). The "Service level objectives" row of the
Grafana overview shows each budget. The procedures are in
`INCIDENT_RESPONSE.md`.

## Objectives

All objectives are measured over a rolling 30 days. The error budget is
`1 - objective` of the events in that window.

| SLO (`slo` label) | What is promised | SLI: bad events / all events | Objective |
|---|---|---|---|
| `api-availability` | The control-plane API answers. | `5xx` responses / all responses (`starmail_http_requests_total`) | 99.9% |
| `api-latency` | The API answers quickly. | responses slower than 1 s / all responses, `/metrics` excluded (`starmail_http_request_duration_seconds`) | 99% |
| `mail-login` | Mail clients can sign in (IMAP, submission, POP3 through the edge). | logins the platform could not serve (`unavailable`, `unpinned`, `pin_mismatch`) / logins with an answer (those, plus `accepted` and `refused`) (`starmail_edge_client_logins_total`) | 99.9% |
| `mail-inbound` | Inbound mail reaches the tenant's cell. | recipients deferred by a platform failure (`no_routes`, `cell_unavailable`) plus messages lost in transfer (`failed`) / all recipient decisions and messages (`starmail_edge_recipients_total`, `starmail_edge_messages_total`) | 99.9% |
| `provisioning` | A new tenant is provisioned. | failed provisioning attempts / finished attempts (`starmail_worker_jobs_total{kind="provision_tenant"}`) | 99% |

What does not count against the budget:

- A tenant's own choices and its users' mistakes: wrong passwords
  (`refused`), unknown domains, a cell refusing a recipient or a message
  (unknown user, spam, size, rate limits), and suspended tenants
  (`suspended`, `deferred`). They show in the panels, not in the SLIs.
- Requests refused with `429` by the rate limiter count as answered (not
  `5xx`).

### Recovery objectives

| Objective | Target | How it is held |
|---|---|---|
| RPO (data that may be lost) | at most one backup interval for tenants with scheduled backups (24 h by default; each tenant enables backups and picks the interval in its policy). The alerts fire at two intervals plus an hour | scheduled encrypted backups (`StarMailTenantBackupOverdue`, `StarMailTenantBackupMissing`) |
| RTO (time to restore one tenant) | 15 minutes from the restore request to the cell serving again | `StarMailRestoreSlow` on every restore past 15 minutes |
| Control-plane database | restored from its own backups (operator's database service); point-in-time recovery recommended | outside StarMail; see "Database loss" in `INCIDENT_RESPONSE.md` |
| Audit trail | at most one archive interval (5 minutes) of audit events exposed to a database superuser | write-once archive (`StarMailAuditArchiveLagging`) |

## Measured so far

Development stack: a single Docker host, small cells (a few mailboxes,
megabytes of mail), measured from the job records of the live end-to-end
runs (2026-12-22 to 2026-12-28). These are the baselines to compare
production against, not production figures.

| Operation | Runs | p50 | p95 | Max |
|---|---|---|---|---|
| Provisioning (request to tenant active) | 136 | 25.9 s | 29.0 s | 304.5 s (a worker restarted mid-job; recovered when its lease expired) |
| Restore (request to cell serving, online backup) | 29 | 17.9 s | 21.5 s | 23.8 s |
| Backup | 25 | 1.3 s | 8.4 s | 9.2 s |
| Cell credential rotation | 8 | 18.2 s | 28.1 s | 28.1 s |

Edge game day (`e2e_slo`, development stack with Prometheus and
Alertmanager): after a cell was stopped under client traffic,
`StarMailSLOFastBurn` paged for `mail-login` 202 seconds later, then for
`mail-inbound`, reached the control plane through Alertmanager, and resolved
after the cell came back. The delay is the scrape interval (30 s), the
5-minute window filling and the alert's 2 minutes.

Restore drills: `e2e_backup` (restore of a live cell, mail checked before
and after) and `e2e_rotation` (restore with a rotated master key, 14.1 s).
Restore time grows with the cell's data. Measure it on a production-sized
cell before relying on the 15-minute RTO, and repeat the drill quarterly
(see "Game days" in `INCIDENT_RESPONSE.md`).

## Alerting on the budget

Multi-window burn-rate alerts (Google SRE workbook, "Alerting on SLOs"),
generic over the `slo` label:

| Alert | Burn rate | Windows | Budget spent | Severity |
|---|---|---|---|---|
| `StarMailSLOFastBurn` | 14.4× | 1 h and 5 m | 2% in an hour | critical (page) |
| `StarMailSLOSlowBurn` | 6× | 6 h and 30 m | 5% in six hours | critical (page) |
| `StarMailSLOBudgetBurn` | 1× | 3 d and 6 h | 10% in three days | warning (ticket) |

The short window makes an alert stop soon after the problem does. The page
alerts need at least ten events in the hour, so one failure on an idle
platform does not page anyone. Recording rules:

- `slo:objective:ratio{slo}`
- `slo:sli_error:ratio_rate{5m,30m,1h,6h,3d,30d}{slo}`
- `slo:sli_events:rate1h{slo}`
- `slo:error_budget_remaining:ratio{slo}`: 1 is untouched, 0 is spent,
  negative is missed.

Alongside the SLOs, symptom alerts catch what the ratios cannot:

- `StarMailEdgeRoutesStale`: the edge stops following the control plane.
- `StarMailEdgePinMismatch`: something answers for a cell (security).
- `StarMailRestoreSlow`: the recovery objective.
- The platform and tenant alerts in `rules/starmail.yml`.

## Error budget policy

- **Budget left above 50%:** ship normally.
- **Below 50%:** changes that touch the affected path (edge, worker, cell
  image, API) need a rollback plan and go to a canary first. A new cell
  image always goes through a cell upgrade (canaries, soak, promotion;
  `control-plane/README.md`, "Cell upgrades"); below 50% the soak is at
  least a day.
- **Spent (0% or below):** only fixes and reliability work on that path
  until the 30-day window recovers. Every page that spent budget gets a
  postmortem (template in `INCIDENT_RESPONSE.md`).
- A tenant-visible miss (mail delayed past the senders' retry window,
  logins failing for more than 30 minutes) is announced to the affected
  tenants through the console banner and their `alert.*` webhooks, whatever
  the budget says.

## Reviewing

- Monthly: each SLO's budget, the pages it caused, and whether the
  objective still matches what tenants notice. Tighten an objective only
  after three months above it.
- When a new user-facing path ships (for example JMAP through the edge), it
  gets an SLI here before it is announced.
