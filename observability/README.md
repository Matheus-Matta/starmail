# StarMail observability

Prometheus, Alertmanager, Grafana and an OpenTelemetry Collector for the
StarMail control plane and its tenant cells. The control plane side
(metrics endpoints, alert receiver, tenant alerts) is described in
`control-plane/README.md`, "Metrics and alert routing".

## Run

```sh
docker compose -f compose.control-plane.yml --profile observability up -d
```

- Prometheus: http://127.0.0.1:9090
- Alertmanager: http://127.0.0.1:9093
- Grafana: http://127.0.0.1:3000 (`admin`, password `GRAFANA_ADMIN_PASSWORD`,
  `starmail-dev-admin` by default). The "StarMail overview" dashboard is the
  home dashboard.

Add `--profile otel` for the OpenTelemetry Collector, which scrapes the same
endpoints and exports OTLP (the development pipeline only logs a summary).

## What is scraped

| Job | Target | What |
| --- | --- | --- |
| `starmail-control-plane` | API `/metrics` | requests by route template, job and webhook queues, alerts, per-tenant capacity, cell readiness, backups, legal holds |
| `starmail-worker` | worker `:9187/metrics` | job executions and durations by kind |
| `starmail-edge` | mail edge `:9188/metrics` | inbound recipients and messages, client logins and route refreshes: the mail SLIs |
| `starmail-cells` | worker `:9187/metrics/cells/{tenant}` | each cell's own Stalwart OSS metrics, labelled `tenant` and `tenant_id`, found through the worker's service discovery |

Cells are never reachable from Prometheus: the worker fetches their metrics
over the tenant networks with a per-cell credential that never leaves it.

## Service level objectives

`prometheus/rules/starmail-slo.yml` records an error ratio per objective
(`api-availability`, `api-latency`, `mail-login`, `mail-inbound`,
`provisioning`) over 5 minutes to 30 days, the remaining 30-day error
budget, and alerts on the burn rate: `StarMailSLOFastBurn` and
`StarMailSLOSlowBurn` page, `StarMailSLOBudgetBurn` opens a ticket. It also
holds `StarMailEdgeRoutesStale`, `StarMailEdgePinMismatch` and
`StarMailRestoreSlow`. Objectives, measurements and the budget policy are in
`../SLO.md`, and every alert's runbook is in `../INCIDENT_RESPONSE.md`. Tests:

```sh
docker run --rm -v "$PWD/observability/prometheus:/p" --entrypoint promtool \
  prom/prometheus:v3.5.0 test rules /p/tests/starmail-rules.test.yml /p/tests/starmail-slo.test.yml
```

## Alerts

`prometheus/rules/starmail.yml` has 22 rules, each with a `severity`
(critical, warning, info) and an `audience`:

- `platform`: the control plane, worker or database are down, the job queue
  lags or stalls, the audit archive lags, jobs run out of attempts or run for more than an hour, the
  webhook backlog, the API error rate and latency, cell metrics unavailable,
  cell memory close to its limit, a tenant that failed to provision, usage
  not collected.
- `tenant`, also shown to the tenant (console, audit log, webhooks on
  `alert.*`): the tenant's cell is not ready, storage above the soft limit or
  at the quota, the mailbox quota reached, backups overdue or never
  completed, many failed sign-ins.

`alertmanager/alertmanager.yml` routes them:

| Alert | Receivers |
| --- | --- |
| any | `starmail-control-plane` (stored, audited, tenant alerts reach the tenant) |
| `severity="critical"` | `platform-oncall` too, whatever the audience |
| other `audience="tenant"` | nobody else (`tenant-only`) |
| other platform alerts | `platform-team` |

The platform receivers have no integration in this development
configuration: add PagerDuty, Opsgenie, email or chat. Three inhibition
rules drop an alert that a more serious one already explains (storage soft
limit under a reached quota, cell scrapes while the worker is down, queue
lag while it is stalled).

## Check

```sh
cd observability
# check config and check-config also open the token files, mounted as Compose does.
docker run --rm -v "$PWD/prometheus/prometheus.yml:/etc/prometheus/prometheus.yml:ro" \
  -v "$PWD/prometheus/rules:/etc/prometheus/rules:ro" -v "$PWD/prometheus/targets:/etc/prometheus/targets:ro" \
  -v "$PWD/dev-secrets/metrics-token:/etc/prometheus/metrics-token:ro" \
  --entrypoint promtool prom/prometheus:v3.5.0 check config /etc/prometheus/prometheus.yml
docker run --rm -v "$PWD/prometheus:/p" --entrypoint promtool prom/prometheus:v3.5.0 test rules /p/tests/starmail-rules.test.yml
docker run --rm -v "$PWD/alertmanager/alertmanager.yml:/etc/alertmanager/alertmanager.yml:ro" \
  -v "$PWD/dev-secrets/alertmanager-token:/etc/alertmanager/alertmanager-token:ro" \
  --entrypoint amtool prom/alertmanager:v0.28.1 check-config /etc/alertmanager/alertmanager.yml
docker run --rm -v "$PWD/alertmanager:/a" --entrypoint amtool prom/alertmanager:v0.28.1 \
  config routes test --config.file=/a/alertmanager.yml severity=critical audience=tenant
docker run --rm -e STARMAIL_METRICS_TOKEN=x -v "$PWD/otel-collector:/c" \
  otel/opentelemetry-collector-contrib:0.130.0 validate --config=/c/config.yaml
```

The rule tests cover every tenant-facing rule and the main platform ones,
including the rendered summaries and descriptions.

The Grafana dashboard is generated: edit `grafana/build_dashboard.py` and
run `python grafana/build_dashboard.py`.

## Production

- Replace the development tokens (`STARMAIL_METRICS_TOKEN`,
  `STARMAIL_ALERTMANAGER_TOKEN`) with random ones (`openssl rand -hex 32`).
  Prometheus and Alertmanager read them through `credentials_file`: write
  each to a file outside the repository and set
  `STARMAIL_METRICS_TOKEN_FILE` and `STARMAIL_ALERTMANAGER_TOKEN_FILE`.
  The files in `dev-secrets/` hold the public development values. The
  control plane refuses those values outside `STARMAIL_AUTH_MODE=dev`.
- Keep the worker's metrics port on the internal network only.
- Run two Alertmanager replicas: the control plane stores each alert
  occurrence once, so both may notify it.
- `StarMailCellMemoryHigh` assumes cells limited to 1 GiB
  (`STARMAIL_DOCKER_MEMORY_BYTES`); change its threshold with the limit.
- Per-tenant series grow with the number of tenants (about a dozen each on
  the control plane, plus the cells' own metrics).
