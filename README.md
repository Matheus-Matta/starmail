# StarMail workspace

This workspace contains two independently versioned upstream projects used as
the base of StarMail:

- `bulwark/`: Bulwark Webmail (AGPL-3.0-only), branch
  `starmail/enterprise`.
- `stalwart/`: Stalwart server, branch `starmail/oss-enterprise`. The working
  tree has been processed by the upstream `resources/scripts/ossify.py` tool
  and the default `enterprise` Cargo feature is disabled.
- `control-plane/`: original StarMail tenant orchestration API (Rust/Axum and
  PostgreSQL).
- `observability/`: Prometheus, Alertmanager, Grafana and OpenTelemetry
  Collector configuration, alert rules and dashboard for the control plane
  and the tenant cells.

The upstream `main` branch remains available in both repositories. `origin`
currently points to the public upstream repository; add our private/public
fork as a separate remote when it exists.

## Local prerequisites

- Git 2.55+
- Docker Desktop 29+ with Compose
- Node.js 24 and npm 11
- Rust stable 1.100+ with Cargo
- Python 3.12+

Run the environment check from PowerShell:

```powershell
.\scripts\check-env.ps1
```

## Licence gate

Run before every upstream refresh and in CI
(`.github/workflows/starmail-ci.yml`):

```powershell
bash .\scripts\license-gate.sh
```

It fails if an SEL-only Stalwart source appears, if `ossify.py --dry-run`
would still remove code, or if `enterprise` is a default feature or is
requested by any build file.

## Control plane development

```powershell
docker compose -f .\compose.control-plane.yml up -d postgres
Copy-Item .\control-plane\.env.example .\control-plane\.env
Set-Location .\control-plane
cargo run
```

The API is available at <http://localhost:8088>; see
`control-plane/openapi.yaml` for the contract.

Metrics, alerts and dashboards: `docker compose -f .\compose.control-plane.yml
--profile observability up -d` (see [observability/README.md](observability/README.md)).

## Bulwark development

Dependencies are installed from `package-lock.json`, and `.env.local` uses the
built-in mock JMAP server:

```powershell
Set-Location .\bulwark
npm run dev
```

Open <http://localhost:3000> and use any username/password. Before merging a
change, run:

```powershell
$env:NODE_OPTIONS='--max-old-space-size=8192'
npm run typecheck
Remove-Item Env:NODE_OPTIONS
npm run lint
npx vitest run
```

The larger heap is needed by TypeScript on this checkout. Do not keep it set
for the Vitest run because one health-check test derives its thresholds from
the Node heap limit.

## Stalwart development

The local branch is an OSS-only baseline. Do not enable the Cargo feature
`enterprise` and do not restore code removed by `ossify.py`.

Fast validation using SQLite:

```powershell
Set-Location .\stalwart
cargo check -p stalwart --no-default-features --features sqlite
```

The first build downloads and compiles a large Rust dependency graph. Docker
remains the preferred runtime for integration tests and reproducible Linux
artifacts.

## Licence

StarMail is free software under the GNU Affero General Public License,
version 3 only ([LICENSE](LICENSE), SPDX `AGPL-3.0-only`). It builds on
other people's AGPL work: the Stalwart mail server (in `stalwart/`, with its
`LicenseRef-SEL` code removed) and the Bulwark webmail (modified in
`bulwark/`). Their copyright and
licence notices stay with their code, and
[control-plane/THIRD_PARTY_NOTICES.md](control-plane/THIRD_PARTY_NOTICES.md)
lists the control plane's dependencies. Anyone who offers a modified StarMail
over a network must offer its source to its users (AGPL section 13; see
`STARMAIL_SOURCE_URL` in [LICENSE_BOUNDARY.md](LICENSE_BOUNDARY.md)).

The screens say StarMail: the webmail is "StarMail Webmail", with StarMail
logos (`bulwark/public/branding/StarMail_*`). `scripts/rebrand-webmail.py`
rewrites the translations, and is run again after every upstream sync of
`bulwark/` (CI runs it with `--check`). Strings that name a real Bulwark or
Stalwart product (Bulwark's licence, mobile and desktop apps, push relay,
telemetry, version requirements, administration screens) keep their names.
Bulwark's credit stays in Settings > About and in `bulwark/NOTICE`.

To run the webmail and console next to the control plane, start
`docker compose -f compose.control-plane.yml --profile webmail up` with
`STARMAIL_WEBMAIL_SESSION_SECRET` set to at least 32 random characters. It
listens on `127.0.0.1:3001` (Grafana has 3000). The image sends nothing to third parties by
default (`NO_THIRD_PARTY_TRAFFIC=true`; see [LGPD.md](LGPD.md), section 5).

## Documents

- [Running StarMail in production](PRODUCTION.md), with
  [.env.production.example](.env.production.example), `compose.production.yml`
  and `scripts/production-preflight.py`
- [Implementation plan](IMPLEMENTATION_PLAN.md)
- [License and clean-room boundary](LICENSE_BOUNDARY.md)
- [StarMail e a LGPD](LGPD.md) (personal data, in Portuguese) and its
  templates in [docs/lgpd/](docs/lgpd/)
- [Baseline validation](BASELINE.md)
- [Implementation status](IMPLEMENTATION_STATUS.md)

