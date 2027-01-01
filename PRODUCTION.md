# Running StarMail in production

This guide takes a server from an empty host to a running StarMail. It
covers the control plane, the tenant cells, the mail edge, the webmail and
console, and monitoring. `compose.control-plane.yml` on its own is the
development stack. Production adds `compose.production.yml` and an `.env`
file that passes `scripts/production-preflight.py`.

What StarMail already does for you:

- It refuses to start outside `STARMAIL_AUTH_MODE=dev` with any secret this
  public repository publishes:
  - the development master key;
  - any `change-me` token;
  - the `starmail:starmail` database credentials.
- It refuses development switches under OIDC:
  - `accept-all` domain verification;
  - private webhooks;
  - http SSO issuers;
  - insecure migrations;
  - the mock provisioner.
- Every image in the Compose files is pinned (`python scripts/check-pins.py`).

What stays your job is listed in [Before going live](#before-going-live).

## 1. Host

- A Linux host with Docker Engine and Docker Compose v2.24 or later.
- Ports 25 (SMTP) and 443 (your reverse proxy) open. Also open 993, 465
  and 995 if mail clients connect through the edge.
- A host that keeps client addresses on port 25: no userland proxy in front
  of the edge (control-plane/README.md, "Inbound mail").
- Reverse DNS (PTR) for the MX address, matching `STARMAIL_MAIL_HOSTNAME`.
- Storage for backups apart from the cells' storage, or S3.
- Run netguard on every host with cells (control-plane/README.md, "Tenant
  network guard").

## 2. Images

Build from a tag, not from a working copy, and pin what you run:

```sh
git checkout v<version>
docker compose -f compose.control-plane.yml build
docker compose -f compose.control-plane.yml --profile image-build build stalwart-oss-image
docker compose -f compose.control-plane.yml --profile webmail build webmail
```

- If you push the images to your registry, set `STARMAIL_CONTROL_PLANE_IMAGE`
  and `STARMAIL_WEBMAIL_IMAGE`.
- Pin the cell image by digest in `STARMAIL_CELL_IMAGE` (`name:tag@sha256:...`).
- Point `STARMAIL_SOURCE_URL` at the tag you built. That is the AGPL
  section 13 offer (LICENSE_BOUNDARY.md).

## 3. Secrets

Generate every secret on its own, and never reuse one. The development
values in the repository are public.

| Secret | How |
| --- | --- |
| `STARMAIL_MASTER_KEY` | `openssl rand -hex 32` |
| `STARMAIL_DB_PASSWORD` | `openssl rand -hex 24` (it goes into a URL) |
| `STARMAIL_METRICS_TOKEN`, `STARMAIL_ALERTMANAGER_TOKEN`, `STARMAIL_EDGE_TOKEN`, `STARMAIL_CELLCRYPT_TOKEN` | `openssl rand -hex 32` each |
| `STARMAIL_WEBMAIL_SESSION_SECRET` | `openssl rand -hex 32` |
| `GRAFANA_ADMIN_PASSWORD` | `openssl rand -base64 24` |
| Database backup passphrase | `openssl rand -hex 32` into a file |

- Keep the master key in a secret manager as well as in `.env`. Losing it
  loses every sealed secret and tenant backup key. Rotate it as described in
  control-plane/README.md, "Rotating the master key".
- Put file secrets under `/etc/starmail` (or `STARMAIL_SECRETS_DIR`), mode
  600. This covers:
  - the mail edge's TLS certificate and key;
  - the SMTP relay password;
  - the two token files Prometheus and Alertmanager read
    (`STARMAIL_METRICS_TOKEN_FILE`, `STARMAIL_ALERTMANAGER_TOKEN_FILE`).
  The production overlay mounts that directory read-only at `/etc/starmail`.
- After the first start, rotate the derivation root away from the master key
  (`POST /v1/platform/keys/root/rotate`; the API logs a warning until then).

## 4. Environment

```sh
cp .env.production.example .env
chmod 600 .env
# fill every value
python scripts/production-preflight.py .env
```

The preflight never prints a secret. Errors mean the deployment is not
ready. Read each warning and either fix it or accept it knowingly, for
example no per-tenant disk encryption.

## 5. Identity provider (OIDC)

Create two clients in your IdP:

1. The control plane's API audience (`STARMAIL_OIDC_AUDIENCE`). Platform
   operators' access tokens must carry it.
2. The console (`STARMAIL_CONSOLE_OIDC_*`): a confidential client. Its
   redirect URI is `<STARMAIL_CONSOLE_PUBLIC_URL>/api/starmail/oidc/callback`
   (bulwark/.env.example).

Then create the first platform administrator. This works once; later ones
are granted with `POST /v1/role-bindings`:

```sh
docker compose -f compose.control-plane.yml -f compose.production.yml \
  run --rm control-plane-api bootstrap-platform-admin '<your OIDC subject>'
```

The subject is the `sub` claim of your access token. The binding and an
audit event are written together.

## 6. DNS, TLS and the reverse proxy

- `STARMAIL_MAIL_HOSTNAME` (for example `mx.mail.example.com`): A/AAAA and
  PTR records, and the certificate in `STARMAIL_EDGE_TLS_CERT` and
  `STARMAIL_EDGE_TLS_KEY`.
- The API, console and webmail listen on loopback only. Put a TLS reverse
  proxy in front:
  - API (`127.0.0.1:8088`) as `STARMAIL_PUBLIC_API_URL`;
  - webmail and console (`127.0.0.1:3001`) as `STARMAIL_WEBMAIL_ORIGIN` and
    `STARMAIL_CONSOLE_PUBLIC_URL`;
  - cells as `STARMAIL_CELL_PUBLIC_URL`.
  Set `STARMAIL_TRUSTED_PROXIES` to the proxy's address so rate limits see
  real clients. `ha/api-gateway.conf` is an nginx example for the API.
- Never expose Prometheus (9090), Alertmanager (9093), Grafana (3000) or
  the worker's metrics port publicly.

## 7. Start

```sh
docker compose -f compose.control-plane.yml -f compose.production.yml \
  --env-file .env --profile encryption --profile webmail --profile observability up -d
```

Leave out `encryption` if `STARMAIL_CELL_ENCRYPTION=off`. For several API
replicas or cell hosts, add `compose.ha.yml` or run `compose.cell-host.yml`
on the other hosts (control-plane/README.md, "High availability" and "Cells
across hosts").

Check that it is up:

- `curl -fsS http://127.0.0.1:8088/health/ready`
- `curl -fsS https://<api>/privacy`: the operator, DPO and privacy notice.
- `curl -fsS https://<api>/source`: the source offer.
- In Prometheus, every target is `up` and no alert fires except expected ones.
- Create a test tenant, verify a domain and send mail both ways. Then
  delete the tenant.

## 8. Database backups

The control plane's database holds every tenant backup's key. Back it up
as carefully as the cells:

```sh
STARMAIL_DB_BACKUP_PASSPHRASE_FILE=/etc/starmail/secrets/db-backup-passphrase \
  scripts/backup-database.sh /srv/starmail-db-backups
```

- Run it at least daily (cron or a systemd timer). It encrypts before
  writing, keeps 30 days (`STARMAIL_DB_BACKUP_KEEP_DAYS`) and writes a
  SHA-256 next to each file.
- Copy the directory off the host.
- Test a restore every quarter. The steps are at the top of the script.
- Tenant data: set `STARMAIL_BACKUP_S3_BUCKET` for off-site tenant backups,
  and `STARMAIL_AUDIT_ARCHIVE_S3_BUCKET` (Object Lock) for the audit log
  (control-plane/README.md, "Backups, restores and legal holds" and "Audit
  archive").

## 9. Logs

The overlay rotates each container's log locally (50 MiB × 10). Ship the
logs to a store that keeps access records for at least 6 months (Marco
Civil da Internet, art. 15) and no longer than you need (LGPD.md). The
control plane logs JSON and never logs secrets.

## 10. Updates

- Control plane: build the new tag, then run `up -d`. Migrations run when
  the API starts. Take a database backup first.
- Cells: cell upgrades move tenants one by one to a new pinned image
  (control-plane/README.md, "Cell upgrades").
- Webmail: after syncing `bulwark/` with upstream, run
  `python scripts/rebrand-webmail.py` and the Bulwark checks.

## Before going live

- [ ] `python scripts/production-preflight.py .env`: 0 errors.
- [ ] The test suites pass on the tag you deploy:
  - `cargo test` (unit and integration, control-plane/README.md, "Tests");
  - the Bulwark vitest suite;
  - the live E2E scripts.
- [ ] `bash scripts/license-gate.sh`, `python scripts/check-pins.py` and
      `python scripts/check-runbooks.py` pass.
- [ ] First platform administrator bootstrapped; the derivation root rotated.
- [ ] Database backup scheduled, copied off-site, and a restore tested.
- [ ] Alert routing reaches a person (observability/README.md); the
      INCIDENT_RESPONSE.md runbooks read by whoever is on call.
- [ ] LGPD checklist done (LGPD.md, section 9): contracts, privacy notice,
      DPO, retention, and a legal review of the documents.
- [ ] An external penetration test, with its findings fixed or accepted
      (THREAT_MODEL.md).
