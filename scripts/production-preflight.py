#!/usr/bin/env python3
"""Checks a StarMail production environment file before a deployment.

    python scripts/production-preflight.py .env

Reads KEY=VALUE lines (the file `docker compose` reads) and reports every
setting that is missing, still a published development value, or unsafe.
It never prints a secret's value. It exits 1 when there is an error (the
deployment is not ready) and 0 when there are only warnings.

See PRODUCTION.md for what each check means.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import urlparse

PUBLISHED_MASTER_KEY = "6b1f0c4e9d2a7b3f5e8c1a4d7f0b2e5c8a1d4f7b0e3c6a9d2f5b8e1c4a7d0f3b"
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
URL_SAFE = re.compile(r"^[A-Za-z0-9._~-]+$")
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
# Values .env.production.example uses as placeholders.
PLACEHOLDERS = re.compile(r"(^|[./@])example\.(com|org|net)\b|REPLACE", re.IGNORECASE)


def parse_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :]
        key, sep, value = line.partition("=")
        if not sep:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def published(value: str) -> bool:
    lowered = value.strip().lower()
    return lowered == PUBLISHED_MASTER_KEY or "change-me" in lowered


class Report:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def error(self, message: str) -> None:
        self.errors.append(message)

    def warn(self, message: str) -> None:
        self.warnings.append(message)


def https_url(value: str) -> bool:
    parsed = urlparse(value)
    return parsed.scheme == "https" and bool(parsed.hostname)


def check(env: dict[str, str], base: Path) -> Report:
    r = Report()
    get = lambda key: env.get(key, "").strip()  # noqa: E731

    # Authentication.
    if get("STARMAIL_AUTH_MODE") != "oidc":
        r.error("STARMAIL_AUTH_MODE must be oidc (dev uses static, published tokens)")
    if not https_url(get("STARMAIL_OIDC_ISSUER")):
        r.error("STARMAIL_OIDC_ISSUER must be an https:// URL")
    if not get("STARMAIL_OIDC_AUDIENCE"):
        r.error("STARMAIL_OIDC_AUDIENCE is missing")
    if get("STARMAIL_DEV_ACTOR_TOKENS"):
        r.error("STARMAIL_DEV_ACTOR_TOKENS is development only: remove it")

    # Secrets.
    master = get("STARMAIL_MASTER_KEY")
    if not HEX64.match(master):
        r.error("STARMAIL_MASTER_KEY must be 64 hex characters (openssl rand -hex 32)")
    elif published(master):
        r.error("STARMAIL_MASTER_KEY is the published development key")
    for key in filter(None, (k.strip() for k in get("STARMAIL_MASTER_KEY_PREVIOUS").split(","))):
        if published(key):
            r.error("STARMAIL_MASTER_KEY_PREVIOUS holds the published development key")

    db_password = get("STARMAIL_DB_PASSWORD")
    if not db_password or db_password == "starmail":
        r.error("STARMAIL_DB_PASSWORD is missing or the development value")
    elif len(db_password) < 24 or not URL_SAFE.match(db_password):
        r.error("STARMAIL_DB_PASSWORD needs 24+ URL-safe characters (openssl rand -hex 24)")

    tokens = {
        "STARMAIL_METRICS_TOKEN": True,
        "STARMAIL_ALERTMANAGER_TOKEN": True,
        "STARMAIL_EDGE_TOKEN": True,
        "STARMAIL_CELLCRYPT_TOKEN": get("STARMAIL_CELL_ENCRYPTION") == "luks",
    }
    seen: dict[str, str] = {}
    for name, required in tokens.items():
        value = get(name)
        if not value:
            if required:
                r.error(f"{name} is missing (openssl rand -hex 32)")
            continue
        if published(value):
            r.error(f"{name} is a published development token")
        elif len(value) < 32:
            r.error(f"{name} must have at least 32 characters")
        if value in seen:
            r.error(f"{name} repeats {seen[value]}: give each its own token")
        seen.setdefault(value, name)

    for file_key, token_key in (
        ("STARMAIL_METRICS_TOKEN_FILE", "STARMAIL_METRICS_TOKEN"),
        ("STARMAIL_ALERTMANAGER_TOKEN_FILE", "STARMAIL_ALERTMANAGER_TOKEN"),
    ):
        path_value = get(file_key)
        if not path_value:
            r.warn(f"{file_key} unset: Prometheus/Alertmanager would use the development token file")
            continue
        path = Path(path_value)
        if not path.is_absolute():
            path = base / path
        if "dev-secrets" in path.as_posix():
            r.error(f"{file_key} points at the development token file")
        elif not path.is_file():
            r.warn(f"{file_key} does not exist here ({path}); check it on the server")
        elif path.read_text(encoding="utf-8").strip() != get(token_key):
            r.error(f"{file_key} does not hold the same value as {token_key}")

    if not get("GRAFANA_ADMIN_PASSWORD") or get("GRAFANA_ADMIN_PASSWORD") == "starmail-dev-admin":
        r.warn("GRAFANA_ADMIN_PASSWORD unset or development value (observability profile)")

    # Development switches.
    if get("STARMAIL_DOMAIN_VERIFICATION") == "accept-all":
        r.error("STARMAIL_DOMAIN_VERIFICATION=accept-all is development only")
    for name in (
        "STARMAIL_WEBHOOK_ALLOW_PRIVATE",
        "STARMAIL_SSO_ALLOW_HTTP_ISSUER",
        "STARMAIL_MIGRATION_ALLOW_INSECURE",
        "STARMAIL_OIDC_ALLOW_HTTP",
    ):
        if get(name).lower() in ("true", "1", "yes", "on"):
            r.error(f"{name} is development only")
    if get("STARMAIL_DOCKER_PUBLISH_ADMIN").lower() != "false":
        r.warn("STARMAIL_DOCKER_PUBLISH_ADMIN should be false in production")
    if "debug" in get("RUST_LOG") or not get("RUST_LOG"):
        r.warn("RUST_LOG unset or debug: use starmail_control_plane=info,tower_http=info")

    # Public addresses.
    hostname = get("STARMAIL_MAIL_HOSTNAME")
    if not hostname or hostname.endswith((".test", ".example", ".local", ".localhost")):
        r.error("STARMAIL_MAIL_HOSTNAME must be the real MX host name")
    for name in ("STARMAIL_CELL_PUBLIC_URL", "STARMAIL_PUBLIC_API_URL", "STARMAIL_WEBMAIL_ORIGIN"):
        value = get(name)
        if not value:
            r.warn(f"{name} is unset")
        elif not value.startswith("https://"):
            r.error(f"{name} must use https://")
    if not get("STARMAIL_EDGE_TLS_CERT") or not get("STARMAIL_EDGE_TLS_KEY"):
        r.warn("STARMAIL_EDGE_TLS_CERT/KEY unset: the mail edge offers no STARTTLS")
    if not get("STARMAIL_TRUSTED_PROXIES"):
        r.warn("STARMAIL_TRUSTED_PROXIES unset: rate limits see the proxy's address, not the client's")

    # Cells.
    image = get("STARMAIL_CELL_IMAGE")
    if not DIGEST.search(image):
        r.warn("STARMAIL_CELL_IMAGE is not pinned by digest (name:tag@sha256:<64 hex>)")
    if get("STARMAIL_CELL_ENCRYPTION") != "luks":
        r.warn("STARMAIL_CELL_ENCRYPTION is not luks: tenant data is not encrypted at rest per tenant")

    # Backups and audit.
    if not get("STARMAIL_BACKUP_S3_BUCKET"):
        r.warn("STARMAIL_BACKUP_S3_BUCKET unset: backups stay on a local volume")
    elif get("STARMAIL_BACKUP_S3_ENDPOINT") and not https_url(get("STARMAIL_BACKUP_S3_ENDPOINT")):
        r.error("STARMAIL_BACKUP_S3_ENDPOINT must use https://")
    if not get("STARMAIL_AUDIT_ARCHIVE_S3_BUCKET"):
        r.warn("STARMAIL_AUDIT_ARCHIVE_S3_BUCKET unset: the audit log is not archived with Object Lock")

    # Notices.
    if not get("STARMAIL_NOTIFY_SMTP_URL") or not get("STARMAIL_NOTIFY_FROM"):
        r.warn("STARMAIL_NOTIFY_SMTP_URL/FROM unset: security notices wait in the outbox")

    # LGPD (LGPD.md).
    if not get("STARMAIL_PRIVACY_CONTROLLER"):
        r.error("STARMAIL_PRIVACY_CONTROLLER (operator's legal name) is missing (LGPD art. 9)")
    if "@" not in get("STARMAIL_DPO_EMAIL"):
        r.error("STARMAIL_DPO_EMAIL is missing (LGPD art. 41)")
    if not https_url(get("STARMAIL_PRIVACY_POLICY_URL")):
        r.error("STARMAIL_PRIVACY_POLICY_URL must be the https:// privacy notice (LGPD art. 9)")
    if not get("STARMAIL_AUDIT_RETENTION_DAYS"):
        r.warn("STARMAIL_AUDIT_RETENTION_DAYS unset: audit events are kept indefinitely")

    # AGPL section 13.
    if not https_url(get("STARMAIL_SOURCE_URL")):
        r.error("STARMAIL_SOURCE_URL must be the https:// URL of the source you run")

    # Webmail (profile webmail).
    secret = get("STARMAIL_WEBMAIL_SESSION_SECRET")
    if secret and len(secret) < 32:
        r.error("STARMAIL_WEBMAIL_SESSION_SECRET must have at least 32 characters")
    if not secret:
        r.warn("STARMAIL_WEBMAIL_SESSION_SECRET unset (needed for the webmail profile)")
    if get("NO_THIRD_PARTY_TRAFFIC").lower() == "false":
        r.warn("NO_THIRD_PARTY_TRAFFIC=false: the webmail talks to third parties (LGPD.md, section 5)")

    # Placeholders left from .env.production.example.
    for name, value in sorted(env.items()):
        if value and PLACEHOLDERS.search(value):
            r.error(f"{name} still holds the example value from .env.production.example")

    return r


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[0])
        print("usage: python scripts/production-preflight.py <env-file>")
        return 2
    path = Path(argv[1])
    if not path.is_file():
        print(f"error: {path} not found")
        return 2
    report = check(parse_env(path), path.resolve().parent)
    for message in report.errors:
        print(f"[error] {message}")
    for message in report.warnings:
        print(f"[warn]  {message}")
    print(f"{len(report.errors)} error(s), {len(report.warnings)} warning(s)")
    return 1 if report.errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
