#!/usr/bin/env bash
# Encrypted backup of the control plane's Postgres (PRODUCTION.md, "Database
# backups").
#
#   STARMAIL_DB_BACKUP_PASSPHRASE_FILE=/etc/starmail/secrets/db-backup-passphrase \
#     scripts/backup-database.sh /srv/starmail-db-backups
#
# The database holds every tenant backup's key, the sealed secrets and the
# audit log: without it, tenant backups cannot be restored. Secrets in it are
# sealed with STARMAIL_MASTER_KEY, but names, addresses and audit events are
# personal data (LGPD), so the dump is encrypted before it touches the disk:
# pg_dump (custom format) | openssl AES-256-CBC with PBKDF2, keyed by the
# passphrase file. Keep the passphrase and the master key apart from the
# backups, and copy the backup directory off the host.
#
# Each run writes starmail-db-<UTC time>.dump.enc and its .sha256, and
# removes backups older than STARMAIL_DB_BACKUP_KEEP_DAYS (default 30).
# Run it from the repository root, where compose.control-plane.yml is.
#
# Restore (into an empty database, API and workers stopped):
#   openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
#     -pass file:"$STARMAIL_DB_BACKUP_PASSPHRASE_FILE" -in <file>.dump.enc |
#   docker compose -f compose.control-plane.yml exec -T postgres \
#     pg_restore -U starmail -d starmail --clean --if-exists --no-owner
set -euo pipefail

out_dir="${1:?usage: scripts/backup-database.sh <backup-directory>}"
passphrase_file="${STARMAIL_DB_BACKUP_PASSPHRASE_FILE:?set STARMAIL_DB_BACKUP_PASSPHRASE_FILE}"
keep_days="${STARMAIL_DB_BACKUP_KEEP_DAYS:-30}"
compose=(docker compose -f compose.control-plane.yml)
if [[ -f compose.production.yml ]]; then
  compose+=(-f compose.production.yml)
fi

if [[ ! -r "$passphrase_file" ]]; then
  echo "cannot read the passphrase file" >&2
  exit 1
fi
if [[ $(wc -c <"$passphrase_file") -lt 32 ]]; then
  echo "the passphrase file must hold at least 32 characters (openssl rand -hex 32)" >&2
  exit 1
fi
if ! [[ "$keep_days" =~ ^[0-9]+$ ]] || [[ "$keep_days" -lt 1 ]]; then
  echo "STARMAIL_DB_BACKUP_KEEP_DAYS must be a positive number of days" >&2
  exit 1
fi

umask 077
mkdir -p "$out_dir"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
target="$out_dir/starmail-db-$stamp.dump.enc"
partial="$target.partial"
trap 'rm -f "$partial"' EXIT

"${compose[@]}" exec -T postgres pg_dump -U starmail -d starmail --format=custom |
  openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt \
    -pass file:"$passphrase_file" -out "$partial"

if [[ ! -s "$partial" ]]; then
  echo "the dump is empty: nothing written" >&2
  exit 1
fi
mv "$partial" "$target"
(cd "$out_dir" && sha256sum "$(basename "$target")" >"$(basename "$target").sha256")

find "$out_dir" -maxdepth 1 -type f \
  \( -name 'starmail-db-*.dump.enc' -o -name 'starmail-db-*.dump.enc.sha256' \) \
  -mtime +"$keep_days" -delete

echo "written $(basename "$target") ($(wc -c <"$target") bytes)"
