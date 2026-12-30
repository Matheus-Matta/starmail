//! Master-key rotation: the derivation root, re-sealing and its progress.
//!
//! Rotating `STARMAIL_MASTER_KEY`:
//!
//! 1. Set the new key as `STARMAIL_MASTER_KEY` and the old one first in
//!    `STARMAIL_MASTER_KEY_PREVIOUS`, then restart the API and the worker.
//!    Values sealed under either key open; new values use the new key.
//! 2. The worker re-seals every stored value under the new key
//!    ([`reseal_all`]): the derivation root, tenant secrets, backup data
//!    keys, queued mail-migration passwords and passwords in queued jobs.
//! 3. When [`status`] reports every value under the current key, remove the
//!    old key from `STARMAIL_MASTER_KEY_PREVIOUS`.
//!
//! Derived secrets come from the derivation root, not the master key
//! (see [`crate::crypto`]), so webhook secrets, SCIM tokens, the audit
//! signing key and cell metrics credentials survive the rotation.
//!
//! Rotating the derivation root (`POST /v1/platform/keys/root/rotate`):
//!
//! 1. A new random root becomes current; the old one is kept as previous.
//!    Every process picks the change up within [`ROOT_REFRESH`].
//! 2. New webhook secrets, SCIM tokens, cell metrics credentials and audit
//!    signatures use the new root. Webhook endpoints keep signing with the
//!    root their secret came from, and SCIM tokens issued under the old
//!    root keep working, until the tenant rotates or replaces them. The
//!    worker moves cells to new metrics credentials.
//! 3. `POST /v1/platform/keys/root/retire` drops the previous root once
//!    nothing depends on it (or with `force`). Audit exports it signed stay
//!    verifiable: every verifying key is kept in `audit_signing_keys`.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgPool;
use tracing::{error, info};
use uuid::Uuid;

use crate::crypto::{CryptoError, SealedBy, SecretBox};

const ROOT_PURPOSE: &str = "derivation_root";
const PREVIOUS_ROOT_PURPOSE: &str = "derivation_root_previous";

/// A place sealed values are stored. Every query yields text columns
/// `key` (a unique, ordered row key), `tenant_id`, `purpose` and `sealed`.
struct Source {
    name: &'static str,
    /// Rows after `$1` (row key) whose value does not start with `$2`
    /// (the current prefix), ordered by row key, at most `$3`.
    select: &'static str,
    /// Replaces the value of row `$1` with `$3` if it is still `$2`.
    update: &'static str,
}

const SOURCES: [Source; 5] = [
    Source {
        name: "platform_secrets",
        select: r#"
            SELECT purpose AS key, '00000000-0000-0000-0000-000000000000'::uuid AS tenant_id,
                   purpose, sealed
            FROM platform_secrets
            WHERE purpose > $1 AND left(sealed, length($2)) <> $2
            ORDER BY purpose LIMIT $3"#,
        update: "UPDATE platform_secrets SET sealed = $3, resealed_at = now()
                 WHERE purpose = $1 AND sealed = $2",
    },
    Source {
        name: "tenant_secrets",
        select: r#"
            SELECT tenant_id::text || '/' || purpose AS key, tenant_id, purpose, sealed
            FROM tenant_secrets
            WHERE tenant_id::text || '/' || purpose > $1 AND left(sealed, length($2)) <> $2
            ORDER BY 1 LIMIT $3"#,
        update: "UPDATE tenant_secrets SET sealed = $3
                 WHERE tenant_id::text || '/' || purpose = $1 AND sealed = $2",
    },
    Source {
        name: "backups",
        select: r#"
            SELECT id::text AS key, tenant_id, 'backup_key:' || id::text AS purpose,
                   sealed_key AS sealed
            FROM backups
            WHERE sealed_key IS NOT NULL AND id::text > $1
              AND left(sealed_key, length($2)) <> $2
            ORDER BY 1 LIMIT $3"#,
        update: "UPDATE backups SET sealed_key = $3 WHERE id::text = $1 AND sealed_key = $2",
    },
    Source {
        name: "mail_migrations",
        select: r#"
            SELECT id::text AS key, tenant_id, 'migration_source_password' AS purpose,
                   sealed_password AS sealed
            FROM mail_migrations
            WHERE sealed_password IS NOT NULL AND id::text > $1
              AND left(sealed_password, length($2)) <> $2
            ORDER BY 1 LIMIT $3"#,
        update: "UPDATE mail_migrations SET sealed_password = $3
                 WHERE id::text = $1 AND sealed_password = $2",
    },
    Source {
        name: "jobs",
        select: r#"
            SELECT id::text AS key, tenant_id, 'mailbox_password' AS purpose,
                   payload->>'sealedPassword' AS sealed
            FROM jobs
            WHERE payload ? 'sealedPassword' AND id::text > $1
              AND left(payload->>'sealedPassword', length($2)) <> $2
            ORDER BY 1 LIMIT $3"#,
        update:
            "UPDATE jobs SET payload = jsonb_set(payload, '{sealedPassword}', to_jsonb($3::text))
                 WHERE id::text = $1 AND payload->>'sealedPassword' = $2",
    },
];

/// Stored values grouped by the prefix that names their key (`v1.` for
/// values sealed before key ids existed).
const COUNT_BY_KEY: &str = r#"
    SELECT CASE WHEN left(sealed, 3) = 'v1.' THEN 'v1.'
                ELSE split_part(sealed, '.', 1) || '.' || split_part(sealed, '.', 2) || '.' END,
           count(*)
    FROM (
        SELECT sealed FROM platform_secrets
        UNION ALL SELECT sealed FROM tenant_secrets
        UNION ALL SELECT sealed_key FROM backups WHERE sealed_key IS NOT NULL
        UNION ALL SELECT sealed_password FROM mail_migrations WHERE sealed_password IS NOT NULL
        UNION ALL SELECT payload->>'sealedPassword' FROM jobs WHERE payload ? 'sealedPassword'
    ) AS sealed_values (sealed)
    GROUP BY 1"#;

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(
        "the stored derivation root cannot be opened: STARMAIL_MASTER_KEY is not the key it was \
         sealed with, and STARMAIL_MASTER_KEY_PREVIOUS does not list that key"
    )]
    RootUnreadable(#[source] CryptoError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("the host key file {0} cannot be read or made, or is not 64 hex characters")]
    HostKey(String),
}

/// Loads the derivation roots (creating the first on first start) into the
/// box that derives secrets from them. Refuses to start with a master key
/// that cannot open a root, instead of running with the wrong secrets.
pub async fn load_root(pool: &PgPool, secrets: SecretBox) -> Result<SecretBox, KeyError> {
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM platform_secrets WHERE purpose = $1)",
    )
    .bind(ROOT_PURPOSE)
    .fetch_one(pool)
    .await?;
    if !exists {
        // The first start keeps today's derived secrets: the root is the
        // key they were derived from.
        let sealed = secrets.seal(Uuid::nil(), ROOT_PURPOSE, &secrets.initial_root())?;
        sqlx::query(
            "INSERT INTO platform_secrets (purpose, sealed) VALUES ($1, $2)
             ON CONFLICT (purpose) DO NOTHING",
        )
        .bind(ROOT_PURPOSE)
        .bind(&sealed)
        .execute(pool)
        .await?;
    }
    let stored = read_roots(pool, &secrets).await?;
    // In place: every clone of the box follows.
    secrets.set_roots(&stored.current, stored.previous.as_ref());
    // Rows from before root rotation existed were derived from the only
    // root there was. With a rotation in progress the owner is unknown, so
    // they are left for the next start.
    if stored.previous.is_none() {
        let root_id = secrets.root_id();
        sqlx::query("UPDATE webhook_endpoints SET secret_root = $1 WHERE secret_root IS NULL")
            .bind(&root_id)
            .execute(pool)
            .await?;
        sqlx::query("UPDATE scim_tokens SET root_id = $1 WHERE root_id IS NULL")
            .bind(&root_id)
            .execute(pool)
            .await?;
    }
    register_signing_keys(pool, &secrets).await?;
    Ok(secrets)
}

struct StoredRoots {
    current: [u8; 32],
    previous: Option<[u8; 32]>,
    rotated_at: Option<DateTime<Utc>>,
}

/// Opens the stored roots.
async fn read_roots<'e, E>(executor: E, secrets: &SecretBox) -> Result<StoredRoots, KeyError>
where
    E: sqlx::PgExecutor<'e>,
{
    let rows = sqlx::query_as::<_, (String, String, DateTime<Utc>)>(
        "SELECT purpose, sealed, created_at FROM platform_secrets
         WHERE purpose IN ('derivation_root', 'derivation_root_previous')",
    )
    .fetch_all(executor)
    .await?;
    let open = |purpose: &str, sealed: &str| -> Result<[u8; 32], KeyError> {
        secrets
            .open(Uuid::nil(), purpose, sealed)
            .map_err(KeyError::RootUnreadable)?
            .try_into()
            .map_err(|_| KeyError::RootUnreadable(CryptoError::Open))
    };
    let mut current = None;
    let mut previous = None;
    let mut rotated_at = None;
    for (purpose, sealed, created_at) in rows {
        if purpose == ROOT_PURPOSE {
            current = Some(open(&purpose, &sealed)?);
            rotated_at = Some(created_at);
        } else {
            previous = Some(open(&purpose, &sealed)?);
        }
    }
    let current = current.ok_or(KeyError::RootUnreadable(CryptoError::Open))?;
    Ok(StoredRoots {
        current,
        previous,
        // Without a previous root, the current one's age says nothing.
        rotated_at: rotated_at.filter(|_| previous.is_some()),
    })
}

/// Records the audit-export verifying keys of the loaded roots, so exports
/// they signed stay verifiable after the roots are gone.
async fn register_signing_keys(pool: &PgPool, secrets: &SecretBox) -> Result<(), sqlx::Error> {
    for key in secrets.audit_verifying_keys() {
        sqlx::query(
            "INSERT INTO audit_signing_keys (kid, public_key) VALUES ($1, $2)
             ON CONFLICT (kid) DO NOTHING",
        )
        .bind(crate::audit_export::key_id(&key))
        .bind(key.as_bytes().as_slice())
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// How often running processes look for a root rotated by another one.
pub const ROOT_REFRESH: Duration = Duration::from_secs(30);
/// How long after a rotation the previous root may be retired: every
/// process has picked up the new root by then, so nothing is still being
/// issued under the old one.
pub const ROOT_SETTLE: Duration = Duration::from_secs(120);

/// Loads the stored roots into `secrets` when another process changed them.
pub async fn refresh_roots(pool: &PgPool, secrets: &SecretBox) -> Result<bool, KeyError> {
    let stored = read_roots(pool, secrets).await?;
    let current = crate::crypto::root_id(&stored.current);
    let previous = stored.previous.as_ref().map(crate::crypto::root_id);
    if current == secrets.root_id() && previous == secrets.previous_root_id() {
        return Ok(false);
    }
    secrets.set_roots(&stored.current, stored.previous.as_ref());
    register_signing_keys(pool, secrets).await?;
    info!(root_id = %current, previous_root_id = ?previous, "derivation roots reloaded");
    Ok(true)
}

/// Keeps `secrets` in step with the stored roots, forever.
pub async fn follow_roots(pool: PgPool, secrets: SecretBox) {
    let mut interval = tokio::time::interval(ROOT_REFRESH);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    loop {
        interval.tick().await;
        if let Err(error) = refresh_roots(&pool, &secrets).await {
            error!(%error, "reloading the derivation roots failed");
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RootRotationError {
    #[error("a root rotation is already in progress: retire the previous root first")]
    InProgress,
    #[error("no root rotation is in progress")]
    NotRotating,
    #[error("the root was rotated {elapsed} s ago; retire it after {settle} s")]
    Settling { elapsed: u64, settle: u64 },
    #[error("secrets issued under the previous root are still in use")]
    HasDependents(RootDependents),
    #[error(transparent)]
    Key(#[from] KeyError),
}

impl From<sqlx::Error> for RootRotationError {
    fn from(error: sqlx::Error) -> Self {
        Self::Key(KeyError::Database(error))
    }
}

impl From<CryptoError> for RootRotationError {
    fn from(error: CryptoError) -> Self {
        Self::Key(KeyError::Crypto(error))
    }
}

/// Makes a new random root current and keeps the current one as previous,
/// in `tx`. Call [`SecretBox::set_roots`] after the commit (or wait for
/// [`follow_roots`]). Returns the new root's id and the previous one's.
pub async fn rotate_root(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    secrets: &SecretBox,
) -> Result<([u8; 32], [u8; 32]), RootRotationError> {
    lock_roots(tx).await?;
    let stored = read_roots(&mut **tx, secrets).await?;
    if stored.previous.is_some() {
        return Err(RootRotationError::InProgress);
    }
    let mut root = [0_u8; 32];
    getrandom::fill(&mut root).map_err(|_| CryptoError::Random)?;
    sqlx::query("INSERT INTO platform_secrets (purpose, sealed) VALUES ($1, $2)")
        .bind(PREVIOUS_ROOT_PURPOSE)
        .bind(secrets.seal(Uuid::nil(), PREVIOUS_ROOT_PURPOSE, &stored.current)?)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "UPDATE platform_secrets SET sealed = $2, created_at = now(), resealed_at = NULL
         WHERE purpose = $1",
    )
    .bind(ROOT_PURPOSE)
    .bind(secrets.seal(Uuid::nil(), ROOT_PURPOSE, &root)?)
    .execute(&mut **tx)
    .await?;
    Ok((root, stored.current))
}

/// Drops the previous root, in `tx`: refused while it is settling, and
/// while secrets issued under it are in use unless `force`. Returns the
/// current root, the retired root's id and its dependents at retirement.
pub async fn retire_root(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    secrets: &SecretBox,
    force: bool,
) -> Result<([u8; 32], String, RootDependents), RootRotationError> {
    lock_roots(tx).await?;
    let stored = read_roots(&mut **tx, secrets).await?;
    let Some(previous) = stored.previous else {
        return Err(RootRotationError::NotRotating);
    };
    let elapsed = stored
        .rotated_at
        .map_or(0, |at| (Utc::now() - at).num_seconds().max(0) as u64);
    if elapsed < ROOT_SETTLE.as_secs() {
        return Err(RootRotationError::Settling {
            elapsed,
            settle: ROOT_SETTLE.as_secs(),
        });
    }
    let previous_id = crate::crypto::root_id(&previous);
    let dependents = dependents(&mut **tx, &previous_id).await?;
    if !force && (dependents.webhook_endpoints > 0 || dependents.scim_tokens > 0) {
        return Err(RootRotationError::HasDependents(dependents));
    }
    sqlx::query("DELETE FROM platform_secrets WHERE purpose = $1")
        .bind(PREVIOUS_ROOT_PURPOSE)
        .execute(&mut **tx)
        .await?;
    Ok((stored.current, previous_id, dependents))
}

/// Serializes rotations and retirements across processes.
async fn lock_roots(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT purpose FROM platform_secrets WHERE purpose = $1 FOR UPDATE")
        .bind(ROOT_PURPOSE)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantDependents {
    pub tenant_id: Uuid,
    pub webhook_endpoints: i64,
    pub scim_tokens: i64,
}

/// What still uses a root: webhook endpoints whose secret came from it and
/// live SCIM tokens issued under it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RootDependents {
    pub webhook_endpoints: i64,
    pub scim_tokens: i64,
    /// Per tenant, the first 100 by id.
    pub tenants: Vec<TenantDependents>,
}

async fn dependents<'e, E>(executor: E, root_id: &str) -> Result<RootDependents, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    let rows = sqlx::query_as::<_, (Uuid, i64, i64)>(
        r#"
        SELECT uses.tenant_id, sum(webhooks)::bigint, sum(tokens)::bigint FROM (
            SELECT tenant_id, 1 AS webhooks, 0 AS tokens
            FROM webhook_endpoints WHERE secret_root = $1
            UNION ALL
            SELECT tenant_id, 0, 1 FROM scim_tokens
            WHERE root_id = $1 AND revoked_at IS NULL AND expires_at > now()
        ) AS uses
        JOIN tenants ON tenants.id = uses.tenant_id
        -- A deleted tenant's endpoints and tokens can no longer be used.
        WHERE tenants.status <> 'deleted'
        GROUP BY uses.tenant_id ORDER BY uses.tenant_id
        "#,
    )
    .bind(root_id)
    .fetch_all(executor)
    .await?;
    let mut dependents = RootDependents::default();
    for (index, (tenant_id, webhook_endpoints, scim_tokens)) in rows.into_iter().enumerate() {
        dependents.webhook_endpoints += webhook_endpoints;
        dependents.scim_tokens += scim_tokens;
        if index < 100 {
            dependents.tenants.push(TenantDependents {
                tenant_id,
                webhook_endpoints,
                scim_tokens,
            });
        }
    }
    Ok(dependents)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RootStatus {
    pub current_root_id: String,
    pub previous_root_id: Option<String>,
    /// When the current root became current, during a rotation.
    pub rotated_at: Option<DateTime<Utc>>,
    /// What still uses the previous root.
    pub dependents: Option<RootDependents>,
    /// The previous root can be retired without `force`.
    pub previous_root_retirable: bool,
}

/// The stored roots and what depends on the previous one.
pub async fn root_status(pool: &PgPool, secrets: &SecretBox) -> Result<RootStatus, KeyError> {
    let stored = read_roots(pool, secrets).await?;
    let previous_root_id = stored.previous.as_ref().map(crate::crypto::root_id);
    let dependents = match &previous_root_id {
        Some(id) => Some(dependents(pool, id).await?),
        None => None,
    };
    let settled = stored
        .rotated_at
        .is_some_and(|at| (Utc::now() - at).num_seconds() >= ROOT_SETTLE.as_secs() as i64);
    Ok(RootStatus {
        current_root_id: crate::crypto::root_id(&stored.current),
        previous_root_retirable: settled
            && dependents
                .as_ref()
                .is_some_and(|d| d.webhook_endpoints == 0 && d.scim_tokens == 0),
        previous_root_id,
        rotated_at: stored.rotated_at,
        dependents,
    })
}

/// The stored root ids and, during a rotation, when it began: read from the
/// database, so it is right even before this process reloads its roots.
/// Before any root is stored (start-up stores one), this process's own.
pub async fn root_ids(
    pool: &PgPool,
    secrets: &SecretBox,
) -> Result<(String, Option<String>, Option<DateTime<Utc>>), KeyError> {
    let stored: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM platform_secrets WHERE purpose = $1)")
            .bind(ROOT_PURPOSE)
            .fetch_one(pool)
            .await?;
    if !stored {
        return Ok((secrets.root_id(), secrets.previous_root_id(), None));
    }
    let stored = read_roots(pool, secrets).await?;
    Ok((
        crate::crypto::root_id(&stored.current),
        stored.previous.as_ref().map(crate::crypto::root_id),
        stored.rotated_at,
    ))
}

/// A host-scoped worker's own key (`STARMAIL_HOST_KEY_FILE`): 32 random
/// bytes in hex, made (mode 0600) when the file is missing. It stands in
/// for the derivation root on that host, which only derives its cells'
/// metrics credentials there.
pub fn load_host_key(path: &std::path::Path) -> Result<[u8; 32], KeyError> {
    use std::io::Write;
    let invalid = || KeyError::HostKey(path.display().to_string());
    if !path.exists() {
        let mut key = [0_u8; 32];
        getrandom::fill(&mut key).map_err(|_| CryptoError::Random)?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(path)
            .and_then(|mut file| file.write_all(hex::encode(key).as_bytes()))
            .map_err(|_| invalid())?;
        tracing::info!(path = %path.display(), "host key generated");
    }
    let text = std::fs::read_to_string(path).map_err(|_| invalid())?;
    hex::decode(text.trim())
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(invalid)
}

/// At most this many ids of each kind are named per tenant in a notice.
pub const NOTICE_IDS: usize = 100;

/// One tenant's secrets issued under a root: webhook endpoints whose secret
/// came from it and live SCIM tokens issued under it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TenantSecretsUnder {
    pub tenant_id: Uuid,
    pub webhook_endpoints: Vec<Uuid>,
    pub scim_tokens: Vec<Uuid>,
}

/// Every live tenant with secrets issued under `root_id`, by tenant id.
pub async fn secrets_under<'e, E>(
    executor: E,
    root_id: &str,
) -> Result<Vec<TenantSecretsUnder>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    let rows = sqlx::query_as::<_, (Uuid, Vec<Uuid>, Vec<Uuid>)>(
        r#"
        SELECT uses.tenant_id,
               COALESCE(array_agg(uses.id ORDER BY uses.id)
                        FILTER (WHERE uses.kind = 'webhook'), '{}'),
               COALESCE(array_agg(uses.id ORDER BY uses.id)
                        FILTER (WHERE uses.kind = 'scim'), '{}')
        FROM (
            SELECT tenant_id, id, 'webhook' AS kind
            FROM webhook_endpoints WHERE secret_root = $1
            UNION ALL
            SELECT tenant_id, id, 'scim' FROM scim_tokens
            WHERE root_id = $1 AND revoked_at IS NULL AND expires_at > now()
        ) AS uses
        JOIN tenants ON tenants.id = uses.tenant_id
        WHERE tenants.status <> 'deleted'
        GROUP BY uses.tenant_id ORDER BY uses.tenant_id
        "#,
    )
    .bind(root_id)
    .fetch_all(executor)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(tenant_id, webhook_endpoints, scim_tokens)| TenantSecretsUnder {
                tenant_id,
                webhook_endpoints,
                scim_tokens,
            },
        )
        .collect())
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ResealReport {
    pub resealed: u64,
    /// Values no configured key opens; they are left as they are.
    pub unreadable: u64,
}

/// Re-seals every stored value that is not under the current key.
pub async fn reseal_all(pool: &PgPool, secrets: &SecretBox) -> Result<ResealReport, KeyError> {
    const BATCH: i64 = 100;
    let prefix = secrets.current_prefix();
    let mut report = ResealReport::default();
    for source in &SOURCES {
        let mut after = String::new();
        loop {
            let rows = sqlx::query_as::<_, (String, Uuid, String, String)>(source.select)
                .bind(&after)
                .bind(&prefix)
                .bind(BATCH)
                .fetch_all(pool)
                .await?;
            let Some(last) = rows.last() else { break };
            after = last.0.clone();
            let full = rows.len() as i64 == BATCH;
            for (key, tenant_id, purpose, sealed) in rows {
                match secrets.reseal(tenant_id, &purpose, &sealed) {
                    Ok(Some(resealed)) => {
                        // A value changed meanwhile (a job finished, a
                        // secret rotated) is left alone: it is either gone
                        // or already sealed under the current key.
                        let updated = sqlx::query(source.update)
                            .bind(&key)
                            .bind(&sealed)
                            .bind(&resealed)
                            .execute(pool)
                            .await?
                            .rows_affected();
                        report.resealed += updated;
                    }
                    Ok(None) => {}
                    Err(cause) => {
                        report.unreadable += 1;
                        error!(source = source.name, row = %key, error = %cause,
                            "sealed value cannot be opened with any configured master key");
                    }
                }
            }
            if !full {
                break;
            }
        }
    }
    if report.resealed > 0 {
        info!(
            resealed = report.resealed,
            key_id = secrets.key_id(),
            "sealed values re-sealed under the current master key"
        );
    }
    Ok(report)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyCount {
    pub key_id: String,
    pub count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyStatus {
    pub current_key_id: String,
    pub previous_key_ids: Vec<String>,
    pub total: i64,
    pub current: i64,
    /// Values under each previous key that still has some.
    pub previous: Vec<KeyCount>,
    /// Values sealed before key ids existed.
    pub legacy: i64,
    /// Values under a key that is not configured.
    pub unknown: i64,
    /// Every value is under the current key: the previous keys can go.
    pub previous_keys_retirable: bool,
}

/// How many stored values each key sealed.
pub async fn status(pool: &PgPool, secrets: &SecretBox) -> Result<KeyStatus, sqlx::Error> {
    // Grouped by prefix in the database; the prefix alone says the key.
    let groups = sqlx::query_as::<_, (String, i64)>(COUNT_BY_KEY)
        .fetch_all(pool)
        .await?;
    let mut status = KeyStatus {
        current_key_id: secrets.key_id().to_owned(),
        previous_key_ids: secrets.previous_key_ids(),
        total: 0,
        current: 0,
        previous: Vec::new(),
        legacy: 0,
        unknown: 0,
        previous_keys_retirable: false,
    };
    for (prefix, count) in groups {
        status.total += count;
        match secrets.sealed_by(&prefix) {
            SealedBy::Current => status.current += count,
            SealedBy::Previous(key_id) => status.previous.push(KeyCount { key_id, count }),
            SealedBy::Legacy => status.legacy += count,
            SealedBy::Unknown => status.unknown += count,
        }
    }
    status.previous.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    status.previous_keys_retirable = status.current == status.total;
    Ok(status)
}
