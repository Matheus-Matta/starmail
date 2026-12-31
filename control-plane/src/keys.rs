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
//!
//! Tenant data keys and host sealing keys (see [`crate::crypto`]):
//!
//! * [`ensure_tenant_key`] loads a tenant's data key into a box, creating
//!   it on first use (with the master key) or opening the host's grant.
//! * [`issue_host_key`] gives a host a new random sealing key, kept sealed
//!   under the master key; its worker is started with it instead of the
//!   master key. [`revoke_host_key`] takes it away.
//! * [`sync_grants`] (the fleet's maintenance) wraps each tenant's data key
//!   for every host with a sealing key that may see the tenant, and drops
//!   the grants of hosts that no longer may.
//! * [`reseal_all`] also moves tenant values still under the master key to
//!   their tenant's data key. A master-key rotation then re-seals only the
//!   data keys, the host keys and the platform's own secrets.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tracing::{error, info};
use uuid::Uuid;

use crate::crypto::{
    CryptoError, GRANT_PURPOSE, SealedBy, SecretBox, TENANT_KEY_PURPOSE, TenantKeyMaterial,
};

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
    /// Tenant values, which belong under their tenant's current data key
    /// (`starmail_tenant_value_prefix`; `$2` is then a prefix nothing has);
    /// the others belong under the current master key.
    tenant_keyed: bool,
}

const SOURCES: [Source; 9] = [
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
        tenant_keyed: false,
    },
    Source {
        name: "tenant_keys",
        select: r#"
            SELECT tenant_id::text AS key, tenant_id, 'tenant_key' AS purpose, sealed
            FROM tenant_keys
            WHERE tenant_id::text > $1 AND left(sealed, length($2)) <> $2
            ORDER BY 1 LIMIT $3"#,
        update: "UPDATE tenant_keys SET sealed = $3 WHERE tenant_id::text = $1 AND sealed = $2",
        tenant_keyed: false,
    },
    Source {
        name: "tenant_keys_previous",
        select: r#"
            SELECT tenant_id::text AS key, tenant_id, 'tenant_key' AS purpose,
                   previous_sealed AS sealed
            FROM tenant_keys
            WHERE previous_sealed IS NOT NULL AND tenant_id::text > $1
              AND left(previous_sealed, length($2)) <> $2
            ORDER BY 1 LIMIT $3"#,
        update: "UPDATE tenant_keys SET previous_sealed = $3
                 WHERE tenant_id::text = $1 AND previous_sealed = $2",
        tenant_keyed: false,
    },
    Source {
        name: "cell_host_sealing_keys",
        select: r#"
            SELECT host AS key, '00000000-0000-0000-0000-000000000000'::uuid AS tenant_id,
                   'cell_host_sealing_key:' || host AS purpose, sealed
            FROM cell_host_sealing_keys
            WHERE host > $1 AND left(sealed, length($2)) <> $2
            ORDER BY 1 LIMIT $3"#,
        update: "UPDATE cell_host_sealing_keys SET sealed = $3 WHERE host = $1 AND sealed = $2",
        tenant_keyed: false,
    },
    Source {
        name: "tenant_secrets",
        select: r#"
            SELECT tenant_id::text || '/' || purpose AS key, tenant_id, purpose, sealed
            FROM tenant_secrets
            WHERE tenant_id::text || '/' || purpose > $1
              AND NOT starts_with(sealed, COALESCE(starmail_tenant_value_prefix(tenant_id), $2))
            ORDER BY 1 LIMIT $3"#,
        update: "UPDATE tenant_secrets SET sealed = $3
                 WHERE tenant_id::text || '/' || purpose = $1 AND sealed = $2",
        tenant_keyed: true,
    },
    Source {
        name: "cell_volume_keys",
        select: r#"
            SELECT tenant_id::text || '/' || host AS key, tenant_id,
                   'cell_volume_key:' || host AS purpose, sealed
            FROM cell_volume_keys
            WHERE tenant_id::text || '/' || host > $1
              AND NOT starts_with(sealed, COALESCE(starmail_tenant_value_prefix(tenant_id), $2))
            ORDER BY 1 LIMIT $3"#,
        update: "UPDATE cell_volume_keys SET sealed = $3
                 WHERE tenant_id::text || '/' || host = $1 AND sealed = $2",
        tenant_keyed: true,
    },
    Source {
        name: "backups",
        select: r#"
            SELECT id::text AS key, tenant_id, 'backup_key:' || id::text AS purpose,
                   sealed_key AS sealed
            FROM backups
            WHERE sealed_key IS NOT NULL AND id::text > $1
              AND NOT starts_with(sealed_key, COALESCE(starmail_tenant_value_prefix(tenant_id), $2))
            ORDER BY 1 LIMIT $3"#,
        update: "UPDATE backups SET sealed_key = $3 WHERE id::text = $1 AND sealed_key = $2",
        tenant_keyed: true,
    },
    Source {
        name: "mail_migrations",
        select: r#"
            SELECT id::text AS key, tenant_id, 'migration_source_password' AS purpose,
                   sealed_password AS sealed
            FROM mail_migrations
            WHERE sealed_password IS NOT NULL AND id::text > $1
              AND NOT starts_with(sealed_password,
                                  COALESCE(starmail_tenant_value_prefix(tenant_id), $2))
            ORDER BY 1 LIMIT $3"#,
        update: "UPDATE mail_migrations SET sealed_password = $3
                 WHERE id::text = $1 AND sealed_password = $2",
        tenant_keyed: true,
    },
    Source {
        name: "jobs",
        select: r#"
            SELECT id::text AS key, tenant_id, 'mailbox_password' AS purpose,
                   payload->>'sealedPassword' AS sealed
            FROM jobs
            WHERE payload ? 'sealedPassword' AND id::text > $1
              AND NOT starts_with(payload->>'sealedPassword',
                                  COALESCE(starmail_tenant_value_prefix(tenant_id), $2))
            ORDER BY 1 LIMIT $3"#,
        update:
            "UPDATE jobs SET payload = jsonb_set(payload, '{sealedPassword}', to_jsonb($3::text))
                 WHERE id::text = $1 AND payload->>'sealedPassword' = $2",
        tenant_keyed: true,
    },
];

/// Stored values grouped by the prefix that names their key (`v1.` for
/// values sealed before key ids existed, `t1.` and `t2.` for values under
/// their tenant's data key).
const COUNT_BY_KEY: &str = r#"
    SELECT CASE WHEN left(sealed, 3) IN ('v1.', 't1.', 't2.') THEN left(sealed, 3)
                ELSE split_part(sealed, '.', 1) || '.' || split_part(sealed, '.', 2) || '.' END,
           count(*)
    FROM (
        SELECT sealed FROM platform_secrets
        UNION ALL SELECT sealed FROM tenant_keys
        UNION ALL SELECT previous_sealed FROM tenant_keys WHERE previous_sealed IS NOT NULL
        UNION ALL SELECT sealed FROM cell_host_sealing_keys
        UNION ALL SELECT sealed FROM tenant_secrets
        UNION ALL SELECT sealed FROM cell_volume_keys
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
    #[error("the data key of tenant {0} cannot be opened")]
    TenantKeyUnreadable(Uuid, #[source] CryptoError),
    #[error("the sealing key of host {0} cannot be opened")]
    HostSealingKeyUnreadable(String, #[source] CryptoError),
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
///
/// When `retire_by` passes, the fleet's worker retires the previous root
/// with force ([`root_retire_by`]).
pub async fn rotate_root(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    secrets: &SecretBox,
    retire_by: DateTime<Utc>,
    reason: RotationReason,
) -> Result<([u8; 32], [u8; 32]), RootRotationError> {
    lock_roots(tx).await?;
    let stored = read_roots(&mut **tx, secrets).await?;
    if stored.previous.is_some() {
        return Err(RootRotationError::InProgress);
    }
    let mut root = [0_u8; 32];
    getrandom::fill(&mut root).map_err(|_| CryptoError::Random)?;
    sqlx::query(
        "INSERT INTO platform_secrets (purpose, sealed, retire_by, rotation_reason)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(PREVIOUS_ROOT_PURPOSE)
    .bind(secrets.seal(Uuid::nil(), PREVIOUS_ROOT_PURPOSE, &stored.current)?)
    .bind(retire_by)
    .bind(reason.as_str())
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
    /// When the fleet's worker retires the previous root, with force.
    pub retire_by: Option<DateTime<Utc>>,
    /// Why the root was rotated, during a rotation.
    pub reason: Option<RotationReason>,
}

/// Why a derivation root was rotated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RotationReason {
    /// Scheduled hygiene: tenants have weeks to rotate.
    #[default]
    Routine,
    /// The root may have leaked: a short deadline, and urgent notices.
    Compromise,
}

impl RotationReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Routine => "routine",
            Self::Compromise => "compromise",
        }
    }

    /// Rows written before reasons were recorded count as routine.
    fn parse(value: Option<&str>) -> Self {
        match value {
            Some("compromise") => Self::Compromise,
            _ => Self::Routine,
        }
    }
}

/// Why the previous root was rotated, during a rotation.
pub async fn root_rotation_reason<'e, E>(executor: E) -> Result<Option<RotationReason>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    Ok(sqlx::query_scalar::<_, Option<String>>(
        "SELECT rotation_reason FROM platform_secrets WHERE purpose = $1",
    )
    .bind(PREVIOUS_ROOT_PURPOSE)
    .fetch_optional(executor)
    .await?
    .map(|reason| RotationReason::parse(reason.as_deref())))
}

/// When the previous root is due to be retired, during a rotation. Needs no
/// key: it is read beside the sealed root, not from it.
pub async fn root_retire_by<'e, E>(executor: E) -> Result<Option<DateTime<Utc>>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    Ok(sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
        "SELECT retire_by FROM platform_secrets WHERE purpose = $1",
    )
    .bind(PREVIOUS_ROOT_PURPOSE)
    .fetch_optional(executor)
    .await?
    .flatten())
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
        retire_by: root_retire_by(pool).await?,
        reason: root_rotation_reason(pool).await?,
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

/// Re-seals every stored value that is not where it belongs: tenant values
/// under their tenant's data key, every other value under the current
/// master key.
pub async fn reseal_all(pool: &PgPool, secrets: &SecretBox) -> Result<ResealReport, KeyError> {
    const BATCH: i64 = 100;
    let master_prefix = secrets.current_prefix();
    let mut report = ResealReport::default();
    // A host's box re-seals nothing: it holds no master key.
    if !secrets.holds_master_key() {
        return Ok(report);
    }
    for source in &SOURCES {
        let prefix = if source.tenant_keyed {
            // Matches no value: rows of a tenant without a data key yet are
            // all selected, and the key is made for them.
            "\u{1}".to_owned()
        } else {
            master_prefix.clone()
        };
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
                if source.tenant_keyed {
                    match ensure_tenant_key(pool, secrets, tenant_id).await {
                        Ok(true) => {}
                        // Its tenant is gone: so is the row, soon.
                        Ok(false) => continue,
                        Err(cause) => {
                            report.unreadable += 1;
                            error!(source = source.name, row = %key, error = %cause,
                                "the tenant's data key cannot be loaded");
                            continue;
                        }
                    }
                }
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
            "sealed values re-sealed under the current master key or their tenant's data key"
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
    /// Tenant values under their tenant's data key (counted as current:
    /// a master-key rotation re-seals only the data keys).
    pub tenant_keyed: i64,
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
        tenant_keyed: 0,
        previous_keys_retirable: false,
    };
    for (prefix, count) in groups {
        status.total += count;
        match secrets.sealed_by(&prefix) {
            SealedBy::Current => status.current += count,
            SealedBy::Previous(key_id) => status.previous.push(KeyCount { key_id, count }),
            SealedBy::Legacy => status.legacy += count,
            SealedBy::Unknown => status.unknown += count,
            SealedBy::TenantKey => {
                status.current += count;
                status.tenant_keyed += count;
            }
        }
    }
    status.previous.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    status.previous_keys_retirable = status.current == status.total;
    Ok(status)
}

/// Loads `tenant_id`'s data keys into `secrets` (and its clones): the
/// current one and, during a rotation, the previous one. With the master
/// key, the first key is created on first use; a host's box opens the
/// host's grant instead. Each call checks the stored generations, so a
/// rotation made by another process is picked up at the next job or
/// request. `false`: no key to load, because the tenant does not exist
/// (master key) or the host has no grant for it.
pub async fn ensure_tenant_key(
    pool: &PgPool,
    secrets: &SecretBox,
    tenant_id: Uuid,
) -> Result<bool, KeyError> {
    if tenant_id.is_nil() {
        return Ok(true);
    }
    let open = |purpose: &str, sealed: &str| -> Result<[u8; 32], KeyError> {
        secrets
            .open(tenant_id, purpose, sealed)
            .map_err(|cause| KeyError::TenantKeyUnreadable(tenant_id, cause))?
            .try_into()
            .map_err(|_| KeyError::TenantKeyUnreadable(tenant_id, CryptoError::Open))
    };
    let (purpose, select) = match secrets.grant_host() {
        Some(_) => (
            GRANT_PURPOSE,
            "SELECT tenant_generation, wrapped, previous_generation, previous_wrapped
             FROM tenant_key_grants WHERE tenant_id = $1 AND host = $2",
        ),
        None => (
            TENANT_KEY_PURPOSE,
            "SELECT generation, sealed, previous_generation, previous_sealed
             FROM tenant_keys WHERE tenant_id = $1 AND $2::text IS NULL",
        ),
    };
    let read = || {
        sqlx::query_as::<_, (i32, String, Option<i32>, Option<String>)>(select)
            .bind(tenant_id)
            .bind(secrets.grant_host())
            .fetch_optional(pool)
    };
    let mut stored = read().await?;
    if stored.is_none() {
        if secrets.grant_host().is_some() {
            return Ok(false);
        }
        let mut material = [0_u8; 32];
        getrandom::fill(&mut material).map_err(|_| CryptoError::Random)?;
        let new = secrets.seal(tenant_id, TENANT_KEY_PURPOSE, &material)?;
        // Whoever inserts first wins; everyone then reads the winner.
        let inserted = sqlx::query(
            "INSERT INTO tenant_keys (tenant_id, sealed) VALUES ($1, $2)
             ON CONFLICT (tenant_id) DO NOTHING",
        )
        .bind(tenant_id)
        .bind(&new)
        .execute(pool)
        .await;
        match inserted {
            Ok(_) => {}
            Err(sqlx::Error::Database(cause)) if cause.is_foreign_key_violation() => {
                return Ok(false);
            }
            Err(cause) => return Err(cause.into()),
        }
        stored = read().await?;
    }
    let Some((generation, sealed, previous_generation, previous_sealed)) = stored else {
        return Ok(false);
    };
    if secrets.tenant_key_generations(tenant_id) == Some((generation, previous_generation)) {
        return Ok(true);
    }
    let previous = match (previous_generation, previous_sealed) {
        (Some(number), Some(sealed)) => Some((number, open(purpose, &sealed)?)),
        _ => None,
    };
    secrets.insert_tenant_keys(
        tenant_id,
        TenantKeyMaterial {
            current: (generation, open(purpose, &sealed)?),
            previous,
        },
    );
    Ok(true)
}

/// Keep a previous data key this long after its rotation, however soon
/// its values are re-sealed: a process that loaded it before the rotation
/// may still be sealing with it.
pub const ROTATION_GRACE: Duration = Duration::from_secs(3600);

/// Why a tenant's data key is rotated.
pub mod rotation_reason {
    /// Its cell left a host that had been granted the key.
    pub const LEFT_HOST: &str = "left_host";
    /// A host it was granted to had its sealing key revoked.
    pub const HOST_KEY_REVOKED: &str = "host_key_revoked";
    /// A platform administrator asked for it.
    pub const REQUESTED: &str = "requested";
}

/// Starts the rotations that are due: each tenant gets a new current data
/// key, the old one kept as previous. A tenant whose previous rotation is
/// still finishing waits for it. Returns the tenants rotated.
pub async fn rotate_due(
    pool: &PgPool,
    secrets: &SecretBox,
    actor: &str,
) -> Result<Vec<Uuid>, KeyError> {
    if !secrets.holds_master_key() {
        return Ok(Vec::new());
    }
    let due: Vec<Uuid> = sqlx::query_scalar(
        "SELECT tenant_id FROM tenant_keys
         WHERE rotation_requested_at IS NOT NULL AND previous_sealed IS NULL
         ORDER BY rotation_requested_at LIMIT 50",
    )
    .fetch_all(pool)
    .await?;
    let mut rotated = Vec::new();
    for tenant_id in due {
        let mut tx = pool.begin().await?;
        let row: Option<(i32, Option<String>)> = sqlx::query_as(
            "SELECT generation, rotation_reason FROM tenant_keys
             WHERE tenant_id = $1 AND rotation_requested_at IS NOT NULL
               AND previous_sealed IS NULL
             FOR UPDATE",
        )
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((generation, reason)) = row else {
            continue;
        };
        let mut material = [0_u8; 32];
        getrandom::fill(&mut material).map_err(|_| CryptoError::Random)?;
        let new = secrets.seal(tenant_id, TENANT_KEY_PURPOSE, &material)?;
        sqlx::query(
            "UPDATE tenant_keys
             SET previous_generation = generation, previous_sealed = sealed,
                 generation = generation + 1, sealed = $2, rotated_at = now(),
                 rotation_requested_at = NULL
             WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .bind(&new)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO audit_events
                (id, tenant_id, actor_id, action, resource_type, resource_id, metadata)
             VALUES ($1, $2, $3, 'tenant.data_key_rotated', 'tenant', $2::text, $4)",
        )
        .bind(Uuid::now_v7())
        .bind(tenant_id)
        .bind(actor)
        .bind(serde_json::json!({
            "generation": generation + 1,
            "previousGeneration": generation,
            "reason": reason,
        }))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        info!(%tenant_id, generation = generation + 1, reason = ?reason, "tenant data key rotated");
        rotated.push(tenant_id);
    }
    Ok(rotated)
}

/// Drops previous data keys that nothing is sealed under any more, once
/// [`ROTATION_GRACE`] has passed. Returns how many.
pub async fn retire_previous_keys(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        r#"
        UPDATE tenant_keys k SET previous_generation = NULL, previous_sealed = NULL
        WHERE previous_sealed IS NOT NULL
          AND rotated_at < now() - make_interval(secs => $1)
          AND NOT EXISTS (
              SELECT 1 FROM starmail_tenant_sealed_values(k.tenant_id) AS v (sealed)
              WHERE starts_with(v.sealed, 't1.')
                 OR starts_with(v.sealed, 't2.' || k.previous_generation || '.'))
        "#,
    )
    .bind(ROTATION_GRACE.as_secs_f64())
    .execute(pool)
    .await?
    .rows_affected())
}

/// Asks for `tenant_id`'s data key to be rotated. `false`: it has none yet.
pub async fn request_rotation<'e, E>(
    executor: E,
    tenant_id: Uuid,
    reason: &str,
) -> Result<bool, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    Ok(sqlx::query(
        "UPDATE tenant_keys
         SET rotation_requested_at = COALESCE(rotation_requested_at, now()),
             rotation_reason = CASE WHEN rotation_requested_at IS NULL THEN $2
                                    ELSE rotation_reason END
         WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .bind(reason)
    .execute(executor)
    .await?
    .rows_affected()
        > 0)
}

/// The purpose a host's sealing key is sealed for, under the master key.
fn host_key_purpose(host: &str) -> String {
    format!("cell_host_sealing_key:{host}")
}

/// A host's newly issued sealing key, shown once.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedHostKey {
    pub host: String,
    pub generation: i32,
    pub key_id: String,
    /// 64 hex characters: the host's `STARMAIL_HOST_SEALING_KEY`.
    pub key: String,
}

/// Gives `host` a new random sealing key (replacing any earlier one) and
/// drops its grants, which [`sync_grants`] then makes under the new key.
pub async fn issue_host_key(
    tx: &mut sqlx::PgConnection,
    secrets: &SecretBox,
    host: &str,
) -> Result<IssuedHostKey, KeyError> {
    let key = loop {
        let mut key = [0_u8; 32];
        getrandom::fill(&mut key).map_err(|_| CryptoError::Random)?;
        // SecretBox refuses a key of one repeated byte.
        if let Ok(host_box) = SecretBox::from_hex(&hex::encode(key)) {
            break (key, host_box.key_id().to_owned());
        }
    };
    let (key, key_id) = key;
    let sealed = secrets.seal(Uuid::nil(), &host_key_purpose(host), &key)?;
    let generation: i32 = sqlx::query_scalar(
        r#"
        INSERT INTO cell_host_sealing_keys (host, generation, key_id, sealed)
        VALUES ($1, 1, $2, $3)
        ON CONFLICT (host) DO UPDATE
            SET generation = cell_host_sealing_keys.generation + 1,
                key_id = EXCLUDED.key_id, sealed = EXCLUDED.sealed, issued_at = now()
        RETURNING generation
        "#,
    )
    .bind(host)
    .bind(&key_id)
    .bind(&sealed)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM tenant_key_grants WHERE host = $1")
        .bind(host)
        .execute(&mut *tx)
        .await?;
    Ok(IssuedHostKey {
        host: host.to_owned(),
        generation,
        key_id,
        key: hex::encode(key),
    })
}

/// Takes `host`'s sealing key and grants away. `false`: it had none.
///
/// The host is presumed compromised: every tenant it was granted gets a new
/// data key, which it will never be granted under this key.
pub async fn revoke_host_key(tx: &mut sqlx::PgConnection, host: &str) -> Result<bool, KeyError> {
    sqlx::query(
        "UPDATE tenant_keys
         SET rotation_requested_at = COALESCE(rotation_requested_at, now()),
             rotation_reason = CASE WHEN rotation_requested_at IS NULL THEN $2
                                    ELSE rotation_reason END
         WHERE tenant_id IN (SELECT tenant_id FROM tenant_key_grants WHERE host = $1)",
    )
    .bind(host)
    .bind(rotation_reason::HOST_KEY_REVOKED)
    .execute(&mut *tx)
    .await?;
    let removed = sqlx::query("DELETE FROM cell_host_sealing_keys WHERE host = $1")
        .bind(host)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    sqlx::query("DELETE FROM tenant_key_grants WHERE host = $1")
        .bind(host)
        .execute(&mut *tx)
        .await?;
    Ok(removed > 0)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GrantReport {
    pub granted: u64,
    pub dropped: u64,
    /// Tenants whose data key must rotate: a host lost them.
    pub rotations_requested: u64,
}

/// Wraps each live tenant's data keys (current and, during a rotation,
/// previous) for every host with a sealing key that may see the tenant
/// (`starmail_tenants_of_host`: its cell is there, is leaving it, or has
/// work queued for it), and drops every other grant, deleted tenants'
/// included. A host that loses a live tenant also gets its data key
/// rotated, so that whatever is sealed afterwards is out of its reach.
/// Needs the master key: a host's box does nothing.
pub async fn sync_grants(pool: &PgPool, secrets: &SecretBox) -> Result<GrantReport, KeyError> {
    const BATCH: i64 = 500;
    let mut report = GrantReport::default();
    if !secrets.holds_master_key() {
        return Ok(report);
    }
    // Replaced host keys and deleted tenants: dropped, nothing to rotate.
    report.dropped = sqlx::query(
        r#"
        DELETE FROM tenant_key_grants g
        WHERE NOT EXISTS (SELECT 1 FROM cell_host_sealing_keys k
                          WHERE k.host = g.host AND k.generation = g.generation)
           OR EXISTS (SELECT 1 FROM tenants t WHERE t.id = g.tenant_id AND t.status = 'deleted')
        "#,
    )
    .execute(pool)
    .await?
    .rows_affected();
    // A host that may no longer see a tenant: dropped, and the tenant's key
    // rotated.
    let lost: Vec<Uuid> = sqlx::query_scalar(
        r#"
        DELETE FROM tenant_key_grants g
        WHERE g.tenant_id NOT IN (SELECT starmail_tenants_of_host(g.host))
        RETURNING g.tenant_id
        "#,
    )
    .fetch_all(pool)
    .await?;
    report.dropped += lost.len() as u64;
    for tenant_id in lost {
        if request_rotation(pool, tenant_id, rotation_reason::LEFT_HOST).await? {
            report.rotations_requested += 1;
        }
    }
    let missing = sqlx::query_as::<_, (String, i32, String, Uuid)>(
        r#"
        SELECT k.host, k.generation, k.sealed, t.tenant_id
        FROM cell_host_sealing_keys k
        CROSS JOIN LATERAL starmail_tenants_of_host(k.host) AS t (tenant_id)
        JOIN tenants ON tenants.id = t.tenant_id AND tenants.status <> 'deleted'
        LEFT JOIN tenant_keys tk ON tk.tenant_id = t.tenant_id
        WHERE NOT EXISTS (SELECT 1 FROM tenant_key_grants g
                          WHERE g.host = k.host AND g.tenant_id = t.tenant_id
                            AND g.generation = k.generation
                            AND g.tenant_generation = tk.generation
                            AND g.previous_generation IS NOT DISTINCT FROM tk.previous_generation)
        ORDER BY k.host, t.tenant_id
        LIMIT $1
        "#,
    )
    .bind(BATCH)
    .fetch_all(pool)
    .await?;
    let mut host_boxes: std::collections::HashMap<String, SecretBox> =
        std::collections::HashMap::new();
    for (host, generation, sealed, tenant_id) in missing {
        let host_box = match host_boxes.get(&host) {
            Some(host_box) => host_box.clone(),
            None => {
                let unreadable = |cause| KeyError::HostSealingKeyUnreadable(host.clone(), cause);
                let key = secrets
                    .open(Uuid::nil(), &host_key_purpose(&host), &sealed)
                    .map_err(unreadable)?;
                let host_box = SecretBox::from_hex(&hex::encode(key)).map_err(unreadable)?;
                host_boxes.insert(host.clone(), host_box.clone());
                host_box
            }
        };
        if !ensure_tenant_key(pool, secrets, tenant_id).await? {
            continue;
        }
        let Some(material) = secrets.tenant_key_material(tenant_id) else {
            continue;
        };
        let wrapped = host_box.seal(tenant_id, GRANT_PURPOSE, &material.current.1)?;
        let previous = match material.previous {
            Some((number, key)) => Some((number, host_box.seal(tenant_id, GRANT_PURPOSE, &key)?)),
            None => None,
        };
        report.granted += sqlx::query(
            r#"
            INSERT INTO tenant_key_grants (tenant_id, host, generation, wrapped,
                                           tenant_generation, previous_generation,
                                           previous_wrapped)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (tenant_id, host) DO UPDATE
                SET generation = EXCLUDED.generation, wrapped = EXCLUDED.wrapped,
                    tenant_generation = EXCLUDED.tenant_generation,
                    previous_generation = EXCLUDED.previous_generation,
                    previous_wrapped = EXCLUDED.previous_wrapped,
                    created_at = now()
            "#,
        )
        .bind(tenant_id)
        .bind(&host)
        .bind(generation)
        .bind(&wrapped)
        .bind(material.current.0)
        .bind(previous.as_ref().map(|(number, _)| *number))
        .bind(previous.map(|(_, wrapped)| wrapped))
        .execute(pool)
        .await?
        .rows_affected();
    }
    if report != GrantReport::default() {
        info!(
            granted = report.granted,
            dropped = report.dropped,
            rotations_requested = report.rotations_requested,
            "tenant data key grants updated"
        );
    }
    Ok(report)
}
