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

use serde::Serialize;
use sqlx::PgPool;
use tracing::{error, info};
use uuid::Uuid;

use crate::crypto::{CryptoError, SealedBy, SecretBox};

const ROOT_PURPOSE: &str = "derivation_root";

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
}

/// Loads the derivation root (creating it on first start) and returns the
/// box that derives secrets from it. Refuses to start with a master key
/// that cannot open the root, instead of running with the wrong secrets.
pub async fn load_root(pool: &PgPool, secrets: SecretBox) -> Result<SecretBox, KeyError> {
    let stored =
        sqlx::query_scalar::<_, String>("SELECT sealed FROM platform_secrets WHERE purpose = $1")
            .bind(ROOT_PURPOSE)
            .fetch_optional(pool)
            .await?;
    let sealed = match stored {
        Some(sealed) => sealed,
        None => {
            // The first start keeps today's derived secrets: the root is the
            // key they were derived from.
            let sealed = secrets.seal(Uuid::nil(), ROOT_PURPOSE, &secrets.initial_root())?;
            sqlx::query_scalar::<_, String>(
                "INSERT INTO platform_secrets (purpose, sealed) VALUES ($1, $2)
                 ON CONFLICT (purpose) DO UPDATE SET purpose = EXCLUDED.purpose
                 RETURNING sealed",
            )
            .bind(ROOT_PURPOSE)
            .bind(&sealed)
            .fetch_one(pool)
            .await?
        }
    };
    let root: [u8; 32] = secrets
        .open(Uuid::nil(), ROOT_PURPOSE, &sealed)
        .map_err(KeyError::RootUnreadable)?
        .try_into()
        .map_err(|_| KeyError::RootUnreadable(CryptoError::Open))?;
    Ok(secrets.with_root(&root))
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
