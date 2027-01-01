//! Personal data: how long the control plane keeps it, and who answers for
//! it (LGPD, Lei 13.709/2018; see LGPD.md).
//!
//! StarMail processes its tenants' mail as their processor ("operador") and
//! its own administrators' and security contacts' data as controller
//! ("controlador"). This module holds what the control plane does about
//! that:
//!
//! - [`Retention`]: how long records holding personal data are kept. The
//!   fleet's worker prunes them ([`prune`]).
//! - [`Notice`]: the operator's and the DPO's ("encarregado") public
//!   contact, served at `GET /privacy` (LGPD art. 41 § 1).
//!
//! What is pruned, and why the rest is not, is in LGPD.md.

use sqlx::PgPool;

use crate::config::ConfigError;

/// Default days an idempotency record is kept: its cached response holds
/// addresses and names, and a retry comes within minutes, not weeks.
pub const DEFAULT_IDEMPOTENCY_DAYS: u32 = 7;
/// Default days a sent or failed notice e-mail is kept: it holds the
/// security contacts' addresses and the message.
pub const DEFAULT_NOTICE_DAYS: u32 = 30;
/// The furthest any of these may be set.
pub const MAX_RETENTION_DAYS: u32 = 36_500;

/// How long the control plane keeps records that hold personal data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    /// `STARMAIL_IDEMPOTENCY_RETENTION_DAYS`.
    pub idempotency_days: u32,
    /// `STARMAIL_NOTICE_RETENTION_DAYS`.
    pub notice_days: u32,
    /// `STARMAIL_AUDIT_RETENTION_DAYS`: audit events older than this leave
    /// the database (none: kept). With the audit archive on, only events in
    /// segments already verified against the bucket go, and the archive
    /// keeps them for its own retention.
    pub audit_days: Option<u32>,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            idempotency_days: DEFAULT_IDEMPOTENCY_DAYS,
            notice_days: DEFAULT_NOTICE_DAYS,
            audit_days: None,
        }
    }
}

impl Retention {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::parse(
            std::env::var("STARMAIL_IDEMPOTENCY_RETENTION_DAYS")
                .ok()
                .as_deref(),
            std::env::var("STARMAIL_NOTICE_RETENTION_DAYS")
                .ok()
                .as_deref(),
            std::env::var("STARMAIL_AUDIT_RETENTION_DAYS")
                .ok()
                .as_deref(),
        )
    }

    /// Empty values take the defaults.
    pub fn parse(
        idempotency: Option<&str>,
        notice: Option<&str>,
        audit: Option<&str>,
    ) -> Result<Self, ConfigError> {
        let days = |name: &'static str, value: Option<&str>| -> Result<Option<u32>, ConfigError> {
            match value.map(str::trim).filter(|value| !value.is_empty()) {
                None => Ok(None),
                Some(value) => match value.parse::<u32>() {
                    Ok(days) if (1..=MAX_RETENTION_DAYS).contains(&days) => Ok(Some(days)),
                    // A whole number of days, from 1 to MAX_RETENTION_DAYS.
                    _ => Err(ConfigError::Invalid(name)),
                },
            }
        };
        Ok(Self {
            idempotency_days: days("STARMAIL_IDEMPOTENCY_RETENTION_DAYS", idempotency)?
                .unwrap_or(DEFAULT_IDEMPOTENCY_DAYS),
            notice_days: days("STARMAIL_NOTICE_RETENTION_DAYS", notice)?
                .unwrap_or(DEFAULT_NOTICE_DAYS),
            audit_days: days("STARMAIL_AUDIT_RETENTION_DAYS", audit)?,
        })
    }
}

/// Who answers for personal data, as the public may read it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Notice {
    /// `STARMAIL_PRIVACY_CONTROLLER`: the operator's legal name.
    pub controller: Option<String>,
    /// `STARMAIL_DPO_NAME`: the "encarregado".
    pub dpo_name: Option<String>,
    /// `STARMAIL_DPO_EMAIL`: where data subjects and the ANPD reach them.
    pub dpo_email: Option<String>,
    /// `STARMAIL_PRIVACY_POLICY_URL`: the privacy notice.
    pub policy_url: Option<String>,
}

impl Notice {
    pub fn from_env(dev: bool) -> Result<Self, ConfigError> {
        let text = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let notice = Self {
            controller: text("STARMAIL_PRIVACY_CONTROLLER"),
            dpo_name: text("STARMAIL_DPO_NAME"),
            dpo_email: text("STARMAIL_DPO_EMAIL"),
            policy_url: text("STARMAIL_PRIVACY_POLICY_URL"),
        };
        notice.validate(dev)?;
        Ok(notice)
    }

    fn validate(&self, dev: bool) -> Result<(), ConfigError> {
        if let Some(email) = &self.dpo_email
            && !crate::notify::valid_address(email)
        {
            return Err(ConfigError::Invalid("STARMAIL_DPO_EMAIL"));
        }
        if let Some(url) = &self.policy_url {
            let https = url.starts_with("https://");
            let http = dev && url.starts_with("http://");
            if !(https || http) || url.chars().any(char::is_whitespace) {
                // An https:// URL (http:// in development).
                return Err(ConfigError::Invalid("STARMAIL_PRIVACY_POLICY_URL"));
            }
        }
        Ok(())
    }

    /// Whether a DPO contact is published, as LGPD art. 41 § 1 requires of a
    /// controller. The API warns at start-up when it is not.
    pub fn has_dpo_contact(&self) -> bool {
        self.dpo_email.is_some()
    }
}

/// What one pruning pass removed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Pruned {
    pub idempotency_keys: u64,
    pub notices: u64,
    pub audit_events: u64,
    pub audit_segments: u64,
}

impl Pruned {
    pub fn any(&self) -> bool {
        self.idempotency_keys + self.notices + self.audit_events > 0
    }
}

/// Drops records past `retention`. `archive` says whether the worker ships
/// the audit log: if so, audit events go only with a segment that holds
/// them and has been verified against the bucket, and the segment is
/// marked pruned so later checks compare it with the bucket only.
pub async fn prune(
    pool: &PgPool,
    retention: &Retention,
    archive: bool,
) -> Result<Pruned, sqlx::Error> {
    let idempotency_keys = sqlx::query(
        "DELETE FROM idempotency_keys WHERE created_at < now() - make_interval(days => $1)",
    )
    .bind(retention.idempotency_days as i32)
    .execute(pool)
    .await?
    .rows_affected();
    let notices = sqlx::query(
        "DELETE FROM notification_emails
         WHERE status IN ('sent', 'failed') AND updated_at < now() - make_interval(days => $1)",
    )
    .bind(retention.notice_days as i32)
    .execute(pool)
    .await?
    .rows_affected();
    let mut pruned = Pruned {
        idempotency_keys,
        notices,
        ..Pruned::default()
    };
    if let Some(days) = retention.audit_days {
        let (events, segments) = if archive {
            prune_archived_audit(pool, days).await?
        } else {
            let mut tx = pool.begin().await?;
            allow_audit_delete(&mut tx).await?;
            let events = sqlx::query(
                "DELETE FROM audit_events WHERE created_at < now() - make_interval(days => $1)",
            )
            .bind(days as i32)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            tx.commit().await?;
            (events, 0)
        };
        pruned.audit_events = events;
        pruned.audit_segments = segments;
    }
    Ok(pruned)
}

/// Lets this transaction delete audit events: the append-only guard
/// (migration 0031) allows it only to the retention sweep.
async fn allow_audit_delete(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT set_config('starmail.audit_retention', 'on', true)")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// The most segments pruned in one pass.
const MAX_SEGMENTS: i64 = 100;

/// Drops the events of verified segments whose last event is older than
/// `days`, oldest first and in order: a segment goes only after the one
/// before it, so the pruned range is always a prefix of the log.
async fn prune_archived_audit(pool: &PgPool, days: u32) -> Result<(u64, u64), sqlx::Error> {
    let mut events = 0;
    let mut segments = 0;
    let candidates: Vec<(i64,)> = sqlx::query_as(
        "SELECT seq FROM audit_archive_segments
         WHERE pruned_at IS NULL AND last_event_at < now() - make_interval(days => $1)
         ORDER BY seq LIMIT $2",
    )
    .bind(days as i32)
    .bind(MAX_SEGMENTS)
    .fetch_all(pool)
    .await?;
    for (seq,) in candidates {
        let mut tx = pool.begin().await?;
        // Under the segment's row lock: verified, clean, and the one before
        // it already pruned (or the first).
        let ready: Option<(String, uuid::Uuid, String, uuid::Uuid)> = sqlx::query_as(
            r#"
            SELECT coalesce(previous.last_txid::text, '0'), coalesce(previous.last_event_id, $2),
                   segment.last_txid::text, segment.last_event_id
            FROM audit_archive_segments AS segment
            LEFT JOIN audit_archive_segments AS previous ON previous.seq = segment.seq - 1
            WHERE segment.seq = $1 AND segment.pruned_at IS NULL
              AND segment.verified_at IS NOT NULL AND segment.verify_error IS NULL
              AND (segment.seq = 1 OR previous.pruned_at IS NOT NULL)
            FOR UPDATE OF segment
            "#,
        )
        .bind(seq)
        .bind(uuid::Uuid::nil())
        .fetch_optional(&mut *tx)
        .await?;
        let Some((after_txid, after_id, last_txid, last_id)) = ready else {
            // Not verified yet, or a gap: later segments wait for it.
            break;
        };
        allow_audit_delete(&mut tx).await?;
        events += sqlx::query(
            "DELETE FROM audit_events
             WHERE (txid, id) > ($1::text::xid8, $2) AND (txid, id) <= ($3::text::xid8, $4)",
        )
        .bind(&after_txid)
        .bind(after_id)
        .bind(&last_txid)
        .bind(last_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        sqlx::query("UPDATE audit_archive_segments SET pruned_at = now() WHERE seq = $1")
            .bind(seq)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        segments += 1;
    }
    Ok((events, segments))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_defaults_and_bounds() {
        assert_eq!(
            Retention::parse(None, None, None).unwrap(),
            Retention::default()
        );
        assert_eq!(
            Retention::parse(Some(" "), Some(""), None).unwrap(),
            Retention::default()
        );
        let set = Retention::parse(Some("1"), Some("90"), Some("1825")).unwrap();
        assert_eq!(set.idempotency_days, 1);
        assert_eq!(set.notice_days, 90);
        assert_eq!(set.audit_days, Some(1825));
        for bad in ["0", "-1", "ten", "36501", "1.5"] {
            assert!(Retention::parse(Some(bad), None, None).is_err(), "{bad}");
            assert!(Retention::parse(None, None, Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn notice_checks_the_contact_and_the_policy_url() {
        let ok = Notice {
            controller: Some("Acme Ltda".into()),
            dpo_name: Some("Maria".into()),
            dpo_email: Some("dpo@acme.example".into()),
            policy_url: Some("https://acme.example/privacidade".into()),
        };
        assert!(ok.validate(false).is_ok());
        assert!(ok.has_dpo_contact());
        assert!(!Notice::default().has_dpo_contact());
        let bad_email = Notice {
            dpo_email: Some("not an address".into()),
            ..ok.clone()
        };
        assert!(bad_email.validate(false).is_err());
        let http = Notice {
            policy_url: Some("http://acme.example/p".into()),
            ..ok.clone()
        };
        assert!(http.validate(false).is_err());
        assert!(http.validate(true).is_ok(), "http:// in development");
        let spaced = Notice {
            policy_url: Some("https://acme.example/a b".into()),
            ..ok
        };
        assert!(spaced.validate(false).is_err());
    }
}
