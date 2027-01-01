//! Audit archive: the audit log shipped, write-once, out of the database.
//!
//! A database superuser can disable the append-only trigger and rewrite
//! `audit_events`. To make that evident, the worker ships every event to a
//! bucket with S3 Object Lock, in segments:
//!
//! - Each segment is a signed audit export (`crate::audit_export`, same
//!   format and key) whose header names the archive format, its sequence
//!   number and `previous`, the SHA-256 of the whole previous segment. So
//!   the segments form a chain: one removed, reordered or edited breaks it.
//! - Each object is uploaded locked until `retain_until` (Compliance mode by
//!   default: no one can delete or overwrite it before then), and the lock
//!   is read back before the segment is recorded.
//! - Events are taken in the order of the transaction that wrote them, up to
//!   the oldest transaction still running, so an event that commits late is
//!   never skipped (see migration `0018`).
//!
//! - Each transaction that writes audit events notifies the worker when it
//!   commits (migration `0024`), and the worker ships within a short batch
//!   window (`STARMAIL_AUDIT_ARCHIVE_BATCH_MS`). The interval remains as the
//!   fallback for a missed notification.
//! - On a schedule (`STARMAIL_AUDIT_ARCHIVE_VERIFY_SECS`), the worker reads
//!   each segment back at the version it uploaded and checks it against the
//!   database. It checks the hash, the signature, the chain, and that every
//!   event in the segment's range is still in the database, unchanged. New
//!   segments are checked first, then the ones checked longest ago, so the
//!   whole archive is re-checked over time. A failure is recorded on the
//!   segment and alerted on.
//!
//! What a superuser can still do is rewrite events not shipped yet, a few
//! seconds old with notifications on. Rewriting a shipped event shows at
//! the next check of its segment. `verify-audit-archive` checks a
//! downloaded archive offline.

use std::{collections::HashMap, time::Duration};

use sqlx::postgres::PgListener;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use ed25519_dalek::VerifyingKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    audit_export,
    config::AuditArchiveConfig,
    crypto::SecretBox,
    s3::{LockMode, S3Client, S3Error},
};

/// The `archive` value in a segment's header.
pub const ARCHIVE_FORMAT: &str = "starmail.audit-archive.v1";
/// Events per segment at most.
pub const MAX_SEGMENT_EVENTS: i64 = 5_000;
/// Segments shipped in one run at most (the rest wait for the next).
const MAX_SEGMENTS_PER_RUN: usize = 20;
/// Different from every other advisory lock StarMail takes.
const LOCK_KEY: i64 = 0x5354_4152_4155_4431; // "STARAUD1"
/// Held by the worker checking the archive.
const VERIFY_LOCK_KEY: i64 = 0x5354_4152_4155_4432; // "STARAUD2"
/// The channel the audit trigger notifies on commit (migration `0024`).
pub const NOTIFY_CHANNEL: &str = "starmail_audit_events";
/// Segments never checked, checked per run at most.
const MAX_NEW_CHECKS: i64 = 100;
/// Segments checked before, checked again per run (the oldest checks).
const MAX_RECHECKS: i64 = 20;
/// After a commit whose events are held back by an older transaction still
/// running, shipping is retried this often until the interval takes over.
const HELD_BACK_RETRY: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("archive bucket error: {0}")]
    S3(#[from] S3Error),
    #[error("the archive bucket does not lock objects (enable S3 Object Lock on it)")]
    NotLocked,
    #[error(
        "segment {0} is already in the bucket but is not a StarMail segment that follows the last one"
    )]
    Foreign(i64),
}

/// Ships the audit log to the archive bucket.
#[derive(Clone)]
pub struct AuditArchiver {
    pool: PgPool,
    secrets: SecretBox,
    s3: S3Client,
    lock_mode: LockMode,
    retention: chrono::Duration,
    interval: Duration,
    on_commit: bool,
    batch: Duration,
    verify_every: Option<Duration>,
}

/// What one run shipped.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Shipped {
    pub segments: usize,
    pub events: usize,
}

#[derive(sqlx::FromRow)]
struct EventRow {
    id: Uuid,
    tenant_id: Option<Uuid>,
    actor_id: String,
    action: String,
    resource_type: String,
    resource_id: String,
    metadata: Value,
    created_at: DateTime<Utc>,
    txid: String,
}

impl AuditArchiver {
    pub fn new(
        pool: PgPool,
        secrets: SecretBox,
        config: &AuditArchiveConfig,
    ) -> Result<Self, S3Error> {
        Ok(Self {
            pool,
            secrets,
            s3: S3Client::new(config.s3.clone())?,
            lock_mode: config.lock_mode,
            retention: chrono::Duration::days(i64::from(config.retention_days)),
            interval: Duration::from_secs(config.interval_secs),
            on_commit: config.on_commit,
            batch: Duration::from_millis(config.batch_ms),
            verify_every: (config.verify_secs > 0).then(|| Duration::from_secs(config.verify_secs)),
        })
    }

    /// Ship new events every interval, forever. A failure is logged and
    /// retried at the next interval; nothing is recorded for a segment
    /// that did not reach the bucket locked.
    pub async fn run(self) {
        match self.s3.bucket_lock_enabled().await {
            Ok(true) => tracing::info!(
                bucket = %self.s3.config().bucket,
                mode = self.lock_mode.as_str(),
                retention_days = self.retention.num_days(),
                "audit archive: shipping the audit log to the locked bucket"
            ),
            Ok(false) => tracing::error!(
                bucket = %self.s3.config().bucket,
                "audit archive: the bucket does not have S3 Object Lock enabled; nothing will be archived"
            ),
            Err(error) => {
                tracing::error!(%error, "audit archive: cannot read the bucket's Object Lock setting")
            }
        }
        let mut ticker = tokio::time::interval(self.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first check waits one period: a restart does not re-read the
        // archive at once.
        let verify_every = self
            .verify_every
            .unwrap_or(Duration::from_secs(86_400 * 365));
        let mut verify_ticker =
            tokio::time::interval_at(tokio::time::Instant::now() + verify_every, verify_every);
        verify_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut listener = None;
        // Events of a commit held back by an older open transaction.
        let mut retry_at: Option<tokio::time::Instant> = None;
        loop {
            if self.on_commit && listener.is_none() {
                listener = self.listen().await;
            }
            let retry = async {
                match retry_at {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            let notified = async {
                match listener.as_mut() {
                    Some(listener) => listener.try_recv().await,
                    None => std::future::pending().await,
                }
            };
            enum Wake {
                Interval,
                Retry,
                Verify,
                Notified(bool),
            }
            let wake = tokio::select! {
                _ = ticker.tick() => Wake::Interval,
                () = retry => Wake::Retry,
                _ = verify_ticker.tick(), if self.verify_every.is_some() => Wake::Verify,
                notification = notified => Wake::Notified(matches!(notification, Ok(Some(_)))),
            };
            let committed = match wake {
                Wake::Interval => false,
                Wake::Retry => true,
                Wake::Verify => {
                    self.verify_logged().await;
                    continue;
                }
                Wake::Notified(received) => {
                    if !received {
                        // The connection dropped (notifications may be
                        // lost) or failed: ship now, listen again next turn.
                        tracing::warn!(
                            "audit archive: commit notifications interrupted; listening again"
                        );
                        listener = None;
                    }
                    // Let the rest of a burst commit, then take it all.
                    tokio::time::sleep(self.batch).await;
                    if let Some(listener) = listener.as_mut() {
                        while listener.next_buffered().is_some() {}
                    }
                    true
                }
            };
            retry_at = None;
            match self.ship().await {
                Ok(shipped) => {
                    if shipped.segments > 0 {
                        tracing::info!(
                            segments = shipped.segments,
                            events = shipped.events,
                            "audit archive: segments shipped"
                        );
                    }
                    if committed && self.pending().await.unwrap_or(false) {
                        retry_at = Some(tokio::time::Instant::now() + HELD_BACK_RETRY);
                    }
                }
                Err(error) => tracing::error!(%error, "audit archive: shipping failed"),
            }
        }
    }

    /// Listen for commits that wrote audit events; `None` (logged) if the
    /// listener cannot connect, and the interval ships meanwhile.
    async fn listen(&self) -> Option<PgListener> {
        let connected = async {
            let mut listener = PgListener::connect_with(&self.pool).await?;
            listener.listen(NOTIFY_CHANNEL).await?;
            Ok::<_, sqlx::Error>(listener)
        };
        match connected.await {
            Ok(listener) => Some(listener),
            Err(error) => {
                tracing::warn!(%error, "audit archive: cannot listen for commits; shipping every interval");
                None
            }
        }
    }

    /// Whether events wait after the last segment, final or not.
    pub async fn pending(&self) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar(
            r#"
            SELECT EXISTS (
                SELECT 1 FROM audit_events e
                WHERE NOT EXISTS (SELECT 1 FROM audit_archive_segments)
                   OR (e.txid, e.id) > (SELECT last_txid, last_event_id FROM audit_archive_segments
                                        ORDER BY seq DESC LIMIT 1)
            )
            "#,
        )
        .fetch_one(&self.pool)
        .await
    }

    async fn verify_logged(&self) {
        match self.verify().await {
            Ok(checked) if checked.failed > 0 => tracing::error!(
                checked = checked.checked,
                failed = checked.failed,
                "audit archive: segments do not match the database"
            ),
            Ok(checked) if checked.checked > 0 => tracing::info!(
                checked = checked.checked,
                "audit archive: segments checked against the database"
            ),
            Ok(_) => {}
            Err(error) => tracing::error!(%error, "audit archive: checking the archive failed"),
        }
    }

    /// Ship every final event not archived yet, up to a bound per run.
    pub async fn ship(&self) -> Result<Shipped, ArchiveError> {
        let mut shipped = Shipped::default();
        for _ in 0..MAX_SEGMENTS_PER_RUN {
            match self.ship_segment().await? {
                Some(events) => {
                    shipped.segments += 1;
                    shipped.events += events;
                }
                None => break,
            }
        }
        Ok(shipped)
    }

    /// Ship one segment; `None` when there is nothing to ship (or another
    /// worker is shipping).
    async fn ship_segment(&self) -> Result<Option<usize>, ArchiveError> {
        let mut tx = self.pool.begin().await?;
        // One shipper at a time; the lock goes with the transaction.
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
            .bind(LOCK_KEY)
            .fetch_one(&mut *tx)
            .await?;
        if !locked {
            return Ok(None);
        }
        let last: Option<(i64, String, String, Uuid)> = sqlx::query_as(
            "SELECT seq, sha256, last_txid::text, last_event_id
             FROM audit_archive_segments ORDER BY seq DESC LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let (seq, previous, after_txid, after_id) = match last {
            Some((seq, sha256, txid, id)) => (seq + 1, Some(sha256), txid, id),
            None => (1, None, "0".to_owned(), Uuid::nil()),
        };
        let object_key = self.s3.object_key(&segment_name(seq));
        // A segment uploaded by a run that stopped before recording it is
        // adopted, not written again: the key holds one version only.
        if let Some(adopted) = self.adopt(&object_key, seq, previous.as_deref()).await? {
            insert_segment(&mut tx, seq, &object_key, &adopted).await?;
            tx.commit().await?;
            tracing::warn!(
                seq,
                "audit archive: adopted a segment uploaded by an interrupted run"
            );
            return Ok(Some(adopted.event_count));
        }
        // Every transaction below this one has finished: its events are final.
        let horizon: String =
            sqlx::query_scalar("SELECT pg_snapshot_xmin(pg_current_snapshot())::text")
                .fetch_one(&mut *tx)
                .await?;
        let events: Vec<EventRow> = sqlx::query_as(
            r#"
            SELECT id, tenant_id, actor_id, action, resource_type, resource_id, metadata,
                   created_at, txid::text AS txid
            FROM audit_events
            WHERE (txid, id) > ($1::text::xid8, $2) AND txid < $3::text::xid8
            ORDER BY txid, id
            LIMIT $4
            "#,
        )
        .bind(&after_txid)
        .bind(after_id)
        .bind(&horizon)
        .bind(MAX_SEGMENT_EVENTS)
        .fetch_all(&mut *tx)
        .await?;
        let (Some(first), Some(last)) = (events.first(), events.last()) else {
            return Ok(None);
        };
        let first_at = events
            .iter()
            .map(|event| event.created_at)
            .min()
            .unwrap_or(first.created_at);
        let last_at = events
            .iter()
            .map(|event| event.created_at)
            .max()
            .unwrap_or(last.created_at);

        let key = self.secrets.audit_signing_key();
        let key_id = audit_export::key_id(&key.verifying_key());
        let retain_until = Utc::now() + self.retention;
        let rows: Vec<Value> = events.iter().map(event_json).collect();
        let bytes = render_segment(
            seq,
            previous.as_deref(),
            self.lock_mode,
            retain_until,
            &rows,
            json!({"txid": last.txid, "id": last.id}),
            &key,
        );
        let sha256 = hex::encode(Sha256::digest(&bytes));

        let version_id = self
            .s3
            .put_locked(
                &object_key,
                Bytes::from(bytes),
                self.lock_mode,
                retain_until,
            )
            .await?;
        // Trust the store's word, not the request: an S3 that ignores
        // Object Lock would accept the upload and keep nothing locked.
        match self.s3.head(&object_key, version_id.as_deref()).await?.lock {
            Some((mode, until))
                if mode == self.lock_mode
                    && until >= retain_until - chrono::Duration::seconds(1) => {}
            _ => return Err(ArchiveError::NotLocked),
        }
        let segment = Segment {
            sha256,
            event_count: events.len(),
            last_txid: last.txid.clone(),
            last_event_id: last.id,
            first_event_at: first_at,
            last_event_at: last_at,
            key_id,
            lock_mode: self.lock_mode,
            retain_until,
            version_id,
        };
        insert_segment(&mut tx, seq, &object_key, &segment).await?;
        tx.commit().await?;
        Ok(Some(events.len()))
    }

    /// The segment already at `object_key`, if a locked one is there: it
    /// must be ours (signed by a StarMail audit key) and carry the expected
    /// number and predecessor. An unlocked leftover is overwritten.
    async fn adopt(
        &self,
        object_key: &str,
        seq: i64,
        previous: Option<&str>,
    ) -> Result<Option<Segment>, ArchiveError> {
        let head = match self.s3.head(object_key, None).await {
            Ok(head) => head,
            Err(S3Error::NotFound) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let Some((mode, retain_until)) = head.lock else {
            return Ok(None);
        };
        let (_, stream) = self
            .s3
            .get_version(object_key, head.version_id.as_deref())
            .await?;
        let bytes: Vec<u8> = futures_util::TryStreamExt::try_concat(
            futures_util::TryStreamExt::map_ok(stream, |chunk| chunk.to_vec()),
        )
        .await?;
        let summary = verify_archive(
            &[(object_key.to_owned(), bytes.clone())],
            &self.secrets.audit_verifying_keys(),
        )
        .map_err(|_| ArchiveError::Foreign(seq))?;
        let lines = segment_lines(&bytes).ok_or(ArchiveError::Foreign(seq))?;
        let header = &lines[0];
        let footer = &lines[lines.len() - 1];
        if summary.first_segment != seq
            || header.get("previous").and_then(Value::as_str) != previous
        {
            return Err(ArchiveError::Foreign(seq));
        }
        let last = &footer["last"];
        let (Some(last_txid), Some(last_event_id)) = (
            last.get("txid").and_then(Value::as_str),
            last.get("id")
                .and_then(Value::as_str)
                .and_then(|id| Uuid::parse_str(id).ok()),
        ) else {
            return Err(ArchiveError::Foreign(seq));
        };
        let times: Vec<DateTime<Utc>> = lines[1..lines.len() - 1]
            .iter()
            .filter_map(|event| event.get("createdAt")?.as_str())
            .filter_map(|at| DateTime::parse_from_rfc3339(at).ok())
            .map(|at| at.with_timezone(&Utc))
            .collect();
        let (Some(first_event_at), Some(last_event_at)) =
            (times.iter().min().copied(), times.iter().max().copied())
        else {
            return Err(ArchiveError::Foreign(seq));
        };
        Ok(Some(Segment {
            sha256: summary.head,
            event_count: summary.events,
            last_txid: last_txid.to_owned(),
            last_event_id,
            first_event_at,
            last_event_at,
            key_id: audit_export::signer_key_id(&bytes).unwrap_or_default(),
            lock_mode: mode,
            retain_until,
            version_id: head.version_id,
        }))
    }

    /// Check segments against the bucket and the database: those never
    /// checked, then those checked longest ago. Each result is recorded on
    /// the segment. A failure to reach the store or the database leaves the
    /// segment as it was, to be checked again.
    pub async fn verify(&self) -> Result<Checked, ArchiveError> {
        let mut lock = self.pool.begin().await?;
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
            .bind(VERIFY_LOCK_KEY)
            .fetch_one(&mut *lock)
            .await?;
        if !locked {
            return Ok(Checked::default());
        }
        let segments: Vec<SegmentRow> = sqlx::query_as(
            r#"
            (SELECT seq, object_key, sha256, version_id, last_txid::text AS last_txid, last_event_id,
                    pruned_at IS NOT NULL AS pruned
             FROM audit_archive_segments WHERE verified_at IS NULL ORDER BY seq LIMIT $1)
            UNION ALL
            (SELECT seq, object_key, sha256, version_id, last_txid::text, last_event_id,
                    pruned_at IS NOT NULL
             FROM audit_archive_segments WHERE verified_at IS NOT NULL
             ORDER BY verified_at, seq LIMIT $2)
            "#,
        )
        .bind(MAX_NEW_CHECKS)
        .bind(MAX_RECHECKS)
        .fetch_all(&self.pool)
        .await?;
        let mut checked = Checked::default();
        for segment in &segments {
            let problem = match self.check_segment(segment).await {
                Ok(problem) => problem,
                Err(error) => {
                    tracing::warn!(seq = segment.seq, %error, "audit archive: cannot check a segment now");
                    continue;
                }
            };
            if let Some(problem) = &problem {
                tracing::error!(seq = segment.seq, problem = %problem, "audit archive: segment does not match");
                checked.failed += 1;
            }
            checked.checked += 1;
            sqlx::query(
                "UPDATE audit_archive_segments SET verified_at = now(), verify_error = $2 WHERE seq = $1",
            )
            .bind(segment.seq)
            .bind(problem)
            .execute(&self.pool)
            .await?;
        }
        lock.commit().await?;
        Ok(checked)
    }

    /// What is wrong with one segment, or `None`. `Err` only when the
    /// bucket or the database cannot be read now.
    async fn check_segment(&self, segment: &SegmentRow) -> Result<Option<String>, ArchiveError> {
        let previous: Option<(String, String, Uuid)> = sqlx::query_as(
            "SELECT sha256, last_txid::text, last_event_id FROM audit_archive_segments WHERE seq = $1",
        )
        .bind(segment.seq - 1)
        .fetch_optional(&self.pool)
        .await?;
        if segment.seq > 1 && previous.is_none() {
            return Ok(Some(format!(
                "segment {} is missing from the database",
                segment.seq - 1
            )));
        }
        let version = segment.version_id.as_deref();
        let head = match self.s3.head(&segment.object_key, version).await {
            Ok(head) => head,
            Err(S3Error::NotFound) => {
                return Ok(Some("the object is missing from the bucket".to_owned()));
            }
            Err(error) => return Err(error.into()),
        };
        if head.lock.is_none() {
            return Ok(Some("the object version carries no lock".to_owned()));
        }
        let bytes: Vec<u8> = match self.s3.get_version(&segment.object_key, version).await {
            Ok((_, stream)) => {
                futures_util::TryStreamExt::try_concat(futures_util::TryStreamExt::map_ok(
                    stream,
                    |chunk| chunk.to_vec(),
                ))
                .await?
            }
            Err(S3Error::NotFound) => {
                return Ok(Some("the object is missing from the bucket".to_owned()));
            }
            Err(error) => return Err(error.into()),
        };
        let sha256 = hex::encode(Sha256::digest(&bytes));
        if sha256 != segment.sha256 {
            return Ok(Some(format!(
                "the object (SHA-256 {sha256}) is not the segment recorded ({})",
                segment.sha256
            )));
        }
        let summary = match verify_archive(
            &[(segment.object_key.clone(), bytes.clone())],
            &self.secrets.audit_verifying_keys(),
        ) {
            Ok(summary) => summary,
            Err(error) => return Ok(Some(error.to_string())),
        };
        let Some(lines) = segment_lines(&bytes) else {
            return Ok(Some("not an archive segment".to_owned()));
        };
        if summary.first_segment != segment.seq {
            return Ok(Some(format!(
                "the object holds segment {}",
                summary.first_segment
            )));
        }
        let previous_sha = previous.as_ref().map(|(sha, _, _)| sha.as_str());
        if lines[0].get("previous").and_then(Value::as_str) != previous_sha {
            return Ok(Some(format!(
                "does not follow segment {} (chain broken)",
                segment.seq - 1
            )));
        }
        // Pruned (src/privacy.rs): its events left the database after it was
        // verified, so the bucket, the signature and the chain are what is
        // left to check.
        if segment.pruned {
            return Ok(None);
        }
        // The database's events in the segment's range, in order.
        let (after_txid, after_id) = previous
            .map(|(_, txid, id)| (txid, id))
            .unwrap_or_else(|| ("0".to_owned(), Uuid::nil()));
        let rows: Vec<EventRow> = sqlx::query_as(
            r#"
            SELECT id, tenant_id, actor_id, action, resource_type, resource_id, metadata,
                   created_at, txid::text AS txid
            FROM audit_events
            WHERE (txid, id) > ($1::text::xid8, $2) AND (txid, id) <= ($3::text::xid8, $4)
            ORDER BY txid, id
            "#,
        )
        .bind(&after_txid)
        .bind(after_id)
        .bind(&segment.last_txid)
        .bind(segment.last_event_id)
        .fetch_all(&self.pool)
        .await?;
        let archived: Vec<Value> = lines[1..lines.len() - 1]
            .iter()
            .map(|line| {
                let mut line = line.clone();
                if let Some(fields) = line.as_object_mut() {
                    fields.remove("type");
                }
                line
            })
            .collect();
        Ok(compare_events(
            &archived,
            &rows.iter().map(event_json).collect::<Vec<_>>(),
        ))
    }
}

/// What one check of the archive found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Checked {
    pub checked: usize,
    pub failed: usize,
}

#[derive(sqlx::FromRow)]
struct SegmentRow {
    seq: i64,
    object_key: String,
    sha256: String,
    version_id: Option<String>,
    last_txid: String,
    last_event_id: Uuid,
    /// Its events were pruned from the database after it was verified.
    pruned: bool,
}

/// The first difference between a segment's events and the database's
/// events in its range (both in order), or `None`.
fn compare_events(archived: &[Value], database: &[Value]) -> Option<String> {
    let id = |event: &Value| {
        event
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("?")
            .to_owned()
    };
    let in_database: HashMap<String, &Value> =
        database.iter().map(|event| (id(event), event)).collect();
    for event in archived {
        match in_database.get(&id(event)) {
            None => return Some(format!("event {} is no longer in the database", id(event))),
            Some(row) if *row != event => {
                return Some(format!("event {} was changed in the database", id(event)));
            }
            Some(_) => {}
        }
    }
    if database.len() != archived.len() {
        let archived_ids: std::collections::HashSet<String> = archived.iter().map(id).collect();
        let extra = database
            .iter()
            .map(id)
            .find(|event| !archived_ids.contains(event))
            .unwrap_or_default();
        return Some(format!(
            "the database holds {} events in the segment's range, the segment {} (first extra: {extra})",
            database.len(),
            archived.len()
        ));
    }
    None
}

/// A shipped segment, as recorded in the database.
struct Segment {
    sha256: String,
    event_count: usize,
    last_txid: String,
    last_event_id: Uuid,
    first_event_at: DateTime<Utc>,
    last_event_at: DateTime<Utc>,
    key_id: String,
    lock_mode: LockMode,
    retain_until: DateTime<Utc>,
    version_id: Option<String>,
}

async fn insert_segment(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    seq: i64,
    object_key: &str,
    segment: &Segment,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        INSERT INTO audit_archive_segments
            (seq, object_key, sha256, event_count, last_txid, last_event_id,
             first_event_at, last_event_at, key_id, lock_mode, retain_until, version_id)
        VALUES ($1, $2, $3, $4, $5::text::xid8, $6, $7, $8, $9, $10, $11, $12)
        "#,
    )
    .bind(seq)
    .bind(object_key)
    .bind(&segment.sha256)
    .bind(segment.event_count as i32)
    .bind(&segment.last_txid)
    .bind(segment.last_event_id)
    .bind(segment.first_event_at)
    .bind(segment.last_event_at)
    .bind(&segment.key_id)
    .bind(segment.lock_mode.as_str())
    .bind(segment.retain_until)
    .bind(&segment.version_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// The JSON lines of a segment without its signature line.
fn segment_lines(bytes: &[u8]) -> Option<Vec<Value>> {
    let lines: Vec<Value> = bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(serde_json::from_slice)
        .collect::<Result<_, _>>()
        .ok()?;
    (lines.len() >= 3).then(|| lines[..lines.len() - 1].to_vec())
}

/// The object name of segment `seq`, ordered by name.
pub fn segment_name(seq: i64) -> String {
    format!("audit/{seq:012}.ndjson")
}

fn event_json(event: &EventRow) -> Value {
    json!({
        "id": event.id,
        "tenantId": event.tenant_id,
        "createdAt": event.created_at,
        "actorId": event.actor_id,
        "action": event.action,
        "resourceType": event.resource_type,
        "resourceId": event.resource_id,
        "metadata": event.metadata,
    })
}

/// Render and sign one segment.
pub fn render_segment(
    seq: i64,
    previous: Option<&str>,
    lock_mode: LockMode,
    retain_until: DateTime<Utc>,
    events: &[Value],
    last: Value,
    key: &ed25519_dalek::SigningKey,
) -> Vec<u8> {
    audit_export::render(
        json!({
            "format": audit_export::FORMAT,
            "archive": ARCHIVE_FORMAT,
            "segment": seq,
            "previous": previous,
            "generatedAt": Utc::now(),
            "lockMode": lock_mode.as_str(),
            "retainUntil": retain_until,
        }),
        events,
        json!({"eventCount": events.len(), "complete": true, "next": null, "last": last}),
        key,
    )
}

/// What a valid archive (or the part of it given) holds.
#[derive(Debug, PartialEq, Eq)]
pub struct ArchiveSummary {
    pub first_segment: i64,
    pub last_segment: i64,
    pub segments: usize,
    pub events: usize,
    /// SHA-256 of the last segment: compare with the database's record.
    pub head: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ArchiveVerifyError {
    #[error("no segments")]
    Empty,
    #[error("segment {name}: {error}")]
    Segment {
        name: String,
        error: audit_export::VerifyError,
    },
    #[error("segment {0}: signed by an unknown key")]
    UnknownKey(String),
    #[error("segment {0}: not an archive segment")]
    NotASegment(String),
    #[error("segment {name}: expected number {expected}, found {found}")]
    Gap {
        name: String,
        expected: i64,
        found: i64,
    },
    #[error("segment {0}: does not follow the previous segment (chain broken)")]
    Chain(String),
    #[error("segment {0}: the first segment must not name a previous one")]
    Start(String),
}

/// Check a run of consecutive segments, in order: each signature (by any
/// of `keys`), the numbering and the hash chain. A run that does not start
/// at segment 1 is checked from its first segment on.
pub fn verify_archive(
    segments: &[(String, Vec<u8>)],
    keys: &[VerifyingKey],
) -> Result<ArchiveSummary, ArchiveVerifyError> {
    let keys: HashMap<String, &VerifyingKey> = keys
        .iter()
        .map(|key| (audit_export::key_id(key), key))
        .collect();
    let mut previous: Option<(i64, String)> = None;
    let mut first_segment = 0;
    let mut events = 0;
    for (name, bytes) in segments {
        let signer = audit_export::signer_key_id(bytes)
            .ok_or_else(|| ArchiveVerifyError::NotASegment(name.clone()))?;
        let key = keys
            .get(&signer)
            .ok_or_else(|| ArchiveVerifyError::UnknownKey(name.clone()))?;
        let verified =
            audit_export::verify(bytes, key).map_err(|error| ArchiveVerifyError::Segment {
                name: name.clone(),
                error,
            })?;
        // The signature holds, so the header is what was signed.
        let header: Value = bytes
            .split(|byte| *byte == b'\n')
            .next()
            .and_then(|line| serde_json::from_slice(line).ok())
            .ok_or_else(|| ArchiveVerifyError::NotASegment(name.clone()))?;
        if header.get("archive").and_then(Value::as_str) != Some(ARCHIVE_FORMAT) {
            return Err(ArchiveVerifyError::NotASegment(name.clone()));
        }
        let seq = header
            .get("segment")
            .and_then(Value::as_i64)
            .ok_or_else(|| ArchiveVerifyError::NotASegment(name.clone()))?;
        let named_previous = header.get("previous").and_then(Value::as_str);
        match &previous {
            None => {
                first_segment = seq;
                if seq == 1 && named_previous.is_some() {
                    return Err(ArchiveVerifyError::Start(name.clone()));
                }
            }
            Some((last_seq, last_sha)) => {
                if seq != last_seq + 1 {
                    return Err(ArchiveVerifyError::Gap {
                        name: name.clone(),
                        expected: last_seq + 1,
                        found: seq,
                    });
                }
                if named_previous != Some(last_sha.as_str()) {
                    return Err(ArchiveVerifyError::Chain(name.clone()));
                }
            }
        }
        events += verified.event_count;
        previous = Some((seq, hex::encode(Sha256::digest(bytes))));
    }
    let (last_segment, head) = previous.ok_or(ArchiveVerifyError::Empty)?;
    Ok(ArchiveSummary {
        first_segment,
        last_segment,
        segments: segments.len(),
        events,
        head,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn chain(count: i64, key: &SigningKey) -> Vec<(String, Vec<u8>)> {
        let mut previous: Option<String> = None;
        let mut out = Vec::new();
        for seq in 1..=count {
            let events = vec![
                json!({"id": format!("e{seq}a"), "action": "tenant.created"}),
                json!({"id": format!("e{seq}b"), "action": "mailbox.created"}),
            ];
            let bytes = render_segment(
                seq,
                previous.as_deref(),
                LockMode::Compliance,
                Utc::now(),
                &events,
                json!({"txid": "9", "id": format!("e{seq}b")}),
                key,
            );
            previous = Some(hex::encode(Sha256::digest(&bytes)));
            out.push((segment_name(seq), bytes));
        }
        out
    }

    #[test]
    fn events_are_compared_with_the_database() {
        let event = |id: &str, action: &str| json!({"id": id, "action": action, "metadata": {"a": 1, "b": [2]}});
        let archived = vec![event("1", "x"), event("2", "y")];
        assert_eq!(compare_events(&archived, &archived.clone()), None);
        // Key order in metadata does not matter.
        let reordered = vec![
            json!({"metadata": {"b": [2], "a": 1}, "action": "x", "id": "1"}),
            event("2", "y"),
        ];
        assert_eq!(compare_events(&archived, &reordered), None);
        assert_eq!(
            compare_events(&archived, &[event("1", "x")]),
            Some("event 2 is no longer in the database".into())
        );
        assert_eq!(
            compare_events(&archived, &[event("1", "x"), event("2", "z")]),
            Some("event 2 was changed in the database".into())
        );
        let extra = compare_events(
            &archived,
            &[event("1", "x"), event("2", "y"), event("3", "w")],
        );
        assert!(extra.unwrap().contains("first extra: 3"));
    }

    #[test]
    fn a_chain_of_segments_verifies() {
        let signing = key(3);
        let segments = chain(3, &signing);
        let summary = verify_archive(&segments, &[signing.verifying_key()]).unwrap();
        assert_eq!(summary.first_segment, 1);
        assert_eq!(summary.last_segment, 3);
        assert_eq!(summary.segments, 3);
        assert_eq!(summary.events, 6);
        assert_eq!(summary.head, hex::encode(Sha256::digest(&segments[2].1)));
        // A later run alone verifies from where it starts.
        let tail = verify_archive(&segments[1..], &[signing.verifying_key()]).unwrap();
        assert_eq!((tail.first_segment, tail.events), (2, 4));
        assert_eq!(segment_name(42), "audit/000000000042.ndjson");
    }

    #[test]
    fn a_rotated_signing_key_still_verifies_with_both_keys() {
        let (old, new) = (key(3), key(4));
        let mut segments = chain(2, &old);
        let previous = hex::encode(Sha256::digest(&segments[1].1));
        let bytes = render_segment(
            3,
            Some(&previous),
            LockMode::Compliance,
            Utc::now(),
            &[json!({"id": "x"})],
            json!({}),
            &new,
        );
        segments.push((segment_name(3), bytes));
        assert!(verify_archive(&segments, &[old.verifying_key(), new.verifying_key()]).is_ok());
        assert_eq!(
            verify_archive(&segments, &[old.verifying_key()]),
            Err(ArchiveVerifyError::UnknownKey(segment_name(3)))
        );
    }

    #[test]
    fn removed_reordered_or_edited_segments_are_detected() {
        let signing = key(3);
        let keys = [signing.verifying_key()];
        let segments = chain(4, &signing);

        let mut removed = segments.clone();
        removed.remove(2);
        assert!(matches!(
            verify_archive(&removed, &keys),
            Err(ArchiveVerifyError::Gap {
                expected: 3,
                found: 4,
                ..
            })
        ));

        let mut swapped = segments.clone();
        swapped.swap(1, 2);
        assert!(matches!(
            verify_archive(&swapped, &keys),
            Err(ArchiveVerifyError::Gap { .. })
        ));

        // A segment rebuilt and re-signed with the right key, but with other
        // content, no longer matches the next segment's `previous`.
        let mut forged = segments.clone();
        forged[1].1 = render_segment(
            2,
            Some(&hex::encode(Sha256::digest(&segments[0].1))),
            LockMode::Compliance,
            Utc::now(),
            &[json!({"id": "forged"})],
            json!({}),
            &signing,
        );
        assert_eq!(
            verify_archive(&forged, &keys),
            Err(ArchiveVerifyError::Chain(segment_name(3)))
        );

        // An edited byte breaks the segment's own signature.
        let mut edited = segments.clone();
        let at = edited[0].1.iter().position(|byte| *byte == b'a').unwrap();
        edited[0].1[at] = b'b';
        assert!(matches!(
            verify_archive(&edited, &keys),
            Err(ArchiveVerifyError::Segment { .. })
        ));

        // A plain tenant export is not a segment.
        let export = audit_export::render(
            json!({"format": audit_export::FORMAT, "tenantId": "t"}),
            &[],
            json!({"eventCount": 0, "complete": true, "next": null}),
            &signing,
        );
        assert_eq!(
            verify_archive(&[("x".into(), export)], &keys),
            Err(ArchiveVerifyError::NotASegment("x".into()))
        );
        assert_eq!(verify_archive(&[], &keys), Err(ArchiveVerifyError::Empty));
    }
}
