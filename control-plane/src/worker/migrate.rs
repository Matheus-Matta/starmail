//! The `migrate_mailbox` job: one slice of a mail migration.
//!
//! Each run copies for at most the configured slice, recording the
//! checkpoint after every batch, then queues the next slice behind the
//! tenant's other jobs. Cancelling the migration stops it at the next
//! batch. Errors retrying cannot fix (refused credentials or address, a
//! certificate that does not verify, a full mailbox) fail the migration at
//! once; others retry with the job's backoff.

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sqlx::FromRow;
use tracing::{info, warn};
use uuid::Uuid;

use super::{ClaimedJob, Completion, Worker, WorkerError, enqueue};
use crate::{
    imap::{self, FetchItem, ImapError, Security, SourceConfig},
    migration::{
        BATCH_BYTES, BATCH_MESSAGES, Checkpoint, Destination, DestinationError, FolderCheckpoint,
        ImportMessage, ImportOutcome, JmapDestination, is_deleted, keywords, plan_folders,
        received_at,
    },
    provisioner::{CELL_ADMIN_USER, Provisioner},
};

const IMAP_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, FromRow)]
struct MigrationRow {
    status: String,
    mailbox_id: Uuid,
    source_host: String,
    source_port: i32,
    source_security: String,
    source_username: String,
    sealed_password: Option<String>,
    exclude_folders: Value,
    checkpoint: Value,
}

enum SliceEnd {
    Finished,
    Paused,
    Cancelled,
}

enum SliceError {
    Permanent(String),
    Transient(String),
    Worker(WorkerError),
}

impl From<ImapError> for SliceError {
    fn from(error: ImapError) -> Self {
        if error.is_permanent() {
            Self::Permanent(error.to_string())
        } else {
            Self::Transient(error.to_string())
        }
    }
}

impl From<DestinationError> for SliceError {
    fn from(error: DestinationError) -> Self {
        Self::Transient(error.to_string())
    }
}

impl From<sqlx::Error> for SliceError {
    fn from(error: sqlx::Error) -> Self {
        Self::Worker(error.into())
    }
}

/// Progress made since the last checkpoint.
#[derive(Default)]
struct Progress {
    imported: i64,
    skipped: i64,
    bytes: i64,
}

impl Worker {
    pub(super) async fn migrate_mailbox(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let migration_id = job.resource_id.ok_or(WorkerError::MissingResource)?;
        let Some(row) = sqlx::query_as::<_, MigrationRow>(
            r#"
            SELECT status, mailbox_id, source_host, source_port, source_security,
                   source_username, sealed_password, exclude_folders, checkpoint
            FROM mail_migrations WHERE id = $1 AND tenant_id = $2
            "#,
        )
        .bind(migration_id)
        .bind(job.tenant_id)
        .fetch_optional(&self.pool)
        .await?
        else {
            return self.finish(job, Completion::silent()).await;
        };
        // Cancelled, finished, or a duplicate slice: nothing to do.
        let Some(sealed_password) = row
            .sealed_password
            .as_deref()
            .filter(|_| matches!(row.status.as_str(), "queued" | "running"))
        else {
            return self.finish(job, Completion::silent()).await;
        };

        let (mailbox_status, address) = sqlx::query_as::<_, (String, String)>(
            "SELECT status, address FROM mailboxes WHERE id = $1 AND tenant_id = $2",
        )
        .bind(row.mailbox_id)
        .bind(job.tenant_id)
        .fetch_one(&self.pool)
        .await?;
        match mailbox_status.as_str() {
            "active" => {}
            "provisioning" => return Err(WorkerError::DependencyNotReady),
            other => {
                return self
                    .fail_migration(job, migration_id, &format!("the mailbox is {other}"))
                    .await;
            }
        }
        if self.tenant_status(job.tenant_id).await? != "active" {
            return Err(WorkerError::DependencyNotReady);
        }
        let Some(security) = Security::parse(&row.source_security) else {
            return self
                .fail_migration(job, migration_id, "unknown source security")
                .await;
        };
        let password = self.secrets.open_string(
            job.tenant_id,
            crate::api::MIGRATION_PASSWORD_PURPOSE,
            sealed_password,
        )?;

        let started = sqlx::query(
            r#"
            UPDATE mail_migrations
            SET status = 'running', started_at = COALESCE(started_at, now()),
                version = version + CASE WHEN status = 'queued' THEN 1 ELSE 0 END,
                updated_at = now()
            WHERE id = $1 AND status IN ('queued', 'running')
            "#,
        )
        .bind(migration_id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if started == 0 {
            return self.finish(job, Completion::silent()).await;
        }

        let mut destination = match self.migration_destination(job.tenant_id, &address).await {
            Ok(destination) => destination,
            Err(SliceError::Worker(error)) => return Err(error),
            Err(SliceError::Permanent(message)) => {
                return self.fail_migration(job, migration_id, &message).await;
            }
            Err(SliceError::Transient(message)) => return Err(WorkerError::Migration(message)),
        };
        let config = SourceConfig {
            host: &row.source_host,
            port: u16::try_from(row.source_port).unwrap_or(993),
            security,
            username: &row.source_username,
            password: &password,
            allow_insecure: self.migration_allow_insecure,
        };
        let mut source = match imap::Client::connect(&config, IMAP_TIMEOUT).await {
            Ok(source) => source,
            Err(error) if error.is_permanent() => {
                return self
                    .fail_migration(job, migration_id, &error.to_string())
                    .await;
            }
            Err(error) => return Err(WorkerError::Migration(error.to_string())),
        };
        let result = self
            .copy_slice(migration_id, &row, &mut source, &mut destination)
            .await;
        source.logout().await;

        match result {
            Ok(SliceEnd::Finished) => {
                let mut tx = self.pool.begin().await?;
                let counts = sqlx::query_as::<_, (i64, i64, i64)>(
                    r#"
                    UPDATE mail_migrations
                    SET status = 'succeeded', sealed_password = NULL, error = NULL,
                        finished_at = now(), version = version + 1, updated_at = now()
                    WHERE id = $1 AND status = 'running'
                    RETURNING messages_imported, messages_skipped, bytes_imported
                    "#,
                )
                .bind(migration_id)
                .fetch_optional(&mut *tx)
                .await?;
                let completion = match counts {
                    Some((imported, skipped, bytes)) => Completion::with(
                        "mailbox.migration_completed",
                        json!({
                            "migrationId": migration_id,
                            "mailboxId": row.mailbox_id,
                            "messagesImported": imported,
                            "messagesSkipped": skipped,
                            "bytesImported": bytes,
                        }),
                    ),
                    None => Completion::silent(),
                };
                self.complete(&mut tx, job, completion).await?;
                tx.commit().await?;
                info!(%migration_id, "mail migration completed");
                Ok(())
            }
            Ok(SliceEnd::Paused) => {
                let mut tx = self.pool.begin().await?;
                enqueue(
                    &mut tx,
                    job.tenant_id,
                    "migrate_mailbox",
                    Some(migration_id),
                )
                .await?;
                self.complete(&mut tx, job, Completion::silent()).await?;
                tx.commit().await?;
                Ok(())
            }
            Ok(SliceEnd::Cancelled) => self.finish(job, Completion::silent()).await,
            Err(SliceError::Permanent(message)) => {
                self.fail_migration(job, migration_id, &message).await
            }
            Err(SliceError::Transient(message)) => Err(WorkerError::Migration(message)),
            Err(SliceError::Worker(error)) => Err(error),
        }
    }

    async fn migration_destination(
        &self,
        tenant_id: Uuid,
        address: &str,
    ) -> Result<Destination, SliceError> {
        let cell = sqlx::query_as::<_, (String, String, Value)>(
            "SELECT provider, status, metadata FROM cells WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(SliceError::Worker(WorkerError::DependencyNotReady))?;
        if cell.1 != "ready" {
            return Err(SliceError::Worker(WorkerError::DependencyNotReady));
        }
        match (cell.0.as_str(), &self.provisioner) {
            ("mock", Provisioner::Mock) => Ok(Destination::Mock),
            ("docker", Provisioner::Docker(docker)) => {
                docker
                    .reach_cell(tenant_id)
                    .await
                    .map_err(|error| SliceError::Worker(error.into()))?;
                let endpoint = docker
                    .admin_endpoint(&cell.2)
                    .ok_or(SliceError::Worker(WorkerError::DependencyNotReady))?;
                let secret = self
                    .cell_admin_secret(tenant_id)
                    .await
                    .map_err(SliceError::Worker)?;
                let destination =
                    JmapDestination::open(&endpoint, address, CELL_ADMIN_USER, &secret).await?;
                Ok(Destination::Jmap(Box::new(destination)))
            }
            (provider, _) => Err(SliceError::Worker(WorkerError::ProvisionerMismatch(
                provider.to_owned(),
            ))),
        }
    }

    async fn copy_slice(
        &self,
        migration_id: Uuid,
        row: &MigrationRow,
        source: &mut imap::Client,
        destination: &mut Destination,
    ) -> Result<SliceEnd, SliceError> {
        let deadline = Instant::now() + self.migration_slice;
        // Every slice makes progress, however short it is.
        let mut worked = false;
        let exclude: Vec<String> =
            serde_json::from_value(row.exclude_folders.clone()).unwrap_or_default();
        let mut checkpoint: Checkpoint =
            serde_json::from_value(row.checkpoint.clone()).unwrap_or_default();
        let folders = plan_folders(source.list().await?, &exclude);
        let total = i32::try_from(folders.len()).unwrap_or(i32::MAX);
        let max_bytes = destination.max_message_bytes();
        let done_count = |checkpoint: &Checkpoint| {
            folders
                .iter()
                .filter(|folder| {
                    checkpoint
                        .folders
                        .get(&folder.raw)
                        .is_some_and(|entry| entry.done)
                })
                .count() as i32
        };

        for folder in &folders {
            if checkpoint
                .folders
                .get(&folder.raw)
                .is_some_and(|entry| entry.done)
            {
                continue;
            }
            if worked && Instant::now() >= deadline {
                return self
                    .pause(migration_id, &checkpoint, total, done_count(&checkpoint))
                    .await;
            }
            let selected = source.examine(folder).await?;
            let mut state = match checkpoint.folders.get(&folder.raw) {
                Some(entry) if entry.uid_validity == selected.uid_validity => entry.clone(),
                Some(_) => {
                    // The source renumbered the folder: start it again.
                    warn!(%migration_id, folder = %folder.display(), "source UIDVALIDITY changed; copying the folder again");
                    FolderCheckpoint {
                        uid_validity: selected.uid_validity,
                        ..FolderCheckpoint::default()
                    }
                }
                None => FolderCheckpoint {
                    uid_validity: selected.uid_validity,
                    ..FolderCheckpoint::default()
                },
            };
            let mailbox_id = destination.mailbox_for(folder).await?;
            let pending = if selected.exists == 0 {
                Vec::new()
            } else {
                source.fetch_meta(state.last_uid.saturating_add(1)).await?
            };

            let mut index = 0;
            while index < pending.len() {
                if worked && Instant::now() >= deadline {
                    checkpoint.folders.insert(folder.raw.clone(), state);
                    return self
                        .pause(migration_id, &checkpoint, total, done_count(&checkpoint))
                        .await;
                }
                let mut progress = Progress::default();
                let (uids, consumed_to) =
                    next_batch(&pending, &mut index, max_bytes, &mut progress);
                let bodies = source.fetch_bodies(&uids).await?;
                // Messages expunged at the source since they were listed.
                progress.skipped += (uids.len() - bodies.len()) as i64;
                let mut messages = Vec::with_capacity(bodies.len());
                let mut sizes = Vec::with_capacity(bodies.len());
                for item in bodies {
                    let Some(body) = item.body else {
                        progress.skipped += 1;
                        continue;
                    };
                    if body.len() as u64 > max_bytes {
                        progress.skipped += 1;
                        continue;
                    }
                    sizes.push(body.len() as i64);
                    messages.push(ImportMessage {
                        mailbox_id: mailbox_id.clone(),
                        keywords: keywords(&item.flags),
                        received_at: item.internal_date.as_deref().and_then(received_at),
                        body,
                    });
                }
                let outcomes = destination.import(messages).await?;
                let mut over_quota = false;
                for (outcome, size) in outcomes.iter().zip(sizes) {
                    match outcome {
                        ImportOutcome::Imported => {
                            progress.imported += 1;
                            progress.bytes += size;
                        }
                        ImportOutcome::Skipped(reason) => {
                            progress.skipped += 1;
                            warn!(%migration_id, %reason, "the cell refused a migrated message");
                        }
                        ImportOutcome::OverQuota => over_quota = true,
                    }
                }
                self.metrics
                    .migrated_messages
                    .add(&["imported"], progress.imported as u64);
                self.metrics
                    .migrated_messages
                    .add(&["skipped"], progress.skipped as u64);
                if over_quota {
                    // What was imported is counted; the batch is not marked
                    // copied, so a retry after a quota change redoes it.
                    self.save(
                        migration_id,
                        &checkpoint,
                        &progress,
                        total,
                        done_count(&checkpoint),
                    )
                    .await?;
                    return Err(SliceError::Permanent(
                        "the mailbox is full; raise its quota and retry the migration".to_owned(),
                    ));
                }
                state.last_uid = consumed_to;
                checkpoint.folders.insert(folder.raw.clone(), state.clone());
                if !self
                    .save(
                        migration_id,
                        &checkpoint,
                        &progress,
                        total,
                        done_count(&checkpoint),
                    )
                    .await?
                {
                    return Ok(SliceEnd::Cancelled);
                }
                worked = true;
            }
            state.done = true;
            checkpoint.folders.insert(folder.raw.clone(), state);
            if !self
                .save(
                    migration_id,
                    &checkpoint,
                    &Progress::default(),
                    total,
                    done_count(&checkpoint),
                )
                .await?
            {
                return Ok(SliceEnd::Cancelled);
            }
            worked = true;
        }
        Ok(SliceEnd::Finished)
    }

    async fn pause(
        &self,
        migration_id: Uuid,
        checkpoint: &Checkpoint,
        total: i32,
        done: i32,
    ) -> Result<SliceEnd, SliceError> {
        if self
            .save(migration_id, checkpoint, &Progress::default(), total, done)
            .await?
        {
            Ok(SliceEnd::Paused)
        } else {
            Ok(SliceEnd::Cancelled)
        }
    }

    /// Records progress; `false` when the migration was cancelled meanwhile.
    async fn save(
        &self,
        migration_id: Uuid,
        checkpoint: &Checkpoint,
        progress: &Progress,
        total: i32,
        done: i32,
    ) -> Result<bool, sqlx::Error> {
        let checkpoint = serde_json::to_value(checkpoint).unwrap_or_else(|_| json!({}));
        let updated = sqlx::query(
            r#"
            UPDATE mail_migrations
            SET checkpoint = $2,
                messages_imported = messages_imported + $3,
                messages_skipped = messages_skipped + $4,
                bytes_imported = bytes_imported + $5,
                folders_total = $6, folders_done = $7, updated_at = now()
            WHERE id = $1 AND status = 'running'
            "#,
        )
        .bind(migration_id)
        .bind(checkpoint)
        .bind(progress.imported)
        .bind(progress.skipped)
        .bind(progress.bytes)
        .bind(total)
        .bind(done)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(updated > 0)
    }

    /// Fails the migration for good and completes its job.
    async fn fail_migration(
        &self,
        job: &ClaimedJob,
        migration_id: Uuid,
        message: &str,
    ) -> Result<(), WorkerError> {
        let message: String = message.chars().take(1000).collect();
        let mut tx = self.pool.begin().await?;
        let failed = sqlx::query(
            r#"
            UPDATE mail_migrations
            SET status = 'failed', sealed_password = NULL, error = $2,
                finished_at = now(), version = version + 1, updated_at = now()
            WHERE id = $1 AND status IN ('queued', 'running')
            "#,
        )
        .bind(migration_id)
        .bind(&message)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let completion = if failed > 0 {
            Completion::with(
                "mailbox.migration_failed",
                json!({"migrationId": migration_id, "error": message}),
            )
        } else {
            Completion::silent()
        };
        self.complete(&mut tx, job, completion).await?;
        tx.commit().await?;
        warn!(%migration_id, error = %message, "mail migration failed");
        Ok(())
    }
}

/// The UIDs of the next batch to fetch, from `pending[*index..]`, and the
/// UID up to which everything was consumed (fetched or skipped). Deleted
/// and oversized messages are skipped without fetching them.
fn next_batch(
    pending: &[FetchItem],
    index: &mut usize,
    max_bytes: u64,
    progress: &mut Progress,
) -> (Vec<u32>, u32) {
    let mut uids = Vec::new();
    let mut bytes = 0u64;
    let mut consumed_to = 0;
    while *index < pending.len() && uids.len() < BATCH_MESSAGES {
        let item = &pending[*index];
        let size = item.size.unwrap_or(0);
        if is_deleted(&item.flags) || size > max_bytes {
            progress.skipped += 1;
        } else {
            if !uids.is_empty() && bytes + size > BATCH_BYTES {
                break;
            }
            uids.push(item.uid);
            bytes += size;
        }
        consumed_to = item.uid;
        *index += 1;
    }
    (uids, consumed_to)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(uid: u32, size: u64, flags: &[&str]) -> FetchItem {
        FetchItem {
            uid,
            size: Some(size),
            flags: flags.iter().map(|flag| (*flag).to_owned()).collect(),
            ..FetchItem::default()
        }
    }

    #[test]
    fn batches_respect_counts_sizes_and_skips() {
        let mut pending = vec![
            item(3, 10, &["\\Deleted"]),
            item(4, 1_000_000_000, &[]),
            item(5, 10, &["\\Seen"]),
        ];
        pending.extend((6..40).map(|uid| item(uid, 100, &[])));
        let mut index = 0;
        let mut progress = Progress::default();
        let (uids, consumed) = next_batch(&pending, &mut index, 50 * 1024 * 1024, &mut progress);
        assert_eq!(progress.skipped, 2);
        assert_eq!(uids.len(), BATCH_MESSAGES);
        assert_eq!(uids[0], 5);
        assert_eq!(consumed, *uids.last().unwrap());

        // A batch stops before the byte budget, but always takes one.
        let big = vec![
            item(1, BATCH_BYTES - 1, &[]),
            item(2, 10, &[]),
            item(3, BATCH_BYTES * 2, &[]),
        ];
        let mut index = 0;
        let mut progress = Progress::default();
        let (uids, consumed) = next_batch(&big, &mut index, u64::MAX, &mut progress);
        assert_eq!((uids, consumed), (vec![1], 1));
        let (uids, _) = next_batch(&big, &mut index, u64::MAX, &mut progress);
        assert_eq!(uids, vec![2]);
        let (uids, consumed) = next_batch(&big, &mut index, u64::MAX, &mut progress);
        assert_eq!((uids, consumed), (vec![3], 3));
    }
}
