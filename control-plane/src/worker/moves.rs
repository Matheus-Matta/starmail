//! Moving a cell to another host (`POST /v1/tenants/{id}/move`).
//!
//! The API records the target as the tenant's host right away (so the
//! placement counts it) and keeps the host it leaves in
//! `tenants.cell_host_previous`. The cell is marked `moving`: its mail is
//! deferred. Then three jobs run, each on its own host:
//!
//! 1. `move_tenant`, on the host the cell leaves: stops the cell and takes
//!    an offline backup of its data (trigger `pre_move`).
//! 2. `move_tenant_in`, on the target host: restores that backup into a new
//!    cell there and starts it; the cell is ready again.
//! 3. `release_cell`, on the host left: removes the old cell's resources.
//!
//! The old cell's data stays until the new cell runs: if either of the
//! first two jobs fails for good, the tenant goes back to its old host and
//! its cell is started again there (see `roll_back_move`).
//!
//! The backup must be readable on the target host: in the bucket, or in a
//! local directory the hosts share (`STARMAIL_BACKUP_DIR_SHARED=true`).

use serde_json::json;
use sqlx::{Postgres, Transaction};
use tracing::{info, warn};
use uuid::Uuid;

use super::{
    ClaimedJob, Completion, Worker, WorkerError, insert_system_audit, mock_runtime,
    record_policy_applied, record_sso_applied, upsert_cell,
};
use crate::{
    backup::{BackupError, Location},
    provisioner::{ArchiveFormat, Provisioner},
};

impl Worker {
    /// The host the tenant's cell leaves and the one it moves to, while a
    /// move is under way.
    async fn move_hosts(&self, tenant_id: Uuid) -> Result<Option<(String, String)>, WorkerError> {
        let hosts: Option<(Option<String>, Option<String>)> =
            sqlx::query_as("SELECT cell_host_previous, cell_host FROM tenants WHERE id = $1")
                .bind(tenant_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(match hosts {
            Some((Some(from), Some(to))) => Some((from, to)),
            _ => None,
        })
    }

    /// `move_tenant`: the offline backup the new cell is made from.
    pub(super) async fn move_tenant(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let Some((from, to)) = self.move_hosts(job.tenant_id).await? else {
            return self
                .finish(
                    job,
                    Completion::with("tenant.move_skipped", json!({"reason": "no_move"})),
                )
                .await;
        };
        let status = self.tenant_status(job.tenant_id).await?;
        if matches!(status.as_str(), "deleting" | "deleted") {
            // The tenant is going: nothing to carry over; the old cell goes.
            let mut tx = self.pool.begin().await?;
            enqueue_on(&mut tx, job, "release_cell", None, &from).await?;
            self.complete(
                &mut tx,
                job,
                Completion::with(
                    "tenant.move_skipped",
                    json!({"reason": "tenant_deleting", "from": from, "to": to}),
                ),
            )
            .await?;
            tx.commit().await?;
            return Ok(());
        }
        // Refused before the cell is stopped: a backup the target host
        // cannot read would leave the tenant without a cell.
        let store = self
            .backups
            .as_ref()
            .ok_or(WorkerError::BackupStoreMissing)?;
        if store.primary() == Location::Local && !self.backups_shared {
            return Err(WorkerError::MoveNeedsSharedBackups);
        }
        let backup_id = self.safety_backup(job, "pre_move").await?;
        let mut tx = self.pool.begin().await?;
        enqueue_on(&mut tx, job, "move_tenant_in", Some(backup_id), &to).await?;
        self.complete(
            &mut tx,
            job,
            Completion::with(
                "tenant.move_exported",
                json!({"backupId": backup_id, "from": from, "to": to}),
            ),
        )
        .await?;
        tx.commit().await?;
        info!(tenant_id = %job.tenant_id, %backup_id, %from, %to, "cell stopped and exported for its move");
        Ok(())
    }

    /// `move_tenant_in`: the new cell, made from the move's backup.
    pub(super) async fn move_tenant_in(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let backup_id = job.resource_id.ok_or(WorkerError::MissingResource)?;
        let Some((from, to)) = self.move_hosts(job.tenant_id).await? else {
            return self
                .finish(
                    job,
                    Completion::with("tenant.move_skipped", json!({"reason": "no_move"})),
                )
                .await;
        };
        let status = self.tenant_status(job.tenant_id).await?;
        if matches!(status.as_str(), "deleting" | "deleted") {
            let mut tx = self.pool.begin().await?;
            finish_move(&mut tx, job.tenant_id).await?;
            enqueue_on(&mut tx, job, "release_cell", None, &from).await?;
            self.complete(
                &mut tx,
                job,
                Completion::with(
                    "tenant.move_skipped",
                    json!({"reason": "tenant_deleting", "from": from, "to": to}),
                ),
            )
            .await?;
            tx.commit().await?;
            return Ok(());
        }
        let found: Option<(String, String, String, String, String, Option<String>)> =
            sqlx::query_as(
                r#"
                SELECT location, storage_key, sealed_key, sha256, format, cell_host FROM backups
                WHERE tenant_id = $1 AND id = $2 AND status = 'completed'
                "#,
            )
            .bind(job.tenant_id)
            .bind(backup_id)
            .fetch_optional(&self.pool)
            .await?;
        let Some((location, storage_key, sealed_key, sha256, format, written_on)) = found else {
            return Err(WorkerError::MissingResource);
        };
        let store = self
            .backups
            .as_ref()
            .ok_or(WorkerError::BackupStoreMissing)?;
        let location = Location::parse(&location).ok_or(BackupError::Corrupt)?;
        let format = ArchiveFormat::parse(&format).ok_or(BackupError::Corrupt)?;
        if !store.has(location)
            || (location == Location::Local
                && !self.backups_shared
                && written_on.as_deref() != Some(self.cell_host.as_str()))
        {
            return Err(WorkerError::MoveNeedsSharedBackups);
        }
        let Some(staged) = store.stage(location, &storage_key, &sha256).await? else {
            return Err(WorkerError::BackupDigestMismatch);
        };
        // The restored volume is formatted under a new key of this host's,
        // never one the host it leaves knew.
        sqlx::query("DELETE FROM cell_volume_keys WHERE tenant_id = $1 AND host = $2")
            .bind(job.tenant_id)
            .bind(&self.cell_host)
            .execute(&self.pool)
            .await?;
        let restored = self
            .restore_staged(job, backup_id, false, &staged, &sealed_key, format)
            .await;
        staged.discard().await;
        let (restored_bytes, _, generation, sso_generation) = restored?;

        // A tenant suspended during the move: its new cell stays stopped.
        let suspended = self.tenant_status(job.tenant_id).await? == "suspended";
        if suspended && let Provisioner::Docker(docker) = &self.provisioner {
            docker.stop_tenant(job.tenant_id).await?;
        }
        let mut tx = self.pool.begin().await?;
        // A real cell was recorded ready by the restore; a mock one is now.
        if matches!(self.provisioner, Provisioner::Mock) {
            upsert_cell(
                &mut tx,
                job.tenant_id,
                "mock",
                "ready",
                &mock_runtime(job.tenant_id),
            )
            .await?;
        }
        if suspended {
            sqlx::query(
                "UPDATE cells SET status = 'suspended', updated_at = now() WHERE tenant_id = $1",
            )
            .bind(job.tenant_id)
            .execute(&mut *tx)
            .await?;
        }
        record_policy_applied(&mut tx, job.tenant_id, generation).await?;
        if sso_generation > 0 {
            record_sso_applied(&mut tx, job.tenant_id, sso_generation).await?;
        }
        finish_move(&mut tx, job.tenant_id).await?;
        // A tenant-wide volume key of an earlier release opened only the
        // volume being released.
        sqlx::query("DELETE FROM tenant_secrets WHERE tenant_id = $1 AND purpose = $2")
            .bind(job.tenant_id)
            .bind(crate::cellcrypt::KEY_PURPOSE)
            .execute(&mut *tx)
            .await?;
        enqueue_on(&mut tx, job, "release_cell", None, &from).await?;
        // The old host knew the cell's credentials and TLS key: replace them
        // here, where it cannot reach.
        let rotation = enqueue_on(&mut tx, job, "rotate_cell_credentials", None, &to).await?;
        sqlx::query("UPDATE jobs SET payload = $2 WHERE id = $1")
            .bind(rotation)
            .bind(json!({"reason": "moved", "from": from, "rotateTls": true}))
            .execute(&mut *tx)
            .await?;
        self.complete(
            &mut tx,
            job,
            Completion::with(
                "tenant.moved",
                json!({
                    "backupId": backup_id,
                    "from": from,
                    "to": to,
                    "restoredBytes": restored_bytes,
                }),
            ),
        )
        .await?;
        tx.commit().await?;
        info!(tenant_id = %job.tenant_id, %from, %to, bytes = restored_bytes, "cell moved");
        Ok(())
    }

    /// `release_cell`: remove a cell's resources from a host it no longer
    /// runs on (the job names the host). The data stays in the move's
    /// backup until that expires.
    pub(super) async fn release_cell(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let current: Option<Option<String>> =
            sqlx::query_scalar("SELECT cell_host FROM tenants WHERE id = $1")
                .bind(job.tenant_id)
                .fetch_optional(&self.pool)
                .await?;
        // Never the cell the tenant runs on (a move rolled back to here).
        if current.flatten().as_deref() == Some(self.cell_host.as_str()) {
            return self
                .finish(
                    job,
                    Completion::with(
                        "tenant.cell_release_skipped",
                        json!({"host": self.cell_host, "reason": "current_host"}),
                    ),
                )
                .await;
        }
        if let Provisioner::Docker(docker) = &self.provisioner {
            docker.destroy_tenant(job.tenant_id).await?;
        }
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&job.tenant_id);
        // This host's volume key goes with its volume: an image left behind
        // can no longer be opened.
        let mut tx = self.pool.begin().await?;
        let volume_keys =
            sqlx::query("DELETE FROM cell_volume_keys WHERE tenant_id = $1 AND host = $2")
                .bind(job.tenant_id)
                .bind(&self.cell_host)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        self.complete(
            &mut tx,
            job,
            Completion::with(
                "tenant.cell_released",
                json!({"host": self.cell_host, "volumeKeyDeleted": volume_keys > 0}),
            ),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// A move job failed for good: the tenant goes back to the host it was
    /// leaving, whose cell still has its data, and is started there again.
    /// Whatever the target host made is released.
    pub(super) async fn roll_back_move(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        job: &ClaimedJob,
    ) -> Result<(), sqlx::Error> {
        let hosts: Option<(String, String)> = sqlx::query_as(
            r#"
            WITH old AS (
                SELECT cell_host AS target, cell_host_previous AS source FROM tenants
                WHERE id = $1 AND cell_host_previous IS NOT NULL
                FOR UPDATE
            )
            UPDATE tenants t SET cell_host = old.source, cell_host_previous = NULL,
                updated_at = now()
            FROM old WHERE t.id = $1
            RETURNING old.source, old.target
            "#,
        )
        .bind(job.tenant_id)
        .fetch_optional(&mut **tx)
        .await?;
        let Some((source, target)) = hosts else {
            return Ok(());
        };
        if job.kind == "move_tenant_in" {
            enqueue_on(tx, job, "release_cell", None, &target).await?;
        }
        enqueue_on(tx, job, "provision_tenant", None, &source).await?;
        insert_system_audit(
            tx,
            job.tenant_id,
            &self.worker_id,
            "tenant.move_rolled_back",
            "job",
            job.id.to_string(),
            json!({"from": source, "to": target, "failedJobKind": job.kind}),
        )
        .await?;
        warn!(tenant_id = %job.tenant_id, %source, %target, "cell move failed; the tenant is back on its old host");
        Ok(())
    }
}

/// The move is over: no host left to release from the tenant's row (the
/// `release_cell` job names it).
async fn finish_move(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE tenants SET cell_host_previous = NULL WHERE id = $1")
        .bind(tenant_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Queue the next job of a move on `host`, in `job`'s place in the tenant's
/// order: before every job queued after the move began.
async fn enqueue_on(
    tx: &mut Transaction<'_, Postgres>,
    job: &ClaimedJob,
    kind: &str,
    resource_id: Option<Uuid>,
    host: &str,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::now_v7();
    sqlx::query(
        r#"
        INSERT INTO jobs (id, tenant_id, kind, resource_id, cell_host, created_at)
        SELECT $1, $2, $3, $4, $5, created_at FROM jobs WHERE id = $6
        "#,
    )
    .bind(id)
    .bind(job.tenant_id)
    .bind(kind)
    .bind(resource_id)
    .bind(host)
    .bind(job.id)
    .execute(&mut **tx)
    .await?;
    Ok(id)
}
