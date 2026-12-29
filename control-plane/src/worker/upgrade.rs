//! Cell upgrades: moving cells to a new image, canaries first.
//!
//! The API records an upgrade and queues one `upgrade_cell` job per cell:
//! the canary cells first, the rest of the fleet when an administrator
//! promotes it. A cell's upgrade takes a safety backup (which leaves the
//! cell stopped, so no mail arrives in between), pins the cell to the new
//! image, starts it with its configuration and checks it: the cell must
//! become healthy, accept its configuration and still hold every account
//! the control plane knows. A cell that fails is returned to the image it
//! ran before and the upgrade halts: no other cell is upgraded until an
//! administrator rolls the upgrade back.
//!
//! A rollback (`rollback_cell` jobs) returns every upgraded cell to its
//! previous image. Its data stays as the new version left it; when the
//! previous version cannot read it, the safety backup taken before the
//! upgrade is restored (see INCIDENT_RESPONSE.md).

use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};
use tracing::{info, warn};
use uuid::Uuid;

use super::{ClaimedJob, Completion, Provisioner, Worker, WorkerError, upsert_cell};
use crate::cell_admin::CellAdmin;

/// The longest failure reason kept with a cell or an upgrade.
const MAX_ERROR_CHARS: usize = 500;

/// A mock cell refuses an image whose reference contains this, so the
/// failure path can be exercised without Docker.
pub(crate) const MOCK_FAILING_IMAGE: &str = "mock-fail";

#[derive(Debug, FromRow)]
struct UpgradeCell {
    status: String,
    stage: String,
    from_image: Option<String>,
    upgrade_status: String,
    target_image: String,
    safety_backup: bool,
}

/// What an upgrade job left the cell as.
enum Outcome {
    Upgraded {
        backup_id: Option<Uuid>,
    },
    /// The cell failed and is back on its previous image (or failed to get
    /// back there, `rollback_error`).
    Failed {
        reason: String,
        backup_id: Option<Uuid>,
        rollback_error: Option<String>,
    },
}

impl Worker {
    pub(super) async fn upgrade_cell(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let upgrade_id = job.resource_id.ok_or(WorkerError::MissingResource)?;
        let Some(cell) = self.upgrade_row(upgrade_id, job.tenant_id).await? else {
            return self.finish(job, Completion::silent()).await;
        };
        // A cell already decided (a retried job) is left alone; one that
        // was mid-change when its worker stopped is taken up again.
        if !matches!(cell.status.as_str(), "pending" | "upgrading") {
            return self.finish(job, Completion::silent()).await;
        }
        if cell.status == "pending" {
            let skip = if !matches!(cell.upgrade_status.as_str(), "canary" | "rolling") {
                Some(format!("the upgrade is {}", cell.upgrade_status))
            } else {
                match self.tenant_status(job.tenant_id).await?.as_str() {
                    "active" => None,
                    status => Some(format!("the tenant is {status}")),
                }
            };
            if let Some(reason) = skip {
                return self.skip_cell(job, upgrade_id, &reason).await;
            }
        }

        let current = self.cell_image(job.tenant_id).await?;
        let from = cell.from_image.clone().unwrap_or_else(|| current.clone());
        if cell.status == "pending" {
            sqlx::query(
                r#"
                UPDATE cell_upgrade_cells
                SET status = 'upgrading', from_image = $3, updated_at = now()
                WHERE upgrade_id = $1 AND tenant_id = $2 AND status = 'pending'
                "#,
            )
            .bind(upgrade_id)
            .bind(job.tenant_id)
            .bind(&from)
            .execute(&self.pool)
            .await?;
        }
        if from == cell.target_image {
            return self
                .record_outcome(
                    job,
                    upgrade_id,
                    &cell,
                    &from,
                    Outcome::Upgraded { backup_id: None },
                )
                .await;
        }

        let mut backup_id = None;
        let attempt = async {
            if cell.safety_backup {
                backup_id = Some(self.safety_backup(job, "pre_upgrade").await?);
            }
            self.run_cell_on(job.tenant_id, &cell.target_image).await
        }
        .await;
        let outcome = match attempt {
            Ok(()) => Outcome::Upgraded { backup_id },
            Err(error) => {
                let reason = clip(&error.to_string());
                warn!(
                    tenant_id = %job.tenant_id,
                    %upgrade_id,
                    image = cell.target_image,
                    error = reason,
                    "cell upgrade failed; returning the cell to its previous image"
                );
                let rollback_error = self
                    .run_cell_on(job.tenant_id, &from)
                    .await
                    .err()
                    .map(|error| clip(&error.to_string()));
                Outcome::Failed {
                    reason,
                    backup_id,
                    rollback_error,
                }
            }
        };
        self.record_outcome(job, upgrade_id, &cell, &from, outcome)
            .await
    }

    pub(super) async fn rollback_cell(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let upgrade_id = job.resource_id.ok_or(WorkerError::MissingResource)?;
        let Some(cell) = self.upgrade_row(upgrade_id, job.tenant_id).await? else {
            return self.finish(job, Completion::silent()).await;
        };
        if cell.upgrade_status != "rolling_back"
            || !matches!(
                cell.status.as_str(),
                "upgraded" | "rolling_back" | "rollback_failed"
            )
        {
            let mut tx = self.pool.begin().await?;
            lock_upgrade(&mut tx, upgrade_id).await?;
            self.advance(&mut tx, upgrade_id).await?;
            self.complete(&mut tx, job, Completion::silent()).await?;
            tx.commit().await?;
            return Ok(());
        }
        let from = cell
            .from_image
            .clone()
            .ok_or(WorkerError::MissingPayload("from_image"))?;
        sqlx::query(
            r#"
            UPDATE cell_upgrade_cells SET status = 'rolling_back', updated_at = now()
            WHERE upgrade_id = $1 AND tenant_id = $2
            "#,
        )
        .bind(upgrade_id)
        .bind(job.tenant_id)
        .execute(&self.pool)
        .await?;
        let tenant_status = self.tenant_status(job.tenant_id).await?;
        let result = match tenant_status.as_str() {
            "active" => self.run_cell_on(job.tenant_id, &from).await,
            // A stopped cell starts on the previous image when resumed.
            _ => self.pin_image(job.tenant_id, &from).await,
        };
        let error = result.err().map(|error| clip(&error.to_string()));

        let mut tx = self.pool.begin().await?;
        lock_upgrade(&mut tx, upgrade_id).await?;
        sqlx::query(
            r#"
            UPDATE cell_upgrade_cells SET status = $3, error = $4, updated_at = now()
            WHERE upgrade_id = $1 AND tenant_id = $2
            "#,
        )
        .bind(upgrade_id)
        .bind(job.tenant_id)
        .bind(if error.is_none() {
            "rolled_back"
        } else {
            "rollback_failed"
        })
        .bind(&error)
        .execute(&mut *tx)
        .await?;
        let metadata = json!({
            "upgradeId": upgrade_id,
            "fromImage": cell.target_image,
            "toImage": from,
            "tenantStatus": tenant_status,
            "error": error,
        });
        let action = if error.is_none() {
            "tenant.cell_upgrade_rolled_back"
        } else {
            "tenant.cell_upgrade_rollback_failed"
        };
        self.advance(&mut tx, upgrade_id).await?;
        self.complete(&mut tx, job, Completion::with(action, metadata))
            .await?;
        tx.commit().await?;
        match error {
            None => {
                info!(tenant_id = %job.tenant_id, %upgrade_id, image = from, "cell rolled back")
            }
            Some(error) => {
                warn!(tenant_id = %job.tenant_id, %upgrade_id, error, "cell rollback failed")
            }
        }
        Ok(())
    }

    async fn upgrade_row(
        &self,
        upgrade_id: Uuid,
        tenant_id: Uuid,
    ) -> Result<Option<UpgradeCell>, WorkerError> {
        Ok(sqlx::query_as::<_, UpgradeCell>(
            r#"
            SELECT c.status, c.stage, c.from_image, u.status AS upgrade_status,
                   u.target_image, u.safety_backup
            FROM cell_upgrade_cells c JOIN cell_upgrades u ON u.id = c.upgrade_id
            WHERE c.upgrade_id = $1 AND c.tenant_id = $2
            "#,
        )
        .bind(upgrade_id)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    async fn skip_cell(
        &self,
        job: &ClaimedJob,
        upgrade_id: Uuid,
        reason: &str,
    ) -> Result<(), WorkerError> {
        let mut tx = self.pool.begin().await?;
        lock_upgrade(&mut tx, upgrade_id).await?;
        sqlx::query(
            r#"
            UPDATE cell_upgrade_cells SET status = 'skipped', error = $3, updated_at = now()
            WHERE upgrade_id = $1 AND tenant_id = $2 AND status = 'pending'
            "#,
        )
        .bind(upgrade_id)
        .bind(job.tenant_id)
        .bind(reason)
        .execute(&mut *tx)
        .await?;
        self.advance(&mut tx, upgrade_id).await?;
        self.complete(
            &mut tx,
            job,
            Completion::with(
                "tenant.cell_upgrade_skipped",
                json!({"upgradeId": upgrade_id, "reason": reason}),
            ),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn record_outcome(
        &self,
        job: &ClaimedJob,
        upgrade_id: Uuid,
        cell: &UpgradeCell,
        from: &str,
        outcome: Outcome,
    ) -> Result<(), WorkerError> {
        let mut tx = self.pool.begin().await?;
        lock_upgrade(&mut tx, upgrade_id).await?;
        let (status, error, backup_id, action, metadata) = match &outcome {
            Outcome::Upgraded { backup_id } => (
                "upgraded",
                None,
                *backup_id,
                "tenant.cell_upgraded",
                json!({
                    "upgradeId": upgrade_id,
                    "stage": cell.stage,
                    "fromImage": from,
                    "toImage": cell.target_image,
                    "backupId": backup_id,
                }),
            ),
            Outcome::Failed {
                reason,
                backup_id,
                rollback_error,
            } => {
                let error = match rollback_error {
                    None => reason.clone(),
                    Some(rollback) => clip(&format!("{reason}; rollback: {rollback}")),
                };
                (
                    if rollback_error.is_none() {
                        "rolled_back"
                    } else {
                        "rollback_failed"
                    },
                    Some(error),
                    *backup_id,
                    "tenant.cell_upgrade_failed",
                    json!({
                        "upgradeId": upgrade_id,
                        "stage": cell.stage,
                        "fromImage": from,
                        "toImage": cell.target_image,
                        "backupId": backup_id,
                        "error": reason,
                        "rolledBack": rollback_error.is_none(),
                        "rollbackError": rollback_error,
                    }),
                )
            }
        };
        sqlx::query(
            r#"
            UPDATE cell_upgrade_cells
            SET status = $3, error = $4, backup_id = COALESCE($5, backup_id), updated_at = now()
            WHERE upgrade_id = $1 AND tenant_id = $2
            "#,
        )
        .bind(upgrade_id)
        .bind(job.tenant_id)
        .bind(status)
        .bind(&error)
        .bind(backup_id)
        .execute(&mut *tx)
        .await?;
        if let Outcome::Failed { reason, .. } = &outcome {
            // One failed cell stops the upgrade: nothing else is upgraded
            // until an administrator rolls it back.
            let halted = sqlx::query(
                r#"
                UPDATE cell_upgrades
                SET status = 'halted', error = $2, version = version + 1, updated_at = now()
                WHERE id = $1 AND status IN ('canary', 'rolling')
                "#,
            )
            .bind(upgrade_id)
            .bind(clip(&format!(
                "cell of tenant {} failed: {reason}",
                job.tenant_id
            )))
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if halted > 0 {
                platform_audit(
                    &mut tx,
                    &self.worker_id,
                    "cell_upgrade.halted",
                    upgrade_id,
                    json!({"tenantId": job.tenant_id, "image": cell.target_image, "error": reason}),
                )
                .await?;
            }
        }
        self.advance(&mut tx, upgrade_id).await?;
        self.complete(&mut tx, job, Completion::with(action, metadata))
            .await?;
        tx.commit().await?;
        match outcome {
            Outcome::Upgraded { .. } => info!(
                tenant_id = %job.tenant_id,
                %upgrade_id,
                image = cell.target_image,
                "cell upgraded"
            ),
            Outcome::Failed { .. } => warn!(
                tenant_id = %job.tenant_id,
                %upgrade_id,
                "cell upgrade failed; the upgrade is halted"
            ),
        }
        Ok(())
    }

    /// Moves the upgrade on once none of its cells is still in progress:
    /// canaries done, fleet done or rollback done.
    async fn advance(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        upgrade_id: Uuid,
    ) -> Result<(), WorkerError> {
        let moved: Option<(String, String)> = sqlx::query_as(
            r#"
            UPDATE cell_upgrades u
            SET status = CASE u.status
                    WHEN 'canary' THEN 'awaiting_promotion'
                    WHEN 'rolling' THEN 'completed'
                    ELSE 'rolled_back' END,
                canary_completed_at = CASE WHEN u.status = 'canary' THEN now()
                    ELSE u.canary_completed_at END,
                finished_at = CASE WHEN u.status = 'canary' THEN u.finished_at ELSE now() END,
                version = u.version + 1,
                updated_at = now()
            WHERE u.id = $1 AND u.status IN ('canary', 'rolling', 'rolling_back')
              AND NOT EXISTS (
                  SELECT 1 FROM cell_upgrade_cells c
                  WHERE c.upgrade_id = u.id
                    AND (c.status IN ('pending', 'upgrading', 'rolling_back')
                         -- Each has its rollback job queued.
                         OR (u.status = 'rolling_back' AND c.status = 'upgraded'))
              )
            RETURNING u.status, u.target_image
            "#,
        )
        .bind(upgrade_id)
        .fetch_optional(&mut **tx)
        .await?;
        if let Some((status, image)) = moved {
            let action = match status.as_str() {
                "awaiting_promotion" => "cell_upgrade.canary_completed",
                "completed" => "cell_upgrade.completed",
                _ => "cell_upgrade.rolled_back",
            };
            let counts: Value = sqlx::query_scalar(
                r#"
                SELECT COALESCE(jsonb_object_agg(status, n), '{}'::jsonb)
                FROM (SELECT status, count(*) AS n FROM cell_upgrade_cells
                      WHERE upgrade_id = $1 GROUP BY status) counted
                "#,
            )
            .bind(upgrade_id)
            .fetch_one(&mut **tx)
            .await?;
            platform_audit(
                tx,
                &self.worker_id,
                action,
                upgrade_id,
                json!({"image": image, "cells": counts}),
            )
            .await?;
            info!(%upgrade_id, status, "cell upgrade moved on");
        }
        Ok(())
    }

    async fn pin_image(&self, tenant_id: Uuid, image: &str) -> Result<(), WorkerError> {
        sqlx::query("UPDATE tenants SET cell_image = $2 WHERE id = $1")
            .bind(tenant_id)
            .bind(image)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Pins the cell to `image`, starts it there with its configuration
    /// and checks it.
    async fn run_cell_on(&self, tenant_id: Uuid, image: &str) -> Result<(), WorkerError> {
        self.pin_image(tenant_id, image).await?;
        match &self.provisioner {
            Provisioner::Docker(docker) => {
                let secret = self.cell_admin_secret(tenant_id).await?;
                let slug = self.tenant_slug(tenant_id).await?;
                let (policy, _, purge_trash) = self.mail_policy(tenant_id).await?;
                let (sso, sso_generation, _) = self.sso(tenant_id).await?;
                // The new store issues its own tokens.
                self.tokens
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&tenant_id);
                let runtime = self
                    .start_configured_cell(
                        docker,
                        tenant_id,
                        &slug,
                        &secret,
                        image,
                        &policy,
                        purge_trash,
                        (sso_generation > 0).then_some(&sso),
                    )
                    .await?;
                let mut tx = self.pool.begin().await?;
                upsert_cell(&mut tx, tenant_id, "docker", "ready", &runtime).await?;
                tx.commit().await?;
                self.check_accounts(tenant_id).await
            }
            Provisioner::Mock if image.contains(MOCK_FAILING_IMAGE) => Err(
                WorkerError::UpgradeCheck("the mock cell refuses this image".to_owned()),
            ),
            Provisioner::Mock => Ok(()),
            Provisioner::Disabled => Err(WorkerError::ProvisionerDisabled),
        }
    }

    /// The cell still holds every account the control plane gave it: the
    /// new version read the store.
    async fn check_accounts(&self, tenant_id: Uuid) -> Result<(), WorkerError> {
        let admin = self.cell_admin(tenant_id).await?;
        if matches!(admin, CellAdmin::Mock) {
            return Ok(());
        }
        let present: std::collections::HashSet<String> = admin
            .list_accounts()
            .await?
            .into_iter()
            .map(|account| account.cell_object_id)
            .collect();
        let expected: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT cell_object_id FROM mailboxes
            WHERE tenant_id = $1 AND cell_object_id IS NOT NULL
              AND status IN ('active', 'disabled')
            "#,
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;
        let missing = expected.iter().filter(|id| !present.contains(*id)).count();
        if missing > 0 {
            return Err(WorkerError::UpgradeCheck(format!(
                "{missing} of {} accounts are missing from the cell",
                expected.len()
            )));
        }
        Ok(())
    }
}

/// Serializes the upgrade's bookkeeping: a cell's outcome and the check
/// whether the stage is done happen under this lock, so two cells
/// finishing together cannot both miss that the stage is done.
async fn lock_upgrade(
    tx: &mut Transaction<'_, Postgres>,
    upgrade_id: Uuid,
) -> Result<(), WorkerError> {
    sqlx::query("SELECT id FROM cell_upgrades WHERE id = $1 FOR UPDATE")
        .bind(upgrade_id)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(())
}

async fn platform_audit(
    tx: &mut Transaction<'_, Postgres>,
    worker_id: &str,
    action: &str,
    upgrade_id: Uuid,
    metadata: Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        INSERT INTO audit_events
            (id, tenant_id, actor_id, action, resource_type, resource_id, metadata)
        VALUES ($1, NULL, $2, $3, 'cell_upgrade', $4, $5)
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(format!("system:{worker_id}"))
    .bind(action)
    .bind(upgrade_id.to_string())
    .bind(metadata)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn clip(text: &str) -> String {
    text.chars().take(MAX_ERROR_CHARS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_reasons_are_clipped() {
        assert_eq!(clip(&"é".repeat(600)).chars().count(), MAX_ERROR_CHARS);
        assert_eq!(clip("short"), "short");
    }
}
