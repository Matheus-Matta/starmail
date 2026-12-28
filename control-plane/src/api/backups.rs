//! Tenant backups, restores and the backup policy.
//!
//! The API records the request and queues a job; the worker takes the
//! backup (the cell is stopped while its data is copied, then started
//! again), encrypts it under a key of its own and writes it to the backup
//! store. Deleting a backup erases that key at once (cryptographic
//! erasure); the worker removes the file afterwards. A restore replaces the
//! cell's data with the backup's, after taking a safety backup of the
//! current data unless told not to.
//!
//! While any legal hold is active (see `legal_holds`), backups are neither
//! deleted nor expired, and nothing is restored: a restore discards every
//! message received since the backup.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::ApiError,
    idempotency::Key,
    model::{BACKUP_COLUMNS, BACKUP_INTERVAL_HOURS, BACKUP_RETENTION_DAYS, Backup, BackupPolicy},
    rbac::{self, Permission},
    validation,
};

use super::{
    AppState, check_version, expected_version,
    legal_holds::{HoldScope, has_active_hold, refuse_if_held},
    tenants::{etag, find_tenant, insert_audit, insert_job, lock_tenant},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/tenants/{tenant_id}/backup-policy",
            get(get_policy).put(update_policy),
        )
        .route("/tenants/{tenant_id}/backups", get(list).post(create))
        .route(
            "/tenants/{tenant_id}/backups/{backup_id}",
            get(get_one).delete(delete_backup),
        )
        .route(
            "/tenants/{tenant_id}/backups/{backup_id}/restore",
            post(restore),
        )
}

fn describe_policy(policy: &BackupPolicy, legal_hold: bool) -> Value {
    json!({
        "policy": policy,
        "limits": {
            "intervalHours": {"min": BACKUP_INTERVAL_HOURS.0, "max": BACKUP_INTERVAL_HOURS.1},
            "retentionDays": {"min": BACKUP_RETENTION_DAYS.0, "max": BACKUP_RETENTION_DAYS.1},
        },
        // Backups are kept past their expiry while this is true.
        "legalHold": legal_hold,
    })
}

async fn get_policy(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    let (version, policy): (i64, Value) =
        sqlx::query_as("SELECT version, backup_policy FROM tenants WHERE id = $1")
            .bind(tenant_id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| ApiError::not_found("tenant"))?;
    let policy: BackupPolicy = serde_json::from_value(policy).unwrap_or_default();
    let held = has_active_hold(&state.pool, tenant_id).await?;
    Ok((
        etag(version),
        Json(json!({"data": describe_policy(&policy, held)})),
    ))
}

async fn update_policy(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
    Json(policy): Json<BackupPolicy>,
) -> Result<(StatusCode, HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageBackups).await?;
    validation::backup_policy(&policy)?;
    let expected = expected_version(&headers)?;
    let key = Key::from_request(
        &headers,
        "PUT",
        format!("/v1/tenants/{tenant_id}/backup-policy"),
        &(expected, &policy),
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        let version = cached.body["meta"]["version"].as_i64().unwrap_or_default();
        return Ok((cached.status, etag(version), Json(cached.body)));
    }
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    if matches!(tenant.status.as_str(), "deleting" | "deleted") {
        return Err(ApiError::conflict(
            "tenant_not_active",
            format!("the tenant is {}; it cannot be changed", tenant.status),
        ));
    }
    check_version(expected, tenant.version)?;
    let stored = serde_json::to_value(policy).map_err(ApiError::internal)?;
    let version: i64 = sqlx::query_scalar(
        r#"
        UPDATE tenants SET backup_policy = $2, version = version + 1, updated_at = now()
        WHERE id = $1 RETURNING version
        "#,
    )
    .bind(tenant_id)
    .bind(&stored)
    .fetch_one(&mut *tx)
    .await?;
    // The retention governs the backups already taken too.
    let rescheduled = sqlx::query(
        r#"
        UPDATE backups SET expires_at = completed_at + ($2 * interval '1 day')
        WHERE tenant_id = $1 AND status = 'completed'
        "#,
    )
    .bind(tenant_id)
    .bind(policy.retention_days as f64)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "tenant.backup_policy_updated",
        "tenant",
        tenant_id.to_string(),
        json!({"policy": policy, "rescheduledBackups": rescheduled}),
    )
    .await?;
    let held = has_active_hold(&mut *tx, tenant_id).await?;
    let body = json!({
        "data": describe_policy(&policy, held),
        "meta": {"version": version},
    });
    key.finish(&mut tx, &actor, StatusCode::OK, &body).await?;
    tx.commit().await?;
    Ok((StatusCode::OK, etag(version), Json(body)))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListQuery {
    #[serde(default = "default_limit")]
    limit: i64,
    #[serde(default)]
    offset: i64,
    /// Include deleted backups (their record stays for the audit trail).
    #[serde(default)]
    include_deleted: bool,
}

fn default_limit() -> i64 {
    50
}

async fn list(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    find_tenant(&state, tenant_id).await?;
    let limit = query.limit.clamp(1, 200);
    let offset = query.offset.max(0);
    let backups = sqlx::query_as::<_, Backup>(sqlx::AssertSqlSafe(format!(
        r#"
        SELECT {BACKUP_COLUMNS} FROM backups
        WHERE tenant_id = $1 AND ($2 OR status <> 'deleted')
        ORDER BY created_at DESC, id DESC
        LIMIT $3 OFFSET $4
        "#
    )))
    .bind(tenant_id)
    .bind(query.include_deleted)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await?;
    let held = has_active_hold(&state.pool, tenant_id).await?;
    Ok(Json(json!({
        "data": backups,
        "meta": {"limit": limit, "offset": offset, "legalHold": held},
    })))
}

async fn find_backup<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    tenant_id: Uuid,
    backup_id: Uuid,
    lock: bool,
) -> Result<Backup, ApiError> {
    let suffix = if lock { " FOR UPDATE" } else { "" };
    sqlx::query_as::<_, Backup>(sqlx::AssertSqlSafe(format!(
        "SELECT {BACKUP_COLUMNS} FROM backups WHERE tenant_id = $1 AND id = $2{suffix}"
    )))
    .bind(tenant_id)
    .bind(backup_id)
    .fetch_optional(executor)
    .await?
    .ok_or_else(|| ApiError::not_found("backup"))
}

async fn get_one(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, backup_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    let backup = find_backup(&state.pool, tenant_id, backup_id, false).await?;
    Ok(Json(json!({"data": backup})))
}

/// The tenant has a cell whose data can be copied.
async fn require_cell(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
) -> Result<(), ApiError> {
    let cell: Option<String> = sqlx::query_scalar("SELECT status FROM cells WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_optional(&mut **tx)
        .await?;
    match cell.as_deref() {
        Some("ready" | "suspended") => Ok(()),
        _ => Err(ApiError::conflict(
            "cell_not_ready",
            "the tenant has no provisioned cell yet",
        )),
    }
}

async fn refuse_if_busy(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
) -> Result<(), ApiError> {
    let busy: Option<String> = sqlx::query_scalar(
        r#"
        SELECT kind FROM jobs
        WHERE tenant_id = $1 AND kind IN ('backup_tenant', 'restore_tenant')
          AND status IN ('pending', 'running')
        LIMIT 1
        "#,
    )
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await?;
    match busy.as_deref() {
        Some("restore_tenant") => Err(ApiError::conflict(
            "restore_in_progress",
            "a restore of this tenant is in progress",
        )),
        Some(_) => Err(ApiError::conflict(
            "backup_in_progress",
            "a backup of this tenant is in progress",
        )),
        None => Ok(()),
    }
}

async fn create(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageBackups).await?;
    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/tenants/{tenant_id}/backups"),
        &json!({}),
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    if !matches!(tenant.status.as_str(), "active" | "suspended") {
        return Err(ApiError::conflict(
            "invalid_tenant_state",
            format!(
                "a backup is not possible while the tenant is {}",
                tenant.status
            ),
        ));
    }
    require_cell(&mut tx, tenant_id).await?;
    refuse_if_busy(&mut tx, tenant_id).await?;
    let backup_id = Uuid::now_v7();
    let backup = sqlx::query_as::<_, Backup>(sqlx::AssertSqlSafe(format!(
        r#"
        INSERT INTO backups (id, tenant_id, trigger, requested_by)
        VALUES ($1, $2, 'manual', $3)
        RETURNING {BACKUP_COLUMNS}
        "#
    )))
    .bind(backup_id)
    .bind(tenant_id)
    .bind(&actor.id)
    .fetch_one(&mut *tx)
    .await?;
    let job_id = insert_job(
        &mut tx,
        tenant_id,
        "backup_tenant",
        Some(backup_id),
        json!({}),
    )
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "tenant.backup_requested",
        "backup",
        backup_id.to_string(),
        json!({"jobId": job_id, "trigger": "manual"}),
    )
    .await?;
    let body = json!({"data": backup, "meta": {"jobId": job_id}});
    key.finish(&mut tx, &actor, StatusCode::ACCEPTED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(body)))
}

async fn delete_backup(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, backup_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageBackups).await?;
    let key = Key::from_request(
        &headers,
        "DELETE",
        format!("/v1/tenants/{tenant_id}/backups/{backup_id}"),
        &json!({}),
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    // The tenant lock orders this after a concurrent hold placement.
    lock_tenant(&mut tx, tenant_id).await?;
    let backup = find_backup(&mut *tx, tenant_id, backup_id, true).await?;
    match backup.status.as_str() {
        "completed" | "failed" => {}
        "deleted" => {
            return Err(ApiError::conflict(
                "backup_deleted",
                "the backup is already deleted",
            ));
        }
        _ => {
            return Err(ApiError::conflict(
                "backup_in_progress",
                "the backup is still being taken",
            ));
        }
    }
    refuse_if_held(&mut tx, tenant_id, HoldScope::Tenant, "deleting a backup").await?;
    let deleted = sqlx::query_as::<_, Backup>(sqlx::AssertSqlSafe(format!(
        r#"
        UPDATE backups
        SET status = 'deleted', sealed_key = NULL, deleted_at = now(), deleted_by = $3
        WHERE tenant_id = $1 AND id = $2
        RETURNING {BACKUP_COLUMNS}
        "#
    )))
    .bind(tenant_id)
    .bind(backup_id)
    .bind(&actor.id)
    .fetch_one(&mut *tx)
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "tenant.backup_deleted",
        "backup",
        backup_id.to_string(),
        json!({"fromStatus": backup.status, "keyErased": true}),
    )
    .await?;
    let body = json!({"data": deleted});
    key.finish(&mut tx, &actor, StatusCode::OK, &body).await?;
    tx.commit().await?;
    Ok((StatusCode::OK, Json(body)))
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestoreRequest {
    /// Back up the current data first (default), so the restore itself can
    /// be undone.
    #[serde(default = "default_true")]
    safety_backup: bool,
}

fn default_true() -> bool {
    true
}

async fn restore(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, backup_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    body: Option<Json<RestoreRequest>>,
) -> Result<(StatusCode, HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageBackups).await?;
    let request = body.map_or(
        RestoreRequest {
            safety_backup: true,
        },
        |Json(request)| request,
    );
    // Destructive for everything since the backup: the tenant's version is
    // required, so the caller has seen its current state.
    let expected = expected_version(&headers)?;
    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/tenants/{tenant_id}/backups/{backup_id}/restore"),
        &(expected, &request),
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        let version = cached.body["meta"]["version"].as_i64().unwrap_or_default();
        return Ok((cached.status, etag(version), Json(cached.body)));
    }
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    check_version(expected, tenant.version)?;
    if tenant.status != "active" {
        return Err(ApiError::conflict(
            "invalid_tenant_state",
            format!("a restore needs an active tenant; it is {}", tenant.status),
        ));
    }
    let backup = find_backup(&mut *tx, tenant_id, backup_id, true).await?;
    if backup.status != "completed" {
        return Err(ApiError::conflict(
            "backup_not_restorable",
            format!(
                "only a completed backup can be restored; it is {}",
                backup.status
            ),
        ));
    }
    refuse_if_held(&mut tx, tenant_id, HoldScope::Tenant, "restoring a backup").await?;
    require_cell(&mut tx, tenant_id).await?;
    refuse_if_busy(&mut tx, tenant_id).await?;
    let version: i64 = sqlx::query_scalar(
        "UPDATE tenants SET version = version + 1, updated_at = now() WHERE id = $1 RETURNING version",
    )
    .bind(tenant_id)
    .fetch_one(&mut *tx)
    .await?;
    let job_id = insert_job(
        &mut tx,
        tenant_id,
        "restore_tenant",
        Some(backup_id),
        json!({"safetyBackup": request.safety_backup}),
    )
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "tenant.restore_requested",
        "backup",
        backup_id.to_string(),
        json!({
            "jobId": job_id,
            "safetyBackup": request.safety_backup,
            "backupCompletedAt": backup.completed_at,
        }),
    )
    .await?;
    let body = json!({
        "data": backup,
        "meta": {"jobId": job_id, "version": version},
    });
    key.finish(&mut tx, &actor, StatusCode::ACCEPTED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, etag(version), Json(body)))
}
