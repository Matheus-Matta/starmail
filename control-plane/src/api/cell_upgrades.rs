//! Cell upgrades for platform administrators: moving cells to a new image,
//! canary cells first.
//!
//! Every cell is pinned to the image it runs (`STARMAIL_DOCKER_IMAGE` only
//! names the image of new cells). An upgrade names a target image (one of
//! the configured, pinned images) and its canary tenants; the worker
//! upgrades those cells first, each after a safety backup, and returns a
//! cell that fails its check to its previous image, halting the upgrade.
//! When every canary is upgraded and has soaked, promotion upgrades every
//! other active cell. A rollback returns every upgraded cell to the image
//! it ran before. See `worker::upgrade`.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{auth::Actor, error::ApiError, idempotency::Key, rbac};

use super::{
    AppState,
    tenants::{insert_audit, insert_job},
};

/// Default and limits of the canary soak, in seconds.
const DEFAULT_SOAK_SECONDS: i32 = 900;
const MAX_SOAK_SECONDS: i32 = 604_800;
const MAX_CANARIES: usize = 10;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/platform/cell-images", get(images))
        .route("/platform/cell-upgrades", get(list).post(create))
        .route("/platform/cell-upgrades/{upgrade_id}", get(get_one))
        .route(
            "/platform/cell-upgrades/{upgrade_id}/promote",
            post(promote),
        )
        .route(
            "/platform/cell-upgrades/{upgrade_id}/rollback",
            post(rollback),
        )
}

#[derive(Debug, FromRow, Serialize)]
#[serde(rename_all = "camelCase")]
struct Upgrade {
    id: Uuid,
    target_image: String,
    status: String,
    safety_backup: bool,
    soak_seconds: i32,
    requested_by: String,
    error: Option<String>,
    canary_completed_at: Option<DateTime<Utc>>,
    promoted_at: Option<DateTime<Utc>>,
    finished_at: Option<DateTime<Utc>>,
    version: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

const UPGRADE_COLUMNS: &str = "id, target_image, status, safety_backup, soak_seconds, \
    requested_by, error, canary_completed_at, promoted_at, finished_at, version, created_at, \
    updated_at";

#[derive(Debug, FromRow, Serialize)]
#[serde(rename_all = "camelCase")]
struct UpgradeCell {
    tenant_id: Uuid,
    stage: String,
    status: String,
    from_image: Option<String>,
    backup_id: Option<Uuid>,
    error: Option<String>,
    updated_at: DateTime<Utc>,
}

/// The images cells run, and the images an upgrade may target.
async fn images(State(state): State<AppState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    rbac::require_platform_admin(&actor)?;
    let cells: Vec<(Option<String>, String, i64)> = sqlx::query_as(
        r#"
        SELECT cell_image, status, count(*) FROM tenants
        WHERE status IN ('provisioning', 'active', 'suspended')
        GROUP BY cell_image, status ORDER BY cell_image, status
        "#,
    )
    .fetch_all(&state.pool)
    .await?;
    let mut by_image: std::collections::BTreeMap<String, Value> = Default::default();
    for (image, status, count) in cells {
        // A tenant whose cell has not started yet is pinned when it does.
        let image = image.unwrap_or_else(|| "unpinned".to_owned());
        by_image.entry(image).or_insert_with(|| json!({}))[status] = json!(count);
    }
    Ok(Json(json!({
        "data": {
            "defaultImage": state.cell_images.first(),
            "allowedImages": state.cell_images.as_ref(),
            "cells": by_image,
        }
    })))
}

async fn list(State(state): State<AppState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    rbac::require_platform_admin(&actor)?;
    let upgrades: Vec<Upgrade> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {UPGRADE_COLUMNS} FROM cell_upgrades ORDER BY created_at DESC LIMIT 50"
    )))
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({ "data": upgrades })))
}

async fn get_one(
    State(state): State<AppState>,
    actor: Actor,
    Path(upgrade_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_platform_admin(&actor)?;
    let mut conn = state.pool.acquire().await?;
    Ok(Json(
        json!({ "data": describe(&mut conn, upgrade_id).await? }),
    ))
}

async fn describe(conn: &mut sqlx::PgConnection, upgrade_id: Uuid) -> Result<Value, ApiError> {
    let upgrade: Upgrade = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {UPGRADE_COLUMNS} FROM cell_upgrades WHERE id = $1"
    )))
    .bind(upgrade_id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| ApiError::not_found("cell upgrade"))?;
    let cells: Vec<UpgradeCell> = sqlx::query_as(
        r#"
        SELECT tenant_id, stage, status, from_image, backup_id, error, updated_at
        FROM cell_upgrade_cells WHERE upgrade_id = $1
        ORDER BY stage, created_at, tenant_id
        "#,
    )
    .bind(upgrade_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut counts = serde_json::Map::new();
    for cell in &cells {
        let count = counts.entry(cell.status.clone()).or_insert(json!(0));
        *count = json!(count.as_i64().unwrap_or(0) + 1);
    }
    let mut value = serde_json::to_value(upgrade).map_err(ApiError::internal)?;
    value["counts"] = Value::Object(counts);
    value["cells"] = serde_json::to_value(cells).map_err(ApiError::internal)?;
    Ok(value)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CreateRequest {
    target_image: String,
    canary_tenant_ids: Vec<Uuid>,
    #[serde(default = "default_true")]
    safety_backup: bool,
    #[serde(default = "default_soak")]
    soak_seconds: i32,
}

fn default_true() -> bool {
    true
}

fn default_soak() -> i32 {
    DEFAULT_SOAK_SECONDS
}

async fn create(
    State(state): State<AppState>,
    actor: Actor,
    headers: HeaderMap,
    Json(request): Json<CreateRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_platform_admin(&actor)?;
    if !state.cell_images.contains(&request.target_image) {
        return Err(ApiError::unprocessable_with(
            "image_not_allowed",
            "the target image is not one of the configured cell images \
             (STARMAIL_DOCKER_IMAGE, STARMAIL_CELL_UPGRADE_IMAGES)",
            json!({"allowedImages": state.cell_images.as_ref()}),
        ));
    }
    let mut canaries = request.canary_tenant_ids.clone();
    canaries.sort();
    canaries.dedup();
    if canaries.is_empty() || canaries.len() > MAX_CANARIES {
        return Err(ApiError::bad_request(
            "invalid_canaries",
            format!("name between 1 and {MAX_CANARIES} canary tenants"),
        ));
    }
    if !(0..=MAX_SOAK_SECONDS).contains(&request.soak_seconds) {
        return Err(ApiError::bad_request(
            "invalid_soak",
            format!("soakSeconds must be between 0 and {MAX_SOAK_SECONDS}"),
        ));
    }
    let key = Key::from_request(&headers, "POST", "/v1/platform/cell-upgrades", &request)?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    refuse_if_open(&mut tx).await?;

    // Each canary is an active tenant with a running cell on another image.
    let found: Vec<(Uuid, String, Option<String>, bool)> = sqlx::query_as(
        r#"
        SELECT t.id, t.status, t.cell_image,
               EXISTS (SELECT 1 FROM cells c WHERE c.tenant_id = t.id AND c.status = 'ready')
        FROM tenants t WHERE t.id = ANY($1)
        FOR UPDATE OF t
        "#,
    )
    .bind(&canaries)
    .fetch_all(&mut *tx)
    .await?;
    let mut refused = Vec::new();
    for tenant_id in &canaries {
        let reason = match found.iter().find(|(id, ..)| id == tenant_id) {
            None => Some("not_found"),
            Some((_, status, ..)) if status != "active" => Some("not_active"),
            Some((.., false)) => Some("no_ready_cell"),
            Some((_, _, image, _)) if image.as_deref() == Some(request.target_image.as_str()) => {
                Some("already_on_image")
            }
            _ => None,
        };
        if let Some(reason) = reason {
            refused.push(json!({"tenantId": tenant_id, "reason": reason}));
        }
    }
    if !refused.is_empty() {
        return Err(ApiError::unprocessable_with(
            "invalid_canaries",
            "every canary must be an active tenant with a ready cell on another image",
            json!({"canaries": refused}),
        ));
    }

    let upgrade_id = Uuid::now_v7();
    sqlx::query(
        r#"
        INSERT INTO cell_upgrades (id, target_image, safety_backup, soak_seconds, requested_by)
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(upgrade_id)
    .bind(&request.target_image)
    .bind(request.safety_backup)
    .bind(request.soak_seconds)
    .bind(&actor.id)
    .execute(&mut *tx)
    .await
    .map_err(open_conflict)?;
    let jobs = enqueue_cells(&mut tx, upgrade_id, &canaries, "canary").await?;
    insert_audit(
        &mut tx,
        &actor,
        None,
        "cell_upgrade.created",
        "cell_upgrade",
        upgrade_id.to_string(),
        json!({
            "targetImage": request.target_image,
            "canaryTenantIds": canaries,
            "safetyBackup": request.safety_backup,
            "soakSeconds": request.soak_seconds,
            "jobIds": jobs,
        }),
    )
    .await?;
    let body = json!({"data": describe(&mut tx, upgrade_id).await?});
    key.finish(&mut tx, &actor, StatusCode::ACCEPTED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(body)))
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PromoteRequest {
    /// Promote before the soak has passed or while critical alerts fire.
    #[serde(default)]
    force: bool,
}

/// Upgrades every other active cell, once the canaries are upgraded, have
/// soaked, and no critical alert fires for them or the platform.
async fn promote(
    State(state): State<AppState>,
    actor: Actor,
    Path(upgrade_id): Path<Uuid>,
    headers: HeaderMap,
    body: Option<Json<PromoteRequest>>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_platform_admin(&actor)?;
    let request = body.map(|Json(request)| request).unwrap_or_default();
    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/platform/cell-upgrades/{upgrade_id}/promote"),
        &request,
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    let (status, target, soaked_for, soak): (String, String, Option<f64>, i32) = sqlx::query_as(
        r#"
        SELECT status, target_image,
               EXTRACT(EPOCH FROM now() - canary_completed_at)::float8, soak_seconds
        FROM cell_upgrades WHERE id = $1 FOR UPDATE
        "#,
    )
    .bind(upgrade_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("cell upgrade"))?;
    if status != "awaiting_promotion" {
        return Err(ApiError::conflict(
            "invalid_upgrade_state",
            format!("an upgrade can be promoted only once its canaries are done; it is {status}"),
        ));
    }
    let soaked_for = soaked_for.unwrap_or(0.0).max(0.0) as i64;
    if !request.force && soaked_for < i64::from(soak) {
        return Err(ApiError::conflict_with(
            "canary_soaking",
            format!("the canaries have run {soaked_for} s of their {soak} s soak"),
            json!({"retryAfterSeconds": (i64::from(soak) - soaked_for).max(1)}),
        ));
    }
    let firing: Vec<(String, Option<Uuid>)> = sqlx::query_as(
        r#"
        SELECT a.name, a.tenant_id FROM alerts a
        WHERE a.status = 'firing' AND a.severity = 'critical'
          AND (a.tenant_id IS NULL OR a.tenant_id IN (
              SELECT tenant_id FROM cell_upgrade_cells WHERE upgrade_id = $1))
        ORDER BY a.name
        "#,
    )
    .bind(upgrade_id)
    .fetch_all(&mut *tx)
    .await?;
    if !request.force && !firing.is_empty() {
        let alerts: Vec<Value> = firing
            .iter()
            .map(|(name, tenant_id)| json!({"name": name, "tenantId": tenant_id}))
            .collect();
        return Err(ApiError::conflict_with(
            "alerts_firing",
            "critical alerts are firing for the canaries or the platform",
            json!({ "alerts": alerts }),
        ));
    }

    // Every other active cell not on the target image. Suspended cells
    // keep their image: an upgrade never starts a stopped cell.
    let fleet: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT t.id FROM tenants t
        WHERE t.status = 'active'
          AND t.cell_image IS DISTINCT FROM $2
          AND EXISTS (SELECT 1 FROM cells c WHERE c.tenant_id = t.id AND c.status = 'ready')
          AND NOT EXISTS (SELECT 1 FROM cell_upgrade_cells u
                          WHERE u.upgrade_id = $1 AND u.tenant_id = t.id)
        ORDER BY t.created_at, t.id
        "#,
    )
    .bind(upgrade_id)
    .bind(&target)
    .fetch_all(&mut *tx)
    .await?;
    let jobs = enqueue_cells(&mut tx, upgrade_id, &fleet, "fleet").await?;
    let next = if fleet.is_empty() {
        "completed"
    } else {
        "rolling"
    };
    sqlx::query(
        r#"
        UPDATE cell_upgrades
        SET status = $2, promoted_at = now(),
            finished_at = CASE WHEN $2 = 'completed' THEN now() END,
            version = version + 1, updated_at = now()
        WHERE id = $1
        "#,
    )
    .bind(upgrade_id)
    .bind(next)
    .execute(&mut *tx)
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        None,
        "cell_upgrade.promoted",
        "cell_upgrade",
        upgrade_id.to_string(),
        json!({
            "targetImage": target,
            "cells": fleet.len(),
            "forced": request.force,
            "soakedSeconds": soaked_for,
            "firingAlerts": firing.len(),
            "jobIds": jobs,
        }),
    )
    .await?;
    let body = json!({"data": describe(&mut tx, upgrade_id).await?});
    key.finish(&mut tx, &actor, StatusCode::ACCEPTED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(body)))
}

/// Returns every upgraded cell to the image it ran before. Cells not
/// upgraded yet are skipped.
async fn rollback(
    State(state): State<AppState>,
    actor: Actor,
    Path(upgrade_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_platform_admin(&actor)?;
    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/platform/cell-upgrades/{upgrade_id}/rollback"),
        &json!({}),
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    let status: String =
        sqlx::query_scalar("SELECT status FROM cell_upgrades WHERE id = $1 FOR UPDATE")
            .bind(upgrade_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| ApiError::not_found("cell upgrade"))?;
    if !matches!(
        status.as_str(),
        "canary" | "awaiting_promotion" | "rolling" | "halted" | "completed"
    ) {
        return Err(ApiError::conflict(
            "invalid_upgrade_state",
            format!("an upgrade that is {status} cannot be rolled back"),
        ));
    }
    if status == "completed" {
        // A completed upgrade released its lock on the fleet: take it again.
        refuse_if_open(&mut tx).await?;
    }
    // Cells being upgraded are rolled back after their upgrade job (a
    // tenant's jobs run in order); pending ones skip their upgrade.
    let cells: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT tenant_id FROM cell_upgrade_cells
        WHERE upgrade_id = $1 AND status IN ('upgraded', 'rollback_failed', 'upgrading')
        ORDER BY created_at, tenant_id
        "#,
    )
    .bind(upgrade_id)
    .fetch_all(&mut *tx)
    .await?;
    let mut jobs = Vec::with_capacity(cells.len());
    for tenant_id in &cells {
        jobs.push(
            insert_job(
                &mut tx,
                *tenant_id,
                "rollback_cell",
                Some(upgrade_id),
                json!({}),
            )
            .await?,
        );
    }
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cell_upgrade_cells WHERE upgrade_id = $1 AND status = 'pending'",
    )
    .bind(upgrade_id)
    .fetch_one(&mut *tx)
    .await?;
    let next = if cells.is_empty() && pending == 0 {
        "rolled_back"
    } else {
        "rolling_back"
    };
    sqlx::query(
        r#"
        UPDATE cell_upgrades
        SET status = $2, finished_at = CASE WHEN $2 = 'rolled_back' THEN now() END,
            version = version + 1, updated_at = now()
        WHERE id = $1
        "#,
    )
    .bind(upgrade_id)
    .bind(next)
    .execute(&mut *tx)
    .await
    .map_err(open_conflict)?;
    insert_audit(
        &mut tx,
        &actor,
        None,
        "cell_upgrade.rollback_requested",
        "cell_upgrade",
        upgrade_id.to_string(),
        json!({"previousStatus": status, "cells": cells.len(), "jobIds": jobs}),
    )
    .await?;
    let body = json!({"data": describe(&mut tx, upgrade_id).await?});
    key.finish(&mut tx, &actor, StatusCode::ACCEPTED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(body)))
}

async fn enqueue_cells(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    upgrade_id: Uuid,
    tenants: &[Uuid],
    stage: &str,
) -> Result<Vec<Uuid>, ApiError> {
    let mut jobs = Vec::with_capacity(tenants.len());
    for tenant_id in tenants {
        sqlx::query(
            "INSERT INTO cell_upgrade_cells (upgrade_id, tenant_id, stage) VALUES ($1, $2, $3)",
        )
        .bind(upgrade_id)
        .bind(tenant_id)
        .bind(stage)
        .execute(&mut **tx)
        .await?;
        jobs.push(insert_job(tx, *tenant_id, "upgrade_cell", Some(upgrade_id), json!({})).await?);
    }
    Ok(jobs)
}

async fn refuse_if_open(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> Result<(), ApiError> {
    let open: Option<(Uuid, String)> = sqlx::query_as(
        r#"
        SELECT id, status FROM cell_upgrades
        WHERE status IN ('canary', 'awaiting_promotion', 'rolling', 'halted', 'rolling_back')
        LIMIT 1
        "#,
    )
    .fetch_optional(&mut **tx)
    .await?;
    match open {
        Some((id, status)) => Err(ApiError::conflict_with(
            "upgrade_in_progress",
            format!("cell upgrade {id} is {status}: finish or roll it back first"),
            json!({"upgradeId": id, "status": status}),
        )),
        None => Ok(()),
    }
}

/// Two requests racing past `refuse_if_open` meet the unique index.
fn open_conflict(error: sqlx::Error) -> ApiError {
    match &error {
        sqlx::Error::Database(db) if db.constraint() == Some("cell_upgrades_one_open_idx") => {
            ApiError::conflict(
                "upgrade_in_progress",
                "another cell upgrade is in progress: finish or roll it back first",
            )
        }
        _ => error.into(),
    }
}
