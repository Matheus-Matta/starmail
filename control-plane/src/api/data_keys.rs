//! Tenant data keys, for platform administrators.
//!
//! * `GET /v1/tenants/{tenant_id}/data-key`: its generation, rotation state
//!   and how many of its values are not yet under the current key.
//! * `POST /v1/tenants/{tenant_id}/data-key/rotate`: ask for a new key (for
//!   example after a host that ran the tenant may have been compromised).
//!
//! No key material is ever returned. See `crate::keys` for the rotation.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{auth::Actor, error::ApiError, rbac};

use super::{AppState, tenants::insert_audit};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/tenants/{tenant_id}/data-key", get(get_one))
        .route("/tenants/{tenant_id}/data-key/rotate", post(rotate))
}

#[derive(Debug, FromRow, Serialize)]
#[serde(rename_all = "camelCase")]
struct DataKey {
    generation: i32,
    /// Kept while values may still be under it.
    previous_generation: Option<i32>,
    created_at: DateTime<Utc>,
    rotated_at: Option<DateTime<Utc>>,
    /// A rotation is due and not started yet.
    rotation_requested_at: Option<DateTime<Utc>>,
    rotation_reason: Option<String>,
    /// Values of the tenant not under the current key yet.
    values_pending: i64,
    /// Hosts granted the key.
    granted_hosts: Vec<String>,
}

async fn find(state: &AppState, tenant_id: Uuid) -> Result<DataKey, ApiError> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1)")
        .bind(tenant_id)
        .fetch_one(&state.pool)
        .await?;
    if !exists {
        return Err(ApiError::not_found("tenant"));
    }
    state.load_tenant_key(tenant_id).await?;
    sqlx::query_as::<_, DataKey>(
        r#"
        SELECT k.generation, k.previous_generation, k.created_at, k.rotated_at,
               k.rotation_requested_at, k.rotation_reason,
               (SELECT count(*) FROM starmail_tenant_sealed_values(k.tenant_id) AS v (sealed)
                WHERE NOT starts_with(v.sealed, 't2.' || k.generation || '.')) AS values_pending,
               ARRAY(SELECT g.host FROM tenant_key_grants g
                     WHERE g.tenant_id = k.tenant_id ORDER BY g.host) AS granted_hosts
        FROM tenant_keys k WHERE k.tenant_id = $1
        "#,
    )
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found("data key"))
}

async fn get_one(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_platform_admin(&actor)?;
    Ok(Json(json!({"data": find(&state, tenant_id).await?})))
}

/// Queues a rotation; the fleet's maintenance starts it within seconds
/// (after any rotation of this tenant still finishing).
async fn rotate(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_platform_admin(&actor)?;
    find(&state, tenant_id).await?;
    let mut tx = state.pool.begin().await?;
    crate::keys::request_rotation(&mut *tx, tenant_id, crate::keys::rotation_reason::REQUESTED)
        .await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "tenant.data_key_rotation_requested",
        "tenant",
        tenant_id.to_string(),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"data": find(&state, tenant_id).await?})),
    ))
}
