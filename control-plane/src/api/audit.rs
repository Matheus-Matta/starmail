use axum::{
    Json, Router,
    extract::{Query, State},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::ApiError,
    model::AuditEvent,
    rbac::{self, Permission},
};

use super::AppState;

pub fn routes() -> Router<AppState> {
    Router::new().route("/", get(list))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditQuery {
    tenant_id: Option<Uuid>,
}

async fn list(
    State(state): State<AppState>,
    actor: Actor,
    Query(query): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    match query.tenant_id {
        Some(tenant_id) => {
            rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ViewAudit).await?
        }
        None => rbac::require_platform_admin(&actor)?,
    }
    let events = sqlx::query_as::<_, AuditEvent>(
        r#"
        SELECT id, tenant_id, actor_id, action, resource_type, resource_id, metadata, created_at
        FROM audit_events
        WHERE $1::uuid IS NULL OR tenant_id = $1
        ORDER BY created_at DESC
        LIMIT 200
        "#,
    )
    .bind(query.tenant_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({"data": events})))
}
