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
    model::Job,
    rbac::{self, Permission},
};

use super::AppState;

pub fn routes() -> Router<AppState> {
    Router::new().route("/", get(list))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JobsQuery {
    tenant_id: Option<Uuid>,
}

async fn list(
    State(state): State<AppState>,
    actor: Actor,
    Query(query): Query<JobsQuery>,
) -> Result<Json<Value>, ApiError> {
    match query.tenant_id {
        Some(tenant_id) => {
            rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ViewJobs).await?
        }
        None => rbac::require_platform_admin(&actor)?,
    }
    let jobs = sqlx::query_as::<_, Job>(
        r#"
        SELECT id, tenant_id, kind, status, resource_id, attempts, last_error, created_at, updated_at
        FROM jobs
        WHERE $1::uuid IS NULL OR tenant_id = $1
        ORDER BY created_at DESC
        LIMIT 200
        "#,
    )
    .bind(query.tenant_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({"data": jobs})))
}
