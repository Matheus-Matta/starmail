use axum::{Json, Router, extract::State, routing::get};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{auth::Actor, error::ApiError, rbac};

use super::AppState;

pub fn routes() -> Router<AppState> {
    Router::new().route("/", get(me))
}

/// The authenticated actor and what it may do. Clients use this to choose
/// which screens and controls to show; every request is still authorized
/// on its own, so this response grants nothing.
async fn me(State(state): State<AppState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    let bindings = sqlx::query_as::<_, (Uuid, String, String, Uuid, Option<DateTime<Utc>>)>(
        r#"
        SELECT tenant_id, role, kind, id, expires_at
        FROM effective_role_bindings
        WHERE actor_id = $1 AND tenant_id IS NOT NULL
        ORDER BY tenant_id, role
        "#,
    )
    .bind(&actor.id)
    .fetch_all(&state.pool)
    .await?;

    let mut tenants: Vec<(Uuid, Vec<String>, Option<Value>)> = Vec::new();
    for (tenant_id, role, kind, binding_id, expires_at) in bindings {
        let break_glass = (kind == "break_glass")
            .then(|| json!({"bindingId": binding_id, "role": role, "expiresAt": expires_at}));
        match tenants.last_mut() {
            Some((last, roles, current)) if *last == tenant_id => {
                roles.push(role);
                if current.is_none() {
                    *current = break_glass;
                }
            }
            _ => tenants.push((tenant_id, vec![role], break_glass)),
        }
    }
    let tenants: Vec<Value> = tenants
        .into_iter()
        .map(|(tenant_id, roles, break_glass)| {
            let permissions = rbac::permissions_for(roles.iter().map(String::as_str));
            json!({
                "tenantId": tenant_id,
                "roles": roles,
                "permissions": permissions,
                "breakGlass": break_glass,
            })
        })
        .collect();

    Ok(Json(json!({"data": {
        "actorId": actor.id,
        "platformAdmin": actor.platform_admin,
        "platformSupport": actor.platform_support,
        "tenants": tenants,
    }})))
}
