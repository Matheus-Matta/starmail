//! What a tenant must rotate after a derivation-root rotation: webhook
//! endpoints whose secret, and live SCIM tokens that, were issued under a
//! root other than the current one. The console shows it as a banner; the
//! same news reaches the tenant's webhooks as `secrets.rotation_required`
//! and `secrets.invalidated` events.
//!
//! Anyone who may read the tenant sees the counts; the endpoints are listed
//! to those who may see webhooks (`view_audit`) and the tokens to those who
//! manage SCIM (`manage_scim`).

use axum::{
    Json, Router,
    extract::{Path, State},
    routing::get,
};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::ApiError,
    keys,
    rbac::{self, Permission},
};

use super::{AppState, tenants::find_tenant};

pub fn routes() -> Router<AppState> {
    Router::new().route("/tenants/{tenant_id}/secret-notices", get(notices))
}

/// Why a secret is listed: issued under the previous root, it works until
/// that root is retired; under a retired one, it has stopped working.
fn reason(root: Option<&str>, previous: Option<&str>) -> &'static str {
    if root.is_some() && root == previous {
        "previous_root"
    } else {
        "retired_root"
    }
}

async fn notices(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    find_tenant(&state, tenant_id).await?;
    let (current, previous, rotated_at) = keys::root_ids(&state.pool, &state.secrets)
        .await
        .map_err(ApiError::internal)?;

    let endpoints = sqlx::query_as::<_, (Uuid, String, Option<String>, Option<String>)>(
        "SELECT id, url, description, secret_root FROM webhook_endpoints
         WHERE tenant_id = $1 AND secret_root IS DISTINCT FROM $2
         ORDER BY created_at, id",
    )
    .bind(tenant_id)
    .bind(&current)
    .fetch_all(&state.pool)
    .await?;
    let tokens = sqlx::query_as::<_, (Uuid, Option<String>, DateTime<Utc>, Option<String>)>(
        "SELECT id, description, expires_at, root_id FROM scim_tokens
         WHERE tenant_id = $1 AND root_id IS DISTINCT FROM $2
           AND revoked_at IS NULL AND expires_at > now()
         ORDER BY created_at, id",
    )
    .bind(tenant_id)
    .bind(&current)
    .fetch_all(&state.pool)
    .await?;

    let previous = previous.as_deref();
    let counts = json!({
        "webhookEndpoints": endpoints.len(),
        "scimTokens": tokens.len(),
    });
    let action_required = !endpoints.is_empty() || !tokens.is_empty();
    let webhook_endpoints =
        if rbac::tenant_allows(&state.pool, &actor, tenant_id, Permission::ViewAudit).await? {
            json!(
                endpoints
                    .iter()
                    .take(keys::NOTICE_IDS)
                    .map(|(id, url, description, root)| json!({
                        "id": id,
                        "url": url,
                        "description": description,
                        "reason": reason(root.as_deref(), previous),
                    }))
                    .collect::<Vec<_>>()
            )
        } else {
            Value::Null
        };
    let scim_tokens =
        if rbac::tenant_allows(&state.pool, &actor, tenant_id, Permission::ManageScim).await? {
            json!(
                tokens
                    .iter()
                    .take(keys::NOTICE_IDS)
                    .map(|(id, description, expires_at, root)| json!({
                        "id": id,
                        "description": description,
                        "expiresAt": expires_at,
                        "reason": reason(root.as_deref(), previous),
                    }))
                    .collect::<Vec<_>>()
            )
        } else {
            Value::Null
        };
    Ok(Json(json!({"data": {
        "actionRequired": action_required,
        "rotation": match (rotated_at, previous.is_some()) {
            (Some(at), true) => json!({
                "rotatedAt": at,
                "retireBy": keys::root_retire_by(&state.pool).await?,
                "reason": keys::root_rotation_reason(&state.pool).await?.unwrap_or_default(),
            }),
            (Some(at), false) => json!({"rotatedAt": at}),
            (None, _) => Value::Null,
        },
        "counts": counts,
        "webhookEndpoints": webhook_endpoints,
        "scimTokens": scim_tokens,
    }})))
}

#[cfg(test)]
mod tests {
    use super::reason;

    #[test]
    fn a_secret_under_the_previous_root_still_works() {
        assert_eq!(reason(Some("aa"), Some("aa")), "previous_root");
        assert_eq!(reason(Some("aa"), Some("bb")), "retired_root");
        assert_eq!(reason(Some("aa"), None), "retired_root");
        assert_eq!(reason(None, None), "retired_root");
    }
}
