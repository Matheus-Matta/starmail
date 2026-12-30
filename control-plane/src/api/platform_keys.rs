//! Key rotation for platform administrators: master-key re-sealing progress
//! and derivation-root rotation.

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    api::{AppState, tenants::insert_audit},
    auth::Actor,
    error::ApiError,
    idempotency::Key,
    keys::{self, RootRotationError},
    rbac,
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/platform/keys", get(key_status))
        .route("/platform/keys/root/rotate", post(rotate_root))
        .route("/platform/keys/root/retire", post(retire_root))
}

/// Which master keys are configured and how many stored values each one
/// sealed, and the derivation roots. Ids are public fingerprints; no key
/// material is returned.
async fn key_status(State(state): State<AppState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    rbac::require_platform_admin(&actor)?;
    let status = keys::status(&state.pool, &state.secrets).await?;
    let root = keys::root_status(&state.pool, &state.secrets)
        .await
        .map_err(ApiError::internal)?;
    let mut data = serde_json::to_value(status).map_err(ApiError::internal)?;
    data["root"] = serde_json::to_value(root).map_err(ApiError::internal)?;
    Ok(Json(json!({ "data": data })))
}

/// Tenant event: secrets issued under the previous root keep working until
/// it is retired, and should be rotated before then.
pub const ROTATION_REQUIRED: &str = "secrets.rotation_required";
/// Tenant event: a forced retirement ended secrets issued under that root.
pub const INVALIDATED: &str = "secrets.invalidated";

/// Tells every live tenant with secrets issued under `root_id` which ones,
/// in a tenant audit event: its webhooks receive it (as any audit event) and
/// its console shows the notice (`GET /v1/tenants/{id}/secret-notices`).
/// Returns how many tenants were told.
async fn notify_tenants(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: &Actor,
    action: &str,
    root_id: &str,
    extra: Value,
) -> Result<usize, ApiError> {
    let tenants = keys::secrets_under(&mut **tx, root_id).await?;
    for tenant in &tenants {
        let mut metadata = json!({
            "webhookEndpoints": tenant.webhook_endpoints.len(),
            "scimTokens": tenant.scim_tokens.len(),
            "webhookEndpointIds": tenant.webhook_endpoints.iter().take(keys::NOTICE_IDS).collect::<Vec<_>>(),
            "scimTokenIds": tenant.scim_tokens.iter().take(keys::NOTICE_IDS).collect::<Vec<_>>(),
            "notice": format!("/v1/tenants/{}/secret-notices", tenant.tenant_id),
        });
        if let (Some(target), Value::Object(fields)) = (metadata.as_object_mut(), &extra) {
            target.extend(fields.clone());
        }
        insert_audit(
            tx,
            actor,
            Some(tenant.tenant_id),
            action,
            "derivation_root",
            root_id.to_owned(),
            metadata,
        )
        .await?;
    }
    Ok(tenants.len())
}

fn rotation_error(error: RootRotationError) -> ApiError {
    match error {
        RootRotationError::InProgress => ApiError::conflict(
            "root_rotation_in_progress",
            "a root rotation is already in progress: retire the previous root first",
        ),
        RootRotationError::NotRotating => {
            ApiError::conflict("no_previous_root", "no root rotation is in progress")
        }
        RootRotationError::Settling { elapsed, settle } => ApiError::conflict_with(
            "root_rotation_settling",
            format!("the root was rotated {elapsed} s ago; it can be retired after {settle} s"),
            json!({"retryAfterSeconds": settle.saturating_sub(elapsed).max(1)}),
        ),
        RootRotationError::HasDependents(dependents) => ApiError::conflict_with(
            "root_has_dependents",
            "webhook secrets or SCIM tokens issued under the previous root are still in use; \
             have their tenants rotate them, or retire with force",
            json!({ "dependents": dependents }),
        ),
        RootRotationError::Key(error) => ApiError::internal(error),
    }
}

/// Makes a new random derivation root current. The previous root keeps
/// working for what was issued under it until it is retired.
async fn rotate_root(
    State(state): State<AppState>,
    actor: Actor,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_platform_admin(&actor)?;
    let key = Key::from_request(
        &headers,
        "POST",
        "/v1/platform/keys/root/rotate",
        &json!({}),
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    let (root, previous) = keys::rotate_root(&mut tx, &state.secrets)
        .await
        .map_err(rotation_error)?;
    let root_id = crate::crypto::root_id(&root);
    let previous_id = crate::crypto::root_id(&previous);
    let notified = notify_tenants(
        &mut tx,
        &actor,
        ROTATION_REQUIRED,
        &previous_id,
        json!({"rotatedRootId": previous_id, "currentRootId": root_id}),
    )
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        None,
        "platform.root_rotated",
        "derivation_root",
        root_id.clone(),
        json!({"previousRootId": previous_id, "tenantsNotified": notified}),
    )
    .await?;
    let body = json!({"data": {
        "currentRootId": root_id,
        "previousRootId": previous_id,
        "tenantsNotified": notified,
    }});
    key.finish(&mut tx, &actor, StatusCode::OK, &body).await?;
    tx.commit().await?;
    // This process at once; the others within keys::ROOT_REFRESH.
    state.secrets.set_roots(&root, Some(&previous));
    if let Err(error) = keys::refresh_roots(&state.pool, &state.secrets).await {
        tracing::error!(%error, "recording the new audit signing key failed");
    }
    Ok((StatusCode::OK, Json(body)))
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetireRequest {
    /// Retire even though secrets issued under the previous root are still
    /// in use: those webhook endpoints stop delivering and those SCIM
    /// tokens stop working.
    #[serde(default)]
    force: bool,
}

/// Drops the previous derivation root.
async fn retire_root(
    State(state): State<AppState>,
    actor: Actor,
    headers: HeaderMap,
    body: Option<Json<RetireRequest>>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_platform_admin(&actor)?;
    let request = body.map(|Json(request)| request).unwrap_or_default();
    let key = Key::from_request(&headers, "POST", "/v1/platform/keys/root/retire", &request)?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    let (current, retired_id, dependents) =
        keys::retire_root(&mut tx, &state.secrets, request.force)
            .await
            .map_err(rotation_error)?;
    // Only a forced retirement leaves anything behind: tell those tenants
    // what stopped working.
    let notified = notify_tenants(
        &mut tx,
        &actor,
        INVALIDATED,
        &retired_id,
        json!({"retiredRootId": retired_id}),
    )
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        None,
        "platform.root_retired",
        "derivation_root",
        retired_id.clone(),
        json!({
            "force": request.force,
            "webhookEndpoints": dependents.webhook_endpoints,
            "scimTokens": dependents.scim_tokens,
            "tenantsNotified": notified,
        }),
    )
    .await?;
    let body = json!({"data": {
        "currentRootId": crate::crypto::root_id(&current),
        "retiredRootId": retired_id,
        "dependents": dependents,
        "tenantsNotified": notified,
    }});
    key.finish(&mut tx, &actor, StatusCode::OK, &body).await?;
    tx.commit().await?;
    state.secrets.set_roots(&current, None);
    Ok((StatusCode::OK, Json(body)))
}
