//! Key rotation for platform administrators: master-key re-sealing progress
//! and derivation-root rotation.

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    api::{AppState, tenants::insert_audit},
    auth::Actor,
    crypto::SecretBox,
    error::ApiError,
    idempotency::Key,
    keys::{self, RootRotationError, RotationReason},
    notify::{self, RootNotice, RootStage},
    rbac,
};

/// How long tenants have to rotate after a root rotation, unless the
/// request sets `retireBy`.
pub const DEFAULT_RETIRE_AFTER_DAYS: i64 = 30;
/// The default when the root may have leaked (`reason: compromise`).
pub const COMPROMISE_RETIRE_AFTER_HOURS: i64 = 24;
/// The furthest `retireBy` may be.
pub const MAX_RETIRE_AFTER_DAYS: i64 = 365;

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
/// Tenants with security contacts are also sent `stage`'s e-mail (queued
/// here, sent by the fleet's workers). Returns how many tenants were told
/// and how many of them by e-mail.
#[allow(clippy::too_many_arguments)]
async fn notify_tenants(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: &Actor,
    action: &str,
    root_id: &str,
    extra: Value,
    stage: RootStage,
    retire_by: Option<DateTime<Utc>>,
    reason: RotationReason,
    api_url: Option<&str>,
) -> Result<(usize, usize), ApiError> {
    let tenants = keys::secrets_under(&mut **tx, root_id).await?;
    let mut emailed = 0;
    for tenant in &tenants {
        let mut metadata = json!({
            "webhookEndpoints": tenant.webhook_endpoints.len(),
            "scimTokens": tenant.scim_tokens.len(),
            "webhookEndpointIds": tenant.webhook_endpoints.iter().take(keys::NOTICE_IDS).collect::<Vec<_>>(),
            "scimTokenIds": tenant.scim_tokens.iter().take(keys::NOTICE_IDS).collect::<Vec<_>>(),
            "notice": format!("/v1/tenants/{}/secret-notices", tenant.tenant_id),
        });
        if let Some(at) = retire_by {
            metadata["retireBy"] = json!(at);
        }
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
        if queue_root_notice(tx, tenant, stage, root_id, retire_by, reason, api_url).await? {
            emailed += 1;
        }
    }
    Ok((tenants.len(), emailed))
}

/// Queues one tenant's e-mail about a root rotation; `false` when it has no
/// security contacts or was told this before.
async fn queue_root_notice(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &keys::TenantSecretsUnder,
    stage: RootStage,
    root_id: &str,
    retire_by: Option<DateTime<Utc>>,
    reason: RotationReason,
    api_url: Option<&str>,
) -> Result<bool, ApiError> {
    let Some((slug, display_name)) = sqlx::query_as::<_, (String, String)>(
        "SELECT slug, display_name FROM tenants WHERE id = $1",
    )
    .bind(tenant.tenant_id)
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Ok(false);
    };
    let notice = RootNotice {
        stage,
        tenant_id: tenant.tenant_id,
        slug: &slug,
        display_name: &display_name,
        root_id,
        retire_by,
        urgent: reason == RotationReason::Compromise,
        webhook_endpoints: tenant.webhook_endpoints.len(),
        scim_tokens: tenant.scim_tokens.len(),
        api_url,
    }
    .notice();
    Ok(notify::queue(&mut **tx, &notice).await?)
}

/// The fleet worker's reminders during a rotation: a week and a day before
/// the previous root is retired, to the security contacts of each tenant
/// still holding secrets issued under it. Returns how many were queued.
pub async fn queue_root_reminders(
    pool: &sqlx::PgPool,
    secrets: &SecretBox,
    api_url: Option<&str>,
) -> Result<usize, ApiError> {
    let mut tx = pool.begin().await?;
    let Some(retire_by) = keys::root_retire_by(&mut *tx).await? else {
        return Ok(0);
    };
    let (_, previous, rotated_at) = keys::root_ids(pool, secrets)
        .await
        .map_err(ApiError::internal)?;
    let (Some(previous), Some(rotated_at)) = (previous, rotated_at) else {
        return Ok(0);
    };
    let now = Utc::now();
    let Some(stage) = RootStage::reminder(retire_by - rotated_at, retire_by - now) else {
        return Ok(0);
    };
    let reason = keys::root_rotation_reason(&mut *tx)
        .await?
        .unwrap_or_default();
    let mut queued = 0;
    for tenant in keys::secrets_under(&mut *tx, &previous).await? {
        if queue_root_notice(
            &mut tx,
            &tenant,
            stage,
            &previous,
            Some(retire_by),
            reason,
            api_url,
        )
        .await?
        {
            queued += 1;
        }
    }
    tx.commit().await?;
    Ok(queued)
}

/// The fleet worker's side of a rotation deadline: once `retire_by` has
/// passed, the previous root is retired with force, and the tenants still
/// holding secrets issued under it are told they stopped working. Returns
/// the retirement's result when it retired one.
pub async fn retire_overdue_root(
    pool: &sqlx::PgPool,
    secrets: &SecretBox,
    worker_id: &str,
    api_url: Option<&str>,
) -> Result<Option<Value>, ApiError> {
    let due = keys::root_retire_by(pool)
        .await?
        .is_some_and(|at| at <= Utc::now());
    if !due {
        return Ok(None);
    }
    let actor = Actor {
        id: format!("system:{worker_id}"),
        platform_admin: true,
        platform_support: false,
    };
    let mut tx = pool.begin().await?;
    // Checked again under the roots' lock, inside `retire`: another worker
    // or an administrator may have retired it meanwhile.
    match retire(&mut tx, secrets, &actor, true, true, api_url).await {
        Ok((current, body)) => {
            tx.commit().await?;
            secrets.set_roots(&current, None);
            Ok(Some(body))
        }
        Err(RetireError::Rotation(RootRotationError::NotRotating)) => Ok(None),
        Err(RetireError::Rotation(error)) => Err(rotation_error(error)),
        Err(RetireError::Api(error)) => Err(error),
    }
}

enum RetireError {
    Rotation(RootRotationError),
    Api(ApiError),
}

impl From<ApiError> for RetireError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

/// Retires the previous root in `tx`, tells the tenants a forced retirement
/// left behind, and records it. Returns the current root and the response.
async fn retire(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    secrets: &SecretBox,
    actor: &Actor,
    force: bool,
    deadline: bool,
    api_url: Option<&str>,
) -> Result<([u8; 32], Value), RetireError> {
    let retire_by = keys::root_retire_by(&mut **tx)
        .await
        .map_err(|error| RetireError::Api(error.into()))?;
    if deadline && retire_by.is_none_or(|at| at > Utc::now()) {
        return Err(RetireError::Rotation(RootRotationError::NotRotating));
    }
    let (current, retired_id, dependents) = keys::retire_root(tx, secrets, force)
        .await
        .map_err(RetireError::Rotation)?;
    // Only a forced retirement leaves anything behind: tell those tenants
    // what stopped working.
    let (notified, emailed) = notify_tenants(
        tx,
        actor,
        INVALIDATED,
        &retired_id,
        json!({"retiredRootId": retired_id}),
        RootStage::Invalidated,
        None,
        RotationReason::Routine,
        api_url,
    )
    .await?;
    insert_audit(
        tx,
        actor,
        None,
        "platform.root_retired",
        "derivation_root",
        retired_id.clone(),
        json!({
            "force": force,
            "deadline": deadline,
            "retireBy": retire_by,
            "webhookEndpoints": dependents.webhook_endpoints,
            "scimTokens": dependents.scim_tokens,
            "tenantsNotified": notified,
            "tenantsEmailed": emailed,
        }),
    )
    .await?;
    let body = json!({"data": {
        "currentRootId": crate::crypto::root_id(&current),
        "retiredRootId": retired_id,
        "dependents": dependents,
        "tenantsNotified": notified,
        "tenantsEmailed": emailed,
    }});
    Ok((current, body))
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
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RotateRequest {
    /// When the previous root is retired, with force, if it has not been
    /// retired before: from two minutes to a year ahead (default 30 days).
    #[serde(default)]
    retire_by: Option<DateTime<Utc>>,
    /// `compromise` when the root may have leaked: the deadline defaults to
    /// a day and the notices are marked urgent. Default `routine`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<RotationReason>,
}

/// The rotation's deadline: `requested`, or the default, within bounds.
fn retire_by(
    requested: Option<DateTime<Utc>>,
    reason: RotationReason,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>, ApiError> {
    let earliest = now + chrono::Duration::seconds(keys::ROOT_SETTLE.as_secs() as i64);
    let latest = now + chrono::Duration::days(MAX_RETIRE_AFTER_DAYS);
    let default = match reason {
        RotationReason::Routine => chrono::Duration::days(DEFAULT_RETIRE_AFTER_DAYS),
        RotationReason::Compromise => chrono::Duration::hours(COMPROMISE_RETIRE_AFTER_HOURS),
    };
    let at = requested.unwrap_or(now + default);
    if at < earliest || at > latest {
        return Err(ApiError::bad_request(
            "invalid_retire_by",
            format!(
                "retireBy must be between {} s and {MAX_RETIRE_AFTER_DAYS} days from now",
                keys::ROOT_SETTLE.as_secs()
            ),
        ));
    }
    Ok(at)
}

async fn rotate_root(
    State(state): State<AppState>,
    actor: Actor,
    headers: HeaderMap,
    body: Option<Json<RotateRequest>>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_platform_admin(&actor)?;
    let request = body.map(|Json(request)| request).unwrap_or_default();
    // A request without a body keeps the key it always had.
    let fingerprint = if request.retire_by.is_some() || request.reason.is_some() {
        serde_json::to_value(&request).map_err(ApiError::internal)?
    } else {
        json!({})
    };
    let key = Key::from_request(
        &headers,
        "POST",
        "/v1/platform/keys/root/rotate",
        &fingerprint,
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    let reason = request.reason.unwrap_or_default();
    let deadline = retire_by(request.retire_by, reason, Utc::now())?;
    let (root, previous) = keys::rotate_root(&mut tx, &state.secrets, deadline, reason)
        .await
        .map_err(rotation_error)?;
    let root_id = crate::crypto::root_id(&root);
    let previous_id = crate::crypto::root_id(&previous);
    let (notified, emailed) = notify_tenants(
        &mut tx,
        &actor,
        ROTATION_REQUIRED,
        &previous_id,
        json!({"rotatedRootId": previous_id, "currentRootId": root_id, "reason": reason}),
        RootStage::Rotated,
        Some(deadline),
        reason,
        state.public_api_url.as_deref(),
    )
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        None,
        "platform.root_rotated",
        "derivation_root",
        root_id.clone(),
        json!({
            "previousRootId": previous_id,
            "retireBy": deadline,
            "reason": reason,
            "tenantsNotified": notified,
            "tenantsEmailed": emailed,
        }),
    )
    .await?;
    let body = json!({"data": {
        "currentRootId": root_id,
        "previousRootId": previous_id,
        "retireBy": deadline,
        "reason": reason,
        "tenantsNotified": notified,
        "tenantsEmailed": emailed,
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
    let (current, body) = match retire(
        &mut tx,
        &state.secrets,
        &actor,
        request.force,
        false,
        state.public_api_url.as_deref(),
    )
    .await
    {
        Ok(retired) => retired,
        Err(RetireError::Rotation(error)) => return Err(rotation_error(error)),
        Err(RetireError::Api(error)) => return Err(error),
    };
    key.finish(&mut tx, &actor, StatusCode::OK, &body).await?;
    tx.commit().await?;
    state.secrets.set_roots(&current, None);
    Ok((StatusCode::OK, Json(body)))
}
