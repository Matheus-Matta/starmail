//! Tenant single sign-on: the tenant's OpenID provider, applied to its cell
//! as an OIDC directory.
//!
//! A change bumps the tenant version (so it takes `If-Match` like other
//! tenant changes) and the SSO generation, and queues `apply_sso`, which
//! writes the directory into the cell and reloads its settings. The cell
//! fetches the provider's metadata and keys when it loads them; if that
//! fails the worker restores what the cell had and the job fails, so a
//! wrong issuer never leaves the cell without a working directory. A
//! suspended tenant's cell gets the change when it is resumed.
//!
//! The provider's accounts are the control plane's mailboxes: the cell
//! creates an account for any address of its domains the provider vouches
//! for, so the worker disables accounts the control plane does not know
//! (see `reconcile_accounts`).

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::ApiError,
    idempotency::Key,
    model::SsoConfig,
    rbac::{self, Permission},
    validation,
};

use super::{
    AppState, check_version, expected_version,
    tenants::{etag, insert_audit, insert_job, lock_tenant},
};

pub fn routes() -> Router<AppState> {
    Router::new().route("/tenants/{tenant_id}/sso", get(get_sso).put(update_sso))
}

#[derive(sqlx::FromRow)]
struct SsoRow {
    version: i64,
    sso: Value,
    sso_generation: i64,
    sso_applied_generation: i64,
    job_status: Option<String>,
    job_error: Option<String>,
}

const SELECT: &str = r#"
    SELECT t.version, t.sso, t.sso_generation, t.sso_applied_generation,
           j.status AS job_status, j.last_error AS job_error
    FROM tenants t
    LEFT JOIN LATERAL (
        SELECT status, last_error FROM jobs
        WHERE tenant_id = t.id AND kind = 'apply_sso'
        ORDER BY created_at DESC, id DESC LIMIT 1
    ) j ON true
    WHERE t.id = $1
"#;

/// The stored configuration; anything unreadable counts as disabled.
pub(crate) fn stored_config(value: &Value) -> SsoConfig {
    serde_json::from_value(value.clone()).unwrap_or_default()
}

/// Whether the tenant signs in through its provider (as configured; the
/// cell may still be catching up).
pub(crate) async fn sso_enabled<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    tenant_id: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>(
        "SELECT coalesce((sso->>'enabled')::boolean, false) FROM tenants WHERE id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(executor)
    .await
    .map(|enabled| enabled.unwrap_or(false))
}

fn describe(row: &SsoRow) -> Value {
    let config = stored_config(&row.sso);
    let applied = row.sso_applied_generation >= row.sso_generation;
    json!({
        "config": config,
        "generation": row.sso_generation,
        "appliedGeneration": row.sso_applied_generation,
        "applied": applied,
        // Why the last attempt to apply it failed, while it is not applied.
        "lastError": if applied { None } else { row.job_error.clone() },
        "applyStatus": if applied { Some("applied".to_owned()) } else { row.job_status.clone() },
    })
}

async fn load<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    tenant_id: Uuid,
) -> Result<SsoRow, ApiError> {
    sqlx::query_as::<_, SsoRow>(SELECT)
        .bind(tenant_id)
        .fetch_optional(executor)
        .await?
        .ok_or_else(|| ApiError::not_found("tenant"))
}

async fn get_sso(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    let row = load(&state.pool, tenant_id).await?;
    Ok((etag(row.version), Json(json!({"data": describe(&row)}))))
}

async fn update_sso(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
    Json(config): Json<SsoConfig>,
) -> Result<(StatusCode, HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageSso).await?;
    let expected = expected_version(&headers)?;
    let key = Key::from_request(
        &headers,
        "PUT",
        format!("/v1/tenants/{tenant_id}/sso"),
        &(expected, &config),
    )?;
    let config = validation::sso(config, state.sso_allow_http)?;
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

    let previous = sqlx::query_scalar::<_, Value>("SELECT sso FROM tenants WHERE id = $1")
        .bind(tenant_id)
        .fetch_one(&mut *tx)
        .await?;
    let previous = stored_config(&previous);
    let stored = serde_json::to_value(&config).map_err(ApiError::internal)?;
    // Only what reaches the cell needs applying: a disabled draft that
    // stays disabled changes nothing there.
    let reaches_cell = config.enabled || previous.enabled;
    sqlx::query(
        r#"
        UPDATE tenants
        SET sso = $2,
            sso_generation = sso_generation + CASE WHEN $3 THEN 1 ELSE 0 END,
            version = version + 1, updated_at = now()
        WHERE id = $1
        "#,
    )
    .bind(tenant_id)
    .bind(&stored)
    .bind(reaches_cell)
    .execute(&mut *tx)
    .await?;
    let job_id = if reaches_cell && matches!(tenant.status.as_str(), "active" | "provisioning") {
        Some(insert_job(&mut tx, tenant_id, "apply_sso", None, json!({})).await?)
    } else {
        None
    };
    let row = load(&mut *tx, tenant_id).await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "tenant.sso_updated",
        "tenant",
        tenant_id.to_string(),
        json!({"config": config, "generation": row.sso_generation}),
    )
    .await?;
    let body = json!({
        "data": describe(&row),
        "meta": {"jobId": job_id, "version": row.version},
    });
    key.finish(&mut tx, &actor, StatusCode::OK, &body).await?;
    tx.commit().await?;
    Ok((StatusCode::OK, etag(row.version), Json(body)))
}
