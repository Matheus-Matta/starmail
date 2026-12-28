//! Per-tenant mail policy: maximum message size, recipients per message,
//! sending rate per authenticated user and trash retention.
//!
//! The tenant stores only its overrides; the plan supplies defaults and the
//! highest values a tenant may choose. A change bumps the tenant version
//! (so it takes `If-Match` like other tenant changes) and the policy
//! generation, and queues `apply_mail_policy`, which writes the settings into
//! the cell and reloads them. A suspended tenant's cell gets the policy when
//! it is resumed.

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
    model::{MAIL_POLICY_MINIMUM, MailPolicyOverrides, plan_mail_policy},
    rbac::{self, Permission},
    validation,
};

use super::{
    AppState, check_version, expected_version,
    tenants::{etag, insert_audit, insert_job, lock_tenant},
};

pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/tenants/{tenant_id}/mail-policy",
        get(get_policy).put(update_policy),
    )
}

#[derive(sqlx::FromRow)]
struct PolicyRow {
    plan: String,
    version: i64,
    mail_policy: Value,
    mail_policy_generation: i64,
    mail_policy_applied_generation: i64,
}

fn describe(row: &PolicyRow) -> Value {
    let overrides: MailPolicyOverrides =
        serde_json::from_value(row.mail_policy.clone()).unwrap_or_default();
    let (defaults, limits) = plan_mail_policy(&row.plan);
    json!({
        "effective": defaults.with(&overrides),
        "overrides": overrides,
        "defaults": defaults,
        "limits": limits,
        "minimum": MAIL_POLICY_MINIMUM,
        "generation": row.mail_policy_generation,
        "appliedGeneration": row.mail_policy_applied_generation,
        "applied": row.mail_policy_applied_generation >= row.mail_policy_generation,
    })
}

async fn load<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    tenant_id: Uuid,
) -> Result<PolicyRow, ApiError> {
    sqlx::query_as::<_, PolicyRow>(
        r#"
        SELECT plan, version, mail_policy, mail_policy_generation, mail_policy_applied_generation
        FROM tenants WHERE id = $1
        "#,
    )
    .bind(tenant_id)
    .fetch_optional(executor)
    .await?
    .ok_or_else(|| ApiError::not_found("tenant"))
}

async fn get_policy(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    let row = load(&state.pool, tenant_id).await?;
    Ok((etag(row.version), Json(json!({"data": describe(&row)}))))
}

async fn update_policy(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
    Json(overrides): Json<MailPolicyOverrides>,
) -> Result<(StatusCode, HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManagePolicy).await?;
    let expected = expected_version(&headers)?;
    let key = Key::from_request(
        &headers,
        "PUT",
        format!("/v1/tenants/{tenant_id}/mail-policy"),
        &(expected, &overrides),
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
    let (_, limits) = plan_mail_policy(&tenant.plan);
    validation::mail_policy(&overrides, &limits)?;

    let stored = serde_json::to_value(overrides).map_err(ApiError::internal)?;
    let row = sqlx::query_as::<_, PolicyRow>(
        r#"
        UPDATE tenants
        SET mail_policy = $2, mail_policy_generation = mail_policy_generation + 1,
            version = version + 1, updated_at = now()
        WHERE id = $1
        RETURNING plan, version, mail_policy, mail_policy_generation, mail_policy_applied_generation
        "#,
    )
    .bind(tenant_id)
    .bind(&stored)
    .fetch_one(&mut *tx)
    .await?;
    let description = describe(&row);
    // A running cell gets it now; a suspended one when resumed.
    let job_id = if matches!(tenant.status.as_str(), "active" | "provisioning") {
        Some(insert_job(&mut tx, tenant_id, "apply_mail_policy", None, json!({})).await?)
    } else {
        None
    };
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "tenant.mail_policy_updated",
        "tenant",
        tenant_id.to_string(),
        json!({
            "overrides": overrides,
            "effective": description["effective"],
            "generation": row.mail_policy_generation,
        }),
    )
    .await?;
    let body = json!({
        "data": description,
        "meta": {"jobId": job_id, "version": row.version},
    });
    key.finish(&mut tx, &actor, StatusCode::OK, &body).await?;
    tx.commit().await?;
    Ok((StatusCode::OK, etag(row.version), Json(body)))
}
