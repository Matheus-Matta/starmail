//! Break-glass access.
//!
//! Platform support staff (`platform_support`) hold no standing access to
//! any tenant. When a customer issue needs it, a support actor opens a
//! time-bound binding on one tenant for themselves, with a reason the
//! tenant can read. While it lasts, every audit event the actor causes in
//! that tenant carries the binding id. It stops granting anything at
//! `expiresAt`; the actor, a tenant administrator or a platform
//! administrator can end it earlier through `DELETE /v1/role-bindings/{id}`.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::post,
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::ApiError,
    idempotency::Key,
    model::{OpenBreakGlassRequest, ROLE_BINDING_COLUMNS, RoleBinding},
    validation,
};

use super::{
    AppState,
    tenants::{insert_audit, is_unique_violation, lock_tenant},
};

pub fn routes() -> Router<AppState> {
    Router::new().route("/tenants/{tenant_id}/break-glass", post(open))
}

async fn open(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<OpenBreakGlassRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    if !actor.platform_support {
        return Err(ApiError::forbidden(
            "break-glass access requires the platform_support role",
        ));
    }
    let reason = validation::break_glass(&request)?;
    let request = OpenBreakGlassRequest {
        reason: reason.clone(),
        ..request
    };
    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/tenants/{tenant_id}/break-glass"),
        &request,
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }

    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    if matches!(tenant.status.as_str(), "deleting" | "deleted") {
        return Err(ApiError::conflict(
            "tenant_not_active",
            format!("the tenant is {}", tenant.status),
        ));
    }

    // An expired binding the worker has not swept yet would block a new one
    // through the unique constraint; record its expiry and remove it now.
    expire_bindings(&mut tx, Some((&actor.id, tenant_id)), &actor.id).await?;

    let active = sqlx::query_scalar::<_, bool>(
        r#"
        SELECT EXISTS (
            SELECT 1 FROM role_bindings
            WHERE actor_id = $1 AND tenant_id = $2 AND kind = 'break_glass'
        )
        "#,
    )
    .bind(&actor.id)
    .bind(tenant_id)
    .fetch_one(&mut *tx)
    .await?;
    if active {
        return Err(ApiError::conflict(
            "break_glass_active",
            "a break-glass session on this tenant is already open; end it first",
        ));
    }

    let inserted = sqlx::query_as::<_, RoleBinding>(sqlx::AssertSqlSafe(format!(
        r#"
        INSERT INTO role_bindings
            (id, actor_id, tenant_id, role, kind, expires_at, reason, created_by)
        VALUES ($1, $2, $3, $4, 'break_glass',
                now() + ($5 * interval '1 minute'), $6, $2)
        RETURNING {ROLE_BINDING_COLUMNS}
        "#
    )))
    .bind(Uuid::now_v7())
    .bind(&actor.id)
    .bind(tenant_id)
    .bind(&request.role)
    .bind(request.duration_minutes)
    .bind(&reason)
    .fetch_one(&mut *tx)
    .await;
    let binding = match inserted {
        Ok(binding) => binding,
        Err(error) if is_unique_violation(&error) => {
            return Err(ApiError::conflict(
                "role_binding_exists",
                "the actor already holds this role on the tenant",
            ));
        }
        Err(error) => return Err(error.into()),
    };

    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "break_glass.opened",
        "role_binding",
        binding.id.to_string(),
        json!({
            "actorId": binding.actor_id,
            "role": binding.role,
            "reason": reason,
            "durationMinutes": request.duration_minutes,
            "expiresAt": binding.expires_at,
        }),
    )
    .await?;
    let body = json!({"data": binding});
    key.finish(&mut tx, &actor, StatusCode::CREATED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(body)))
}

/// Delete expired bindings, all of them or one actor's on one tenant, and
/// audit each expiry on behalf of `recorded_by`. Returns how many expired.
pub async fn expire_bindings(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    scope: Option<(&str, Uuid)>,
    recorded_by: &str,
) -> Result<u64, sqlx::Error> {
    let (actor_id, tenant_id) = match scope {
        Some((actor_id, tenant_id)) => (Some(actor_id), Some(tenant_id)),
        None => (None, None),
    };
    let expired = sqlx::query_as::<_, RoleBinding>(sqlx::AssertSqlSafe(format!(
        r#"
        DELETE FROM role_bindings
        WHERE expires_at IS NOT NULL AND expires_at <= now()
          AND ($1::text IS NULL OR actor_id = $1)
          AND ($2::uuid IS NULL OR tenant_id = $2)
        RETURNING {ROLE_BINDING_COLUMNS}
        "#
    )))
    .bind(actor_id)
    .bind(tenant_id)
    .fetch_all(&mut **tx)
    .await?;
    for binding in &expired {
        sqlx::query(
            r#"
            INSERT INTO audit_events
                (id, tenant_id, actor_id, action, resource_type, resource_id, metadata)
            VALUES ($1, $2, $3, 'break_glass.expired', 'role_binding', $4, $5)
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(binding.tenant_id)
        .bind(recorded_by)
        .bind(binding.id.to_string())
        .bind(json!({
            "actorId": binding.actor_id,
            "role": binding.role,
            "expiresAt": binding.expires_at,
        }))
        .execute(&mut **tx)
        .await?;
    }
    Ok(expired.len() as u64)
}
