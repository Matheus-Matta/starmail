use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, get},
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::ApiError,
    idempotency::Key,
    model::{CreateRoleBindingRequest, ROLE_BINDING_COLUMNS, RoleBinding},
    rbac::{self, Permission},
};

use super::{AppState, tenants::insert_audit};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(list).post(create))
        .route("/{binding_id}", delete(remove))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccessQuery {
    tenant_id: Option<Uuid>,
}

async fn list(
    State(state): State<AppState>,
    actor: Actor,
    Query(query): Query<AccessQuery>,
) -> Result<Json<Value>, ApiError> {
    match query.tenant_id {
        Some(tenant_id) => {
            rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageAccess).await?
        }
        None => rbac::require_platform_admin(&actor)?,
    }

    let bindings = sqlx::query_as::<_, RoleBinding>(sqlx::AssertSqlSafe(format!(
        r#"
        SELECT {ROLE_BINDING_COLUMNS}
        FROM effective_role_bindings
        WHERE $1::uuid IS NULL OR tenant_id = $1
        ORDER BY created_at, id
        "#
    )))
    .bind(query.tenant_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({"data": bindings})))
}

async fn create(
    State(state): State<AppState>,
    actor: Actor,
    headers: HeaderMap,
    Json(request): Json<CreateRoleBindingRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    validate_request(&request)?;
    // Tenant roles may be granted by anyone who manages that tenant's access
    // (tenant admins); platform-wide roles only by a platform administrator.
    match request.tenant_id {
        Some(tenant_id) => {
            rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageAccess).await?
        }
        None => rbac::require_platform_admin(&actor)?,
    }
    let key = Key::from_request(&headers, "POST", "/v1/role-bindings", &request)?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }

    if let Some(tenant_id) = request.tenant_id {
        let exists =
            sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1)")
                .bind(tenant_id)
                .fetch_one(&mut *tx)
                .await?;
        if !exists {
            return Err(ApiError::not_found("tenant"));
        }
    }

    let binding = sqlx::query_as::<_, RoleBinding>(sqlx::AssertSqlSafe(format!(
        r#"
        INSERT INTO role_bindings (id, actor_id, tenant_id, role, created_by)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (actor_id, tenant_id, role) DO NOTHING
        RETURNING {ROLE_BINDING_COLUMNS}
        "#
    )))
    .bind(Uuid::now_v7())
    .bind(request.actor_id.trim())
    .bind(request.tenant_id)
    .bind(&request.role)
    .bind(&actor.id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::conflict("role_binding_exists", "this role binding exists"))?;

    insert_audit(
        &mut tx,
        &actor,
        binding.tenant_id,
        "role_binding.created",
        "role_binding",
        binding.id.to_string(),
        json!({"actorId": binding.actor_id, "role": binding.role}),
    )
    .await?;
    let body = json!({"data": binding});
    key.finish(&mut tx, &actor, StatusCode::CREATED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(body)))
}

#[derive(serde::Serialize)]
struct RemoveFingerprint {
    binding_id: Uuid,
}

/// Remove a role binding. Tenant bindings need the tenant's access
/// permission, platform bindings a platform administrator. A binding the
/// actor may not manage answers 404, like one that does not exist, so its
/// id reveals nothing. Actors cannot remove their own bindings, which keeps
/// the last administrator of a tenant from locking everyone out by mistake;
/// the exception is a break-glass binding, which its holder may end early.
async fn remove(
    State(state): State<AppState>,
    actor: Actor,
    Path(binding_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let key = Key::from_request(
        &headers,
        "DELETE",
        format!("/v1/role-bindings/{binding_id}"),
        &RemoveFingerprint { binding_id },
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }

    let binding = sqlx::query_as::<_, RoleBinding>(sqlx::AssertSqlSafe(format!(
        r#"
        SELECT {ROLE_BINDING_COLUMNS}
        FROM role_bindings WHERE id = $1
        FOR UPDATE
        "#
    )))
    .bind(binding_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("role binding"))?;

    let own_break_glass = binding.kind == "break_glass" && binding.actor_id == actor.id;
    let allowed = own_break_glass
        || match binding.tenant_id {
            Some(tenant_id) => {
                rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageAccess)
                    .await
                    .is_ok()
            }
            None => actor.platform_admin,
        };
    if !allowed {
        return Err(ApiError::not_found("role binding"));
    }
    if binding.actor_id == actor.id && !own_break_glass {
        return Err(ApiError::conflict(
            "cannot_remove_own_role",
            "actors cannot remove their own role bindings",
        ));
    }

    sqlx::query("DELETE FROM role_bindings WHERE id = $1")
        .bind(binding_id)
        .execute(&mut *tx)
        .await?;
    let action = if binding.kind == "break_glass" {
        "break_glass.closed"
    } else {
        "role_binding.deleted"
    };
    insert_audit(
        &mut tx,
        &actor,
        binding.tenant_id,
        action,
        "role_binding",
        binding.id.to_string(),
        json!({"actorId": binding.actor_id, "role": binding.role}),
    )
    .await?;
    let body = json!({"data": binding});
    key.finish(&mut tx, &actor, StatusCode::OK, &body).await?;
    tx.commit().await?;
    Ok((StatusCode::OK, Json(body)))
}

fn validate_request(request: &CreateRoleBindingRequest) -> Result<(), ApiError> {
    let actor_id = request.actor_id.trim();
    if actor_id.is_empty() || actor_id.len() > 255 {
        return Err(ApiError::bad_request(
            "invalid_actor_id",
            "actorId must contain 1-255 characters",
        ));
    }
    match (request.role.as_str(), request.tenant_id) {
        ("platform_admin" | "platform_support", None) => Ok(()),
        ("tenant_admin" | "tenant_operator" | "tenant_auditor", Some(_)) => Ok(()),
        ("platform_admin" | "platform_support", Some(_)) => Err(ApiError::bad_request(
            "invalid_role_scope",
            "platform roles must not have a tenantId",
        )),
        ("tenant_admin" | "tenant_operator" | "tenant_auditor", None) => Err(
            ApiError::bad_request("invalid_role_scope", "tenant roles require tenantId"),
        ),
        _ => Err(ApiError::bad_request(
            "invalid_role",
            "role must be platform_admin, platform_support, tenant_admin, tenant_operator or tenant_auditor",
        )),
    }
}
