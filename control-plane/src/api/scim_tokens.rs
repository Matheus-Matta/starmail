//! Tenant SCIM tokens: the bearer credentials a tenant's identity provider
//! uses on `/scim/v2/tenants/{tenantId}`. Tenant administrators
//! (`manage_scim`) create and revoke them. A token is shown when it is
//! created and derived again only to answer a replay of that request; it is
//! never stored.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, get},
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::ApiError,
    idempotency::Key,
    rbac::{self, Permission},
};

use super::{
    AppState, check_version, expected_version,
    tenants::{etag, find_tenant, insert_audit, lock_tenant},
};

/// Live (unrevoked, unexpired) tokens a tenant may hold at once.
pub const MAX_LIVE_TOKENS: i64 = 5;
const DEFAULT_DAYS: i64 = 365;
const MAX_DAYS: i64 = 730;

pub const SCIM_TOKEN_COLUMNS: &str = "id, tenant_id, description, created_by, expires_at, \
     last_used_at, revoked_at, version, created_at, updated_at";

#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct ScimToken {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub description: String,
    pub created_by: String,
    pub expires_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateRequest {
    description: String,
    expires_in_days: Option<i64>,
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/tenants/{tenant_id}/scim-tokens", get(list).post(create))
        .route(
            "/tenants/{tenant_id}/scim-tokens/{token_id}",
            delete(revoke),
        )
}

/// The SCIM base URL of a tenant: absolute with `STARMAIL_PUBLIC_API_URL`,
/// otherwise the path alone.
pub fn scim_base(state: &AppState, tenant_id: Uuid) -> String {
    format!(
        "{}/scim/v2/tenants/{tenant_id}",
        state.public_api_url.as_deref().unwrap_or("")
    )
}

async fn list(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageScim).await?;
    find_tenant(&state, tenant_id).await?;
    let tokens = sqlx::query_as::<_, ScimToken>(sqlx::AssertSqlSafe(format!(
        "SELECT {SCIM_TOKEN_COLUMNS} FROM scim_tokens WHERE tenant_id = $1 ORDER BY created_at DESC, id"
    )))
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({
        "data": tokens,
        "meta": {"scimBaseUrl": scim_base(&state, tenant_id), "maxLiveTokens": MAX_LIVE_TOKENS}
    })))
}

async fn create(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<CreateRequest>,
) -> Result<(StatusCode, HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageScim).await?;
    let description = request.description.trim().to_owned();
    if description.is_empty() || description.chars().count() > 120 {
        return Err(ApiError::bad_request(
            "invalid_description",
            "description must contain 1-120 characters",
        ));
    }
    let days = request.expires_in_days.unwrap_or(DEFAULT_DAYS);
    if !(1..=MAX_DAYS).contains(&days) {
        return Err(ApiError::bad_request(
            "invalid_expiry",
            format!("expiresInDays must be between 1 and {MAX_DAYS}"),
        ));
    }
    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/tenants/{tenant_id}/scim-tokens"),
        &CreateRequest {
            description: description.clone(),
            expires_in_days: Some(days),
        },
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        let version = cached.body["data"]["version"].as_i64().unwrap_or_default();
        let body = with_token(&state, cached.body).await?;
        return Ok((cached.status, etag(version), Json(body)));
    }
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    if matches!(tenant.status.as_str(), "deleting" | "deleted") {
        return Err(ApiError::conflict(
            "tenant_not_active",
            format!("the tenant is {}", tenant.status),
        ));
    }
    let live = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM scim_tokens
         WHERE tenant_id = $1 AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(tenant_id)
    .fetch_one(&mut *tx)
    .await?;
    if live >= MAX_LIVE_TOKENS {
        return Err(ApiError::conflict(
            "scim_token_limit_reached",
            format!("a tenant can have at most {MAX_LIVE_TOKENS} live SCIM tokens"),
        ));
    }
    let token = sqlx::query_as::<_, ScimToken>(sqlx::AssertSqlSafe(format!(
        r#"
        INSERT INTO scim_tokens (id, tenant_id, description, created_by, expires_at, root_id)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING {SCIM_TOKEN_COLUMNS}
        "#
    )))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(&description)
    .bind(&actor.id)
    .bind(Utc::now() + Duration::days(days))
    .bind(state.secrets.root_id())
    .fetch_one(&mut *tx)
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "scim_token.created",
        "scim_token",
        token.id.to_string(),
        json!({"description": token.description, "expiresAt": token.expires_at}),
    )
    .await?;
    let body = json!({"data": token, "meta": {"scimBaseUrl": scim_base(&state, tenant_id)}});
    key.finish(&mut tx, &actor, StatusCode::CREATED, &body)
        .await?;
    tx.commit().await?;
    let body = with_token(&state, body).await?;
    Ok((StatusCode::CREATED, etag(token.version), Json(body)))
}

/// Add the bearer token to a create response, unless it was revoked since.
async fn with_token(state: &AppState, mut body: Value) -> Result<Value, ApiError> {
    let Some(id) = body["data"]["id"]
        .as_str()
        .and_then(|id| Uuid::parse_str(id).ok())
    else {
        return Ok(body);
    };
    let live = sqlx::query_scalar::<_, Option<String>>(
        "SELECT root_id FROM scim_tokens
         WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    // Under the root it was issued with, which may have rotated since.
    let token = match live {
        Some(Some(root_id)) => state.secrets.scim_token_under(&root_id, id),
        Some(None) => Some(state.secrets.scim_token(id)),
        None => None,
    };
    if let Some(token) = token {
        body["token"] = Value::from(token);
    }
    Ok(body)
}

async fn revoke(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, token_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<(StatusCode, HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageScim).await?;
    let expected = expected_version(&headers)?;
    let key = Key::from_request(
        &headers,
        "DELETE",
        format!("/v1/tenants/{tenant_id}/scim-tokens/{token_id}"),
        &expected,
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        let version = cached.body["data"]["version"].as_i64().unwrap_or_default();
        return Ok((cached.status, etag(version), Json(cached.body)));
    }
    let current = sqlx::query_as::<_, ScimToken>(sqlx::AssertSqlSafe(format!(
        "SELECT {SCIM_TOKEN_COLUMNS} FROM scim_tokens WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
    )))
    .bind(tenant_id)
    .bind(token_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("SCIM token"))?;
    check_version(expected, current.version)?;
    if current.revoked_at.is_some() {
        return Err(ApiError::conflict(
            "scim_token_revoked",
            "the SCIM token is already revoked",
        ));
    }
    let token = sqlx::query_as::<_, ScimToken>(sqlx::AssertSqlSafe(format!(
        r#"
        UPDATE scim_tokens SET revoked_at = now(), version = version + 1, updated_at = now()
        WHERE id = $1
        RETURNING {SCIM_TOKEN_COLUMNS}
        "#
    )))
    .bind(token_id)
    .fetch_one(&mut *tx)
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "scim_token.revoked",
        "scim_token",
        token.id.to_string(),
        json!({"description": token.description}),
    )
    .await?;
    let body = json!({"data": token});
    key.finish(&mut tx, &actor, StatusCode::OK, &body).await?;
    tx.commit().await?;
    Ok((StatusCode::OK, etag(token.version), Json(body)))
}
