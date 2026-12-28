//! Tenant webhook endpoints.
//!
//! Tenant administrators (`manage_webhooks`) register endpoints and choose
//! the audit actions they receive; holders of `view_audit` can read them and
//! their deliveries, since deliveries carry audit events. Signing secrets
//! are derived, never stored, and returned only by create and rotate; they
//! are left out of idempotency records, and a replay re-derives them as long
//! as the secret has not been rotated since. Audit metadata names only the
//! endpoint's origin, because URL paths and queries often embed tokens.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::ApiError,
    idempotency::Key,
    model::{
        WEBHOOK_COLUMNS, WEBHOOK_DELIVERY_COLUMNS, WebhookDelivery, WebhookEndpoint, WebhookRequest,
    },
    rbac::{self, Permission},
    webhooks,
};

use super::{
    AppState, check_version, expected_version,
    tenants::{etag, find_tenant, insert_audit, lock_tenant},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/tenants/{tenant_id}/webhooks", get(list).post(create))
        .route(
            "/tenants/{tenant_id}/webhooks/{webhook_id}",
            get(get_one).put(replace).delete(remove),
        )
        .route(
            "/tenants/{tenant_id}/webhooks/{webhook_id}/rotate-secret",
            post(rotate_secret),
        )
        .route(
            "/tenants/{tenant_id}/webhooks/{webhook_id}/test",
            post(send_test),
        )
        .route(
            "/tenants/{tenant_id}/webhooks/{webhook_id}/deliveries",
            get(deliveries),
        )
        .route(
            "/tenants/{tenant_id}/webhooks/{webhook_id}/deliveries/{delivery_id}/retry",
            post(retry_delivery),
        )
}

struct Validated {
    url: String,
    description: Option<String>,
    event_types: Vec<String>,
    enabled: bool,
}

fn validate(state: &AppState, request: &WebhookRequest) -> Result<Validated, ApiError> {
    Ok(Validated {
        url: webhooks::endpoint_url(&request.url, state.webhooks_allow_private)?.to_string(),
        description: webhooks::description(request.description.as_deref())?,
        event_types: webhooks::event_types(&request.event_types)?,
        enabled: request.enabled,
    })
}

impl Validated {
    /// Canonical form, hashed for idempotency.
    fn fingerprint(&self) -> Value {
        json!({
            "url": self.url,
            "description": self.description,
            "eventTypes": self.event_types,
            "enabled": self.enabled,
        })
    }
}

/// `scheme://host[:port]` of an endpoint, safe to record in the audit log.
fn origin(url: &str) -> String {
    url::Url::parse(url)
        .map(|parsed| parsed.origin().ascii_serialization())
        .unwrap_or_default()
}

fn editable(status: &str) -> Result<(), ApiError> {
    if matches!(status, "deleting" | "deleted") {
        Err(ApiError::conflict(
            "tenant_not_active",
            format!("the tenant is {status}; its webhooks cannot be changed"),
        ))
    } else {
        Ok(())
    }
}

async fn list(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ViewAudit).await?;
    find_tenant(&state, tenant_id).await?;
    let endpoints = sqlx::query_as::<_, WebhookEndpoint>(sqlx::AssertSqlSafe(format!(
        "SELECT {WEBHOOK_COLUMNS} FROM webhook_endpoints WHERE tenant_id = $1 ORDER BY created_at, id"
    )))
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await?;
    let stats: Vec<(Uuid, i64, i64, Option<chrono::DateTime<chrono::Utc>>)> = sqlx::query_as(
        r#"
        SELECT endpoint_id,
               count(*) FILTER (WHERE status = 'pending'),
               count(*) FILTER (WHERE status = 'failed'),
               max(delivered_at)
        FROM webhook_deliveries WHERE tenant_id = $1
        GROUP BY endpoint_id
        "#,
    )
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await?;
    let data: Vec<Value> = endpoints
        .into_iter()
        .map(|endpoint| {
            let (pending, failed, last) = stats
                .iter()
                .find(|row| row.0 == endpoint.id)
                .map_or((0, 0, None), |row| (row.1, row.2, row.3));
            let mut value = json!(endpoint);
            value["deliveryStats"] = json!({
                "pending": pending,
                "failed": failed,
                "lastDeliveredAt": last,
            });
            value
        })
        .collect();
    Ok(Json(json!({"data": data})))
}

async fn find_endpoint<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    tenant_id: Uuid,
    webhook_id: Uuid,
    lock: bool,
) -> Result<WebhookEndpoint, ApiError> {
    let suffix = if lock { " FOR UPDATE" } else { "" };
    sqlx::query_as::<_, WebhookEndpoint>(sqlx::AssertSqlSafe(format!(
        "SELECT {WEBHOOK_COLUMNS} FROM webhook_endpoints WHERE tenant_id = $1 AND id = $2{suffix}"
    )))
    .bind(tenant_id)
    .bind(webhook_id)
    .fetch_optional(executor)
    .await?
    .ok_or_else(|| ApiError::not_found("webhook"))
}

async fn get_one(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, webhook_id)): Path<(Uuid, Uuid)>,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ViewAudit).await?;
    let endpoint = find_endpoint(&state.pool, tenant_id, webhook_id, false).await?;
    Ok((etag(endpoint.version), Json(json!({"data": endpoint}))))
}

/// Add the current signing secret to a create/rotate response, unless the
/// secret was rotated after the response was first produced.
async fn with_secret(state: &AppState, mut body: Value) -> Result<Value, ApiError> {
    let id = body["data"]["id"]
        .as_str()
        .and_then(|text| Uuid::parse_str(text).ok());
    let generation = body["data"]["secretGeneration"].as_i64();
    if let (Some(id), Some(generation)) = (id, generation) {
        let current = sqlx::query_as::<_, (i32, Option<String>)>(
            "SELECT secret_generation, secret_root FROM webhook_endpoints WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&state.pool)
        .await?;
        if let Some((current, root)) = current
            && i64::from(current) == generation
        {
            let secret = match root {
                Some(root) => state.secrets.webhook_secret_under(&root, id, current),
                None => Some(state.secrets.webhook_secret(id, current)),
            };
            if let Some(secret) = secret {
                body["secret"] = Value::from(secret);
            }
        }
    }
    Ok(body)
}

async fn create(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<WebhookRequest>,
) -> Result<(StatusCode, HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageWebhooks).await?;
    let valid = validate(&state, &request)?;
    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/tenants/{tenant_id}/webhooks"),
        &valid.fingerprint(),
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        let version = cached.body["data"]["version"].as_i64().unwrap_or_default();
        let body = with_secret(&state, cached.body).await?;
        return Ok((cached.status, etag(version), Json(body)));
    }
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    editable(&tenant.status)?;
    let count =
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM webhook_endpoints WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_one(&mut *tx)
            .await?;
    if count >= webhooks::MAX_ENDPOINTS_PER_TENANT {
        return Err(ApiError::conflict(
            "webhook_limit_reached",
            format!(
                "a tenant can have at most {} webhook endpoints",
                webhooks::MAX_ENDPOINTS_PER_TENANT
            ),
        ));
    }
    let endpoint = sqlx::query_as::<_, WebhookEndpoint>(sqlx::AssertSqlSafe(format!(
        r#"
        INSERT INTO webhook_endpoints
            (id, tenant_id, url, description, event_types, enabled, created_by, secret_root)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        RETURNING {WEBHOOK_COLUMNS}
        "#
    )))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(&valid.url)
    .bind(&valid.description)
    .bind(&valid.event_types)
    .bind(valid.enabled)
    .bind(&actor.id)
    .bind(state.secrets.root_id())
    .fetch_one(&mut *tx)
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "webhook.created",
        "webhook",
        endpoint.id.to_string(),
        json!({
            "origin": origin(&endpoint.url),
            "eventTypes": endpoint.event_types,
            "enabled": endpoint.enabled,
        }),
    )
    .await?;
    let body = json!({"data": endpoint});
    key.finish(&mut tx, &actor, StatusCode::CREATED, &body)
        .await?;
    tx.commit().await?;
    let body = with_secret(&state, body).await?;
    Ok((StatusCode::CREATED, etag(endpoint.version), Json(body)))
}

async fn replace(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, webhook_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(request): Json<WebhookRequest>,
) -> Result<(StatusCode, HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageWebhooks).await?;
    let valid = validate(&state, &request)?;
    let expected = expected_version(&headers)?;
    let key = Key::from_request(
        &headers,
        "PUT",
        format!("/v1/tenants/{tenant_id}/webhooks/{webhook_id}"),
        &(expected, valid.fingerprint()),
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        let version = cached.body["data"]["version"].as_i64().unwrap_or_default();
        return Ok((cached.status, etag(version), Json(cached.body)));
    }
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    editable(&tenant.status)?;
    let current = find_endpoint(&mut *tx, tenant_id, webhook_id, true).await?;
    check_version(expected, current.version)?;
    let endpoint = sqlx::query_as::<_, WebhookEndpoint>(sqlx::AssertSqlSafe(format!(
        r#"
        UPDATE webhook_endpoints
        SET url = $2, description = $3, event_types = $4, enabled = $5,
            version = version + 1, updated_at = now()
        WHERE id = $1
        RETURNING {WEBHOOK_COLUMNS}
        "#
    )))
    .bind(webhook_id)
    .bind(&valid.url)
    .bind(&valid.description)
    .bind(&valid.event_types)
    .bind(valid.enabled)
    .fetch_one(&mut *tx)
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "webhook.updated",
        "webhook",
        webhook_id.to_string(),
        json!({
            "origin": origin(&endpoint.url),
            "urlChanged": current.url != endpoint.url,
            "eventTypes": endpoint.event_types,
            "enabled": endpoint.enabled,
        }),
    )
    .await?;
    let body = json!({"data": endpoint});
    key.finish(&mut tx, &actor, StatusCode::OK, &body).await?;
    tx.commit().await?;
    Ok((StatusCode::OK, etag(endpoint.version), Json(body)))
}

async fn remove(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, webhook_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageWebhooks).await?;
    let expected = expected_version(&headers)?;
    let key = Key::from_request(
        &headers,
        "DELETE",
        format!("/v1/tenants/{tenant_id}/webhooks/{webhook_id}"),
        &expected,
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    lock_tenant(&mut tx, tenant_id).await?;
    let current = find_endpoint(&mut *tx, tenant_id, webhook_id, true).await?;
    check_version(expected, current.version)?;
    sqlx::query("DELETE FROM webhook_endpoints WHERE id = $1")
        .bind(webhook_id)
        .execute(&mut *tx)
        .await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "webhook.deleted",
        "webhook",
        webhook_id.to_string(),
        json!({"origin": origin(&current.url)}),
    )
    .await?;
    let body = json!({"data": {"id": webhook_id, "deleted": true}});
    key.finish(&mut tx, &actor, StatusCode::OK, &body).await?;
    tx.commit().await?;
    Ok((StatusCode::OK, Json(body)))
}

async fn rotate_secret(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, webhook_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<(StatusCode, HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageWebhooks).await?;
    let expected = expected_version(&headers)?;
    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/tenants/{tenant_id}/webhooks/{webhook_id}/rotate-secret"),
        &expected,
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        let version = cached.body["data"]["version"].as_i64().unwrap_or_default();
        let body = with_secret(&state, cached.body).await?;
        return Ok((cached.status, etag(version), Json(body)));
    }
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    editable(&tenant.status)?;
    let current = find_endpoint(&mut *tx, tenant_id, webhook_id, true).await?;
    check_version(expected, current.version)?;
    let endpoint = sqlx::query_as::<_, WebhookEndpoint>(sqlx::AssertSqlSafe(format!(
        r#"
        UPDATE webhook_endpoints
        SET secret_generation = secret_generation + 1, secret_root = $2,
            version = version + 1, updated_at = now()
        WHERE id = $1
        RETURNING {WEBHOOK_COLUMNS}
        "#
    )))
    .bind(webhook_id)
    .bind(state.secrets.root_id())
    .fetch_one(&mut *tx)
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "webhook.secret_rotated",
        "webhook",
        webhook_id.to_string(),
        json!({"secretGeneration": endpoint.secret_generation}),
    )
    .await?;
    let body = json!({"data": endpoint});
    key.finish(&mut tx, &actor, StatusCode::OK, &body).await?;
    tx.commit().await?;
    let body = with_secret(&state, body).await?;
    Ok((StatusCode::OK, etag(endpoint.version), Json(body)))
}

/// Queue a `webhook.test` delivery to one endpoint. It is not an audit
/// event, so no other endpoint receives it.
async fn send_test(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, webhook_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageWebhooks).await?;
    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/tenants/{tenant_id}/webhooks/{webhook_id}/test"),
        &webhook_id,
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    let endpoint = find_endpoint(&mut *tx, tenant_id, webhook_id, false).await?;
    if !endpoint.enabled {
        return Err(ApiError::conflict(
            "webhook_disabled",
            "enable the webhook before sending a test event",
        ));
    }
    let event_id = Uuid::now_v7();
    let delivery = sqlx::query_as::<_, WebhookDelivery>(sqlx::AssertSqlSafe(format!(
        r#"
        INSERT INTO webhook_deliveries
            (id, endpoint_id, tenant_id, event_id, event_type, payload)
        VALUES ($1, $2, $3, $4, 'webhook.test', jsonb_build_object(
            'id', $4::uuid, 'type', 'webhook.test', 'tenantId', $3::uuid,
            'occurredAt', now(), 'actorId', $5::text,
            'resource', jsonb_build_object('type', 'webhook', 'id', $2::uuid),
            'data', '{{}}'::jsonb))
        RETURNING {WEBHOOK_DELIVERY_COLUMNS}
        "#
    )))
    .bind(Uuid::now_v7())
    .bind(webhook_id)
    .bind(tenant_id)
    .bind(event_id)
    .bind(&actor.id)
    .fetch_one(&mut *tx)
    .await?;
    let body = json!({"data": delivery});
    key.finish(&mut tx, &actor, StatusCode::ACCEPTED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(body)))
}

#[derive(Debug, Deserialize)]
struct DeliveryQuery {
    #[serde(default = "default_limit")]
    limit: i64,
}

const fn default_limit() -> i64 {
    50
}

async fn deliveries(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, webhook_id)): Path<(Uuid, Uuid)>,
    Query(query): Query<DeliveryQuery>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ViewAudit).await?;
    if !(1..=200).contains(&query.limit) {
        return Err(ApiError::bad_request(
            "invalid_pagination",
            "limit must be 1-200",
        ));
    }
    find_endpoint(&state.pool, tenant_id, webhook_id, false).await?;
    let rows = sqlx::query_as::<_, WebhookDelivery>(sqlx::AssertSqlSafe(format!(
        r#"
        SELECT {WEBHOOK_DELIVERY_COLUMNS} FROM webhook_deliveries
        WHERE tenant_id = $1 AND endpoint_id = $2
        ORDER BY created_at DESC, id DESC
        LIMIT $3
        "#
    )))
    .bind(tenant_id)
    .bind(webhook_id)
    .bind(query.limit)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({"data": rows})))
}

/// Send a failed delivery again, with a fresh attempt budget.
async fn retry_delivery(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, webhook_id, delivery_id)): Path<(Uuid, Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageWebhooks).await?;
    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/tenants/{tenant_id}/webhooks/{webhook_id}/deliveries/{delivery_id}/retry"),
        &delivery_id,
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    let status = sqlx::query_scalar::<_, String>(
        r#"
        SELECT status FROM webhook_deliveries
        WHERE id = $1 AND endpoint_id = $2 AND tenant_id = $3
        FOR UPDATE
        "#,
    )
    .bind(delivery_id)
    .bind(webhook_id)
    .bind(tenant_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("webhook delivery"))?;
    if status != "failed" {
        return Err(ApiError::conflict(
            "delivery_not_failed",
            "only failed deliveries can be retried",
        ));
    }
    let delivery = sqlx::query_as::<_, WebhookDelivery>(sqlx::AssertSqlSafe(format!(
        r#"
        UPDATE webhook_deliveries
        SET status = 'pending', attempts = 0, next_attempt_at = now(),
            locked_until = NULL, updated_at = now()
        WHERE id = $1
        RETURNING {WEBHOOK_DELIVERY_COLUMNS}
        "#
    )))
    .bind(delivery_id)
    .fetch_one(&mut *tx)
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "webhook.delivery_retried",
        "webhook_delivery",
        delivery_id.to_string(),
        json!({"webhookId": webhook_id, "eventId": delivery.event_id}),
    )
    .await?;
    let body = json!({"data": delivery});
    key.finish(&mut tx, &actor, StatusCode::ACCEPTED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(body)))
}
