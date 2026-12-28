//! Signed audit export (see `crate::audit_export` for the format).

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, header},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    audit_export,
    auth::Actor,
    error::ApiError,
    model::AuditEvent,
    rbac::{self, Permission},
};

use super::{
    AppState,
    tenants::{find_tenant, insert_audit},
};

pub const MAX_EVENTS: i64 = 5000;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/tenants/{tenant_id}/audit-export", get(export))
        .route("/audit-export/keys", get(keys))
}

/// The verifying keys, public by design so anyone holding an export can
/// check it: the current one first, then the previous root's, then every
/// key that signed before a root rotation.
async fn keys(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let mut keys = state.secrets.audit_verifying_keys();
    let stored = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT public_key FROM audit_signing_keys ORDER BY created_at DESC, kid",
    )
    .fetch_all(&state.pool)
    .await?;
    for bytes in stored {
        let Ok(bytes) = <[u8; 32]>::try_from(bytes.as_slice()) else {
            continue;
        };
        if let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            && !keys.contains(&key)
        {
            keys.push(key);
        }
    }
    let keys: Vec<Value> = keys.iter().map(audit_export::jwk).collect();
    Ok(Json(json!({ "keys": keys })))
}

#[derive(Debug, Deserialize)]
struct ExportQuery {
    /// Continue after this event id (the previous page's `next`).
    after: Option<Uuid>,
    #[serde(default = "default_limit")]
    limit: i64,
}

const fn default_limit() -> i64 {
    MAX_EVENTS
}

async fn export(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    Query(query): Query<ExportQuery>,
) -> Result<(HeaderMap, Vec<u8>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ViewAudit).await?;
    if !(1..=MAX_EVENTS).contains(&query.limit) {
        return Err(ApiError::bad_request(
            "invalid_pagination",
            format!("limit must be 1-{MAX_EVENTS}"),
        ));
    }
    let tenant = find_tenant(&state, tenant_id).await?;

    let mut tx = state.pool.begin().await?;
    // A cursor must be an event of this tenant.
    let cursor = match query.after {
        Some(after) => Some(
            sqlx::query_as::<_, (chrono::DateTime<chrono::Utc>, Uuid)>(
                "SELECT created_at, id FROM audit_events WHERE id = $1 AND tenant_id = $2",
            )
            .bind(after)
            .bind(tenant_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| {
                ApiError::bad_request("invalid_cursor", "after must be an event of this tenant")
            })?,
        ),
        None => None,
    };
    let mut events = sqlx::query_as::<_, AuditEvent>(
        r#"
        SELECT id, tenant_id, actor_id, action, resource_type, resource_id, metadata, created_at
        FROM audit_events
        WHERE tenant_id = $1
          AND ($2::timestamptz IS NULL OR (created_at, id) > ($2, $3))
        ORDER BY created_at, id
        LIMIT $4
        "#,
    )
    .bind(tenant_id)
    .bind(cursor.map(|(at, _)| at))
    .bind(cursor.map(|(_, id)| id))
    .bind(query.limit + 1)
    .fetch_all(&mut *tx)
    .await?;
    let complete = events.len() as i64 <= query.limit;
    events.truncate(query.limit as usize);
    let next = if complete {
        None
    } else {
        events.last().map(|event| event.id)
    };

    // Exporting is itself recorded; the record shows in later exports.
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "audit.exported",
        "tenant",
        tenant_id.to_string(),
        json!({"after": query.after, "eventCount": events.len(), "complete": complete}),
    )
    .await?;
    tx.commit().await?;

    let generated_at = chrono::Utc::now();
    let rows: Vec<Value> = events
        .iter()
        .map(|event| {
            json!({
                "id": event.id,
                "createdAt": event.created_at,
                "actorId": event.actor_id,
                "action": event.action,
                "resourceType": event.resource_type,
                "resourceId": event.resource_id,
                "metadata": event.metadata,
            })
        })
        .collect();
    let bytes = audit_export::render(
        json!({
            "format": audit_export::FORMAT,
            "tenantId": tenant_id,
            "tenantSlug": tenant.slug,
            "generatedAt": generated_at,
            "exportedBy": actor.id,
            "after": query.after,
        }),
        &rows,
        json!({"eventCount": rows.len(), "complete": complete, "next": next}),
        &state.secrets.audit_signing_key(),
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson; charset=utf-8"),
    );
    let filename = format!(
        "attachment; filename=\"starmail-audit-{}-{}.ndjson\"",
        tenant.slug,
        generated_at.format("%Y%m%dT%H%M%SZ")
    );
    if let Ok(value) = HeaderValue::from_str(&filename) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((headers, bytes))
}
