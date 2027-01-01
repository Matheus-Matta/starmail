//! Personal data (LGPD, Lei 13.709/2018; see LGPD.md).
//!
//! - `GET /privacy` (public): who answers for personal data here, the DPO's
//!   contact ("encarregado", LGPD art. 41 § 1) and the retention in force.
//! - `GET /v1/tenants/{tenant_id}/personal-data?address=`: what the control
//!   plane holds about one address of the tenant, for the tenant (the
//!   controller of its users' data) to answer a data subject's request
//!   (LGPD art. 18 and 19). Mail itself lives in the tenant's cell: the
//!   report says where, and how it is exported and erased.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
    routing::get,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::ApiError,
    notify,
    rbac::{self, Permission},
};

use super::{
    AppState,
    tenants::{find_tenant, insert_audit},
};

/// The most audit events a report lists (all are counted).
pub const MAX_AUDIT_EVENTS: i64 = 1000;

pub fn routes() -> Router<AppState> {
    Router::new().route("/tenants/{tenant_id}/personal-data", get(report))
}

fn retention_json(state: &AppState) -> Value {
    json!({
        "idempotencyDays": state.retention.idempotency_days,
        "noticeDays": state.retention.notice_days,
        "auditDays": state.retention.audit_days,
        "auditArchived": state.audit_archive,
        "webhookDeliveryDays": crate::webhooks::RETENTION_DAYS,
    })
}

/// `GET /privacy`: JSON for `Accept: application/json`, else a small page.
pub(super) async fn notice(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let notice = &*state.privacy;
    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains("application/json"));
    if wants_json {
        return Json(json!({"data": {
            "controller": notice.controller,
            "dpo": {"name": notice.dpo_name, "email": notice.dpo_email},
            "policyUrl": notice.policy_url,
            "retention": retention_json(&state),
        }}))
        .into_response();
    }
    let mut page = String::from(
        "<!DOCTYPE html>\n<html lang=\"pt-BR\"><head><meta charset=\"utf-8\">\
         <title>Privacidade</title></head><body>\n<h1>Privacidade e dados pessoais</h1>\n",
    );
    if let Some(controller) = &notice.controller {
        page.push_str(&format!(
            "<p>Este serviço é operado por <strong>{}</strong>.</p>\n",
            escape(controller)
        ));
    }
    match (&notice.dpo_name, &notice.dpo_email) {
        (name, Some(email)) => {
            let who = name
                .as_deref()
                .map(escape)
                .unwrap_or_else(|| "o encarregado".to_owned());
            let email = escape(email);
            page.push_str(&format!(
                "<p>Encarregado pelo tratamento de dados pessoais (LGPD, art. 41): {who}, \
                 <a href=\"mailto:{email}\">{email}</a>.</p>\n"
            ));
        }
        _ => page.push_str(
            "<p>O operador deste serviço ainda não publicou o contato do encarregado.</p>\n",
        ),
    }
    if let Some(url) = &notice.policy_url {
        let url = escape(url);
        page.push_str(&format!(
            "<p>Aviso de privacidade: <a href=\"{url}\">{url}</a>.</p>\n"
        ));
    }
    page.push_str(
        "<p>O conteúdo das caixas de e-mail pertence a cada organização cliente, que é a \
         controladora desses dados: pedidos sobre eles vão primeiro a ela.</p>\n</body></html>\n",
    );
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], page).into_response()
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportQuery {
    address: String,
}

/// A legal hold on the mailbox: id, reason, case, placed, released.
type HoldRow = (
    Uuid,
    String,
    Option<String>,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
);
/// A migration into it: id, status, source host and user, created, finished.
type MigrationRow = (
    Uuid,
    String,
    String,
    String,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
);

#[derive(sqlx::FromRow)]
struct MailboxRow {
    id: Uuid,
    address: String,
    display_name: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
    external_id: Option<String>,
    status: String,
    quota_bytes: i64,
    used_bytes: Option<i64>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

/// What the control plane holds about `address` in the tenant. Tenant
/// administrators only (`manage_access`): it answers a data subject's
/// request on the tenant's behalf. Each report is audited, with a hash of
/// the address, not the address.
async fn report(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    Query(query): Query<ReportQuery>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageAccess).await?;
    find_tenant(&state, tenant_id).await?;
    let address = query.address.trim().to_lowercase();
    if !notify::valid_address(&address) {
        return Err(ApiError::bad_request(
            "invalid_address",
            "address must be a single e-mail address",
        ));
    }

    let mailbox: Option<MailboxRow> = sqlx::query_as(
        "SELECT id, address, display_name, given_name, family_name, external_id, status,
                quota_bytes, used_bytes, created_at, updated_at
         FROM mailboxes WHERE tenant_id = $1 AND lower(address) = $2
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(tenant_id)
    .bind(&address)
    .fetch_optional(&state.pool)
    .await?;
    let mailbox_id = mailbox.as_ref().map(|mailbox| mailbox.id);

    let legal_holds: Vec<HoldRow> = match mailbox_id {
        Some(id) => {
            sqlx::query_as(
                "SELECT id, reason, case_reference, placed_at, released_at
                 FROM legal_holds WHERE tenant_id = $1 AND mailbox_id = $2 ORDER BY placed_at",
            )
            .bind(tenant_id)
            .bind(id)
            .fetch_all(&state.pool)
            .await?
        }
        None => Vec::new(),
    };

    let migrations: Vec<MigrationRow> = sqlx::query_as(
        "SELECT id, status, source_host, source_username, created_at, finished_at
             FROM mail_migrations
             WHERE tenant_id = $1 AND (mailbox_id = $2 OR lower(source_username) = $3)
             ORDER BY created_at",
    )
    .bind(tenant_id)
    .bind(mailbox_id)
    .bind(&address)
    .fetch_all(&state.pool)
    .await?;

    let security_contact: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM tenant_security_contacts WHERE tenant_id = $1 AND email = $2)",
    )
    .bind(tenant_id)
    .bind(&address)
    .fetch_one(&state.pool)
    .await?;

    // Events about the mailbox, or naming the address.
    let audit_filter = "tenant_id = $1 AND (resource_id = $2 OR lower(metadata->>'address') = $3)";
    let mailbox_key = mailbox_id.map(|id| id.to_string()).unwrap_or_default();
    let audit_total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM audit_events WHERE {audit_filter}"
    )))
    .bind(tenant_id)
    .bind(&mailbox_key)
    .bind(&address)
    .fetch_one(&state.pool)
    .await?;
    let audit: Vec<(Uuid, String, String, String, String, DateTime<Utc>)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT id, action, actor_id, resource_type, resource_id, created_at
             FROM audit_events WHERE {audit_filter} ORDER BY created_at LIMIT $4"
        )))
        .bind(tenant_id)
        .bind(&mailbox_key)
        .bind(&address)
        .bind(MAX_AUDIT_EVENTS)
        .fetch_all(&state.pool)
        .await?;

    let mut tx = state.pool.begin().await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "tenant.personal_data_reported",
        "personal_data",
        address_hash(&address),
        json!({
            "mailboxFound": mailbox.is_some(),
            "auditEvents": audit_total,
        }),
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({"data": {
        "address": address,
        "generatedAt": Utc::now(),
        "mailbox": mailbox.map(|m| json!({
            "id": m.id,
            "address": m.address,
            "displayName": m.display_name,
            "givenName": m.given_name,
            "familyName": m.family_name,
            "externalId": m.external_id,
            "status": m.status,
            "quotaBytes": m.quota_bytes,
            "usedBytes": m.used_bytes,
            "createdAt": m.created_at,
            "updatedAt": m.updated_at,
        })),
        "legalHolds": legal_holds.into_iter().map(|(id, reason, case, placed, released)| json!({
            "id": id, "reason": reason, "caseReference": case,
            "placedAt": placed, "releasedAt": released,
        })).collect::<Vec<_>>(),
        "migrations": migrations.into_iter().map(|(id, status, host, user, created, finished)| json!({
            "id": id, "status": status, "sourceHost": host, "sourceUsername": user,
            "createdAt": created, "finishedAt": finished,
        })).collect::<Vec<_>>(),
        "securityContact": security_contact,
        "auditEvents": {
            "total": audit_total,
            "listed": audit.iter().map(|(id, action, actor_id, resource_type, resource_id, at)| json!({
                "id": id, "action": action, "actorId": actor_id,
                "resourceType": resource_type, "resourceId": resource_id, "createdAt": at,
            })).collect::<Vec<_>>(),
            "retainedBecause": "security and accountability records (LGPD art. 16 I and art. 7 VI; records of processing, art. 37); see LGPD.md",
        },
        "mail": {
            "where": "the tenant's own cell, encrypted at rest",
            "export": "the user's IMAP or JMAP access, or the tenant's backups",
            "erase": "DELETE /v1/tenants/{tenantId}/mailboxes/{mailboxId}; deleting the tenant erases its cells and keys",
        },
        "retention": retention_json(&state),
    }})))
}

/// The address as the audit log records a report about it: a hash, so the
/// log of requests does not itself collect addresses.
fn address_hash(address: &str) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(address.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_audit_keys_by_hash_not_address() {
        let hashed = address_hash("ana@acme.example");
        assert!(hashed.starts_with("sha256:"));
        assert_eq!(hashed.len(), "sha256:".len() + 64);
        assert!(!hashed.contains("ana"));
        assert_eq!(hashed, address_hash("ana@acme.example"));
    }

    #[test]
    fn notice_page_escapes_what_it_is_given() {
        assert_eq!(
            escape("<a href=\"x\">&</a>"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&lt;/a&gt;"
        );
    }
}
