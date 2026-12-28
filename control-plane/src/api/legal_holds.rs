//! Legal holds: preserve a tenant's mail for litigation or investigation.
//!
//! While any hold of a tenant is active:
//!
//! * the tenant cannot be deleted, and no backup can be deleted, expire or
//!   be restored over the current data;
//! * the cell stops purging Trash (`DataRetention.expungeTrashAfter` is
//!   cleared through the mail policy, which is applied again when the
//!   first hold is placed and when the last one is released).
//!
//! A hold names either the whole tenant or one mailbox; a mailbox hold also
//! prevents deleting that mailbox, a tenant hold every mailbox. Holds are
//! placed and released by tenant administrators (`manage_legal_holds`) or
//! platform administrators; a hold a platform administrator placed can only
//! be released by one. Every step is audited, and released holds stay listed.
//!
//! Not covered: a user emptying Trash or destroying a message through IMAP
//! or JMAP. Scheduled backups keep the state at each backup.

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
    model::{LEGAL_HOLD_COLUMNS, LegalHold, PlaceLegalHoldRequest, ReleaseLegalHoldRequest},
    rbac::{self, Permission},
    validation,
};

use super::{
    AppState,
    tenants::{find_tenant, insert_audit, insert_job, lock_tenant},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/tenants/{tenant_id}/legal-holds", get(list).post(place))
        .route(
            "/tenants/{tenant_id}/legal-holds/{hold_id}/release",
            post(release),
        )
}

/// What an action would destroy.
#[derive(Debug, Clone, Copy)]
pub enum HoldScope {
    /// Data of the whole tenant: any active hold refuses it.
    Tenant,
    /// One mailbox: a tenant hold or a hold of that mailbox refuses it.
    Mailbox(Uuid),
}

pub async fn has_active_hold<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    tenant_id: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM legal_holds WHERE tenant_id = $1 AND released_at IS NULL)",
    )
    .bind(tenant_id)
    .fetch_one(executor)
    .await
}

/// Refuse `action` (409 `legal_hold_active`) while a hold covers `scope`.
/// Call it holding the tenant lock, as placing a hold takes it too.
pub async fn refuse_if_held(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
    scope: HoldScope,
    action: &str,
) -> Result<(), ApiError> {
    let mailbox_id = match scope {
        HoldScope::Tenant => None,
        HoldScope::Mailbox(id) => Some(id),
    };
    let hold: Option<Uuid> = sqlx::query_scalar(
        r#"
        SELECT id FROM legal_holds
        WHERE tenant_id = $1 AND released_at IS NULL
          AND ($2::uuid IS NULL OR mailbox_id IS NULL OR mailbox_id = $2)
        ORDER BY placed_at
        LIMIT 1
        "#,
    )
    .bind(tenant_id)
    .bind(mailbox_id)
    .fetch_optional(&mut **tx)
    .await?;
    match hold {
        Some(hold_id) => Err(ApiError::conflict(
            "legal_hold_active",
            format!("legal hold {hold_id} is active; {action} is not allowed"),
        )),
        None => Ok(()),
    }
}

/// Holds change what the cell may purge: bump the mail policy generation
/// and, for a running cell, apply it again.
async fn reapply_mail_policy(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
    status: &str,
) -> Result<Option<Uuid>, ApiError> {
    sqlx::query(
        "UPDATE tenants SET mail_policy_generation = mail_policy_generation + 1 WHERE id = $1",
    )
    .bind(tenant_id)
    .execute(&mut **tx)
    .await?;
    if matches!(status, "active" | "provisioning") {
        Ok(Some(
            insert_job(tx, tenant_id, "apply_mail_policy", None, json!({})).await?,
        ))
    } else {
        Ok(None)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListQuery {
    /// Only holds still in force.
    #[serde(default)]
    active: bool,
}

async fn list(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ViewAudit).await?;
    find_tenant(&state, tenant_id).await?;
    let holds = sqlx::query_as::<_, LegalHold>(sqlx::AssertSqlSafe(format!(
        r#"
        SELECT {LEGAL_HOLD_COLUMNS} FROM legal_holds
        WHERE tenant_id = $1 AND (NOT $2 OR released_at IS NULL)
        ORDER BY placed_at DESC, id DESC
        LIMIT 500
        "#
    )))
    .bind(tenant_id)
    .bind(query.active)
    .fetch_all(&state.pool)
    .await?;
    let active = holds.iter().any(|hold| hold.released_at.is_none());
    Ok(Json(json!({"data": holds, "meta": {"active": active}})))
}

async fn place(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<PlaceLegalHoldRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageLegalHolds).await?;
    let request = PlaceLegalHoldRequest {
        reason: validation::text("reason", &request.reason, 1, 500)?,
        case_reference: request
            .case_reference
            .as_deref()
            .map(|reference| validation::text("caseReference", reference, 1, 120))
            .transpose()?,
        mailbox_id: request.mailbox_id,
    };
    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/tenants/{tenant_id}/legal-holds"),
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
            format!("the tenant is {}; nothing is left to hold", tenant.status),
        ));
    }
    let mut address = None;
    if let Some(mailbox_id) = request.mailbox_id {
        let found: Option<(String, String)> = sqlx::query_as(
            "SELECT address, status FROM mailboxes WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(mailbox_id)
        .fetch_optional(&mut *tx)
        .await?;
        match found {
            Some((_, status)) if matches!(status.as_str(), "deleting" | "deleted") => {
                return Err(ApiError::conflict(
                    "mailbox_not_active",
                    format!("the mailbox is {status}; nothing is left to hold"),
                ));
            }
            Some((found_address, _)) => address = Some(found_address),
            None => return Err(ApiError::not_found("mailbox")),
        }
    }
    let first = !has_active_hold(&mut *tx, tenant_id).await?;
    let hold = sqlx::query_as::<_, LegalHold>(sqlx::AssertSqlSafe(format!(
        r#"
        INSERT INTO legal_holds
            (id, tenant_id, mailbox_id, reason, case_reference, placed_by, placed_by_platform)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        RETURNING {LEGAL_HOLD_COLUMNS}
        "#
    )))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(request.mailbox_id)
    .bind(&request.reason)
    .bind(&request.case_reference)
    .bind(&actor.id)
    .bind(actor.platform_admin)
    .fetch_one(&mut *tx)
    .await?;
    let job_id = if first {
        reapply_mail_policy(&mut tx, tenant_id, &tenant.status).await?
    } else {
        None
    };
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "legal_hold.placed",
        "legal_hold",
        hold.id.to_string(),
        json!({
            "mailboxId": hold.mailbox_id,
            "address": address,
            "caseReference": hold.case_reference,
            "reason": hold.reason,
            "placedByPlatform": hold.placed_by_platform,
        }),
    )
    .await?;
    let body = json!({"data": hold, "meta": {"jobId": job_id}});
    key.finish(&mut tx, &actor, StatusCode::CREATED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(body)))
}

async fn release(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, hold_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(request): Json<ReleaseLegalHoldRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageLegalHolds).await?;
    let request = ReleaseLegalHoldRequest {
        reason: validation::text("reason", &request.reason, 1, 500)?,
    };
    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/tenants/{tenant_id}/legal-holds/{hold_id}/release"),
        &request,
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    let hold = sqlx::query_as::<_, LegalHold>(sqlx::AssertSqlSafe(format!(
        "SELECT {LEGAL_HOLD_COLUMNS} FROM legal_holds WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
    )))
    .bind(tenant_id)
    .bind(hold_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("legal hold"))?;
    if hold.released_at.is_some() {
        return Err(ApiError::conflict(
            "legal_hold_released",
            "the legal hold is already released",
        ));
    }
    if hold.placed_by_platform && !actor.platform_admin {
        return Err(ApiError::forbidden(
            "a legal hold placed by a platform administrator can only be released by one",
        ));
    }
    let released = sqlx::query_as::<_, LegalHold>(sqlx::AssertSqlSafe(format!(
        r#"
        UPDATE legal_holds SET released_at = now(), released_by = $3, release_reason = $4
        WHERE tenant_id = $1 AND id = $2
        RETURNING {LEGAL_HOLD_COLUMNS}
        "#
    )))
    .bind(tenant_id)
    .bind(hold_id)
    .bind(&actor.id)
    .bind(&request.reason)
    .fetch_one(&mut *tx)
    .await?;
    let last = !has_active_hold(&mut *tx, tenant_id).await?;
    let job_id = if last {
        reapply_mail_policy(&mut tx, tenant_id, &tenant.status).await?
    } else {
        None
    };
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "legal_hold.released",
        "legal_hold",
        hold_id.to_string(),
        json!({
            "mailboxId": released.mailbox_id,
            "caseReference": released.case_reference,
            "reason": request.reason,
            "remainingActiveHolds": !last,
        }),
    )
    .await?;
    let body = json!({"data": released, "meta": {"jobId": job_id}});
    key.finish(&mut tx, &actor, StatusCode::OK, &body).await?;
    tx.commit().await?;
    Ok((StatusCode::OK, Json(body)))
}
