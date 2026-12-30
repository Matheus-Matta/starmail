//! Mailbox (user account) administration.
//!
//! Passwords are accepted only on create and rotate. They are sealed with the
//! control-plane master key, bound to the tenant, stored solely inside the
//! job payload until the worker applies them, and never returned or cached in
//! idempotency records (the request hash uses a keyed fingerprint instead).

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::ApiError,
    idempotency::Key,
    model::{
        CreateMailboxRequest, DOMAIN_COLUMNS, Domain, MAILBOX_COLUMNS, Mailbox,
        RotateMailboxCredentialsRequest,
    },
    rbac::{self, Permission},
    validation,
};

use super::{
    AppState, check_version, expected_version,
    legal_holds::{HoldScope, refuse_if_held},
    tenants::{
        allocation, etag, find_quota, find_tenant, insert_audit, insert_job, is_unique_violation,
        lock_tenant, require_active,
    },
};

pub const PASSWORD_PURPOSE: &str = "mailbox_password";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/tenants/{tenant_id}/mailboxes", get(list).post(create))
        .route(
            "/tenants/{tenant_id}/mailboxes/{mailbox_id}",
            get(get_one).delete(delete_mailbox),
        )
        .route(
            "/tenants/{tenant_id}/mailboxes/{mailbox_id}/disable",
            post(disable),
        )
        .route(
            "/tenants/{tenant_id}/mailboxes/{mailbox_id}/enable",
            post(enable),
        )
        .route(
            "/tenants/{tenant_id}/mailboxes/{mailbox_id}/rotate-credentials",
            post(rotate_credentials),
        )
}

async fn list(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    find_tenant(&state, tenant_id).await?;
    let mailboxes = sqlx::query_as::<_, Mailbox>(sqlx::AssertSqlSafe(format!(
        r#"
        SELECT {MAILBOX_COLUMNS} FROM mailboxes
        WHERE tenant_id = $1 AND status <> 'deleted'
        ORDER BY created_at, id
        "#
    )))
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({"data": mailboxes})))
}

async fn get_one(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, mailbox_id)): Path<(Uuid, Uuid)>,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    let mailbox = sqlx::query_as::<_, Mailbox>(sqlx::AssertSqlSafe(format!(
        "SELECT {MAILBOX_COLUMNS} FROM mailboxes WHERE tenant_id = $1 AND id = $2 AND status <> 'deleted'"
    )))
    .bind(tenant_id)
    .bind(mailbox_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found("mailbox"))?;
    Ok((etag(mailbox.version), Json(json!({"data": mailbox}))))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateFingerprint<'a> {
    domain_id: Uuid,
    local_part: &'a str,
    display_name: Option<&'a str>,
    quota_bytes: Option<i64>,
    password_fingerprint: String,
}

async fn create(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<CreateMailboxRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageMailboxes).await?;
    state.load_tenant_key(tenant_id).await?;
    let local_part = validation::local_part(&request.local_part)?;
    let display_name = validation::mailbox_display_name(request.display_name.as_deref())?;
    validation::password(&request.password)?;
    let requested_quota = request
        .quota_bytes
        .map(validation::quota_bytes)
        .transpose()?;

    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/tenants/{tenant_id}/mailboxes"),
        &CreateFingerprint {
            domain_id: request.domain_id,
            local_part: &local_part,
            display_name: display_name.as_deref(),
            quota_bytes: requested_quota,
            password_fingerprint: state
                .secrets
                .fingerprint("idempotency/mailbox-password", request.password.as_bytes()),
        },
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }

    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    require_active(&tenant)?;

    let domain = sqlx::query_as::<_, Domain>(sqlx::AssertSqlSafe(format!(
        "SELECT {DOMAIN_COLUMNS} FROM domains WHERE tenant_id = $1 AND id = $2"
    )))
    .bind(tenant_id)
    .bind(request.domain_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("domain"))?;
    if !matches!(domain.status.as_str(), "verified" | "active") {
        return Err(ApiError::conflict(
            "domain_not_verified",
            "mailboxes can only be created on verified domains",
        ));
    }

    let quota_bytes = check_capacity(&mut tx, tenant_id, requested_quota).await?;

    let mailbox_id = Uuid::now_v7();
    let address = format!("{local_part}@{}", domain.name);
    let insert = sqlx::query_as::<_, Mailbox>(sqlx::AssertSqlSafe(format!(
        r#"
        INSERT INTO mailboxes
            (id, tenant_id, domain_id, local_part, address, display_name, quota_bytes)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        RETURNING {MAILBOX_COLUMNS}
        "#
    )))
    .bind(mailbox_id)
    .bind(tenant_id)
    .bind(domain.id)
    .bind(&local_part)
    .bind(&address)
    .bind(&display_name)
    .bind(quota_bytes)
    .fetch_one(&mut *tx)
    .await;
    let mailbox = match insert {
        Ok(mailbox) => mailbox,
        Err(error) if is_unique_violation(&error) => {
            return Err(ApiError::conflict(
                "mailbox_exists",
                "a mailbox with this address already exists",
            ));
        }
        Err(error) => return Err(error.into()),
    };

    let sealed = state
        .secrets
        .seal(tenant_id, PASSWORD_PURPOSE, request.password.as_bytes())
        .map_err(ApiError::internal)?;
    let job_id = insert_job(
        &mut tx,
        tenant_id,
        "provision_mailbox",
        Some(mailbox.id),
        json!({"sealedPassword": sealed}),
    )
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "mailbox.created",
        "mailbox",
        mailbox.id.to_string(),
        json!({"address": mailbox.address, "quotaBytes": quota_bytes}),
    )
    .await?;

    let body = json!({"data": mailbox, "meta": {"jobId": job_id}});
    key.finish(&mut tx, &actor, StatusCode::CREATED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(body)))
}

/// The quota of one more mailbox (the requested one, else the tenant
/// default), once the tenant's mailbox count and storage allow it.
pub(super) async fn check_capacity(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
    requested_quota: Option<i64>,
) -> Result<i64, ApiError> {
    let quota = find_quota(&mut **tx, tenant_id).await?;
    let quota_bytes = requested_quota.unwrap_or(quota.default_mailbox_quota_bytes);
    let current = allocation(tx, tenant_id).await?;
    if current.mailboxes + 1 > i64::from(quota.max_mailboxes) {
        return Err(ApiError::quota_exceeded(
            "maxMailboxes",
            i64::from(quota.max_mailboxes),
            current.mailboxes + 1,
        ));
    }
    let storage_after = current.storage_bytes.saturating_add(quota_bytes);
    if storage_after > quota.max_storage_bytes {
        return Err(ApiError::quota_exceeded(
            "maxStorageBytes",
            quota.max_storage_bytes,
            storage_after,
        ));
    }
    Ok(quota_bytes)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MutationFingerprint {
    expected_version: i64,
    password_fingerprint: Option<String>,
}

struct MailboxMutation {
    method: &'static str,
    route: &'static str,
    allowed_from: &'static [&'static str],
    target_status: Option<&'static str>,
    job_kind: &'static str,
    action: &'static str,
    audit_action: &'static str,
    password: Option<String>,
}

async fn mutate(
    state: AppState,
    actor: Actor,
    tenant_id: Uuid,
    mailbox_id: Uuid,
    headers: HeaderMap,
    spec: MailboxMutation,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageMailboxes).await?;
    state.load_tenant_key(tenant_id).await?;
    let expected = expected_version(&headers)?;
    let key = Key::from_request(
        &headers,
        spec.method,
        format!(
            "/v1/tenants/{tenant_id}/mailboxes/{mailbox_id}/{}",
            spec.route
        ),
        &MutationFingerprint {
            expected_version: expected,
            password_fingerprint: spec.password.as_ref().map(|password| {
                state
                    .secrets
                    .fingerprint("idempotency/mailbox-password", password.as_bytes())
            }),
        },
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    require_active(&tenant)?;
    if spec.password.is_some() && super::sso::sso_enabled(&mut *tx, tenant_id).await? {
        return Err(ApiError::conflict(
            "sso_enabled",
            "the tenant signs in through single sign-on; mailbox passwords are not used",
        ));
    }

    let current = sqlx::query_as::<_, Mailbox>(sqlx::AssertSqlSafe(format!(
        r#"
        SELECT {MAILBOX_COLUMNS} FROM mailboxes
        WHERE tenant_id = $1 AND id = $2 AND status <> 'deleted'
        FOR UPDATE
        "#
    )))
    .bind(tenant_id)
    .bind(mailbox_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("mailbox"))?;
    check_version(expected, current.version)?;
    if spec.job_kind == "delete_mailbox" {
        refuse_if_held(
            &mut tx,
            tenant_id,
            HoldScope::Mailbox(mailbox_id),
            "deleting this mailbox",
        )
        .await?;
    }
    if !spec.allowed_from.contains(&current.status.as_str()) {
        return Err(ApiError::conflict(
            "invalid_mailbox_state",
            format!(
                "this operation is not allowed while the mailbox is {}",
                current.status
            ),
        ));
    }

    let mailbox = sqlx::query_as::<_, Mailbox>(sqlx::AssertSqlSafe(format!(
        r#"
        UPDATE mailboxes
        SET status = COALESCE($2, status), version = version + 1, updated_at = now()
        WHERE id = $1
        RETURNING {MAILBOX_COLUMNS}
        "#
    )))
    .bind(mailbox_id)
    .bind(spec.target_status)
    .fetch_one(&mut *tx)
    .await?;

    let mut payload = json!({"action": spec.action});
    if let Some(password) = &spec.password {
        payload["sealedPassword"] = Value::String(
            state
                .secrets
                .seal(tenant_id, PASSWORD_PURPOSE, password.as_bytes())
                .map_err(ApiError::internal)?,
        );
    }
    let job_id = insert_job(&mut tx, tenant_id, spec.job_kind, Some(mailbox_id), payload).await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        spec.audit_action,
        "mailbox",
        mailbox_id.to_string(),
        json!({"address": mailbox.address, "fromStatus": current.status, "jobId": job_id}),
    )
    .await?;
    let body = json!({"data": mailbox, "meta": {"jobId": job_id}});
    key.finish(&mut tx, &actor, StatusCode::ACCEPTED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(body)))
}

async fn disable(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, mailbox_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    mutate(
        state,
        actor,
        tenant_id,
        mailbox_id,
        headers,
        MailboxMutation {
            method: "POST",
            route: "disable",
            allowed_from: &["active"],
            target_status: Some("disabled"),
            job_kind: "update_mailbox",
            action: "disable",
            audit_action: "mailbox.disabled",
            password: None,
        },
    )
    .await
}

async fn enable(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, mailbox_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    mutate(
        state,
        actor,
        tenant_id,
        mailbox_id,
        headers,
        MailboxMutation {
            method: "POST",
            route: "enable",
            allowed_from: &["disabled"],
            target_status: Some("active"),
            job_kind: "update_mailbox",
            action: "enable",
            audit_action: "mailbox.enabled",
            password: None,
        },
    )
    .await
}

async fn rotate_credentials(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, mailbox_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(request): Json<RotateMailboxCredentialsRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    validation::password(&request.password)?;
    mutate(
        state,
        actor,
        tenant_id,
        mailbox_id,
        headers,
        MailboxMutation {
            method: "POST",
            route: "rotate-credentials",
            allowed_from: &["active", "disabled"],
            target_status: None,
            job_kind: "update_mailbox",
            action: "set_password",
            audit_action: "mailbox.credentials_rotated",
            password: Some(request.password),
        },
    )
    .await
}

async fn delete_mailbox(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, mailbox_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    mutate(
        state,
        actor,
        tenant_id,
        mailbox_id,
        headers,
        MailboxMutation {
            method: "DELETE",
            route: "delete",
            allowed_from: &["active", "disabled", "failed"],
            target_status: Some("deleting"),
            job_kind: "delete_mailbox",
            action: "delete",
            audit_action: "mailbox.deletion_requested",
            password: None,
        },
    )
    .await
}
