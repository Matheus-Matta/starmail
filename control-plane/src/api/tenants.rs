use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::ApiError,
    idempotency::Key,
    model::{
        Branding, Cell, CreateTenantRequest, QUOTA_COLUMNS, TENANT_COLUMNS, Tenant, TenantQuota,
        UpdateQuotaRequest, plan_quota,
    },
    rbac::{self, Permission},
    validation,
};

use super::{
    AppState, check_version, expected_version,
    legal_holds::{HoldScope, refuse_if_held},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(list).post(create))
        .route("/{tenant_id}", get(get_one).delete(delete_tenant))
        .route("/{tenant_id}/cell", get(get_cell))
        .route("/{tenant_id}/suspend", post(suspend))
        .route("/{tenant_id}/resume", post(resume))
        .route("/{tenant_id}/rotate-credentials", post(rotate_credentials))
        .route("/{tenant_id}/quota", get(get_quota).put(update_quota))
        .route("/{tenant_id}/usage", get(usage))
        .route("/{tenant_id}/branding", put(update_branding))
}

async fn get_cell(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    let cell = sqlx::query_as::<_, Cell>(
        r#"
        SELECT id, tenant_id, provider, status, hostname, metadata, created_at, updated_at
        FROM cells WHERE tenant_id = $1
        "#,
    )
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found("tenant cell"))?;
    let (host, previous): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT cell_host, cell_host_previous FROM tenants WHERE id = $1")
            .bind(tenant_id)
            .fetch_one(&state.pool)
            .await?;
    let mut data = serde_json::to_value(&cell).map_err(ApiError::internal)?;
    data["cellHost"] = json!(host);
    data["movingFrom"] = json!(previous);
    Ok(Json(json!({"data": data})))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListQuery {
    #[serde(default = "default_limit")]
    limit: i64,
    #[serde(default)]
    offset: i64,
}

const fn default_limit() -> i64 {
    50
}

async fn list(
    State(state): State<AppState>,
    actor: Actor,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    if !(1..=200).contains(&query.limit) || query.offset < 0 {
        return Err(ApiError::bad_request(
            "invalid_pagination",
            "limit must be 1-200 and offset must be non-negative",
        ));
    }

    let tenants = sqlx::query_as::<_, Tenant>(
        r#"
        SELECT DISTINCT t.id, t.slug, t.display_name, t.status, t.plan, t.branding, t.version,
               t.created_at, t.updated_at
        FROM tenants t
        LEFT JOIN effective_role_bindings rb ON rb.tenant_id = t.id AND rb.actor_id = $3
        WHERE $4 OR rb.id IS NOT NULL
        ORDER BY t.created_at, t.id
        LIMIT $1 OFFSET $2
        "#,
    )
    .bind(query.limit)
    .bind(query.offset)
    .bind(&actor.id)
    // Support staff see the tenant directory so they can open break-glass
    // access; reading anything inside a tenant still needs a binding.
    .bind(actor.platform_admin || actor.platform_support)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(json!({"data": tenants})))
}

async fn get_one(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    let tenant = find_tenant(&state, tenant_id).await?;
    Ok((etag(tenant.version), Json(json!({"data": tenant}))))
}

async fn create(
    State(state): State<AppState>,
    actor: Actor,
    headers: HeaderMap,
    Json(request): Json<CreateTenantRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_platform_admin(&actor)?;
    let slug = validation::slug(&request.slug)?;
    let display_name = validation::display_name(&request.display_name)?;
    let plan = validation::plan(&request.plan)?;
    for (field, value) in [("cellHost", &request.cell_host), ("zone", &request.zone)] {
        if value
            .as_deref()
            .is_some_and(|value| !crate::placement::valid_id(value))
        {
            return Err(ApiError::bad_request(
                "invalid_placement",
                format!("{field} is 1-63 lowercase letters, digits and dashes"),
            ));
        }
    }
    let request = CreateTenantRequest {
        slug,
        display_name,
        plan,
        cell_host: request.cell_host,
        zone: request.zone,
    };
    let key = Key::from_request(&headers, "POST", "/v1/tenants", &request)?;
    let mut tx = state.pool.begin().await?;

    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }

    use crate::placement::{Constraints, Placement};
    let constraints = Constraints {
        host: request.cell_host.as_deref(),
        zone: request.zone.as_deref(),
        exclude: None,
    };
    let cell_host = match crate::placement::choose(&mut tx, &constraints).await? {
        Placement::Host(host) => Some(host),
        // A single-host deployment whose worker has not started yet.
        Placement::Unregistered if request.cell_host.is_none() && request.zone.is_none() => None,
        _ => {
            return Err(ApiError::conflict(
                "no_cell_host_available",
                "no cell host is active, online and below its capacity for this tenant",
            ));
        }
    };

    let tenant_id = Uuid::now_v7();
    let insert = sqlx::query_as::<_, Tenant>(sqlx::AssertSqlSafe(format!(
        r#"
        INSERT INTO tenants (id, slug, display_name, plan, cell_host)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING {TENANT_COLUMNS}
        "#
    )))
    .bind(tenant_id)
    .bind(&request.slug)
    .bind(&request.display_name)
    .bind(&request.plan)
    .bind(&cell_host)
    .fetch_one(&mut *tx)
    .await;

    let tenant = match insert {
        Ok(tenant) => tenant,
        Err(error) if is_unique_violation(&error) => {
            return Err(ApiError::conflict(
                "tenant_slug_exists",
                "a tenant with this slug already exists",
            ));
        }
        Err(error) => return Err(error.into()),
    };

    let (max_domains, max_mailboxes, max_storage, default_mailbox) = plan_quota(&tenant.plan);
    sqlx::query(
        r#"
        INSERT INTO tenant_quotas
            (tenant_id, max_domains, max_mailboxes, max_storage_bytes, default_mailbox_quota_bytes)
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(tenant.id)
    .bind(max_domains)
    .bind(max_mailboxes)
    .bind(max_storage)
    .bind(default_mailbox)
    .execute(&mut *tx)
    .await?;

    let job_id = insert_job(&mut tx, tenant.id, "provision_tenant", None, json!({})).await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant.id),
        "tenant.created",
        "tenant",
        tenant.id.to_string(),
        json!({"slug": tenant.slug, "plan": tenant.plan, "cellHost": cell_host}),
    )
    .await?;

    let body = json!({"data": tenant, "meta": {"jobId": job_id, "cellHost": cell_host}});
    key.finish(&mut tx, &actor, StatusCode::CREATED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(body)))
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct VersionedRequest {
    expected_version: i64,
}

/// Shared implementation of the lifecycle transitions. Each transition locks
/// the tenant row, checks the expected version and allowed source states,
/// applies the new status and enqueues the job that converges the data plane.
struct Transition {
    method: &'static str,
    route: &'static str,
    permission: Permission,
    allowed_from: &'static [&'static str],
    target_status: Option<&'static str>,
    job_kind: &'static str,
    audit_action: &'static str,
    cancel_pending_jobs: bool,
}

async fn transition(
    state: AppState,
    actor: Actor,
    tenant_id: Uuid,
    headers: HeaderMap,
    spec: Transition,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, spec.permission).await?;
    let expected = expected_version(&headers)?;
    let key = Key::from_request(
        &headers,
        spec.method,
        format!("/v1/tenants/{tenant_id}/{}", spec.route),
        &VersionedRequest {
            expected_version: expected,
        },
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }

    let current = lock_tenant(&mut tx, tenant_id).await?;
    check_version(expected, current.version)?;
    if spec.job_kind == "delete_tenant" {
        refuse_if_held(&mut tx, tenant_id, HoldScope::Tenant, "deleting the tenant").await?;
    }
    if !spec.allowed_from.contains(&current.status.as_str()) {
        return Err(ApiError::conflict(
            "invalid_tenant_state",
            format!(
                "this operation is not allowed while the tenant is {}",
                current.status
            ),
        ));
    }

    if spec.cancel_pending_jobs {
        sqlx::query(
            r#"
            UPDATE jobs SET status = 'cancelled', payload = '{}'::jsonb,
                last_error = 'cancelled by tenant deletion', updated_at = now()
            WHERE tenant_id = $1 AND status = 'pending' AND kind <> 'release_cell'
            "#,
        )
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        // A cell caught in a move: the host it was leaving still has its
        // resources (the deletion removes those on its current host).
        sqlx::query(
            r#"
            INSERT INTO jobs (id, tenant_id, kind, cell_host)
            SELECT $2, id, 'release_cell', cell_host_previous FROM tenants
            WHERE id = $1 AND cell_host_previous IS NOT NULL
            "#,
        )
        .bind(tenant_id)
        .bind(Uuid::now_v7())
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE tenants SET cell_host_previous = NULL WHERE id = $1")
            .bind(tenant_id)
            .execute(&mut *tx)
            .await?;
    }

    let tenant = sqlx::query_as::<_, Tenant>(sqlx::AssertSqlSafe(format!(
        r#"
        UPDATE tenants
        SET status = COALESCE($2, status), version = version + 1, updated_at = now()
        WHERE id = $1
        RETURNING {TENANT_COLUMNS}
        "#
    )))
    .bind(tenant_id)
    .bind(spec.target_status)
    .fetch_one(&mut *tx)
    .await?;

    let job_id = insert_job(&mut tx, tenant.id, spec.job_kind, None, json!({})).await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant.id),
        spec.audit_action,
        "tenant",
        tenant.id.to_string(),
        json!({"fromStatus": current.status, "jobId": job_id}),
    )
    .await?;

    let body = json!({"data": tenant, "meta": {"jobId": job_id}});
    key.finish(&mut tx, &actor, StatusCode::ACCEPTED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(body)))
}

async fn suspend(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    transition(
        state,
        actor,
        tenant_id,
        headers,
        Transition {
            method: "POST",
            route: "suspend",
            permission: Permission::ManageLifecycle,
            allowed_from: &["provisioning", "active", "failed"],
            target_status: Some("suspended"),
            job_kind: "suspend_tenant",
            audit_action: "tenant.suspended",
            cancel_pending_jobs: false,
        },
    )
    .await
}

async fn resume(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    // Resuming re-runs the idempotent provisioning reconciler, which starts
    // the existing container and reactivates the tenant once it is healthy.
    transition(
        state,
        actor,
        tenant_id,
        headers,
        Transition {
            method: "POST",
            route: "resume",
            permission: Permission::ManageLifecycle,
            allowed_from: &["suspended", "failed"],
            target_status: Some("provisioning"),
            job_kind: "provision_tenant",
            audit_action: "tenant.resumed",
            cancel_pending_jobs: false,
        },
    )
    .await
}

async fn rotate_credentials(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    transition(
        state,
        actor,
        tenant_id,
        headers,
        Transition {
            method: "POST",
            route: "rotate-credentials",
            permission: Permission::ManageLifecycle,
            allowed_from: &["active"],
            target_status: None,
            job_kind: "rotate_cell_credentials",
            audit_action: "tenant.credentials_rotation_requested",
            cancel_pending_jobs: false,
        },
    )
    .await
}

async fn delete_tenant(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    // Destroying a tenant is irreversible, so it is reserved to platform
    // administrators even though tenant admins can suspend.
    rbac::require_platform_admin(&actor)?;
    transition(
        state,
        actor,
        tenant_id,
        headers,
        Transition {
            method: "DELETE",
            route: "delete",
            permission: Permission::ManageLifecycle,
            allowed_from: &["provisioning", "active", "suspended", "failed"],
            target_status: Some("deleting"),
            job_kind: "delete_tenant",
            audit_action: "tenant.deletion_requested",
            cancel_pending_jobs: true,
        },
    )
    .await
}

async fn get_quota(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ViewUsage).await?;
    let quota = find_quota(&state.pool, tenant_id).await?;
    Ok((etag(quota.version), Json(json!({"data": quota}))))
}

async fn update_quota(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<UpdateQuotaRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_platform_admin(&actor)?;
    if request.max_domains < 0
        || request.max_mailboxes < 0
        || request.max_storage_bytes < 0
        || request.default_mailbox_quota_bytes <= 0
        || !(1..=100).contains(&request.soft_limit_percent)
    {
        return Err(ApiError::bad_request(
            "invalid_quota",
            "quota limits must be non-negative and softLimitPercent must be 1-100",
        ));
    }
    validation::quota_bytes(request.default_mailbox_quota_bytes)?;
    let expected = expected_version(&headers)?;
    let key = Key::from_request(
        &headers,
        "PUT",
        format!("/v1/tenants/{tenant_id}/quota"),
        &(expected, &request),
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    lock_tenant(&mut tx, tenant_id).await?;
    let current = sqlx::query_scalar::<_, i64>(
        "SELECT version FROM tenant_quotas WHERE tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("tenant quota"))?;
    check_version(expected, current)?;

    // Lowering a limit below current allocation is allowed (it blocks new
    // provisioning) but is surfaced to the caller so it is never silent.
    let quota = sqlx::query_as::<_, TenantQuota>(sqlx::AssertSqlSafe(format!(
        r#"
        UPDATE tenant_quotas
        SET max_domains = $2, max_mailboxes = $3, max_storage_bytes = $4,
            default_mailbox_quota_bytes = $5, soft_limit_percent = $6,
            version = version + 1, updated_at = now()
        WHERE tenant_id = $1
        RETURNING {QUOTA_COLUMNS}
        "#
    )))
    .bind(tenant_id)
    .bind(request.max_domains)
    .bind(request.max_mailboxes)
    .bind(request.max_storage_bytes)
    .bind(request.default_mailbox_quota_bytes)
    .bind(request.soft_limit_percent)
    .fetch_one(&mut *tx)
    .await?;
    let allocation = allocation(&mut tx, tenant_id).await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "tenant.quota_updated",
        "tenant_quota",
        tenant_id.to_string(),
        json!({"quota": quota}),
    )
    .await?;
    let body = json!({
        "data": quota,
        "meta": {
            "overAllocated": allocation.domains > i64::from(quota.max_domains)
                || allocation.mailboxes > i64::from(quota.max_mailboxes)
                || allocation.storage_bytes > quota.max_storage_bytes
        }
    });
    key.finish(&mut tx, &actor, StatusCode::OK, &body).await?;
    tx.commit().await?;
    Ok((StatusCode::OK, Json(body)))
}

/// Replace the tenant's branding. Tenant administrators may brand their own
/// tenant; the change bumps the tenant version, so it needs `If-Match`.
async fn update_branding(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<Branding>,
) -> Result<(StatusCode, HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageBranding).await?;
    let branding = validation::branding(request)?;
    let expected = expected_version(&headers)?;
    let key = Key::from_request(
        &headers,
        "PUT",
        format!("/v1/tenants/{tenant_id}/branding"),
        &(expected, &branding),
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        let version = cached.body["data"]["version"].as_i64().unwrap_or_default();
        return Ok((cached.status, etag(version), Json(cached.body)));
    }
    let current = lock_tenant(&mut tx, tenant_id).await?;
    if matches!(current.status.as_str(), "deleting" | "deleted") {
        return Err(ApiError::conflict(
            "tenant_not_active",
            format!("the tenant is {}; it cannot be changed", current.status),
        ));
    }
    check_version(expected, current.version)?;

    let branding = serde_json::to_value(&branding)
        .map_err(|_| ApiError::internal("branding could not be serialized"))?;
    let tenant = sqlx::query_as::<_, Tenant>(sqlx::AssertSqlSafe(format!(
        r#"
        UPDATE tenants
        SET branding = $2, version = version + 1, updated_at = now()
        WHERE id = $1
        RETURNING {TENANT_COLUMNS}
        "#
    )))
    .bind(tenant_id)
    .bind(&branding)
    .fetch_one(&mut *tx)
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "tenant.branding_updated",
        "tenant",
        tenant_id.to_string(),
        json!({"branding": branding}),
    )
    .await?;
    let body = json!({"data": tenant});
    key.finish(&mut tx, &actor, StatusCode::OK, &body).await?;
    tx.commit().await?;
    Ok((StatusCode::OK, etag(tenant.version), Json(body)))
}

async fn usage(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ViewUsage).await?;
    find_tenant(&state, tenant_id).await?;
    let quota = find_quota(&state.pool, tenant_id).await?;
    let mut tx = state.pool.begin().await?;
    let allocation = allocation(&mut tx, tenant_id).await?;
    let observed: (Option<i64>, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
        r#"
        SELECT sum(used_bytes)::bigint, max(usage_observed_at)
        FROM mailboxes WHERE tenant_id = $1 AND status <> 'deleted'
        "#,
    )
    .bind(tenant_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    let used = observed.0.unwrap_or(0);
    let soft_threshold = quota.max_storage_bytes / 100 * i64::from(quota.soft_limit_percent);
    Ok(Json(json!({
        "data": {
            "tenantId": tenant_id,
            "domains": {"used": allocation.domains, "max": quota.max_domains},
            "mailboxes": {"used": allocation.mailboxes, "max": quota.max_mailboxes},
            "storage": {
                "allocatedBytes": allocation.storage_bytes,
                "usedBytes": used,
                "maxBytes": quota.max_storage_bytes,
                "softLimitBytes": soft_threshold,
                "softLimitExceeded": used > soft_threshold,
                "observedAt": observed.1,
            }
        }
    })))
}

pub(super) struct Allocation {
    pub domains: i64,
    pub mailboxes: i64,
    pub storage_bytes: i64,
}

/// Current allocation counted from the control-plane's own records, so
/// quota decisions never depend on delayed data-plane metrics.
pub(super) async fn allocation(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
) -> Result<Allocation, ApiError> {
    let (domains, mailboxes, storage_bytes): (i64, i64, i64) = sqlx::query_as(
        r#"
        SELECT
            (SELECT count(*) FROM domains WHERE tenant_id = $1),
            (SELECT count(*) FROM mailboxes WHERE tenant_id = $1 AND status <> 'deleted'),
            (SELECT COALESCE(sum(quota_bytes), 0)::bigint FROM mailboxes
             WHERE tenant_id = $1 AND status <> 'deleted')
        "#,
    )
    .bind(tenant_id)
    .fetch_one(&mut **tx)
    .await?;
    Ok(Allocation {
        domains,
        mailboxes,
        storage_bytes,
    })
}

pub(super) async fn find_quota<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    tenant_id: Uuid,
) -> Result<TenantQuota, ApiError> {
    sqlx::query_as::<_, TenantQuota>(sqlx::AssertSqlSafe(format!(
        "SELECT {QUOTA_COLUMNS} FROM tenant_quotas WHERE tenant_id = $1"
    )))
    .bind(tenant_id)
    .fetch_optional(executor)
    .await?
    .ok_or_else(|| ApiError::not_found("tenant quota"))
}

/// Locks the tenant row for the rest of the transaction. Every operation that
/// allocates quota or changes lifecycle takes this lock first, which
/// serialises concurrent provisioning decisions for one tenant.
pub(super) async fn lock_tenant(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
) -> Result<Tenant, ApiError> {
    sqlx::query_as::<_, Tenant>(sqlx::AssertSqlSafe(format!(
        "SELECT {TENANT_COLUMNS} FROM tenants WHERE id = $1 FOR UPDATE"
    )))
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| ApiError::not_found("tenant"))
}

pub(super) fn require_active(tenant: &Tenant) -> Result<(), ApiError> {
    if matches!(tenant.status.as_str(), "active" | "provisioning") {
        Ok(())
    } else {
        Err(ApiError::conflict(
            "tenant_not_active",
            format!(
                "the tenant is {}; resources cannot be changed",
                tenant.status
            ),
        ))
    }
}

pub(super) fn etag(version: i64) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Ok(value) = format!("\"{version}\"").parse() {
        headers.insert(axum::http::header::ETAG, value);
    }
    headers
}

pub(super) async fn find_tenant(state: &AppState, tenant_id: Uuid) -> Result<Tenant, ApiError> {
    sqlx::query_as::<_, Tenant>(sqlx::AssertSqlSafe(format!(
        "SELECT {TENANT_COLUMNS} FROM tenants WHERE id = $1"
    )))
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found("tenant"))
}

pub(super) async fn insert_job(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
    kind: &str,
    resource_id: Option<Uuid>,
    payload: Value,
) -> Result<Uuid, ApiError> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO jobs (id, tenant_id, kind, resource_id, payload) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(kind)
    .bind(resource_id)
    .bind(payload)
    .execute(&mut **tx)
    .await?;
    Ok(id)
}

pub(super) async fn insert_audit(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: &Actor,
    tenant_id: Option<Uuid>,
    action: &str,
    resource_type: &str,
    resource_id: String,
    metadata: Value,
) -> Result<(), ApiError> {
    // An action taken under break-glass access names the binding, so the
    // tenant can tell support access apart in its audit log.
    sqlx::query(
        r#"
        INSERT INTO audit_events
            (id, tenant_id, actor_id, action, resource_type, resource_id, metadata)
        VALUES ($1, $2, $3, $4, $5, $6, $7 || COALESCE((
            SELECT jsonb_build_object('breakGlassBindingId', id)
            FROM effective_role_bindings
            WHERE actor_id = $3 AND tenant_id = $2 AND kind = 'break_glass'
            ORDER BY expires_at DESC
            LIMIT 1
        ), '{}'::jsonb))
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(&actor.id)
    .bind(action)
    .bind(resource_type)
    .bind(resource_id)
    .bind(metadata)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(super) fn is_unique_violation(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(database) if database.is_unique_violation())
}
