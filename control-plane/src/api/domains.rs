use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::Actor,
    dns,
    error::ApiError,
    idempotency::Key,
    mail_dns,
    model::{CreateDomainRequest, DOMAIN_COLUMNS, Domain},
    rbac::{self, Permission},
    validation,
};

use super::{
    AppState,
    tenants::{
        allocation, etag, find_quota, find_tenant, insert_audit, insert_job, is_unique_violation,
        lock_tenant, require_active,
    },
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/tenants/{tenant_id}/domains", get(list).post(create))
        .route("/tenants/{tenant_id}/domains/{domain_id}", get(get_one))
        .route(
            "/tenants/{tenant_id}/domains/{domain_id}/verify",
            post(verify),
        )
        .route(
            "/tenants/{tenant_id}/domains/{domain_id}/dns-records",
            get(dns_records),
        )
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DnsRecordsQuery {
    #[serde(default)]
    check: bool,
}

/// Name, verification token, DKIM records and when they were read.
type DnsRecordsRow = (
    String,
    String,
    sqlx::types::Json<Vec<crate::cell_admin::DkimRecord>>,
    Option<chrono::DateTime<chrono::Utc>>,
);

/// How long checking a domain's records may take in all.
const DNS_CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// The DNS records the domain needs (verification, MX, SPF, DKIM, DMARC);
/// with `check=true`, each with what DNS answers now.
async fn dns_records(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, domain_id)): Path<(Uuid, Uuid)>,
    Query(query): Query<DnsRecordsQuery>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    let row: Option<DnsRecordsRow> = sqlx::query_as(
        r#"
        SELECT name, verification_token, dkim_records, dkim_observed_at
        FROM domains WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(tenant_id)
    .bind(domain_id)
    .fetch_optional(&state.pool)
    .await?;
    let (name, token, dkim, dkim_observed_at) = row.ok_or_else(|| ApiError::not_found("domain"))?;
    let mut records = mail_dns::suggested_records(&name, &token, &state.mail, &dkim.0);
    let checked_at = if query.check {
        if tokio::time::timeout(DNS_CHECK_TIMEOUT, mail_dns::check(&state.dns, &mut records))
            .await
            .is_err()
        {
            for record in records.iter_mut().filter(|record| record.status.is_none()) {
                record.status = Some(mail_dns::RecordStatus::Error);
            }
        }
        Some(chrono::Utc::now())
    } else {
        None
    };
    Ok(Json(json!({
        "data": records,
        "meta": {
            "mailHostname": state.mail.hostname,
            "dkimObservedAt": dkim_observed_at,
            "checkedAt": checked_at,
        }
    })))
}

async fn list(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    find_tenant(&state, tenant_id).await?;
    let domains = sqlx::query_as::<_, Domain>(sqlx::AssertSqlSafe(format!(
        "SELECT {DOMAIN_COLUMNS} FROM domains WHERE tenant_id = $1 ORDER BY created_at, id"
    )))
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({"data": domains})))
}

async fn get_one(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, domain_id)): Path<(Uuid, Uuid)>,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    // The tenant id is part of every lookup: an id that belongs to another
    // tenant is indistinguishable from one that does not exist.
    let domain = sqlx::query_as::<_, Domain>(sqlx::AssertSqlSafe(format!(
        "SELECT {DOMAIN_COLUMNS} FROM domains WHERE tenant_id = $1 AND id = $2"
    )))
    .bind(tenant_id)
    .bind(domain_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found("domain"))?;
    let record = dns_record(&domain.verification_token);
    Ok((
        etag(domain.version),
        Json(json!({"data": domain, "meta": {"dnsRecord": record}})),
    ))
}

async fn create(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<CreateDomainRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageDomains).await?;
    let request = CreateDomainRequest {
        name: validation::domain(&request.name)?,
    };
    let route = format!("/v1/tenants/{tenant_id}/domains");
    let key = Key::from_request(&headers, "POST", route, &request)?;
    let mut tx = state.pool.begin().await?;

    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }

    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    require_active(&tenant)?;
    let quota = find_quota(&mut *tx, tenant_id).await?;
    let current = allocation(&mut tx, tenant_id).await?;
    if current.domains + 1 > i64::from(quota.max_domains) {
        return Err(ApiError::quota_exceeded(
            "maxDomains",
            i64::from(quota.max_domains),
            current.domains + 1,
        ));
    }

    let domain_id = Uuid::now_v7();
    let verification_token = Uuid::new_v4().simple().to_string();
    let insert = sqlx::query_as::<_, Domain>(sqlx::AssertSqlSafe(format!(
        r#"
        INSERT INTO domains (id, tenant_id, name, verification_token)
        VALUES ($1, $2, $3, $4)
        RETURNING {DOMAIN_COLUMNS}
        "#
    )))
    .bind(domain_id)
    .bind(tenant_id)
    .bind(&request.name)
    .bind(&verification_token)
    .fetch_one(&mut *tx)
    .await;

    let domain = match insert {
        Ok(domain) => domain,
        Err(error) if is_unique_violation(&error) => {
            return Err(ApiError::conflict(
                "domain_exists",
                "this domain already belongs to a tenant",
            ));
        }
        Err(error) => return Err(error.into()),
    };

    let job_id = insert_job(
        &mut tx,
        tenant_id,
        "verify_domain",
        Some(domain.id),
        json!({}),
    )
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "domain.created",
        "domain",
        domain.id.to_string(),
        json!({"name": domain.name}),
    )
    .await?;

    let body = json!({
        "data": domain,
        "meta": {"jobId": job_id, "dnsRecord": dns_record(&verification_token)}
    });
    key.finish(&mut tx, &actor, StatusCode::CREATED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(body)))
}

#[derive(serde::Serialize)]
struct EmptyRequest {}

/// Re-queues DNS verification for a domain whose verification is pending or
/// has failed (for example after the TXT record was finally published).
async fn verify(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, domain_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageDomains).await?;
    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/tenants/{tenant_id}/domains/{domain_id}/verify"),
        &EmptyRequest {},
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    require_active(&tenant)?;
    let domain = sqlx::query_as::<_, Domain>(sqlx::AssertSqlSafe(format!(
        "SELECT {DOMAIN_COLUMNS} FROM domains WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
    )))
    .bind(tenant_id)
    .bind(domain_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("domain"))?;
    if !matches!(domain.status.as_str(), "pending_verification" | "failed") {
        return Err(ApiError::conflict(
            "domain_already_verified",
            "only pending or failed domains can be re-verified",
        ));
    }

    let existing = sqlx::query_scalar::<_, uuid::Uuid>(
        r#"
        SELECT id FROM jobs
        WHERE resource_id = $1 AND kind = 'verify_domain' AND status IN ('pending', 'running')
        LIMIT 1
        "#,
    )
    .bind(domain_id)
    .fetch_optional(&mut *tx)
    .await?;
    let job_id = match existing {
        Some(job_id) => {
            // Pull a backed-off check forward instead of queueing a duplicate.
            sqlx::query(
                "UPDATE jobs SET available_at = now(), updated_at = now() WHERE id = $1 AND status = 'pending'",
            )
            .bind(job_id)
            .execute(&mut *tx)
            .await?;
            job_id
        }
        None => {
            insert_job(
                &mut tx,
                tenant_id,
                "verify_domain",
                Some(domain_id),
                json!({}),
            )
            .await?
        }
    };
    let domain = sqlx::query_as::<_, Domain>(sqlx::AssertSqlSafe(format!(
        r#"
        UPDATE domains SET status = 'pending_verification', version = version + 1, updated_at = now()
        WHERE id = $1
        RETURNING {DOMAIN_COLUMNS}
        "#
    )))
    .bind(domain_id)
    .fetch_one(&mut *tx)
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "domain.verification_requested",
        "domain",
        domain_id.to_string(),
        json!({"jobId": job_id}),
    )
    .await?;
    let body = json!({"data": domain, "meta": {"jobId": job_id}});
    key.finish(&mut tx, &actor, StatusCode::ACCEPTED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(body)))
}

fn dns_record(token: &str) -> Value {
    json!({
        "type": "TXT",
        "name": dns::CHALLENGE_LABEL,
        "value": dns::expected_value(token)
    })
}
