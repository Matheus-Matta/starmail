//! Mail migrations: copy an external IMAP account into a tenant mailbox.
//!
//! The API checks the request, seals the source password with the master
//! key (bound to the tenant) and queues a `migrate_mailbox` job; the worker
//! copies the messages in slices, recording a checkpoint after every batch.
//! A failed migration can be retried with the password given again, and
//! resumes from its checkpoint. The password is erased as soon as the
//! migration ends, and is never returned or kept in idempotency records.

use std::net::IpAddr;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::ApiError,
    idempotency::Key,
    imap::Security,
    model::{MAIL_MIGRATION_COLUMNS, MailMigration},
    rbac::{self, Permission},
};

use super::{
    AppState, check_version, expected_version,
    tenants::{
        etag, find_tenant, insert_audit, insert_job, is_unique_violation, lock_tenant,
        require_active,
    },
};

pub const SOURCE_PASSWORD_PURPOSE: &str = "migration_source_password";
const MAX_EXCLUDED_FOLDERS: usize = 100;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/tenants/{tenant_id}/migrations", get(list).post(create))
        .route(
            "/tenants/{tenant_id}/migrations/{migration_id}",
            get(get_one),
        )
        .route(
            "/tenants/{tenant_id}/migrations/{migration_id}/cancel",
            post(cancel),
        )
        .route(
            "/tenants/{tenant_id}/migrations/{migration_id}/retry",
            post(retry),
        )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateRequest {
    mailbox_id: Uuid,
    source: SourceRequest,
    #[serde(default)]
    exclude_folders: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SourceRequest {
    host: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    security: Option<String>,
    username: String,
    password: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RetryRequest {
    password: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ListQuery {
    #[serde(default)]
    mailbox_id: Option<Uuid>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateFingerprint<'a> {
    mailbox_id: Uuid,
    host: &'a str,
    port: u16,
    security: &'a str,
    username: &'a str,
    password_fingerprint: String,
    exclude_folders: &'a [String],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MutationFingerprint {
    expected_version: i64,
    password_fingerprint: Option<String>,
}

/// A host name or address the worker may connect to. Outside development
/// it must be a public address or a fully qualified name; names are
/// resolved and checked again when the worker connects.
pub(crate) fn source_host(value: &str, allow_insecure: bool) -> Result<String, ApiError> {
    let invalid = || {
        ApiError::bad_request(
            "invalid_source_host",
            "source.host must be a host name or an IP address",
        )
    };
    let value = value
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if let Ok(address) = value.parse::<IpAddr>() {
        if !allow_insecure && !crate::webhooks::is_public(address) {
            return Err(ApiError::bad_request(
                "source_not_public",
                "source.host must be a public address",
            ));
        }
        return Ok(address.to_string());
    }
    if allow_insecure && !value.contains('.') {
        // Development: a container name on a shared network.
        let valid = (1..=63).contains(&value.len())
            && !value.starts_with('-')
            && !value.ends_with('-')
            && value
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        return if valid { Ok(value) } else { Err(invalid()) };
    }
    if value == "localhost" || value.ends_with(".localhost") {
        return Err(ApiError::bad_request(
            "source_not_public",
            "source.host must be a public address",
        ));
    }
    crate::validation::domain(&value).map_err(|_| invalid())
}

fn source_security(value: Option<&str>, allow_insecure: bool) -> Result<Security, ApiError> {
    let security = Security::parse(value.unwrap_or("tls").trim()).ok_or_else(|| {
        ApiError::bad_request(
            "invalid_source_security",
            "source.security must be tls or starttls",
        )
    })?;
    if security == Security::None && !allow_insecure {
        return Err(ApiError::bad_request(
            "invalid_source_security",
            "source.security must be tls or starttls; unencrypted connections are not allowed",
        ));
    }
    Ok(security)
}

fn source_username(value: &str) -> Result<String, ApiError> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > 256 || value.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "invalid_source_username",
            "source.username must contain 1-256 printable characters",
        ));
    }
    Ok(value.to_owned())
}

fn source_password(value: &str) -> Result<(), ApiError> {
    if value.is_empty() || value.chars().count() > 1024 || value.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "invalid_source_password",
            "the source password must contain 1-1024 printable characters",
        ));
    }
    Ok(())
}

fn exclude_folders(values: &[String]) -> Result<Vec<String>, ApiError> {
    let mut folders = Vec::with_capacity(values.len());
    for value in values {
        let value = value.trim().trim_matches('/');
        if value.is_empty() || value.chars().count() > 255 || value.chars().any(char::is_control) {
            return Err(ApiError::bad_request(
                "invalid_exclude_folders",
                "excludeFolders must list folder paths of 1-255 printable characters, such as \"Spam\" or \"Archive/2019\"",
            ));
        }
        folders.push(value.to_owned());
    }
    folders.sort();
    folders.dedup();
    if folders.len() > MAX_EXCLUDED_FOLDERS {
        return Err(ApiError::bad_request(
            "invalid_exclude_folders",
            format!("excludeFolders may list at most {MAX_EXCLUDED_FOLDERS} folders"),
        ));
    }
    Ok(folders)
}

async fn find(
    state: &AppState,
    tenant_id: Uuid,
    migration_id: Uuid,
) -> Result<MailMigration, ApiError> {
    sqlx::query_as::<_, MailMigration>(sqlx::AssertSqlSafe(format!(
        r#"
        SELECT {MAIL_MIGRATION_COLUMNS}
        FROM mail_migrations m JOIN mailboxes mb ON mb.id = m.mailbox_id
        WHERE m.tenant_id = $1 AND m.id = $2
        "#
    )))
    .bind(tenant_id)
    .bind(migration_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found("migration"))
}

async fn list(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    find_tenant(&state, tenant_id).await?;
    let migrations = sqlx::query_as::<_, MailMigration>(sqlx::AssertSqlSafe(format!(
        r#"
        SELECT {MAIL_MIGRATION_COLUMNS}
        FROM mail_migrations m JOIN mailboxes mb ON mb.id = m.mailbox_id
        WHERE m.tenant_id = $1 AND ($2::uuid IS NULL OR m.mailbox_id = $2)
        ORDER BY m.created_at DESC, m.id DESC
        LIMIT 200
        "#
    )))
    .bind(tenant_id)
    .bind(query.mailbox_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({"data": migrations})))
}

async fn get_one(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, migration_id)): Path<(Uuid, Uuid)>,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    let migration = find(&state, tenant_id, migration_id).await?;
    Ok((etag(migration.version), Json(json!({"data": migration}))))
}

async fn create(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<CreateRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageMailboxes).await?;
    state.load_tenant_key(tenant_id).await?;
    let insecure = state.migrations_allow_insecure;
    let host = source_host(&request.source.host, insecure)?;
    let security = source_security(request.source.security.as_deref(), insecure)?;
    let port = match request.source.port {
        Some(0) => {
            return Err(ApiError::bad_request(
                "invalid_source_port",
                "source.port must be between 1 and 65535",
            ));
        }
        Some(port) => port,
        None if security == Security::Tls => 993,
        None => 143,
    };
    let username = source_username(&request.source.username)?;
    source_password(&request.source.password)?;
    let excluded = exclude_folders(&request.exclude_folders)?;

    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/tenants/{tenant_id}/migrations"),
        &CreateFingerprint {
            mailbox_id: request.mailbox_id,
            host: &host,
            port,
            security: security.as_str(),
            username: &username,
            password_fingerprint: state.secrets.fingerprint(
                "idempotency/migration-password",
                request.source.password.as_bytes(),
            ),
            exclude_folders: &excluded,
        },
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    require_active(&tenant)?;
    let (mailbox_status, address) = sqlx::query_as::<_, (String, String)>(
        "SELECT status, address FROM mailboxes WHERE tenant_id = $1 AND id = $2 AND status <> 'deleted'",
    )
    .bind(tenant_id)
    .bind(request.mailbox_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("mailbox"))?;
    if !matches!(mailbox_status.as_str(), "active" | "provisioning") {
        return Err(ApiError::conflict(
            "invalid_mailbox_state",
            format!("messages cannot be migrated into a mailbox that is {mailbox_status}"),
        ));
    }

    let migration_id = Uuid::now_v7();
    let sealed = state
        .secrets
        .seal(
            tenant_id,
            SOURCE_PASSWORD_PURPOSE,
            request.source.password.as_bytes(),
        )
        .map_err(ApiError::internal)?;
    let inserted = sqlx::query(
        r#"
        INSERT INTO mail_migrations
            (id, tenant_id, mailbox_id, source_host, source_port, source_security,
             source_username, sealed_password, exclude_folders, requested_by)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        "#,
    )
    .bind(migration_id)
    .bind(tenant_id)
    .bind(request.mailbox_id)
    .bind(&host)
    .bind(i32::from(port))
    .bind(security.as_str())
    .bind(&username)
    .bind(&sealed)
    .bind(json!(excluded))
    .bind(&actor.id)
    .execute(&mut *tx)
    .await;
    match inserted {
        Ok(_) => {}
        Err(error) if is_unique_violation(&error) => {
            return Err(ApiError::conflict(
                "migration_in_progress",
                "this mailbox already has a migration in progress",
            ));
        }
        Err(error) => return Err(error.into()),
    }
    let job_id = insert_job(
        &mut tx,
        tenant_id,
        "migrate_mailbox",
        Some(migration_id),
        json!({}),
    )
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "mailbox.migration_requested",
        "mail_migration",
        migration_id.to_string(),
        json!({
            "mailboxId": request.mailbox_id,
            "address": address,
            "sourceHost": host,
            "sourcePort": port,
            "jobId": job_id,
        }),
    )
    .await?;
    let migration = find_in(&mut tx, tenant_id, migration_id).await?;
    let body = json!({"data": migration, "meta": {"jobId": job_id}});
    key.finish(&mut tx, &actor, StatusCode::ACCEPTED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(body)))
}

async fn find_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
    migration_id: Uuid,
) -> Result<MailMigration, ApiError> {
    sqlx::query_as::<_, MailMigration>(sqlx::AssertSqlSafe(format!(
        r#"
        SELECT {MAIL_MIGRATION_COLUMNS}
        FROM mail_migrations m JOIN mailboxes mb ON mb.id = m.mailbox_id
        WHERE m.tenant_id = $1 AND m.id = $2
        "#
    )))
    .bind(tenant_id)
    .bind(migration_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| ApiError::not_found("migration"))
}

/// Locks a migration and checks the expected version.
async fn lock(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
    migration_id: Uuid,
    expected: i64,
) -> Result<(String, i64), ApiError> {
    let (status, version) = sqlx::query_as::<_, (String, i64)>(
        "SELECT status, version FROM mail_migrations WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(migration_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| ApiError::not_found("migration"))?;
    check_version(expected, version)?;
    Ok((status, version))
}

async fn cancel(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, migration_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageMailboxes).await?;
    state.load_tenant_key(tenant_id).await?;
    let expected = expected_version(&headers)?;
    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/tenants/{tenant_id}/migrations/{migration_id}/cancel"),
        &MutationFingerprint {
            expected_version: expected,
            password_fingerprint: None,
        },
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    let (status, _) = lock(&mut tx, tenant_id, migration_id, expected).await?;
    if !matches!(status.as_str(), "queued" | "running") {
        return Err(ApiError::conflict(
            "invalid_migration_state",
            format!("a migration that is {status} cannot be cancelled"),
        ));
    }
    // The worker notices at its next batch and stops; what was copied stays.
    sqlx::query(
        r#"
        UPDATE mail_migrations
        SET status = 'cancelled', sealed_password = NULL, finished_at = now(),
            version = version + 1, updated_at = now()
        WHERE id = $1
        "#,
    )
    .bind(migration_id)
    .execute(&mut *tx)
    .await?;
    let migration = find_in(&mut tx, tenant_id, migration_id).await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "mailbox.migration_cancelled",
        "mail_migration",
        migration_id.to_string(),
        json!({
            "mailboxId": migration.mailbox_id,
            "fromStatus": status,
            "messagesImported": migration.messages_imported,
        }),
    )
    .await?;
    let body = json!({"data": migration});
    key.finish(&mut tx, &actor, StatusCode::OK, &body).await?;
    tx.commit().await?;
    Ok((StatusCode::OK, Json(body)))
}

async fn retry(
    State(state): State<AppState>,
    actor: Actor,
    Path((tenant_id, migration_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(request): Json<RetryRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageMailboxes).await?;
    state.load_tenant_key(tenant_id).await?;
    source_password(&request.password)?;
    let expected = expected_version(&headers)?;
    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/tenants/{tenant_id}/migrations/{migration_id}/retry"),
        &MutationFingerprint {
            expected_version: expected,
            password_fingerprint: Some(state.secrets.fingerprint(
                "idempotency/migration-password",
                request.password.as_bytes(),
            )),
        },
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    require_active(&tenant)?;
    let (status, _) = lock(&mut tx, tenant_id, migration_id, expected).await?;
    if status != "failed" {
        return Err(ApiError::conflict(
            "invalid_migration_state",
            format!("only a failed migration can be retried; this one is {status}"),
        ));
    }
    let mailbox_live = sqlx::query_scalar::<_, bool>(
        r#"
        SELECT mb.status IN ('active', 'provisioning')
        FROM mail_migrations m JOIN mailboxes mb ON mb.id = m.mailbox_id
        WHERE m.id = $1
        "#,
    )
    .bind(migration_id)
    .fetch_one(&mut *tx)
    .await?;
    if !mailbox_live {
        return Err(ApiError::conflict(
            "invalid_mailbox_state",
            "the mailbox of this migration is no longer active",
        ));
    }
    let sealed = state
        .secrets
        .seal(
            tenant_id,
            SOURCE_PASSWORD_PURPOSE,
            request.password.as_bytes(),
        )
        .map_err(ApiError::internal)?;
    let updated = sqlx::query(
        r#"
        UPDATE mail_migrations
        SET status = 'queued', sealed_password = $2, error = NULL, finished_at = NULL,
            version = version + 1, updated_at = now()
        WHERE id = $1
        "#,
    )
    .bind(migration_id)
    .bind(&sealed)
    .execute(&mut *tx)
    .await;
    match updated {
        Ok(_) => {}
        Err(error) if is_unique_violation(&error) => {
            return Err(ApiError::conflict(
                "migration_in_progress",
                "this mailbox already has a migration in progress",
            ));
        }
        Err(error) => return Err(error.into()),
    }
    let job_id = insert_job(
        &mut tx,
        tenant_id,
        "migrate_mailbox",
        Some(migration_id),
        json!({}),
    )
    .await?;
    let migration = find_in(&mut tx, tenant_id, migration_id).await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "mailbox.migration_retried",
        "mail_migration",
        migration_id.to_string(),
        json!({"mailboxId": migration.mailbox_id, "jobId": job_id}),
    )
    .await?;
    let body = json!({"data": migration, "meta": {"jobId": job_id}});
    key.finish(&mut tx, &actor, StatusCode::ACCEPTED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(body)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_source_hosts() {
        assert_eq!(
            source_host("IMAP.Example.com.", false).unwrap(),
            "imap.example.com"
        );
        assert_eq!(source_host("8.8.8.8", false).unwrap(), "8.8.8.8");
        assert_eq!(
            source_host("[2001:4860::8888]", false).unwrap(),
            "2001:4860::8888"
        );
        for refused in [
            "10.0.0.5",
            "127.0.0.1",
            "::1",
            "localhost",
            "mail.localhost",
        ] {
            assert!(source_host(refused, false).is_err(), "{refused}");
        }
        assert!(source_host("imap", false).is_err());
        assert!(source_host("bad host.com", false).is_err());
        // Development: private addresses and container names.
        assert_eq!(source_host("10.0.0.5", true).unwrap(), "10.0.0.5");
        assert_eq!(
            source_host("starmail-cell-a", true).unwrap(),
            "starmail-cell-a"
        );
        assert!(source_host("-bad", true).is_err());
    }

    #[test]
    fn validates_security_credentials_and_folders() {
        assert_eq!(source_security(None, false).unwrap(), Security::Tls);
        assert_eq!(
            source_security(Some("starttls"), false).unwrap(),
            Security::StartTls
        );
        assert!(source_security(Some("none"), false).is_err());
        assert_eq!(source_security(Some("none"), true).unwrap(), Security::None);
        assert!(source_security(Some("ssl"), true).is_err());

        assert!(source_username(" ").is_err());
        assert!(source_username("us\ner").is_err());
        assert_eq!(
            source_username(" user@example.com ").unwrap(),
            "user@example.com"
        );
        assert!(source_password("").is_err());
        assert!(source_password("line\r\nbreak").is_err());
        assert!(source_password("short").is_ok());

        assert_eq!(
            exclude_folders(&[
                "/Spam/".to_owned(),
                "Spam".to_owned(),
                "Archive/2019".to_owned()
            ])
            .unwrap(),
            vec!["Archive/2019", "Spam"]
        );
        assert!(exclude_folders(&["".to_owned()]).is_err());
        let many: Vec<String> = (0..101).map(|index| format!("f{index}")).collect();
        assert!(exclude_folders(&many).is_err());
    }
}
