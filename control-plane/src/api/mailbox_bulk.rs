//! Bulk mailbox import and export.
//!
//! An import is all or nothing: every row is checked (address on one of the
//! tenant's verified domains, no duplicates, password policy, quota for the
//! whole batch) before anything is written, and the mailboxes are created
//! in one transaction, each with its provisioning job and audit event. A
//! dry run returns the same verdict without writing. Rows come as JSON or
//! as CSV with a header row; the export writes the same columns (and a few
//! read-only ones the import ignores), so an export can be edited and
//! imported into another tenant. Passwords are never exported.

use std::collections::{HashMap, HashSet};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::Actor,
    crypto::random_secret,
    csv,
    error::ApiError,
    idempotency::Key,
    model::{MAILBOX_COLUMNS, Mailbox},
    rbac::{self, Permission},
    validation,
};

use super::{
    AppState,
    mailboxes::PASSWORD_PURPOSE,
    tenants::{
        allocation, find_quota, find_tenant, insert_audit, insert_job, lock_tenant, require_active,
    },
};

pub const MAX_IMPORT_ROWS: usize = 1000;
const MAX_REPORTED_ERRORS: usize = 100;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/tenants/{tenant_id}/mailbox-imports", post(import))
        .route("/tenants/{tenant_id}/mailbox-export", get(export))
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum OnExisting {
    #[default]
    Fail,
    Skip,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ImportQuery {
    #[serde(default)]
    dry_run: Option<bool>,
    #[serde(default)]
    on_existing: Option<OnExisting>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ImportBody {
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    on_existing: OnExisting,
    mailboxes: Vec<JsonRow>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct JsonRow {
    address: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    quota_bytes: Option<i64>,
    #[serde(default)]
    password: Option<String>,
}

/// One row as given, before checks.
#[derive(Debug)]
struct RawRow {
    row: usize,
    address: String,
    display_name: Option<String>,
    quota: Option<Result<i64, ()>>,
    password: Option<String>,
}

/// One row after checks.
struct Row {
    row: usize,
    local_part: String,
    domain: String,
    address: String,
    display_name: Option<String>,
    quota_bytes: Option<i64>,
    password: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RowError {
    row: usize,
    field: &'static str,
    code: &'static str,
    message: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportFingerprint<'a> {
    on_existing: OnExisting,
    rows: Vec<RowFingerprint<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RowFingerprint<'a> {
    address: &'a str,
    display_name: Option<&'a str>,
    quota_bytes: Option<i64>,
    password_fingerprint: Option<String>,
}

struct Request {
    dry_run: bool,
    on_existing: OnExisting,
    rows: Vec<RawRow>,
    ignored_columns: Vec<String>,
}

fn invalid_body(message: impl Into<String>) -> ApiError {
    ApiError::bad_request("invalid_import", message)
}

fn parse_request(
    headers: &HeaderMap,
    query: ImportQuery,
    body: &[u8],
) -> Result<Request, ApiError> {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let request = match content_type.as_str() {
        "application/json" => {
            if query.dry_run.is_some() || query.on_existing.is_some() {
                return Err(invalid_body(
                    "with a JSON body, give dryRun and onExisting in the body",
                ));
            }
            let parsed: ImportBody = serde_json::from_slice(body)
                .map_err(|error| invalid_body(format!("invalid JSON body: {error}")))?;
            Request {
                dry_run: parsed.dry_run,
                on_existing: parsed.on_existing,
                rows: parsed
                    .mailboxes
                    .into_iter()
                    .enumerate()
                    .map(|(index, row)| RawRow {
                        row: index + 1,
                        address: row.address,
                        display_name: row.display_name,
                        quota: row.quota_bytes.map(Ok),
                        password: row.password,
                    })
                    .collect(),
                ignored_columns: Vec::new(),
            }
        }
        "text/csv" => {
            let text = std::str::from_utf8(body)
                .map_err(|_| invalid_body("the CSV file must be UTF-8"))?;
            let (rows, ignored_columns) = csv_rows(text)?;
            Request {
                dry_run: query.dry_run.unwrap_or(false),
                on_existing: query.on_existing.unwrap_or_default(),
                rows,
                ignored_columns,
            }
        }
        _ => {
            return Err(ApiError::bad_request(
                "unsupported_media_type",
                "send the mailboxes as application/json or text/csv",
            ));
        }
    };
    if request.rows.is_empty() {
        return Err(invalid_body("the import lists no mailboxes"));
    }
    if request.rows.len() > MAX_IMPORT_ROWS {
        return Err(invalid_body(format!(
            "an import may list at most {MAX_IMPORT_ROWS} mailboxes; split the file"
        )));
    }
    Ok(request)
}

/// Rows of a CSV file whose header names its columns: `address`
/// (required), `displayName`, `quotaBytes`, `password`. Other columns, such
/// as those of an export, are ignored and reported.
fn csv_rows(text: &str) -> Result<(Vec<RawRow>, Vec<String>), ApiError> {
    let records = csv::parse(text).map_err(|error| invalid_body(error.to_string()))?;
    let Some((header, records)) = records.split_first() else {
        return Ok((Vec::new(), Vec::new()));
    };
    let mut columns: HashMap<&'static str, usize> = HashMap::new();
    let mut ignored = Vec::new();
    for (index, name) in header.fields.iter().enumerate() {
        let key = match name.trim().to_ascii_lowercase().as_str() {
            "address" | "email" => "address",
            "displayname" | "display_name" | "name" => "displayName",
            "quotabytes" | "quota_bytes" => "quotaBytes",
            "password" => "password",
            other => {
                ignored.push(other.to_owned());
                continue;
            }
        };
        if columns.insert(key, index).is_some() {
            return Err(invalid_body(format!("the column {key} appears twice")));
        }
    }
    let Some(&address_column) = columns.get("address") else {
        return Err(invalid_body(
            "the first line must name the columns, including address",
        ));
    };
    let cell = |record: &csv::Record, key: &str| -> Option<String> {
        columns
            .get(key)
            .and_then(|index| record.fields.get(*index))
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let rows = records
        .iter()
        .map(|record| RawRow {
            row: record.line,
            address: record
                .fields
                .get(address_column)
                .map(|value| value.trim().to_owned())
                .unwrap_or_default(),
            display_name: cell(record, "displayName")
                .map(|value| csv::unescape_formula(&value).to_owned()),
            quota: cell(record, "quotaBytes").map(|value| value.parse::<i64>().map_err(|_| ())),
            // Passwords are taken as written, spaces included.
            password: columns
                .get("password")
                .and_then(|index| record.fields.get(*index))
                .filter(|value| !value.is_empty())
                .cloned(),
        })
        .collect();
    Ok((rows, ignored))
}

/// Checks each row on its own; tenant-wide checks come later.
fn check_rows(rows: Vec<RawRow>, errors: &mut Vec<RowError>) -> Vec<Row> {
    let mut checked = Vec::with_capacity(rows.len());
    for raw in rows {
        let mut push = |field: &'static str, error: ApiError, code: &'static str| {
            errors.push(RowError {
                row: raw.row,
                field,
                code,
                message: error.message().to_owned(),
            });
        };
        let Some((local, domain)) = raw.address.trim().rsplit_once('@') else {
            push(
                "address",
                invalid_body("address must be a mailbox address such as ann@example.com"),
                "invalid_address",
            );
            continue;
        };
        let local_part = match validation::local_part(local) {
            Ok(value) => value,
            Err(error) => {
                push("address", error, "invalid_address");
                continue;
            }
        };
        let domain = match validation::domain(domain) {
            Ok(value) => value,
            Err(error) => {
                push("address", error, "invalid_address");
                continue;
            }
        };
        let display_name = match validation::mailbox_display_name(raw.display_name.as_deref()) {
            Ok(value) => value,
            Err(error) => {
                push("displayName", error, "invalid_display_name");
                continue;
            }
        };
        let quota_bytes = match raw.quota {
            None => None,
            Some(Ok(value)) => match validation::quota_bytes(value) {
                Ok(value) => Some(value),
                Err(error) => {
                    push("quotaBytes", error, "invalid_quota");
                    continue;
                }
            },
            Some(Err(())) => {
                push(
                    "quotaBytes",
                    invalid_body("quotaBytes must be a whole number of bytes"),
                    "invalid_quota",
                );
                continue;
            }
        };
        checked.push(Row {
            row: raw.row,
            address: format!("{local_part}@{domain}"),
            local_part,
            domain,
            display_name,
            quota_bytes,
            password: raw.password,
        });
    }
    checked
}

async fn import(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    Query(query): Query<ImportQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageMailboxes).await?;
    state.load_tenant_key(tenant_id).await?;
    let request = parse_request(&headers, query, &body)?;
    let mut errors = Vec::new();
    let rows = check_rows(request.rows, &mut errors);

    // Only a real import is idempotent; a dry run writes nothing.
    let key = if request.dry_run {
        None
    } else {
        Some(Key::from_request(
            &headers,
            "POST",
            format!("/v1/tenants/{tenant_id}/mailbox-imports"),
            &ImportFingerprint {
                on_existing: request.on_existing,
                rows: rows
                    .iter()
                    .map(|row| RowFingerprint {
                        address: &row.address,
                        display_name: row.display_name.as_deref(),
                        quota_bytes: row.quota_bytes,
                        password_fingerprint: row.password.as_ref().map(|password| {
                            state
                                .secrets
                                .fingerprint("idempotency/mailbox-password", password.as_bytes())
                        }),
                    })
                    .collect(),
            },
        )?)
    };

    let mut tx = state.pool.begin().await?;
    if let Some(key) = &key
        && let Some(cached) = key.begin(&mut tx, &actor).await?
    {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    require_active(&tenant)?;
    let sso = super::sso::sso_enabled(&mut *tx, tenant_id).await?;

    let domains: HashMap<String, (Uuid, String)> = sqlx::query_as::<_, (String, Uuid, String)>(
        "SELECT name, id, status FROM domains WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|(name, id, status)| (name, (id, status)))
    .collect();
    let addresses: Vec<String> = rows.iter().map(|row| row.address.clone()).collect();
    // Addresses are unique across tenants, so another tenant's mailbox
    // blocks the row too; its tenant is not revealed.
    let existing: HashSet<String> = sqlx::query_scalar::<_, String>(
        "SELECT address FROM mailboxes WHERE address = ANY($1) AND status <> 'deleted'",
    )
    .bind(&addresses)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    let own: HashSet<String> = sqlx::query_scalar::<_, String>(
        "SELECT address FROM mailboxes WHERE tenant_id = $1 AND address = ANY($2) AND status <> 'deleted'",
    )
    .bind(tenant_id)
    .bind(&addresses)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();

    let mut seen = HashSet::new();
    let mut to_create: Vec<(Row, Uuid)> = Vec::new();
    let mut skipped = Vec::new();
    for row in rows {
        let error = |field, code, message: &str| RowError {
            row: row.row,
            field,
            code,
            message: message.to_owned(),
        };
        if !seen.insert(row.address.clone()) {
            errors.push(error(
                "address",
                "duplicate_address",
                "the address appears more than once in the import",
            ));
            continue;
        }
        let Some((domain_id, domain_status)) = domains.get(&row.domain) else {
            errors.push(error(
                "address",
                "unknown_domain",
                "the domain is not one of the tenant's domains",
            ));
            continue;
        };
        if !matches!(domain_status.as_str(), "verified" | "active") {
            errors.push(error(
                "address",
                "domain_not_verified",
                "the domain is not verified yet",
            ));
            continue;
        }
        if existing.contains(&row.address) {
            if own.contains(&row.address) && request.on_existing == OnExisting::Skip {
                skipped.push(json!({"row": row.row, "address": row.address, "reason": "exists"}));
            } else {
                errors.push(error(
                    "address",
                    "mailbox_exists",
                    "a mailbox with this address already exists",
                ));
            }
            continue;
        }
        match (&row.password, sso) {
            (Some(_), true) => {
                errors.push(error(
                    "password",
                    "password_not_used",
                    "the tenant signs in through single sign-on; leave the password empty",
                ));
                continue;
            }
            (None, false) => {
                errors.push(error(
                    "password",
                    "password_required",
                    "a password is required",
                ));
                continue;
            }
            (Some(password), false) => {
                if let Err(problem) = validation::password(password) {
                    errors.push(error("password", "invalid_password", problem.message()));
                    continue;
                }
            }
            (None, true) => {}
        }
        to_create.push((row, *domain_id));
    }

    if !errors.is_empty() {
        let count = errors.len();
        errors.sort_by_key(|error| error.row);
        errors.truncate(MAX_REPORTED_ERRORS);
        return Err(ApiError::unprocessable_with(
            "import_invalid",
            format!("{count} row(s) cannot be imported; nothing was created"),
            json!({"errorCount": count, "errors": errors}),
        ));
    }

    // The whole batch must fit the tenant's quota.
    let quota = find_quota(&mut *tx, tenant_id).await?;
    let current = allocation(&mut tx, tenant_id).await?;
    let new_count = to_create.len() as i64;
    let new_storage: i64 = to_create
        .iter()
        .map(|(row, _)| row.quota_bytes.unwrap_or(quota.default_mailbox_quota_bytes))
        .fold(0i64, i64::saturating_add);
    if current.mailboxes + new_count > i64::from(quota.max_mailboxes) {
        return Err(ApiError::quota_exceeded(
            "maxMailboxes",
            i64::from(quota.max_mailboxes),
            current.mailboxes + new_count,
        ));
    }
    let storage_after = current.storage_bytes.saturating_add(new_storage);
    if storage_after > quota.max_storage_bytes {
        return Err(ApiError::quota_exceeded(
            "maxStorageBytes",
            quota.max_storage_bytes,
            storage_after,
        ));
    }

    let summary = json!({
        "toCreate": to_create.len(),
        "skipped": skipped.len(),
        "storageBytes": new_storage,
        "ignoredColumns": request.ignored_columns,
    });
    if request.dry_run {
        tx.rollback().await?;
        return Ok((
            StatusCode::OK,
            Json(json!({"data": {
                "dryRun": true,
                "create": to_create.iter().map(|(row, _)| json!({"row": row.row, "address": row.address})).collect::<Vec<_>>(),
                "skipped": skipped,
            }, "meta": summary})),
        ));
    }

    let import_id = Uuid::now_v7();
    let mut created = Vec::with_capacity(to_create.len());
    for (row, domain_id) in to_create {
        let quota_bytes = row.quota_bytes.unwrap_or(quota.default_mailbox_quota_bytes);
        let password = match row.password {
            Some(password) => password,
            // With SSO the cell keeps no password the user knows.
            None => random_secret().map_err(ApiError::internal)?,
        };
        let mailbox = sqlx::query_as::<_, Mailbox>(sqlx::AssertSqlSafe(format!(
            r#"
            INSERT INTO mailboxes
                (id, tenant_id, domain_id, local_part, address, display_name, quota_bytes)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING {MAILBOX_COLUMNS}
            "#
        )))
        .bind(Uuid::now_v7())
        .bind(tenant_id)
        .bind(domain_id)
        .bind(&row.local_part)
        .bind(&row.address)
        .bind(&row.display_name)
        .bind(quota_bytes)
        .fetch_one(&mut *tx)
        .await?;
        let sealed = state
            .secrets
            .seal(tenant_id, PASSWORD_PURPOSE, password.as_bytes())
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
            json!({"address": mailbox.address, "quotaBytes": quota_bytes, "importId": import_id}),
        )
        .await?;
        created.push(
            json!({"row": row.row, "id": mailbox.id, "address": mailbox.address, "jobId": job_id}),
        );
    }
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "mailbox.import_completed",
        "mailbox_import",
        import_id.to_string(),
        json!({"created": created.len(), "skipped": skipped.len(), "onExisting": request.on_existing}),
    )
    .await?;
    let body = json!({
        "data": {"importId": import_id, "dryRun": false, "created": created, "skipped": skipped},
        "meta": summary,
    });
    if let Some(key) = &key {
        key.finish(&mut tx, &actor, StatusCode::CREATED, &body)
            .await?;
    }
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(body)))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExportQuery {
    #[serde(default)]
    format: Option<String>,
}

const EXPORT_COLUMNS: [&str; 6] = [
    "address",
    "displayName",
    "quotaBytes",
    "status",
    "usedBytes",
    "createdAt",
];

async fn export(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    Query(query): Query<ExportQuery>,
) -> Result<Response, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    let format = query.format.as_deref().unwrap_or("csv");
    if !matches!(format, "csv" | "json") {
        return Err(ApiError::bad_request(
            "invalid_format",
            "format must be csv or json",
        ));
    }
    let tenant = find_tenant(&state, tenant_id).await?;
    let mailboxes = sqlx::query_as::<_, Mailbox>(sqlx::AssertSqlSafe(format!(
        r#"
        SELECT {MAILBOX_COLUMNS} FROM mailboxes
        WHERE tenant_id = $1 AND status <> 'deleted'
        ORDER BY address
        "#
    )))
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await?;

    // The directory holds personal data: who exported it is recorded.
    let mut tx = state.pool.begin().await?;
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "mailbox.exported",
        "tenant",
        tenant_id.to_string(),
        json!({"format": format, "count": mailboxes.len()}),
    )
    .await?;
    tx.commit().await?;

    if format == "json" {
        let rows: Vec<Value> = mailboxes
            .iter()
            .map(|mailbox| {
                json!({
                    "address": mailbox.address,
                    "displayName": mailbox.display_name,
                    "quotaBytes": mailbox.quota_bytes,
                    "status": mailbox.status,
                    "usedBytes": mailbox.used_bytes,
                    "createdAt": mailbox.created_at,
                })
            })
            .collect();
        return Ok(Json(json!({"data": rows, "meta": {"count": rows.len()}})).into_response());
    }

    let mut body = csv::record(EXPORT_COLUMNS);
    for mailbox in &mailboxes {
        body.push_str(&csv::record([
            mailbox.address.clone(),
            mailbox.display_name.clone().unwrap_or_default(),
            mailbox.quota_bytes.to_string(),
            mailbox.status.clone(),
            mailbox
                .used_bytes
                .map(|bytes| bytes.to_string())
                .unwrap_or_default(),
            mailbox
                .created_at
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        ]));
    }
    let filename = format!(
        "attachment; filename=\"{}-mailboxes-{}.csv\"",
        tenant.slug,
        chrono::Utc::now().format("%Y%m%d")
    );
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    if let Ok(value) = HeaderValue::from_str(&filename) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn csv_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/csv; charset=utf-8"),
        );
        headers
    }

    #[test]
    fn reads_csv_imports_with_extra_columns() {
        let body = "Address,displayName,quotaBytes,status,password\r\nann@example.com,'=Ann,33554432,active,correct horse battery\r\nbob@example.com,,,,\r\n";
        let request = parse_request(
            &csv_headers(),
            ImportQuery {
                dry_run: Some(true),
                on_existing: Some(OnExisting::Skip),
            },
            body.as_bytes(),
        )
        .unwrap();
        assert!(request.dry_run);
        assert_eq!(request.on_existing, OnExisting::Skip);
        assert_eq!(request.ignored_columns, vec!["status"]);
        assert_eq!(request.rows.len(), 2);
        assert_eq!(request.rows[0].row, 2);
        assert_eq!(request.rows[0].display_name.as_deref(), Some("=Ann"));
        assert_eq!(request.rows[0].quota, Some(Ok(33_554_432)));
        assert_eq!(
            request.rows[0].password.as_deref(),
            Some("correct horse battery")
        );
        assert_eq!(request.rows[1].password, None);
        assert_eq!(request.rows[1].quota, None);
    }

    #[test]
    fn refuses_bad_import_requests() {
        let refused = |headers: &HeaderMap, body: &str| {
            parse_request(headers, ImportQuery::default(), body.as_bytes()).is_err()
        };
        assert!(refused(&csv_headers(), "displayName\nAnn\n"));
        assert!(refused(
            &csv_headers(),
            "address,address\na@example.com,b@example.com\n"
        ));
        assert!(refused(&csv_headers(), "address\n"));
        assert!(refused(&HeaderMap::new(), "address\na@example.com\n"));
        let mut json_headers = HeaderMap::new();
        json_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        assert!(refused(&json_headers, "{\"mailboxes\": []}"));
        assert!(refused(
            &json_headers,
            "{\"mailboxes\": [{\"address\": \"a@b.c\", \"extra\": 1}]}"
        ));
        let too_many = format!(
            "address\n{}",
            (0..=MAX_IMPORT_ROWS)
                .map(|index| format!("u{index}@example.com\n"))
                .collect::<String>()
        );
        assert!(refused(&csv_headers(), &too_many));
        assert!(
            parse_request(
                &json_headers,
                ImportQuery {
                    dry_run: Some(true),
                    on_existing: None
                },
                b"{\"mailboxes\": [{\"address\": \"a@example.com\"}]}"
            )
            .is_err()
        );
    }

    #[test]
    fn checks_rows_one_by_one() {
        let raw = |row, address: &str, quota| RawRow {
            row,
            address: address.to_owned(),
            display_name: None,
            quota,
            password: None,
        };
        let mut errors = Vec::new();
        let rows = check_rows(
            vec![
                raw(1, "Ann@Example.com", None),
                raw(2, "no-at-sign", None),
                raw(3, "bad..dots@example.com", None),
                raw(4, "c@example.com", Some(Err(()))),
                raw(5, "d@example.com", Some(Ok(1024))),
            ],
            &mut errors,
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].address, "ann@example.com");
        let codes: Vec<(usize, &str)> =
            errors.iter().map(|error| (error.row, error.code)).collect();
        assert_eq!(
            codes,
            vec![
                (2, "invalid_address"),
                (3, "invalid_address"),
                (4, "invalid_quota"),
                (5, "invalid_quota")
            ]
        );
    }
}
