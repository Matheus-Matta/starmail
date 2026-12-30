//! SCIM 2.0 service provider (RFC 7644) for one tenant's mailboxes, at
//! `/scim/v2/tenants/{tenantId}`, authenticated by a tenant SCIM token.
//!
//! A User is a mailbox: `userName` is the address and must be on a verified
//! domain of the tenant, `active` enables or disables it, `password` sets
//! its password (a random one when the provider sends none, for accounts
//! that sign in through single sign-on). Changes reach the cell through the
//! same jobs as the admin API, in order, and are audited with the actor
//! `scim:<token id>`.

use std::collections::HashMap;

use axum::{
    Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{AUTHORIZATION, CONTENT_TYPE, ETAG, IF_MATCH, LOCATION, WWW_AUTHENTICATE},
    },
    response::{IntoResponse, Response},
    routing::get,
};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{
    auth::Actor,
    crypto::random_secret,
    error::ApiError,
    scim::{self, Changes, Filter, Problem, UserRecord},
    validation,
};

use super::{
    AppState,
    mailboxes::{PASSWORD_PURPOSE, check_capacity},
    scim_tokens::scim_base,
    tenants::{insert_audit, insert_job, is_unique_violation, lock_tenant, require_active},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/ServiceProviderConfig", get(service_provider_config))
        .route("/ResourceTypes", get(resource_types))
        .route("/ResourceTypes/{name}", get(resource_type))
        .route("/Schemas", get(schemas))
        .route("/Schemas/{id}", get(schema))
        .route("/Users", get(list_users).post(create_user))
        .route(
            "/Users/{user_id}",
            get(get_user)
                .put(replace_user)
                .patch(patch_user)
                .delete(delete_user),
        )
}

// ------------------------------------------------------------------ errors

pub struct ScimError(Problem);

impl From<Problem> for ScimError {
    fn from(problem: Problem) -> Self {
        Self(problem)
    }
}

impl From<ApiError> for ScimError {
    fn from(error: ApiError) -> Self {
        let status = error.status().as_u16();
        let scim_type = match status {
            400 => Some("invalidValue"),
            _ => None,
        };
        // The admin API's message is safe to show; internal errors already
        // say only "an internal error occurred".
        Self(Problem::new(status, scim_type, error.message()))
    }
}

impl From<sqlx::Error> for ScimError {
    fn from(error: sqlx::Error) -> Self {
        ApiError::from(error).into()
    }
}

impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0.status).unwrap_or(StatusCode::BAD_REQUEST);
        let mut response = (status, self.0.body().to_string()).into_response();
        let headers = response.headers_mut();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(scim::CONTENT_TYPE));
        if status == StatusCode::UNAUTHORIZED {
            headers.insert(
                WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"starmail-scim\""),
            );
        }
        response
    }
}

type ScimResult = Result<Response, ScimError>;

fn not_found() -> ScimError {
    Problem::new(404, None, "the resource was not found").into()
}

fn respond(
    status: StatusCode,
    body: &Value,
    version: Option<i64>,
    location: Option<&str>,
) -> Response {
    let mut response = (status, body.to_string()).into_response();
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(scim::CONTENT_TYPE));
    if let Some(Ok(value)) = version.map(|version| HeaderValue::from_str(&scim::etag(version))) {
        headers.insert(ETAG, value);
    }
    if let Some(Ok(value)) = location.map(HeaderValue::from_str) {
        headers.insert(LOCATION, value);
    }
    response
}

fn parse_body(body: &Bytes) -> Result<Value, ScimError> {
    serde_json::from_slice(body)
        .map_err(|_| Problem::bad("invalidSyntax", "the body is not valid JSON").into())
}

// ------------------------------------------------------------------ auth

/// The identity provider calling, as a tenant SCIM token identifies it.
struct ScimClient {
    tenant_id: Uuid,
    actor: Actor,
}

/// Every failure gets the same 401: a token of another tenant, a revoked or
/// expired one and a forged one are not told apart.
async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    tenant: &str,
) -> Result<ScimClient, ScimError> {
    let unauthorized = || ScimError(Problem::new(401, None, "a valid SCIM token is required"));
    let tenant_id = Uuid::parse_str(tenant).map_err(|_| unauthorized())?;
    let token = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or_else(unauthorized)?;
    let (token_id, root_id) = state
        .secrets
        .scim_token_id(token)
        .ok_or_else(unauthorized)?;
    // The token must come from the root it was issued under.
    let live = sqlx::query_scalar::<_, bool>(
        "SELECT revoked_at IS NULL AND expires_at > now() FROM scim_tokens
         WHERE id = $1 AND tenant_id = $2 AND COALESCE(root_id, $3) = $3",
    )
    .bind(token_id)
    .bind(tenant_id)
    .bind(&root_id)
    .fetch_optional(&state.pool)
    .await?
    .unwrap_or(false);
    if !live {
        return Err(unauthorized());
    }
    // Recorded at most once a minute, so a busy sync does not write on
    // every request.
    sqlx::query(
        "UPDATE scim_tokens SET last_used_at = now()
         WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')",
    )
    .bind(token_id)
    .execute(&state.pool)
    .await?;
    Ok(ScimClient {
        tenant_id,
        actor: Actor {
            id: format!("scim:{token_id}"),
            platform_admin: false,
            platform_support: false,
        },
    })
}

// ------------------------------------------------------------------ discovery

async fn service_provider_config(
    State(state): State<AppState>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
) -> ScimResult {
    let client = authenticate(&state, &headers, &tenant).await?;
    let base = scim_base(&state, client.tenant_id);
    Ok(respond(
        StatusCode::OK,
        &scim::service_provider_config(&base),
        None,
        None,
    ))
}

async fn resource_types(
    State(state): State<AppState>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
) -> ScimResult {
    let client = authenticate(&state, &headers, &tenant).await?;
    let base = scim_base(&state, client.tenant_id);
    let body = scim::list_response(vec![scim::resource_types(&base)], 1, 1);
    Ok(respond(StatusCode::OK, &body, None, None))
}

async fn resource_type(
    State(state): State<AppState>,
    Path((tenant, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> ScimResult {
    let client = authenticate(&state, &headers, &tenant).await?;
    if name != "User" {
        return Err(not_found());
    }
    let base = scim_base(&state, client.tenant_id);
    Ok(respond(
        StatusCode::OK,
        &scim::resource_types(&base),
        None,
        None,
    ))
}

async fn schemas(
    State(state): State<AppState>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
) -> ScimResult {
    let client = authenticate(&state, &headers, &tenant).await?;
    let base = scim_base(&state, client.tenant_id);
    let body = scim::list_response(vec![scim::user_schema(&base)], 1, 1);
    Ok(respond(StatusCode::OK, &body, None, None))
}

async fn schema(
    State(state): State<AppState>,
    Path((tenant, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> ScimResult {
    let client = authenticate(&state, &headers, &tenant).await?;
    if id != scim::USER_SCHEMA {
        return Err(not_found());
    }
    let base = scim_base(&state, client.tenant_id);
    Ok(respond(
        StatusCode::OK,
        &scim::user_schema(&base),
        None,
        None,
    ))
}

// ------------------------------------------------------------------ users

/// A mailbox with the state SCIM shows. `active` follows the last pending
/// SCIM enable/disable, so a change made while the mailbox is still being
/// provisioned reads back as made.
const USER_SELECT: &str = r#"
    SELECT m.id, m.tenant_id, m.address, m.display_name, m.external_id, m.given_name,
           m.family_name, m.status, m.version, m.created_at, m.updated_at,
           coalesce((SELECT j.payload->>'status' = 'active' FROM jobs j
                     WHERE j.tenant_id = m.tenant_id AND j.resource_id = m.id
                       AND j.kind = 'update_mailbox' AND j.status IN ('pending', 'running')
                       AND j.payload->>'status' IS NOT NULL
                     ORDER BY j.created_at DESC, j.id DESC LIMIT 1),
                    m.status IN ('active', 'provisioning')) AS active
    FROM mailboxes m
    WHERE m.status NOT IN ('deleting', 'deleted')
"#;

#[derive(Debug, FromRow)]
struct UserRow {
    id: Uuid,
    tenant_id: Uuid,
    address: String,
    display_name: Option<String>,
    external_id: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
    status: String,
    version: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    active: bool,
}

impl UserRow {
    fn record(&self) -> UserRecord {
        UserRecord {
            id: self.id,
            address: self.address.clone(),
            display_name: self.display_name.clone(),
            external_id: self.external_id.clone(),
            given_name: self.given_name.clone(),
            family_name: self.family_name.clone(),
            active: self.active,
            version: self.version,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

async fn find_user<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    tenant_id: Uuid,
    user_id: Uuid,
    lock: bool,
) -> Result<Option<UserRow>, sqlx::Error> {
    // FOR UPDATE OF m: the scalar subquery on jobs is not locked.
    let lock = if lock { "FOR UPDATE OF m" } else { "" };
    sqlx::query_as::<_, UserRow>(sqlx::AssertSqlSafe(format!(
        "{USER_SELECT} AND m.tenant_id = $1 AND m.id = $2 {lock}"
    )))
    .bind(tenant_id)
    .bind(user_id)
    .fetch_optional(executor)
    .await
}

fn user_response(state: &AppState, status: StatusCode, user: &UserRow) -> Response {
    let base = scim_base(state, user.tenant_id);
    let body = scim::user_resource(&user.record(), &base);
    let location = format!("{base}/Users/{}", user.id);
    respond(status, &body, Some(user.version), Some(&location))
}

async fn list_users(
    State(state): State<AppState>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> ScimResult {
    let client = authenticate(&state, &headers, &tenant).await?;
    let integer = |name: &str, default: i64| -> Result<i64, ScimError> {
        match query.get(name) {
            None => Ok(default),
            Some(raw) => raw.trim().parse::<i64>().map_err(|_| {
                Problem::bad("invalidValue", format!("{name} must be an integer")).into()
            }),
        }
    };
    // RFC 7644 3.4.2.4: startIndex below 1 means 1, a negative count 0.
    let start_index = integer("startIndex", 1)?.max(1);
    let count = integer("count", 100)?.clamp(0, scim::MAX_RESULTS);
    let filter = query
        .get("filter")
        .filter(|filter| !filter.trim().is_empty())
        .map(|filter| scim::parse_filter(filter))
        .transpose()?;

    let (condition, value): (&str, Option<Value>) = match &filter {
        None => ("TRUE", None),
        Some(Filter::UserName(name)) | Some(Filter::Email(name)) => {
            ("u.address = lower($2)", Some(Value::from(name.trim())))
        }
        Some(Filter::ExternalId(id)) => ("u.external_id = $2", Some(Value::from(id.as_str()))),
        Some(Filter::DisplayName(name)) => (
            "lower(u.display_name) = lower($2)",
            Some(Value::from(name.as_str())),
        ),
        Some(Filter::Id(id)) => match Uuid::parse_str(id) {
            Ok(id) => ("u.id::text = $2", Some(Value::from(id.to_string()))),
            Err(_) => ("FALSE", None),
        },
        Some(Filter::Active(active)) => (if *active { "u.active" } else { "NOT u.active" }, None),
    };
    let inner = format!("SELECT * FROM ({USER_SELECT} AND m.tenant_id = $1) u WHERE {condition}");
    let text = value.as_ref().and_then(Value::as_str).map(str::to_owned);

    let mut total_query = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM ({inner}) t"
    )))
    .bind(client.tenant_id);
    if let Some(text) = &text {
        total_query = total_query.bind(text);
    }
    let total = total_query.fetch_one(&state.pool).await?;

    let limit_index = if text.is_some() { 3 } else { 2 };
    let mut page_query = sqlx::query_as::<_, UserRow>(sqlx::AssertSqlSafe(format!(
        "{inner} ORDER BY u.created_at, u.id LIMIT ${} OFFSET ${}",
        limit_index,
        limit_index + 1
    )))
    .bind(client.tenant_id);
    if let Some(text) = &text {
        page_query = page_query.bind(text);
    }
    let rows = page_query
        .bind(count)
        .bind(start_index - 1)
        .fetch_all(&state.pool)
        .await?;
    let base = scim_base(&state, client.tenant_id);
    let resources = rows
        .iter()
        .map(|row| scim::user_resource(&row.record(), &base))
        .collect();
    let body = scim::list_response(resources, total, start_index);
    Ok(respond(StatusCode::OK, &body, None, None))
}

async fn get_user(
    State(state): State<AppState>,
    Path((tenant, user)): Path<(String, String)>,
    headers: HeaderMap,
) -> ScimResult {
    let client = authenticate(&state, &headers, &tenant).await?;
    let user_id = Uuid::parse_str(&user).map_err(|_| not_found())?;
    let user = find_user(&state.pool, client.tenant_id, user_id, false)
        .await?
        .ok_or_else(not_found)?;
    Ok(user_response(&state, StatusCode::OK, &user))
}

/// Checked profile values, as they will be stored.
struct Profile {
    display_name: Option<Option<String>>,
    external_id: Option<Option<String>>,
    given_name: Option<Option<String>>,
    family_name: Option<Option<String>>,
}

fn check_length(
    value: &Option<Option<String>>,
    attribute: &str,
    max: usize,
) -> Result<(), ScimError> {
    if let Some(Some(text)) = value
        && (text.chars().count() > max || text.chars().any(char::is_control))
    {
        return Err(Problem::bad(
            "invalidValue",
            format!("{attribute} must have at most {max} characters"),
        )
        .into());
    }
    Ok(())
}

fn profile(changes: &Changes) -> Result<Profile, ScimError> {
    check_length(&changes.external_id, "externalId", 255)?;
    check_length(&changes.given_name, "name.givenName", 120)?;
    check_length(&changes.family_name, "name.familyName", 120)?;
    // The display name follows displayName, else the name parts, whenever
    // any of them is given.
    let touches_name = changes.display_name.is_some()
        || changes.formatted_name.is_some()
        || changes.given_name.is_some()
        || changes.family_name.is_some();
    let display_name = if touches_name {
        let derived = changes.derived_display_name();
        Some(
            validation::mailbox_display_name(derived.as_deref()).map_err(|_| {
                Problem::bad(
                    "invalidValue",
                    "displayName must have at most 120 characters",
                )
            })?,
        )
    } else {
        None
    };
    Ok(Profile {
        display_name,
        external_id: changes.external_id.clone(),
        given_name: changes.given_name.clone(),
        family_name: changes.family_name.clone(),
    })
}

fn check_password(password: &str) -> Result<(), ScimError> {
    validation::password(password)
        .map_err(|error| Problem::bad("invalidValue", error.message()).into())
}

fn external_id_taken(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(database)
        if database.constraint() == Some("mailboxes_live_external_id_idx"))
}

fn uniqueness(error: sqlx::Error) -> ScimError {
    if external_id_taken(&error) {
        Problem::new(409, Some("uniqueness"), "another user has this externalId").into()
    } else if is_unique_violation(&error) {
        Problem::new(
            409,
            Some("uniqueness"),
            "a user with this userName already exists",
        )
        .into()
    } else {
        error.into()
    }
}

async fn create_user(
    State(state): State<AppState>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ScimResult {
    let client = authenticate(&state, &headers, &tenant).await?;
    let tenant_id = client.tenant_id;
    state.load_tenant_key(tenant_id).await?;
    let changes = scim::user_changes(&parse_body(&body)?, false)?;
    let user_name = changes.user_name.clone().unwrap_or_default();
    let (local, domain) = user_name
        .rsplit_once('@')
        .ok_or_else(|| Problem::bad("invalidValue", "userName must be the mailbox address"))?;
    let local_part = validation::local_part(local)
        .map_err(|error| Problem::bad("invalidValue", error.message()))?;
    let domain_name = validation::domain(domain)
        .map_err(|error| Problem::bad("invalidValue", error.message()))?;
    let profile = profile(&changes)?;
    let password = match &changes.password {
        Some(password) => {
            check_password(password)?;
            password.clone()
        }
        // Accounts that sign in through single sign-on need no password the
        // user knows; a random one keeps password sign-in closed.
        None => random_secret().map_err(ApiError::internal)?,
    };

    let mut tx = state.pool.begin().await?;
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    require_active(&tenant)?;
    let domain = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, status FROM domains WHERE tenant_id = $1 AND name = $2",
    )
    .bind(tenant_id)
    .bind(&domain_name)
    .fetch_optional(&mut *tx)
    .await?
    .filter(|(_, status)| matches!(status.as_str(), "verified" | "active"))
    .ok_or_else(|| {
        Problem::bad(
            "invalidValue",
            "userName must be an address on one of the tenant's verified domains",
        )
    })?;
    let quota_bytes = check_capacity(&mut tx, tenant_id, None).await?;
    let address = format!("{local_part}@{domain_name}");
    let mailbox_id = Uuid::now_v7();
    sqlx::query(
        r#"
        INSERT INTO mailboxes
            (id, tenant_id, domain_id, local_part, address, display_name, quota_bytes,
             external_id, given_name, family_name)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        "#,
    )
    .bind(mailbox_id)
    .bind(tenant_id)
    .bind(domain.0)
    .bind(&local_part)
    .bind(&address)
    .bind(profile.display_name.flatten())
    .bind(quota_bytes)
    .bind(profile.external_id.flatten())
    .bind(profile.given_name.flatten())
    .bind(profile.family_name.flatten())
    .execute(&mut *tx)
    .await
    .map_err(uniqueness)?;

    let sealed = state
        .secrets
        .seal(tenant_id, PASSWORD_PURPOSE, password.as_bytes())
        .map_err(ApiError::internal)?;
    let job_id = insert_job(
        &mut tx,
        tenant_id,
        "provision_mailbox",
        Some(mailbox_id),
        json!({"sealedPassword": sealed}),
    )
    .await?;
    insert_audit(
        &mut tx,
        &client.actor,
        Some(tenant_id),
        "mailbox.created",
        "mailbox",
        mailbox_id.to_string(),
        json!({"address": address, "quotaBytes": quota_bytes, "via": "scim", "jobId": job_id}),
    )
    .await?;
    if changes.active == Some(false) {
        // Applied after provisioning: jobs of a tenant run in order.
        queue_state(
            &mut tx,
            &client.actor,
            tenant_id,
            mailbox_id,
            &address,
            "provisioning",
            false,
        )
        .await?;
    }
    let user = find_user(&mut *tx, tenant_id, mailbox_id, false)
        .await?
        .ok_or_else(not_found)?;
    tx.commit().await?;
    Ok(user_response(&state, StatusCode::CREATED, &user))
}

/// Queue an enable or disable for the cell. The job carries the status the
/// mailbox ends in, so changes made in a row, or while the mailbox is being
/// provisioned, settle on the last one.
async fn queue_state(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: &Actor,
    tenant_id: Uuid,
    mailbox_id: Uuid,
    address: &str,
    from_status: &str,
    active: bool,
) -> Result<(), ScimError> {
    let (action, status, audit) = if active {
        ("enable", "active", "mailbox.enabled")
    } else {
        ("disable", "disabled", "mailbox.disabled")
    };
    let job_id = insert_job(
        tx,
        tenant_id,
        "update_mailbox",
        Some(mailbox_id),
        json!({"action": action, "status": status}),
    )
    .await?;
    insert_audit(
        tx,
        actor,
        Some(tenant_id),
        audit,
        "mailbox",
        mailbox_id.to_string(),
        json!({"address": address, "fromStatus": from_status, "jobId": job_id, "via": "scim"}),
    )
    .await?;
    Ok(())
}

fn if_match(headers: &HeaderMap) -> Option<&str> {
    headers.get(IF_MATCH).and_then(|value| value.to_str().ok())
}

/// Apply a PUT or PATCH to a mailbox.
async fn update_user(
    state: &AppState,
    client: ScimClient,
    headers: &HeaderMap,
    user: &str,
    changes: Changes,
) -> ScimResult {
    let tenant_id = client.tenant_id;
    let user_id = Uuid::parse_str(user).map_err(|_| not_found())?;
    state.load_tenant_key(tenant_id).await?;
    let profile = profile(&changes)?;
    if let Some(password) = &changes.password {
        check_password(password)?;
    }

    let mut tx = state.pool.begin().await?;
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    require_active(&tenant)?;
    let current = find_user(&mut *tx, tenant_id, user_id, true)
        .await?
        .ok_or_else(not_found)?;
    if !scim::if_match_allows(if_match(headers), current.version) {
        return Err(Problem::new(412, None, "the user was modified; read it again").into());
    }
    if let Some(name) = &changes.user_name
        && !name.trim().eq_ignore_ascii_case(&current.address)
    {
        return Err(Problem::bad(
            "mutability",
            "userName cannot change: a mailbox keeps its address",
        )
        .into());
    }

    let mut fields = Vec::new();
    let differs = |new: &Option<Option<String>>, old: &Option<String>| {
        new.as_ref().is_some_and(|new| new != old)
    };
    if differs(&profile.display_name, &current.display_name) {
        fields.push("displayName");
    }
    if differs(&profile.external_id, &current.external_id) {
        fields.push("externalId");
    }
    if differs(&profile.given_name, &current.given_name) {
        fields.push("name.givenName");
    }
    if differs(&profile.family_name, &current.family_name) {
        fields.push("name.familyName");
    }
    let state_change = changes.active.filter(|active| *active != current.active);
    if state_change.is_some() && current.status == "failed" {
        return Err(Problem::new(
            409,
            None,
            "the mailbox failed to provision; delete it and create it again",
        )
        .into());
    }

    let changed = !fields.is_empty() || state_change.is_some() || changes.password.is_some();
    if changed {
        // The status moves now for an active or disabled mailbox; while it
        // is provisioning, the queued job moves it.
        let status = match (state_change, current.status.as_str()) {
            (Some(true), "disabled") => Some("active"),
            (Some(false), "active") => Some("disabled"),
            _ => None,
        };
        sqlx::query(
            r#"
            UPDATE mailboxes SET
                display_name = CASE WHEN $3 THEN $4 ELSE display_name END,
                external_id = CASE WHEN $5 THEN $6 ELSE external_id END,
                given_name = CASE WHEN $7 THEN $8 ELSE given_name END,
                family_name = CASE WHEN $9 THEN $10 ELSE family_name END,
                status = COALESCE($11, status),
                version = version + 1, updated_at = now()
            WHERE tenant_id = $1 AND id = $2
            "#,
        )
        .bind(tenant_id)
        .bind(user_id)
        .bind(profile.display_name.is_some())
        .bind(profile.display_name.clone().flatten())
        .bind(profile.external_id.is_some())
        .bind(profile.external_id.clone().flatten())
        .bind(profile.given_name.is_some())
        .bind(profile.given_name.clone().flatten())
        .bind(profile.family_name.is_some())
        .bind(profile.family_name.clone().flatten())
        .bind(status)
        .execute(&mut *tx)
        .await
        .map_err(uniqueness)?;
    }
    if !fields.is_empty() {
        let mut metadata = json!({"address": current.address, "fields": fields, "via": "scim"});
        if fields.contains(&"displayName") {
            let job_id = insert_job(
                &mut tx,
                tenant_id,
                "update_mailbox",
                Some(user_id),
                json!({"action": "set_display_name"}),
            )
            .await?;
            metadata["jobId"] = Value::from(job_id.to_string());
        }
        insert_audit(
            &mut tx,
            &client.actor,
            Some(tenant_id),
            "mailbox.updated",
            "mailbox",
            user_id.to_string(),
            metadata,
        )
        .await?;
    }
    if let Some(active) = state_change {
        queue_state(
            &mut tx,
            &client.actor,
            tenant_id,
            user_id,
            &current.address,
            &current.status,
            active,
        )
        .await?;
    }
    // With SSO the cell keeps no passwords: a provider that sends one
    // anyway changes nothing.
    let password = match &changes.password {
        Some(_) if super::sso::sso_enabled(&mut *tx, tenant_id).await? => None,
        password => password.as_ref(),
    };
    if let Some(password) = password {
        let sealed = state
            .secrets
            .seal(tenant_id, PASSWORD_PURPOSE, password.as_bytes())
            .map_err(ApiError::internal)?;
        let job_id = insert_job(
            &mut tx,
            tenant_id,
            "update_mailbox",
            Some(user_id),
            json!({"action": "set_password", "sealedPassword": sealed}),
        )
        .await?;
        insert_audit(
            &mut tx,
            &client.actor,
            Some(tenant_id),
            "mailbox.credentials_rotated",
            "mailbox",
            user_id.to_string(),
            json!({"address": current.address, "jobId": job_id, "via": "scim"}),
        )
        .await?;
    }
    let user = find_user(&mut *tx, tenant_id, user_id, false)
        .await?
        .ok_or_else(not_found)?;
    tx.commit().await?;
    Ok(user_response(state, StatusCode::OK, &user))
}

async fn replace_user(
    State(state): State<AppState>,
    Path((tenant, user)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> ScimResult {
    let client = authenticate(&state, &headers, &tenant).await?;
    let changes = scim::user_changes(&parse_body(&body)?, true)?;
    update_user(&state, client, &headers, &user, changes).await
}

async fn patch_user(
    State(state): State<AppState>,
    Path((tenant, user)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> ScimResult {
    let client = authenticate(&state, &headers, &tenant).await?;
    let changes = scim::patch_changes(&parse_body(&body)?)?;
    update_user(&state, client, &headers, &user, changes).await
}

async fn delete_user(
    State(state): State<AppState>,
    Path((tenant, user)): Path<(String, String)>,
    headers: HeaderMap,
) -> ScimResult {
    let client = authenticate(&state, &headers, &tenant).await?;
    let tenant_id = client.tenant_id;
    let user_id = Uuid::parse_str(&user).map_err(|_| not_found())?;
    let mut tx = state.pool.begin().await?;
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    require_active(&tenant)?;
    let current = find_user(&mut *tx, tenant_id, user_id, true)
        .await?
        .ok_or_else(not_found)?;
    if !scim::if_match_allows(if_match(&headers), current.version) {
        return Err(Problem::new(412, None, "the user was modified; read it again").into());
    }
    super::legal_holds::refuse_if_held(
        &mut tx,
        tenant_id,
        super::legal_holds::HoldScope::Mailbox(user_id),
        "deleting this user",
    )
    .await?;
    sqlx::query(
        "UPDATE mailboxes SET status = 'deleting', version = version + 1, updated_at = now()
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    let job_id = insert_job(
        &mut tx,
        tenant_id,
        "delete_mailbox",
        Some(user_id),
        json!({"action": "delete"}),
    )
    .await?;
    insert_audit(
        &mut tx,
        &client.actor,
        Some(tenant_id),
        "mailbox.deletion_requested",
        "mailbox",
        user_id.to_string(),
        json!({"address": current.address, "fromStatus": current.status, "jobId": job_id, "via": "scim"}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
