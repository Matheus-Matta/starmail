//! Cell hosts, for platform administrators: where tenant cells run.
//!
//! * `GET /v1/platform/cell-hosts`: every host, its cells and whether its
//!   workers checked in lately.
//! * `PATCH /v1/platform/cell-hosts/{host}`: cordon or reactivate it, set
//!   its capacity and zone, and register its mail edge relay.
//! * `POST /v1/platform/cell-hosts/{host}/drain`: cordon it and move every
//!   cell elsewhere.
//! * `DELETE /v1/platform/cell-hosts/{host}`: forget a host without cells.
//! * `POST /v1/platform/cell-hosts/{host}/sealing-key`: issue the host a new
//!   sealing key (shown once), so its worker runs without the master key.
//! * `DELETE /v1/platform/cell-hosts/{host}/sealing-key`: revoke it.
//! * `POST /v1/tenants/{tenant_id}/move`: move one cell to another host.
//!
//! Hosts register themselves: a worker started with `STARMAIL_CELL_HOST`
//! creates its host's row. A move goes through a backup and is run by the
//! workers of both hosts (see `worker::moves`).

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::ApiError,
    idempotency::Key,
    placement::{self, Constraints, ONLINE_WINDOW, Placement},
    rbac,
};

use super::{
    AppState, check_version, expected_version,
    tenants::{insert_audit, lock_tenant},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/platform/cell-hosts", get(list))
        .route(
            "/platform/cell-hosts/{host}",
            get(get_one).patch(update).delete(remove),
        )
        .route("/platform/cell-hosts/{host}/drain", post(drain))
        .route(
            "/platform/cell-hosts/{host}/sealing-key",
            post(issue_sealing_key).delete(revoke_sealing_key),
        )
        .route("/tenants/{tenant_id}/move", post(move_tenant))
}

const HOST_COLUMNS: &str = r#"
    h.id, h.state, h.capacity, h.zone, h.relay_address, h.relay_fingerprint,
    h.last_seen_at, h.last_worker, h.version, h.created_at, h.updated_at,
    COALESCE(h.last_seen_at > now() - make_interval(secs => $1), false) AS online,
    (SELECT count(*) FROM tenants t WHERE t.cell_host = h.id AND t.status <> 'deleted') AS cells,
    (SELECT count(*) FROM tenants t
     WHERE t.cell_host_previous = h.id AND t.status <> 'deleted') AS cells_leaving,
    h.guard_applied_at,
    COALESCE(h.guard_applied_at > now() - make_interval(secs => $1), false) AS guarded,
    h.guard_resolvers, h.cell_resolvers,
    COALESCE(cardinality(h.guard_resolvers) > 0 AND cardinality(h.cell_resolvers) > 0
             AND h.cell_resolvers <@ h.guard_resolvers, false) AS dns_restricted,
    ARRAY(SELECT r.role::text FROM cell_host_roles r WHERE r.host = h.id ORDER BY r.role)
        AS database_roles,
    h.holds_master_key,
    k.generation AS sealing_key_generation, k.key_id AS sealing_key_id,
    k.issued_at AS sealing_key_issued_at,
    (SELECT count(*) FROM tenant_key_grants g WHERE g.host = h.id) AS tenant_key_grants
"#;

#[derive(Debug, FromRow, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CellHost {
    id: String,
    state: String,
    capacity: Option<i32>,
    zone: Option<String>,
    relay_address: Option<String>,
    relay_fingerprint: Option<String>,
    last_seen_at: Option<DateTime<Utc>>,
    last_worker: Option<String>,
    version: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    /// A worker of the host checked in within the last two minutes.
    online: bool,
    /// Cells placed on the host (moving in included).
    cells: i64,
    /// Cells moving away whose resources are still here.
    cells_leaving: i64,
    /// When the host's tenant network guard last applied its rules.
    guard_applied_at: Option<DateTime<Utc>>,
    /// The guard applied its rules within the last two minutes
    /// (`placement::GUARD_FRESH`, the same window as `online`).
    guarded: bool,
    /// The resolvers the guard lets DNS reach; empty, DNS is unrestricted.
    guard_resolvers: Option<Vec<String>>,
    /// The resolvers the host's worker gives cells.
    cell_resolvers: Option<Vec<String>>,
    /// Cells send DNS only to resolvers the guard allows.
    dns_restricted: bool,
    /// The PostgreSQL roles mapped to this host (`cell_host_roles`): a
    /// worker connecting as one sees only this host's tenants.
    database_roles: Vec<String>,
    /// Whether the host's workers hold the master key, as they last
    /// reported; `null` before any reported it.
    holds_master_key: Option<bool>,
    /// The host's sealing key, if one was issued: its generation, public id
    /// and when it was issued. The key itself is never shown again.
    sealing_key_generation: Option<i32>,
    sealing_key_id: Option<String>,
    sealing_key_issued_at: Option<DateTime<Utc>>,
    /// Tenants whose data key is granted to the host.
    tenant_key_grants: i64,
}

async fn list(State(state): State<AppState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    rbac::require_platform_admin(&actor)?;
    let hosts = sqlx::query_as::<_, CellHost>(sqlx::AssertSqlSafe(format!(
        "SELECT {HOST_COLUMNS} FROM cell_hosts h
         LEFT JOIN cell_host_sealing_keys k ON k.host = h.id ORDER BY h.id"
    )))
    .bind(ONLINE_WINDOW.as_secs_f64())
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({"data": hosts})))
}

async fn find(executor: impl sqlx::PgExecutor<'_>, host: &str) -> Result<CellHost, ApiError> {
    sqlx::query_as::<_, CellHost>(sqlx::AssertSqlSafe(format!(
        "SELECT {HOST_COLUMNS} FROM cell_hosts h
         LEFT JOIN cell_host_sealing_keys k ON k.host = h.id WHERE h.id = $2"
    )))
    .bind(ONLINE_WINDOW.as_secs_f64())
    .bind(host)
    .fetch_optional(executor)
    .await?
    .ok_or_else(|| ApiError::not_found("cell host"))
}

async fn get_one(
    State(state): State<AppState>,
    actor: Actor,
    Path(host): Path<String>,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    rbac::require_platform_admin(&actor)?;
    let host = find(&state.pool, &host).await?;
    Ok((etag(host.version), Json(json!({"data": host}))))
}

fn etag(version: i64) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Ok(value) = format!("\"{version}\"").parse() {
        headers.insert(axum::http::header::ETAG, value);
    }
    headers
}

/// A field that may be absent (unchanged), `null` (cleared) or set.
fn nullable<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UpdateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state: Option<String>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Option::is_none"
    )]
    capacity: Option<Option<i32>>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Option::is_none"
    )]
    zone: Option<Option<String>>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Option::is_none"
    )]
    relay_address: Option<Option<String>>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Option::is_none"
    )]
    relay_fingerprint: Option<Option<String>>,
}

/// `host:port`: a DNS name or IPv4 address, or `[IPv6]`, and a port.
pub fn valid_relay_address(address: &str) -> bool {
    let Some((host, port)) = address.rsplit_once(':') else {
        return false;
    };
    let host_ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(ip) => ip.parse::<std::net::Ipv6Addr>().is_ok(),
        None => {
            !host.is_empty()
                && host.len() <= 253
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
                && !host.starts_with(['-', '.'])
        }
    };
    host_ok && port.parse::<u16>().is_ok_and(|port| port > 0)
}

async fn update(
    State(state): State<AppState>,
    actor: Actor,
    Path(host): Path<String>,
    headers: HeaderMap,
    Json(request): Json<UpdateRequest>,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    rbac::require_platform_admin(&actor)?;
    let expected = expected_version(&headers)?;
    if let Some(value) = &request.state
        && !matches!(value.as_str(), "active" | "cordoned")
    {
        return Err(ApiError::bad_request(
            "invalid_state",
            "state must be active or cordoned",
        ));
    }
    if let Some(Some(capacity)) = request.capacity
        && !(0..=100_000).contains(&capacity)
    {
        return Err(ApiError::bad_request(
            "invalid_capacity",
            "capacity must be 0-100000, or null for no limit",
        ));
    }
    if let Some(Some(zone)) = &request.zone
        && !placement::valid_id(zone)
    {
        return Err(ApiError::bad_request(
            "invalid_zone",
            "a zone is 1-63 lowercase letters, digits and dashes",
        ));
    }
    if let Some(Some(address)) = &request.relay_address
        && !valid_relay_address(address)
    {
        return Err(ApiError::bad_request(
            "invalid_relay_address",
            "relayAddress must be host:port",
        ));
    }
    let fingerprint = match &request.relay_fingerprint {
        Some(Some(raw)) => {
            let normalized = raw.replace(':', "").to_ascii_lowercase();
            if !crate::cell_tls::valid_fingerprint(&normalized) {
                return Err(ApiError::bad_request(
                    "invalid_relay_fingerprint",
                    "relayFingerprint must be the SHA-256 of the relay certificate, in hex",
                ));
            }
            Some(Some(normalized))
        }
        other => other.clone(),
    };

    let mut tx = state.pool.begin().await?;
    let current = find(&mut *tx, &host).await?;
    check_version(expected, current.version)?;
    // A relay certificate is one host's credential: other hosts' relays
    // accept it as that host only.
    if let Some(Some(fingerprint)) = &fingerprint {
        let owner: Option<String> = sqlx::query_scalar(
            "SELECT id FROM cell_hosts WHERE relay_fingerprint = $1 AND id <> $2",
        )
        .bind(fingerprint)
        .bind(&host)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(owner) = owner {
            return Err(ApiError::conflict(
                "relay_fingerprint_in_use",
                format!("this relay certificate is registered for host {owner}"),
            ));
        }
    }
    sqlx::query(
        r#"
        UPDATE cell_hosts SET
            state = COALESCE($2, state),
            capacity = CASE WHEN $3 THEN $4 ELSE capacity END,
            zone = CASE WHEN $5 THEN $6 ELSE zone END,
            relay_address = CASE WHEN $7 THEN $8 ELSE relay_address END,
            relay_fingerprint = CASE WHEN $9 THEN $10 ELSE relay_fingerprint END,
            version = version + 1, updated_at = now()
        WHERE id = $1
        "#,
    )
    .bind(&host)
    .bind(&request.state)
    .bind(request.capacity.is_some())
    .bind(request.capacity.flatten())
    .bind(request.zone.is_some())
    .bind(request.zone.clone().flatten())
    .bind(request.relay_address.is_some())
    .bind(request.relay_address.clone().flatten())
    .bind(fingerprint.is_some())
    .bind(fingerprint.clone().flatten())
    .execute(&mut *tx)
    .await?;
    insert_audit(
        &mut tx,
        &actor,
        None,
        "cell_host.updated",
        "cell_host",
        host.clone(),
        json!({
            "changes": request,
            "fromState": current.state,
        }),
    )
    .await?;
    let updated = find(&mut *tx, &host).await?;
    tx.commit().await?;
    Ok((etag(updated.version), Json(json!({"data": updated}))))
}

async fn remove(
    State(state): State<AppState>,
    actor: Actor,
    Path(host): Path<String>,
) -> Result<StatusCode, ApiError> {
    rbac::require_platform_admin(&actor)?;
    let mut tx = state.pool.begin().await?;
    let current = find(&mut *tx, &host).await?;
    let busy: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS (
            SELECT 1 FROM tenants
            WHERE (cell_host = $1 OR cell_host_previous = $1) AND status <> 'deleted'
        ) OR EXISTS (
            SELECT 1 FROM jobs WHERE cell_host = $1 AND status IN ('pending', 'running')
        )
        "#,
    )
    .bind(&host)
    .fetch_one(&mut *tx)
    .await?;
    if busy {
        return Err(ApiError::conflict(
            "cell_host_in_use",
            "the host still has cells or queued work; drain it first",
        ));
    }
    // Deleted tenants and finished jobs keep no reference to it.
    sqlx::query("UPDATE tenants SET cell_host = NULL WHERE cell_host = $1")
        .bind(&host)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE tenants SET cell_host_previous = NULL WHERE cell_host_previous = $1")
        .bind(&host)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE jobs SET cell_host = NULL WHERE cell_host = $1")
        .bind(&host)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM cell_hosts WHERE id = $1")
        .bind(&host)
        .execute(&mut *tx)
        .await?;
    insert_audit(
        &mut tx,
        &actor,
        None,
        "cell_host.removed",
        "cell_host",
        host.clone(),
        json!({"state": current.state, "lastSeenAt": current.last_seen_at}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Issues `host` a new sealing key and returns it, once. A key issued
/// before stops working: the host's grants are made again under the new
/// one, and its worker must be restarted with it.
async fn issue_sealing_key(
    State(state): State<AppState>,
    actor: Actor,
    Path(host): Path<String>,
) -> Result<(StatusCode, HeaderMap, Json<Value>), ApiError> {
    rbac::require_platform_admin(&actor)?;
    let mut tx = state.pool.begin().await?;
    find(&mut *tx, &host).await?;
    let issued = crate::keys::issue_host_key(&mut tx, &state.secrets, &host)
        .await
        .map_err(ApiError::internal)?;
    insert_audit(
        &mut tx,
        &actor,
        None,
        "cell_host.sealing_key_issued",
        "cell_host",
        host.clone(),
        json!({"generation": issued.generation, "keyId": issued.key_id}),
    )
    .await?;
    tx.commit().await?;
    // Grants now rather than at the next maintenance check; then, in the
    // background, tenant values still under the master key move to their
    // data keys, which the host can open.
    if let Err(error) = crate::keys::sync_grants(&state.pool, &state.secrets).await {
        tracing::warn!(%error, "tenant data key grants could not be updated");
    }
    let (pool, secrets) = (state.pool.clone(), state.secrets.clone());
    tokio::spawn(async move {
        if let Err(error) = crate::keys::reseal_all(&pool, &secrets).await {
            tracing::warn!(%error, "re-sealing under tenant data keys failed");
        }
    });
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    Ok((StatusCode::CREATED, headers, Json(json!({"data": issued}))))
}

/// Revokes `host`'s sealing key: its worker can open no tenant's values
/// until a new key is issued (or it is given the master key).
async fn revoke_sealing_key(
    State(state): State<AppState>,
    actor: Actor,
    Path(host): Path<String>,
) -> Result<StatusCode, ApiError> {
    rbac::require_platform_admin(&actor)?;
    let mut tx = state.pool.begin().await?;
    find(&mut *tx, &host).await?;
    if !crate::keys::revoke_host_key(&mut tx, &host)
        .await
        .map_err(ApiError::internal)?
    {
        return Err(ApiError::not_found("sealing key"));
    }
    insert_audit(
        &mut tx,
        &actor,
        None,
        "cell_host.sealing_key_revoked",
        "cell_host",
        host.clone(),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The tenant's host, the host it is leaving, its cell's status, and
/// whether a move, restore or upgrade is queued.
type MoveState = (Option<String>, Option<String>, Option<String>, bool);

/// The host a cell moves from, or why it cannot move now.
async fn move_refusal(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    status: &str,
) -> Result<Result<String, (&'static str, String)>, ApiError> {
    if !matches!(status, "active" | "suspended") {
        return Ok(Err((
            "invalid_tenant_state",
            format!("a cell moves only while its tenant is active or suspended, not {status}"),
        )));
    }
    let row: Option<MoveState> = sqlx::query_as(
        r#"
        SELECT t.cell_host, t.cell_host_previous, c.status,
               EXISTS (SELECT 1 FROM jobs j
                       WHERE j.tenant_id = t.id
                         AND j.kind IN ('move_tenant', 'move_tenant_in', 'restore_tenant',
                                        'upgrade_cell', 'rollback_cell')
                         AND j.status IN ('pending', 'running'))
        FROM tenants t LEFT JOIN cells c ON c.tenant_id = t.id
        WHERE t.id = $1
        "#,
    )
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((host, previous, cell_status, busy)) = row else {
        return Err(ApiError::not_found("tenant"));
    };
    if previous.is_some() || busy {
        return Ok(Err((
            "cell_busy",
            "the cell is being moved, restored or upgraded".to_owned(),
        )));
    }
    if !matches!(cell_status.as_deref(), Some("ready" | "suspended")) {
        return Ok(Err((
            "cell_not_ready",
            "the cell is not provisioned yet".to_owned(),
        )));
    }
    match host {
        Some(host) => Ok(Ok(host)),
        None => Ok(Err((
            "cell_not_placed",
            "the cell has no host yet".to_owned(),
        ))),
    }
}

/// Record a move of the tenant's cell from `from` to `to` and queue its
/// first job, on `from`. The caller holds the tenant's row lock.
async fn start_move(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Actor,
    tenant_id: Uuid,
    from: &str,
    to: &str,
    reason: &str,
) -> Result<Uuid, ApiError> {
    // Work already queued for the cell runs where the cell is now.
    sqlx::query(
        r#"
        UPDATE jobs SET cell_host = $2
        WHERE tenant_id = $1 AND status IN ('pending', 'running') AND cell_host IS NULL
        "#,
    )
    .bind(tenant_id)
    .bind(from)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        r#"
        UPDATE tenants SET cell_host = $3, cell_host_previous = $2,
            version = version + 1, updated_at = now()
        WHERE id = $1
        "#,
    )
    .bind(tenant_id)
    .bind(from)
    .bind(to)
    .execute(&mut **tx)
    .await?;
    sqlx::query("UPDATE cells SET status = 'moving', updated_at = now() WHERE tenant_id = $1")
        .bind(tenant_id)
        .execute(&mut **tx)
        .await?;
    let job_id = Uuid::now_v7();
    sqlx::query(
        r#"
        INSERT INTO jobs (id, tenant_id, kind, cell_host, payload)
        VALUES ($1, $2, 'move_tenant', $3, $4)
        "#,
    )
    .bind(job_id)
    .bind(tenant_id)
    .bind(from)
    .bind(json!({"from": from, "to": to}))
    .execute(&mut **tx)
    .await?;
    insert_audit(
        tx,
        actor,
        Some(tenant_id),
        "tenant.move_requested",
        "tenant",
        tenant_id.to_string(),
        json!({"from": from, "to": to, "jobId": job_id, "reason": reason}),
    )
    .await?;
    Ok(job_id)
}

fn no_host(target: Option<&str>) -> ApiError {
    ApiError::conflict(
        "no_cell_host_available",
        match target {
            Some(host) => format!(
                "cell host {host} cannot take the cell: it is unknown, cordoned, full or has not checked in lately"
            ),
            None => "no other cell host is active, online and below its capacity".to_owned(),
        },
    )
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MoveRequest {
    /// The target host; omitted, the placement chooses one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cell_host: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VersionedMove<'a> {
    expected_version: i64,
    #[serde(flatten)]
    request: &'a MoveRequest,
}

async fn move_tenant(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    headers: HeaderMap,
    body: Option<Json<MoveRequest>>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_platform_admin(&actor)?;
    let request = body.map(|Json(request)| request).unwrap_or_default();
    if let Some(host) = &request.cell_host
        && !placement::valid_id(host)
    {
        return Err(ApiError::bad_request(
            "invalid_cell_host",
            "cellHost is 1-63 lowercase letters, digits and dashes",
        ));
    }
    let expected = expected_version(&headers)?;
    let key = Key::from_request(
        &headers,
        "POST",
        format!("/v1/tenants/{tenant_id}/move"),
        &VersionedMove {
            expected_version: expected,
            request: &request,
        },
    )?;
    let mut tx = state.pool.begin().await?;
    if let Some(cached) = key.begin(&mut tx, &actor).await? {
        tx.commit().await?;
        return Ok((cached.status, Json(cached.body)));
    }
    let tenant = lock_tenant(&mut tx, tenant_id).await?;
    check_version(expected, tenant.version)?;
    let from = match move_refusal(&mut tx, tenant_id, &tenant.status).await? {
        Ok(host) => host,
        Err((code, message)) => return Err(ApiError::conflict(code, message)),
    };
    if request.cell_host.as_deref() == Some(from.as_str()) {
        return Err(ApiError::conflict(
            "same_cell_host",
            "the cell already runs on that host",
        ));
    }
    let to = match placement::choose(
        &mut tx,
        &Constraints {
            host: request.cell_host.as_deref(),
            exclude: Some(&from),
            ..Constraints::default()
        },
    )
    .await?
    {
        Placement::Host(host) => host,
        _ => return Err(no_host(request.cell_host.as_deref())),
    };
    let job_id = start_move(&mut tx, &actor, tenant_id, &from, &to, "requested").await?;
    let body = json!({
        "data": {"tenantId": tenant_id, "from": from, "to": to},
        "meta": {"jobId": job_id},
    });
    key.finish(&mut tx, &actor, StatusCode::ACCEPTED, &body)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(body)))
}

/// Cordon the host and move each of its cells to the host the placement
/// chooses. Cells that cannot move now (busy, not ready, no room) are
/// listed and stay; draining again later moves them.
async fn drain(
    State(state): State<AppState>,
    actor: Actor,
    Path(host): Path<String>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    rbac::require_platform_admin(&actor)?;
    let mut tx = state.pool.begin().await?;
    let current = find(&mut *tx, &host).await?;
    sqlx::query(
        r#"
        UPDATE cell_hosts SET state = 'cordoned', version = version + 1, updated_at = now()
        WHERE id = $1
        "#,
    )
    .bind(&host)
    .execute(&mut *tx)
    .await?;
    let tenants: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT id FROM tenants
        WHERE cell_host = $1 AND status NOT IN ('deleting', 'deleted')
        ORDER BY created_at, id
        "#,
    )
    .bind(&host)
    .fetch_all(&mut *tx)
    .await?;
    let mut moved = Vec::new();
    let mut skipped = Vec::new();
    for tenant_id in tenants {
        let tenant = lock_tenant(&mut tx, tenant_id).await?;
        let from = match move_refusal(&mut tx, tenant_id, &tenant.status).await? {
            Ok(from) => from,
            Err((code, _)) => {
                skipped.push(json!({"tenantId": tenant_id, "reason": code}));
                continue;
            }
        };
        let to = match placement::choose(
            &mut tx,
            &Constraints {
                exclude: Some(&from),
                ..Constraints::default()
            },
        )
        .await?
        {
            Placement::Host(to) => to,
            _ => {
                skipped.push(json!({"tenantId": tenant_id, "reason": "no_cell_host_available"}));
                continue;
            }
        };
        let job_id = start_move(&mut tx, &actor, tenant_id, &from, &to, "drain").await?;
        moved.push(json!({"tenantId": tenant_id, "from": from, "to": to, "jobId": job_id}));
    }
    insert_audit(
        &mut tx,
        &actor,
        None,
        "cell_host.drained",
        "cell_host",
        host.clone(),
        json!({
            "fromState": current.state,
            "moved": moved.len(),
            "skipped": skipped.len(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"data": {"host": host, "moved": moved, "skipped": skipped}})),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_addresses() {
        assert!(valid_relay_address("edge-b.internal:7443"));
        assert!(valid_relay_address("10.0.0.5:7443"));
        assert!(valid_relay_address("[fd00::5]:7443"));
        assert!(!valid_relay_address("edge-b.internal"));
        assert!(!valid_relay_address("edge-b:0"));
        assert!(!valid_relay_address("edge-b:70000"));
        assert!(!valid_relay_address(":7443"));
        assert!(!valid_relay_address("-x:7443"));
        assert!(!valid_relay_address("a b:7443"));
        assert!(!valid_relay_address("[nothost]:7443"));
    }

    #[test]
    fn patch_fields_tell_null_from_absent() {
        let request: UpdateRequest =
            serde_json::from_str(r#"{"capacity": null, "zone": "eu-1"}"#).unwrap();
        assert_eq!(request.capacity, Some(None));
        assert_eq!(request.zone, Some(Some("eu-1".to_owned())));
        assert!(request.relay_address.is_none());
        assert!(serde_json::from_str::<UpdateRequest>(r#"{"other": 1}"#).is_err());
    }
}
