//! Alert routing: Alertmanager notifications into the control plane.
//!
//! Prometheus evaluates the alert rules and Alertmanager groups and routes
//! them; one of its receivers is `POST /v1/alerts/alertmanager` (webhook
//! payload version 4, bearer `STARMAIL_ALERTMANAGER_TOKEN`). Each alert
//! occurrence (fingerprint + start) is kept once:
//!
//! * label `audience="tenant"` with a `tenant_id` of a live tenant makes it
//!   tenant-facing: listed at `GET /v1/tenants/{id}/alerts` (name, severity,
//!   summary, description and times only, never the labels, which may name
//!   platform internals) and audited under the tenant as `alert.firing` /
//!   `alert.resolved`, which delivers it to the tenant's webhooks;
//! * anything else is a platform alert, listed at `GET /v1/alerts` for
//!   platform administrators and audited without a tenant. It still names
//!   the tenant its `tenant_id` label points to (`?tenantId=` filters on
//!   it), but the audience keeps it out of the tenant's view.
//!
//! Only transitions are audited (first notification, firing to resolved),
//! so Alertmanager's repeats and a highly available pair sending the same
//! notification change nothing but the notification count. Resolved alerts
//! are pruned after 90 days.

use std::collections::BTreeMap;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, Datelike, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::ApiError,
    metrics,
    model::{ALERT_COLUMNS, Alert},
    rbac::{self, Permission},
};

use super::{AppState, tenants::find_tenant};

pub const ALERT_RETENTION_DAYS: i64 = 90;
const MAX_ALERTS_PER_NOTIFICATION: usize = 1000;
const MAX_LABELS: usize = 32;
const ACTOR: &str = "alertmanager";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/alerts", get(list_all))
        .route("/alerts/alertmanager", post(receive))
        .route("/tenants/{tenant_id}/alerts", get(list_tenant))
}

#[derive(Debug, Deserialize)]
pub struct Notification {
    #[serde(default)]
    pub alerts: Vec<IncomingAlert>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncomingAlert {
    pub status: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    pub starts_at: DateTime<Utc>,
    #[serde(default)]
    pub ends_at: Option<DateTime<Utc>>,
    pub fingerprint: String,
}

/// An alert as stored, after validation.
#[derive(Debug, Clone, PartialEq)]
pub struct Normalized {
    pub fingerprint: String,
    pub starts_at: DateTime<Utc>,
    pub ends_at: Option<DateTime<Utc>>,
    pub resolved: bool,
    pub name: String,
    pub severity: &'static str,
    /// Asked for by the labels; confirmed against the tenant later.
    pub tenant_facing: bool,
    pub tenant_id: Option<Uuid>,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub labels: BTreeMap<String, String>,
}

fn clean(text: &str, max_chars: usize) -> Option<String> {
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(max_chars)
        .collect();
    let cleaned = cleaned.trim().to_owned();
    (!cleaned.is_empty()).then_some(cleaned)
}

fn valid_label_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z' | b'A'..=b'Z' | b'_'))
        && name.len() <= 64
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.starts_with("__")
}

/// Validate one alert of a notification.
pub fn normalize(alert: &IncomingAlert) -> Result<Normalized, &'static str> {
    let fingerprint = alert.fingerprint.trim().to_ascii_lowercase();
    if fingerprint.is_empty()
        || fingerprint.len() > 64
        || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("invalid fingerprint");
    }
    let resolved = match alert.status.as_str() {
        "firing" => false,
        "resolved" => true,
        _ => return Err("invalid status"),
    };
    let name = alert
        .labels
        .get("alertname")
        .and_then(|name| clean(name, 200))
        .ok_or("missing alertname")?;
    let severity = match alert.labels.get("severity").map(String::as_str) {
        Some("critical") => "critical",
        Some("info") => "info",
        _ => "warning",
    };
    let tenant_id = alert
        .labels
        .get("tenant_id")
        .and_then(|id| Uuid::try_parse(id.trim()).ok());
    let tenant_facing =
        alert.labels.get("audience").map(String::as_str) == Some("tenant") && tenant_id.is_some();
    let labels = alert
        .labels
        .iter()
        .filter(|(name, value)| valid_label_name(name) && value.chars().count() <= 256)
        .take(MAX_LABELS)
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    // Alertmanager sends the zero time for "no end".
    let ends_at = alert.ends_at.filter(|at| at.year() > 1970);
    Ok(Normalized {
        fingerprint,
        starts_at: alert.starts_at,
        ends_at,
        resolved,
        name,
        severity,
        tenant_facing,
        tenant_id,
        summary: alert
            .annotations
            .get("summary")
            .and_then(|text| clean(text, 1000)),
        description: alert
            .annotations
            .get("description")
            .and_then(|text| clean(text, 4000)),
        labels,
    })
}

async fn receive(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(response) = metrics::check(&headers, state.alertmanager_token.as_deref()) {
        return response;
    }
    let notification: Notification = match serde_json::from_slice(&body) {
        Ok(notification) => notification,
        Err(error) => {
            return ApiError::bad_request(
                "invalid_notification",
                format!("not an Alertmanager webhook notification: {error}"),
            )
            .into_response();
        }
    };
    match store(&state, notification).await {
        Ok(result) => (StatusCode::OK, Json(result)).into_response(),
        Err(error) => error.into_response(),
    }
}

async fn store(state: &AppState, notification: Notification) -> Result<Value, ApiError> {
    if notification.alerts.len() > MAX_ALERTS_PER_NOTIFICATION {
        return Err(ApiError::bad_request(
            "too_many_alerts",
            format!("at most {MAX_ALERTS_PER_NOTIFICATION} alerts per notification"),
        ));
    }
    let mut alerts = Vec::with_capacity(notification.alerts.len());
    let mut rejected = 0;
    for alert in &notification.alerts {
        match normalize(alert) {
            Ok(alert) => alerts.push(alert),
            Err(reason) => {
                rejected += 1;
                tracing::warn!(reason, fingerprint = %alert.fingerprint, "alert ignored");
            }
        }
    }
    // A stable order keeps concurrent notifications from deadlocking.
    alerts.sort_by(|a, b| (&a.fingerprint, a.starts_at).cmp(&(&b.fingerprint, b.starts_at)));
    alerts.dedup_by(|a, b| a.fingerprint == b.fingerprint && a.starts_at == b.starts_at);

    let mut tx = state.pool.begin().await?;
    let mut transitions = 0;
    for alert in &alerts {
        if store_one(&mut tx, alert).await? {
            transitions += 1;
        }
    }
    tx.commit().await?;
    Ok(json!({"received": alerts.len(), "rejected": rejected, "transitions": transitions}))
}

/// Upsert one occurrence; true when it changed state (and was audited).
async fn store_one(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    alert: &Normalized,
) -> Result<bool, ApiError> {
    // Only a live tenant gets the alert; otherwise it stays a platform alert.
    let tenant_id = match alert.tenant_id {
        Some(id) => {
            sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM tenants WHERE id = $1 AND status <> 'deleted'",
            )
            .bind(id)
            .fetch_optional(&mut **tx)
            .await?
        }
        None => None,
    };
    let audience = if alert.tenant_facing && tenant_id.is_some() {
        "tenant"
    } else {
        "platform"
    };
    let labels = serde_json::to_value(&alert.labels).unwrap_or_else(|_| json!({}));
    let status = if alert.resolved { "resolved" } else { "firing" };

    let inserted: Option<Uuid> = sqlx::query_scalar(
        r#"
        INSERT INTO alerts
            (id, fingerprint, starts_at, tenant_id, audience, name, severity, status,
             summary, description, labels, ends_at, resolved_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
                CASE WHEN $8 = 'resolved' THEN COALESCE($12, now()) END)
        ON CONFLICT (fingerprint, starts_at) DO NOTHING
        RETURNING id
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(&alert.fingerprint)
    .bind(alert.starts_at)
    .bind(tenant_id)
    .bind(audience)
    .bind(&alert.name)
    .bind(alert.severity)
    .bind(status)
    .bind(&alert.summary)
    .bind(&alert.description)
    .bind(&labels)
    .bind(alert.ends_at)
    .fetch_optional(&mut **tx)
    .await?;

    let (id, audit_tenant, action) = match inserted {
        Some(id) => (
            id,
            (audience == "tenant").then_some(tenant_id).flatten(),
            if alert.resolved {
                "alert.resolved"
            } else {
                "alert.firing"
            },
        ),
        None => {
            let (id, current, stored_tenant, stored_audience): (
                Uuid,
                String,
                Option<Uuid>,
                String,
            ) = sqlx::query_as(
                r#"
                    SELECT id, status, tenant_id, audience FROM alerts
                    WHERE fingerprint = $1 AND starts_at = $2
                    FOR UPDATE
                    "#,
            )
            .bind(&alert.fingerprint)
            .bind(alert.starts_at)
            .fetch_one(&mut **tx)
            .await?;
            // A resolved occurrence stays resolved: a late "firing" repeat
            // cannot reopen it (Alertmanager starts a new occurrence).
            let resolves = alert.resolved && current == "firing";
            sqlx::query(
                r#"
                UPDATE alerts SET
                    status = CASE WHEN $2 THEN 'resolved' ELSE status END,
                    resolved_at = CASE WHEN $2 THEN COALESCE($3, now()) ELSE resolved_at END,
                    ends_at = CASE WHEN status = 'firing' THEN $3 ELSE ends_at END,
                    summary = CASE WHEN status = 'firing' THEN $4 ELSE summary END,
                    description = CASE WHEN status = 'firing' THEN $5 ELSE description END,
                    notifications = notifications + 1,
                    last_received_at = now(),
                    updated_at = now()
                WHERE id = $1
                "#,
            )
            .bind(id)
            .bind(resolves)
            .bind(alert.ends_at)
            .bind(&alert.summary)
            .bind(&alert.description)
            .execute(&mut **tx)
            .await?;
            if !resolves {
                return Ok(false);
            }
            (
                id,
                (stored_audience == "tenant")
                    .then_some(stored_tenant)
                    .flatten(),
                "alert.resolved",
            )
        }
    };

    sqlx::query(
        r#"
        INSERT INTO audit_events
            (id, tenant_id, actor_id, action, resource_type, resource_id, metadata)
        VALUES ($1, $2, $3, $4, 'alert', $5, $6)
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(audit_tenant)
    .bind(ACTOR)
    .bind(action)
    .bind(id.to_string())
    .bind(json!({
        "name": alert.name,
        "severity": alert.severity,
        "summary": alert.summary,
        "startsAt": alert.starts_at,
        "endsAt": alert.ends_at,
    }))
    .execute(&mut **tx)
    .await?;
    Ok(true)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ListQuery {
    /// firing, resolved or all (default).
    status: Option<String>,
    tenant_id: Option<Uuid>,
    audience: Option<String>,
    limit: Option<i64>,
}

fn status_filter(status: Option<&str>) -> Result<Option<&'static str>, ApiError> {
    match status {
        None | Some("all") => Ok(None),
        Some("firing") => Ok(Some("firing")),
        Some("resolved") => Ok(Some("resolved")),
        Some(_) => Err(ApiError::bad_request(
            "invalid_status",
            "status must be firing, resolved or all",
        )),
    }
}

fn limit(value: Option<i64>) -> Result<i64, ApiError> {
    match value.unwrap_or(100) {
        value @ 1..=500 => Ok(value),
        _ => Err(ApiError::bad_request(
            "invalid_limit",
            "limit must be between 1 and 500",
        )),
    }
}

/// Every alert, for platform administrators.
async fn list_all(
    State(state): State<AppState>,
    actor: Actor,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_platform_admin(&actor)?;
    let status = status_filter(query.status.as_deref())?;
    let audience = match query.audience.as_deref() {
        None => None,
        Some(value @ ("platform" | "tenant")) => Some(value.to_owned()),
        Some(_) => {
            return Err(ApiError::bad_request(
                "invalid_audience",
                "audience must be platform or tenant",
            ));
        }
    };
    let alerts = sqlx::query_as::<_, Alert>(sqlx::AssertSqlSafe(format!(
        r#"
        SELECT {ALERT_COLUMNS} FROM alerts
        WHERE ($1::text IS NULL OR status = $1)
          AND ($2::uuid IS NULL OR tenant_id = $2)
          AND ($3::text IS NULL OR audience = $3)
        ORDER BY (status = 'firing') DESC, starts_at DESC, id DESC
        LIMIT $4
        "#
    )))
    .bind(status)
    .bind(query.tenant_id)
    .bind(audience)
    .bind(limit(query.limit)?)
    .fetch_all(&state.pool)
    .await?;
    let firing = alerts
        .iter()
        .filter(|alert| alert.status == "firing")
        .count();
    Ok(Json(json!({"data": alerts, "meta": {"firing": firing}})))
}

/// The tenant-facing alerts of one tenant.
async fn list_tenant(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ReadTenant).await?;
    find_tenant(&state, tenant_id).await?;
    if query.tenant_id.is_some() || query.audience.is_some() {
        return Err(ApiError::bad_request(
            "invalid_query",
            "tenantId and audience are not accepted here",
        ));
    }
    let status = status_filter(query.status.as_deref())?;
    let alerts = sqlx::query_as::<_, Alert>(sqlx::AssertSqlSafe(format!(
        r#"
        SELECT {ALERT_COLUMNS} FROM alerts
        WHERE tenant_id = $1 AND audience = 'tenant'
          AND ($2::text IS NULL OR status = $2)
        ORDER BY (status = 'firing') DESC, starts_at DESC, id DESC
        LIMIT $3
        "#
    )))
    .bind(tenant_id)
    .bind(status)
    .bind(limit(query.limit)?)
    .fetch_all(&state.pool)
    .await?;
    let firing = alerts
        .iter()
        .filter(|alert| alert.status == "firing")
        .count();
    let data: Vec<Value> = alerts.iter().map(Alert::tenant_view).collect();
    Ok(Json(json!({"data": data, "meta": {"firing": firing}})))
}

/// Delete resolved alerts past retention; returns how many.
pub async fn prune(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "DELETE FROM alerts WHERE status = 'resolved' AND resolved_at < now() - make_interval(days => $1)",
    )
    .bind(ALERT_RETENTION_DAYS as i32)
    .execute(pool)
    .await?
    .rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(labels: &[(&str, &str)]) -> IncomingAlert {
        IncomingAlert {
            status: "firing".into(),
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            annotations: BTreeMap::from([
                ("summary".into(), "  Storage\u{0007} almost full ".into()),
                ("description".into(), "x".repeat(5000)),
            ]),
            starts_at: "2026-12-27T10:00:00Z".parse().unwrap(),
            ends_at: Some("0001-01-01T00:00:00Z".parse().unwrap()),
            fingerprint: "ABCDEF0123".into(),
        }
    }

    #[test]
    fn alerts_are_normalized() {
        let tenant = Uuid::now_v7().to_string();
        let normalized = normalize(&alert(&[
            ("alertname", "StarMailTenantStorageSoftLimit"),
            ("severity", "critical"),
            ("audience", "tenant"),
            ("tenant_id", &tenant),
            ("__private", "dropped"),
            ("bad-name", "dropped"),
        ]))
        .unwrap();
        assert_eq!(normalized.fingerprint, "abcdef0123");
        assert_eq!(normalized.severity, "critical");
        assert!(normalized.tenant_facing);
        assert_eq!(normalized.tenant_id.unwrap().to_string(), tenant);
        assert_eq!(normalized.summary.as_deref(), Some("Storage almost full"));
        assert_eq!(normalized.description.unwrap().chars().count(), 4000);
        assert_eq!(normalized.ends_at, None);
        assert!(!normalized.resolved);
        assert!(normalized.labels.contains_key("alertname"));
        assert!(!normalized.labels.contains_key("__private"));
        assert!(!normalized.labels.contains_key("bad-name"));
    }

    #[test]
    fn audience_needs_a_tenant_and_severity_defaults_to_warning() {
        let normalized = normalize(&alert(&[
            ("alertname", "X"),
            ("audience", "tenant"),
            ("severity", "page-everyone"),
        ]))
        .unwrap();
        assert!(!normalized.tenant_facing);
        assert_eq!(normalized.severity, "warning");
        let normalized = normalize(&alert(&[
            ("alertname", "X"),
            ("tenant_id", &Uuid::now_v7().to_string()),
        ]))
        .unwrap();
        assert!(!normalized.tenant_facing, "platform unless audience=tenant");
    }

    #[test]
    fn invalid_alerts_are_rejected() {
        assert!(normalize(&alert(&[("severity", "critical")])).is_err());
        let mut bad = alert(&[("alertname", "X")]);
        bad.fingerprint = "not-hex".into();
        assert!(normalize(&bad).is_err());
        let mut bad = alert(&[("alertname", "X")]);
        bad.status = "pending".into();
        assert!(normalize(&bad).is_err());
    }

    #[test]
    fn alertmanager_payloads_parse() {
        let payload = r#"{
            "version": "4", "groupKey": "{}:{alertname=\"X\"}", "truncatedAlerts": 0,
            "status": "resolved", "receiver": "starmail", "groupLabels": {},
            "commonLabels": {}, "commonAnnotations": {}, "externalURL": "http://am",
            "alerts": [{
                "status": "resolved", "labels": {"alertname": "X"}, "annotations": {},
                "startsAt": "2026-12-27T10:00:00.123Z", "endsAt": "2026-12-27T10:05:00Z",
                "generatorURL": "http://prom", "fingerprint": "0a1b"
            }]
        }"#;
        let notification: Notification = serde_json::from_str(payload).unwrap();
        let normalized = normalize(&notification.alerts[0]).unwrap();
        assert!(normalized.resolved);
        assert_eq!(
            normalized.ends_at.unwrap().to_rfc3339(),
            "2026-12-27T10:05:00+00:00"
        );
    }
}
