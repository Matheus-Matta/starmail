//! `GET /internal/v1/mail-routes`: the table the mail edge routes inbound
//! SMTP by. Read with `STARMAIL_EDGE_TOKEN`; 404 without one configured.
//! The edge sees domain names, cell addresses and the SHA-256 of each
//! cell's certificate, which it pins.

use axum::{
    Json,
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use serde::Serialize;

use crate::metrics;

use super::AppState;

/// The SMTP port of a cell, on its tenant network.
pub const CELL_SMTP_PORT: u16 = 25;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MailRoute {
    pub domain: String,
    /// `deliver`: hand the message to `upstream`. `defer`: the tenant is
    /// suspended or its cell is not ready; senders retry later.
    pub action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// The SHA-256 of the cell's certificate (hex): the only certificate the
    /// edge accepts when it opens TLS to the cell for a mail client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_fingerprint: Option<String>,
}

/// Domain, tenant status, cell status, cell host, certificate fingerprint.
type RouteRow = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);

pub async fn list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = metrics::check(&headers, state.edge_token.as_deref()) {
        return response;
    }
    // Only active (verified and provisioned) domains of tenants that still
    // exist; the domains of a deleting tenant are no longer accepted.
    let rows: Result<Vec<RouteRow>, sqlx::Error> = sqlx::query_as(
        r#"
            SELECT d.name, t.status, c.status, COALESCE(c.metadata->>'containerName', c.hostname),
                   c.metadata->>'tlsFingerprint'
            FROM domains d
            JOIN tenants t ON t.id = d.tenant_id
            LEFT JOIN cells c ON c.tenant_id = d.tenant_id
            WHERE d.status = 'active' AND t.status IN ('active', 'suspended')
            ORDER BY d.name
            "#,
    )
    .fetch_all(&state.pool)
    .await;
    let rows = match rows {
        Ok(rows) => rows,
        Err(error) => return crate::error::ApiError::from(error).into_response(),
    };
    let routes: Vec<MailRoute> = rows
        .into_iter()
        .map(|(domain, tenant_status, cell_status, host, fingerprint)| {
            let upstream = match (tenant_status.as_str(), cell_status.as_deref(), host) {
                ("active", Some("ready"), Some(host)) => Some(format!("{host}:{CELL_SMTP_PORT}")),
                _ => None,
            };
            MailRoute {
                domain,
                action: if upstream.is_some() {
                    "deliver"
                } else {
                    "defer"
                },
                tls_fingerprint: fingerprint
                    .filter(|value| crate::cell_tls::valid_fingerprint(value))
                    .filter(|_| upstream.is_some()),
                upstream,
            }
        })
        .collect();
    Json(serde_json::json!({"data": routes})).into_response()
}
