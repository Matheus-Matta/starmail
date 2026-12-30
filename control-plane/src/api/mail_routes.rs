//! `GET /internal/v1/mail-routes`: the table the mail edge routes inbound
//! SMTP by. Read with `STARMAIL_EDGE_TOKEN`; 404 without one configured.
//! The edge sees domain names, cell addresses and the SHA-256 of each
//! cell's certificate, which it pins.
//!
//! With cells on several hosts, each host's edge asks for its own table
//! (`?host=<id>`): a cell on another host is reached through that host's
//! edge relay, whose address and certificate SHA-256 the route names
//! (`via`). A cell on a host with no relay registered is deferred. The
//! table also lists the other hosts' relays (`relayPeers`): the asking
//! edge's relay accepts connections only from those certificates.

use axum::{
    Json,
    extract::{Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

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
    /// The relay of the host the cell runs on, when that is not the
    /// asking edge's host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<Relay>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Relay {
    pub host: String,
    pub address: String,
    pub fingerprint: String,
}

#[derive(Debug, Deserialize)]
pub struct RoutesQuery {
    /// The cell host the asking edge runs on.
    host: Option<String>,
}

/// Domain, tenant status, cell status, cell address, certificate
/// fingerprint, the cell's host, and that host's relay address and
/// certificate fingerprint.
type RouteRow = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<RoutesQuery>,
) -> Response {
    if let Err(response) = metrics::check(&headers, state.edge_token.as_deref()) {
        return response;
    }
    if query
        .host
        .as_deref()
        .is_some_and(|host| !crate::placement::valid_id(host))
    {
        return crate::error::ApiError::bad_request("invalid_host", "host is not a cell host id")
            .into_response();
    }
    // Only active (verified and provisioned) domains of tenants that still
    // exist; the domains of a deleting tenant are no longer accepted.
    let rows: Result<Vec<RouteRow>, sqlx::Error> = sqlx::query_as(
        r#"
            SELECT d.name, t.status, c.status, COALESCE(c.metadata->>'containerName', c.hostname),
                   c.metadata->>'tlsFingerprint', t.cell_host, h.relay_address, h.relay_fingerprint
            FROM domains d
            JOIN tenants t ON t.id = d.tenant_id
            LEFT JOIN cells c ON c.tenant_id = d.tenant_id
            LEFT JOIN cell_hosts h ON h.id = t.cell_host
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
        .map(|row| {
            let (
                domain,
                tenant_status,
                cell_status,
                host,
                fingerprint,
                cell_host,
                relay,
                relay_pin,
            ) = row;
            let mut upstream = match (tenant_status.as_str(), cell_status.as_deref(), host) {
                ("active", Some("ready"), Some(host)) => Some(format!("{host}:{CELL_SMTP_PORT}")),
                _ => None,
            };
            // Another host's cell: through its relay, or deferred without one.
            let via = match (&query.host, cell_host) {
                (Some(asking), Some(cell_host)) if *asking != cell_host && upstream.is_some() => {
                    match (relay, relay_pin) {
                        (Some(address), Some(fingerprint)) => Some(Relay {
                            host: cell_host,
                            address,
                            fingerprint,
                        }),
                        _ => {
                            upstream = None;
                            None
                        }
                    }
                }
                _ => None,
            };
            MailRoute {
                via,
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
    let mut body = serde_json::json!({"data": routes});
    if let Some(asking) = &query.host {
        let peers: Result<Vec<(String, String)>, sqlx::Error> = sqlx::query_as(
            "SELECT id, relay_fingerprint FROM cell_hosts
             WHERE relay_fingerprint IS NOT NULL AND id <> $1 ORDER BY id",
        )
        .bind(asking)
        .fetch_all(&state.pool)
        .await;
        match peers {
            Ok(peers) => {
                body["relayPeers"] = peers
                    .into_iter()
                    .map(|(host, fingerprint)| serde_json::json!({"host": host, "fingerprint": fingerprint}))
                    .collect();
            }
            Err(error) => return crate::error::ApiError::from(error).into_response(),
        }
    }
    Json(body).into_response()
}
