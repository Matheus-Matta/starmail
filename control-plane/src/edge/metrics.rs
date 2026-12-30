//! The mail edge's own metrics: what tenants' senders and mail clients see.
//! They are the service level indicators for mail availability (`SLO.md`).
//!
//! Served at `/metrics` on `STARMAIL_EDGE_METRICS_BIND` behind the metrics
//! bearer token. Bind it to the edge's Compose-network address by name
//! (`mail-edge:9188`): the edge also joins every tenant network, and cells
//! must not reach the endpoint.

use std::{
    net::SocketAddr,
    sync::{LazyLock, Mutex},
    time::Instant,
};

use axum::{
    Router,
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::get,
};

use crate::metrics::{self, CounterVec, Family};

/// Recipient outcomes at `RCPT TO`.
pub const RECIPIENT_OUTCOMES: &[&str] = &[
    // The cell accepted the recipient.
    "accepted",
    // The cell refused it (unknown user, policy): the cell's decision.
    "refused",
    // The domain is not a tenant's.
    "unknown_domain",
    // The tenant is suspended or its cell is not ready (`defer` route).
    "deferred",
    // The edge has no route table yet.
    "no_routes",
    // The cell could not be reached or dropped the connection.
    "cell_unavailable",
];

/// Message outcomes at the end of `DATA`.
pub const MESSAGE_OUTCOMES: &[&str] = &[
    // The cell took the message (2xx).
    "delivered",
    // The cell answered with a refusal, or the message was too big.
    "refused",
    // The cell connection was lost or did not answer.
    "failed",
];

/// Client login results.
pub const LOGIN_RESULTS: &[&str] = &[
    "accepted",
    // Wrong credentials, as the cell says.
    "refused",
    "unknown_domain",
    // The tenant is suspended or its cell is not ready.
    "suspended",
    // No route table, cell unreachable or failing.
    "unavailable",
    // The cell's certificate is not pinned yet.
    "unpinned",
    // The cell presented another certificate than its pin.
    "pin_mismatch",
];

pub struct EdgeMetrics {
    pub recipients: CounterVec,
    pub messages: CounterVec,
    pub logins: CounterVec,
    pub route_refreshes: CounterVec,
    /// Connections this edge opened through another host's relay.
    pub relayed: CounterVec,
    /// Connections other hosts' edges opened on this edge's relay.
    pub relay_accepted: CounterVec,
    pub relay_proxy_refused: CounterVec,
    /// Relay connections accepted, by the host whose certificate opened them.
    pub relay_peers: CounterVec,
    routes: Mutex<Option<(Instant, usize)>>,
}

pub static METRICS: LazyLock<EdgeMetrics> = LazyLock::new(EdgeMetrics::new);

impl EdgeMetrics {
    fn new() -> Self {
        let metrics = Self {
            recipients: CounterVec::new(
                "starmail_edge_recipients_total",
                "Inbound recipients by outcome at RCPT TO.",
                &["outcome"],
            ),
            messages: CounterVec::new(
                "starmail_edge_messages_total",
                "Inbound messages by outcome at the end of DATA.",
                &["outcome"],
            ),
            logins: CounterVec::new(
                "starmail_edge_client_logins_total",
                "Mail client logins by protocol and result.",
                &["protocol", "result"],
            ),
            route_refreshes: CounterVec::new(
                "starmail_edge_route_refreshes_total",
                "Route table fetches from the control plane, by outcome.",
                &["outcome"],
            ),
            relayed: CounterVec::new(
                "starmail_edge_relayed_total",
                "Connections to cells on other hosts through their relay, by host and outcome.",
                &["host", "outcome"],
            ),
            relay_accepted: CounterVec::new(
                "starmail_edge_relay_connections_total",
                "Relay connections from other hosts' edges, by outcome.",
                &["outcome"],
            ),
            relay_proxy_refused: CounterVec::new(
                "starmail_edge_relay_proxy_refused_total",
                "Relay connections from another host's edge closed for their PROXY header, by that host and reason.",
                &["host", "reason"],
            ),
            relay_peers: CounterVec::new(
                "starmail_edge_relay_peer_connections_total",
                "Relay connections from other hosts' edges that presented a registered certificate, by that host.",
                &["host"],
            ),
            routes: Mutex::new(None),
        };
        // Every series exists from the start, so rates are defined.
        for outcome in RECIPIENT_OUTCOMES {
            metrics.recipients.add(&[outcome], 0);
        }
        for outcome in MESSAGE_OUTCOMES {
            metrics.messages.add(&[outcome], 0);
        }
        for outcome in ["ok", "error"] {
            metrics.route_refreshes.add(&[outcome], 0);
        }
        metrics
    }

    /// Declare the login series of a protocol the edge serves.
    pub fn serve_protocol(&self, protocol: &str) {
        for result in LOGIN_RESULTS {
            self.logins.add(&[protocol, result], 0);
        }
    }

    pub fn routes_loaded(&self, domains: usize) {
        *self.routes.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), domains));
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(4096);
        self.recipients.render(&mut out);
        self.messages.render(&mut out);
        self.logins.render(&mut out);
        self.route_refreshes.render(&mut out);
        self.relayed.render(&mut out);
        self.relay_accepted.render(&mut out);
        self.relay_proxy_refused.render(&mut out);
        self.relay_peers.render(&mut out);
        let routes = *self.routes.lock().unwrap_or_else(|e| e.into_inner());
        Family::gauge(
            &mut out,
            "starmail_edge_routes_loaded",
            "1 once the edge holds a route table.",
        )
        .sample(&[], f64::from(u8::from(routes.is_some())));
        if let Some((at, domains)) = routes {
            Family::gauge(
                &mut out,
                "starmail_edge_routes_age_seconds",
                "Time since the route table was last fetched.",
            )
            .sample(&[], at.elapsed().as_secs_f64());
            Family::gauge(
                &mut out,
                "starmail_edge_routes_domains",
                "Domains in the route table.",
            )
            .sample(&[], domains as f64);
        }
        out
    }
}

async fn scrape(State(token): State<std::sync::Arc<str>>, headers: HeaderMap) -> Response {
    if let Err(refused) = metrics::check(&headers, Some(&token)) {
        return refused;
    }
    metrics::respond(METRICS.render()).into_response()
}

pub fn router(token: &str) -> Router {
    Router::new()
        .route("/metrics", get(scrape))
        .with_state(std::sync::Arc::from(token))
}

/// Serve the metrics until the listener fails.
pub async fn serve(bind: SocketAddr, token: String) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "mail edge: metrics listening");
    axum::serve(listener, router(&token)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use tower::ServiceExt;

    #[tokio::test]
    async fn metrics_need_the_token_and_start_at_zero() {
        let metrics = EdgeMetrics::new();
        metrics.serve_protocol("imap");
        let text = metrics.render();
        assert!(text.contains("starmail_edge_recipients_total{outcome=\"cell_unavailable\"} 0\n"));
        assert!(text.contains("starmail_edge_messages_total{outcome=\"failed\"} 0\n"));
        assert!(text.contains(
            "starmail_edge_client_logins_total{protocol=\"imap\",result=\"pin_mismatch\"} 0\n"
        ));
        assert!(text.contains("starmail_edge_routes_loaded 0\n"));
        assert!(!text.contains("starmail_edge_routes_age_seconds"));
        metrics.routes_loaded(3);
        metrics.logins.inc(&["imap", "accepted"]);
        let text = metrics.render();
        assert!(text.contains("starmail_edge_routes_loaded 1\n"));
        assert!(text.contains("starmail_edge_routes_domains 3\n"));
        assert!(text.contains(
            "starmail_edge_client_logins_total{protocol=\"imap\",result=\"accepted\"} 1\n"
        ));

        let app = router("edge-metrics-token-0000000000000000");
        let status = |token: Option<&str>| {
            let app = app.clone();
            let mut request = axum::http::Request::get("/metrics");
            if let Some(token) = token {
                request = request.header("authorization", format!("Bearer {token}"));
            }
            async move {
                let response = app
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let status = response.status();
                let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
                (status, String::from_utf8_lossy(&body).into_owned())
            }
        };
        assert_eq!(status(None).await.0, 401);
        assert_eq!(status(Some("wrong")).await.0, 401);
        let (code, body) = status(Some("edge-metrics-token-0000000000000000")).await;
        assert_eq!(code, 200);
        assert!(body.contains("starmail_edge_route_refreshes_total"));
    }
}
