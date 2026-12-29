//! The worker's metrics listener (`STARMAIL_METRICS_BIND`).
//!
//! * `GET /metrics`: job execution metrics of this worker.
//! * `GET /metrics/targets`: Prometheus HTTP service discovery, one target
//!   per ready cell of an active tenant, labelled `tenant` (slug) and
//!   `tenant_id`, whose path is the proxy below. The address is the one the
//!   request came to (its `Host`), which is how Prometheus reaches us.
//! * `GET /metrics/cells/{tenant_id}`: the cell's own Prometheus metrics
//!   (Stalwart OSS `/metrics/prometheus`), fetched over the tenant network
//!   with the cell's derived metrics credential. Cells are never exposed to
//!   Prometheus directly, and their credentials never leave the worker.
//!
//! Every route needs `STARMAIL_METRICS_TOKEN` as a bearer token.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;
use uuid::Uuid;

use crate::{
    crypto::SecretBox,
    metrics::{self, Family, WorkerMetrics},
    provisioner::Provisioner,
};

const CELL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CELL_BODY: usize = 16 * 1024 * 1024;

#[derive(Clone)]
pub struct MetricsServer {
    pub pool: PgPool,
    pub secrets: SecretBox,
    pub provisioner: Provisioner,
    pub token: Arc<str>,
    pub metrics: Arc<WorkerMetrics>,
    pub worker_id: Arc<str>,
    /// Only this host's cells are listed: each host's workers serve their own.
    pub cell_host: Arc<str>,
    client: reqwest::Client,
}

impl MetricsServer {
    pub fn new(
        pool: PgPool,
        secrets: SecretBox,
        provisioner: Provisioner,
        token: &str,
        metrics: Arc<WorkerMetrics>,
        worker_id: &str,
        cell_host: &str,
    ) -> reqwest::Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(CELL_TIMEOUT)
            .connect_timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            pool,
            secrets,
            provisioner,
            token: Arc::from(token),
            metrics,
            worker_id: Arc::from(worker_id),
            cell_host: Arc::from(cell_host),
            client,
        })
    }

    pub fn router(self) -> Router {
        Router::new()
            .route("/metrics", get(worker_metrics))
            .route("/metrics/targets", get(targets))
            .route("/metrics/cells/{tenant_id}", get(cell_metrics))
            .with_state(self)
    }

    pub async fn serve(self, bind: SocketAddr) -> std::io::Result<()> {
        let listener = TcpListener::bind(bind).await?;
        tracing::info!(address = %bind, "worker metrics listening");
        axum::serve(listener, self.router()).await
    }
}

async fn worker_metrics(State(server): State<MetricsServer>, headers: HeaderMap) -> Response {
    if let Err(response) = metrics::check(&headers, Some(&server.token)) {
        return response;
    }
    let mut out = String::with_capacity(8 * 1024);
    Family::gauge(
        &mut out,
        "starmail_worker_info",
        "This worker; the value is always 1.",
    )
    .sample(
        &[
            ("worker_id", &server.worker_id),
            ("version", env!("CARGO_PKG_VERSION")),
        ],
        1.0,
    );
    server.metrics.render(&mut out);
    metrics::respond(out)
}

async fn targets(State(server): State<MetricsServer>, headers: HeaderMap) -> Response {
    if let Err(response) = metrics::check(&headers, Some(&server.token)) {
        return response;
    }
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .filter(|host| valid_host(host))
    else {
        return (StatusCode::BAD_REQUEST, "a valid Host header is required").into_response();
    };
    let cells: Vec<(Uuid, String)> = match sqlx::query_as(
        r#"
        SELECT t.id, t.slug FROM tenants t
        JOIN cells c ON c.tenant_id = t.id
        WHERE t.status = 'active' AND c.status = 'ready' AND t.cell_host = $1
        ORDER BY t.slug
        "#,
    )
    .bind(&*server.cell_host)
    .fetch_all(&server.pool)
    .await
    {
        Ok(cells) => cells,
        Err(error) => {
            tracing::warn!(%error, "metrics target discovery failed");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let groups: Vec<Value> = cells
        .iter()
        .map(|(id, slug)| {
            json!({
                "targets": [host],
                "labels": {
                    "__metrics_path__": format!("/metrics/cells/{id}"),
                    "tenant": slug,
                    "tenant_id": id.to_string(),
                }
            })
        })
        .collect();
    Json(groups).into_response()
}

/// `host` or `host:port`, letters, digits, dots, dashes (no injection into
/// the target list).
fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

async fn cell_metrics(
    State(server): State<MetricsServer>,
    headers: HeaderMap,
    Path(tenant_id): Path<Uuid>,
) -> Response {
    if let Err(response) = metrics::check(&headers, Some(&server.token)) {
        return response;
    }
    match fetch_cell(&server, tenant_id).await {
        Ok(body) => {
            server.metrics.cell_scrapes.inc(&["ok"]);
            metrics::respond(body)
        }
        Err((status, outcome, message)) => {
            server.metrics.cell_scrapes.inc(&[outcome]);
            tracing::debug!(%tenant_id, outcome, message, "cell metrics unavailable");
            (status, message).into_response()
        }
    }
}

type Failure = (StatusCode, &'static str, String);

async fn fetch_cell(server: &MetricsServer, tenant_id: Uuid) -> Result<String, Failure> {
    let cell: Option<(String, String, Value)> = sqlx::query_as(
        r#"
        SELECT c.provider, c.status, c.metadata FROM cells c
        JOIN tenants t ON t.id = c.tenant_id
        WHERE c.tenant_id = $1 AND t.status = 'active' AND t.cell_host = $2
        "#,
    )
    .bind(tenant_id)
    .bind(&*server.cell_host)
    .fetch_optional(&server.pool)
    .await
    .map_err(|error| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "database",
            error.to_string(),
        )
    })?;
    let Some((provider, status, metadata)) = cell else {
        return Err((StatusCode::NOT_FOUND, "unknown", "no such cell".into()));
    };
    if status != "ready" {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "not_ready",
            format!("the cell is {status}"),
        ));
    }
    let endpoint = match (provider.as_str(), &server.provisioner) {
        ("mock", Provisioner::Mock) => {
            return Ok(format!(
                "# HELP starmail_mock_cell_up A mock cell.\n# TYPE starmail_mock_cell_up gauge\n\
                 starmail_mock_cell_up{{cell=\"{tenant_id}\"}} 1\n"
            ));
        }
        ("docker", Provisioner::Docker(docker)) => {
            if let Err(error) = docker.reach_cell(tenant_id).await {
                tracing::warn!(%tenant_id, %error, "joining the cell network failed");
            }
            docker.admin_endpoint(&metadata)
        }
        _ => None,
    };
    let Some(endpoint) = endpoint else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "unreachable",
            "the cell has no management endpoint".into(),
        ));
    };
    let url = format!("{}/metrics/prometheus", endpoint.trim_end_matches('/'));
    let scrape = |(username, password): (String, String)| {
        server
            .client
            .get(&url)
            .basic_auth(username, Some(password))
            .header(header::ACCEPT, "text/plain; version=0.0.4")
            .send()
    };
    let unreachable =
        |error: reqwest::Error| (StatusCode::BAD_GATEWAY, "unreachable", error.to_string());
    let mut response = scrape(server.secrets.cell_metrics_credential(tenant_id))
        .await
        .map_err(unreachable)?;
    // During a root rotation a cell keeps the previous credential until
    // the worker reconfigures it.
    if response.status() == reqwest::StatusCode::UNAUTHORIZED
        && let Some(previous) = server.secrets.previous_cell_metrics_credential(tenant_id)
    {
        response = scrape(previous).await.map_err(unreachable)?;
    }
    if !response.status().is_success() {
        return Err((
            StatusCode::BAD_GATEWAY,
            "rejected",
            format!("the cell answered {}", response.status()),
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, "unreachable", error.to_string()))?
    {
        if body.len() + chunk.len() > MAX_CELL_BODY {
            return Err((
                StatusCode::BAD_GATEWAY,
                "too_large",
                "the cell's metrics are too large".into(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "invalid",
            "the cell's metrics are not UTF-8".into(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::valid_host;

    #[test]
    fn only_plain_hosts_are_advertised() {
        assert!(valid_host("control-plane-worker:9187"));
        assert!(valid_host("10.0.0.5:9187"));
        assert!(valid_host("[::1]:9187"));
        assert!(!valid_host(""));
        assert!(!valid_host("evil\"host"));
        assert!(!valid_host("host/path"));
        assert!(!valid_host("a b"));
    }
}
