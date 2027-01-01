mod access;
mod alerts;
mod audit;
mod audit_export;
mod backups;
pub(crate) mod break_glass;
mod cell_hosts;
mod cell_upgrades;
mod data_keys;
mod domains;
mod health;
mod jobs;
mod legal_holds;
mod login_discovery;
mod mail_policy;
mod mail_routes;
mod mailbox_bulk;
mod mailboxes;
mod me;
mod metrics;
mod migrations;
mod platform_keys;
mod privacy;
mod scim;
mod scim_tokens;
mod secret_notices;
mod security_contacts;
mod source;
mod sso;
mod tenants;
mod webhooks;

pub use alerts::{ALERT_RETENTION_DAYS, prune as prune_alerts};
pub use legal_holds::has_active_hold;
pub use migrations::SOURCE_PASSWORD_PURPOSE as MIGRATION_PASSWORD_PURPOSE;
pub use platform_keys::{queue_root_reminders, retire_overdue_root};

use std::sync::Arc;

use axum::{
    Router,
    http::{HeaderMap, HeaderName, Request, header::IF_MATCH},
    routing::get,
};
use sqlx::PgPool;
use tower_http::{
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};

use uuid::Uuid;

use crate::{crypto::SecretBox, error::ApiError};

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub auth: crate::auth::Authenticator,
    pub secrets: SecretBox,
    /// Development only: webhook endpoints may be http:// or private.
    pub webhooks_allow_private: bool,
    /// Where mail clients reach a tenant's cell (login discovery).
    pub cell_public_url: Arc<crate::config::CellPublicUrl>,
    /// `STARMAIL_PUBLIC_API_URL`, for absolute links.
    pub public_api_url: Option<Arc<str>>,
    /// Development only: tenant SSO issuers may be http://.
    pub sso_allow_http: bool,
    /// `STARMAIL_METRICS_TOKEN`; `/metrics` answers 404 without it.
    pub metrics_token: Option<Arc<str>>,
    /// `STARMAIL_ALERTMANAGER_TOKEN`; the alert receiver answers 404 without it.
    pub alertmanager_token: Option<Arc<str>>,
    pub http_metrics: Arc<crate::metrics::HttpMetrics>,
    /// Development only: migration sources may be private, unencrypted or
    /// present certificates that do not verify.
    pub migrations_allow_insecure: bool,
    /// The worker ships the audit log to an archive bucket: report its lag.
    pub audit_archive: bool,
    /// The public mail host and suggested records (`STARMAIL_MAIL_*`).
    pub mail: Arc<crate::config::MailConfig>,
    /// `STARMAIL_EDGE_TOKEN`; the mail route endpoint answers 404 without it.
    pub edge_token: Option<Arc<str>>,
    /// Checks a domain's DNS records (`AcceptAll` in development: skipped).
    pub dns: crate::dns::DomainVerifier,
    /// Request rate limits; none until `with_rate_limits`.
    pub rate_limiter: Option<Arc<crate::rate_limit::RateLimiter>>,
    /// The images a cell upgrade may target, the default first (none until
    /// `with_cell_images`).
    pub cell_images: Arc<[String]>,
    /// Cell data volumes are encrypted (`STARMAIL_CELL_ENCRYPTION=luks`):
    /// report the cells that are not yet.
    pub cell_encryption: bool,
    /// `STARMAIL_SOURCE_URL`: the AGPL source offer shown on `/source`.
    pub source_url: Option<Arc<str>>,
    /// Who answers for personal data (`GET /privacy`).
    pub privacy: Arc<crate::privacy::Notice>,
    /// How long records holding personal data are kept.
    pub retention: crate::privacy::Retention,
}

impl AppState {
    /// Loads `tenant_id`'s data key before a tenant value is sealed, so it
    /// is sealed under that key (and opens on the tenant's host). Call it
    /// before taking the tenant's row lock: creating the key references it.
    pub async fn load_tenant_key(&self, tenant_id: Uuid) -> Result<(), ApiError> {
        crate::keys::ensure_tenant_key(&self.pool, &self.secrets, tenant_id)
            .await
            .map(|_| ())
            .map_err(ApiError::internal)
    }

    pub fn new(pool: PgPool, dev_admin_token: String, secrets: SecretBox) -> Self {
        Self {
            pool,
            auth: crate::auth::Authenticator::Dev {
                admin_token: Arc::from(dev_admin_token),
                actor_tokens: Arc::from(Vec::new()),
            },
            secrets,
            webhooks_allow_private: false,
            cell_public_url: Arc::new(crate::config::CellPublicUrl::Disabled),
            public_api_url: None,
            sso_allow_http: false,
            metrics_token: None,
            alertmanager_token: None,
            http_metrics: Arc::default(),
            migrations_allow_insecure: false,
            audit_archive: false,
            mail: Arc::default(),
            edge_token: None,
            dns: crate::dns::DomainVerifier::AcceptAll,
            rate_limiter: None,
            cell_images: Arc::from(Vec::new()),
            cell_encryption: false,
            source_url: None,
            privacy: Arc::default(),
            retention: crate::privacy::Retention::default(),
        }
    }

    pub fn with_auth(pool: PgPool, auth: crate::auth::Authenticator, secrets: SecretBox) -> Self {
        Self {
            pool,
            auth,
            secrets,
            webhooks_allow_private: false,
            cell_public_url: Arc::new(crate::config::CellPublicUrl::Disabled),
            public_api_url: None,
            sso_allow_http: false,
            metrics_token: None,
            alertmanager_token: None,
            http_metrics: Arc::default(),
            migrations_allow_insecure: false,
            audit_archive: false,
            mail: Arc::default(),
            edge_token: None,
            dns: crate::dns::DomainVerifier::AcceptAll,
            rate_limiter: None,
            cell_images: Arc::from(Vec::new()),
            cell_encryption: false,
            source_url: None,
            privacy: Arc::default(),
            retention: crate::privacy::Retention::default(),
        }
    }

    pub fn with_mail(
        mut self,
        mail: crate::config::MailConfig,
        edge_token: Option<String>,
        dns: crate::dns::DomainVerifier,
    ) -> Self {
        self.mail = Arc::new(mail);
        self.edge_token = edge_token.map(Arc::from);
        self.dns = dns;
        self
    }

    /// Limits request rates (`None`: unlimited, as in tests).
    pub fn with_source_url(mut self, url: Option<String>) -> Self {
        self.source_url = url.map(Arc::from);
        self
    }

    /// The public privacy contact, and the retention it reports.
    pub fn with_privacy(
        mut self,
        notice: crate::privacy::Notice,
        retention: crate::privacy::Retention,
    ) -> Self {
        self.privacy = Arc::new(notice);
        self.retention = retention;
        self
    }

    pub fn with_rate_limits(mut self, config: Option<crate::rate_limit::RateLimitConfig>) -> Self {
        // Call after the machine tokens are set: they are never limited by
        // another client's failed authentications.
        let machine: Vec<&str> = [
            &self.metrics_token,
            &self.alertmanager_token,
            &self.edge_token,
        ]
        .into_iter()
        .flatten()
        .map(|token| token.as_ref())
        .collect();
        self.rate_limiter = config.map(|config| {
            let shared = config.shared;
            let limiter =
                crate::rate_limit::RateLimiter::new(config, self.http_metrics.clone(), &machine);
            Arc::new(if shared {
                limiter.shared(self.pool.clone())
            } else {
                limiter
            })
        });
        self
    }

    pub fn with_metrics_token(mut self, token: Option<String>) -> Self {
        self.metrics_token = token.map(Arc::from);
        self
    }

    pub fn with_alertmanager_token(mut self, token: Option<String>) -> Self {
        self.alertmanager_token = token.map(Arc::from);
        self
    }

    pub fn with_cell_encryption(mut self, enabled: bool) -> Self {
        self.cell_encryption = enabled;
        self
    }

    /// The images cell upgrades may target (`Config::cell_images`).
    pub fn with_cell_images(mut self, images: Vec<String>) -> Self {
        self.cell_images = Arc::from(images);
        self
    }

    pub fn with_audit_archive(mut self, enabled: bool) -> Self {
        self.audit_archive = enabled;
        self
    }

    pub fn with_insecure_migrations(mut self, allow: bool) -> Self {
        self.migrations_allow_insecure = allow;
        self
    }

    pub fn with_private_webhooks(mut self, allow: bool) -> Self {
        self.webhooks_allow_private = allow;
        self
    }

    pub fn with_http_sso_issuers(mut self, allow: bool) -> Self {
        self.sso_allow_http = allow;
        self
    }

    pub fn with_public_api_url(mut self, url: Option<String>) -> Self {
        self.public_api_url = url.map(Arc::from);
        self
    }

    pub fn with_cell_public_url(mut self, url: crate::config::CellPublicUrl) -> Self {
        self.cell_public_url = Arc::new(url);
        self
    }
}

/// Reads the version a client expects from `If-Match: "<version>"`.
/// Mutations of existing resources require it (optimistic concurrency).
pub(crate) fn expected_version(headers: &HeaderMap) -> Result<i64, ApiError> {
    let raw = headers
        .get(IF_MATCH)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .ok_or_else(ApiError::precondition_required)?;
    raw.trim_matches('"').parse::<i64>().map_err(|_| {
        ApiError::bad_request(
            "invalid_if_match",
            "If-Match must contain the quoted resource version, for example \"3\"",
        )
    })
}

pub(crate) fn check_version(expected: i64, current: i64) -> Result<(), ApiError> {
    if expected == current {
        Ok(())
    } else {
        Err(ApiError::precondition_failed(current))
    }
}

pub fn router(state: AppState) -> Router {
    let request_id = HeaderName::from_static("x-request-id");
    let http_metrics = state.http_metrics.clone();

    let app = Router::new()
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready))
        .route("/openapi.yaml", get(openapi))
        .route("/source", get(source::offer))
        .route("/privacy", get(privacy::notice))
        .route("/metrics", get(metrics::scrape))
        .route("/internal/v1/mail-routes", get(mail_routes::list))
        .nest("/v1/tenants", tenants::routes())
        .nest("/v1", domains::routes())
        .nest("/v1", mailboxes::routes())
        .nest("/v1", mailbox_bulk::routes())
        .nest("/v1", migrations::routes())
        .nest("/v1/jobs", jobs::routes())
        .nest("/v1/me", me::routes())
        .nest("/v1", break_glass::routes())
        .nest("/v1", webhooks::routes())
        .nest("/v1", audit_export::routes())
        .nest("/v1", mail_policy::routes())
        .nest("/v1", login_discovery::routes())
        .nest("/v1", scim_tokens::routes())
        .nest("/v1", secret_notices::routes())
        .nest("/v1", security_contacts::routes())
        .nest("/v1", privacy::routes())
        .nest("/v1", sso::routes())
        .nest("/v1", backups::routes())
        .nest("/v1", legal_holds::routes())
        .nest("/v1", alerts::routes())
        .nest("/v1", platform_keys::routes())
        .nest("/v1", cell_upgrades::routes())
        .nest("/v1", cell_hosts::routes())
        .nest("/v1", data_keys::routes())
        .nest("/scim/v2/tenants/{tenant_id}", scim::routes())
        .nest("/v1/audit-events", audit::routes())
        .nest("/v1/role-bindings", access::routes())
        .with_state(state.clone());
    // Inside the metrics layer, so refused requests are counted by route.
    let app = match state.rate_limiter.clone() {
        Some(limiter) => app.layer(axum::middleware::from_fn_with_state(
            limiter,
            crate::rate_limit::limit,
        )),
        None => app,
    };
    app.layer(axum::middleware::from_fn_with_state(
        http_metrics,
        crate::metrics::track_http,
    ))
    .layer(PropagateRequestIdLayer::new(request_id.clone()))
    .layer(SetRequestIdLayer::new(request_id, MakeRequestUuid))
    .layer(
        TraceLayer::new_for_http().make_span_with(|request: &Request<_>| {
            tracing::info_span!(
                "http_request",
                method = %request.method(),
                uri = %request.uri(),
                request_id = tracing::field::Empty,
            )
        }),
    )
}

async fn openapi() -> (
    [(axum::http::header::HeaderName, &'static str); 1],
    &'static str,
) {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "application/yaml; charset=utf-8",
        )],
        include_str!("../../openapi.yaml"),
    )
}
