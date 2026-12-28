//! Per-domain login discovery: which cell a mail address signs in at.
//!
//! Public by design, like an MX record: a sign-in page asks it for the
//! address the user typed before anyone is authenticated. It answers only
//! for domains that are verified and set up in the cell (`active`), of
//! active tenants whose cell is ready, and gives the
//! same 404 for everything else, so it does not tell an unknown domain from
//! a suspended tenant or a pending domain.
//!
//! When the tenant signs in through its own OpenID provider (and the cell
//! runs that configuration), the answer names the provider and the client
//! the mail apps use there (`sso`); otherwise `sso` is null.

use axum::{
    Json, Router,
    extract::{Query, State},
    http::{HeaderValue, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::AppState;
use crate::{error::ApiError, validation};

pub fn routes() -> Router<AppState> {
    Router::new().route("/login-discovery", get(discover))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiscoveryQuery {
    domain: Option<String>,
    /// A whole address; only its domain is used.
    email: Option<String>,
}

/// Answers may be cached briefly: a suspended tenant or a removed domain
/// stops being discovered within a minute.
const CACHE: &str = "public, max-age=60";

async fn discover(
    State(state): State<AppState>,
    Query(query): Query<DiscoveryQuery>,
) -> Result<Response, ApiError> {
    let raw = match (&query.domain, &query.email) {
        (Some(domain), None) => domain.as_str(),
        (None, Some(email)) if email.len() <= 320 => email
            .rsplit_once('@')
            .map(|(_, domain)| domain)
            .ok_or_else(|| ApiError::bad_request("invalid_email", "email must contain @"))?,
        _ => {
            return Err(ApiError::bad_request(
                "invalid_query",
                "give either domain or email",
            ));
        }
    };
    let domain = validation::domain(raw)?;

    let found: Option<(Uuid, String, String, Value, Value, Value, bool)> = sqlx::query_as(
        "SELECT t.id, t.slug, t.display_name, t.branding, c.metadata, t.sso,
                t.sso_applied_generation >= t.sso_generation
         FROM domains d
         JOIN tenants t ON t.id = d.tenant_id
         JOIN cells c ON c.tenant_id = t.id
         WHERE d.name = $1 AND d.status = 'active'
           AND t.status = 'active' AND c.status = 'ready'",
    )
    .bind(&domain)
    .fetch_optional(&state.pool)
    .await?;

    let answer = found.and_then(
        |(tenant_id, slug, display_name, branding, metadata, sso, applied)| {
            let server_url = state.cell_public_url.resolve(&slug, tenant_id, &metadata)?;
            let sso = super::sso::stored_config(&sso);
            let sso = match (applied && sso.enabled, sso.issuer_url, sso.client_id) {
                (true, Some(issuer), Some(client_id)) => {
                    json!({"issuer": issuer, "clientId": client_id})
                }
                _ => Value::Null,
            };
            Some(json!({
                "data": {
                    "domain": domain,
                    "serverUrl": server_url,
                    "sessionUrl": format!("{server_url}/.well-known/jmap"),
                    "tenant": {"displayName": display_name},
                    "branding": branding,
                    "sso": sso,
                }
            }))
        },
    );

    let mut response = match answer {
        Some(body) => Json(body).into_response(),
        None => ApiError::not_found("domain").into_response(),
    };
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static(CACHE));
    Ok(response)
}
