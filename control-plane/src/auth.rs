use std::{sync::Arc, time::Duration};

use axum::{
    extract::FromRequestParts,
    http::{header::AUTHORIZATION, request::Parts},
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;
use url::Url;

use crate::{api::AppState, config::AuthConfig, error::ApiError};

#[derive(Debug, Clone)]
pub struct Actor {
    pub id: String,
    pub platform_admin: bool,
    /// Platform support staff hold no standing tenant access; they may open
    /// time-bound break-glass access to a tenant (see `api::break_glass`).
    pub platform_support: bool,
}

#[derive(Clone)]
pub enum Authenticator {
    /// Development-only static bearer tokens. `admin_token` maps to a
    /// platform administrator; each `(token, actor_id)` in `actor_tokens`
    /// maps to an actor whose permissions come from role bindings, exactly
    /// as an OIDC subject would.
    Dev {
        admin_token: Arc<str>,
        actor_tokens: Arc<[(String, String)]>,
    },
    Oidc(Arc<OidcVerifier>),
}

impl Authenticator {
    pub async fn from_config(config: &AuthConfig) -> Result<Self, AuthInitError> {
        match config {
            AuthConfig::Dev {
                admin_token,
                actor_tokens,
            } => Ok(Self::Dev {
                admin_token: Arc::from(admin_token.clone()),
                actor_tokens: Arc::from(actor_tokens.clone()),
            }),
            AuthConfig::Oidc {
                issuer,
                audience,
                allow_http,
            } => Ok(Self::Oidc(Arc::new(
                OidcVerifier::discover(issuer, audience, *allow_http).await?,
            ))),
        }
    }

    async fn authenticate(&self, token: &str, state: &AppState) -> Result<Actor, ApiError> {
        match self {
            Self::Dev {
                admin_token,
                actor_tokens,
            } => {
                if constant_time_eq(token, admin_token) {
                    return Ok(Actor {
                        id: "dev-platform-admin".to_owned(),
                        platform_admin: true,
                        platform_support: false,
                    });
                }
                // Compare against every configured token so timing does not
                // reveal which entry (if any) matched.
                let mut matched: Option<&str> = None;
                for (candidate, actor_id) in actor_tokens.iter() {
                    if constant_time_eq(token, candidate) {
                        matched = Some(actor_id);
                    }
                }
                let subject = matched
                    .ok_or_else(|| ApiError::unauthorized("the bearer token is invalid"))?
                    .to_owned();
                actor_from_bindings(subject, state).await
            }
            Self::Oidc(verifier) => {
                let subject = verifier.verify(token).await?;
                actor_from_bindings(subject, state).await
            }
        }
    }
}

fn constant_time_eq(supplied: &str, expected: &str) -> bool {
    supplied.len() == expected.len() && bool::from(supplied.as_bytes().ct_eq(expected.as_bytes()))
}

async fn actor_from_bindings(subject: String, state: &AppState) -> Result<Actor, ApiError> {
    let (platform_admin, platform_support) = sqlx::query_as::<_, (bool, bool)>(
        r#"
        SELECT
            COALESCE(bool_or(role = 'platform_admin'), false),
            COALESCE(bool_or(role = 'platform_support'), false)
        FROM effective_role_bindings
        WHERE actor_id = $1 AND tenant_id IS NULL
        "#,
    )
    .bind(&subject)
    .fetch_one(&state.pool)
    .await?;
    Ok(Actor {
        id: subject,
        platform_admin,
        platform_support,
    })
}

impl FromRequestParts<AppState> for Actor {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let supplied = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .ok_or_else(|| ApiError::unauthorized("a bearer token is required"))?;
        let actor = state.auth.authenticate(supplied, state).await?;
        // Tells the rate limiter this token is genuine.
        if let Some(flag) = parts.extensions.get::<crate::rate_limit::Authenticated>() {
            flag.mark();
        }
        Ok(actor)
    }
}

pub struct OidcVerifier {
    issuer: String,
    audience: String,
    jwks_uri: Url,
    client: reqwest::Client,
    keys: RwLock<JwkSet>,
}

#[derive(Deserialize)]
struct DiscoveryDocument {
    issuer: String,
    jwks_uri: Url,
}

#[derive(Debug, Deserialize)]
struct Claims {
    sub: String,
    exp: u64,
    iss: String,
    #[serde(default)]
    aud: serde_json::Value,
}

impl OidcVerifier {
    async fn discover(
        issuer: &str,
        audience: &str,
        allow_http: bool,
    ) -> Result<Self, AuthInitError> {
        let issuer_url = Url::parse(issuer).map_err(AuthInitError::InvalidIssuer)?;
        if issuer_url.scheme() != "https" && !allow_http {
            return Err(AuthInitError::HttpsRequired);
        }
        if !matches!(issuer_url.scheme(), "http" | "https") {
            return Err(AuthInitError::UnsupportedScheme);
        }

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(AuthInitError::HttpClient)?;
        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        let document: DiscoveryDocument = fetch_json(&client, &discovery_url).await?;
        if document.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
            return Err(AuthInitError::IssuerMismatch);
        }
        if document.jwks_uri.scheme() != "https" && !allow_http {
            return Err(AuthInitError::HttpsRequired);
        }
        let keys = fetch_json(&client, document.jwks_uri.as_str()).await?;
        Ok(Self {
            issuer: document.issuer,
            audience: audience.to_owned(),
            jwks_uri: document.jwks_uri,
            client,
            keys: RwLock::new(keys),
        })
    }

    async fn verify(&self, token: &str) -> Result<String, ApiError> {
        let header = decode_header(token)
            .map_err(|_| ApiError::unauthorized("the bearer token is not a valid JWT"))?;
        if !allowed_algorithm(header.alg) {
            return Err(ApiError::unauthorized(
                "the JWT signing algorithm is not allowed",
            ));
        }
        let kid = header
            .kid
            .as_deref()
            .ok_or_else(|| ApiError::unauthorized("the JWT does not contain a key id"))?;

        let mut jwk = self.keys.read().await.find(kid).cloned();
        if jwk.is_none() {
            let fresh: JwkSet = fetch_json(&self.client, self.jwks_uri.as_str())
                .await
                .map_err(|error| ApiError::internal(format!("JWKS refresh failed: {error}")))?;
            jwk = fresh.find(kid).cloned();
            *self.keys.write().await = fresh;
        }
        let jwk = jwk.ok_or_else(|| ApiError::unauthorized("the JWT key id is unknown"))?;
        let key = DecodingKey::from_jwk(&jwk)
            .map_err(|_| ApiError::unauthorized("the JWT key is invalid"))?;
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        let claims = decode::<Claims>(token, &key, &validation)
            .map_err(|_| ApiError::unauthorized("the bearer token failed validation"))?
            .claims;
        let _validated_standard_claims = (&claims.exp, &claims.iss, &claims.aud);
        if claims.sub.trim().is_empty() || claims.sub.len() > 255 {
            return Err(ApiError::unauthorized("the JWT subject is invalid"));
        }
        Ok(claims.sub)
    }
}

fn allowed_algorithm(algorithm: Algorithm) -> bool {
    matches!(
        algorithm,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    )
}

async fn fetch_json<T: for<'de> Deserialize<'de>>(
    client: &reqwest::Client,
    url: &str,
) -> Result<T, AuthInitError> {
    let response = client
        .get(url)
        .send()
        .await
        .map_err(AuthInitError::DiscoveryRequest)?
        .error_for_status()
        .map_err(AuthInitError::DiscoveryRequest)?;
    if response
        .content_length()
        .is_some_and(|length| length > 1_048_576)
    {
        return Err(AuthInitError::DocumentTooLarge);
    }
    let bytes = response
        .bytes()
        .await
        .map_err(AuthInitError::DiscoveryRequest)?;
    if bytes.len() > 1_048_576 {
        return Err(AuthInitError::DocumentTooLarge);
    }
    serde_json::from_slice(&bytes).map_err(AuthInitError::InvalidDocument)
}

#[derive(Debug, thiserror::Error)]
pub enum AuthInitError {
    #[error("OIDC issuer URL is invalid: {0}")]
    InvalidIssuer(url::ParseError),
    #[error("OIDC issuer and JWKS URLs must use HTTPS")]
    HttpsRequired,
    #[error("OIDC URL scheme must be HTTP or HTTPS")]
    UnsupportedScheme,
    #[error("failed to create OIDC HTTP client: {0}")]
    HttpClient(reqwest::Error),
    #[error("OIDC discovery request failed: {0}")]
    DiscoveryRequest(reqwest::Error),
    #[error("OIDC discovery issuer does not exactly match configured issuer")]
    IssuerMismatch,
    #[error("OIDC document exceeds 1 MiB")]
    DocumentTooLarge,
    #[error("OIDC document is invalid: {0}")]
    InvalidDocument(serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asymmetric_algorithm_allowlist_rejects_hmac() {
        assert!(allowed_algorithm(Algorithm::RS256));
        assert!(allowed_algorithm(Algorithm::EdDSA));
        assert!(!allowed_algorithm(Algorithm::HS256));
    }

    #[tokio::test]
    async fn oidc_requires_https_by_default() {
        let result = OidcVerifier::discover("http://identity.example", "starmail", false).await;
        assert!(matches!(result, Err(AuthInitError::HttpsRequired)));
    }
}
