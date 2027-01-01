//! Tenant webhooks: endpoint policy, signing and delivery.
//!
//! Audit events are queued for delivery by a database trigger (migration
//! `0005`), in the transaction that records them. The [`Dispatcher`] claims
//! due deliveries with a short lease, POSTs them and records the outcome,
//! retrying failures with capped exponential backoff for about a day.
//!
//! Every request carries `StarMail-Timestamp` and
//! `StarMail-Signature: v1=<hex>`, where the hex is HMAC-SHA-256 under the
//! endpoint secret of `"<timestamp>.<body>"`. Receivers recompute it over
//! the raw body, compare in constant time, reject old timestamps, and
//! deduplicate on `StarMail-Event-Id` (a delivery can arrive more than once).
//!
//! The control plane must not become a way into private networks, so unless
//! the development-only `STARMAIL_WEBHOOK_ALLOW_PRIVATE` is set, endpoints
//! must be https and every address the host resolves to must be public. The
//! check runs again in the resolver at connection time, which defeats DNS
//! rebinding, and redirects and proxies are never followed.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures_util::StreamExt;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde_json::Value;
use sqlx::{FromRow, PgPool};
use tracing::{debug, info, warn};
use url::{Host, Url};
use uuid::Uuid;

use crate::{
    crypto::{SecretBox, hmac_sha256_hex},
    error::ApiError,
};

pub const MAX_ENDPOINTS_PER_TENANT: i64 = 10;
pub const MAX_ATTEMPTS: i32 = 14;
const BATCH: i64 = 16;
const CONCURRENCY: usize = 8;
const LEASE_SECONDS: i64 = 60;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_POLL: Duration = Duration::from_secs(2);
const PRUNE_INTERVAL: Duration = Duration::from_secs(3600);
/// Finished deliveries are kept this long for the tenant to inspect.
pub const RETENTION_DAYS: i64 = 30;

/// Validate and normalize an endpoint URL.
pub fn endpoint_url(value: &str, allow_private: bool) -> Result<Url, ApiError> {
    let invalid = |message: &str| ApiError::bad_request("invalid_webhook_url", message.to_owned());
    let value = value.trim();
    if value.len() > 2048 {
        return Err(invalid("url must contain at most 2048 characters"));
    }
    let url = Url::parse(value).map_err(|_| invalid("url must be an absolute URL"))?;
    match url.scheme() {
        "https" => {}
        "http" if allow_private => {}
        _ => return Err(invalid("url must use https")),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("url must not contain credentials"));
    }
    if url.fragment().is_some() {
        return Err(invalid("url must not contain a fragment"));
    }
    let host = url.host().ok_or_else(|| invalid("url must name a host"))?;
    if !allow_private {
        let refused = match host {
            Host::Ipv4(address) => !is_public(IpAddr::V4(address)),
            Host::Ipv6(address) => !is_public(IpAddr::V6(address)),
            Host::Domain(name) => {
                let name = name.trim_end_matches('.').to_ascii_lowercase();
                !name.contains('.')
                    || ["localhost", "local", "internal", "home.arpa", "localdomain"]
                        .iter()
                        .any(|suffix| name == *suffix || name.ends_with(&format!(".{suffix}")))
            }
        };
        if refused {
            return Err(invalid("url must point to a public internet host"));
        }
    }
    Ok(url)
}

/// Validate the audit action patterns an endpoint subscribes to: `*`, an
/// exact action such as `mailbox.created`, or a prefix such as `mailbox.*`.
/// Returns them deduplicated and sorted.
pub fn event_types(values: &[String]) -> Result<Vec<String>, ApiError> {
    let invalid = || {
        ApiError::bad_request(
            "invalid_event_types",
            "eventTypes must list 1-32 patterns: \"*\", an action such as \"mailbox.created\" or a prefix such as \"mailbox.*\"",
        )
    };
    let mut patterns = Vec::with_capacity(values.len());
    for value in values {
        let value = value.trim();
        if !valid_pattern(value) {
            return Err(invalid());
        }
        patterns.push(value.to_owned());
    }
    patterns.sort();
    patterns.dedup();
    if patterns.is_empty() || patterns.len() > 32 {
        return Err(invalid());
    }
    Ok(patterns)
}

fn valid_pattern(value: &str) -> bool {
    if value == "*" {
        return true;
    }
    let body = value.strip_suffix(".*").unwrap_or(value);
    !body.is_empty()
        && value.len() <= 100
        && body.split('.').all(|segment| {
            segment.starts_with(|c: char| c.is_ascii_lowercase())
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        })
}

pub fn description(value: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(value) = value.map(str::trim).filter(|text| !text.is_empty()) else {
        return Ok(None);
    };
    if value.chars().count() > 200 || value.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "invalid_description",
            "description must contain at most 200 characters and no control characters",
        ));
    }
    Ok(Some(value.to_owned()))
}

/// `v1=<hex>`: HMAC-SHA-256 under `secret` of `"<timestamp>.<body>"`.
pub fn signature(secret: &str, timestamp: u64, body: &[u8]) -> String {
    let mut message = Vec::with_capacity(body.len() + 21);
    message.extend_from_slice(timestamp.to_string().as_bytes());
    message.push(b'.');
    message.extend_from_slice(body);
    format!("v1={}", hmac_sha256_hex(secret.as_bytes(), &message))
}

/// Whether an address is reachable on the public internet. Loopback,
/// private, shared, link-local, multicast, documentation, benchmarking and
/// reserved ranges are refused, including when embedded in IPv6.
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let segments = v6.segments();
            // NAT64 (64:ff9b::/96) embeds an IPv4 address.
            if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let [a, b] = segments[6].to_be_bytes();
                let [c, d] = segments[7].to_be_bytes();
                return is_public_v4(Ipv4Addr::new(a, b, c, d));
            }
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (segments[0] & 0xfe00) == 0xfc00 // unique local
                || (segments[0] & 0xffc0) == 0xfe80 // link-local
                || (segments[0] & 0xffc0) == 0xfec0 // site-local (deprecated)
                || (segments[0] == 0x2001 && segments[1] == 0x0db8) // documentation
                || (segments[0] == 0x0100 && segments[1..4] == [0, 0, 0]) // discard
                || segments[..6] == [0, 0, 0, 0, 0, 0]) // IPv4-compatible
        }
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(address.is_unspecified()
        || address.is_loopback()
        || address.is_private()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_broadcast()
        || address.is_documentation()
        || a == 0
        || (a == 100 && (64..=127).contains(&b)) // shared address space
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
        || (a == 198 && (18..=19).contains(&b)) // benchmarking
        || a >= 240) // reserved
}

/// Resolver that drops every non-public address, so a host that resolves
/// to a private address (or rebinds to one) cannot be reached.
struct PublicResolver;

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|address| is_public(address.ip()))
                .collect();
            if addresses.is_empty() {
                return Err(format!("{host} has no public address").into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

fn http_client(allow_private: bool) -> reqwest::Result<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .user_agent("StarMail-Webhooks/1.0");
    if allow_private {
        builder.build()
    } else {
        builder.dns_resolver(PublicResolver).build()
    }
}

#[derive(Debug, FromRow)]
struct DueDelivery {
    id: Uuid,
    endpoint_id: Uuid,
    event_id: Uuid,
    event_type: String,
    payload: Value,
    attempts: i32,
    url: String,
    secret_generation: i32,
    secret_root: Option<String>,
}

/// Outcome of one delivery attempt, without any of the response body.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Delivered(u16),
    Failed { status: Option<u16>, error: String },
}

/// Sends queued webhook deliveries.
#[derive(Clone)]
pub struct Dispatcher {
    pool: PgPool,
    secrets: SecretBox,
    client: reqwest::Client,
    allow_private: bool,
}

impl Dispatcher {
    pub fn new(
        pool: PgPool,
        secrets: SecretBox,
        allow_private: bool,
    ) -> Result<Self, reqwest::Error> {
        Ok(Self {
            pool,
            secrets,
            client: http_client(allow_private)?,
            allow_private,
        })
    }

    pub async fn run(self) {
        info!(
            allow_private = self.allow_private,
            "webhook dispatcher started"
        );
        let mut last_prune: Option<std::time::Instant> = None;
        loop {
            if last_prune.is_none_or(|at| at.elapsed() >= PRUNE_INTERVAL) {
                if let Err(error) = self.prune().await {
                    warn!(%error, "webhook delivery pruning failed");
                }
                last_prune = Some(std::time::Instant::now());
            }
            match self.run_once().await {
                Ok(0) => tokio::time::sleep(IDLE_POLL).await,
                Ok(_) => {}
                Err(error) => {
                    warn!(%error, "webhook dispatch failed");
                    tokio::time::sleep(IDLE_POLL).await;
                }
            }
        }
    }

    /// Claim and send one batch of due deliveries; returns how many.
    pub async fn run_once(&self) -> Result<usize, sqlx::Error> {
        let due = self.claim().await?;
        let count = due.len();
        let results = futures_util::stream::iter(due)
            .map(|delivery| async move {
                let outcome = self.send(&delivery).await;
                (delivery, outcome)
            })
            .buffer_unordered(CONCURRENCY)
            .collect::<Vec<_>>()
            .await;
        for (delivery, outcome) in results {
            self.record(&delivery, outcome).await?;
        }
        Ok(count)
    }

    async fn claim(&self) -> Result<Vec<DueDelivery>, sqlx::Error> {
        sqlx::query_as::<_, DueDelivery>(
            r#"
            WITH due AS (
                SELECT delivery.id
                FROM webhook_deliveries AS delivery
                JOIN webhook_endpoints AS endpoint ON endpoint.id = delivery.endpoint_id
                WHERE delivery.status = 'pending'
                  AND delivery.next_attempt_at <= now()
                  AND (delivery.locked_until IS NULL OR delivery.locked_until < now())
                  AND endpoint.enabled
                ORDER BY delivery.next_attempt_at
                LIMIT $1
                FOR UPDATE OF delivery SKIP LOCKED
            )
            UPDATE webhook_deliveries AS delivery
            SET locked_until = now() + ($2 * interval '1 second'),
                attempts = delivery.attempts + 1,
                updated_at = now()
            FROM due, webhook_endpoints AS endpoint
            WHERE delivery.id = due.id AND endpoint.id = delivery.endpoint_id
            RETURNING delivery.id, delivery.endpoint_id, delivery.event_id,
                      delivery.event_type, delivery.payload, delivery.attempts,
                      endpoint.url, endpoint.secret_generation, endpoint.secret_root
            "#,
        )
        .bind(BATCH)
        .bind(LEASE_SECONDS)
        .fetch_all(&self.pool)
        .await
    }

    async fn send(&self, delivery: &DueDelivery) -> Outcome {
        let failed = |error: &str| Outcome::Failed {
            status: None,
            error: error.to_owned(),
        };
        // The URL was validated on write; validate again in case the policy
        // changed since (for example private targets were allowed before).
        let Ok(url) = endpoint_url(&delivery.url, self.allow_private) else {
            return failed("endpoint address is not allowed");
        };
        let Ok(body) = serde_json::to_vec(&delivery.payload) else {
            return failed("payload could not be encoded");
        };
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        // Signed with the root the endpoint's secret came from.
        let secret = match &delivery.secret_root {
            Some(root) => self.secrets.webhook_secret_under(
                root,
                delivery.endpoint_id,
                delivery.secret_generation,
            ),
            None => Some(
                self.secrets
                    .webhook_secret(delivery.endpoint_id, delivery.secret_generation),
            ),
        };
        let Some(secret) = secret else {
            return failed(
                "the endpoint's signing secret was retired with its derivation root; rotate the secret",
            );
        };
        let request = self
            .client
            .post(url)
            .header("content-type", "application/json")
            .header("starmail-webhook-id", delivery.id.to_string())
            .header("starmail-event-id", delivery.event_id.to_string())
            .header("starmail-event-type", &delivery.event_type)
            .header("starmail-timestamp", timestamp.to_string())
            .header("starmail-signature", signature(&secret, timestamp, &body))
            .body(body);
        match request.send().await {
            Ok(response) if response.status().is_success() => {
                Outcome::Delivered(response.status().as_u16())
            }
            Ok(response) => Outcome::Failed {
                status: Some(response.status().as_u16()),
                error: format!("endpoint answered HTTP {}", response.status().as_u16()),
            },
            Err(error) if error.is_timeout() => failed("request timed out"),
            Err(error) if error.is_connect() => failed("connection failed"),
            Err(_) => failed("request failed"),
        }
    }

    async fn record(&self, delivery: &DueDelivery, outcome: Outcome) -> Result<(), sqlx::Error> {
        match outcome {
            Outcome::Delivered(status) => {
                debug!(delivery_id = %delivery.id, status, "webhook delivered");
                sqlx::query(
                    r#"
                    UPDATE webhook_deliveries
                    SET status = 'delivered', delivered_at = now(), locked_until = NULL,
                        last_status_code = $2, last_error = NULL, updated_at = now()
                    WHERE id = $1 AND status = 'pending'
                    "#,
                )
                .bind(delivery.id)
                .bind(i32::from(status))
                .execute(&self.pool)
                .await?;
            }
            Outcome::Failed { status, error } => {
                let give_up = delivery.attempts >= MAX_ATTEMPTS;
                debug!(delivery_id = %delivery.id, attempts = delivery.attempts, give_up, %error, "webhook delivery failed");
                sqlx::query(
                    r#"
                    UPDATE webhook_deliveries
                    SET status = CASE WHEN $4 THEN 'failed' ELSE 'pending' END,
                        next_attempt_at = now() + ($5 * interval '1 second'),
                        locked_until = NULL, last_status_code = $2, last_error = $3,
                        updated_at = now()
                    WHERE id = $1 AND status = 'pending'
                    "#,
                )
                .bind(delivery.id)
                .bind(status.map(i32::from))
                .bind(error)
                .bind(give_up)
                .bind(retry_delay(delivery.attempts).as_secs() as i64)
                .execute(&self.pool)
                .await?;
            }
        }
        Ok(())
    }

    /// Drop finished deliveries past retention, and the endpoints of deleted
    /// tenants once drained. Runs hourly.
    pub async fn prune(&self) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            DELETE FROM webhook_deliveries
            WHERE status IN ('delivered', 'failed')
              AND updated_at < now() - ($1 * interval '1 day')
            "#,
        )
        .bind(RETENTION_DAYS)
        .execute(&self.pool)
        .await?;
        // A deleted tenant's endpoints go once they have nothing left to
        // send, so its final events (`tenant.deleted`) still reach them.
        sqlx::query(
            r#"
            DELETE FROM webhook_endpoints AS endpoint
            USING tenants AS tenant
            WHERE tenant.id = endpoint.tenant_id
              AND tenant.status = 'deleted'
              AND NOT EXISTS (
                  SELECT 1 FROM webhook_deliveries AS delivery
                  WHERE delivery.endpoint_id = endpoint.id AND delivery.status = 'pending')
            "#,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

/// 30 s after the first failure, doubling up to 6 h: the fourteen attempts
/// span a little over a day.
pub fn retry_delay(attempts: i32) -> Duration {
    let exponent = attempts.saturating_sub(1).clamp(0, 20) as u32;
    Duration::from_secs((30_u64 << exponent).min(6 * 3600))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn only_public_addresses_are_reachable() {
        for public in [
            "93.184.216.34",
            "8.8.8.8",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public(ip(public)), "{public}");
        }
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "192.0.2.10",
            "198.18.0.1",
            "240.0.0.1",
            "192.0.0.8",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "::127.0.0.1",
            "100::1",
        ] {
            assert!(!is_public(ip(private)), "{private}");
        }
    }

    #[test]
    fn endpoint_urls_must_be_public_https() {
        let ok = endpoint_url(" https://hooks.example.com/starmail?x=1 ", false).unwrap();
        assert_eq!(ok.as_str(), "https://hooks.example.com/starmail?x=1");
        for refused in [
            "http://hooks.example.com/",
            "ftp://hooks.example.com/",
            "https://user:pw@hooks.example.com/",
            "https://hooks.example.com/#frag",
            "https://localhost/",
            "https://api.localhost/",
            "https://intranet/",
            "https://db.internal/",
            "https://printer.local/",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5:8443/",
            "https://0x7f000001/",
            "https://2130706433/",
            "not a url",
        ] {
            assert!(endpoint_url(refused, false).is_err(), "{refused}");
        }
        assert!(endpoint_url(&format!("https://e.com/{}", "a".repeat(2048)), false).is_err());
        // Development mode allows plain http and private targets.
        assert!(endpoint_url("http://127.0.0.1:9000/hook", true).is_ok());
        assert!(endpoint_url("http://user:pw@127.0.0.1/", true).is_err());
    }

    #[test]
    fn event_patterns_are_validated_and_normalized() {
        let patterns = event_types(&[
            "mailbox.*".into(),
            " tenant.suspended ".into(),
            "mailbox.*".into(),
            "*".into(),
        ])
        .unwrap();
        assert_eq!(patterns, ["*", "mailbox.*", "tenant.suspended"]);
        for invalid in [
            "",
            "Mailbox.created",
            "mailbox.",
            ".created",
            "mail-box.x",
            "a.*.b",
            "**",
        ] {
            assert!(event_types(&[invalid.into()]).is_err(), "{invalid}");
        }
        assert!(event_types(&[]).is_err());
        let many: Vec<String> = (0..33).map(|i| format!("a{}", "b".repeat(i))).collect();
        assert!(event_types(&many).is_err());
    }

    #[test]
    fn signature_matches_independent_computation() {
        // Computed with Python:
        // hmac.new(b"whsec_test", b"1700000000.{\"id\":1}", sha256).hexdigest()
        assert_eq!(
            signature("whsec_test", 1_700_000_000, br#"{"id":1}"#),
            "v1=2f441ba4b3b2d50d28a9ab9d9fd8880376ecd1eb5d0435401553f5d8d0a5dcf8"
        );
    }

    #[test]
    fn retries_back_off_up_to_six_hours() {
        assert_eq!(retry_delay(1), Duration::from_secs(30));
        assert_eq!(retry_delay(2), Duration::from_secs(60));
        assert_eq!(retry_delay(5), Duration::from_secs(480));
        assert_eq!(retry_delay(11), Duration::from_secs(6 * 3600));
        let total: u64 = (1..MAX_ATTEMPTS).map(|n| retry_delay(n).as_secs()).sum();
        assert!((24 * 3600..30 * 3600).contains(&total), "{total}");
    }
}
