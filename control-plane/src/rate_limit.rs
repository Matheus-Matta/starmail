//! Request rate limits of the API (token buckets, shared by every replica).
//!
//! Four buckets, each `<requests>/<period>`: a burst of that many requests,
//! refilled evenly over the period.
//!
//! - per client address (`STARMAIL_RATE_LIMIT_PER_IP`, default 1200/m);
//! - per bearer token (`STARMAIL_RATE_LIMIT_PER_TOKEN`, default 600/m), keyed
//!   by a digest of the token, so a flood with one token does not starve
//!   others behind the same address (the console, a NAT);
//! - expensive operations per token, or per address without one
//!   (`STARMAIL_RATE_LIMIT_EXPENSIVE`, default 30/m): exports, imports,
//!   backups, restores, migrations, live DNS checks;
//! - failed authentications per client address
//!   (`STARMAIL_RATE_LIMIT_AUTH_FAILURES`, default 20/m). Once it is spent,
//!   the address is refused, except for tokens that recently succeeded: an
//!   attacker guessing tokens behind the console's address cannot lock out
//!   the operators who share it.
//!
//! A refused request gets `429` with `Retry-After`. The client address is the
//! peer, or with `STARMAIL_TRUSTED_PROXIES` (CIDRs) the right-most
//! `X-Forwarded-For` entry that is not a trusted proxy. Health checks are not
//! limited.
//!
//! The buckets live in Postgres (`STARMAIL_RATE_LIMIT_STORE=postgres`, the
//! default): one atomic call per request takes from all of a request's
//! buckets on the database clock, so every API replica spends the same
//! budgets and adding replicas does not multiply them. If the store fails,
//! the replica falls back to buckets of its own (counted in
//! `starmail_rate_limit_store_errors_total`) rather than refusing or
//! waiving every request. `memory` keeps them per process (one replica).

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tracing::warn;

use crate::metrics::HttpMetrics;

/// Buckets kept at most; idle full buckets are dropped first.
const MAX_BUCKETS: usize = 100_000;
/// How long a token that succeeded is exempt from address blocks.
const KNOWN_GOOD: Duration = Duration::from_secs(15 * 60);
/// A shared known-good mark younger than this is not written again.
const KNOWN_GOOD_REFRESH: f64 = 60.0;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rate {
    pub burst: f64,
    pub per_second: f64,
}

impl Rate {
    /// `<requests>/<s|m|h>`, e.g. `600/m`.
    pub fn parse(value: &str) -> Option<Self> {
        let (count, period) = value.trim().split_once('/')?;
        let count: u32 = count.trim().parse().ok()?;
        let seconds = match period.trim() {
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return None,
        };
        (count > 0).then(|| Self {
            burst: f64::from(count),
            per_second: f64::from(count) / seconds,
        })
    }
}

/// A network in CIDR notation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => {
                (address.parse::<IpAddr>().ok()?, prefix.parse::<u8>().ok()?)
            }
            None => {
                let address = value.parse::<IpAddr>().ok()?;
                (address, if address.is_ipv4() { 32 } else { 128 })
            }
        };
        let max = if address.is_ipv4() { 32 } else { 128 };
        (prefix <= max).then_some(Self {
            network: address,
            prefix,
        })
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        let address = canonical(address);
        match (canonical(self.network), address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(network) & mask == u32::from(address) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(network) & mask == u128::from(address) & mask
            }
            _ => false,
        }
    }
}

/// IPv4-mapped IPv6 addresses as IPv4.
fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        v4 => v4,
    }
}

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub per_ip: Rate,
    pub per_token: Rate,
    pub expensive: Rate,
    pub auth_failures: Rate,
    pub trusted_proxies: Vec<Cidr>,
    /// Buckets in Postgres, shared by every replica (otherwise per process).
    pub shared: bool,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            per_ip: Rate::parse("1200/m").expect("rate"),
            per_token: Rate::parse("600/m").expect("rate"),
            expensive: Rate::parse("30/m").expect("rate"),
            auth_failures: Rate::parse("20/m").expect("rate"),
            trusted_proxies: Vec::new(),
            shared: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Scope {
    Ip,
    Token,
    Expensive,
    AuthFailures,
}

impl Scope {
    fn label(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Token => "token",
            Self::Expensive => "expensive",
            Self::AuthFailures => "auth_failures",
        }
    }

    fn from_label(label: &str) -> Option<Self> {
        [Self::Ip, Self::Token, Self::Expensive, Self::AuthFailures]
            .into_iter()
            .find(|scope| scope.label() == label)
    }
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    updated: Instant,
}

#[derive(Default)]
struct Tables {
    buckets: HashMap<(Scope, String), Bucket>,
    known_good: HashMap<String, Instant>,
}

pub struct RateLimiter {
    config: RateLimitConfig,
    /// The shared store; `None`: per process.
    store: Option<PgPool>,
    /// The buckets of this process: all of them without a store, else the
    /// fallback while the store fails.
    tables: Mutex<Tables>,
    metrics: Arc<HttpMetrics>,
    /// Digests of the configured machine tokens (metrics, Alertmanager, mail
    /// edge): always known good, since they never reach the authenticator.
    machine: Vec<String>,
}

impl RateLimiter {
    pub fn new(
        config: RateLimitConfig,
        metrics: Arc<HttpMetrics>,
        machine_tokens: &[&str],
    ) -> Self {
        Self {
            config,
            store: None,
            tables: Mutex::new(Tables::default()),
            metrics,
            machine: machine_tokens.iter().map(|token| digest(token)).collect(),
        }
    }

    /// Keeps the buckets in Postgres, shared with every replica on it.
    pub fn shared(mut self, pool: PgPool) -> Self {
        self.store = Some(pool);
        self
    }

    fn is_machine(&self, token: &str) -> bool {
        self.machine.iter().any(|machine| machine == token)
    }

    /// Decides on a request: `Err` with the refusing scope and the wait, or
    /// `Ok` with the age of the token's shared known-good mark.
    async fn admit(
        &self,
        ip: &str,
        token: Option<&str>,
        keys: &[(Scope, String)],
    ) -> Result<Option<f64>, (Scope, Duration)> {
        if let Some(pool) = &self.store {
            match self.admit_shared(pool, ip, token, keys).await {
                Ok(decision) => return decision,
                Err(error) => self.store_failed("take", &error),
            }
        }
        let now = Instant::now();
        let known_good = token.is_some_and(|token| self.is_known_good(token, now));
        if !known_good && let Some(wait) = self.blocked(ip, now) {
            return Err((Scope::AuthFailures, wait));
        }
        self.take(keys, now).map(|()| None)
    }

    async fn admit_shared(
        &self,
        pool: &PgPool,
        ip: &str,
        token: Option<&str>,
        keys: &[(Scope, String)],
    ) -> Result<Result<Option<f64>, (Scope, Duration)>, sqlx::Error> {
        let machine = token.is_some_and(|token| self.is_machine(token));
        // The address's failed-authentication allowance guards the request
        // (cost 0) unless the token is a machine token or known good.
        let guard = (!machine).then(|| (Scope::AuthFailures, ip.to_owned(), 0.0));
        let entries: Vec<(Scope, String, f64)> = guard
            .into_iter()
            .chain(keys.iter().map(|(scope, key)| (*scope, key.clone(), 1.0)))
            .collect();
        let rates: Vec<Rate> = entries
            .iter()
            .map(|(scope, ..)| self.rate(*scope))
            .collect();
        let (refused, wait, known_good_age): (Option<String>, Option<f64>, Option<f64>) =
            sqlx::query_as("SELECT * FROM rate_limit_take($1, $2, $3, $4, $5, $6, $7)")
                .bind(
                    entries
                        .iter()
                        .map(|(scope, ..)| scope.label())
                        .collect::<Vec<_>>(),
                )
                .bind(
                    entries
                        .iter()
                        .map(|(_, key, _)| key.as_str())
                        .collect::<Vec<_>>(),
                )
                .bind(rates.iter().map(|rate| rate.per_second).collect::<Vec<_>>())
                .bind(rates.iter().map(|rate| rate.burst).collect::<Vec<_>>())
                .bind(entries.iter().map(|(.., cost)| *cost).collect::<Vec<_>>())
                .bind(token.filter(|_| !machine))
                .bind(KNOWN_GOOD.as_secs_f64())
                .fetch_one(pool)
                .await?;
        Ok(match refused {
            None => Ok(if machine { Some(0.0) } else { known_good_age }),
            Some(label) => {
                let scope = Scope::from_label(&label).unwrap_or(Scope::Ip);
                let wait = wait.unwrap_or(1.0).max(0.0);
                Err((scope, Duration::from_secs_f64(wait)))
            }
        })
    }

    /// A failed authentication from the address.
    async fn failed(&self, ip: &str) {
        if let Some(pool) = &self.store {
            let rate = self.config.auth_failures;
            let result = sqlx::query("SELECT rate_limit_spend($1, $2, $3, $4)")
                .bind(Scope::AuthFailures.label())
                .bind(ip)
                .bind(rate.per_second)
                .bind(rate.burst)
                .execute(pool)
                .await;
            match result {
                Ok(_) => return,
                Err(error) => self.store_failed("spend", &error),
            }
        }
        self.record_failure(ip, Instant::now());
    }

    /// The authenticator accepted the token.
    async fn succeeded(&self, token: &str, known_good_age: Option<f64>) {
        // Kept locally too: the fallback keeps exempting it if the store fails.
        self.record_success(token, Instant::now());
        let Some(pool) = &self.store else {
            return;
        };
        if known_good_age.is_some_and(|age| age < KNOWN_GOOD_REFRESH) {
            return;
        }
        let result = sqlx::query(
            "INSERT INTO rate_limit_known_good (token_digest, seen_at) VALUES ($1, clock_timestamp())
             ON CONFLICT (token_digest) DO UPDATE SET seen_at = EXCLUDED.seen_at",
        )
        .bind(token)
        .execute(pool)
        .await;
        if let Err(error) = result {
            self.store_failed("known_good", &error);
        }
    }

    fn store_failed(&self, operation: &str, error: &sqlx::Error) {
        self.metrics.rate_limit_store_errors.inc(&[operation]);
        warn!(%error, operation, "shared rate-limit store failed; using this replica's limits");
    }

    fn rate(&self, scope: Scope) -> Rate {
        match scope {
            Scope::Ip => self.config.per_ip,
            Scope::Token => self.config.per_token,
            Scope::Expensive => self.config.expensive,
            Scope::AuthFailures => self.config.auth_failures,
        }
    }

    /// Refills a bucket to `now` and returns it (created full).
    fn bucket<'a>(
        tables: &'a mut Tables,
        rate: Rate,
        scope: Scope,
        key: &str,
        now: Instant,
    ) -> &'a mut Bucket {
        if tables.buckets.len() >= MAX_BUCKETS
            && !tables.buckets.contains_key(&(scope, key.to_owned()))
        {
            prune(tables, now);
        }
        // Still full of distinct keys (a spread flood): they share one bucket.
        let key = if tables.buckets.len() >= MAX_BUCKETS
            && !tables.buckets.contains_key(&(scope, key.to_owned()))
        {
            "overflow".to_owned()
        } else {
            key.to_owned()
        };
        let bucket = tables.buckets.entry((scope, key)).or_insert(Bucket {
            tokens: rate.burst,
            updated: now,
        });
        let elapsed = now.saturating_duration_since(bucket.updated).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate.per_second).min(rate.burst);
        bucket.updated = now;
        bucket
    }

    /// Takes one request from each bucket, or returns the first that is
    /// empty and how long until it holds one again. Nothing is taken when
    /// any bucket refuses.
    fn take(&self, keys: &[(Scope, String)], now: Instant) -> Result<(), (Scope, Duration)> {
        let mut tables = self.tables.lock().expect("rate limit tables");
        for (scope, key) in keys {
            let rate = self.rate(*scope);
            let bucket = Self::bucket(&mut tables, rate, *scope, key, now);
            if bucket.tokens < 1.0 {
                let wait = (1.0 - bucket.tokens) / rate.per_second;
                return Err((*scope, Duration::from_secs_f64(wait)));
            }
        }
        for (scope, key) in keys {
            let rate = self.rate(*scope);
            Self::bucket(&mut tables, rate, *scope, key, now).tokens -= 1.0;
        }
        Ok(())
    }

    /// Whether the address has spent its failed-authentication allowance.
    fn blocked(&self, ip: &str, now: Instant) -> Option<Duration> {
        let mut tables = self.tables.lock().expect("rate limit tables");
        let rate = self.config.auth_failures;
        let bucket = Self::bucket(&mut tables, rate, Scope::AuthFailures, ip, now);
        (bucket.tokens < 1.0)
            .then(|| Duration::from_secs_f64((1.0 - bucket.tokens) / rate.per_second))
    }

    fn record_failure(&self, ip: &str, now: Instant) {
        let mut tables = self.tables.lock().expect("rate limit tables");
        let bucket = Self::bucket(
            &mut tables,
            self.config.auth_failures,
            Scope::AuthFailures,
            ip,
            now,
        );
        bucket.tokens = (bucket.tokens - 1.0).max(0.0);
    }

    fn is_known_good(&self, token: &str, now: Instant) -> bool {
        if self.is_machine(token) {
            return true;
        }
        let tables = self.tables.lock().expect("rate limit tables");
        tables
            .known_good
            .get(token)
            .is_some_and(|at| now.saturating_duration_since(*at) < KNOWN_GOOD)
    }

    fn record_success(&self, token: &str, now: Instant) {
        let mut tables = self.tables.lock().expect("rate limit tables");
        if tables.known_good.len() >= MAX_BUCKETS {
            tables
                .known_good
                .retain(|_, at| now.saturating_duration_since(*at) < KNOWN_GOOD);
        }
        if tables.known_good.len() < MAX_BUCKETS {
            tables.known_good.insert(token.to_owned(), now);
        }
    }

    /// The client address of a request.
    fn client_ip(&self, request: &Request) -> String {
        let peer = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|info| canonical(info.0.ip()));
        let Some(peer) = peer else {
            // In-process calls (tests) have no peer.
            return "local".to_owned();
        };
        let trusted = |address: IpAddr| {
            self.config
                .trusted_proxies
                .iter()
                .any(|cidr| cidr.contains(address))
        };
        if !trusted(peer) {
            return peer.to_string();
        }
        // Right to left: the first address a trusted proxy did not add.
        let forwarded: Vec<IpAddr> = request
            .headers()
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .filter_map(|entry| entry.trim().parse::<IpAddr>().ok())
            .map(canonical)
            .collect();
        forwarded
            .iter()
            .rev()
            .find(|address| !trusted(**address))
            .or(forwarded.first())
            .unwrap_or(&peer)
            .to_string()
    }
}

fn prune(tables: &mut Tables, now: Instant) {
    // Buckets idle long enough to be full again are indistinguishable from
    // new ones: dropping them changes nothing.
    tables.buckets.retain(|_, bucket| {
        now.saturating_duration_since(bucket.updated) < Duration::from_secs(3600)
    });
}

/// A digest of the bearer token: tokens are never kept in memory as such.
fn token_key(request: &Request) -> Option<String> {
    let value = request
        .headers()
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))?
        .trim();
    (!token.is_empty()).then(|| digest(token))
}

fn digest(token: &str) -> String {
    hex::encode(&Sha256::digest(token.as_bytes())[..16])
}

/// Operations that read or write a lot, or reach out to other systems.
fn expensive(method: &Method, path: &str, query: Option<&str>) -> bool {
    let post = method == Method::POST;
    (method == Method::GET
        && (path.ends_with("/audit-export") || path.ends_with("/mailbox-export")))
        || (post
            && (path.ends_with("/mailbox-imports")
                || path.ends_with("/backups")
                || path.ends_with("/restore")
                || path.ends_with("/migrations")
                || path.ends_with("/retry")
                || path.ends_with("/verify")))
        || (path.ends_with("/dns-records")
            && query.is_some_and(|q| q.split('&').any(|p| p == "check=true")))
}

/// The middleware.
pub async fn limit(
    State(limiter): State<Arc<RateLimiter>>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_owned();
    if path.starts_with("/health/") {
        return next.run(request).await;
    }
    let ip = limiter.client_ip(&request);
    let token = token_key(&request);

    let mut keys = vec![(Scope::Ip, ip.clone())];
    if let Some(token) = &token {
        keys.push((Scope::Token, token.clone()));
    }
    if expensive(request.method(), &path, request.uri().query()) {
        keys.push((
            Scope::Expensive,
            token.clone().unwrap_or_else(|| ip.clone()),
        ));
    }
    let known_good_age = match limiter.admit(&ip, token.as_deref(), &keys).await {
        Ok(age) => age,
        Err((scope, wait)) => return refuse(&limiter, scope, wait),
    };

    let authenticated = Authenticated::default();
    let mut request = request;
    request.extensions_mut().insert(authenticated.clone());
    let response = next.run(request).await;
    if response.status() == StatusCode::UNAUTHORIZED {
        limiter.failed(&ip).await;
    } else if let Some(token) = &token
        && authenticated.0.load(Ordering::Relaxed)
    {
        // Only a token the authenticator accepted becomes known good: an
        // unknown route or a public endpoint proves nothing about it.
        limiter.succeeded(token, known_good_age).await;
    }
    response
}

/// Set by the authenticator when it accepts the request's bearer token.
#[derive(Debug, Clone, Default)]
pub struct Authenticated(Arc<AtomicBool>);

impl Authenticated {
    pub fn mark(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn refuse(limiter: &RateLimiter, scope: Scope, wait: Duration) -> Response {
    limiter.metrics.rate_limited.inc(&[scope.label()]);
    let seconds = wait.as_secs_f64().ceil().max(1.0) as u64;
    let body = axum::Json(serde_json::json!({
        "error": {
            "code": "rate_limited",
            "message": format!("too many requests; retry in {seconds} s"),
            "details": {"scope": scope.label(), "retryAfterSeconds": seconds}
        }
    }));
    let mut response = (StatusCode::TOO_MANY_REQUESTS, body).into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(config: RateLimitConfig) -> RateLimiter {
        RateLimiter::new(config, Arc::new(HttpMetrics::default()), &["machine-token"])
    }

    #[test]
    fn rates_and_networks_parse() {
        assert_eq!(
            Rate::parse("600/m"),
            Some(Rate {
                burst: 600.0,
                per_second: 10.0
            })
        );
        assert_eq!(
            Rate::parse(" 5 / s "),
            Some(Rate {
                burst: 5.0,
                per_second: 5.0
            })
        );
        for bad in ["", "0/m", "10", "10/d", "-1/s", "x/m"] {
            assert_eq!(Rate::parse(bad), None, "{bad}");
        }
        let net = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(net.contains("10.1.2.3".parse().unwrap()));
        assert!(
            net.contains("::ffff:10.1.2.3".parse().unwrap()),
            "mapped IPv4"
        );
        assert!(!net.contains("11.0.0.1".parse().unwrap()));
        assert!(
            Cidr::parse("0.0.0.0/0")
                .unwrap()
                .contains("8.8.8.8".parse().unwrap())
        );
        assert!(
            Cidr::parse("fd00::/8")
                .unwrap()
                .contains("fd12::1".parse().unwrap())
        );
        assert!(
            Cidr::parse("172.18.0.5")
                .unwrap()
                .contains("172.18.0.5".parse().unwrap())
        );
        assert_eq!(Cidr::parse("10.0.0.0/33"), None);
        assert_eq!(Cidr::parse("nope/8"), None);
    }

    #[test]
    fn buckets_refuse_when_empty_and_refill_over_time() {
        let config = RateLimitConfig {
            per_ip: Rate::parse("3/s").unwrap(),
            ..RateLimitConfig::default()
        };
        let limiter = limiter(config);
        let start = Instant::now();
        let keys = [(Scope::Ip, "1.2.3.4".to_owned())];
        for _ in 0..3 {
            assert!(limiter.take(&keys, start).is_ok());
        }
        let (scope, wait) = limiter.take(&keys, start).unwrap_err();
        assert_eq!(scope, Scope::Ip);
        assert!(
            wait <= Duration::from_millis(334) && wait > Duration::ZERO,
            "{wait:?}"
        );
        assert!(
            limiter
                .take(&[(Scope::Ip, "5.6.7.8".to_owned())], start)
                .is_ok(),
            "other addresses"
        );
        assert!(
            limiter
                .take(&keys, start + Duration::from_millis(400))
                .is_ok(),
            "refilled"
        );
        // A refusal by one bucket takes nothing from the others.
        let both = [
            (Scope::Token, "t".to_owned()),
            (Scope::Ip, "1.2.3.4".to_owned()),
        ];
        assert!(
            limiter
                .take(&both, start + Duration::from_millis(400))
                .is_err()
        );
        let tables = limiter.tables.lock().unwrap();
        assert_eq!(
            tables.buckets[&(Scope::Token, "t".to_owned())].tokens,
            600.0
        );
    }

    #[test]
    fn failed_authentications_block_the_address_but_not_known_tokens() {
        let config = RateLimitConfig {
            auth_failures: Rate::parse("2/m").unwrap(),
            ..RateLimitConfig::default()
        };
        let limiter = limiter(config);
        let now = Instant::now();
        limiter.record_success("good", now);
        assert!(limiter.blocked("9.9.9.9", now).is_none());
        limiter.record_failure("9.9.9.9", now);
        limiter.record_failure("9.9.9.9", now);
        let wait = limiter.blocked("9.9.9.9", now).unwrap();
        assert!(
            wait > Duration::from_secs(29) && wait <= Duration::from_secs(30),
            "{wait:?}"
        );
        assert!(limiter.is_known_good("good", now));
        assert!(!limiter.is_known_good("good", now + KNOWN_GOOD));
        assert!(!limiter.is_known_good("guess", now));
        assert!(
            limiter.is_known_good(&digest("machine-token"), now),
            "machine tokens"
        );
        assert!(
            limiter
                .blocked("9.9.9.9", now + Duration::from_secs(31))
                .is_none(),
            "one refilled"
        );
    }

    #[test]
    fn expensive_operations_are_recognised() {
        let t = "/v1/tenants/x";
        assert!(expensive(&Method::GET, &format!("{t}/audit-export"), None));
        assert!(expensive(&Method::POST, &format!("{t}/backups"), None));
        assert!(!expensive(&Method::GET, &format!("{t}/backups"), None));
        assert!(expensive(
            &Method::POST,
            &format!("{t}/backups/y/restore"),
            None
        ));
        assert!(expensive(
            &Method::GET,
            &format!("{t}/domains/d/dns-records"),
            Some("check=true")
        ));
        assert!(!expensive(
            &Method::GET,
            &format!("{t}/domains/d/dns-records"),
            Some("check=false")
        ));
        assert!(!expensive(&Method::GET, &format!("{t}/mailboxes"), None));
    }

    #[test]
    fn the_client_address_honours_trusted_proxies_only() {
        let request = |peer: &str, forwarded: Option<&str>| {
            let mut builder = Request::builder().uri("/v1/me");
            if let Some(value) = forwarded {
                builder = builder.header("x-forwarded-for", value);
            }
            let mut request = builder.body(axum::body::Body::empty()).unwrap();
            request
                .extensions_mut()
                .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
            request
        };
        let untrusting = limiter(RateLimitConfig::default());
        assert_eq!(
            untrusting.client_ip(&request("203.0.113.9:5000", Some("1.1.1.1"))),
            "203.0.113.9",
            "header ignored"
        );
        let config = RateLimitConfig {
            trusted_proxies: vec![
                Cidr::parse("172.18.0.0/16").unwrap(),
                Cidr::parse("10.0.0.1").unwrap(),
            ],
            ..RateLimitConfig::default()
        };
        let trusting = limiter(config);
        assert_eq!(
            trusting.client_ip(&request("172.18.0.4:5000", Some("198.51.100.7"))),
            "198.51.100.7"
        );
        // A client cannot choose its address by prepending entries.
        assert_eq!(
            trusting.client_ip(&request(
                "172.18.0.4:5000",
                Some("6.6.6.6, 198.51.100.7, 10.0.0.1")
            )),
            "198.51.100.7"
        );
        assert_eq!(
            trusting.client_ip(&request("172.18.0.4:5000", None)),
            "172.18.0.4"
        );
        assert_eq!(
            trusting.client_ip(&request("172.18.0.4:5000", Some("garbage"))),
            "172.18.0.4"
        );
        assert_eq!(
            trusting.client_ip(&request("203.0.113.9:5000", Some("198.51.100.7"))),
            "203.0.113.9"
        );
        assert_eq!(
            trusting.client_ip(&request("[::ffff:203.0.113.9]:5000", None)),
            "203.0.113.9"
        );
    }

    #[test]
    fn a_flood_of_distinct_keys_stays_bounded() {
        let config = RateLimitConfig {
            per_token: Rate::parse("1/h").unwrap(),
            ..RateLimitConfig::default()
        };
        let limiter = limiter(config);
        let now = Instant::now();
        for index in 0..(MAX_BUCKETS + 10) {
            let _ = limiter.take(&[(Scope::Token, format!("t{index}"))], now);
        }
        let tables = limiter.tables.lock().unwrap();
        assert!(
            tables.buckets.len() <= MAX_BUCKETS + 1,
            "{}",
            tables.buckets.len()
        );
    }
}
