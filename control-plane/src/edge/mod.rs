//! The StarMail mail edge: the one public SMTP endpoint (port 25) every
//! tenant domain's MX points at. It speaks just enough SMTP to learn a
//! transaction's first recipient domain, then hands the transaction to the
//! cell that owns that domain, on the tenant network, prefixed with a PROXY
//! protocol v2 header so the cell sees (and runs SPF, DNSBL and rate limits
//! on) the real client address. It stores nothing: replies to MAIL, RCPT
//! and DATA after the hand-over are the cell's own.
//!
//! The route table (domain to cell) comes from the control plane
//! (`GET /internal/v1/mail-routes`, `STARMAIL_EDGE_TOKEN`) and is refreshed
//! in the background; the edge holds no database or Docker access.

use std::{
    collections::HashMap,
    env, io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};

use serde::Deserialize;
use tokio::{
    io::{
        AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader,
    },
    net::TcpListener,
    sync::Semaphore,
    time::timeout,
};
use tracing::{debug, info, warn};

/// RFC 5321 allows 512 bytes for a command line; SMTPUTF8 addresses and
/// parameters make some clients send more.
const MAX_LINE: usize = 4096;
const MAX_REPLY_LINES: usize = 64;
const MAX_RECIPIENTS: usize = 100;
const MAX_ERRORS: u32 = 10;
/// RFC 5321 section 4.5.3.2: at least five minutes for a command.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(300);
/// Each block of message data (RFC 5321: three minutes).
const DATA_TIMEOUT: Duration = Duration::from_secs(180);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_REPLY_TIMEOUT: Duration = Duration::from_secs(300);
/// The cell's reply after the end of data (RFC 5321: ten minutes).
const UPSTREAM_DATA_TIMEOUT: Duration = Duration::from_secs(600);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------- config

pub struct EdgeConfig {
    pub bind: SocketAddr,
    /// The name in the greeting and EHLO reply: the MX host.
    pub hostname: String,
    pub routes_url: String,
    pub token: String,
    /// STARTTLS, when a certificate is configured.
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub max_connections: usize,
    pub refresh: Duration,
    /// Advertised in EHLO (`SIZE`); a larger message is refused. Cells
    /// enforce their tenant's own, usually smaller, limit.
    pub max_message_bytes: u64,
    /// Where mail clients connect (IMAP, submission, POP3; implicit TLS
    /// with the certificate above).
    pub clients: ClientListeners,
    /// The ports of the cells' own TLS listeners.
    pub cell_ports: CellPorts,
    /// TLS towards the cells' client ports. `None` only in tests (plain).
    pub cell_tls: Option<client::CellTls>,
    /// Where the edge serves its metrics, and their bearer token.
    pub metrics: Option<(SocketAddr, String)>,
    /// `STARMAIL_EDGE_CELL_HOST`: the cell host this edge runs on. Its
    /// route table then names other hosts' cells through their relays.
    pub cell_host: Option<String>,
    /// `STARMAIL_EDGE_RELAY_BIND`: where other hosts' edges reach this
    /// host's cells.
    pub relay: Option<Arc<relay::RelayListener>>,
    /// `STARMAIL_EDGE_RELAY_CERT` and `_KEY`: this edge's relay
    /// certificate, served by its relay and presented to other hosts'.
    pub relay_identity: Option<Arc<relay::RelayIdentity>>,
    /// `STARMAIL_EDGE_RELAY_TOKEN`: optional, shared by every host's edge;
    /// when set, presented to other relays and required from their edges
    /// on top of their certificate.
    pub relay_token: Option<String>,
    /// `STARMAIL_EDGE_RELAY_SOURCES`: which client addresses this relay
    /// accepts in the PROXY header of another host's edge.
    pub relay_sources: relay::RelaySources,
    /// `STARMAIL_SOURCE_URL`: the AGPL source offer, named in the greetings
    /// of the cells' users (SMTP, IMAP, submission, POP3).
    pub source_url: Option<String>,
}

impl EdgeConfig {
    /// The text after the host name in a greeting.
    pub(crate) fn greeting(&self, service: &str) -> String {
        match &self.source_url {
            Some(url) => format!("{service}; source code: {url}"),
            None => service.to_owned(),
        }
    }
}

impl EdgeConfig {
    /// What this edge presents to other hosts' relays.
    pub fn relay_auth(&self) -> relay::RelayAuth<'_> {
        relay::RelayAuth {
            identity: self.relay_identity.as_deref(),
            token: self.relay_token.as_deref(),
        }
    }
}

/// The client listeners the edge offers; each is optional.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientListeners {
    pub imaps: Option<SocketAddr>,
    pub submissions: Option<SocketAddr>,
    pub pop3s: Option<SocketAddr>,
}

/// The ports a cell serves clients on, on its tenant network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellPorts {
    pub imaps: u16,
    pub submissions: u16,
    pub pop3s: u16,
}

impl Default for CellPorts {
    fn default() -> Self {
        Self {
            imaps: 993,
            submissions: 465,
            pop3s: 995,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EdgeConfigError {
    #[error("required environment variable {0} is missing")]
    Missing(&'static str),
    #[error("environment variable {0} is invalid")]
    Invalid(&'static str),
    #[error("TLS certificate or key could not be loaded: {0}")]
    Tls(String),
}

impl EdgeConfig {
    pub fn from_env() -> Result<Self, EdgeConfigError> {
        let var = |name| {
            env::var(name)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let bind = var("STARMAIL_EDGE_BIND")
            .unwrap_or_else(|| "0.0.0.0:2525".to_owned())
            .parse()
            .map_err(|_| EdgeConfigError::Invalid("STARMAIL_EDGE_BIND"))?;
        let hostname = var("STARMAIL_EDGE_HOSTNAME")
            .or_else(|| var("STARMAIL_MAIL_HOSTNAME"))
            .ok_or(EdgeConfigError::Missing("STARMAIL_EDGE_HOSTNAME"))?;
        let hostname = crate::config::parse_hostname(&hostname)
            .ok_or(EdgeConfigError::Invalid("STARMAIL_EDGE_HOSTNAME"))?;
        let routes_url = var("STARMAIL_EDGE_ROUTES_URL")
            .ok_or(EdgeConfigError::Missing("STARMAIL_EDGE_ROUTES_URL"))?;
        let parsed = url::Url::parse(&routes_url)
            .map_err(|_| EdgeConfigError::Invalid("STARMAIL_EDGE_ROUTES_URL"))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(EdgeConfigError::Invalid("STARMAIL_EDGE_ROUTES_URL"));
        }
        let token =
            var("STARMAIL_EDGE_TOKEN").ok_or(EdgeConfigError::Missing("STARMAIL_EDGE_TOKEN"))?;
        if !crate::config::valid_token(&token) {
            return Err(EdgeConfigError::Invalid("STARMAIL_EDGE_TOKEN"));
        }
        let tls = match (var("STARMAIL_EDGE_TLS_CERT"), var("STARMAIL_EDGE_TLS_KEY")) {
            (Some(cert), Some(key)) => Some(load_tls(&cert, &key)?),
            (None, None) => None,
            _ => return Err(EdgeConfigError::Invalid("STARMAIL_EDGE_TLS_CERT")),
        };
        let listener = |name: &'static str| {
            var(name)
                .map(|raw| {
                    raw.parse::<SocketAddr>()
                        .map_err(|_| EdgeConfigError::Invalid(name))
                })
                .transpose()
        };
        let clients = ClientListeners {
            imaps: listener("STARMAIL_EDGE_IMAPS_BIND")?,
            submissions: listener("STARMAIL_EDGE_SUBMISSIONS_BIND")?,
            pop3s: listener("STARMAIL_EDGE_POP3S_BIND")?,
        };
        // Clients send passwords: their ports are TLS-only.
        if clients != ClientListeners::default() && tls.is_none() {
            return Err(EdgeConfigError::Missing("STARMAIL_EDGE_TLS_CERT"));
        }
        let number = |name: &'static str, default: u64, range: std::ops::RangeInclusive<u64>| {
            var(name)
                .map_or(Ok(default), |raw| raw.parse::<u64>())
                .ok()
                .filter(|value| range.contains(value))
                .ok_or(EdgeConfigError::Invalid(name))
        };
        let metrics = match var("STARMAIL_EDGE_METRICS_BIND") {
            None => None,
            Some(raw) => {
                let bind = crate::config::resolve_bind(&raw)
                    .ok_or(EdgeConfigError::Invalid("STARMAIL_EDGE_METRICS_BIND"))?;
                let token = var("STARMAIL_EDGE_METRICS_TOKEN")
                    .or_else(|| var("STARMAIL_METRICS_TOKEN"))
                    .ok_or(EdgeConfigError::Missing("STARMAIL_METRICS_TOKEN"))?;
                if !crate::config::valid_token(&token) {
                    return Err(EdgeConfigError::Invalid("STARMAIL_METRICS_TOKEN"));
                }
                Some((bind, token))
            }
        };
        let cell_host = match var("STARMAIL_EDGE_CELL_HOST") {
            None => None,
            Some(host) if crate::placement::valid_id(&host) => Some(host),
            Some(_) => return Err(EdgeConfigError::Invalid("STARMAIL_EDGE_CELL_HOST")),
        };
        let mut routes_url = parsed;
        if let Some(host) = &cell_host {
            routes_url.query_pairs_mut().append_pair("host", host);
        }
        let routes_url = routes_url.to_string();
        let relay_token = var("STARMAIL_EDGE_RELAY_TOKEN");
        if relay_token
            .as_deref()
            .is_some_and(|token| !crate::config::valid_token(token))
        {
            return Err(EdgeConfigError::Invalid("STARMAIL_EDGE_RELAY_TOKEN"));
        }
        let relay_sources = match var("STARMAIL_EDGE_RELAY_SOURCES").as_deref() {
            None | Some("public") => relay::RelaySources::Public,
            Some("any") => relay::RelaySources::Any,
            Some(_) => return Err(EdgeConfigError::Invalid("STARMAIL_EDGE_RELAY_SOURCES")),
        };
        let source_url = match var("STARMAIL_SOURCE_URL") {
            None => None,
            Some(raw) => Some(
                crate::config::parse_source_url(&raw)
                    .map_err(|_| EdgeConfigError::Invalid("STARMAIL_SOURCE_URL"))?,
            ),
        };
        // The relay certificate: needed to serve a relay, and to reach
        // cells on other hosts through theirs.
        let relay_bind = listener("STARMAIL_EDGE_RELAY_BIND")?;
        let relay_identity = match (
            var("STARMAIL_EDGE_RELAY_CERT"),
            var("STARMAIL_EDGE_RELAY_KEY"),
        ) {
            (Some(cert), Some(key)) => {
                let name = format!(
                    "{}.relay.starmail.internal",
                    cell_host
                        .as_deref()
                        .unwrap_or(crate::placement::DEFAULT_HOST)
                );
                Some(Arc::new(relay::load_or_generate(&cert, &key, &name)?))
            }
            (None, None) if relay_bind.is_none() => None,
            (None, _) => return Err(EdgeConfigError::Missing("STARMAIL_EDGE_RELAY_CERT")),
            (_, None) => return Err(EdgeConfigError::Missing("STARMAIL_EDGE_RELAY_KEY")),
        };
        let relay = match (relay_bind, &relay_identity) {
            (Some(bind), Some(identity)) => Some(Arc::new(relay::RelayListener {
                bind,
                tls: identity.server_config()?,
                fingerprint: identity.fingerprint.clone(),
            })),
            _ => None,
        };
        Ok(Self {
            cell_host,
            relay,
            relay_identity,
            relay_token,
            relay_sources,
            source_url,
            metrics,
            bind,
            hostname,
            routes_url,
            token,
            tls,
            max_connections: number("STARMAIL_EDGE_MAX_CONNECTIONS", 1000, 1..=100_000)? as usize,
            refresh: Duration::from_secs(number("STARMAIL_EDGE_REFRESH_SECS", 15, 1..=600)?),
            max_message_bytes: number(
                "STARMAIL_EDGE_MAX_MESSAGE_BYTES",
                104_857_600,
                1_048_576..=1_073_741_824,
            )?,
            clients,
            cell_ports: CellPorts::default(),
            cell_tls: Some(client::CellTls::new()),
        })
    }
}

fn load_tls(cert: &str, key: &str) -> Result<Arc<rustls::ServerConfig>, EdgeConfigError> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let certs = CertificateDer::pem_file_iter(cert)
        .and_then(|iter| iter.collect::<Result<Vec<_>, _>>())
        .map_err(|error| EdgeConfigError::Tls(error.to_string()))?;
    if certs.is_empty() {
        return Err(EdgeConfigError::Tls("no certificate in the file".into()));
    }
    let key = PrivateKeyDer::from_pem_file(key)
        .map_err(|error| EdgeConfigError::Tls(error.to_string()))?;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| EdgeConfigError::Tls(error.to_string()))?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|error| EdgeConfigError::Tls(error.to_string()))?;
    Ok(Arc::new(config))
}

pub mod client;
pub mod metrics;
pub mod relay;

use metrics::METRICS;

// ---------------------------------------------------------------- routes

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// The cell's SMTP address (`host:port`), the SHA-256 of its
    /// certificate, pinned when the edge opens TLS to the cell, and the
    /// relay of the cell's host when that is another host.
    Deliver(String, Option<String>, Option<Arc<relay::Relay>>),
    /// The tenant is suspended or its cell is not ready: try again later.
    Defer,
}

/// Domain to route; `None` until the first successful fetch. Next to it,
/// the relays of the other hosts, by the SHA-256 of their certificate: the
/// edges this host's relay accepts.
#[derive(Default)]
pub struct Routes {
    table: RwLock<Option<Arc<HashMap<String, Route>>>>,
    peers: RwLock<Arc<HashMap<String, String>>>,
}

impl Routes {
    /// Replaces the relay peers: certificate SHA-256 (hex) to host id.
    pub fn replace_peers(&self, peers: HashMap<String, String>) {
        *self
            .peers
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::new(peers);
    }

    /// The host whose relay certificate has this SHA-256, if it is another
    /// registered host.
    pub(crate) fn peer(&self, fingerprint: &str) -> Option<String> {
        self.peers
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(fingerprint)
            .cloned()
    }

    pub fn replace(&self, table: HashMap<String, Route>) {
        *self
            .table
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(table));
    }

    pub(crate) fn snapshot(&self) -> Option<Arc<HashMap<String, Route>>> {
        self.table
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

#[derive(Deserialize)]
struct RoutesResponse {
    data: Vec<RouteEntry>,
    /// The other hosts' relays, with `?host=`.
    #[serde(default, rename = "relayPeers")]
    relay_peers: Vec<PeerEntry>,
}

#[derive(Deserialize)]
struct PeerEntry {
    host: String,
    fingerprint: String,
}

/// The relay peers of a route table response: certificate SHA-256 to host.
fn parse_peers(body: &[u8]) -> Result<HashMap<String, String>, serde_json::Error> {
    let response: RoutesResponse = serde_json::from_slice(body)?;
    Ok(response
        .relay_peers
        .into_iter()
        .filter(|peer| crate::cell_tls::valid_fingerprint(&peer.fingerprint))
        .map(|peer| (peer.fingerprint.to_ascii_lowercase(), peer.host))
        .collect())
}

#[derive(Deserialize)]
struct RouteEntry {
    domain: String,
    action: String,
    upstream: Option<String>,
    #[serde(rename = "tlsFingerprint")]
    tls_fingerprint: Option<String>,
    via: Option<RelayEntry>,
}

#[derive(Deserialize)]
struct RelayEntry {
    host: String,
    address: String,
    fingerprint: String,
}

fn parse_routes(body: &[u8]) -> Result<HashMap<String, Route>, serde_json::Error> {
    let response: RoutesResponse = serde_json::from_slice(body)?;
    Ok(response
        .data
        .into_iter()
        .map(|entry| {
            let route = match (entry.action.as_str(), entry.upstream) {
                ("deliver", Some(upstream)) => {
                    let pin = entry
                        .tls_fingerprint
                        .filter(|pin| crate::cell_tls::valid_fingerprint(pin));
                    match entry.via {
                        None => Route::Deliver(upstream, pin, None),
                        Some(via) if crate::cell_tls::valid_fingerprint(&via.fingerprint) => {
                            Route::Deliver(
                                upstream,
                                pin,
                                Some(Arc::new(relay::Relay {
                                    host: via.host,
                                    address: via.address,
                                    fingerprint: via.fingerprint,
                                })),
                            )
                        }
                        // A relay that cannot be pinned is not used.
                        Some(_) => Route::Defer,
                    }
                }
                _ => Route::Defer,
            };
            (entry.domain.to_ascii_lowercase(), route)
        })
        .collect())
}

/// Fetch the route table now and then every `refresh`; a failed fetch keeps
/// the last table.
pub async fn refresh_routes(config: Arc<EdgeConfig>, routes: Arc<Routes>) {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            warn!(%error, "mail edge: HTTP client failed to start");
            return;
        }
    };
    let mut last_count = None;
    loop {
        let result = async {
            let response = client
                .get(&config.routes_url)
                .bearer_auth(&config.token)
                .send()
                .await?
                .error_for_status()?;
            let body = response.bytes().await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>((
                parse_routes(&body)?,
                parse_peers(&body)?,
            ))
        }
        .await;
        match result {
            Ok((table, peers)) => {
                METRICS.route_refreshes.inc(&["ok"]);
                routes.replace_peers(peers);
                METRICS.routes_loaded(table.len());
                if last_count != Some(table.len()) {
                    info!(domains = table.len(), "mail edge: routes loaded");
                    last_count = Some(table.len());
                }
                routes.replace(table);
            }
            Err(error) => {
                METRICS.route_refreshes.inc(&["error"]);
                warn!(%error, "mail edge: route refresh failed; keeping the last routes");
            }
        }
        tokio::time::sleep(config.refresh).await;
    }
}

// ---------------------------------------------------------------- server

/// Accept SMTP connections until the listener fails.
pub async fn serve(
    listener: TcpListener,
    config: Arc<EdgeConfig>,
    routes: Arc<Routes>,
) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(config.max_connections));
    loop {
        let (stream, peer) = listener.accept().await?;
        let config = config.clone();
        let routes = routes.clone();
        let permit = slots.clone().try_acquire_owned();
        tokio::spawn(async move {
            let mut stream = stream;
            let Ok(_permit) = permit else {
                let _ = stream
                    .write_all(b"421 4.3.2 Too busy, try again later\r\n")
                    .await;
                return;
            };
            let _ = stream.set_nodelay(true);
            let session = Session::new(Box::new(stream), peer, &config, &routes);
            if let Err(error) = session.run().await {
                debug!(%peer, %error, "mail edge: session ended with an error");
            }
        });
    }
}

pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

struct Upstream {
    target: String,
    stream: BufReader<Box<dyn Io>>,
}

struct Session<'a> {
    client: Option<BufReader<Box<dyn Io>>>,
    peer: SocketAddr,
    config: &'a EdgeConfig,
    routes: &'a Routes,
    tls_active: bool,
    helo: Option<String>,
    /// The client's MAIL command, replayed to the cell at the first
    /// recipient.
    mail: Option<String>,
    upstream: Option<Upstream>,
    recipients: usize,
    accepted: usize,
    errors: u32,
}

pub(crate) enum Line {
    Eof,
    TooLong,
    Text(String),
}

enum Next {
    Continue,
    Close,
}

impl<'a> Session<'a> {
    fn new(
        stream: Box<dyn Io>,
        peer: SocketAddr,
        config: &'a EdgeConfig,
        routes: &'a Routes,
    ) -> Self {
        Self {
            client: Some(BufReader::new(stream)),
            peer,
            config,
            routes,
            tls_active: false,
            helo: None,
            mail: None,
            upstream: None,
            recipients: 0,
            accepted: 0,
            errors: 0,
        }
    }

    fn client(&mut self) -> &mut BufReader<Box<dyn Io>> {
        self.client
            .as_mut()
            .expect("client stream present outside STARTTLS")
    }

    async fn reply(&mut self, text: &str) -> io::Result<()> {
        let client = self.client().get_mut();
        client.write_all(text.as_bytes()).await?;
        client.write_all(b"\r\n").await?;
        client.flush().await
    }

    async fn run(mut self) -> io::Result<()> {
        let greeting = format!(
            "220 {} {}",
            self.config.hostname,
            self.config.greeting("ESMTP StarMail")
        );
        self.reply(&greeting).await?;
        loop {
            let line = match timeout(COMMAND_TIMEOUT, read_line(self.client(), MAX_LINE)).await {
                Err(_) => {
                    let _ = self
                        .reply("421 4.4.2 Idle timeout, closing connection")
                        .await;
                    break;
                }
                Ok(line) => line?,
            };
            let line = match line {
                Line::Eof => break,
                Line::TooLong => {
                    let _ = self.reply("500 5.5.2 Line too long").await;
                    break;
                }
                Line::Text(line) => line,
            };
            match self.command(&line).await? {
                Next::Continue => {}
                Next::Close => break,
            }
            if self.errors >= MAX_ERRORS {
                let _ = self
                    .reply("421 4.7.0 Too many errors, closing connection")
                    .await;
                break;
            }
        }
        self.end_transaction().await;
        Ok(())
    }

    async fn error(&mut self, text: &str) -> io::Result<Next> {
        self.errors += 1;
        self.reply(text).await?;
        Ok(Next::Continue)
    }

    async fn command(&mut self, line: &str) -> io::Result<Next> {
        let (verb, argument) = match line.split_once(' ') {
            Some((verb, argument)) => (verb, argument.trim()),
            None => (line, ""),
        };
        match verb.to_ascii_uppercase().as_str() {
            "EHLO" | "HELO" if argument.is_empty() || argument.len() > 255 => {
                self.error("501 5.5.4 Syntax: EHLO hostname").await
            }
            "EHLO" => {
                self.end_transaction().await;
                self.helo = Some(argument.to_owned());
                let mut lines = vec![
                    format!("{} Hello", self.config.hostname),
                    format!("SIZE {}", self.config.max_message_bytes),
                    "8BITMIME".to_owned(),
                    "SMTPUTF8".to_owned(),
                    "ENHANCEDSTATUSCODES".to_owned(),
                ];
                if self.config.tls.is_some() && !self.tls_active {
                    lines.push("STARTTLS".to_owned());
                }
                let last = lines.len() - 1;
                let text = lines
                    .iter()
                    .enumerate()
                    .map(|(index, line)| {
                        format!("250{}{line}", if index == last { ' ' } else { '-' })
                    })
                    .collect::<Vec<_>>()
                    .join("\r\n");
                self.reply(&text).await?;
                Ok(Next::Continue)
            }
            "HELO" => {
                self.end_transaction().await;
                self.helo = Some(argument.to_owned());
                let text = format!("250 {}", self.config.hostname);
                self.reply(&text).await?;
                Ok(Next::Continue)
            }
            "STARTTLS" => self.starttls().await,
            "MAIL" => self.mail_from(line, argument).await,
            "RCPT" => self.rcpt_to(line, argument).await,
            "DATA" => self.data().await,
            "RSET" => {
                self.end_transaction().await;
                self.reply("250 2.0.0 OK").await?;
                Ok(Next::Continue)
            }
            "NOOP" => {
                self.reply("250 2.0.0 OK").await?;
                Ok(Next::Continue)
            }
            "QUIT" => {
                self.reply("221 2.0.0 Bye").await?;
                Ok(Next::Close)
            }
            "VRFY" => {
                self.reply("252 2.5.0 Cannot verify the user, but will accept the message")
                    .await?;
                Ok(Next::Continue)
            }
            "HELP" => {
                self.reply("214 2.0.0 See RFC 5321").await?;
                Ok(Next::Continue)
            }
            "AUTH" => {
                self.error("503 5.5.1 Authentication is not offered on this port")
                    .await
            }
            "BDAT" | "EXPN" | "ETRN" | "TURN" => {
                self.error("502 5.5.1 Command not implemented").await
            }
            _ => self.error("500 5.5.2 Command unrecognized").await,
        }
    }

    async fn starttls(&mut self) -> io::Result<Next> {
        let Some(tls) = self.config.tls.clone() else {
            return self.error("502 5.5.1 STARTTLS is not available").await;
        };
        if self.tls_active {
            return self.error("503 5.5.1 TLS already active").await;
        }
        // Commands sent after STARTTLS before the handshake would be read
        // as if they came over TLS (CVE-2011-0411): refuse them.
        if !self.client().buffer().is_empty() {
            let _ = self
                .reply("501 5.5.4 Commands may not follow STARTTLS")
                .await;
            return Ok(Next::Close);
        }
        self.reply("220 2.0.0 Ready to start TLS").await?;
        let plain = self.client.take().expect("client stream").into_inner();
        let acceptor = tokio_rustls::TlsAcceptor::from(tls);
        let stream = match timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(plain)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "TLS handshake")),
        };
        self.client = Some(BufReader::new(Box::new(stream)));
        self.tls_active = true;
        self.helo = None;
        self.end_transaction().await;
        Ok(Next::Continue)
    }

    async fn mail_from(&mut self, line: &str, argument: &str) -> io::Result<Next> {
        if self.helo.is_none() {
            return self.error("503 5.5.1 Send EHLO first").await;
        }
        if self.mail.is_some() {
            return self.error("503 5.5.1 Sender already given").await;
        }
        if !starts_with_ignore_case(argument, "FROM:") || !argument.contains('<') {
            return self.error("501 5.5.4 Syntax: MAIL FROM:<address>").await;
        }
        if declared_size(argument).is_some_and(|size| size > self.config.max_message_bytes) {
            return self.error("552 5.3.4 Message too big").await;
        }
        self.mail = Some(line.to_owned());
        self.reply("250 2.1.0 OK").await?;
        Ok(Next::Continue)
    }

    async fn rcpt_to(&mut self, line: &str, argument: &str) -> io::Result<Next> {
        if self.mail.is_none() {
            return self.error("503 5.5.1 Send MAIL first").await;
        }
        if !starts_with_ignore_case(argument, "TO:") {
            return self.error("501 5.5.4 Syntax: RCPT TO:<address>").await;
        }
        let Some(domain) = recipient_domain(&argument[3..]) else {
            return self.error("501 5.1.3 Bad recipient address syntax").await;
        };
        if self.recipients >= MAX_RECIPIENTS {
            self.reply("452 4.5.3 Too many recipients").await?;
            return Ok(Next::Continue);
        }
        let Some(table) = self.routes.snapshot() else {
            METRICS.recipients.inc(&["no_routes"]);
            self.reply("451 4.3.0 Temporarily unable to accept mail, try again later")
                .await?;
            return Ok(Next::Continue);
        };
        let target = match table.get(&domain) {
            None => {
                METRICS.recipients.inc(&["unknown_domain"]);
                info!(peer = %self.peer.ip(), %domain, "mail edge: recipient domain not served");
                return self
                    .error("550 5.1.2 Recipient domain is not served here")
                    .await;
            }
            Some(Route::Defer) => {
                METRICS.recipients.inc(&["deferred"]);
                self.reply("451 4.3.2 Recipient temporarily unavailable, try again later")
                    .await?;
                return Ok(Next::Continue);
            }
            Some(Route::Deliver(target, _, via)) => (target.clone(), via.clone()),
        };
        let (target, via) = target;
        let open_to = self
            .upstream
            .as_ref()
            .map(|upstream| upstream.target == target);
        match open_to {
            // One transaction goes to one cell: senders deliver the other
            // recipients in another transaction (RFC 5321 section 4.5.3.1.10).
            Some(false) => {
                self.reply("452 4.5.3 Too many recipients for this transaction")
                    .await?;
                return Ok(Next::Continue);
            }
            Some(true) => {}
            None => {
                let helo = self.helo.clone().unwrap_or_else(|| "unknown".to_owned());
                let upstream = match connect(
                    &target,
                    via.as_deref(),
                    self.config.relay_auth(),
                    self.peer,
                    &helo,
                )
                .await
                {
                    Ok(upstream) => upstream,
                    Err(error) => {
                        METRICS.recipients.inc(&["cell_unavailable"]);
                        warn!(%target, %error, "mail edge: cell unreachable");
                        self.reply("451 4.4.1 Recipient server unavailable, try again later")
                            .await?;
                        return Ok(Next::Continue);
                    }
                };
                self.upstream = Some(upstream);
                let mail = self.mail.clone().unwrap_or_default();
                let reply = match self.forward(&mail, UPSTREAM_REPLY_TIMEOUT).await {
                    Ok(reply) => reply,
                    Err(error) => {
                        METRICS.recipients.inc(&["cell_unavailable"]);
                        return self.upstream_failed(error).await;
                    }
                };
                if !reply.starts_with('2') {
                    METRICS.recipients.inc(&["refused"]);
                    // The cell refused the sender: its answer stands for
                    // this recipient, and the next one tries again.
                    self.drop_upstream().await;
                    self.reply(&reply).await?;
                    return Ok(Next::Continue);
                }
            }
        }
        self.recipients += 1;
        let reply = match self.forward(line, UPSTREAM_REPLY_TIMEOUT).await {
            Ok(reply) => reply,
            Err(error) => {
                METRICS.recipients.inc(&["cell_unavailable"]);
                return self.upstream_failed(error).await;
            }
        };
        if reply.starts_with('2') {
            self.accepted += 1;
            METRICS.recipients.inc(&["accepted"]);
        } else {
            // A 4xx is the cell's own temporary refusal (greylisting,
            // rate limits): the sender retries, not a platform failure.
            METRICS.recipients.inc(&["refused"]);
        }
        self.reply(&reply).await?;
        Ok(Next::Continue)
    }

    async fn data(&mut self) -> io::Result<Next> {
        if self.mail.is_none() {
            return self.error("503 5.5.1 Send MAIL first").await;
        }
        if self.accepted == 0 || self.upstream.is_none() {
            return self.error("554 5.5.1 No valid recipients").await;
        }
        let reply = match self.forward("DATA", UPSTREAM_REPLY_TIMEOUT).await {
            Ok(reply) => reply,
            Err(error) => {
                METRICS.messages.inc(&["failed"]);
                return self.upstream_failed(error).await;
            }
        };
        self.reply(&reply).await?;
        if !reply.starts_with("354") {
            self.end_transaction().await;
            return Ok(Next::Continue);
        }
        let limit = self.config.max_message_bytes;
        let mut scanner = DataEnd::default();
        let mut size = 0_u64;
        let mut too_big = false;
        loop {
            let chunk = match timeout(DATA_TIMEOUT, self.client().fill_buf()).await {
                Err(_) => {
                    let _ = self
                        .reply("421 4.4.2 Data timeout, closing connection")
                        .await;
                    return Ok(Next::Close);
                }
                Ok(chunk) => chunk?,
            };
            if chunk.is_empty() {
                return Ok(Next::Close);
            }
            let (length, done) = match scanner.feed(chunk) {
                Some(end) => (end, true),
                None => (chunk.len(), false),
            };
            let bytes = chunk[..length].to_vec();
            self.client().consume(length);
            size += length as u64;
            if size > limit.saturating_add(1024) && !too_big {
                // Dropping the connection mid-data makes the cell discard
                // the message; the rest is read and thrown away.
                too_big = true;
                self.drop_upstream().await;
            }
            if !too_big && let Some(upstream) = self.upstream.as_mut() {
                let written = upstream.stream.get_mut().write_all(&bytes).await;
                if let Err(error) = written {
                    warn!(%error, "mail edge: cell connection lost during data");
                    self.upstream = None;
                }
            }
            if done {
                break;
            }
        }
        let (reply, outcome) = if too_big {
            ("552 5.3.4 Message too big".to_owned(), "refused")
        } else if self.upstream.is_none() {
            (
                "451 4.4.2 Connection to the recipient server lost, try again later".to_owned(),
                "failed",
            )
        } else {
            match self.read_upstream_reply(UPSTREAM_DATA_TIMEOUT).await {
                Ok(reply) if reply.starts_with('2') => (reply, "delivered"),
                Ok(reply) => (reply, "refused"),
                Err(_) => (
                    "451 4.4.2 No answer from the recipient server, try again later".to_owned(),
                    "failed",
                ),
            }
        };
        METRICS.messages.inc(&[outcome]);
        info!(
            peer = %self.peer.ip(),
            upstream = self.upstream.as_ref().map(|upstream| upstream.target.as_str()).unwrap_or("-"),
            recipients = self.accepted,
            bytes = size,
            code = &reply[..3.min(reply.len())],
            "mail edge: message handed over"
        );
        self.reply(&reply).await?;
        self.end_transaction().await;
        Ok(Next::Continue)
    }

    async fn upstream_failed(&mut self, error: io::Error) -> io::Result<Next> {
        warn!(%error, "mail edge: cell connection failed");
        self.end_transaction().await;
        self.reply("451 4.4.2 Connection to the recipient server lost, try again later")
            .await?;
        Ok(Next::Continue)
    }

    async fn forward(&mut self, line: &str, wait: Duration) -> io::Result<String> {
        let upstream = self
            .upstream
            .as_mut()
            .ok_or_else(|| io::Error::other("no cell connection"))?;
        let stream = upstream.stream.get_mut();
        stream.write_all(line.as_bytes()).await?;
        stream.write_all(b"\r\n").await?;
        stream.flush().await?;
        self.read_upstream_reply(wait).await
    }

    async fn read_upstream_reply(&mut self, wait: Duration) -> io::Result<String> {
        let upstream = self
            .upstream
            .as_mut()
            .ok_or_else(|| io::Error::other("no cell connection"))?;
        read_reply(&mut upstream.stream, wait).await
    }

    async fn drop_upstream(&mut self) {
        if let Some(mut upstream) = self.upstream.take() {
            let _ = timeout(Duration::from_secs(5), async {
                let _ = upstream.stream.get_mut().write_all(b"QUIT\r\n").await;
                let _ = upstream.stream.get_mut().shutdown().await;
            })
            .await;
        }
    }

    async fn end_transaction(&mut self) {
        self.drop_upstream().await;
        self.mail = None;
        self.recipients = 0;
        self.accepted = 0;
    }
}

/// Connect to a cell and open an SMTP session there for `peer`. The PROXY
/// header names the cell's own address as the destination, as on a direct
/// connection: the cell's rules key on the local port (port 25 takes mail
/// without authentication), not on the edge's.
async fn connect(
    target: &str,
    via: Option<&relay::Relay>,
    relay_auth: relay::RelayAuth<'_>,
    peer: SocketAddr,
    helo: &str,
) -> io::Result<Upstream> {
    let (stream, destination) = relay::open(target, via, relay_auth).await?;
    let mut upstream = Upstream {
        target: target.to_owned(),
        stream: BufReader::new(stream),
    };
    upstream
        .stream
        .get_mut()
        .write_all(&proxy_v2_header(peer, destination))
        .await?;
    let greeting = read_reply(&mut upstream.stream, UPSTREAM_REPLY_TIMEOUT).await?;
    if !greeting.starts_with("220") {
        return Err(io::Error::other(format!("greeting: {greeting}")));
    }
    upstream
        .stream
        .get_mut()
        .write_all(format!("EHLO {helo}\r\n").as_bytes())
        .await?;
    let reply = read_reply(&mut upstream.stream, UPSTREAM_REPLY_TIMEOUT).await?;
    if !reply.starts_with("250") {
        return Err(io::Error::other(format!("EHLO: {reply}")));
    }
    Ok(upstream)
}

/// One line without its line ending, at most `max` bytes.
pub(crate) async fn read_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> io::Result<Line> {
    let mut buffer = Vec::new();
    (&mut *reader)
        .take(max as u64 + 2)
        .read_until(b'\n', &mut buffer)
        .await?;
    if buffer.is_empty() {
        return Ok(Line::Eof);
    }
    if !buffer.ends_with(b"\n") {
        return Ok(if buffer.len() > max {
            Line::TooLong
        } else {
            Line::Eof
        });
    }
    buffer.pop();
    if buffer.ends_with(b"\r") {
        buffer.pop();
    }
    Ok(Line::Text(String::from_utf8_lossy(&buffer).into_owned()))
}

/// A complete (possibly multi-line) SMTP reply, lines joined with CRLF.
pub(crate) async fn read_reply<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    wait: Duration,
) -> io::Result<String> {
    timeout(wait, async {
        let mut lines = Vec::new();
        loop {
            let line = match read_line(reader, MAX_LINE).await? {
                Line::Text(line) => line,
                Line::Eof => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "reply")),
                Line::TooLong => return Err(io::Error::other("reply line too long")),
            };
            let valid = line.len() >= 3 && line.as_bytes()[..3].iter().all(u8::is_ascii_digit);
            if !valid || lines.len() >= MAX_REPLY_LINES {
                return Err(io::Error::other("malformed reply"));
            }
            let last = line.as_bytes().get(3) != Some(&b'-');
            lines.push(line);
            if last {
                return Ok(lines.join("\r\n"));
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "reply"))?
}

pub(crate) fn starts_with_ignore_case(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

/// The `SIZE=` parameter of a MAIL command.
fn declared_size(argument: &str) -> Option<u64> {
    let parameters = &argument[argument.find('>')? + 1..];
    parameters.split_whitespace().find_map(|parameter| {
        let (key, value) = parameter.split_once('=')?;
        key.eq_ignore_ascii_case("SIZE")
            .then(|| value.parse().ok())?
    })
}

/// The lowercase domain of a RCPT path (`<user@domain>` with optional
/// parameters after it); `None` when it has none.
fn recipient_domain(path: &str) -> Option<String> {
    let path = path.trim_start();
    let address = path.strip_prefix('<')?;
    let address = &address[..address.find('>')?];
    let (_, domain) = address.rsplit_once('@')?;
    let domain = domain.trim_end_matches('.').to_lowercase();
    let valid = !domain.is_empty()
        && domain.len() <= 253
        && !domain.starts_with('[')
        && domain
            .chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '.');
    valid.then_some(domain)
}

/// A PROXY protocol v2 header for a TCP connection from `source` to
/// `destination` (IPv4-mapped addresses are sent as IPv4).
pub(crate) fn proxy_v2_header(source: SocketAddr, destination: SocketAddr) -> Vec<u8> {
    const SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
    let canonical = |ip: IpAddr| match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    let mut header = SIGNATURE.to_vec();
    header.push(0x21); // version 2, PROXY
    match (canonical(source.ip()), canonical(destination.ip())) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            header.push(0x11); // TCP over IPv4
            header.extend_from_slice(&12u16.to_be_bytes());
            header.extend_from_slice(&src.octets());
            header.extend_from_slice(&dst.octets());
        }
        (src, dst) => {
            let as_v6 = |ip: IpAddr| match ip {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            };
            header.push(0x21); // TCP over IPv6
            header.extend_from_slice(&36u16.to_be_bytes());
            header.extend_from_slice(&as_v6(src).octets());
            header.extend_from_slice(&as_v6(dst).octets());
        }
    }
    header.extend_from_slice(&source.port().to_be_bytes());
    header.extend_from_slice(&destination.port().to_be_bytes());
    header
}

/// Finds the end of message data, `CRLF.CRLF` (or `.CRLF` first thing),
/// across chunk boundaries.
struct DataEnd {
    /// How much of `\r\n.\r\n` the last bytes matched.
    matched: usize,
}

impl Default for DataEnd {
    fn default() -> Self {
        // Data starts as if after a line ending.
        Self { matched: 2 }
    }
}

impl DataEnd {
    const END: &'static [u8] = b"\r\n.\r\n";

    /// The length of the chunk up to and including the end of data, if it
    /// is in this chunk.
    fn feed(&mut self, chunk: &[u8]) -> Option<usize> {
        for (index, byte) in chunk.iter().enumerate() {
            self.matched = if *byte == Self::END[self.matched] {
                self.matched + 1
            } else if *byte == b'\r' {
                1
            } else {
                0
            };
            if self.matched == Self::END.len() {
                return Some(index + 1);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpStream;

    use super::*;

    #[test]
    fn recipient_domains() {
        assert_eq!(
            recipient_domain("<a@Example.COM>"),
            Some("example.com".into())
        );
        assert_eq!(
            recipient_domain(" <a@example.com.> NOTIFY=NEVER"),
            Some("example.com".into())
        );
        assert_eq!(
            recipient_domain("<@relay.example:a@example.com>"),
            Some("example.com".into())
        );
        assert_eq!(
            recipient_domain("<\"a@b\"@example.com>"),
            Some("example.com".into())
        );
        assert_eq!(recipient_domain("<postmaster>"), None);
        assert_eq!(recipient_domain("a@example.com"), None);
        assert_eq!(recipient_domain("<a@[192.0.2.1]>"), None);
        assert_eq!(recipient_domain("<a@exa mple.com>"), None);
        assert_eq!(recipient_domain("<a@ex/ample.com>"), None);
    }

    #[test]
    fn sizes() {
        assert_eq!(
            declared_size("FROM:<a@b.c> SIZE=1000 BODY=8BITMIME"),
            Some(1000)
        );
        assert_eq!(declared_size("FROM:<a@b.c> size=7"), Some(7));
        assert_eq!(declared_size("FROM:<a@b.c>"), None);
        assert_eq!(declared_size("FROM:<a@b.c> SIZE=x"), None);
    }

    fn test_config() -> EdgeConfig {
        EdgeConfig {
            metrics: None,
            bind: "127.0.0.1:0".parse().unwrap(),
            hostname: "mx.starmail.test".into(),
            routes_url: "http://unused".into(),
            token: "x".repeat(32),
            tls: None,
            max_connections: 4,
            refresh: Duration::from_secs(60),
            max_message_bytes: 1_048_576,
            clients: ClientListeners::default(),
            cell_ports: CellPorts::default(),
            cell_tls: None,
            cell_host: None,
            relay: None,
            relay_identity: None,
            relay_token: None,
            relay_sources: relay::RelaySources::Any,
            source_url: None,
        }
    }

    #[test]
    fn greetings_name_the_source_offer() {
        let mut config = test_config();
        assert_eq!(config.greeting("ESMTP StarMail"), "ESMTP StarMail");
        config.source_url = Some("https://source.example/starmail".into());
        assert_eq!(
            config.greeting("ESMTP StarMail"),
            "ESMTP StarMail; source code: https://source.example/starmail"
        );
    }

    #[test]
    fn proxy_headers() {
        let header = proxy_v2_header(
            "203.0.113.7:40000".parse().unwrap(),
            "172.23.0.2:25".parse().unwrap(),
        );
        assert_eq!(
            header,
            b"\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c\xcb\x00\x71\x07\xac\x17\x00\x02\x9c\x40\x00\x19"
        );
        let mapped = proxy_v2_header(
            "[::ffff:203.0.113.7]:40000".parse().unwrap(),
            "[::ffff:172.23.0.2]:25".parse().unwrap(),
        );
        assert_eq!(mapped, header);
        let v6 = proxy_v2_header(
            "[2001:db8::1]:1".parse().unwrap(),
            "[2001:db8::2]:25".parse().unwrap(),
        );
        assert_eq!(v6[13], 0x21);
        assert_eq!(&v6[14..16], &36u16.to_be_bytes());
        assert_eq!(v6.len(), 16 + 36);
    }

    #[test]
    fn end_of_data() {
        let mut scanner = DataEnd::default();
        assert_eq!(scanner.feed(b".\r\n"), Some(3));
        let mut scanner = DataEnd::default();
        assert_eq!(scanner.feed(b"Subject: x\r\n\r\nbody\r\n.."), None);
        assert_eq!(scanner.feed(b"\r\n.\r"), None);
        assert_eq!(scanner.feed(b"\nQUIT\r\n"), Some(1));
        let mut scanner = DataEnd::default();
        assert_eq!(scanner.feed(b"a\r\r\n.\r\nrest"), Some(7));
        let mut scanner = DataEnd::default();
        assert_eq!(scanner.feed(b"a\n.\nb\r\n.x\r\n"), None);
    }

    #[test]
    fn routes_parse() {
        let table = parse_routes(
            br#"{"data":[{"domain":"A.example","action":"deliver","upstream":"cell-a:25"},
                {"domain":"b.example","action":"defer"},
                {"domain":"c.example","action":"deliver"}]}"#,
        )
        .unwrap();
        assert_eq!(
            table["a.example"],
            Route::Deliver("cell-a:25".into(), None, None)
        );
        assert_eq!(table["b.example"], Route::Defer);
        assert_eq!(table["c.example"], Route::Defer);
    }

    /// A fake cell: checks the PROXY header, then answers like an MTA and
    /// records what it was sent.
    async fn fake_cell(listener: TcpListener, log: Arc<tokio::sync::Mutex<Vec<String>>>) {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let log = log.clone();
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut header = [0u8; 28];
                stream.read_exact(&mut header).await.unwrap();
                log.lock().await.push(format!(
                    "proxy-dst-port {}",
                    u16::from_be_bytes([header[26], header[27]])
                ));
                log.lock().await.push(format!(
                    "proxy {}",
                    IpAddr::from([header[16], header[17], header[18], header[19]])
                ));
                stream
                    .get_mut()
                    .write_all(b"220 cell ESMTP\r\n")
                    .await
                    .unwrap();
                loop {
                    let Line::Text(line) = read_line(&mut stream, MAX_LINE).await.unwrap() else {
                        return;
                    };
                    log.lock().await.push(line.clone());
                    let reply: &[u8] = match line
                        .split(' ')
                        .next()
                        .unwrap()
                        .to_ascii_uppercase()
                        .as_str()
                    {
                        "EHLO" => b"250-cell\r\n250 SIZE 1000\r\n",
                        "MAIL" => b"250 2.1.0 OK\r\n",
                        "RCPT" if line.contains("nobody@") => {
                            b"550 5.1.1 Mailbox does not exist\r\n"
                        }
                        "RCPT" => b"250 2.1.5 OK\r\n",
                        "DATA" => {
                            stream.get_mut().write_all(b"354 go\r\n").await.unwrap();
                            let mut body = Vec::new();
                            loop {
                                let n = stream.read_until(b'\n', &mut body).await.unwrap();
                                if n == 0 || body.ends_with(b"\r\n.\r\n") {
                                    break;
                                }
                            }
                            log.lock()
                                .await
                                .push(format!("body {}", String::from_utf8_lossy(&body).len()));
                            b"250 2.0.0 queued\r\n"
                        }
                        "QUIT" => return,
                        _ => b"500 what\r\n",
                    };
                    stream.get_mut().write_all(reply).await.unwrap();
                }
            });
        }
    }

    async fn exchange(stream: &mut BufReader<TcpStream>, line: &str) -> String {
        if !line.is_empty() {
            stream
                .get_mut()
                .write_all(format!("{line}\r\n").as_bytes())
                .await
                .unwrap();
        }
        read_reply(stream, Duration::from_secs(5)).await.unwrap()
    }

    #[tokio::test]
    async fn routes_a_transaction_to_its_cell() {
        // The counters are shared by the tests running alongside: compare
        // what this test adds, at least.
        let recipients = |outcome: &str| METRICS.recipients.get(&[outcome]);
        let before: Vec<u64> = [
            "accepted",
            "refused",
            "unknown_domain",
            "deferred",
            "cell_unavailable",
        ]
        .iter()
        .map(|outcome| recipients(outcome))
        .collect();
        let delivered = METRICS.messages.get(&["delivered"]);
        let cell = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cell_port = cell.local_addr().unwrap().port();
        let cell_address = cell.local_addr().unwrap().to_string();
        let log = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        tokio::spawn(fake_cell(cell, log.clone()));

        let routes = Arc::new(Routes::default());
        let mut table = HashMap::new();
        table.insert(
            "a.example".to_owned(),
            Route::Deliver(cell_address, None, None),
        );
        table.insert(
            "b.example".to_owned(),
            Route::Deliver("127.0.0.1:9".to_owned(), None, None),
        );
        table.insert("held.example".to_owned(), Route::Defer);
        routes.replace(table);
        let config = Arc::new(EdgeConfig {
            metrics: None,
            bind: "127.0.0.1:0".parse().unwrap(),
            hostname: "mx.starmail.test".into(),
            routes_url: "http://unused".into(),
            token: "x".repeat(32),
            tls: None,
            max_connections: 4,
            refresh: Duration::from_secs(60),
            max_message_bytes: 1_048_576,
            clients: ClientListeners::default(),
            cell_ports: CellPorts::default(),
            cell_tls: None,
            cell_host: None,
            relay: None,
            relay_identity: None,
            relay_token: None,
            relay_sources: relay::RelaySources::Any,
            source_url: None,
        });
        let edge = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_address = edge.local_addr().unwrap();
        tokio::spawn(serve(edge, config, routes));

        let mut client = BufReader::new(TcpStream::connect(edge_address).await.unwrap());
        assert!(
            exchange(&mut client, "")
                .await
                .starts_with("220 mx.starmail.test")
        );
        let ehlo = exchange(&mut client, "EHLO sender.example").await;
        assert!(
            ehlo.contains("SIZE 1048576") && !ehlo.contains("STARTTLS"),
            "{ehlo}"
        );
        assert!(
            exchange(&mut client, "RCPT TO:<a@a.example>")
                .await
                .starts_with("503")
        );
        assert!(
            exchange(&mut client, "MAIL FROM:<s@sender.example> SIZE=99999999")
                .await
                .starts_with("552")
        );
        assert!(
            exchange(&mut client, "MAIL FROM:<s@sender.example>")
                .await
                .starts_with("250")
        );
        assert!(
            exchange(&mut client, "RCPT TO:<x@unknown.example>")
                .await
                .starts_with("550 5.1.2")
        );
        assert!(
            exchange(&mut client, "RCPT TO:<x@held.example>")
                .await
                .starts_with("451")
        );
        assert!(
            exchange(&mut client, "RCPT TO:<nobody@a.example>")
                .await
                .starts_with("550 5.1.1")
        );
        assert!(
            exchange(&mut client, "RCPT TO:<Ann@A.Example>")
                .await
                .starts_with("250 2.1.5")
        );
        assert!(
            exchange(&mut client, "RCPT TO:<x@b.example>")
                .await
                .starts_with("452")
        );
        assert!(exchange(&mut client, "DATA").await.starts_with("354"));
        let done = exchange(&mut client, "Subject: hi\r\n\r\n..dot-stuffed\r\n.").await;
        assert!(done.starts_with("250 2.0.0 queued"), "{done}");
        // A second transaction to a cell that is down is deferred.
        assert!(
            exchange(&mut client, "MAIL FROM:<s@sender.example>")
                .await
                .starts_with("250")
        );
        assert!(
            exchange(&mut client, "RCPT TO:<x@b.example>")
                .await
                .starts_with("451 4.4.1")
        );
        assert!(exchange(&mut client, "DATA").await.starts_with("554"));
        assert!(exchange(&mut client, "QUIT").await.starts_with("221"));

        tokio::time::sleep(Duration::from_millis(100)).await;
        let log = log.lock().await.clone();
        // The PROXY header names the cell's own address, port included.
        assert_eq!(log[0], format!("proxy-dst-port {cell_port}"));
        assert_eq!(log[1], "proxy 127.0.0.1");
        assert_eq!(log[2], "EHLO sender.example");
        assert_eq!(log[3], "MAIL FROM:<s@sender.example>");
        assert_eq!(log[4], "RCPT TO:<nobody@a.example>");
        assert_eq!(log[5], "RCPT TO:<Ann@A.Example>");
        assert_eq!(log[6], "DATA");
        assert!(log[7].starts_with("body "), "{log:?}");
        assert!(
            !log.iter()
                .any(|line| line.contains("b.example") || line.contains("unknown")),
            "{log:?}"
        );
        for (outcome, before) in [
            "accepted",
            "refused",
            "unknown_domain",
            "deferred",
            "cell_unavailable",
        ]
        .iter()
        .zip(before)
        {
            assert!(recipients(outcome) > before, "{outcome} was not counted");
        }
        assert!(METRICS.messages.get(&["delivered"]) > delivered);
    }

    #[tokio::test]
    async fn refuses_without_routes_and_rejects_injection() {
        let routes = Arc::new(Routes::default());
        let config = Arc::new(EdgeConfig {
            metrics: None,
            bind: "127.0.0.1:0".parse().unwrap(),
            hostname: "mx.starmail.test".into(),
            routes_url: "http://unused".into(),
            token: "x".repeat(32),
            tls: None,
            max_connections: 1,
            refresh: Duration::from_secs(60),
            max_message_bytes: 1_048_576,
            clients: ClientListeners::default(),
            cell_ports: CellPorts::default(),
            cell_tls: None,
            cell_host: None,
            relay: None,
            relay_identity: None,
            relay_token: None,
            relay_sources: relay::RelaySources::Any,
            source_url: None,
        });
        let edge = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_address = edge.local_addr().unwrap();
        tokio::spawn(serve(edge, config, routes));
        let mut client = BufReader::new(TcpStream::connect(edge_address).await.unwrap());
        exchange(&mut client, "").await;
        assert!(
            exchange(&mut client, "MAIL FROM:<s@x.example>")
                .await
                .starts_with("503")
        );
        exchange(&mut client, "HELO x.example").await;
        exchange(&mut client, "MAIL FROM:<s@x.example>").await;
        assert!(
            exchange(&mut client, "RCPT TO:<a@a.example>")
                .await
                .starts_with("451 4.3.0")
        );
        assert!(
            exchange(&mut client, "AUTH PLAIN AAAA")
                .await
                .starts_with("503")
        );
        assert!(exchange(&mut client, "STARTTLS").await.starts_with("502"));
        // The single connection slot is taken: a second client is turned away.
        let mut second = BufReader::new(TcpStream::connect(edge_address).await.unwrap());
        assert!(exchange(&mut second, "").await.starts_with("421"));
        let long = format!("NOOP {}", "x".repeat(MAX_LINE + 10));
        assert!(
            exchange(&mut client, &long)
                .await
                .starts_with("500 5.5.2 Line too long")
        );
    }
}
