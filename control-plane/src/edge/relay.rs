//! Edge to edge: reaching a cell on another host.
//!
//! Each host's edge joins the tenant networks of that host's cells only.
//! A connection for a cell elsewhere goes to the edge of the cell's host,
//! over TLS on that edge's relay listener (`STARMAIL_EDGE_RELAY_BIND`),
//! whose certificate the route pins (`via`). TLS is mutual: the asking
//! edge presents its own relay certificate, and the relay accepts only the
//! certificate registered as another host's relay (the route table's
//! `relayPeers`). Each host thus has its own credential, revoked by
//! clearing its relay fingerprint or removing the host. The first line
//! names the cell's address, after an optional shared token (`-` for none):
//!
//! ```text
//! RELAY <token or -> <cell host>:<port>
//! OK <cell address>:<port>        (or ERR <reason>, then the relay hangs up)
//! ```
//!
//! after which the asking edge sends what it would have sent the cell
//! itself: the PROXY header (v2) with the client's address, then SMTP, or
//! TLS pinned to the cell's own certificate for mail clients. The relay is
//! attached to the cell's tenant network, which the cell trusts PROXY
//! headers from, so it does not pass the asking edge's header on as sent:
//! it reads it, and closes the connection when the header is malformed,
//! names another destination than the cell, or names a client address no
//! client of another host's edge can have (the platform's own: loopback,
//! link-local, the cell's address; with `STARMAIL_EDGE_RELAY_SOURCES=public`,
//! the default, any private or reserved address too). Each refusal is
//! logged and counted with the asking host
//! (`starmail_edge_relay_proxy_refused_total`). Then it writes its own
//! header with the checked addresses, and copies bytes both ways.
//!
//! A relay connects only to its own host's cells (routes it holds without
//! a `via`), on their SMTP or client ports.

use std::{io, net::SocketAddr, path::Path, sync::Arc, time::Duration};

use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
use tracing::{debug, info, warn};

use super::{
    EdgeConfig, EdgeConfigError, Io, Line, Route, Routes, TLS_HANDSHAKE_TIMEOUT,
    UPSTREAM_CONNECT_TIMEOUT, client::CellTls, metrics::METRICS, read_line,
};

/// Which client addresses a relay accepts in another host's PROXY header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelaySources {
    /// Public addresses only: the default, for edges that see their
    /// clients' own addresses.
    Public,
    /// Private addresses too: for edges behind a load balancer or NAT that
    /// hides them, and for development.
    Any,
}

/// The relay line is short: a token and an address.
const MAX_RELAY_LINE: usize = 512;
const RELAY_LINE_TIMEOUT: Duration = Duration::from_secs(10);

/// The edge relay of another host, as a route names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relay {
    /// The host's id, for logs and metrics.
    pub host: String,
    /// `host:port` of its relay listener.
    pub address: String,
    /// The SHA-256 of its certificate (hex).
    pub fingerprint: String,
}

/// This edge's relay certificate and key: served by its relay listener and
/// presented to other hosts' relays.
pub struct RelayIdentity {
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    /// The certificate's SHA-256: what the host registers.
    pub fingerprint: String,
}

impl std::fmt::Debug for RelayIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayIdentity")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

/// What an edge presents to another host's relay.
#[derive(Debug, Clone, Copy, Default)]
pub struct RelayAuth<'a> {
    pub identity: Option<&'a RelayIdentity>,
    /// `STARMAIL_EDGE_RELAY_TOKEN`, optional on top of the certificate.
    pub token: Option<&'a str>,
}

/// The relay listener of this edge.
pub struct RelayListener {
    pub bind: SocketAddr,
    pub tls: Arc<rustls::ServerConfig>,
    /// The SHA-256 of the listener's certificate: what other hosts pin.
    pub fingerprint: String,
}

impl std::fmt::Debug for RelayListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayListener")
            .field("bind", &self.bind)
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// The relay certificate and key at these paths, made (self-signed, for
/// `name`) when neither exists yet. Keep them on a volume: other hosts pin
/// the certificate and accept it from this edge.
pub fn load_or_generate(
    cert: &str,
    key: &str,
    name: &str,
) -> Result<RelayIdentity, EdgeConfigError> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let tls_error = |error: &dyn std::fmt::Display| EdgeConfigError::Tls(error.to_string());
    match (Path::new(cert).exists(), Path::new(key).exists()) {
        (true, true) => {}
        (false, false) => {
            let identity = generate(name).map_err(|error| tls_error(&error))?;
            std::fs::write(cert, &identity.0).map_err(|error| tls_error(&error))?;
            write_private(key, &identity.1).map_err(|error| tls_error(&error))?;
            info!(cert, "mail edge: relay certificate generated");
        }
        _ => {
            return Err(EdgeConfigError::Tls(
                "only one of the relay certificate and key exists".into(),
            ));
        }
    }
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(|iter| iter.collect::<Result<Vec<_>, _>>())
        .map_err(|error| tls_error(&error))?;
    let first = chain
        .first()
        .ok_or_else(|| EdgeConfigError::Tls("no certificate in the relay file".into()))?;
    let fingerprint = crate::cell_tls::fingerprint(first);
    let key = PrivateKeyDer::from_pem_file(key).map_err(|error| tls_error(&error))?;
    Ok(RelayIdentity {
        chain,
        key,
        fingerprint,
    })
}

impl RelayIdentity {
    /// The relay listener's TLS: this certificate, and a client certificate
    /// required from every asking edge. Which certificates are accepted is
    /// decided after the handshake, against the current relay peers.
    pub fn server_config(&self) -> Result<Arc<rustls::ServerConfig>, EdgeConfigError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|error| EdgeConfigError::Tls(error.to_string()))?
            .with_client_cert_verifier(Arc::new(AnyClientCertificate { provider }))
            .with_single_cert(self.chain.clone(), self.key.clone_key())
            .map_err(|error| EdgeConfigError::Tls(error.to_string()))?;
        Ok(Arc::new(config))
    }
}

/// Requires a client certificate and checks the handshake's signatures with
/// it; the certificate itself is checked against the relay peers once the
/// handshake is done (there is no chain: the SHA-256 is the identity).
#[derive(Debug)]
struct AnyClientCertificate {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::server::danger::ClientCertVerifier for AnyClientCertificate {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn generate(name: &str) -> Result<(String, String), rcgen::Error> {
    use chrono::Datelike;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = rcgen::CertificateParams::new(vec![name.to_owned()])?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    let year = chrono::Utc::now().year();
    params.not_before = rcgen::date_time_ymd(year - 1, 1, 1);
    params.not_after = rcgen::date_time_ymd(year + 10, 1, 1);
    let certificate = params.self_signed(&key)?;
    Ok((certificate.pem(), key.serialize_pem()))
}

fn write_private(path: &str, contents: &str) -> io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(contents.as_bytes())
}

/// Open a connection towards `target` (`host:port`): directly, or through
/// `relay`. Returns the stream and the cell's address (the destination the
/// PROXY header names).
pub(crate) async fn open(
    target: &str,
    relay: Option<&Relay>,
    auth: RelayAuth<'_>,
) -> io::Result<(Box<dyn Io>, SocketAddr)> {
    let Some(relay) = relay else {
        let stream = timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(target))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect"))??;
        let _ = stream.set_nodelay(true);
        let destination = stream.peer_addr()?;
        return Ok((Box::new(stream), destination));
    };
    let identity = auth.identity.ok_or_else(|| {
        io::Error::other("this edge has no relay certificate (STARMAIL_EDGE_RELAY_CERT)")
    })?;
    let token = auth.token.unwrap_or("-");
    let tls = CellTls::new()
        .pinned_with_identity(
            &relay.fingerprint,
            identity.chain.clone(),
            identity.key.clone_key(),
        )
        .ok_or_else(|| io::Error::other("invalid relay pin"))?;
    let stream = timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(&relay.address))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "relay connect"))??;
    let _ = stream.set_nodelay(true);
    let name = relay
        .address
        .rsplit_once(':')
        .map_or(relay.address.as_str(), |(host, _)| host)
        .trim_matches(['[', ']']);
    let name = rustls::pki_types::ServerName::try_from(name.to_owned())
        .map_err(|_| io::Error::other("invalid relay host name"))?;
    let connector = tokio_rustls::TlsConnector::from(tls);
    let stream = timeout(TLS_HANDSHAKE_TIMEOUT, connector.connect(name, stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "relay TLS handshake"))??;
    let mut stream = BufReader::new(stream);
    stream
        .get_mut()
        .write_all(format!("RELAY {token} {target}\r\n").as_bytes())
        .await?;
    stream.get_mut().flush().await?;
    let reply = match timeout(RELAY_LINE_TIMEOUT, read_line(&mut stream, MAX_RELAY_LINE)).await {
        Ok(Ok(Line::Text(line))) => line,
        Ok(Err(error)) => return Err(error),
        _ => return Err(io::Error::other("the relay did not answer")),
    };
    let Some(destination) = reply
        .strip_prefix("OK ")
        .and_then(|address| address.parse::<SocketAddr>().ok())
    else {
        METRICS.relayed.inc(&[&relay.host, "refused"]);
        return Err(io::Error::other(format!(
            "the relay of {} refused: {reply}",
            relay.host
        )));
    };
    METRICS.relayed.inc(&[&relay.host, "opened"]);
    // The reader stays in front: anything after the reply is the cell's.
    Ok((Box::new(stream), destination))
}

/// Accept relay connections from other hosts' edges until the listener
/// fails.
pub async fn serve(
    listener: TcpListener,
    relay: Arc<RelayListener>,
    config: Arc<EdgeConfig>,
    routes: Arc<Routes>,
) -> io::Result<()> {
    // Other hosts pin this certificate: register it on the host
    // (PATCH /v1/platform/cell-hosts/{host}, relayFingerprint).
    info!(
        bind = %relay.bind,
        cell_host = config.cell_host.as_deref().unwrap_or(crate::placement::DEFAULT_HOST),
        fingerprint = %relay.fingerprint,
        "mail edge: relay listening"
    );
    let slots = Arc::new(Semaphore::new(config.max_connections));
    loop {
        let (stream, peer) = listener.accept().await?;
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let (relay, config, routes) = (relay.clone(), config.clone(), routes.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let _ = stream.set_nodelay(true);
            match relay_one(stream, peer, &relay, &config, &routes).await {
                Ok(outcome) => METRICS.relay_accepted.inc(&[outcome]),
                Err(error) => {
                    METRICS.relay_accepted.inc(&["error"]);
                    debug!(%peer, %error, "mail edge: relay connection ended with an error");
                }
            }
        });
    }
}

async fn relay_one(
    stream: TcpStream,
    peer: SocketAddr,
    relay: &RelayListener,
    config: &EdgeConfig,
    routes: &Routes,
) -> io::Result<&'static str> {
    let acceptor = tokio_rustls::TlsAcceptor::from(relay.tls.clone());
    let Ok(Ok(stream)) = timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await else {
        return Ok("handshake_failed");
    };
    // Which host is asking: its certificate must be a registered relay.
    let presented = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|cert| crate::cell_tls::fingerprint(cert));
    let mut stream = BufReader::new(stream);
    let Some(asking) = presented
        .as_deref()
        .filter(|fingerprint| *fingerprint != relay.fingerprint)
        .and_then(|fingerprint| routes.peer(fingerprint))
    else {
        warn!(%peer, fingerprint = ?presented, "mail edge: relay request from an unregistered edge");
        refuse(&mut stream, "unknown edge").await;
        return Ok("unknown_peer");
    };
    let line = match timeout(RELAY_LINE_TIMEOUT, read_line(&mut stream, MAX_RELAY_LINE)).await {
        Ok(Ok(Line::Text(line))) => line,
        _ => return Ok("bad_request"),
    };
    let mut parts = line.splitn(3, ' ');
    let (Some("RELAY"), Some(token), Some(target)) = (parts.next(), parts.next(), parts.next())
    else {
        refuse(&mut stream, "syntax").await;
        return Ok("bad_request");
    };
    // The shared token, when one is configured, on top of the certificate.
    if let Some(expected) = config.relay_token.as_deref()
        && (token.len() != expected.len()
            || !bool::from(token.as_bytes().ct_eq(expected.as_bytes())))
    {
        warn!(%peer, host = %asking, "mail edge: relay request with a wrong token");
        refuse(&mut stream, "unauthorized").await;
        return Ok("unauthorized");
    }
    METRICS.relay_peers.inc(&[&asking]);
    if !allowed(target, config, routes) {
        info!(%peer, host = %asking, target, "mail edge: relay request for a cell not on this host");
        refuse(&mut stream, "unknown cell").await;
        return Ok("unknown_cell");
    }
    let cell = match timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(target)).await {
        Ok(Ok(cell)) => cell,
        _ => {
            refuse(&mut stream, "cell unreachable").await;
            return Ok("cell_unavailable");
        }
    };
    let _ = cell.set_nodelay(true);
    let destination = cell.peer_addr()?;
    stream
        .get_mut()
        .write_all(format!("OK {destination}\r\n").as_bytes())
        .await?;
    stream.get_mut().flush().await?;
    // The asking edge's PROXY header: checked, then written anew.
    let mut client = stream;
    let header = match timeout(RELAY_LINE_TIMEOUT, read_proxy_header(&mut client)).await {
        Ok(Ok(header)) => header,
        Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok("bad_request"),
        Ok(Err(error)) => return Err(error),
        Err(_) => return Ok("bad_request"),
    };
    let refusal = match header {
        None => Err("malformed"),
        Some((source, named)) => {
            check_proxy(source, named, destination, config.relay_sources).map(|()| source)
        }
    };
    let source = match refusal {
        Ok(source) => source,
        Err(reason) => {
            warn!(%peer, host = %asking, reason, source = ?header.map(|(source, _)| source),
                "mail edge: relayed PROXY header refused");
            METRICS.relay_proxy_refused.inc(&[&asking, reason]);
            return Ok("proxy_refused");
        }
    };
    let mut cell = cell;
    cell.write_all(&super::proxy_v2_header(source, destination))
        .await?;
    // Bytes the asking edge sent after its header are in the reader's
    // buffer.
    let buffered = client.buffer().to_vec();
    if !buffered.is_empty() {
        cell.write_all(&buffered).await?;
    }
    let mut client = client.into_inner();
    let _ = tokio::io::copy_bidirectional(&mut client, &mut cell).await;
    Ok("relayed")
}

/// The PROXY v2 header at the start of `reader`: its source and
/// destination, or `None` when it is not one the edge sends (TCP over IPv4
/// or IPv6, no extensions).
async fn read_proxy_header<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<(SocketAddr, SocketAddr)>> {
    use tokio::io::AsyncReadExt;
    let mut head = [0_u8; 16];
    reader.read_exact(&mut head).await?;
    let length = match (head[13], u16::from_be_bytes([head[14], head[15]])) {
        (0x11, 12) => 12,
        (0x21, 36) => 36,
        _ => return Ok(None),
    };
    let mut body = [0_u8; 36];
    reader.read_exact(&mut body[..length]).await?;
    Ok(parse_proxy_v2(&head, &body[..length]))
}

fn parse_proxy_v2(head: &[u8; 16], body: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
    if &head[..12] != SIGNATURE || head[12] != 0x21 {
        return None;
    }
    let port = |at: usize| u16::from_be_bytes([body[at], body[at + 1]]);
    match (head[13], body.len()) {
        (0x11, 12) => {
            let source = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            let destination = Ipv4Addr::new(body[4], body[5], body[6], body[7]);
            Some((
                SocketAddr::new(source.into(), port(8)),
                SocketAddr::new(destination.into(), port(10)),
            ))
        }
        (0x21, 36) => {
            let address = |at: usize| {
                let octets: [u8; 16] = body[at..at + 16].try_into().unwrap_or_default();
                canonical(Ipv6Addr::from(octets).into())
            };
            Some((
                SocketAddr::new(address(0), port(32)),
                SocketAddr::new(address(16), port(34)),
            ))
        }
        _ => None,
    }
}

fn canonical(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4),
        v4 => v4,
    }
}

/// Whether a relayed PROXY header may reach the cell at `destination`: it
/// names that cell, and a client address that a client of another host's
/// edge can have.
fn check_proxy(
    source: SocketAddr,
    named: SocketAddr,
    destination: SocketAddr,
    sources: RelaySources,
) -> Result<(), &'static str> {
    use std::net::IpAddr;
    let destination = SocketAddr::new(canonical(destination.ip()), destination.port());
    if SocketAddr::new(canonical(named.ip()), named.port()) != destination {
        return Err("destination");
    }
    let ip = canonical(source.ip());
    let internal = ip == destination.ip()
        || ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
            IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
        };
    if internal {
        return Err("internal");
    }
    let private = match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && v4.octets()[2] == 0)
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240
        }
        IpAddr::V6(v6) => v6.segments()[0] & 0xfe00 == 0xfc00,
    };
    if private && sources == RelaySources::Public {
        return Err("private");
    }
    Ok(())
}

async fn refuse<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    reason: &str,
) {
    let _ = timeout(Duration::from_secs(5), async {
        let _ = stream
            .get_mut()
            .write_all(format!("ERR {reason}\r\n").as_bytes())
            .await;
        let _ = stream.get_mut().shutdown().await;
    })
    .await;
}

/// Whether `target` is one of this host's cells (a route without a relay)
/// on its SMTP port or one of its client ports.
fn allowed(target: &str, config: &EdgeConfig, routes: &Routes) -> bool {
    let Some((host, port)) = target.rsplit_once(':') else {
        return false;
    };
    let Ok(port) = port.parse::<u16>() else {
        return false;
    };
    let client_ports = [
        config.cell_ports.imaps,
        config.cell_ports.submissions,
        config.cell_ports.pop3s,
    ];
    let Some(table) = routes.snapshot() else {
        return false;
    };
    table.values().any(|route| match route {
        Route::Deliver(upstream, _, None) => {
            upstream.rsplit_once(':').is_some_and(|(cell, smtp)| {
                cell == host && (smtp.parse::<u16>() == Ok(port) || client_ports.contains(&port))
            })
        }
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn config() -> EdgeConfig {
        EdgeConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            hostname: "mx.test".into(),
            routes_url: "http://cp/internal/v1/mail-routes".into(),
            token: "t".into(),
            tls: None,
            max_connections: 10,
            refresh: Duration::from_secs(15),
            max_message_bytes: 1 << 20,
            clients: Default::default(),
            cell_ports: Default::default(),
            cell_tls: None,
            metrics: None,
            cell_host: None,
            relay: None,
            relay_identity: None,
            relay_token: Some("relay-token".into()),
            relay_sources: RelaySources::Public,
            source_url: None,
        }
    }

    fn header(bytes: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
        let head: [u8; 16] = bytes[..16].try_into().unwrap();
        parse_proxy_v2(&head, &bytes[16..])
    }

    #[test]
    fn proxy_headers_the_edge_sends_are_read_back() {
        let source: SocketAddr = "203.0.113.7:40000".parse().unwrap();
        let cell: SocketAddr = "172.23.0.2:25".parse().unwrap();
        let bytes = crate::edge::proxy_v2_header(source, cell);
        assert_eq!(header(&bytes), Some((source, cell)));
        let source6: SocketAddr = "[2001:db8::1]:1".parse().unwrap();
        let bytes = crate::edge::proxy_v2_header(source6, cell);
        assert_eq!(
            header(&bytes),
            Some((
                source6,
                "[::ffff:172.23.0.2]:25".parse::<SocketAddr>().unwrap()
            ))
            .map(|(s, d)| (s, SocketAddr::new(canonical(d.ip()), d.port())))
        );
        // Not a header: another signature, a LOCAL command, extensions.
        let mut bad = crate::edge::proxy_v2_header(source, cell);
        bad[0] = b'X';
        assert_eq!(header(&bad), None);
        let mut local = crate::edge::proxy_v2_header(source, cell);
        local[12] = 0x20;
        assert_eq!(header(&local), None);
    }

    #[test]
    fn relayed_client_addresses_are_checked() {
        let cell: SocketAddr = "172.23.0.2:25".parse().unwrap();
        let check =
            |source: &str, sources| check_proxy(source.parse().unwrap(), cell, cell, sources);
        assert_eq!(check("203.0.113.7:1", RelaySources::Public), Ok(()));
        assert_eq!(check("[2001:db8::1]:1", RelaySources::Public), Ok(()));
        for internal in [
            "127.0.0.1:1",
            "0.0.0.0:1",
            "169.254.1.1:1",
            "224.0.0.1:1",
            "255.255.255.255:1",
            "172.23.0.2:1",
            "[::1]:1",
            "[fe80::1]:1",
            "[::ffff:127.0.0.1]:1",
        ] {
            assert_eq!(
                check(internal, RelaySources::Any),
                Err("internal"),
                "{internal}"
            );
        }
        for private in [
            "10.0.0.1:1",
            "172.16.5.5:1",
            "192.168.1.1:1",
            "100.64.0.1:1",
            "198.18.0.1:1",
            "240.0.0.1:1",
            "[fd00::1]:1",
        ] {
            assert_eq!(
                check(private, RelaySources::Public),
                Err("private"),
                "{private}"
            );
            assert_eq!(check(private, RelaySources::Any), Ok(()), "{private}");
        }
        // Another destination than the cell the relay connected to.
        assert_eq!(
            check_proxy(
                "203.0.113.7:1".parse().unwrap(),
                "172.23.0.3:25".parse().unwrap(),
                cell,
                RelaySources::Public
            ),
            Err("destination")
        );
    }

    #[test]
    fn relays_only_to_local_cells_and_their_ports() {
        let routes = Routes::default();
        let mut table = HashMap::new();
        table.insert(
            "a.example".to_owned(),
            Route::Deliver("cell-a:25".into(), None, None),
        );
        table.insert(
            "b.example".to_owned(),
            Route::Deliver(
                "cell-b:25".into(),
                None,
                Some(Arc::new(Relay {
                    host: "host-b".into(),
                    address: "edge-b:7443".into(),
                    fingerprint: "0".repeat(64),
                })),
            ),
        );
        routes.replace(table);
        let config = config();
        assert!(allowed("cell-a:25", &config, &routes));
        assert!(allowed("cell-a:993", &config, &routes));
        assert!(allowed("cell-a:465", &config, &routes));
        assert!(!allowed("cell-a:8080", &config, &routes));
        assert!(!allowed("cell-b:25", &config, &routes));
        assert!(!allowed("postgres:5432", &config, &routes));
        assert!(!allowed("cell-a", &config, &routes));
        assert!(!allowed("cell-a:25", &config, &Routes::default()));
    }

    /// A fake cell that reads the PROXY header, names its source, then
    /// answers each line with `seen <line>`.
    async fn echo_cell(listener: TcpListener) {
        use tokio::io::AsyncBufReadExt;
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                let Ok(Some((source, _))) = read_proxy_header(&mut stream).await else {
                    return;
                };
                let named = format!("proxy {source}\r\n");
                if stream.get_mut().write_all(named.as_bytes()).await.is_err() {
                    return;
                }
                let mut line = String::new();
                while stream.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let reply = format!("seen {}\r\n", line.trim_end());
                    if stream.get_mut().write_all(reply.as_bytes()).await.is_err() {
                        return;
                    }
                    line.clear();
                }
            });
        }
    }

    #[tokio::test]
    async fn relays_only_for_registered_edges_with_the_pin() {
        use tokio::io::AsyncBufReadExt;
        let dir = std::env::temp_dir().join(format!("starmail-relay-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |name: &str| dir.join(name).to_string_lossy().into_owned();
        // Host b serves the relay; hosts a and c are edges asking it.
        let b = load_or_generate(&path("b.crt"), &path("b.key"), "host-b.relay").unwrap();
        // The same files load again with the same pin.
        assert_eq!(
            load_or_generate(&path("b.crt"), &path("b.key"), "host-b.relay")
                .unwrap()
                .fingerprint,
            b.fingerprint
        );
        let a = load_or_generate(&path("a.crt"), &path("a.key"), "host-a.relay").unwrap();
        let c = load_or_generate(&path("c.crt"), &path("c.key"), "host-c.relay").unwrap();
        assert_ne!(a.fingerprint, c.fingerprint);

        let cell_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cell = cell_listener.local_addr().unwrap();
        tokio::spawn(echo_cell(cell_listener));
        let routes = Arc::new(Routes::default());
        let mut table = HashMap::new();
        table.insert(
            "a.example".to_owned(),
            Route::Deliver(format!("127.0.0.1:{}", cell.port()), None, None),
        );
        routes.replace(table);
        // Host a is registered; host c is not.
        routes.replace_peers(HashMap::from([(
            a.fingerprint.clone(),
            "host-a".to_owned(),
        )]));
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_address = relay_listener.local_addr().unwrap();
        let listener = Arc::new(RelayListener {
            bind: relay_address,
            tls: b.server_config().unwrap(),
            fingerprint: b.fingerprint.clone(),
        });
        let mut relay_config = config();
        relay_config.relay_token = None;
        tokio::spawn(serve(
            relay_listener,
            listener.clone(),
            Arc::new(relay_config),
            routes.clone(),
        ));

        let relay = Relay {
            host: "host-b".into(),
            address: relay_address.to_string(),
            fingerprint: b.fingerprint.clone(),
        };
        let as_a = RelayAuth {
            identity: Some(&a),
            token: None,
        };
        let target = format!("127.0.0.1:{}", cell.port());
        let client: SocketAddr = "203.0.113.7:40000".parse().unwrap();
        let (stream, destination) = open(&target, Some(&relay), as_a).await.unwrap();
        assert_eq!(destination, cell);
        let mut stream = BufReader::new(stream);
        let mut sent = crate::edge::proxy_v2_header(client, destination);
        sent.extend_from_slice(b"EHLO a\r\n");
        stream.get_mut().write_all(&sent).await.unwrap();
        stream.get_mut().flush().await.unwrap();
        let mut reply = String::new();
        stream.read_line(&mut reply).await.unwrap();
        assert_eq!(reply, "proxy 203.0.113.7:40000\r\n");
        reply.clear();
        stream.read_line(&mut reply).await.unwrap();
        assert_eq!(reply, "seen EHLO a\r\n");

        // A registered edge naming a client it cannot have, or another
        // destination: closed before the cell hears anything.
        let refused = |source: &'static str, named: Option<SocketAddr>| {
            let (relay, target) = (relay.clone(), target.clone());
            let a = &a;
            async move {
                let as_a = RelayAuth {
                    identity: Some(a),
                    token: None,
                };
                let (stream, destination) = open(&target, Some(&relay), as_a).await.unwrap();
                let mut stream = BufReader::new(stream);
                let header = crate::edge::proxy_v2_header(
                    source.parse().unwrap(),
                    named.unwrap_or(destination),
                );
                stream.get_mut().write_all(&header).await.unwrap();
                stream.get_mut().write_all(b"EHLO a\r\n").await.unwrap();
                stream.get_mut().flush().await.unwrap();
                let mut reply = String::new();
                matches!(stream.read_line(&mut reply).await, Ok(0) | Err(_))
            }
        };
        assert!(refused("127.0.0.1:1", None).await, "loopback");
        assert!(refused("10.1.2.3:1", None).await, "private, public only");
        assert!(
            refused("203.0.113.7:1", Some("127.0.0.1:1".parse().unwrap())).await,
            "another destination"
        );
        let metrics = METRICS.render();
        assert!(
            metrics.contains(
                "starmail_edge_relay_proxy_refused_total{host=\"host-a\",reason=\"internal\"}"
            ),
            "{metrics}"
        );

        let error = |result: io::Result<(Box<dyn Io>, SocketAddr)>| match result {
            Ok(_) => panic!("the relay accepted"),
            Err(error) => error.to_string(),
        };
        // An edge whose certificate is not a registered relay.
        let as_c = RelayAuth {
            identity: Some(&c),
            token: None,
        };
        assert!(error(open(&target, Some(&relay), as_c).await).contains("unknown edge"));
        // The relay's own certificate, presented back to it.
        let as_b = RelayAuth {
            identity: Some(&b),
            token: None,
        };
        assert!(error(open(&target, Some(&relay), as_b).await).contains("unknown edge"));
        // No certificate at all: refused before connecting.
        assert!(
            error(open(&target, Some(&relay), RelayAuth::default()).await)
                .contains("no relay certificate")
        );
        // A cell the relay does not serve, a wrong pin.
        assert!(error(open("127.0.0.1:1", Some(&relay), as_a).await).contains("unknown cell"));
        let impostor = Relay {
            fingerprint: "ab".repeat(32),
            ..relay.clone()
        };
        assert!(open(&target, Some(&impostor), as_a).await.is_err());
        // Revoked: host a's relay is no longer registered.
        routes.replace_peers(HashMap::new());
        assert!(error(open(&target, Some(&relay), as_a).await).contains("unknown edge"));

        // With a shared token configured, it is required on top.
        routes.replace_peers(HashMap::from([(
            a.fingerprint.clone(),
            "host-a".to_owned(),
        )]));
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tokened = Relay {
            address: relay_listener.local_addr().unwrap().to_string(),
            ..relay.clone()
        };
        tokio::spawn(serve(
            relay_listener,
            listener,
            Arc::new(config()),
            routes.clone(),
        ));
        assert!(error(open(&target, Some(&tokened), as_a).await).contains("unauthorized"));
        let with_token = RelayAuth {
            identity: Some(&a),
            token: Some("relay-token"),
        };
        assert!(open(&target, Some(&tokened), with_token).await.is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
