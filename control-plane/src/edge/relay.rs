//! Edge to edge: reaching a cell on another host.
//!
//! Each host's edge joins the tenant networks of that host's cells only.
//! A connection for a cell elsewhere goes to the edge of the cell's host,
//! over TLS on that edge's relay listener (`STARMAIL_EDGE_RELAY_BIND`),
//! whose certificate the route pins (`via`). The first line names the
//! shared relay token and the cell's address:
//!
//! ```text
//! RELAY <token> <cell host>:<port>
//! OK <cell address>:<port>        (or ERR <reason>, then the relay hangs up)
//! ```
//!
//! after which the relay copies bytes both ways. What crosses it is what
//! the asking edge would have sent the cell itself: the PROXY header with
//! the client's address, then SMTP, or TLS pinned to the cell's own
//! certificate for mail clients. The relay is attached to the cell's
//! tenant network, which the cell trusts PROXY headers from.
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
/// the certificate.
pub fn load_or_generate(
    cert: &str,
    key: &str,
    name: &str,
) -> Result<(Arc<rustls::ServerConfig>, String), EdgeConfigError> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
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
    let der = CertificateDer::pem_file_iter(cert)
        .and_then(|mut iter| iter.next().transpose())
        .map_err(|error| tls_error(&error))?
        .ok_or_else(|| EdgeConfigError::Tls("no certificate in the relay file".into()))?;
    let fingerprint = crate::cell_tls::fingerprint(&der);
    Ok((super::load_tls(cert, key)?, fingerprint))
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
    token: Option<&str>,
) -> io::Result<(Box<dyn Io>, SocketAddr)> {
    let Some(relay) = relay else {
        let stream = timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(target))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect"))??;
        let _ = stream.set_nodelay(true);
        let destination = stream.peer_addr()?;
        return Ok((Box::new(stream), destination));
    };
    let token = token.ok_or_else(|| io::Error::other("no relay token is configured"))?;
    let tls = CellTls::new()
        .pinned(&relay.fingerprint)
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
    let mut stream = BufReader::new(stream);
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
    let expected = config.relay_token.as_deref().unwrap_or_default();
    if expected.is_empty()
        || token.len() != expected.len()
        || !bool::from(token.as_bytes().ct_eq(expected.as_bytes()))
    {
        warn!(%peer, "mail edge: relay request with a wrong token");
        refuse(&mut stream, "unauthorized").await;
        return Ok("unauthorized");
    }
    if !allowed(target, config, routes) {
        info!(%peer, target, "mail edge: relay request for a cell not on this host");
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
    let client = stream;
    let mut cell = cell;
    // Bytes the asking edge sent after its line are in the reader's buffer.
    let buffered = client.buffer().to_vec();
    if !buffered.is_empty() {
        cell.write_all(&buffered).await?;
    }
    let mut client = client.into_inner();
    let _ = tokio::io::copy_bidirectional(&mut client, &mut cell).await;
    Ok("relayed")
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
            relay_token: Some("relay-token".into()),
        }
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

    /// A fake cell that answers each line with `seen <line>`.
    async fn echo_cell(listener: TcpListener) {
        use tokio::io::AsyncBufReadExt;
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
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
    async fn relays_to_a_local_cell_with_the_token_and_pin() {
        use tokio::io::AsyncBufReadExt;
        let dir = std::env::temp_dir().join(format!("starmail-relay-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("relay.crt").to_string_lossy().into_owned();
        let key = dir.join("relay.key").to_string_lossy().into_owned();
        let (tls, fingerprint) = load_or_generate(&cert, &key, "host-b.relay").unwrap();
        // The same files load again with the same pin.
        assert_eq!(
            load_or_generate(&cert, &key, "host-b.relay").unwrap().1,
            fingerprint
        );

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
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_address = relay_listener.local_addr().unwrap();
        let listener = Arc::new(RelayListener {
            bind: relay_address,
            tls,
            fingerprint: fingerprint.clone(),
        });
        tokio::spawn(serve(relay_listener, listener, Arc::new(config()), routes));

        let relay = Relay {
            host: "host-b".into(),
            address: relay_address.to_string(),
            fingerprint: fingerprint.clone(),
        };
        let target = format!("127.0.0.1:{}", cell.port());
        let (stream, destination) = open(&target, Some(&relay), Some("relay-token"))
            .await
            .unwrap();
        assert_eq!(destination, cell);
        let mut stream = BufReader::new(stream);
        stream.get_mut().write_all(b"EHLO a\r\n").await.unwrap();
        stream.get_mut().flush().await.unwrap();
        let mut reply = String::new();
        stream.read_line(&mut reply).await.unwrap();
        assert_eq!(reply, "seen EHLO a\r\n");

        // A wrong token, a cell the relay does not serve, a wrong pin.
        let error = |result: io::Result<(Box<dyn Io>, SocketAddr)>| match result {
            Ok(_) => panic!("the relay accepted"),
            Err(error) => error.to_string(),
        };
        let refused = open(&target, Some(&relay), Some("wrong-token")).await;
        assert!(error(refused).contains("unauthorized"));
        let refused = open("127.0.0.1:1", Some(&relay), Some("relay-token")).await;
        assert!(error(refused).contains("unknown cell"));
        let impostor = Relay {
            fingerprint: "ab".repeat(32),
            ..relay.clone()
        };
        assert!(
            open(&target, Some(&impostor), Some("relay-token"))
                .await
                .is_err()
        );
        assert!(open(&target, Some(&relay), None).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
