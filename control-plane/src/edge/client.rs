//! Mail clients through the edge: IMAP (993), submission (465) and POP3
//! (995), all with implicit TLS (RFC 8314) on the edge's certificate, the
//! one mail host every tenant's users configure. The edge reads just the
//! login, finds the cell that owns the user's domain, opens the same
//! protocol on the cell (a PROXY header with the client's address first,
//! then TLS), replays the authentication there and, once the cell accepts
//! it, relays bytes both ways. Passwords are never logged or kept.
//!
//! Before a login nothing reaches a cell. An unknown domain and a wrong
//! password look the same to the client; a suspended tenant gets a
//! temporary failure.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
use tracing::{debug, info};

use super::{
    COMMAND_TIMEOUT, EdgeConfig, Io, Line, Route, Routes, TLS_HANDSHAKE_TIMEOUT,
    UPSTREAM_CONNECT_TIMEOUT, UPSTREAM_REPLY_TIMEOUT, proxy_v2_header, read_line, read_reply,
    starts_with_ignore_case,
};

/// Client command lines before a login.
const MAX_CLIENT_LINE: usize = 8192;
/// An IMAP literal before a login (user names, passwords, tokens).
const MAX_LITERAL: usize = 16 * 1024;
/// Failed logins on one connection before the edge hangs up.
const MAX_FAILURES: u32 = 3;
/// Commands before a login on one connection.
const MAX_COMMANDS: u32 = 50;
/// Answering an unknown domain is delayed like a failed password.
const FAILURE_DELAY: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Imap,
    Submission,
    Pop3,
}

impl Protocol {
    fn name(self) -> &'static str {
        match self {
            Self::Imap => "imap",
            Self::Submission => "submission",
            Self::Pop3 => "pop3",
        }
    }

    fn cell_port(self, config: &EdgeConfig) -> u16 {
        match self {
            Self::Imap => config.cell_ports.imaps,
            Self::Submission => config.cell_ports.submissions,
            Self::Pop3 => config.cell_ports.pop3s,
        }
    }
}

/// TLS towards a cell's client ports. The cell's certificate is its own
/// self-signed one and the connection never leaves the tenant's private
/// Docker network, so its chain is not checked; signatures still are, and
/// the session is encrypted.
pub fn cell_tls() -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CellCertificate(provider)))
        .with_no_client_auth();
    Arc::new(config)
}

#[derive(Debug)]
struct CellCertificate(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for CellCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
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
            &self.0.signature_verification_algorithms,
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
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Accept clients of one protocol until the listener fails. `tls` is the
/// edge's certificate; `None` only in tests.
pub async fn serve(
    listener: TcpListener,
    protocol: Protocol,
    tls: Option<Arc<rustls::ServerConfig>>,
    config: Arc<EdgeConfig>,
    routes: Arc<Routes>,
) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(config.max_connections));
    loop {
        let (stream, peer) = listener.accept().await?;
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let (tls, config, routes) = (tls.clone(), config.clone(), routes.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let _ = stream.set_nodelay(true);
            let stream: Box<dyn Io> = match tls {
                Some(tls) => {
                    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
                    match timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(stream)) => Box::new(stream),
                        _ => return,
                    }
                }
                None => Box::new(stream),
            };
            let session = Session {
                client: BufReader::new(stream),
                peer,
                protocol,
                config: &config,
                routes: &routes,
                failures: 0,
            };
            if let Err(error) = session.run().await {
                debug!(%peer, protocol = protocol.name(), %error, "mail edge: client session ended with an error");
            }
        });
    }
}

/// A login to replay on the cell.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Login {
    /// The SASL mechanism sent to the cell (LOGIN and USER/PASS become PLAIN).
    mechanism: &'static str,
    /// The SASL response bytes, as the client sent them.
    response: Vec<u8>,
    /// The account the client logs in as, which picks the cell.
    user: String,
}

impl Login {
    fn plain(user: &str, password: &str) -> Self {
        let mut response = Vec::with_capacity(user.len() + password.len() + 2);
        response.push(0);
        response.extend_from_slice(user.as_bytes());
        response.push(0);
        response.extend_from_slice(password.as_bytes());
        Self {
            mechanism: "PLAIN",
            response,
            user: user.to_owned(),
        }
    }

    /// A SASL response of one of the mechanisms the edge offers.
    fn sasl(mechanism: &str, response: Vec<u8>) -> Option<Self> {
        let (mechanism, user) = match mechanism.to_ascii_uppercase().as_str() {
            "PLAIN" => {
                let mut parts = response.split(|byte| *byte == 0);
                let authzid = parts.next()?;
                let authcid = parts.next()?;
                parts.next()?;
                let user = if authzid.is_empty() { authcid } else { authzid };
                ("PLAIN", String::from_utf8(user.to_vec()).ok()?)
            }
            "XOAUTH2" => {
                let text = std::str::from_utf8(&response).ok()?;
                let user = text
                    .split('\x01')
                    .find_map(|field| field.strip_prefix("user="))?;
                ("XOAUTH2", user.to_owned())
            }
            "OAUTHBEARER" => {
                // gs2-header: "n,a=user,"; ',' and '=' are escaped as =2C, =3D.
                let text = std::str::from_utf8(&response).ok()?;
                let header = text.split('\x01').next()?;
                let user = header
                    .split(',')
                    .find_map(|field| field.strip_prefix("a="))?;
                ("OAUTHBEARER", user.replace("=2C", ",").replace("=3D", "="))
            }
            _ => return None,
        };
        Some(Self {
            mechanism,
            response,
            user,
        })
    }

    fn encoded(&self) -> String {
        if self.response.is_empty() {
            "=".to_owned()
        } else {
            BASE64.encode(&self.response)
        }
    }
}

/// The domain of a login name (`user@domain`), lowercase.
fn login_domain(user: &str) -> Option<String> {
    let (local, domain) = user.trim().rsplit_once('@')?;
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let valid = !local.is_empty()
        && !domain.is_empty()
        && domain.len() <= 253
        && domain.contains('.')
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    valid.then_some(domain)
}

/// What a SASL response line from the client is.
fn decode_response(line: &str) -> Result<Vec<u8>, ()> {
    match line.trim() {
        "=" => Ok(Vec::new()),
        "*" => Err(()),
        encoded => BASE64.decode(encoded).map_err(|_| ()),
    }
}

enum Outcome {
    /// The cell accepted the login: the reply to give the client.
    Accepted(BufReader<Box<dyn Io>>, Vec<String>),
    /// The cell refused it: its reply.
    Refused(Vec<String>),
    /// No route, or the tenant is suspended.
    Unknown,
    Unavailable,
}

struct Session<'a> {
    client: BufReader<Box<dyn Io>>,
    peer: SocketAddr,
    protocol: Protocol,
    config: &'a EdgeConfig,
    routes: &'a Routes,
    failures: u32,
}

impl Session<'_> {
    async fn send(&mut self, text: &str) -> io::Result<()> {
        let client = self.client.get_mut();
        client.write_all(text.as_bytes()).await?;
        client.write_all(b"\r\n").await?;
        client.flush().await
    }

    async fn line(&mut self) -> io::Result<Option<String>> {
        match timeout(
            COMMAND_TIMEOUT,
            read_line(&mut self.client, MAX_CLIENT_LINE),
        )
        .await
        {
            Err(_) | Ok(Ok(Line::Eof)) => Ok(None),
            Ok(Ok(Line::TooLong)) => Ok(None),
            Ok(Ok(Line::Text(line))) => Ok(Some(line)),
            Ok(Err(error)) => Err(error),
        }
    }

    async fn run(self) -> io::Result<()> {
        match self.protocol {
            Protocol::Imap => self.imap().await,
            Protocol::Submission => self.submission().await,
            Protocol::Pop3 => self.pop3().await,
        }
    }

    /// Open the cell that owns the login's domain and authenticate there.
    async fn login(&mut self, login: &Login, helo: Option<&str>) -> io::Result<Outcome> {
        let Some(domain) = login_domain(&login.user) else {
            return Ok(Outcome::Unknown);
        };
        let Some(table) = self.routes.snapshot() else {
            return Ok(Outcome::Unavailable);
        };
        let host = match table.get(&domain) {
            None => {
                info!(peer = %self.peer.ip(), protocol = self.protocol.name(), %domain, "mail edge: login for a domain not served");
                return Ok(Outcome::Unknown);
            }
            Some(Route::Defer) => return Ok(Outcome::Unavailable),
            Some(Route::Deliver(upstream)) => upstream
                .rsplit_once(':')
                .map_or(upstream.as_str(), |(host, _)| host)
                .to_owned(),
        };
        let port = self.protocol.cell_port(self.config);
        let mut cell = match open_cell(&host, port, self.peer, self.config.cell_tls.clone()).await {
            Ok(cell) => cell,
            Err(error) => {
                info!(%host, port, %error, "mail edge: cell unreachable for a login");
                return Ok(Outcome::Unavailable);
            }
        };
        let outcome = match self.protocol {
            Protocol::Imap => imap_login(&mut cell, login).await,
            Protocol::Submission => {
                submission_login(&mut cell, login, helo.unwrap_or("client")).await
            }
            Protocol::Pop3 => pop3_login(&mut cell, login).await,
        };
        let outcome = match outcome {
            Ok((true, reply)) => Outcome::Accepted(cell, reply),
            Ok((false, reply)) => Outcome::Refused(reply),
            Err(error) => {
                info!(%host, port, %error, "mail edge: login on the cell failed");
                Outcome::Unavailable
            }
        };
        let result = match &outcome {
            Outcome::Accepted(..) => "accepted",
            Outcome::Refused(_) => "refused",
            _ => "unavailable",
        };
        info!(peer = %self.peer.ip(), protocol = self.protocol.name(), %domain, result, "mail edge: client login");
        Ok(outcome)
    }

    async fn failed(&mut self) -> bool {
        self.failures += 1;
        tokio::time::sleep(FAILURE_DELAY).await;
        self.failures >= MAX_FAILURES
    }

    // ------------------------------------------------------------ IMAP

    async fn imap(mut self) -> io::Result<()> {
        const CAPABILITY: &str =
            "IMAP4rev1 IMAP4rev2 SASL-IR LITERAL+ ID AUTH=PLAIN AUTH=OAUTHBEARER AUTH=XOAUTH2";
        self.send(&format!(
            "* OK [CAPABILITY {CAPABILITY}] {} StarMail IMAP ready",
            self.config.hostname
        ))
        .await?;
        for _ in 0..MAX_COMMANDS {
            let Some(arguments) = self.imap_command().await? else {
                return Ok(());
            };
            let Some((tag, command, rest)) = split_imap(&arguments) else {
                self.send("* BAD Invalid command").await?;
                continue;
            };
            let login = match command.to_ascii_uppercase().as_str() {
                "CAPABILITY" => {
                    self.send(&format!(
                        "* CAPABILITY {CAPABILITY}\r\n{tag} OK CAPABILITY completed"
                    ))
                    .await?;
                    continue;
                }
                "NOOP" => {
                    self.send(&format!("{tag} OK NOOP completed")).await?;
                    continue;
                }
                "ID" => {
                    self.send(&format!(
                        "* ID (\"name\" \"StarMail\")\r\n{tag} OK ID completed"
                    ))
                    .await?;
                    continue;
                }
                "LOGOUT" => {
                    self.send(&format!("* BYE Logging out\r\n{tag} OK LOGOUT completed"))
                        .await?;
                    return Ok(());
                }
                "LOGIN" => match rest {
                    [user, password] => {
                        let (Ok(user), Ok(password)) =
                            (std::str::from_utf8(user), std::str::from_utf8(password))
                        else {
                            self.send(&format!("{tag} BAD Invalid arguments")).await?;
                            continue;
                        };
                        Login::plain(user, password)
                    }
                    _ => {
                        self.send(&format!("{tag} BAD Expected user name and password"))
                            .await?;
                        continue;
                    }
                },
                "AUTHENTICATE" => {
                    let Some(mechanism) = rest.first().and_then(|m| std::str::from_utf8(m).ok())
                    else {
                        self.send(&format!("{tag} BAD Missing mechanism")).await?;
                        continue;
                    };
                    let mechanism = mechanism.to_owned();
                    let response = match rest.get(1) {
                        Some(initial) => decode_response(&String::from_utf8_lossy(initial)),
                        None => {
                            self.send("+ ").await?;
                            match self.line().await? {
                                Some(line) => decode_response(&line),
                                None => return Ok(()),
                            }
                        }
                    };
                    let Ok(response) = response else {
                        self.send(&format!("{tag} BAD Authentication cancelled"))
                            .await?;
                        continue;
                    };
                    match Login::sasl(&mechanism, response) {
                        Some(login) => login,
                        None => {
                            self.send(&format!(
                                "{tag} NO [AUTHENTICATIONFAILED] Authentication failed"
                            ))
                            .await?;
                            if self.failed().await {
                                break;
                            }
                            continue;
                        }
                    }
                }
                "STARTTLS" => {
                    self.send(&format!("{tag} BAD TLS is already active"))
                        .await?;
                    continue;
                }
                _ => {
                    self.send(&format!("{tag} BAD Authenticate first")).await?;
                    continue;
                }
            };
            match self.login(&login, None).await? {
                Outcome::Accepted(cell, reply) => {
                    let reply = retag(&reply, &tag);
                    self.send(&reply.join("\r\n")).await?;
                    return splice(self.client, cell).await;
                }
                Outcome::Refused(reply) => {
                    self.send(&retag(&reply, &tag).join("\r\n")).await?;
                }
                Outcome::Unknown => {
                    tokio::time::sleep(FAILURE_DELAY).await;
                    self.send(&format!(
                        "{tag} NO [AUTHENTICATIONFAILED] Authentication failed"
                    ))
                    .await?;
                }
                Outcome::Unavailable => {
                    self.send(&format!(
                        "{tag} NO [UNAVAILABLE] Temporarily unavailable, try again later"
                    ))
                    .await?;
                    continue;
                }
            }
            if self.failed().await {
                break;
            }
        }
        self.send("* BYE Too many failed attempts").await
    }

    /// One IMAP command with its literals, as arguments (the tag and the
    /// command name first). `None` at the end of the connection.
    async fn imap_command(&mut self) -> io::Result<Option<Vec<Vec<u8>>>> {
        let mut arguments = Vec::new();
        let mut total = 0usize;
        loop {
            let Some(line) = self.line().await? else {
                return Ok(None);
            };
            total += line.len();
            let (text, literal) = match literal_suffix(&line) {
                Some((text, size, synchronizing)) => (text, Some((size, synchronizing))),
                None => (line.as_str(), None),
            };
            match tokenize_imap(text) {
                Some(tokens) => arguments.extend(tokens),
                // Reported by the caller, which cannot split it.
                None => return Ok(Some(Vec::new())),
            }
            let Some((size, synchronizing)) = literal else {
                return Ok(Some(arguments));
            };
            total += size;
            if size > MAX_LITERAL || total > MAX_LITERAL + MAX_CLIENT_LINE {
                self.send("* BYE Literal too large").await?;
                return Ok(None);
            }
            if synchronizing {
                self.send("+ Ready for literal").await?;
            }
            let mut bytes = vec![0; size];
            match timeout(COMMAND_TIMEOUT, self.client.read_exact(&mut bytes)).await {
                Ok(Ok(_)) => arguments.push(bytes),
                _ => return Ok(None),
            }
        }
    }

    // ------------------------------------------------------ submission

    async fn submission(mut self) -> io::Result<()> {
        self.send(&format!(
            "220 {} ESMTP StarMail submission",
            self.config.hostname
        ))
        .await?;
        let mut helo: Option<String> = None;
        for _ in 0..MAX_COMMANDS {
            let Some(line) = self.line().await? else {
                return Ok(());
            };
            let (verb, argument) = line
                .split_once(' ')
                .map_or((line.as_str(), ""), |(v, a)| (v, a.trim()));
            let verb = verb.to_ascii_uppercase();
            let login = match verb.as_str() {
                "EHLO" | "HELO" if argument.is_empty() || argument.len() > 255 => {
                    self.send("501 5.5.4 Syntax: EHLO hostname").await?;
                    continue;
                }
                "EHLO" => {
                    helo = Some(argument.to_owned());
                    let text = format!(
                        "250-{} Hello\r\n250-AUTH PLAIN LOGIN XOAUTH2 OAUTHBEARER\r\n250-SIZE {}\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250 ENHANCEDSTATUSCODES",
                        self.config.hostname, self.config.max_message_bytes
                    );
                    self.send(&text).await?;
                    continue;
                }
                "HELO" => {
                    helo = Some(argument.to_owned());
                    self.send(&format!("250 {}", self.config.hostname)).await?;
                    continue;
                }
                "AUTH" if helo.is_none() => {
                    self.send("503 5.5.1 Send EHLO first").await?;
                    continue;
                }
                "AUTH" => {
                    let mut parts = argument.split_whitespace();
                    let mechanism = parts.next().unwrap_or_default().to_ascii_uppercase();
                    let initial = parts.next().map(str::to_owned);
                    match self.submission_auth(&mechanism, initial).await? {
                        Some(Some(login)) => login,
                        Some(None) => {
                            self.send("535 5.7.8 Authentication credentials invalid")
                                .await?;
                            if self.failed().await {
                                break;
                            }
                            continue;
                        }
                        None => {
                            self.send("501 5.7.0 Authentication cancelled").await?;
                            continue;
                        }
                    }
                }
                "MAIL" | "RCPT" | "DATA" | "BDAT" => {
                    self.send("530 5.7.0 Authentication required").await?;
                    continue;
                }
                "NOOP" | "RSET" => {
                    self.send("250 2.0.0 OK").await?;
                    continue;
                }
                "QUIT" => {
                    self.send("221 2.0.0 Bye").await?;
                    return Ok(());
                }
                "STARTTLS" => {
                    self.send("503 5.5.1 TLS is already active").await?;
                    continue;
                }
                _ => {
                    self.send("500 5.5.2 Command unrecognized").await?;
                    continue;
                }
            };
            match self.login(&login, helo.as_deref()).await? {
                Outcome::Accepted(cell, reply) => {
                    self.send(&reply.join("\r\n")).await?;
                    return splice(self.client, cell).await;
                }
                Outcome::Refused(reply) => self.send(&reply.join("\r\n")).await?,
                Outcome::Unknown => {
                    tokio::time::sleep(FAILURE_DELAY).await;
                    self.send("535 5.7.8 Authentication credentials invalid")
                        .await?;
                }
                Outcome::Unavailable => {
                    self.send("454 4.7.0 Temporary authentication failure, try again later")
                        .await?;
                    continue;
                }
            }
            if self.failed().await {
                break;
            }
        }
        self.send("421 4.7.0 Too many failed attempts").await
    }

    /// The login of an AUTH command: `None` when cancelled, `Some(None)`
    /// when it cannot be one.
    async fn submission_auth(
        &mut self,
        mechanism: &str,
        initial: Option<String>,
    ) -> io::Result<Option<Option<Login>>> {
        if mechanism == "LOGIN" {
            let user = match initial {
                Some(user) => user,
                None => {
                    self.send("334 VXNlcm5hbWU6").await?;
                    match self.line().await? {
                        Some(line) => line,
                        None => return Ok(None),
                    }
                }
            };
            self.send("334 UGFzc3dvcmQ6").await?;
            let Some(password) = self.line().await? else {
                return Ok(None);
            };
            let (Ok(user), Ok(password)) = (decode_response(&user), decode_response(&password))
            else {
                return Ok(None);
            };
            let (Ok(user), Ok(password)) = (String::from_utf8(user), String::from_utf8(password))
            else {
                return Ok(Some(None));
            };
            return Ok(Some(Some(Login::plain(&user, &password))));
        }
        let response = match initial {
            Some(initial) => initial,
            None => {
                self.send("334 ").await?;
                match self.line().await? {
                    Some(line) => line,
                    None => return Ok(None),
                }
            }
        };
        let Ok(response) = decode_response(&response) else {
            return Ok(None);
        };
        Ok(Some(Login::sasl(mechanism, response)))
    }

    // ------------------------------------------------------------ POP3

    async fn pop3(mut self) -> io::Result<()> {
        self.send(&format!("+OK {} StarMail POP3 ready", self.config.hostname))
            .await?;
        let mut user: Option<String> = None;
        for _ in 0..MAX_COMMANDS {
            let Some(line) = self.line().await? else {
                return Ok(());
            };
            let (verb, argument) = line
                .split_once(' ')
                .map_or((line.as_str(), ""), |(v, a)| (v, a));
            let login = match verb.to_ascii_uppercase().as_str() {
                "CAPA" => {
                    self.send("+OK Capability list follows\r\nUSER\r\nSASL PLAIN XOAUTH2 OAUTHBEARER\r\nRESP-CODES\r\nAUTH-RESP-CODE\r\nTOP\r\nUIDL\r\n.")
                        .await?;
                    continue;
                }
                "USER" if !argument.trim().is_empty() => {
                    user = Some(argument.trim().to_owned());
                    self.send("+OK").await?;
                    continue;
                }
                "PASS" => match user.take() {
                    Some(user) => Login::plain(&user, argument),
                    None => {
                        self.send("-ERR USER first").await?;
                        continue;
                    }
                },
                "AUTH" => {
                    let mut parts = argument.split_whitespace();
                    let mechanism = parts.next().unwrap_or_default().to_owned();
                    let response = match parts.next() {
                        Some(initial) => decode_response(initial),
                        None => {
                            self.send("+ ").await?;
                            match self.line().await? {
                                Some(line) => decode_response(&line),
                                None => return Ok(()),
                            }
                        }
                    };
                    let Ok(response) = response else {
                        self.send("-ERR Authentication cancelled").await?;
                        continue;
                    };
                    match Login::sasl(&mechanism, response) {
                        Some(login) => login,
                        None => {
                            self.send("-ERR [AUTH] Authentication failed").await?;
                            if self.failed().await {
                                break;
                            }
                            continue;
                        }
                    }
                }
                "QUIT" => {
                    self.send("+OK Bye").await?;
                    return Ok(());
                }
                "NOOP" => {
                    self.send("+OK").await?;
                    continue;
                }
                _ => {
                    self.send("-ERR Authenticate first").await?;
                    continue;
                }
            };
            match self.login(&login, None).await? {
                Outcome::Accepted(cell, reply) => {
                    self.send(&reply.join("\r\n")).await?;
                    return splice(self.client, cell).await;
                }
                Outcome::Refused(reply) => self.send(&reply.join("\r\n")).await?,
                Outcome::Unknown => {
                    tokio::time::sleep(FAILURE_DELAY).await;
                    self.send("-ERR [AUTH] Authentication failed").await?;
                }
                Outcome::Unavailable => {
                    self.send("-ERR [SYS/TEMP] Temporarily unavailable, try again later")
                        .await?;
                    continue;
                }
            }
            if self.failed().await {
                break;
            }
        }
        self.send("-ERR Too many failed attempts").await
    }
}

/// Connect to a cell's client port: the PROXY header (destination: the
/// cell's own address), then TLS.
async fn open_cell(
    host: &str,
    port: u16,
    peer: SocketAddr,
    tls: Option<Arc<rustls::ClientConfig>>,
) -> io::Result<BufReader<Box<dyn Io>>> {
    let mut stream = timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect"))??;
    let _ = stream.set_nodelay(true);
    let destination = stream.peer_addr()?;
    stream
        .write_all(&proxy_v2_header(peer, destination))
        .await?;
    let stream: Box<dyn Io> = match tls {
        Some(tls) => {
            let name = rustls::pki_types::ServerName::try_from(host.to_owned())
                .map_err(|_| io::Error::other("invalid cell host name"))?;
            let connector = tokio_rustls::TlsConnector::from(tls);
            let stream = timeout(TLS_HANDSHAKE_TIMEOUT, connector.connect(name, stream))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake"))??;
            Box::new(stream)
        }
        None => Box::new(stream),
    };
    Ok(BufReader::new(stream))
}

async fn write_line(stream: &mut BufReader<Box<dyn Io>>, line: &str) -> io::Result<()> {
    let inner = stream.get_mut();
    inner.write_all(line.as_bytes()).await?;
    inner.write_all(b"\r\n").await?;
    inner.flush().await
}

async fn cell_line(cell: &mut BufReader<Box<dyn Io>>) -> io::Result<String> {
    match timeout(UPSTREAM_REPLY_TIMEOUT, read_line(cell, MAX_CLIENT_LINE)).await {
        Ok(Ok(Line::Text(line))) => Ok(line),
        Ok(Err(error)) => Err(error),
        _ => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "cell closed the connection",
        )),
    }
}

/// IMAP on the cell: greeting, then AUTHENTICATE with the initial response.
/// Returns whether it was accepted and the lines to relay (tag `S1`).
async fn imap_login(
    cell: &mut BufReader<Box<dyn Io>>,
    login: &Login,
) -> io::Result<(bool, Vec<String>)> {
    let greeting = cell_line(cell).await?;
    if !greeting.starts_with("* OK") {
        return Err(io::Error::other("unexpected IMAP greeting"));
    }
    write_line(
        cell,
        &format!("S1 AUTHENTICATE {} {}", login.mechanism, login.encoded()),
    )
    .await?;
    let mut reply = Vec::new();
    for _ in 0..64 {
        let line = cell_line(cell).await?;
        if line.starts_with('+') {
            // An OAuth error is sent as a challenge; an empty answer ends it.
            write_line(cell, "").await?;
            continue;
        }
        if let Some(status) = line.strip_prefix("S1 ") {
            let accepted = starts_with_ignore_case(status, "OK");
            reply.push(line);
            return Ok((accepted, reply));
        }
        reply.push(line);
    }
    Err(io::Error::other("IMAP reply too long"))
}

/// Submission on the cell: greeting, EHLO, AUTH with the initial response.
async fn submission_login(
    cell: &mut BufReader<Box<dyn Io>>,
    login: &Login,
    helo: &str,
) -> io::Result<(bool, Vec<String>)> {
    let greeting = read_reply(cell, UPSTREAM_REPLY_TIMEOUT).await?;
    if !greeting.starts_with("220") {
        return Err(io::Error::other("unexpected SMTP greeting"));
    }
    write_line(cell, &format!("EHLO {helo}")).await?;
    if !read_reply(cell, UPSTREAM_REPLY_TIMEOUT)
        .await?
        .starts_with("250")
    {
        return Err(io::Error::other("EHLO refused"));
    }
    write_line(
        cell,
        &format!("AUTH {} {}", login.mechanism, login.encoded()),
    )
    .await?;
    let mut reply = read_reply(cell, UPSTREAM_REPLY_TIMEOUT).await?;
    if reply.starts_with("334") {
        write_line(cell, "").await?;
        reply = read_reply(cell, UPSTREAM_REPLY_TIMEOUT).await?;
    }
    Ok((reply.starts_with("235"), vec![reply]))
}

/// POP3 on the cell: greeting, then AUTH with the initial response.
async fn pop3_login(
    cell: &mut BufReader<Box<dyn Io>>,
    login: &Login,
) -> io::Result<(bool, Vec<String>)> {
    let greeting = cell_line(cell).await?;
    if !greeting.starts_with("+OK") {
        return Err(io::Error::other("unexpected POP3 greeting"));
    }
    write_line(
        cell,
        &format!("AUTH {} {}", login.mechanism, login.encoded()),
    )
    .await?;
    let mut reply = cell_line(cell).await?;
    if reply.starts_with("+ ") || reply == "+" {
        write_line(cell, "").await?;
        reply = cell_line(cell).await?;
    }
    Ok((reply.starts_with("+OK"), vec![reply]))
}

/// The cell's IMAP reply with the client's tag in place of `S1`.
fn retag(reply: &[String], tag: &str) -> Vec<String> {
    reply
        .iter()
        .map(|line| match line.strip_prefix("S1 ") {
            Some(rest) => format!("{tag} {rest}"),
            None => line.clone(),
        })
        .collect()
}

/// Relay both ways until either side closes. Bytes either side already
/// sent (pipelined after the login) go first.
async fn splice(client: BufReader<Box<dyn Io>>, cell: BufReader<Box<dyn Io>>) -> io::Result<()> {
    let client_pending = client.buffer().to_vec();
    let cell_pending = cell.buffer().to_vec();
    let mut client = client.into_inner();
    let mut cell = cell.into_inner();
    if !client_pending.is_empty() {
        cell.write_all(&client_pending).await?;
    }
    if !cell_pending.is_empty() {
        client.write_all(&cell_pending).await?;
    }
    tokio::io::copy_bidirectional(&mut client, &mut cell).await?;
    Ok(())
}

/// A trailing IMAP literal announcement, `{n}` or `{n+}`: the text before
/// it, the size and whether the client waits for a continuation.
fn literal_suffix(line: &str) -> Option<(&str, usize, bool)> {
    let open = line.rfind('{')?;
    let inner = line[open + 1..].strip_suffix('}')?;
    let (digits, synchronizing) = match inner.strip_suffix('+') {
        Some(digits) => (digits, false),
        None => (inner, true),
    };
    if digits.is_empty() || digits.len() > 9 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((&line[..open], digits.parse().ok()?, synchronizing))
}

/// Split IMAP text into atoms and quoted strings. `None` when a quoted
/// string is not closed.
fn tokenize_imap(text: &str) -> Option<Vec<Vec<u8>>> {
    let mut tokens = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c == ' ' {
            chars.next();
            continue;
        }
        let mut token = String::new();
        if c == '"' {
            chars.next();
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => token.push(chars.next()?),
                    c => token.push(c),
                }
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c == ' ' {
                    break;
                }
                token.push(c);
                chars.next();
            }
        }
        tokens.push(token.into_bytes());
    }
    Some(tokens)
}

/// The tag, the command and its arguments.
fn split_imap(arguments: &[Vec<u8>]) -> Option<(String, String, &[Vec<u8>])> {
    let [tag, command, rest @ ..] = arguments else {
        return None;
    };
    let tag = std::str::from_utf8(tag).ok()?;
    let valid_tag = !tag.is_empty()
        && tag.len() <= 64
        && tag.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(b, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b'+')
        });
    let command = std::str::from_utf8(command).ok()?;
    valid_tag.then(|| (tag.to_owned(), command.to_owned(), rest))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::edge::{CellPorts, ClientListeners};

    #[test]
    fn logins_name_their_account() {
        let plain = Login::sasl("plain", b"\0alice@a.example\0secret".to_vec()).unwrap();
        assert_eq!(plain.user, "alice@a.example");
        assert_eq!(plain.mechanism, "PLAIN");
        let authz = Login::sasl(
            "PLAIN",
            b"admin@a.example\0alice@a.example\0secret".to_vec(),
        )
        .unwrap();
        assert_eq!(authz.user, "admin@a.example");
        assert!(Login::sasl("PLAIN", b"alice@a.example".to_vec()).is_none());
        let xoauth = Login::sasl(
            "XOAUTH2",
            b"user=bob@b.example\x01auth=Bearer t\x01\x01".to_vec(),
        )
        .unwrap();
        assert_eq!(xoauth.user, "bob@b.example");
        let bearer = Login::sasl(
            "OAUTHBEARER",
            b"n,a=bob@b.example,\x01auth=Bearer t\x01\x01".to_vec(),
        )
        .unwrap();
        assert_eq!(bearer.user, "bob@b.example");
        assert!(Login::sasl("CRAM-MD5", b"x".to_vec()).is_none());
        assert_eq!(Login::plain("a@b.c", "p").response, b"\0a@b.c\0p");
        assert_eq!(login_domain("Alice@A.Example"), Some("a.example".into()));
        assert_eq!(login_domain("alice"), None);
        assert_eq!(login_domain("@a.example"), None);
        assert_eq!(login_domain("a@localhost"), None);
    }

    #[test]
    fn imap_syntax() {
        assert_eq!(literal_suffix("a LOGIN {5}"), Some(("a LOGIN ", 5, true)));
        assert_eq!(
            literal_suffix("a LOGIN x {12+}"),
            Some(("a LOGIN x ", 12, false))
        );
        assert_eq!(literal_suffix("a LOGIN x y"), None);
        assert_eq!(literal_suffix("a {x}"), None);
        let tokens = tokenize_imap(r#"a1 LOGIN "al\"ice@a.example" pass word"#).unwrap();
        assert_eq!(
            tokens,
            [
                b"a1".to_vec(),
                b"LOGIN".to_vec(),
                br#"al"ice@a.example"#.to_vec(),
                b"pass".to_vec(),
                b"word".to_vec()
            ]
        );
        assert!(tokenize_imap(r#"a LOGIN "open"#).is_none());
        assert!(split_imap(&[b"*".to_vec(), b"LOGIN".to_vec()]).is_none());
        assert_eq!(
            split_imap(&[b"a1".to_vec(), b"NOOP".to_vec()]).unwrap().1,
            "NOOP"
        );
        assert_eq!(
            retag(&["* CAPABILITY X".into(), "S1 OK done".into()], "a9"),
            ["* CAPABILITY X", "a9 OK done"]
        );
        assert_eq!(decode_response("*"), Err(()));
        assert_eq!(decode_response("="), Ok(Vec::new()));
        assert_eq!(decode_response("AGEAYg=="), Ok(b"\0a\0b".to_vec()));
    }

    /// A fake cell speaking just enough IMAP, submission or POP3: accepts
    /// the PLAIN login of `alice@a.example` / `secret`, then echoes.
    async fn fake_cell(
        listener: TcpListener,
        protocol: Protocol,
        seen: Arc<tokio::sync::Mutex<Vec<String>>>,
    ) {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut header = [0u8; 28];
                stream.read_exact(&mut header).await.unwrap();
                seen.lock().await.push(format!(
                    "proxy {} -> port {}",
                    std::net::IpAddr::from([header[16], header[17], header[18], header[19]]),
                    u16::from_be_bytes([header[26], header[27]])
                ));
                let greeting: &[u8] = match protocol {
                    Protocol::Imap => b"* OK cell ready\r\n",
                    Protocol::Submission => b"220 cell ESMTP\r\n",
                    Protocol::Pop3 => b"+OK cell ready\r\n",
                };
                stream.get_mut().write_all(greeting).await.unwrap();
                let good = format!("PLAIN {}", BASE64.encode(b"\0alice@a.example\0secret"));
                loop {
                    let Ok(Line::Text(line)) = read_line(&mut stream, 4096).await else {
                        return;
                    };
                    seen.lock().await.push(line.clone());
                    let reply = match protocol {
                        Protocol::Imap if line.starts_with("S1 AUTHENTICATE ") => {
                            if line.ends_with(&good) {
                                "* CAPABILITY IMAP4rev2 CELL\r\nS1 OK [CAPABILITY IMAP4rev2] Logged in\r\n".to_owned()
                            } else {
                                "S1 NO [AUTHENTICATIONFAILED] Invalid credentials\r\n".to_owned()
                            }
                        }
                        Protocol::Submission if line.starts_with("EHLO") => {
                            "250-cell\r\n250 AUTH PLAIN\r\n".to_owned()
                        }
                        Protocol::Submission if line.starts_with("AUTH ") => {
                            if line.ends_with(&good) {
                                "235 2.7.0 OK\r\n".to_owned()
                            } else {
                                "535 5.7.8 Invalid\r\n".to_owned()
                            }
                        }
                        Protocol::Pop3 if line.starts_with("AUTH ") => {
                            if line.ends_with(&good) {
                                "+OK Logged in\r\n".to_owned()
                            } else {
                                "-ERR [AUTH] Invalid\r\n".to_owned()
                            }
                        }
                        _ => format!("echo {line}\r\n"),
                    };
                    stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
                }
            });
        }
    }

    async fn edge(protocol: Protocol) -> (SocketAddr, Arc<tokio::sync::Mutex<Vec<String>>>) {
        let cell = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = cell.local_addr().unwrap().port();
        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        tokio::spawn(fake_cell(cell, protocol, seen.clone()));
        let routes = Arc::new(Routes::default());
        let mut table = HashMap::new();
        table.insert(
            "a.example".to_owned(),
            Route::Deliver("127.0.0.1:25".to_owned()),
        );
        table.insert("held.example".to_owned(), Route::Defer);
        routes.replace(table);
        let config = Arc::new(EdgeConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            hostname: "mx.starmail.test".into(),
            routes_url: "http://unused".into(),
            token: "x".repeat(32),
            tls: None,
            max_connections: 8,
            refresh: Duration::from_secs(60),
            max_message_bytes: 1_048_576,
            clients: ClientListeners::default(),
            cell_ports: CellPorts {
                imaps: port,
                submissions: port,
                pop3s: port,
            },
            cell_tls: None,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, protocol, None, config, routes));
        (address, seen)
    }

    async fn talk(stream: &mut BufReader<TcpStream>, send: &str) -> String {
        if !send.is_empty() {
            stream
                .get_mut()
                .write_all(format!("{send}\r\n").as_bytes())
                .await
                .unwrap();
        }
        match read_line(stream, 8192).await.unwrap() {
            Line::Text(line) => line,
            _ => String::new(),
        }
    }

    #[tokio::test]
    async fn imap_logins_reach_the_cell_of_their_domain() {
        let (address, seen) = edge(Protocol::Imap).await;
        let mut client = BufReader::new(TcpStream::connect(address).await.unwrap());
        assert!(talk(&mut client, "").await.contains("AUTH=PLAIN"));
        assert_eq!(
            talk(&mut client, "a0 SELECT INBOX").await,
            "a0 BAD Authenticate first"
        );
        // Unknown domain and a suspended tenant: nothing reaches a cell.
        assert!(
            talk(&mut client, "a1 LOGIN x@unknown.example pw")
                .await
                .starts_with("a1 NO [AUTHENTICATIONFAILED]")
        );
        assert!(
            talk(&mut client, "a2 LOGIN bob@held.example pw")
                .await
                .starts_with("a2 NO [UNAVAILABLE]")
        );
        // A literal password, with a synchronizing literal.
        assert_eq!(
            talk(&mut client, "a3 LOGIN alice@a.example {6}").await,
            "+ Ready for literal"
        );
        assert_eq!(
            talk(&mut client, "secret").await,
            "* CAPABILITY IMAP4rev2 CELL"
        );
        assert_eq!(
            talk(&mut client, "").await,
            "a3 OK [CAPABILITY IMAP4rev2] Logged in"
        );
        // From now on the session is the cell's.
        assert_eq!(
            talk(&mut client, "a4 SELECT INBOX").await,
            "echo a4 SELECT INBOX"
        );
        let seen = seen.lock().await.clone();
        assert_eq!(
            seen[0],
            format!(
                "proxy 127.0.0.1 -> port {}",
                seen[0].rsplit(' ').next().unwrap()
            )
        );
        assert_eq!(seen.len(), 3, "{seen:?}");
        assert!(seen[1].starts_with("S1 AUTHENTICATE PLAIN "));
    }

    #[tokio::test]
    async fn imap_refusals_count_and_sasl_works() {
        let (address, _) = edge(Protocol::Imap).await;
        let mut client = BufReader::new(TcpStream::connect(address).await.unwrap());
        talk(&mut client, "").await;
        assert!(
            talk(&mut client, "b1 LOGIN alice@a.example wrong")
                .await
                .starts_with("b1 NO [AUTHENTICATIONFAILED] Invalid")
        );
        let ir = BASE64.encode(b"\0alice@a.example\0secret");
        assert_eq!(talk(&mut client, "b2 AUTHENTICATE PLAIN").await, "+ ");
        assert_eq!(talk(&mut client, &ir).await, "* CAPABILITY IMAP4rev2 CELL");
        assert!(talk(&mut client, "").await.starts_with("b2 OK"));

        let mut other = BufReader::new(TcpStream::connect(address).await.unwrap());
        talk(&mut other, "").await;
        for tag in ["c1", "c2"] {
            assert!(
                talk(&mut other, &format!("{tag} LOGIN alice@a.example wrong"))
                    .await
                    .contains("NO")
            );
        }
        assert!(
            talk(&mut other, "c3 LOGIN alice@a.example wrong")
                .await
                .contains("NO")
        );
        assert_eq!(talk(&mut other, "").await, "* BYE Too many failed attempts");
    }

    #[tokio::test]
    async fn submission_and_pop3_logins() {
        let (address, seen) = edge(Protocol::Submission).await;
        let mut client = BufReader::new(TcpStream::connect(address).await.unwrap());
        assert!(
            talk(&mut client, "")
                .await
                .starts_with("220 mx.starmail.test")
        );
        assert_eq!(
            talk(&mut client, "MAIL FROM:<a@a.example>").await,
            "530 5.7.0 Authentication required"
        );
        assert!(talk(&mut client, "AUTH PLAIN x").await.starts_with("503"));
        let mut ehlo = vec![talk(&mut client, "EHLO laptop").await];
        while ehlo.last().unwrap().starts_with("250-") {
            ehlo.push(talk(&mut client, "").await);
        }
        assert!(ehlo.iter().any(|line| line.contains("AUTH PLAIN LOGIN")));
        // AUTH LOGIN becomes PLAIN on the cell.
        assert_eq!(talk(&mut client, "AUTH LOGIN").await, "334 VXNlcm5hbWU6");
        assert_eq!(
            talk(&mut client, &BASE64.encode("alice@a.example")).await,
            "334 UGFzc3dvcmQ6"
        );
        assert_eq!(
            talk(&mut client, &BASE64.encode("secret")).await,
            "235 2.7.0 OK"
        );
        assert_eq!(
            talk(&mut client, "MAIL FROM:<alice@a.example>").await,
            "echo MAIL FROM:<alice@a.example>"
        );
        let seen = seen.lock().await.clone();
        assert_eq!(seen[1], "EHLO laptop");

        let (address, _) = edge(Protocol::Pop3).await;
        let mut client = BufReader::new(TcpStream::connect(address).await.unwrap());
        assert!(talk(&mut client, "").await.starts_with("+OK"));
        assert_eq!(talk(&mut client, "STAT").await, "-ERR Authenticate first");
        assert_eq!(talk(&mut client, "PASS x").await, "-ERR USER first");
        assert_eq!(talk(&mut client, "USER alice@a.example").await, "+OK");
        assert_eq!(talk(&mut client, "PASS wrong").await, "-ERR [AUTH] Invalid");
        assert_eq!(talk(&mut client, "USER alice@a.example").await, "+OK");
        assert_eq!(talk(&mut client, "PASS secret").await, "+OK Logged in");
        assert_eq!(talk(&mut client, "STAT").await, "echo STAT");
    }
}
