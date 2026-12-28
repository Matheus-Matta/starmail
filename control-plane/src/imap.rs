//! A minimal IMAP4rev1 client (RFC 3501) that reads a source mailbox during
//! a migration: sign-in, folder list, read-only selection and fetch.
//!
//! It never changes the source: folders are opened with EXAMINE and bodies
//! fetched with `BODY.PEEK[]`, so not even the `\Seen` flag moves. Responses
//! are bounded (line length, literal size, nesting) and every read has a
//! timeout, so a hostile or broken server cannot exhaust the worker.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
};

/// The largest literal (one message) accepted from the source.
pub const MAX_LITERAL: usize = 64 * 1024 * 1024;
/// The largest single response line, literals excluded.
const MAX_LINE: usize = 256 * 1024;
/// The most bytes one response may carry, literals included.
const MAX_RESPONSE: usize = MAX_LITERAL + 16 * 1024 * 1024;
const MAX_DEPTH: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum ImapError {
    #[error("connection failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("the source server did not answer in time")]
    Timeout,
    #[error("TLS failed: {0}")]
    Tls(String),
    #[error("the source server refused the credentials")]
    AuthFailed,
    #[error("the source server refused {command}: {text}")]
    Refused { command: String, text: String },
    #[error("the source server sent an invalid response: {0}")]
    Protocol(String),
    #[error("{0}")]
    Address(String),
}

impl ImapError {
    /// Errors that retrying cannot fix: wrong credentials, a refused
    /// address, a certificate that does not verify.
    pub fn is_permanent(&self) -> bool {
        matches!(self, Self::AuthFailed | Self::Address(_) | Self::Tls(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    /// Implicit TLS, usually port 993.
    Tls,
    /// Plain connection upgraded with STARTTLS, usually port 143.
    StartTls,
    /// No encryption: development only.
    None,
}

impl Security {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "tls" => Some(Self::Tls),
            "starttls" => Some(Self::StartTls),
            "none" => Some(Self::None),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::StartTls => "starttls",
            Self::None => "none",
        }
    }
}

pub struct SourceConfig<'a> {
    pub host: &'a str,
    pub port: u16,
    pub security: Security,
    pub username: &'a str,
    pub password: &'a str,
    /// Development only: private addresses, plain connections and
    /// certificates that do not verify.
    pub allow_insecure: bool,
}

/// One folder of the source, as LIST returned it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    /// The name as the server knows it (modified UTF-7), used in commands.
    pub raw: String,
    /// The hierarchy, decoded to UTF-8.
    pub path: Vec<String>,
    /// Lower-case attributes such as `\noselect` or `\sent`.
    pub attributes: Vec<String>,
}

impl Folder {
    pub fn selectable(&self) -> bool {
        !self
            .attributes
            .iter()
            .any(|attribute| attribute == "\\noselect" || attribute == "\\nonexistent")
    }

    pub fn is_inbox(&self) -> bool {
        self.path.len() == 1 && self.path[0].eq_ignore_ascii_case("inbox")
    }

    pub fn display(&self) -> String {
        self.path.join("/")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selected {
    pub uid_validity: u32,
    pub exists: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchItem {
    pub uid: u32,
    pub flags: Vec<String>,
    pub size: Option<u64>,
    pub internal_date: Option<String>,
    pub body: Option<Vec<u8>>,
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

pub struct Client {
    io: BufReader<Box<dyn Stream>>,
    next_tag: u32,
    timeout: Duration,
    capabilities: Vec<String>,
}

impl Client {
    /// Connects, upgrades to TLS as configured and signs in.
    pub async fn connect(config: &SourceConfig<'_>, timeout: Duration) -> Result<Self, ImapError> {
        if config.security == Security::None && !config.allow_insecure {
            return Err(ImapError::Address(
                "unencrypted connections to the source are not allowed".to_owned(),
            ));
        }
        let tcp = connect_tcp(config, timeout).await?;
        let stream: Box<dyn Stream> = match config.security {
            Security::Tls => Box::new(tls_handshake(tcp, config, timeout).await?),
            Security::StartTls | Security::None => Box::new(tcp),
        };
        let mut client = Self {
            io: BufReader::new(stream),
            next_tag: 1,
            timeout,
            capabilities: Vec::new(),
        };
        let greeting = client.read_response().await?;
        let text = greeting.head_text();
        if !(starts_with_ci(&text, "* OK") || starts_with_ci(&text, "* PREAUTH")) {
            return Err(ImapError::Refused {
                command: "the connection".to_owned(),
                text: clip(&text),
            });
        }
        if config.security == Security::StartTls {
            client.command("STARTTLS").await?;
            if !client.io.buffer().is_empty() {
                return Err(ImapError::Protocol("data after STARTTLS".to_owned()));
            }
            let inner = client.io.into_inner();
            let upgraded = tls_handshake(inner, config, timeout).await?;
            client.io = BufReader::new(Box::new(upgraded));
        }
        client.refresh_capabilities().await?;
        client.login(config.username, config.password).await?;
        Ok(client)
    }

    async fn refresh_capabilities(&mut self) -> Result<(), ImapError> {
        let responses = self.command("CAPABILITY").await?;
        self.capabilities = responses
            .iter()
            .map(Response::head_text)
            .filter(|text| starts_with_ci(text, "* CAPABILITY "))
            .flat_map(|text| {
                text[13..]
                    .split_ascii_whitespace()
                    .map(str::to_ascii_uppercase)
                    .collect::<Vec<_>>()
            })
            .collect();
        Ok(())
    }

    fn has_capability(&self, name: &str) -> bool {
        self.capabilities.iter().any(|value| value == name)
    }

    async fn login(&mut self, username: &str, password: &str) -> Result<(), ImapError> {
        let result = if self.has_capability("AUTH=PLAIN") {
            self.authenticate_plain(username, password).await
        } else if self.has_capability("LOGINDISABLED") {
            return Err(ImapError::Address(
                "the source server does not allow signing in on this connection; use TLS"
                    .to_owned(),
            ));
        } else {
            let (Some(user), Some(pass)) = (quoted(username), quoted(password)) else {
                return Err(ImapError::Address(
                    "the source server only offers LOGIN, which cannot carry these credentials"
                        .to_owned(),
                ));
            };
            self.command(&format!("LOGIN {user} {pass}"))
                .await
                .map(|_| ())
        };
        match result {
            Ok(()) => Ok(()),
            Err(ImapError::Refused { .. }) => Err(ImapError::AuthFailed),
            Err(error) => Err(error),
        }
    }

    async fn authenticate_plain(
        &mut self,
        username: &str,
        password: &str,
    ) -> Result<(), ImapError> {
        let tag = self.tag();
        self.write(format!("{tag} AUTHENTICATE PLAIN\r\n").as_bytes())
            .await?;
        let response = self.read_response().await?;
        let text = response.head_text();
        if !text.starts_with('+') {
            return Err(tagged_result(&tag, &text, "AUTHENTICATE")
                .err()
                .unwrap_or_else(|| ImapError::Protocol("expected a continuation".to_owned())));
        }
        let mut credentials = Vec::with_capacity(username.len() + password.len() + 2);
        credentials.push(0);
        credentials.extend_from_slice(username.as_bytes());
        credentials.push(0);
        credentials.extend_from_slice(password.as_bytes());
        let mut line = base64(&credentials).into_bytes();
        line.extend_from_slice(b"\r\n");
        self.write(&line).await?;
        self.finish(&tag, "AUTHENTICATE").await.map(|_| ())
    }

    /// Every selectable and unselectable folder; callers filter.
    pub async fn list(&mut self) -> Result<Vec<Folder>, ImapError> {
        let responses = self.command("LIST \"\" \"*\"").await?;
        let mut folders = Vec::new();
        for response in &responses {
            if let Some(folder) = parse_list(response)? {
                folders.push(folder);
            }
        }
        Ok(folders)
    }

    /// Opens a folder read-only.
    pub async fn examine(&mut self, folder: &Folder) -> Result<Selected, ImapError> {
        let responses = self
            .command_with_argument("EXAMINE", folder.raw.as_bytes())
            .await?;
        let mut uid_validity = None;
        let mut exists = 0;
        for response in &responses {
            let text = response.head_text();
            if let Some(value) = response_code(&text, "UIDVALIDITY") {
                uid_validity = value.parse().ok();
            }
            let mut words = text.split_ascii_whitespace();
            if let (Some("*"), Some(count), Some(kind)) = (words.next(), words.next(), words.next())
                && kind.eq_ignore_ascii_case("EXISTS")
            {
                exists = count.parse().unwrap_or(0);
            }
        }
        Ok(Selected {
            uid_validity: uid_validity
                .ok_or_else(|| ImapError::Protocol("EXAMINE without UIDVALIDITY".to_owned()))?,
            exists,
        })
    }

    /// UID, flags and size of the messages from `from_uid` on.
    pub async fn fetch_meta(&mut self, from_uid: u32) -> Result<Vec<FetchItem>, ImapError> {
        let responses = self
            .command(&format!("UID FETCH {from_uid}:* (UID FLAGS RFC822.SIZE)"))
            .await?;
        let mut items = fetch_items(&responses)?;
        // "n:*" also returns the last message when n is past it.
        items.retain(|item| item.uid >= from_uid);
        items.sort_by_key(|item| item.uid);
        items.dedup_by_key(|item| item.uid);
        Ok(items)
    }

    /// Full messages, without marking them seen.
    pub async fn fetch_bodies(&mut self, uids: &[u32]) -> Result<Vec<FetchItem>, ImapError> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let responses = self
            .command(&format!(
                "UID FETCH {} (UID FLAGS INTERNALDATE BODY.PEEK[])",
                uid_set(uids)
            ))
            .await?;
        let mut items = fetch_items(&responses)?;
        items.retain(|item| uids.contains(&item.uid));
        items.sort_by_key(|item| item.uid);
        items.dedup_by_key(|item| item.uid);
        Ok(items)
    }

    pub async fn logout(mut self) {
        let _ = self.command("LOGOUT").await;
    }

    fn tag(&mut self) -> String {
        let tag = format!("S{:05}", self.next_tag);
        self.next_tag = self.next_tag.wrapping_add(1);
        tag
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<(), ImapError> {
        let io = self.io.get_mut();
        tokio::time::timeout(self.timeout, async {
            io.write_all(bytes).await?;
            io.flush().await
        })
        .await
        .map_err(|_| ImapError::Timeout)??;
        Ok(())
    }

    async fn command(&mut self, command: &str) -> Result<Vec<Response>, ImapError> {
        let tag = self.tag();
        self.write(format!("{tag} {command}\r\n").as_bytes())
            .await?;
        let verb = command.split(' ').next().unwrap_or(command).to_owned();
        self.finish(&tag, &verb).await
    }

    /// A command with one string argument, sent quoted or, when it cannot
    /// be quoted, as a synchronizing literal.
    async fn command_with_argument(
        &mut self,
        verb: &str,
        argument: &[u8],
    ) -> Result<Vec<Response>, ImapError> {
        if let Some(quoted) = std::str::from_utf8(argument).ok().and_then(quoted) {
            return self.command(&format!("{verb} {quoted}")).await;
        }
        let tag = self.tag();
        self.write(format!("{tag} {verb} {{{}}}\r\n", argument.len()).as_bytes())
            .await?;
        let response = self.read_response().await?;
        let text = response.head_text();
        if !text.starts_with('+') {
            return Err(tagged_result(&tag, &text, verb)
                .err()
                .unwrap_or_else(|| ImapError::Protocol("expected a continuation".to_owned())));
        }
        let mut line = argument.to_vec();
        line.extend_from_slice(b"\r\n");
        self.write(&line).await?;
        self.finish(&tag, verb).await
    }

    /// Collects untagged responses until the command's tagged result.
    async fn finish(&mut self, tag: &str, verb: &str) -> Result<Vec<Response>, ImapError> {
        let mut untagged = Vec::new();
        loop {
            let response = self.read_response().await?;
            let text = response.head_text();
            if text.starts_with('*') {
                untagged.push(response);
            } else if text.starts_with('+') {
                return Err(ImapError::Protocol(format!(
                    "unexpected continuation after {verb}"
                )));
            } else {
                match tagged_result(tag, &text, verb)? {
                    true => return Ok(untagged),
                    false => continue,
                }
            }
        }
    }

    async fn read_response(&mut self) -> Result<Response, ImapError> {
        tokio::time::timeout(self.timeout, read_response(&mut self.io))
            .await
            .map_err(|_| ImapError::Timeout)?
    }
}

/// `Ok(true)` when `text` is the command's tagged OK, `Ok(false)` when it
/// belongs to another tag, an error for NO or BAD.
fn tagged_result(tag: &str, text: &str, verb: &str) -> Result<bool, ImapError> {
    let mut words = text.splitn(3, ' ');
    if words.next() != Some(tag) {
        return Ok(false);
    }
    let status = words.next().unwrap_or_default();
    if status.eq_ignore_ascii_case("OK") {
        Ok(true)
    } else {
        Err(ImapError::Refused {
            command: verb.to_ascii_uppercase(),
            text: clip(words.next().unwrap_or_default()),
        })
    }
}

async fn connect_tcp(config: &SourceConfig<'_>, timeout: Duration) -> Result<TcpStream, ImapError> {
    let resolved: Vec<SocketAddr> =
        tokio::time::timeout(timeout, tokio::net::lookup_host((config.host, config.port)))
            .await
            .map_err(|_| ImapError::Timeout)?
            .map_err(|_| ImapError::Address(format!("{} does not resolve", config.host)))?
            .collect();
    if resolved.is_empty() {
        return Err(ImapError::Address(format!(
            "{} does not resolve",
            config.host
        )));
    }
    // The address checked is the address connected to, so a name that
    // rebinds to a private address between checks cannot slip through.
    let allowed: Vec<SocketAddr> = resolved
        .into_iter()
        .filter(|address| config.allow_insecure || crate::webhooks::is_public(address.ip()))
        .collect();
    if allowed.is_empty() {
        return Err(ImapError::Address(format!(
            "{} resolves to a private or reserved address",
            config.host
        )));
    }
    let mut last_error = None;
    for address in allowed {
        match tokio::time::timeout(timeout, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(error)) => last_error = Some(ImapError::Io(error)),
            Err(_) => last_error = Some(ImapError::Timeout),
        }
    }
    Err(last_error.unwrap_or(ImapError::Timeout))
}

async fn tls_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    config: &SourceConfig<'_>,
    timeout: Duration,
) -> Result<tokio_rustls::client::TlsStream<S>, ImapError> {
    let server_name = ServerName::try_from(config.host.to_owned())
        .map_err(|_| ImapError::Address(format!("{} is not a valid TLS name", config.host)))?;
    let connector = tokio_rustls::TlsConnector::from(tls_config(config.allow_insecure)?);
    tokio::time::timeout(timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| ImapError::Timeout)?
        .map_err(|error| ImapError::Tls(error.to_string()))
}

fn tls_config(allow_insecure: bool) -> Result<Arc<rustls::ClientConfig>, ImapError> {
    use rustls_platform_verifier::BuilderVerifierExt;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|error| ImapError::Tls(error.to_string()))?;
    let config = if allow_insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate(provider)))
            .with_no_client_auth()
    } else {
        builder
            .with_platform_verifier()
            .map_err(|error| ImapError::Tls(error.to_string()))?
            .with_no_client_auth()
    };
    Ok(Arc::new(config))
}

/// Development only (`STARMAIL_MIGRATION_ALLOW_INSECURE`): accepts any
/// certificate, still checking the handshake signatures.
#[derive(Debug)]
struct AcceptAnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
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
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

// ------------------------------------------------------------------ parsing

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Text(Vec<u8>),
    Literal(Vec<u8>),
}

/// One server response: its text lines and the literals between them.
/// Always ends with a text part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    parts: Vec<Part>,
}

impl Response {
    /// The first line, lossily decoded.
    fn head_text(&self) -> String {
        match self.parts.first() {
            Some(Part::Text(text)) => String::from_utf8_lossy(text).into_owned(),
            _ => String::new(),
        }
    }

    #[cfg(test)]
    fn from_wire(wire: &[u8]) -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        runtime
            .block_on(read_response(&mut BufReader::new(wire)))
            .expect("response")
    }
}

async fn read_response<R: tokio::io::AsyncBufRead + Unpin>(
    io: &mut R,
) -> Result<Response, ImapError> {
    let mut parts = Vec::new();
    let mut total = 0usize;
    loop {
        let mut line = Vec::new();
        let read = (&mut *io)
            .take(MAX_LINE as u64 + 2)
            .read_until(b'\n', &mut line)
            .await?;
        if read == 0 {
            return Err(ImapError::Io(std::io::ErrorKind::UnexpectedEof.into()));
        }
        if !line.ends_with(b"\n") {
            return Err(ImapError::Protocol("response line too long".to_owned()));
        }
        line.pop();
        if line.ends_with(b"\r") {
            line.pop();
        }
        total += line.len();
        let literal = literal_length(&line);
        parts.push(Part::Text(line));
        let Some(length) = literal else {
            return Ok(Response { parts });
        };
        total += length;
        if length > MAX_LITERAL || total > MAX_RESPONSE {
            return Err(ImapError::Protocol(format!(
                "literal of {length} bytes is too large"
            )));
        }
        let mut literal = vec![0; length];
        io.read_exact(&mut literal).await?;
        parts.push(Part::Literal(literal));
    }
}

/// The length announced by a line ending in `{n}`.
fn literal_length(line: &[u8]) -> Option<usize> {
    let body = line.strip_suffix(b"}")?;
    let open = body.iter().rposition(|byte| *byte == b'{')?;
    let digits = &body[open + 1..];
    let digits = digits.strip_suffix(b"+").unwrap_or(digits);
    if digits.is_empty() || digits.len() > 12 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Atom(String),
    Str(Vec<u8>),
    List(Vec<Token>),
    Nil,
}

impl Token {
    fn as_text(&self) -> Option<String> {
        match self {
            Self::Atom(atom) => Some(atom.clone()),
            Self::Str(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
            _ => None,
        }
    }
}

struct Cursor<'a> {
    parts: &'a [Part],
    part: usize,
    position: usize,
}

impl Cursor<'_> {
    fn text(&self) -> &[u8] {
        match self.parts.get(self.part) {
            Some(Part::Text(text)) => text,
            _ => &[],
        }
    }

    fn peek(&self) -> Option<u8> {
        self.text().get(self.position).copied()
    }

    fn bump(&mut self) {
        self.position += 1;
    }

    fn atom(&mut self) -> String {
        let text = self.text();
        let start = self.position;
        let mut end = start;
        let mut brackets = 0usize;
        while let Some(&byte) = text.get(end) {
            match byte {
                b'[' => brackets += 1,
                b']' => brackets = brackets.saturating_sub(1),
                b' ' | b'(' | b')' if brackets == 0 => break,
                b'"' | b'{' if brackets == 0 && end > start => break,
                _ => {}
            }
            end += 1;
        }
        let end = end.max(start + 1).min(text.len());
        let atom = String::from_utf8_lossy(&text[start..end]).into_owned();
        self.position = end;
        atom
    }

    fn quoted(&mut self) -> Result<Vec<u8>, ImapError> {
        self.bump();
        let mut value = Vec::new();
        loop {
            match self.peek() {
                None => return Err(ImapError::Protocol("unterminated string".to_owned())),
                Some(b'"') => {
                    self.bump();
                    return Ok(value);
                }
                Some(b'\\') => {
                    self.bump();
                    let escaped = self
                        .peek()
                        .ok_or_else(|| ImapError::Protocol("unterminated string".to_owned()))?;
                    value.push(escaped);
                    self.bump();
                }
                Some(byte) => {
                    value.push(byte);
                    self.bump();
                }
            }
        }
    }

    fn literal(&mut self) -> Result<Vec<u8>, ImapError> {
        let rest = &self.text()[self.position..];
        if literal_length(rest).is_none() || rest.first() != Some(&b'{') {
            return Err(ImapError::Protocol(
                "literal not at the end of a line".to_owned(),
            ));
        }
        let Some(Part::Literal(bytes)) = self.parts.get(self.part + 1) else {
            return Err(ImapError::Protocol("missing literal".to_owned()));
        };
        self.part += 2;
        self.position = 0;
        Ok(bytes.clone())
    }
}

fn tokens(response: &Response) -> Result<Vec<Token>, ImapError> {
    let mut cursor = Cursor {
        parts: &response.parts,
        part: 0,
        position: 0,
    };
    parse_sequence(&mut cursor, 0)
}

fn parse_sequence(cursor: &mut Cursor<'_>, depth: usize) -> Result<Vec<Token>, ImapError> {
    let mut out = Vec::new();
    loop {
        while cursor.peek() == Some(b' ') {
            cursor.bump();
        }
        match cursor.peek() {
            None if depth == 0 => return Ok(out),
            None => return Err(ImapError::Protocol("unterminated list".to_owned())),
            Some(b')') if depth > 0 => {
                cursor.bump();
                return Ok(out);
            }
            Some(b')') => return Err(ImapError::Protocol("unbalanced list".to_owned())),
            Some(b'(') => {
                if depth >= MAX_DEPTH {
                    return Err(ImapError::Protocol("lists nested too deeply".to_owned()));
                }
                cursor.bump();
                out.push(Token::List(parse_sequence(cursor, depth + 1)?));
            }
            Some(b'"') => out.push(Token::Str(cursor.quoted()?)),
            Some(b'{') => out.push(Token::Str(cursor.literal()?)),
            Some(_) => {
                let atom = cursor.atom();
                out.push(if atom.eq_ignore_ascii_case("NIL") {
                    Token::Nil
                } else {
                    Token::Atom(atom)
                });
            }
        }
    }
}

fn parse_list(response: &Response) -> Result<Option<Folder>, ImapError> {
    if !starts_with_ci(&response.head_text(), "* LIST ") {
        return Ok(None);
    }
    let tokens = tokens(response)?;
    let [_, _, Token::List(attributes), delimiter, name, ..] = tokens.as_slice() else {
        return Err(ImapError::Protocol("malformed LIST response".to_owned()));
    };
    let raw = name
        .as_text()
        .ok_or_else(|| ImapError::Protocol("malformed LIST name".to_owned()))?;
    let delimiter = delimiter.as_text().and_then(|value| value.chars().next());
    let decoded = decode_modified_utf7(&raw);
    let path: Vec<String> = match delimiter {
        Some(delimiter) => decoded
            .split(delimiter)
            .filter(|segment| !segment.is_empty())
            .map(str::to_owned)
            .collect(),
        None => vec![decoded],
    };
    if path.is_empty() {
        return Ok(None);
    }
    Ok(Some(Folder {
        raw,
        path,
        attributes: attributes
            .iter()
            .filter_map(Token::as_text)
            .map(|attribute| attribute.to_ascii_lowercase())
            .collect(),
    }))
}

fn fetch_items(responses: &[Response]) -> Result<Vec<FetchItem>, ImapError> {
    let mut items = Vec::new();
    for response in responses {
        let head = response.head_text();
        let mut words = head.split_ascii_whitespace();
        let (Some("*"), Some(_), Some(kind)) = (words.next(), words.next(), words.next()) else {
            continue;
        };
        if !kind.eq_ignore_ascii_case("FETCH") {
            continue;
        }
        let tokens = tokens(response)?;
        let Some(Token::List(fields)) = tokens.get(3) else {
            return Err(ImapError::Protocol("malformed FETCH response".to_owned()));
        };
        let mut item = FetchItem::default();
        let mut has_uid = false;
        for pair in fields.chunks(2) {
            let [Token::Atom(key), value] = pair else {
                continue;
            };
            match key.to_ascii_uppercase().as_str() {
                "UID" => {
                    if let Some(uid) = value.as_text().and_then(|text| text.parse().ok()) {
                        item.uid = uid;
                        has_uid = true;
                    }
                }
                "FLAGS" => {
                    if let Token::List(flags) = value {
                        item.flags = flags.iter().filter_map(Token::as_text).collect();
                    }
                }
                "RFC822.SIZE" => item.size = value.as_text().and_then(|text| text.parse().ok()),
                "INTERNALDATE" => item.internal_date = value.as_text(),
                "BODY[]" => {
                    if let Token::Str(body) = value {
                        item.body = Some(body.clone());
                    }
                }
                _ => {}
            }
        }
        // Unsolicited updates (flag changes by another session) carry no UID.
        if has_uid {
            items.push(item);
        }
    }
    Ok(items)
}

/// The value of a response code such as `[UIDVALIDITY 3857529045]`.
fn response_code<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let start = text.find('[')?;
    let end = start + text[start..].find(']')?;
    let mut words = text[start + 1..end].split_ascii_whitespace();
    if words.next()?.eq_ignore_ascii_case(name) {
        words.next()
    } else {
        None
    }
}

/// A compact UID set: `1:3,7,9:10`.
fn uid_set(uids: &[u32]) -> String {
    let mut sorted = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut out = String::new();
    let mut index = 0;
    while index < sorted.len() {
        let start = sorted[index];
        let mut end = start;
        while index + 1 < sorted.len() && sorted[index + 1] == end + 1 {
            index += 1;
            end = sorted[index];
        }
        if !out.is_empty() {
            out.push(',');
        }
        if start == end {
            out.push_str(&start.to_string());
        } else {
            out.push_str(&format!("{start}:{end}"));
        }
        index += 1;
    }
    out
}

/// A quoted string, or `None` when the value needs a literal.
fn quoted(value: &str) -> Option<String> {
    if value.bytes().any(|byte| !(0x20..0x7f).contains(&byte)) {
        return None;
    }
    Some(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// Folder names are sent in modified UTF-7 (RFC 3501, section 5.1.3).
pub fn decode_modified_utf7(raw: &str) -> String {
    fn decode(raw: &str) -> Option<String> {
        let mut out = String::with_capacity(raw.len());
        let mut rest = raw;
        while let Some(start) = rest.find('&') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            let end = after.find('-')?;
            let encoded = &after[..end];
            if encoded.is_empty() {
                out.push('&');
            } else {
                let bytes = base64_decode_modified(encoded)?;
                if bytes.len() % 2 != 0 {
                    return None;
                }
                let units: Vec<u16> = bytes
                    .chunks(2)
                    .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                    .collect();
                out.push_str(&String::from_utf16(&units).ok()?);
            }
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        Some(out)
    }
    decode(raw).unwrap_or_else(|| raw.to_owned())
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let triple = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let value = u32::from_be_bytes([0, triple[0], triple[1], triple[2]]);
        for index in 0..4 {
            if index <= chunk.len() {
                out.push(BASE64[((value >> (18 - 6 * index)) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The modified base64 of RFC 3501 (`,` for `/`, no padding).
fn base64_decode_modified(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0;
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b',' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn starts_with_ci(text: &str, prefix: &str) -> bool {
    text.len() >= prefix.len()
        && text.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn clip(text: &str) -> String {
    text.chars().take(200).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fetch_responses_with_literals() {
        let wire = b"* 12 FETCH (UID 34 FLAGS (\\Seen $Forwarded) INTERNALDATE \"17-Jul-1996 02:44:25 -0700\" BODY[] {11}\r\nHello\r\nBye!)\r\n";
        let response = Response::from_wire(wire);
        let items = fetch_items(&[response]).unwrap();
        assert_eq!(
            items,
            vec![FetchItem {
                uid: 34,
                flags: vec!["\\Seen".to_owned(), "$Forwarded".to_owned()],
                size: None,
                internal_date: Some("17-Jul-1996 02:44:25 -0700".to_owned()),
                body: Some(b"Hello\r\nBye!".to_vec()),
            }]
        );

        let meta = Response::from_wire(b"* 1 FETCH (RFC822.SIZE 4096 UID 7 FLAGS ())\r\n");
        let unsolicited = Response::from_wire(b"* 2 FETCH (FLAGS (\\Deleted))\r\n");
        let items = fetch_items(&[meta, unsolicited]).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!((items[0].uid, items[0].size), (7, Some(4096)));
        assert!(items[0].flags.is_empty());
    }

    #[test]
    fn parses_list_responses() {
        let folder = |wire: &[u8]| parse_list(&Response::from_wire(wire)).unwrap().unwrap();
        let inbox = folder(b"* LIST (\\HasNoChildren) \"/\" INBOX\r\n");
        assert!(inbox.is_inbox() && inbox.selectable());

        let sent = folder(b"* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent Items\"\r\n");
        assert_eq!(sent.path, vec!["Sent Items"]);
        assert_eq!(sent.attributes, vec!["\\hasnochildren", "\\sent"]);

        let nested = folder(b"* LIST () \".\" \"Projects.Caf&AOk-\"\r\n");
        assert_eq!(nested.raw, "Projects.Caf&AOk-");
        assert_eq!(nested.path, vec!["Projects", "Caf\u{e9}"]);

        let literal = folder(b"* LIST (\\Noselect) \"/\" {7}\r\nArchive\r\n");
        assert_eq!(literal.path, vec!["Archive"]);
        assert!(!literal.selectable());

        let flat = folder(b"* LIST () NIL Notes\r\n");
        assert_eq!(flat.path, vec!["Notes"]);
        assert!(
            parse_list(&Response::from_wire(b"* OK hello\r\n"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rejects_malformed_and_oversized_responses() {
        assert!(tokens(&Response::from_wire(b"* 1 FETCH (UID 1\r\n")).is_err());
        assert!(tokens(&Response::from_wire(b"* 1 FETCH \"open\r\n")).is_err());
        let deep = format!("* {}{}\r\n", "(".repeat(40), ")".repeat(40));
        assert!(tokens(&Response::from_wire(deep.as_bytes())).is_err());

        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let huge = format!("* 1 FETCH (BODY[] {{{}}}\r\n", MAX_LITERAL + 1);
        let result = runtime.block_on(read_response(&mut BufReader::new(huge.as_bytes())));
        assert!(matches!(result, Err(ImapError::Protocol(_))));
        let truncated = runtime.block_on(read_response(&mut BufReader::new(
            &b"* 1 FETCH (BODY[] {10}\r\nabc"[..],
        )));
        assert!(matches!(truncated, Err(ImapError::Io(_))));
    }

    #[test]
    fn reads_response_codes_and_tagged_results() {
        assert_eq!(
            response_code("* OK [UIDVALIDITY 3857529045] UIDs valid", "UIDVALIDITY"),
            Some("3857529045")
        );
        assert_eq!(response_code("* OK [UIDNEXT 4] next", "UIDVALIDITY"), None);
        assert!(tagged_result("S00001", "S00001 OK done", "LIST").unwrap());
        assert!(!tagged_result("S00001", "S00002 OK done", "LIST").unwrap());
        assert!(matches!(
            tagged_result("S00001", "S00001 NO [AUTHENTICATIONFAILED] nope", "LOGIN"),
            Err(ImapError::Refused { .. })
        ));
    }

    #[test]
    fn encodes_arguments() {
        assert_eq!(uid_set(&[9, 1, 2, 3, 7, 10, 3]), "1:3,7,9:10");
        assert_eq!(uid_set(&[5]), "5");
        assert_eq!(quoted("a \"b\" \\c").unwrap(), "\"a \\\"b\\\" \\\\c\"");
        assert_eq!(quoted("caf\u{e9}"), None);
        assert_eq!(quoted("line\r\nbreak"), None);
        assert_eq!(base64(b"\0user\0pass"), "AHVzZXIAcGFzcw==");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(
            decode_modified_utf7("&ZeVnLIqe-"),
            "\u{65e5}\u{672c}\u{8a9e}"
        );
        assert_eq!(decode_modified_utf7("A&-B"), "A&B");
        assert_eq!(decode_modified_utf7("bad&AOk"), "bad&AOk");
        assert_eq!(literal_length(b"* 1 FETCH (BODY[] {42}"), Some(42));
        assert_eq!(literal_length(b"* OK {x}"), None);
    }
}
