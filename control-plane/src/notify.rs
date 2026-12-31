//! E-mail notices to tenant administrators (R3): an outbox in Postgres
//! (`notification_emails`) that the fleet's workers deliver through an SMTP
//! relay, with a deliberately small SMTP client: it submits plain-text
//! notices, so it needs EHLO, STARTTLS or implicit TLS, AUTH PLAIN, and one
//! DATA transaction.
//!
//! A notice is queued in the transaction that decides it, to the tenant's
//! security contacts (`tenant_security_contacts`) as they are at that
//! moment, once per `dedupe_key`. Without a relay configured
//! (`STARMAIL_NOTIFY_SMTP_URL`), notices wait in the outbox and the API's
//! metrics report their age.

use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use base64::Engine;
use chrono::{DateTime, Utc};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use sqlx::PgPool;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};
use tracing::{info, warn};
use uuid::Uuid;

use crate::metrics::WorkerMetrics;

/// How a delivery is retried: the wait after each failed attempt. After the
/// last one the notice is marked failed.
const BACKOFF: [u64; 7] = [60, 300, 900, 3_600, 3 * 3_600, 6 * 3_600, 12 * 3_600];
/// How long a claimed notice is left alone before another worker may retry
/// it (a worker that dies mid-send).
const CLAIM_LEASE: Duration = Duration::from_secs(600);
/// How often the outbox is checked.
const POLL: Duration = Duration::from_secs(15);
/// One SMTP step (connect, handshake, reply).
const STEP_TIMEOUT: Duration = Duration::from_secs(30);
/// Notices claimed per check.
const BATCH: i64 = 20;
/// Longest reply line kept.
const MAX_LINE: usize = 4096;
/// At most this many contacts per tenant.
pub const MAX_CONTACTS: usize = 10;

/// How the connection to the relay is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    /// `smtps://`: TLS from the first byte (port 465 by default).
    Implicit,
    /// `smtp://`: STARTTLS, required (port 587 by default).
    StartTls,
    /// `smtp+plain://`: no TLS. Development only.
    Plain,
}

/// The SMTP relay notices are submitted to.
#[derive(Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub security: Security,
    pub username: Option<String>,
    pub password: Option<String>,
    /// The envelope and header sender.
    pub from: String,
    /// `STARMAIL_NOTIFY_SMTP_CA`: trust these certificates (PEM) for the
    /// relay instead of the platform's roots.
    pub ca: Option<Vec<CertificateDer<'static>>>,
    /// The name given in EHLO.
    pub helo: String,
}

impl std::fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("security", &self.security)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("from", &self.from)
            .field("ca", &self.ca.as_ref().map(Vec::len))
            .finish()
    }
}

impl SmtpConfig {
    /// Parses `STARMAIL_NOTIFY_SMTP_URL` and the settings beside it. The URL
    /// carries no credentials; `smtp+plain://` needs `dev`, and credentials
    /// are never sent without TLS.
    pub fn parse(
        url: &str,
        from: &str,
        username: Option<String>,
        password: Option<String>,
        ca_pem: Option<&[u8]>,
        dev: bool,
    ) -> Result<Self, String> {
        let parsed = url::Url::parse(url.trim()).map_err(|_| "not a URL".to_owned())?;
        let (security, default_port) = match parsed.scheme() {
            "smtps" => (Security::Implicit, 465),
            "smtp" => (Security::StartTls, 587),
            "smtp+plain" if dev => (Security::Plain, 25),
            "smtp+plain" => return Err("smtp+plain:// is for development only".to_owned()),
            _ => return Err("the scheme must be smtps:// or smtp://".to_owned()),
        };
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("credentials belong in STARMAIL_NOTIFY_SMTP_USERNAME and \
                 STARMAIL_NOTIFY_SMTP_PASSWORD_FILE, not in the URL"
                .to_owned());
        }
        if !matches!(parsed.path(), "" | "/") || parsed.query().is_some() {
            return Err("the URL has a path or query".to_owned());
        }
        let host = parsed
            .host_str()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| "the URL has no host".to_owned())?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        if !valid_address(from) {
            return Err("STARMAIL_NOTIFY_FROM is not an e-mail address".to_owned());
        }
        if username.is_some() != password.is_some() {
            return Err("set both the username and the password, or neither".to_owned());
        }
        if security == Security::Plain && username.is_some() {
            return Err("credentials are never sent without TLS".to_owned());
        }
        let ca = match ca_pem {
            None => None,
            Some(pem) => {
                let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
                    .collect::<Result<_, _>>()
                    .map_err(|_| "STARMAIL_NOTIFY_SMTP_CA is not PEM".to_owned())?;
                if certs.is_empty() {
                    return Err("STARMAIL_NOTIFY_SMTP_CA holds no certificate".to_owned());
                }
                Some(certs)
            }
        };
        let helo = from
            .rsplit_once('@')
            .map(|(_, domain)| domain.to_owned())
            .unwrap_or_else(|| "localhost".to_owned());
        Ok(Self {
            host,
            port: parsed.port().unwrap_or(default_port),
            security,
            username,
            password,
            from: from.to_owned(),
            ca,
            helo,
        })
    }

    /// Reads the settings from the environment: `None` when
    /// `STARMAIL_NOTIFY_SMTP_URL` is unset.
    pub fn from_env(dev: bool) -> Result<Option<Self>, String> {
        let var = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let Some(url) = var("STARMAIL_NOTIFY_SMTP_URL") else {
            return Ok(None);
        };
        let from = var("STARMAIL_NOTIFY_FROM")
            .ok_or_else(|| "STARMAIL_NOTIFY_FROM is required with a relay".to_owned())?;
        let password = match var("STARMAIL_NOTIFY_SMTP_PASSWORD_FILE") {
            None => None,
            Some(path) => Some(
                std::fs::read_to_string(PathBuf::from(&path))
                    .map_err(|_| "STARMAIL_NOTIFY_SMTP_PASSWORD_FILE cannot be read".to_owned())?
                    .trim_end_matches(['\r', '\n'])
                    .to_owned(),
            ),
        };
        let ca = match var("STARMAIL_NOTIFY_SMTP_CA") {
            None => None,
            Some(path) => Some(
                std::fs::read(PathBuf::from(&path))
                    .map_err(|_| "STARMAIL_NOTIFY_SMTP_CA cannot be read".to_owned())?,
            ),
        };
        Self::parse(
            &url,
            &from,
            var("STARMAIL_NOTIFY_SMTP_USERNAME"),
            password,
            ca.as_deref(),
            dev,
        )
        .map(Some)
    }
}

/// A plausible single address: `local@domain`, no spaces, brackets, quotes
/// or line breaks (it goes into SMTP commands and headers as is).
pub fn valid_address(address: &str) -> bool {
    let Some((local, domain)) = address.rsplit_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && !domain.is_empty()
        && domain.len() <= 253
        && address.len() <= 254
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && address.chars().all(|c| {
            c.is_ascii_graphic() && !matches!(c, '<' | '>' | '(' | ')' | ',' | ';' | '"' | '\\')
        })
        && !local.contains('@')
}

/// A delivery failure: permanent ones (a 5xx reply) are not retried.
#[derive(Debug, thiserror::Error)]
pub enum SendError {
    #[error("refused: {0}")]
    Permanent(String),
    #[error("{0}")]
    Temporary(String),
}

impl SendError {
    fn reply(code: u16, text: &str) -> Self {
        let text = format!("{code} {}", clip(text));
        if (500..600).contains(&code) {
            Self::Permanent(text)
        } else {
            Self::Temporary(text)
        }
    }
}

fn clip(text: &str) -> String {
    text.chars().take(200).collect()
}

/// One message to submit.
#[derive(Debug, Clone)]
pub struct Message {
    pub id: Uuid,
    pub recipients: Vec<String>,
    pub subject: String,
    pub body: String,
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

struct Connection {
    stream: Box<dyn Io>,
    buffer: Vec<u8>,
    tls: bool,
}

impl Connection {
    async fn reply(&mut self) -> Result<(u16, String), SendError> {
        let mut text = String::new();
        loop {
            let line = self.line().await?;
            if line.len() < 3 || !line.as_bytes()[..3].iter().all(u8::is_ascii_digit) {
                return Err(SendError::Temporary(format!(
                    "malformed reply: {}",
                    clip(&line)
                )));
            }
            let code: u16 = line[..3].parse().unwrap_or(0);
            let more = line.as_bytes().get(3) == Some(&b'-');
            if !text.is_empty() {
                text.push(' ');
            }
            text.push_str(line.get(4..).unwrap_or_default());
            if !more {
                return Ok((code, text));
            }
        }
    }

    async fn line(&mut self) -> Result<String, SendError> {
        loop {
            if let Some(end) = self.buffer.windows(2).position(|w| w == b"\r\n") {
                let line: Vec<u8> = self.buffer.drain(..end + 2).take(end).collect();
                return Ok(String::from_utf8_lossy(&line).into_owned());
            }
            if self.buffer.len() > MAX_LINE {
                return Err(SendError::Temporary("reply line too long".to_owned()));
            }
            let mut chunk = [0_u8; 1024];
            let read = tokio::time::timeout(STEP_TIMEOUT, self.stream.read(&mut chunk))
                .await
                .map_err(|_| SendError::Temporary("the relay timed out".to_owned()))?
                .map_err(|error| SendError::Temporary(error.to_string()))?;
            if read == 0 {
                return Err(SendError::Temporary(
                    "the relay closed the connection".to_owned(),
                ));
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<(), SendError> {
        tokio::time::timeout(STEP_TIMEOUT, async {
            self.stream.write_all(bytes).await?;
            self.stream.flush().await
        })
        .await
        .map_err(|_| SendError::Temporary("the relay timed out".to_owned()))?
        .map_err(|error| SendError::Temporary(error.to_string()))
    }

    /// Sends one command and expects a reply in `expected` (a hundreds
    /// digit: 2 or 3).
    async fn command(&mut self, line: &str, expected: u16) -> Result<String, SendError> {
        self.write(format!("{line}\r\n").as_bytes()).await?;
        let (code, text) = self.reply().await?;
        if code / 100 != expected {
            let verb = line.split([' ', ':']).next().unwrap_or(line);
            return Err(match SendError::reply(code, &text) {
                SendError::Permanent(text) => SendError::Permanent(format!("{verb}: {text}")),
                SendError::Temporary(text) => SendError::Temporary(format!("{verb}: {text}")),
            });
        }
        Ok(text)
    }

    async fn ehlo(&mut self, helo: &str) -> Result<Vec<String>, SendError> {
        self.write(format!("EHLO {helo}\r\n").as_bytes()).await?;
        let mut lines = Vec::new();
        loop {
            let line = self.line().await?;
            let code: u16 = line.get(..3).and_then(|c| c.parse().ok()).unwrap_or(0);
            if code != 250 {
                return Err(SendError::reply(code, &line));
            }
            lines.push(line.get(4..).unwrap_or_default().to_ascii_uppercase());
            if line.as_bytes().get(3) != Some(&b'-') {
                return Ok(lines);
            }
        }
    }

    async fn upgrade(self, config: &SmtpConfig) -> Result<Self, SendError> {
        if !self.buffer.is_empty() {
            return Err(SendError::Temporary(
                "the relay sent data before the TLS handshake".to_owned(),
            ));
        }
        let name = ServerName::try_from(config.host.clone())
            .map_err(|_| SendError::Permanent(format!("{} is not a TLS name", config.host)))?;
        let connector = tokio_rustls::TlsConnector::from(tls_config(config)?);
        let stream = tokio::time::timeout(STEP_TIMEOUT, connector.connect(name, self.stream))
            .await
            .map_err(|_| SendError::Temporary("the TLS handshake timed out".to_owned()))?
            .map_err(|error| SendError::Temporary(format!("TLS: {error}")))?;
        Ok(Self {
            stream: Box::new(stream),
            buffer: Vec::new(),
            tls: true,
        })
    }
}

fn tls_config(config: &SmtpConfig) -> Result<Arc<rustls::ClientConfig>, SendError> {
    use rustls_platform_verifier::BuilderVerifierExt;

    let tls = |error: rustls::Error| SendError::Temporary(format!("TLS: {error}"));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(tls)?;
    let config = match &config.ca {
        Some(certs) => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in certs {
                roots.add(cert.clone()).map_err(tls)?;
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        None => builder
            .with_platform_verifier()
            .map_err(tls)?
            .with_no_client_auth(),
    };
    Ok(Arc::new(config))
}

/// Submits `message` to the relay. Recipients the relay refuses are left
/// out; the message fails only when it refuses all of them.
pub async fn send(config: &SmtpConfig, message: &Message) -> Result<(), SendError> {
    if message.recipients.is_empty() || !message.recipients.iter().all(|r| valid_address(r)) {
        return Err(SendError::Permanent("invalid recipients".to_owned()));
    }
    let tcp = tokio::time::timeout(
        STEP_TIMEOUT,
        TcpStream::connect((config.host.as_str(), config.port)),
    )
    .await
    .map_err(|_| SendError::Temporary("connecting to the relay timed out".to_owned()))?
    .map_err(|error| SendError::Temporary(format!("connecting to the relay: {error}")))?;
    let _ = tcp.set_nodelay(true);
    let mut connection = Connection {
        stream: Box::new(tcp),
        buffer: Vec::new(),
        tls: false,
    };
    if config.security == Security::Implicit {
        connection = connection.upgrade(config).await?;
    }
    let (code, text) = connection.reply().await?;
    if code != 220 {
        return Err(SendError::reply(code, &text));
    }
    let mut extensions = connection.ehlo(&config.helo).await?;
    if config.security == Security::StartTls {
        if !extensions.iter().any(|e| e == "STARTTLS") {
            return Err(SendError::Temporary(
                "the relay does not offer STARTTLS".to_owned(),
            ));
        }
        connection.command("STARTTLS", 2).await?;
        connection = connection.upgrade(config).await?;
        extensions = connection.ehlo(&config.helo).await?;
    }
    if let (Some(username), Some(password)) = (&config.username, &config.password) {
        if !connection.tls {
            return Err(SendError::Permanent(
                "credentials are never sent without TLS".to_owned(),
            ));
        }
        let offers_plain = extensions.iter().any(|e| {
            e.strip_prefix("AUTH")
                .is_some_and(|mechanisms| mechanisms.split([' ', '=']).any(|m| m == "PLAIN"))
        });
        if !offers_plain {
            return Err(SendError::Permanent(
                "the relay does not offer AUTH PLAIN".to_owned(),
            ));
        }
        let token =
            base64::engine::general_purpose::STANDARD.encode(format!("\0{username}\0{password}"));
        // Not through `command`: its error would quote the line.
        connection
            .write(format!("AUTH PLAIN {token}\r\n").as_bytes())
            .await?;
        let (code, text) = connection.reply().await?;
        if code != 235 {
            return Err(match SendError::reply(code, &text) {
                SendError::Permanent(text) => SendError::Permanent(format!("AUTH: {text}")),
                SendError::Temporary(text) => SendError::Temporary(format!("AUTH: {text}")),
            });
        }
    }
    connection
        .command(&format!("MAIL FROM:<{}>", config.from), 2)
        .await?;
    let mut accepted = 0;
    let mut refused = Vec::new();
    for recipient in &message.recipients {
        match connection
            .command(&format!("RCPT TO:<{recipient}>"), 2)
            .await
        {
            Ok(_) => accepted += 1,
            Err(error) => refused.push(error.to_string()),
        }
    }
    if accepted == 0 {
        let _ = connection.command("RSET", 2).await;
        let all_permanent = refused.iter().all(|e| e.starts_with("refused"));
        let text = refused.join("; ");
        return Err(if all_permanent {
            SendError::Permanent(text)
        } else {
            SendError::Temporary(text)
        });
    }
    connection.command("DATA", 3).await?;
    let mut data = format_message(config, message, Utc::now()).into_bytes();
    data.extend_from_slice(b".\r\n");
    connection.write(&data).await?;
    let (code, text) = connection.reply().await?;
    if code / 100 != 2 {
        return Err(SendError::reply(code, &text));
    }
    let _ = connection.command("QUIT", 2).await;
    if !refused.is_empty() {
        warn!(message_id = %message.id, refused = refused.len(), "the relay refused some recipients");
    }
    Ok(())
}

/// The message as submitted: ASCII headers, the body in base64 (so no line
/// can end the DATA and no 8-bit transport is needed), ending in CRLF.
pub fn format_message(config: &SmtpConfig, message: &Message, now: DateTime<Utc>) -> String {
    let header = |value: &str| -> String {
        value
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    };
    let subject = header(&message.subject);
    let subject = if subject.is_ascii() {
        subject
    } else {
        format!(
            "=?utf-8?B?{}?=",
            base64::engine::general_purpose::STANDARD.encode(subject.as_bytes())
        )
    };
    let mut out = String::new();
    out.push_str(&format!("From: StarMail <{}>\r\n", config.from));
    out.push_str(&format!("To: {}\r\n", message.recipients.join(", ")));
    out.push_str(&format!("Subject: {subject}\r\n"));
    out.push_str(&format!("Date: {}\r\n", now.to_rfc2822()));
    out.push_str(&format!(
        "Message-ID: <{}@{}>\r\n",
        message.id.simple(),
        config.helo
    ));
    out.push_str("Auto-Submitted: auto-generated\r\n");
    out.push_str("MIME-Version: 1.0\r\n");
    out.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    out.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
    let body = message.body.replace("\r\n", "\n").replace('\n', "\r\n");
    let encoded = base64::engine::general_purpose::STANDARD.encode(body.as_bytes());
    for chunk in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push_str("\r\n");
    }
    out
}

/// A notice to queue for one tenant's security contacts.
#[derive(Debug, Clone)]
pub struct Notice {
    pub tenant_id: Uuid,
    pub kind: &'static str,
    /// Queued once per key.
    pub dedupe_key: String,
    pub subject: String,
    pub body: String,
}

/// Queues `notice` to the tenant's security contacts, in `executor` (the
/// transaction that decided it). `false` when the tenant has no contacts or
/// the notice was queued before.
pub async fn queue<'e, E>(executor: E, notice: &Notice) -> Result<bool, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    let queued = sqlx::query(
        r#"
        INSERT INTO notification_emails
            (id, tenant_id, kind, dedupe_key, recipients, subject, body)
        SELECT $1, $2, $3, $4, array_agg(email ORDER BY email), $5, $6
        FROM tenant_security_contacts WHERE tenant_id = $2
        HAVING count(*) > 0
        ON CONFLICT (dedupe_key) DO NOTHING
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(notice.tenant_id)
    .bind(notice.kind)
    .bind(&notice.dedupe_key)
    .bind(&notice.subject)
    .bind(&notice.body)
    .execute(executor)
    .await?
    .rows_affected();
    Ok(queued > 0)
}

/// Delivers the outbox through the relay, from every fleet worker at once:
/// each claims its own notices.
pub struct Mailer {
    pool: PgPool,
    config: Arc<SmtpConfig>,
    metrics: Arc<WorkerMetrics>,
}

impl Mailer {
    pub fn new(pool: PgPool, config: SmtpConfig, metrics: Arc<WorkerMetrics>) -> Self {
        Self {
            pool,
            config: Arc::new(config),
            metrics,
        }
    }

    pub async fn run(self) {
        info!(relay = %self.config.host, port = self.config.port, "notice mailer started");
        loop {
            match self.deliver_due().await {
                Ok(0) => tokio::time::sleep(POLL).await,
                Ok(_) => {}
                Err(error) => {
                    warn!(%error, "notice delivery failed");
                    tokio::time::sleep(POLL).await;
                }
            }
        }
    }

    /// Claims and sends the notices that are due. Returns how many it tried.
    pub async fn deliver_due(&self) -> Result<usize, sqlx::Error> {
        let claimed: Vec<(Uuid, String, Vec<String>, String, String, i32)> = sqlx::query_as(
            r#"
            UPDATE notification_emails
            SET attempts = attempts + 1,
                next_attempt_at = now() + make_interval(secs => $2),
                updated_at = now()
            WHERE id IN (
                SELECT id FROM notification_emails
                WHERE status = 'pending' AND next_attempt_at <= now()
                ORDER BY next_attempt_at
                LIMIT $1
                FOR UPDATE SKIP LOCKED
            )
            RETURNING id, kind, recipients, subject, body, attempts
            "#,
        )
        .bind(BATCH)
        .bind(CLAIM_LEASE.as_secs_f64())
        .fetch_all(&self.pool)
        .await?;
        let count = claimed.len();
        for (id, kind, recipients, subject, body, attempts) in claimed {
            let started = Instant::now();
            let message = Message {
                id,
                recipients,
                subject,
                body,
            };
            let result = send(&self.config, &message).await;
            let outcome = match &result {
                Ok(()) => {
                    sqlx::query(
                        "UPDATE notification_emails
                         SET status = 'sent', sent_at = now(), updated_at = now(), last_error = NULL
                         WHERE id = $1",
                    )
                    .bind(id)
                    .execute(&self.pool)
                    .await?;
                    info!(notice_id = %id, %kind, elapsed_ms = started.elapsed().as_millis() as u64, "notice sent");
                    "sent"
                }
                Err(error) => {
                    let retry = match error {
                        SendError::Permanent(_) => None,
                        SendError::Temporary(_) => BACKOFF
                            .get(usize::try_from(attempts - 1).unwrap_or(0))
                            .copied(),
                    };
                    sqlx::query(
                        "UPDATE notification_emails
                         SET status = CASE WHEN $2::float8 IS NULL THEN 'failed' ELSE 'pending' END,
                             next_attempt_at = now() + make_interval(secs => COALESCE($2, 0)),
                             last_error = $3, updated_at = now()
                         WHERE id = $1",
                    )
                    .bind(id)
                    .bind(retry.map(|secs| secs as f64))
                    .bind(clip(&error.to_string()))
                    .execute(&self.pool)
                    .await?;
                    warn!(notice_id = %id, %kind, attempts, %error, retry_in_secs = ?retry, "notice not sent");
                    if retry.is_some() { "retry" } else { "failed" }
                }
            };
            self.metrics.notices.inc(&[&kind, outcome]);
        }
        Ok(count)
    }
}

/// Which notice of a root rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootStage {
    /// The root was rotated: rotate before the deadline.
    Rotated,
    /// A week before the deadline.
    WeekLeft,
    /// A day before the deadline.
    DayLeft,
    /// The previous root was retired with these secrets still issued
    /// under it: they stopped working.
    Invalidated,
}

impl RootStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rotated => "rotated",
            Self::WeekLeft => "week_left",
            Self::DayLeft => "day_left",
            Self::Invalidated => "invalidated",
        }
    }

    /// The reminder due when `left` remains before the deadline, if a
    /// rotation that left `window` to act has reached one.
    pub fn reminder(window: chrono::Duration, left: chrono::Duration) -> Option<Self> {
        let day = chrono::Duration::days(1);
        let week = chrono::Duration::days(7);
        // A reminder is sent only if the window is at least twice its lead
        // time, so it never lands right after the rotation's own notice (a
        // one-day window is a few milliseconds longer than a day).
        if left <= day && window >= day * 2 {
            Some(Self::DayLeft)
        } else if left <= week && left > day && window >= week * 2 {
            Some(Self::WeekLeft)
        } else {
            None
        }
    }
}

/// What a tenant's contacts are told about a root rotation.
pub struct RootNotice<'a> {
    pub stage: RootStage,
    pub tenant_id: Uuid,
    pub slug: &'a str,
    pub display_name: &'a str,
    pub root_id: &'a str,
    pub retire_by: Option<DateTime<Utc>>,
    /// The root may have leaked: the notice says so and asks for haste.
    pub urgent: bool,
    pub webhook_endpoints: usize,
    pub scim_tokens: usize,
    /// The API's public URL, for an absolute link to the notice.
    pub api_url: Option<&'a str>,
}

impl RootNotice<'_> {
    pub fn notice(&self) -> Notice {
        let deadline = self
            .retire_by
            .map(|at| at.format("%Y-%m-%d %H:%M UTC").to_string());
        // Only a rotation still running can be urgent: once retired, there
        // is nothing left to hurry.
        let urgent = self.urgent && self.stage != RootStage::Invalidated;
        let prefix = if urgent {
            "[StarMail] URGENT"
        } else {
            "[StarMail]"
        };
        let subject = match (self.stage, &deadline) {
            (RootStage::Invalidated, _) => format!(
                "{prefix} {}: webhook secrets or SCIM tokens stopped working",
                self.slug
            ),
            (_, Some(deadline)) => format!(
                "{prefix} {}: rotate webhook secrets and SCIM tokens by {deadline}",
                self.slug
            ),
            (_, None) => format!(
                "{prefix} {}: rotate webhook secrets and SCIM tokens",
                self.slug
            ),
        };
        let what = format!(
            "  - webhook endpoints: {}\n  - SCIM tokens: {}\n",
            self.webhook_endpoints, self.scim_tokens
        );
        let path = format!("/v1/tenants/{}/secret-notices", self.tenant_id);
        let link = match self.api_url {
            Some(base) => format!("{}{path}", base.trim_end_matches('/')),
            None => path,
        };
        let mut body = format!(
            "This is a security notice for the StarMail tenant \"{}\" ({}).\n\n",
            self.display_name, self.slug
        );
        match self.stage {
            RootStage::Invalidated => {
                body.push_str(
                    "The platform retired the key these secrets were issued under, \
                     before they were rotated. They no longer work:\n\n",
                );
                body.push_str(&what);
                body.push_str(
                    "\nWebhook endpoints have stopped delivering and SCIM tokens are \
                     refused. Rotate each endpoint's signing secret and issue new SCIM \
                     tokens to restore them.\n",
                );
            }
            stage => {
                if stage == RootStage::Rotated {
                    body.push_str(
                        "The platform rotated the key that webhook signing secrets and \
                         SCIM tokens are issued under. These secrets of your tenant were \
                         issued under the previous key:\n\n",
                    );
                } else {
                    body.push_str(
                        "Reminder: these secrets of your tenant were issued under a key \
                         the platform is retiring, and have not been rotated yet:\n\n",
                    );
                }
                body.push_str(&what);
                if urgent {
                    body.push_str(
                        "\nThe previous key may have been exposed. Until these secrets \
                         are rotated, someone holding it could forge webhook signatures \
                         from StarMail and SCIM tokens of your tenant. Rotate them as \
                         soon as you can.\n",
                    );
                }
                match &deadline {
                    Some(deadline) => body.push_str(&format!(
                        "\nThey keep working until {deadline}. After that the previous key \
                         is retired and they stop working: webhook endpoints stop \
                         delivering and SCIM tokens are refused.\n"
                    )),
                    None => {
                        body.push_str("\nThey keep working until the previous key is retired.\n")
                    }
                }
                body.push_str(
                    "\nRotate each endpoint's signing secret and replace the SCIM tokens \
                     in your identity provider.\n",
                );
            }
        }
        body.push_str(&format!(
            "\nWhich ones: the StarMail console shows them, as does {link}\n\
             Key id: {}\n\n\
             You receive this because this address is a security contact of the \
             tenant. Its administrators can change the contacts in the console.\n",
            self.root_id
        ));
        Notice {
            tenant_id: self.tenant_id,
            kind: match self.stage {
                RootStage::Invalidated => "secrets.invalidated",
                _ => "secrets.rotation_required",
            },
            dedupe_key: format!(
                "root:{}:{}:{}",
                self.root_id,
                self.tenant_id,
                self.stage.as_str()
            ),
            subject,
            body,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_urls_carry_no_credentials_and_plain_is_development_only() {
        let parse =
            |url: &str, dev| SmtpConfig::parse(url, "notices@starmail.test", None, None, None, dev);
        let relay = parse("smtp://relay.example.com", false).unwrap();
        assert_eq!((relay.port, relay.security), (587, Security::StartTls));
        assert_eq!(relay.helo, "starmail.test");
        let relay = parse("smtps://relay.example.com:2465", false).unwrap();
        assert_eq!((relay.port, relay.security), (2465, Security::Implicit));
        assert!(parse("smtp+plain://relay:25", false).is_err());
        assert_eq!(
            parse("smtp+plain://relay:25", true).unwrap().security,
            Security::Plain
        );
        assert!(parse("smtp://user:pass@relay.example.com", false).is_err());
        assert!(parse("http://relay.example.com", false).is_err());
        assert!(parse("smtp://relay.example.com/x", false).is_err());
        assert!(
            SmtpConfig::parse("smtp://relay", "not an address", None, None, None, false).is_err()
        );
        assert!(
            SmtpConfig::parse(
                "smtp+plain://relay",
                "a@b.test",
                Some("u".into()),
                Some("p".into()),
                None,
                true
            )
            .is_err(),
            "credentials never go out in the clear"
        );
        let debug = format!(
            "{:?}",
            SmtpConfig::parse(
                "smtp://relay",
                "a@b.test",
                Some("u".into()),
                Some("hunter2".into()),
                None,
                false
            )
            .unwrap()
        );
        assert!(!debug.contains("hunter2"), "{debug}");
    }

    #[test]
    fn addresses_that_could_break_a_command_are_refused() {
        assert!(valid_address("ops@acme.example"));
        assert!(valid_address("first.last+sec@sub.acme.example"));
        for bad in [
            "",
            "ops",
            "@acme.example",
            "ops@",
            "ops@localhost",
            "ops@acme.example>",
            "ops@acme.example\r\nRCPT TO:<x@y.z>",
            "a b@acme.example",
            "a,b@acme.example",
            "\"x\"@acme.example",
            "ops@.example",
        ] {
            assert!(!valid_address(bad), "{bad:?}");
        }
    }

    #[test]
    fn messages_are_ascii_with_a_base64_body() {
        let config = SmtpConfig::parse(
            "smtp://relay",
            "notices@starmail.test",
            None,
            None,
            None,
            false,
        )
        .unwrap();
        let message = Message {
            id: Uuid::nil(),
            recipients: vec!["a@acme.example".into(), "b@acme.example".into()],
            subject: "Ação\r\nBcc: evil@x.y".into(),
            body: "line one\n.\nção".into(),
        };
        let out = format_message(&config, &message, Utc::now());
        assert!(out.is_ascii(), "{out}");
        assert!(out.contains("To: a@acme.example, b@acme.example\r\n"));
        assert!(!out.contains("\r\nBcc:"), "{out}");
        assert!(out.contains("Subject: =?utf-8?B?"));
        assert!(out.ends_with("\r\n"));
        assert!(out.lines().all(|line| !line.starts_with('.')), "{out}");
        let encoded: String = out
            .split("\r\n\r\n")
            .nth(1)
            .unwrap()
            .split("\r\n")
            .collect();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "line one\r\n.\r\nção");
    }

    #[test]
    fn reminders_come_a_week_and_a_day_before_the_deadline() {
        let days = chrono::Duration::days;
        let hours = chrono::Duration::hours;
        assert_eq!(RootStage::reminder(days(30), days(10)), None);
        assert_eq!(
            RootStage::reminder(days(30), days(7)),
            Some(RootStage::WeekLeft)
        );
        assert_eq!(
            RootStage::reminder(days(30), hours(23)),
            Some(RootStage::DayLeft)
        );
        // A rotation that left less than two weeks skips the weekly reminder.
        assert_eq!(RootStage::reminder(days(3), days(2)), None);
        assert_eq!(RootStage::reminder(days(10), days(6)), None);
        assert_eq!(
            RootStage::reminder(days(3), hours(20)),
            Some(RootStage::DayLeft)
        );
        // ... and less than two days, both: not even a day and a moment
        // (the compromise default, measured from the transaction's start).
        assert_eq!(RootStage::reminder(hours(12), hours(1)), None);
        let compromise = hours(24) + chrono::Duration::milliseconds(5);
        assert_eq!(RootStage::reminder(compromise, hours(24)), None);
        assert_eq!(RootStage::reminder(compromise, hours(2)), None);
    }

    #[test]
    fn root_notices_say_what_to_rotate_and_by_when() {
        let tenant = Uuid::now_v7();
        let notice = RootNotice {
            stage: RootStage::Rotated,
            tenant_id: tenant,
            slug: "acme",
            display_name: "Acme Ltda",
            root_id: "r0",
            retire_by: Some("2027-01-30T12:00:00Z".parse().unwrap()),
            urgent: false,
            webhook_endpoints: 2,
            scim_tokens: 1,
            api_url: Some("https://api.starmail.test/"),
        };
        let urgent = RootNotice {
            urgent: true,
            ..notice
        }
        .notice();
        let notice = notice.notice();
        assert_eq!(notice.kind, "secrets.rotation_required");
        assert_eq!(notice.dedupe_key, format!("root:r0:{tenant}:rotated"));
        assert!(
            notice.subject.contains("by 2027-01-30 12:00 UTC"),
            "{}",
            notice.subject
        );
        assert!(notice.subject.starts_with("[StarMail] acme:"));
        assert!(!notice.body.contains("exposed"));
        assert!(
            urgent.subject.starts_with("[StarMail] URGENT acme:"),
            "{}",
            urgent.subject
        );
        assert!(urgent.body.contains("may have been exposed"));
        // The same notice, so the same dedupe key: urgency does not resend.
        assert_eq!(urgent.dedupe_key, notice.dedupe_key);
        assert!(notice.body.contains("webhook endpoints: 2"));
        assert!(notice.body.contains("SCIM tokens: 1"));
        assert!(notice.body.contains(&format!(
            "https://api.starmail.test/v1/tenants/{tenant}/secret-notices"
        )));
        let gone = RootNotice {
            stage: RootStage::Invalidated,
            retire_by: None,
            urgent: true,
            api_url: None,
            tenant_id: tenant,
            slug: "acme",
            display_name: "Acme",
            root_id: "r0",
            webhook_endpoints: 1,
            scim_tokens: 0,
        }
        .notice();
        assert_eq!(gone.kind, "secrets.invalidated");
        assert!(gone.body.contains("no longer work"));
        // Retired: nothing left to hurry.
        assert!(!gone.subject.contains("URGENT") && !gone.body.contains("exposed"));
    }

    /// A relay speaking just enough SMTP: STARTTLS with a certificate from
    /// a private CA, AUTH PLAIN, one transaction. Returns what it received.
    async fn fake_relay(
        listener: tokio::net::TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
        refuse: &'static [&'static str],
    ) -> (String, String) {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let (tcp, _) = listener.accept().await.unwrap();
        let mut plain = BufReader::new(tcp);
        plain
            .get_mut()
            .write_all(b"220 relay ESMTP\r\n")
            .await
            .unwrap();
        let mut line = String::new();
        plain.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("EHLO "), "{line}");
        plain
            .get_mut()
            .write_all(b"250-relay\r\n250-STARTTLS\r\n250 8BITMIME\r\n")
            .await
            .unwrap();
        line.clear();
        plain.read_line(&mut line).await.unwrap();
        assert_eq!(line, "STARTTLS\r\n");
        plain
            .get_mut()
            .write_all(b"220 go ahead\r\n")
            .await
            .unwrap();
        let tls = acceptor.accept(plain.into_inner()).await.unwrap();
        let mut tls = BufReader::new(tls);
        let mut auth = String::new();
        let mut data = String::new();
        loop {
            line.clear();
            if tls.read_line(&mut line).await.unwrap() == 0 {
                break;
            }
            let reply: &[u8] = if line.starts_with("EHLO") {
                b"250-relay\r\n250 AUTH LOGIN PLAIN\r\n"
            } else if line.starts_with("AUTH PLAIN") {
                auth = line.clone();
                b"235 ok\r\n"
            } else if line.starts_with("RCPT TO:") {
                if refuse.iter().any(|r| line.contains(r)) {
                    b"550 no such user\r\n"
                } else {
                    b"250 ok\r\n"
                }
            } else if line.starts_with("DATA") {
                tls.get_mut().write_all(b"354 go\r\n").await.unwrap();
                loop {
                    line.clear();
                    tls.read_line(&mut line).await.unwrap();
                    if line == ".\r\n" {
                        break;
                    }
                    data.push_str(&line);
                }
                b"250 queued\r\n"
            } else if line.starts_with("QUIT") {
                tls.get_mut().write_all(b"221 bye\r\n").await.unwrap();
                break;
            } else {
                b"250 ok\r\n"
            };
            tls.get_mut().write_all(reply).await.unwrap();
        }
        (auth, data)
    }

    fn private_ca() -> (CertificateDer<'static>, tokio_rustls::TlsAcceptor) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap(),
            )
            .unwrap();
        (
            ca.der().clone(),
            tokio_rustls::TlsAcceptor::from(Arc::new(server)),
        )
    }

    #[tokio::test]
    async fn a_notice_goes_out_over_starttls_to_a_relay_it_trusts() {
        let (ca, acceptor) = private_ca();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let relay = tokio::spawn(fake_relay(listener, acceptor, &["gone@"]));
        let mut config = SmtpConfig::parse(
            &format!("smtp://localhost:{port}"),
            "notices@starmail.test",
            Some("notifier".into()),
            Some("s3cret".into()),
            None,
            false,
        )
        .unwrap();
        config.ca = Some(vec![ca]);
        let message = Message {
            id: Uuid::now_v7(),
            recipients: vec!["ops@acme.example".into(), "gone@acme.example".into()],
            subject: "[StarMail] acme: rotate".into(),
            body: "hello".into(),
        };
        send(&config, &message).await.unwrap();
        let (auth, data) = relay.await.unwrap();
        let token = auth.trim_end().strip_prefix("AUTH PLAIN ").unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(token)
                .unwrap(),
            b"\0notifier\0s3cret"
        );
        assert!(data.contains("Subject: [StarMail] acme: rotate"), "{data}");
        assert!(data.contains("aGVsbG8="), "{data}");
    }

    #[tokio::test]
    async fn a_relay_it_does_not_trust_gets_nothing() {
        let (_, acceptor) = private_ca();
        let (other_ca, _) = private_ca();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let relay = tokio::spawn(async move {
            // The handshake fails on the client's side; the relay never
            // reads a command past STARTTLS.
            let _ =
                tokio::time::timeout(Duration::from_secs(5), fake_relay(listener, acceptor, &[]))
                    .await;
        });
        let mut config = SmtpConfig::parse(
            &format!("smtp://localhost:{port}"),
            "notices@starmail.test",
            Some("notifier".into()),
            Some("s3cret".into()),
            None,
            false,
        )
        .unwrap();
        config.ca = Some(vec![other_ca]);
        let message = Message {
            id: Uuid::now_v7(),
            recipients: vec!["ops@acme.example".into()],
            subject: "x".into(),
            body: "x".into(),
        };
        let error = send(&config, &message).await.unwrap_err();
        assert!(
            matches!(error, SendError::Temporary(ref text) if text.starts_with("TLS")),
            "{error}"
        );
        relay.abort();
    }
}
