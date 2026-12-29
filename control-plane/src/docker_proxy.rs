//! `starmail-docker-proxy`: the only holder of the Docker socket.
//!
//! The worker manages tenant cells through the Docker API. Handing it the
//! socket would make a worker compromise a host compromise: any client of
//! the socket can start a privileged container that mounts `/`. This proxy
//! sits between them and forwards only the calls the worker makes, on
//! resources named like StarMail's (`<prefix>-cell-<tenant>` and so on), and
//! inspects the bodies that could grant more:
//!
//! - containers are created only from the configured images, unprivileged,
//!   with all capabilities dropped but `NET_BIND_SERVICE`, `no-new-privileges`,
//!   memory and PID limits, the tenant's own volumes and network, `STALWART_*`
//!   environment only, and labels naming the tenant of the container's name;
//! - volumes are created without driver options (which can bind host paths);
//! - networks are plain bridges;
//! - execs run as the container's user, unprivileged, and only exec ids this
//!   proxy saw created can be started or read;
//! - network attachments name a StarMail container or a configured peer
//!   (the worker, the mail edge).
//!
//! Every body key is checked against an allowlist, so a field Docker adds
//! later is refused until it is reviewed. Each connection carries one request
//! (`Connection: close` upstream), so an allowed request cannot smuggle a
//! second one behind it.

use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use serde_json::Value;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
use tracing::{debug, warn};

const MAX_HEAD: usize = 64 * 1024;
/// Bodies the proxy inspects (create requests) are small JSON documents.
const MAX_INSPECTED_BODY: usize = 1024 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONNECTIONS: usize = 256;
const MANAGED_LABEL: &str = "com.starmail.managed";
const TENANT_LABEL: &str = "com.starmail.tenant-id";

#[derive(Debug, Clone)]
pub enum Upstream {
    #[cfg(unix)]
    Unix(std::path::PathBuf),
    Tcp(String),
}

impl Upstream {
    pub fn parse(value: &str) -> Option<Self> {
        if let Some(path) = value.strip_prefix("unix://") {
            #[cfg(unix)]
            return Some(Self::Unix(path.into()));
            #[cfg(not(unix))]
            {
                let _ = path;
                return None;
            }
        }
        let address = value.strip_prefix("tcp://")?;
        (!address.is_empty()).then(|| Self::Tcp(address.to_owned()))
    }

    async fn connect(&self) -> std::io::Result<Box<dyn Io>> {
        Ok(match self {
            #[cfg(unix)]
            Self::Unix(path) => Box::new(tokio::net::UnixStream::connect(path).await?),
            Self::Tcp(address) => Box::new(TcpStream::connect(address).await?),
        })
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// What may be done through the proxy.
#[derive(Debug, Clone)]
pub struct Policy {
    /// `STARMAIL_DOCKER_RESOURCE_PREFIX` of the worker.
    pub prefix: String,
    /// Images cells and helpers may run.
    pub images: Vec<String>,
    /// Containers that are not cells but may be inspected and attached to
    /// tenant networks: the worker itself and the mail edge.
    pub peers: Vec<String>,
    /// `STARMAIL_TENANT_SUBNETS`: when set, every tenant network must take
    /// exactly one subnet inside it, where `starmail-netguard` applies.
    pub subnets: Option<crate::netguard::TenantSubnets>,
    /// `STARMAIL_TENANT_DNS`: the resolvers every networked cell must be
    /// given, the only ones the guard lets DNS reach. Empty: cells keep
    /// Docker's default and may not name any.
    pub dns: Vec<String>,
}

/// A request the policy allows, and what the proxy must do with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// Forwarded as is, body streamed.
    Plain,
    /// The body is read and checked first.
    Inspect(BodyCheck),
    /// A recorded exec is used.
    Exec(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyCheck {
    /// The tenant (simple uuid) the container's name carries.
    Container(String),
    Volume,
    Network,
    Connect,
    ExecCreate,
}

impl Policy {
    /// Without a pool, Docker's own addresses; with one, a single subnet
    /// inside it and nothing else.
    fn check_ipam(&self, ipam: Option<&Value>) -> Result<(), String> {
        let Some(pool) = self.subnets else {
            return match ipam {
                None => Ok(()),
                Some(_) => Err("IPAM configuration not allowed".into()),
            };
        };
        let ipam = ipam
            .and_then(Value::as_object)
            .ok_or("a subnet from the tenant pool is required")?;
        only_keys(ipam, &["Config"])?;
        let configs = ipam
            .get("Config")
            .and_then(Value::as_array)
            .filter(|configs| configs.len() == 1)
            .ok_or("exactly one IPAM configuration is required")?;
        let config = configs[0]
            .as_object()
            .ok_or("IPAM configuration must be an object")?;
        only_keys(config, &["Subnet"])?;
        let subnet = string(config, "Subnet")?;
        if pool.contains(subnet) {
            Ok(())
        } else {
            Err("subnet outside the tenant pool".into())
        }
    }

    /// The tenant suffix of a managed name of `kind`, if `name` is one.
    fn tenant_of<'a>(&self, kind: &str, name: &'a str) -> Option<&'a str> {
        let suffix = name
            .strip_prefix(self.prefix.as_str())?
            .strip_prefix('-')?
            .strip_prefix(kind)?
            .strip_prefix('-')?;
        (suffix.len() == 32
            && suffix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then_some(suffix)
    }

    /// A cell or its restore helper: the tenant it belongs to.
    fn container_tenant<'a>(&self, name: &'a str) -> Option<&'a str> {
        self.tenant_of("cell", name.strip_suffix("-restore").unwrap_or(name))
    }

    fn is_peer(&self, name: &str) -> bool {
        self.peers.iter().any(|peer| peer == name)
    }

    /// Whether `method path?query` is allowed, and how to handle it.
    pub fn route(&self, method: &str, target: &str) -> Result<Route, String> {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let path = strip_version(path);
        let segments: Vec<String> = path
            .trim_start_matches('/')
            .split('/')
            .map(percent_decode)
            .collect::<Option<_>>()
            .ok_or("malformed path")?;
        let parts: Vec<&str> = segments.iter().map(String::as_str).collect();
        let deny = |why: &str| Err(format!("{method} {path}: {why}"));
        let container = |name: &str| self.container_tenant(name).is_some();
        match (method, parts.as_slice()) {
            ("GET" | "HEAD", ["_ping"]) | ("GET", ["version"]) => Ok(Route::Plain),

            // Images: inspect and pull the configured images only.
            ("GET", ["images", rest @ .., "json"]) if !rest.is_empty() => {
                let image = rest.join("/");
                if self.images.contains(&image) {
                    Ok(Route::Plain)
                } else {
                    deny("image not allowed")
                }
            }
            ("POST", ["images", "create"]) => {
                let from = query_value(query, "fromImage").unwrap_or_default();
                let image = match query_value(query, "tag").filter(|tag| !tag.is_empty()) {
                    Some(tag) => format!("{from}:{tag}"),
                    None => from,
                };
                if self.images.contains(&image) && query_value(query, "fromSrc").is_none() {
                    Ok(Route::Plain)
                } else {
                    deny("image not allowed")
                }
            }

            // Containers.
            ("POST", ["containers", "create"]) => {
                let name = query_value(query, "name").unwrap_or_default();
                match self.container_tenant(&name) {
                    Some(tenant) => Ok(Route::Inspect(BodyCheck::Container(tenant.to_owned()))),
                    None => deny("container name not managed"),
                }
            }
            ("GET", ["containers", name, "json"]) if container(name) || self.is_peer(name) => {
                Ok(Route::Plain)
            }
            ("POST", ["containers", name, "start" | "stop" | "restart" | "wait"])
                if container(name) =>
            {
                Ok(Route::Plain)
            }
            ("DELETE", ["containers", name]) if container(name) => {
                if query_value(query, "v").is_some_and(|v| v == "1" || v == "true") {
                    deny("removing anonymous volumes is not used")
                } else {
                    Ok(Route::Plain)
                }
            }
            ("GET", ["containers", name, "logs"]) if container(name) => Ok(Route::Plain),
            ("GET" | "PUT" | "HEAD", ["containers", name, "archive"]) if container(name) => {
                Ok(Route::Plain)
            }
            ("POST", ["containers", name, "exec"]) if container(name) => {
                Ok(Route::Inspect(BodyCheck::ExecCreate))
            }
            ("POST", ["exec", id, "start"]) | ("GET", ["exec", id, "json"]) => {
                Ok(Route::Exec((*id).to_owned()))
            }

            // Networks.
            ("POST", ["networks", "create"]) => Ok(Route::Inspect(BodyCheck::Network)),
            ("GET", ["networks", name]) | ("DELETE", ["networks", name])
                if self.tenant_of("net", name).is_some() =>
            {
                Ok(Route::Plain)
            }
            ("POST", ["networks", name, "connect" | "disconnect"])
                if self.tenant_of("net", name).is_some() =>
            {
                Ok(Route::Inspect(BodyCheck::Connect))
            }

            // Volumes.
            ("POST", ["volumes", "create"]) => Ok(Route::Inspect(BodyCheck::Volume)),
            ("GET" | "DELETE", ["volumes", name])
                if self.tenant_of("config", name).is_some()
                    || self.tenant_of("data", name).is_some() =>
            {
                Ok(Route::Plain)
            }

            _ => deny("not an operation the worker uses, or not a StarMail resource"),
        }
    }

    /// Checks an inspected body.
    pub fn check_body(&self, check: &BodyCheck, body: &Value) -> Result<(), String> {
        let object = body.as_object().ok_or("the body is not a JSON object")?;
        match check {
            BodyCheck::Container(tenant) => self.check_container(tenant, object),
            BodyCheck::Volume => {
                only_keys(object, &["Name", "Labels", "Driver"])?;
                if let Some(driver) = present(object, "Driver")
                    && driver.as_str() != Some("local")
                {
                    return Err("volume driver not allowed".into());
                }
                let name = string(object, "Name")?;
                let tenant = self
                    .tenant_of("config", name)
                    .or_else(|| self.tenant_of("data", name))
                    .ok_or("volume name not managed")?;
                labels_name(object, tenant)
            }
            BodyCheck::Network => {
                only_keys(
                    object,
                    &["Name", "Driver", "Labels", "CheckDuplicate", "IPAM"],
                )?;
                if string(object, "Driver")? != "bridge" {
                    return Err("network driver must be bridge".into());
                }
                self.check_ipam(present(object, "IPAM"))?;
                let name = string(object, "Name")?;
                let tenant = self
                    .tenant_of("net", name)
                    .ok_or("network name not managed")?;
                labels_name(object, tenant)
            }
            BodyCheck::Connect => {
                only_keys(object, &["Container", "EndpointConfig", "Force"])?;
                if present(object, "EndpointConfig").is_some() {
                    return Err("endpoint configuration not allowed".into());
                }
                let container = string(object, "Container")?;
                if self.container_tenant(container).is_some() || self.is_peer(container) {
                    Ok(())
                } else {
                    Err("container not managed".into())
                }
            }
            BodyCheck::ExecCreate => {
                only_keys(
                    object,
                    &["AttachStdout", "AttachStderr", "AttachStdin", "Tty", "Cmd"],
                )?;
                if present(object, "AttachStdin").and_then(Value::as_bool) == Some(true) {
                    return Err("exec stdin not allowed".into());
                }
                Ok(())
            }
        }
    }

    fn check_container(
        &self,
        tenant: &str,
        object: &serde_json::Map<String, Value>,
    ) -> Result<(), String> {
        only_keys(
            object,
            &[
                "Hostname",
                "Image",
                "Env",
                "Cmd",
                "ExposedPorts",
                "Labels",
                "StopTimeout",
                "HostConfig",
            ],
        )?;
        let image = string(object, "Image")?;
        if !self.images.iter().any(|allowed| allowed == image) {
            return Err(format!("image {image} not allowed"));
        }
        labels_name(object, tenant)?;
        for variable in present(object, "Env")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let variable = variable
                .as_str()
                .ok_or("environment entries must be strings")?;
            if !variable.starts_with("STALWART_") {
                return Err("only STALWART_ environment variables are allowed".into());
            }
        }
        let host = present(object, "HostConfig")
            .and_then(Value::as_object)
            .ok_or("HostConfig is required")?;
        only_keys(
            host,
            &[
                "Binds",
                "NetworkMode",
                "PortBindings",
                "RestartPolicy",
                "CapDrop",
                "CapAdd",
                "SecurityOpt",
                "ReadonlyRootfs",
                "Tmpfs",
                "Memory",
                "NanoCpus",
                "PidsLimit",
                "Init",
                "LogConfig",
                "Dns",
            ],
        )?;
        if strings(host, "CapDrop")? != ["ALL"] {
            return Err("CapDrop must be [ALL]".into());
        }
        if strings(host, "CapAdd")?
            .iter()
            .any(|cap| cap != "NET_BIND_SERVICE")
        {
            return Err("only NET_BIND_SERVICE may be added".into());
        }
        if strings(host, "SecurityOpt")? != ["no-new-privileges:true"] {
            return Err("SecurityOpt must be [no-new-privileges:true]".into());
        }
        for limit in ["Memory", "PidsLimit"] {
            if present(host, limit)
                .and_then(Value::as_i64)
                .is_none_or(|value| value <= 0)
            {
                return Err(format!("{limit} must be set"));
            }
        }
        let network = present(host, "NetworkMode")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if network != "none" && self.tenant_of("net", network) != Some(tenant) {
            return Err("NetworkMode must be none or the tenant's network".into());
        }
        let mut dns = strings(host, "Dns")?;
        dns.sort();
        let mut expected = self.dns.clone();
        expected.sort();
        let dns_given = present(host, "Dns").is_some();
        if (dns_given || network != "none") && dns != expected {
            return Err(if expected.is_empty() {
                "Dns is not allowed".into()
            } else {
                "Dns must be the configured tenant resolvers".into()
            });
        }
        for bind in strings(host, "Binds")? {
            let mut fields = bind.splitn(3, ':');
            let (source, target) = (
                fields.next().unwrap_or_default(),
                fields.next().unwrap_or_default(),
            );
            let own = self.tenant_of("config", source) == Some(tenant)
                || self.tenant_of("data", source) == Some(tenant);
            if !own || !target.starts_with('/') {
                return Err("binds must be the tenant's own volumes".into());
            }
        }
        if let Some(log) = present(host, "LogConfig")
            && log.get("Type").and_then(Value::as_str) != Some("json-file")
        {
            return Err("only the json-file log driver is allowed".into());
        }
        if let Some(policy) = present(host, "RestartPolicy") {
            let name = policy
                .get("Name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if !matches!(name, "" | "no" | "unless-stopped" | "on-failure" | "always") {
                return Err("unknown restart policy".into());
            }
        }
        Ok(())
    }
}

/// A key whose value is not null.
fn present<'a>(object: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a Value> {
    object.get(key).filter(|value| !value.is_null())
}

fn only_keys(object: &serde_json::Map<String, Value>, allowed: &[&str]) -> Result<(), String> {
    match object
        .iter()
        .find(|(key, value)| !value.is_null() && !allowed.contains(&key.as_str()))
    {
        Some((key, _)) => Err(format!("field {key} is not allowed")),
        None => Ok(()),
    }
}

fn string<'a>(object: &'a serde_json::Map<String, Value>, key: &str) -> Result<&'a str, String> {
    present(object, key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} is required"))
}

fn strings(object: &serde_json::Map<String, Value>, key: &str) -> Result<Vec<String>, String> {
    match present(object, key) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("{key} must hold strings"))
            })
            .collect(),
        Some(_) => Err(format!("{key} must be a list")),
    }
}

/// The labels mark the resource managed and name the tenant of its name.
fn labels_name(object: &serde_json::Map<String, Value>, tenant: &str) -> Result<(), String> {
    let labels = present(object, "Labels")
        .and_then(Value::as_object)
        .ok_or("Labels are required")?;
    let managed = labels.get(MANAGED_LABEL).and_then(Value::as_str) == Some("true");
    let named = labels
        .get(TENANT_LABEL)
        .and_then(Value::as_str)
        .and_then(|id| uuid::Uuid::try_parse(id).ok())
        .is_some_and(|id| id.simple().to_string() == tenant);
    if managed && named {
        Ok(())
    } else {
        Err("labels must mark the resource managed for the tenant of its name".into())
    }
}

/// `/v1.47/containers/...` → `/containers/...`.
fn strip_version(path: &str) -> &str {
    let Some(rest) = path.strip_prefix("/v") else {
        return path;
    };
    let end = rest.find('/').unwrap_or(rest.len());
    let version = &rest[..end];
    let numeric = !version.is_empty()
        && version.split('.').count() == 2
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    if numeric { &rest[end..] } else { path }
}

fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let hex = std::str::from_utf8(bytes.get(index + 1..index + 3)?).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                index += 3;
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    let text = String::from_utf8(out).ok()?;
    // A decoded separator or NUL would change what the daemon sees.
    (!text.contains('/') && !text.contains('\0') && text != ".." && text != ".").then_some(text)
}

fn query_value(query: &str, key: &str) -> Option<String> {
    let mut found = None;
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name == key {
            // A repeated key is ambiguous: refuse it rather than guess.
            if found.is_some() {
                return Some("\u{0}duplicate".to_owned());
            }
            found = Some(percent_decode_query(value)?);
        }
    }
    found
}

/// Query values may contain `/` (image names); only path segments may not.
fn percent_decode_query(value: &str) -> Option<String> {
    let decoded = percent_decode(&value.replace("%2F", "\u{1}").replace("%2f", "\u{1}"))?;
    let text = decoded.replace('\u{1}', "/");
    (!text.contains('\0')).then_some(text)
}

/// A parsed request head.
struct Head {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
}

impl Head {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn content_length(&self) -> Result<Option<usize>, String> {
        let values: Vec<&str> = self
            .headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case("content-length"))
            .map(|(_, value)| value.as_str())
            .collect();
        match values.as_slice() {
            [] => Ok(None),
            [value] => value
                .trim()
                .parse()
                .map(Some)
                .map_err(|_| "bad Content-Length".to_owned()),
            _ => Err("repeated Content-Length".to_owned()),
        }
    }

    fn chunked(&self) -> Result<bool, String> {
        match self
            .header("transfer-encoding")
            .map(|value| value.trim().to_ascii_lowercase())
        {
            None => Ok(false),
            Some(value) if value == "chunked" => Ok(true),
            Some(_) => Err("unsupported Transfer-Encoding".to_owned()),
        }
    }

    fn upgrade(&self) -> bool {
        self.header("upgrade").is_some()
    }

    /// The head sent upstream: one request per connection, and a body of
    /// `length` bytes when the proxy re-sends a buffered body.
    fn upstream(&self, length: Option<usize>) -> Vec<u8> {
        let mut out = format!("{} {} {}\r\n", self.method, self.target, self.version);
        for (key, value) in &self.headers {
            let lower = key.to_ascii_lowercase();
            let hop = matches!(
                lower.as_str(),
                "connection" | "keep-alive" | "proxy-connection" | "te"
            );
            let framing = length.is_some()
                && matches!(lower.as_str(), "content-length" | "transfer-encoding");
            if !hop && !framing {
                out.push_str(&format!("{key}: {value}\r\n"));
            }
        }
        if let Some(length) = length {
            out.push_str(&format!("Content-Length: {length}\r\n"));
        }
        out.push_str(if self.upgrade() {
            "Connection: Upgrade\r\n"
        } else {
            "Connection: close\r\n"
        });
        out.push_str("\r\n");
        out.into_bytes()
    }
}

fn parse_head(bytes: &[u8]) -> Result<Head, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "request head is not UTF-8")?;
    let mut lines = text.split("\r\n");
    let mut request = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(target), Some(version), None) = (
        request.next(),
        request.next(),
        request.next(),
        request.next(),
    ) else {
        return Err("malformed request line".into());
    };
    if !method.bytes().all(|b| b.is_ascii_uppercase())
        || !target.starts_with('/')
        || !version.starts_with("HTTP/1.")
    {
        return Err("malformed request line".into());
    }
    let mut headers = Vec::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (key, value) = line.split_once(':').ok_or("malformed header")?;
        if key.is_empty() || key.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err("malformed header".into());
        }
        headers.push((key.to_owned(), value.trim().to_owned()));
    }
    Ok(Head {
        method: method.to_owned(),
        target: target.to_owned(),
        version: version.to_owned(),
        headers,
    })
}

/// Shared state: the exec ids created through the proxy.
#[derive(Default)]
struct Execs(Mutex<HashSet<String>>);

impl Execs {
    fn insert(&self, id: String) {
        let mut ids = self.0.lock().expect("exec ids");
        // Execs are short-lived; keep the set bounded.
        if ids.len() > 10_000 {
            ids.clear();
        }
        ids.insert(id);
    }

    fn contains(&self, id: &str) -> bool {
        self.0.lock().expect("exec ids").contains(id)
    }
}

pub async fn serve(listener: TcpListener, upstream: Upstream, policy: Policy) {
    let policy = Arc::new(policy);
    let execs = Arc::new(Execs::default());
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((client, peer)) = listener.accept().await else {
            continue;
        };
        let Ok(permit) = slots.clone().acquire_owned().await else {
            return;
        };
        let (upstream, policy, execs) = (upstream.clone(), policy.clone(), execs.clone());
        tokio::spawn(async move {
            if let Err(error) = handle(client, &upstream, &policy, &execs).await {
                debug!(%peer, %error, "docker proxy connection ended");
            }
            drop(permit);
        });
    }
}

async fn deny(client: &mut TcpStream, status: &str, message: &str) -> std::io::Result<()> {
    let body =
        serde_json::json!({ "message": format!("starmail-docker-proxy: {message}") }).to_string();
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    client.write_all(response.as_bytes()).await?;
    client.shutdown().await
}

async fn handle(
    mut client: TcpStream,
    upstream: &Upstream,
    policy: &Policy,
    execs: &Execs,
) -> std::io::Result<()> {
    // The head, and whatever body bytes arrived with it.
    let mut buffer = Vec::with_capacity(4096);
    let head_end = loop {
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
        if buffer.len() > MAX_HEAD {
            return deny(
                &mut client,
                "431 Request Header Fields Too Large",
                "request head too large",
            )
            .await;
        }
        let mut chunk = [0_u8; 4096];
        let read = timeout(HEAD_TIMEOUT, client.read(&mut chunk))
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        if read == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let head = match parse_head(&buffer[..head_end - 4]) {
        Ok(head) => head,
        Err(why) => return deny(&mut client, "400 Bad Request", &why).await,
    };
    let early = buffer.split_off(head_end);
    let route = match policy.route(&head.method, &head.target) {
        Ok(route) => route,
        Err(why) => {
            // Paths only: bodies can carry secrets (a cell's environment).
            warn!(method = %head.method, target = %head.target, reason = %why, "docker call refused");
            return deny(&mut client, "403 Forbidden", &why).await;
        }
    };
    let (length, chunked) = match (head.content_length(), head.chunked()) {
        (Ok(length), Ok(chunked)) if !(chunked && length.is_some()) => (length, chunked),
        _ => return deny(&mut client, "400 Bad Request", "ambiguous body framing").await,
    };

    // Bodies the policy reads are buffered whole, then re-sent.
    let inspected = match &route {
        Route::Inspect(check) => {
            let body = read_body(&mut client, early.clone(), length, chunked).await?;
            let Some(body) = body else {
                return deny(&mut client, "413 Payload Too Large", "body too large").await;
            };
            let parsed: Value = match serde_json::from_slice(&body) {
                Ok(value) => value,
                Err(_) => return deny(&mut client, "400 Bad Request", "body is not JSON").await,
            };
            if let Err(why) = policy.check_body(check, &parsed) {
                warn!(method = %head.method, target = %head.target, reason = %why, "docker call refused");
                return deny(&mut client, "403 Forbidden", &why).await;
            }
            Some(body)
        }
        Route::Exec(id) if !execs.contains(id) => {
            warn!(method = %head.method, target = %head.target, "docker call refused: unknown exec");
            return deny(
                &mut client,
                "403 Forbidden",
                "exec not created through this proxy",
            )
            .await;
        }
        _ => None,
    };

    let mut server = upstream.connect().await?;
    match &inspected {
        Some(body) => {
            server.write_all(&head.upstream(Some(body.len()))).await?;
            server.write_all(body).await?;
        }
        None => {
            server.write_all(&head.upstream(None)).await?;
            relay_body(&mut client, &mut server, early, length, chunked).await?;
        }
    }
    server.flush().await?;

    let creates_exec = matches!(route, Route::Inspect(BodyCheck::ExecCreate));
    if creates_exec {
        // A small JSON answer: read it whole to record the exec id.
        let mut response = Vec::new();
        (&mut server)
            .take(MAX_INSPECTED_BODY as u64)
            .read_to_end(&mut response)
            .await?;
        if let Some(id) = exec_id(&response) {
            execs.insert(id);
        }
        client.write_all(&response).await?;
        return client.shutdown().await;
    }
    if head.upgrade() {
        // An attached exec: the connection becomes a raw stream both ways.
        tokio::io::copy_bidirectional(&mut client, &mut server).await?;
        return Ok(());
    }
    tokio::io::copy(&mut server, &mut client).await?;
    client.shutdown().await
}

/// The body of a request, at most `MAX_INSPECTED_BODY` bytes; `None` when
/// larger.
async fn read_body(
    client: &mut TcpStream,
    mut buffered: Vec<u8>,
    length: Option<usize>,
    chunked: bool,
) -> std::io::Result<Option<Vec<u8>>> {
    if chunked {
        let mut decoded = Vec::new();
        let mut sink = tokio::io::sink();
        let mut reader = Prefixed::new(buffered, client);
        relay_chunks(&mut reader, &mut sink, Some(&mut decoded)).await?;
        return Ok((decoded.len() <= MAX_INSPECTED_BODY).then_some(decoded));
    }
    let length = length.unwrap_or(0);
    if length > MAX_INSPECTED_BODY {
        return Ok(None);
    }
    while buffered.len() < length {
        let mut chunk = vec![0_u8; length - buffered.len()];
        let read = client.read(&mut chunk).await?;
        if read == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buffered.extend_from_slice(&chunk[..read]);
    }
    buffered.truncate(length);
    Ok(Some(buffered))
}

/// Streams the request body to the daemon, exactly as framed and no
/// further: bytes after it are never forwarded.
async fn relay_body(
    client: &mut TcpStream,
    server: &mut Box<dyn Io>,
    early: Vec<u8>,
    length: Option<usize>,
    chunked: bool,
) -> std::io::Result<()> {
    let mut reader = Prefixed::new(early, client);
    if chunked {
        return relay_chunks(&mut reader, server, None).await;
    }
    let length = length.unwrap_or(0) as u64;
    let copied = tokio::io::copy(&mut (&mut reader).take(length), server).await?;
    if copied < length {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

/// Copies one chunked body, chunk by chunk, up to and including its last
/// chunk and trailer; optionally keeps the decoded bytes.
async fn relay_chunks<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    mut decoded: Option<&mut Vec<u8>>,
) -> std::io::Result<()> {
    let invalid = || std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunked body");
    loop {
        let line = read_line(reader).await?;
        writer.write_all(&line).await?;
        let text = std::str::from_utf8(&line)
            .map_err(|_| invalid())?
            .trim_end();
        let size_text = text.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| invalid())?;
        if size == 0 {
            // Trailers end with an empty line.
            loop {
                let trailer = read_line(reader).await?;
                writer.write_all(&trailer).await?;
                if trailer == b"\r\n" {
                    return Ok(());
                }
            }
        }
        let mut remaining = size;
        let mut chunk = vec![0_u8; size.min(64 * 1024)];
        while remaining > 0 {
            let want = remaining.min(chunk.len());
            reader.read_exact(&mut chunk[..want]).await?;
            writer.write_all(&chunk[..want]).await?;
            if let Some(decoded) = decoded.as_deref_mut() {
                if decoded.len() + want > MAX_INSPECTED_BODY {
                    return Err(invalid());
                }
                decoded.extend_from_slice(&chunk[..want]);
            }
            remaining -= want;
        }
        let end = read_line(reader).await?;
        if end != b"\r\n" {
            return Err(invalid());
        }
        writer.write_all(&end).await?;
    }
}

async fn read_line<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut byte = [0_u8; 1];
    while !line.ends_with(b"\r\n") {
        if line.len() > 4096 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "line too long",
            ));
        }
        reader.read_exact(&mut byte).await?;
        line.push(byte[0]);
    }
    Ok(line)
}

/// Bytes already read, then the stream.
struct Prefixed<'a> {
    prefix: std::io::Cursor<Vec<u8>>,
    stream: &'a mut TcpStream,
}

impl<'a> Prefixed<'a> {
    fn new(prefix: Vec<u8>, stream: &'a mut TcpStream) -> Self {
        Self {
            prefix: std::io::Cursor::new(prefix),
            stream,
        }
    }
}

impl AsyncRead for Prefixed<'_> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let position = self.prefix.position() as usize;
        let remaining = self.prefix.get_ref().len() - position;
        if remaining > 0 {
            let take = remaining.min(buf.remaining());
            buf.put_slice(&self.prefix.get_ref()[position..position + take]);
            self.prefix.set_position((position + take) as u64);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut *self.stream).poll_read(cx, buf)
    }
}

/// The `Id` of an exec-create response (`Content-Length` or chunked).
fn exec_id(response: &[u8]) -> Option<String> {
    let end = response.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = std::str::from_utf8(&response[..end]).ok()?;
    if !head.starts_with("HTTP/1.1 201") && !head.starts_with("HTTP/1.0 201") {
        return None;
    }
    let body = &response[end..];
    let start = body.iter().position(|b| *b == b'{')?;
    let stop = body.iter().rposition(|b| *b == b'}')?;
    let value: Value = serde_json::from_slice(&body[start..=stop]).ok()?;
    let id = value.get("Id")?.as_str()?;
    (!id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit())).then(|| id.to_owned())
}

/// Configuration from the environment of `starmail-docker-proxy`.
pub struct ProxyConfig {
    pub bind: SocketAddr,
    pub upstream: Upstream,
    pub policy: Policy,
}

impl ProxyConfig {
    pub fn from_env() -> Result<Self, String> {
        let var = |name: &str| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.trim().is_empty())
        };
        let list = |name: &str| -> Vec<String> {
            var(name)
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect()
        };
        let bind = var("STARMAIL_DOCKER_PROXY_BIND")
            .unwrap_or_else(|| "0.0.0.0:2375".to_owned())
            .parse()
            .map_err(|_| "STARMAIL_DOCKER_PROXY_BIND is not an address")?;
        let upstream = Upstream::parse(
            &var("STARMAIL_DOCKER_PROXY_UPSTREAM")
                .unwrap_or_else(|| "unix:///var/run/docker.sock".to_owned()),
        )
        .ok_or("STARMAIL_DOCKER_PROXY_UPSTREAM must be unix://<path> or tcp://<host:port>")?;
        let prefix =
            var("STARMAIL_DOCKER_RESOURCE_PREFIX").unwrap_or_else(|| "starmail".to_owned());
        if prefix.is_empty()
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("STARMAIL_DOCKER_RESOURCE_PREFIX is not a valid prefix".into());
        }
        let images = list("STARMAIL_DOCKER_PROXY_IMAGES");
        if images.is_empty() {
            return Err("STARMAIL_DOCKER_PROXY_IMAGES must name the cell image".into());
        }
        Ok(Self {
            bind,
            upstream,
            policy: Policy {
                prefix,
                images,
                peers: list("STARMAIL_DOCKER_PROXY_PEERS"),
                subnets: var("STARMAIL_TENANT_SUBNETS")
                    .map(|value| crate::netguard::TenantSubnets::parse(&value))
                    .transpose()
                    .map_err(|error| format!("STARMAIL_TENANT_SUBNETS: {error}"))?,
                dns: crate::netguard::parse_resolvers(
                    &var("STARMAIL_TENANT_DNS").unwrap_or_default(),
                )
                .map_err(|error| format!("STARMAIL_TENANT_DNS: {error}"))?
                .iter()
                .map(ToString::to_string)
                .collect(),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const T: &str = "0123456789abcdef0123456789abcdef";
    const TENANT_ID: &str = "01234567-89ab-cdef-0123-456789abcdef";
    const OTHER: &str = "fedcba9876543210fedcba9876543210";

    fn policy() -> Policy {
        Policy {
            prefix: "starmail".into(),
            images: vec!["starmail/stalwart-oss:1.3.2".into()],
            peers: vec!["worker-1".into(), "edge-1".into()],
            subnets: None,
            dns: Vec::new(),
        }
    }

    fn labels() -> Value {
        json!({"com.starmail.managed": "true", "com.starmail.tenant-id": TENANT_ID, "com.starmail.spec": "x"})
    }

    fn cell() -> Value {
        json!({
            "Hostname": format!("starmail-cell-{T}"),
            "Image": "starmail/stalwart-oss:1.3.2",
            "Env": ["STALWART_HOSTNAME=mx.example", "STALWART_RECOVERY_ADMIN=admin:secret"],
            "ExposedPorts": {"8080/tcp": {}},
            "Labels": labels(),
            "StopTimeout": 30,
            "HostConfig": {
                "Binds": [format!("starmail-config-{T}:/etc/stalwart:rw"), format!("starmail-data-{T}:/var/lib/stalwart:rw")],
                "NetworkMode": format!("starmail-net-{T}"),
                "PortBindings": {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": ""}]},
                "RestartPolicy": {"Name": "unless-stopped"},
                "CapDrop": ["ALL"], "CapAdd": ["NET_BIND_SERVICE"],
                "SecurityOpt": ["no-new-privileges:true"],
                "ReadonlyRootfs": true, "Tmpfs": {"/tmp": "rw,noexec,nosuid"},
                "Memory": 1073741824, "NanoCpus": 2000000000, "PidsLimit": 512, "Init": true,
                "LogConfig": {"Type": "json-file", "Config": {"max-size": "10m"}},
                "Privileged": null
            }
        })
    }

    fn container_check() -> BodyCheck {
        BodyCheck::Container(T.into())
    }

    #[test]
    fn routes_follow_the_worker_and_its_names() {
        let p = policy();
        let ok = |method: &str, target: &str| p.route(method, target).is_ok();
        assert!(ok("GET", "/_ping"));
        assert!(ok("GET", "/v1.47/version"));
        assert!(ok("GET", "/v1.47/images/starmail/stalwart-oss:1.3.2/json"));
        assert!(!ok("GET", "/v1.47/images/alpine:3/json"));
        assert!(ok(
            "POST",
            "/images/create?fromImage=starmail%2Fstalwart-oss%3A1.3.2"
        ));
        assert!(ok(
            "POST",
            "/images/create?fromImage=starmail%2Fstalwart-oss&tag=1.3.2"
        ));
        assert!(!ok("POST", "/images/create?fromImage=alpine&tag=3"));
        assert!(!ok(
            "POST",
            "/images/create?fromImage=starmail%2Fstalwart-oss&tag=1.3.2&fromImage=alpine"
        ));
        assert_eq!(
            p.route(
                "POST",
                &format!("/v1.47/containers/create?name=starmail-cell-{T}")
            ),
            Ok(Route::Inspect(container_check()))
        );
        assert!(ok(
            "POST",
            &format!("/containers/create?name=starmail-cell-{T}-restore")
        ));
        for bad in [
            "other",
            &format!("starmail-cell-{T}x"),
            &format!("starmail-net-{T}"),
            "starmail-cell-ABC",
        ] {
            assert!(
                !ok("POST", &format!("/containers/create?name={bad}")),
                "{bad}"
            );
        }
        for (method, action) in [
            ("POST", "start"),
            ("POST", "stop"),
            ("POST", "restart"),
            ("POST", "wait"),
            ("GET", "logs"),
            ("GET", "json"),
            ("PUT", "archive"),
            ("GET", "archive"),
        ] {
            assert!(
                ok(
                    method,
                    &format!("/v1.47/containers/starmail-cell-{T}/{action}")
                ),
                "{action}"
            );
            assert!(
                !ok(method, &format!("/v1.47/containers/postgres/{action}")),
                "{action}"
            );
        }
        assert!(
            ok("GET", "/containers/worker-1/json"),
            "peers can be inspected"
        );
        assert!(!ok("POST", "/containers/worker-1/stop"), "but not managed");
        assert!(!ok("POST", "/containers/worker-1/exec"));
        assert!(ok(
            "DELETE",
            &format!("/containers/starmail-cell-{T}?force=true")
        ));
        assert!(!ok(
            "DELETE",
            &format!("/containers/starmail-cell-{T}?force=true&v=1")
        ));
        assert!(ok("GET", &format!("/networks/starmail-net-{T}")));
        assert!(!ok("GET", "/networks/bridge"));
        assert!(!ok("POST", "/networks/host/connect"));
        assert!(ok("DELETE", &format!("/volumes/starmail-data-{T}")));
        assert!(!ok("DELETE", "/volumes/starmail-control-plane-postgres"));
        // Anything else the daemon offers is refused.
        for (method, target) in [
            ("GET", "/containers/json"),
            ("POST", "/build"),
            ("POST", "/swarm/init"),
            ("GET", "/secrets"),
            ("POST", "/plugins/pull"),
            ("POST", "/containers/prune"),
            ("GET", "/events"),
            ("POST", "/session"),
            ("POST", "/images/load"),
            ("DELETE", "/images/starmail/stalwart-oss:1.3.2"),
        ] {
            assert!(!ok(method, target), "{method} {target}");
        }
        // Encoded separators and traversal do not reach another name.
        assert!(!ok(
            "GET",
            &format!("/containers/starmail-cell-{T}%2F..%2F..%2Fother/json")
        ));
        assert!(!ok("GET", "/containers/%2e%2e/json"));
        assert!(!ok(
            "GET",
            &format!("/containers/starmail-cell-{T}%00/json")
        ));
        assert_eq!(strip_version("/v1.47/x"), "/x");
        assert_eq!(strip_version("/volumes/x"), "/volumes/x");
    }

    #[test]
    fn cells_are_created_only_as_the_worker_creates_them() {
        let p = policy();
        assert_eq!(p.check_body(&container_check(), &cell()), Ok(()));
        let refused = |change: &dyn Fn(&mut Value)| {
            let mut body = cell();
            change(&mut body);
            p.check_body(&container_check(), &body).is_err()
        };
        assert!(refused(&|b| b["Image"] = json!("alpine:3")));
        assert!(refused(&|b| b["Entrypoint"] = json!(["/bin/sh"])));
        assert!(refused(&|b| b["User"] = json!("0")));
        assert!(refused(&|b| b["Env"] = json!(["LD_PRELOAD=/tmp/x.so"])));
        assert!(refused(&|b| b["Labels"]["com.starmail.tenant-id"] =
            json!("fedcba98-7654-3210-fedc-ba9876543210")));
        assert!(refused(&|b| b["Labels"] = json!({})));
        assert!(refused(&|b| b["HostConfig"]["Privileged"] = json!(true)));
        assert!(refused(
            &|b| b["HostConfig"]["CapAdd"] = json!(["SYS_ADMIN"])
        ));
        assert!(refused(&|b| b["HostConfig"]["CapDrop"] = json!([])));
        assert!(refused(
            &|b| b["HostConfig"]["SecurityOpt"] = json!(["seccomp=unconfined"])
        ));
        assert!(refused(&|b| b["HostConfig"]["Binds"] = json!(["/:/host"])));
        assert!(refused(
            &|b| b["HostConfig"]["Binds"] = json!(["/var/run/docker.sock:/var/run/docker.sock"])
        ));
        assert!(refused(&|b| b["HostConfig"]["Binds"] =
            json!([format!("starmail-data-{OTHER}:/var/lib/stalwart")])));
        assert!(refused(&|b| b["HostConfig"]["Mounts"] =
            json!([{"Type": "bind", "Source": "/", "Target": "/h"}])));
        assert!(refused(&|b| b["HostConfig"]["NetworkMode"] = json!("host")));
        assert!(refused(
            &|b| b["HostConfig"]["NetworkMode"] = json!(format!("starmail-net-{OTHER}"))
        ));
        assert!(refused(&|b| b["HostConfig"]["PidMode"] = json!("host")));
        assert!(refused(
            &|b| b["HostConfig"]["Devices"] = json!([{"PathOnHost": "/dev/sda"}])
        ));
        assert!(refused(&|b| b["HostConfig"]["Memory"] = json!(0)));
        assert!(refused(&|b| {
            b["HostConfig"].as_object_mut().unwrap().remove("PidsLimit");
        }));
        assert!(refused(
            &|b| b["HostConfig"]["LogConfig"] = json!({"Type": "syslog"})
        ));
        assert!(refused(&|b| {
            b.as_object_mut().unwrap().remove("HostConfig");
        }));
        // The restore helper: no network, the tenant's volumes.
        assert!(!refused(&|b| b["HostConfig"]["NetworkMode"] = json!("none")));
        // Without configured resolvers, a cell names none.
        assert!(refused(&|b| b["HostConfig"]["Dns"] = json!(["10.0.0.53"])));
        assert!(refused(
            &|b| b["HostConfig"]["DnsOptions"] = json!(["ndots:0"])
        ));
        assert!(refused(
            &|b| b["HostConfig"]["DnsSearch"] = json!(["corp.internal"])
        ));
        // With them, every networked cell is given exactly those.
        let resolved = Policy {
            dns: vec!["1.1.1.1".into(), "9.9.9.9".into()],
            ..policy()
        };
        let check = |change: &dyn Fn(&mut Value)| {
            let mut body = cell();
            change(&mut body);
            resolved.check_body(&container_check(), &body)
        };
        assert!(check(&|_| {}).is_err(), "resolvers are required");
        assert_eq!(
            check(&|b| b["HostConfig"]["Dns"] = json!(["9.9.9.9", "1.1.1.1"])),
            Ok(())
        );
        for dns in [
            json!(["1.1.1.1"]),
            json!(["1.1.1.1", "9.9.9.9", "10.0.0.53"]),
            json!(["10.0.0.53", "9.9.9.9"]),
            json!([]),
            json!("1.1.1.1"),
        ] {
            assert!(
                check(&|b| b["HostConfig"]["Dns"] = dns.clone()).is_err(),
                "{dns}"
            );
        }
        // A helper without a network needs none.
        assert_eq!(
            check(&|b| b["HostConfig"]["NetworkMode"] = json!("none")),
            Ok(())
        );
    }

    #[test]
    fn volumes_networks_attachments_and_execs_are_checked() {
        let p = policy();
        let volume = json!({"Name": format!("starmail-data-{T}"), "Labels": labels()});
        assert_eq!(p.check_body(&BodyCheck::Volume, &volume), Ok(()));
        let mut bound = volume.clone();
        bound["DriverOpts"] = json!({"type": "none", "o": "bind", "device": "/"});
        assert!(
            p.check_body(&BodyCheck::Volume, &bound).is_err(),
            "driver options bind host paths"
        );
        assert!(
            p.check_body(
                &BodyCheck::Volume,
                &json!({"Name": "data", "Labels": labels()})
            )
            .is_err()
        );
        let network =
            json!({"Name": format!("starmail-net-{T}"), "Driver": "bridge", "Labels": labels()});
        assert_eq!(p.check_body(&BodyCheck::Network, &network), Ok(()));
        let mut options = network.clone();
        options["Options"] = json!({"com.docker.network.bridge.name": "docker0"});
        assert!(p.check_body(&BodyCheck::Network, &options).is_err());
        let mut driver = network.clone();
        driver["Driver"] = json!("macvlan");
        assert!(p.check_body(&BodyCheck::Network, &driver).is_err());
        // Without a pool, no IPAM; with one, exactly one subnet inside it.
        let mut addressed = network.clone();
        addressed["IPAM"] = json!({"Config": [{"Subnet": "10.240.0.16/28"}]});
        assert!(p.check_body(&BodyCheck::Network, &addressed).is_err());
        let pooled = Policy {
            subnets: Some(crate::netguard::TenantSubnets::parse("10.240.0.0/12").unwrap()),
            ..policy()
        };
        assert_eq!(pooled.check_body(&BodyCheck::Network, &addressed), Ok(()));
        assert!(
            pooled.check_body(&BodyCheck::Network, &network).is_err(),
            "Docker's own addresses escape the guard"
        );
        for ipam in [
            json!({"Config": [{"Subnet": "172.18.0.0/16"}]}),
            json!({"Config": [{"Subnet": "10.240.0.0/8"}]}),
            json!({"Config": [{"Subnet": "10.240.0.16/28"}, {"Subnet": "10.240.0.32/28"}]}),
            json!({"Config": [{"Subnet": "10.240.0.16/28", "Gateway": "10.240.0.1"}]}),
            json!({"Config": [{"Subnet": "10.240.0.16/28"}], "Driver": "custom"}),
            json!({"Config": []}),
            json!("10.240.0.16/28"),
        ] {
            let mut body = network.clone();
            body["IPAM"] = ipam.clone();
            assert!(
                pooled.check_body(&BodyCheck::Network, &body).is_err(),
                "{ipam}"
            );
        }
        for container in [format!("starmail-cell-{T}"), "edge-1".to_owned()] {
            assert_eq!(
                p.check_body(&BodyCheck::Connect, &json!({"Container": container})),
                Ok(())
            );
        }
        assert!(
            p.check_body(&BodyCheck::Connect, &json!({"Container": "postgres"}))
                .is_err()
        );
        assert!(
            p.check_body(
                &BodyCheck::Connect,
                &json!({"Container": "edge-1", "EndpointConfig": {"IPAddress": "10.0.0.1"}})
            )
            .is_err()
        );
        let exec =
            json!({"AttachStdout": true, "AttachStderr": true, "Cmd": ["stalwart", "--version"]});
        assert_eq!(p.check_body(&BodyCheck::ExecCreate, &exec), Ok(()));
        for (key, value) in [
            ("Privileged", json!(true)),
            ("User", json!("root")),
            ("Env", json!(["A=1"])),
            ("AttachStdin", json!(true)),
        ] {
            let mut bad = exec.clone();
            bad[key] = value;
            assert!(p.check_body(&BodyCheck::ExecCreate, &bad).is_err(), "{key}");
        }
    }

    #[test]
    fn exec_ids_come_from_created_responses_only() {
        let response = b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 74\r\n\r\n{\"Id\":\"8f2c1d3e4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f1\"}\n";
        assert_eq!(
            exec_id(response).as_deref(),
            Some("8f2c1d3e4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f1")
        );
        assert_eq!(
            exec_id(b"HTTP/1.1 404 Not Found\r\n\r\n{\"Id\":\"abc\"}"),
            None
        );
        assert_eq!(
            exec_id(b"HTTP/1.1 201 Created\r\n\r\n{\"Id\":\"../x\"}"),
            None
        );
    }

    /// A fake daemon that records each request and answers with `answer`.
    async fn fake_daemon(
        answer: &'static str,
    ) -> (String, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let sender = sender.clone();
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let mut chunk = [0_u8; 8192];
                    // Read until the client stops sending for a moment.
                    while let Ok(Ok(read)) =
                        timeout(Duration::from_millis(300), stream.read(&mut chunk)).await
                    {
                        if read == 0 {
                            break;
                        }
                        seen.extend_from_slice(&chunk[..read]);
                    }
                    let _ = sender.send(seen);
                    let _ = stream.write_all(answer.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (address, receiver)
    }

    async fn start_proxy(daemon: String) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, Upstream::Tcp(daemon), policy()));
        address
    }

    async fn send(proxy: SocketAddr, request: &[u8]) -> String {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(request).await.unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    #[tokio::test]
    async fn the_proxy_forwards_allowed_calls_and_refuses_the_rest() {
        let (daemon, mut seen) =
            fake_daemon("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .await;
        let proxy = start_proxy(daemon).await;

        // Allowed: forwarded with Connection: close, nothing after the body.
        let request = format!(
            "PUT /v1.47/containers/starmail-cell-{T}/archive?path=/tmp HTTP/1.1\r\nHost: docker\r\nConnection: keep-alive\r\nContent-Length: 5\r\n\r\nhelloGET /containers/json HTTP/1.1\r\n\r\n"
        );
        assert!(send(proxy, request.as_bytes()).await.ends_with("OK"));
        let forwarded = String::from_utf8(seen.recv().await.unwrap()).unwrap();
        assert!(forwarded.contains("Connection: close\r\n"), "{forwarded}");
        assert!(!forwarded.contains("keep-alive"));
        assert!(
            forwarded.ends_with("\r\n\r\nhello"),
            "no smuggled request: {forwarded}"
        );

        // Chunked bodies are relayed to their last chunk only.
        let request = format!(
            "PUT /containers/starmail-cell-{T}/archive?path=/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\nGET /secrets HTTP/1.1\r\n\r\n"
        );
        send(proxy, request.as_bytes()).await;
        let forwarded = String::from_utf8(seen.recv().await.unwrap()).unwrap();
        assert!(
            forwarded.ends_with("5\r\nhello\r\n0\r\n\r\n"),
            "{forwarded}"
        );

        // Refused calls never reach the daemon.
        for request in [
            "GET /containers/json HTTP/1.1\r\n\r\n".to_owned(),
            "POST /containers/postgres/stop HTTP/1.1\r\nContent-Length: 0\r\n\r\n".to_owned(),
            format!(
                "POST /containers/create?name=starmail-cell-{T} HTTP/1.1\r\nContent-Length: 17\r\n\r\n{{\"Image\":\"alpine\"}}"
            ),
            "POST /exec/abc/start HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}".to_owned(),
            format!(
                "PUT /containers/starmail-cell-{T}/archive HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nx"
            ),
        ] {
            let response = send(proxy, request.as_bytes()).await;
            assert!(response.starts_with("HTTP/1.1 4"), "{request}: {response}");
            assert!(response.contains("starmail-docker-proxy"));
        }
        assert!(
            timeout(Duration::from_millis(500), seen.recv())
                .await
                .is_err(),
            "nothing forwarded"
        );

        // A valid create is re-sent with its exact length.
        let body = cell().to_string();
        let request = format!(
            "POST /containers/create?name=starmail-cell-{T} HTTP/1.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
            body.len()
        );
        send(proxy, request.as_bytes()).await;
        let forwarded = String::from_utf8(seen.recv().await.unwrap()).unwrap();
        assert!(forwarded.contains(&format!("Content-Length: {}\r\n", body.len())));
        assert!(!forwarded.to_ascii_lowercase().contains("transfer-encoding"));
        assert!(forwarded.ends_with(&body));
    }

    #[tokio::test]
    async fn execs_are_usable_only_once_created_through_the_proxy() {
        let id = "8f2c1d3e4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f1";
        let created: &'static str = Box::leak(
            format!(
                "HTTP/1.1 201 Created\r\nContent-Length: {}\r\n\r\n{{\"Id\":\"{id}\"}}",
                id.len() + 9
            )
            .into_boxed_str(),
        );
        let (daemon, mut seen) = fake_daemon(created).await;
        let proxy = start_proxy(daemon).await;
        let inspect = format!("GET /exec/{id}/json HTTP/1.1\r\n\r\n");
        assert!(
            send(proxy, inspect.as_bytes())
                .await
                .starts_with("HTTP/1.1 403")
        );
        let body = r#"{"AttachStdout":true,"AttachStderr":true,"Cmd":["true"]}"#;
        let create = format!(
            "POST /containers/starmail-cell-{T}/exec HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        assert!(
            send(proxy, create.as_bytes())
                .await
                .starts_with("HTTP/1.1 201")
        );
        seen.recv().await.unwrap();
        assert!(
            send(proxy, inspect.as_bytes())
                .await
                .starts_with("HTTP/1.1 201"),
            "now known"
        );
    }
}
