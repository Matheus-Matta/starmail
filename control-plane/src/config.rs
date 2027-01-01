use std::{
    env,
    net::{IpAddr, SocketAddr},
};

use thiserror::Error;

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub database_url: String,
    pub database_max_connections: u32,
    pub auth: AuthConfig,
    pub runtime_mode: RuntimeMode,
    pub provisioner: ProvisionerMode,
    pub docker: DockerProvisionerConfig,
    pub worker_id: String,
    pub worker_poll_ms: u64,
    pub job_max_attempts: i32,
    pub log_format: String,
    /// Empty on a cell host started with `STARMAIL_HOST_SEALING_KEY`.
    pub master_key: String,
    /// API request rate limits (`STARMAIL_RATE_LIMIT*`); `None` when off.
    pub rate_limits: Option<crate::rate_limit::RateLimitConfig>,
    /// Retired master keys that must stay readable, newest first.
    pub master_key_previous: Vec<String>,
    pub domain_verification: DomainVerificationMode,
    pub usage_interval_secs: u64,
    /// Development only: webhooks may target http:// and private,
    /// loopback or link-local addresses.
    pub webhooks_allow_private: bool,
    /// Development only: tenant SSO issuers may be http://.
    pub sso_allow_http_issuer: bool,
    /// Development only: mail migration sources may be private addresses,
    /// unencrypted, or present certificates that do not verify.
    pub migration_allow_insecure: bool,
    /// How long one migration job copies before handing the tenant's queue
    /// back (`STARMAIL_MIGRATION_SLICE_SECS`, 10-600, default 120).
    pub migration_slice_secs: u64,
    /// Where mail clients reach a tenant's cell; answers login discovery.
    pub cell_public_url: CellPublicUrl,
    /// `STARMAIL_WEBMAIL_ORIGIN`: the webmail origin cells answer CORS for.
    pub webmail_origin: Option<String>,
    /// The API's own public base URL, for absolute links such as the SCIM
    /// base URL shown to tenant administrators.
    pub public_api_url: Option<String>,
    /// `STARMAIL_SOURCE_URL`: where the corresponding source of the AGPL
    /// components (the Stalwart cells, Bulwark) is offered to the users who
    /// reach them over the network (AGPL section 13). Shown on `/source`.
    pub source_url: Option<String>,
    /// `STARMAIL_BACKUP_DIR`: where the worker writes encrypted tenant
    /// backups. Unset: backup and restore jobs fail with a clear error.
    pub backup_dir: Option<std::path::PathBuf>,
    /// `STARMAIL_BACKUP_S3_*`: an S3 bucket for off-site backups. When set,
    /// new backups go there.
    pub backup_s3: Option<crate::s3::S3Config>,
    /// `STARMAIL_AUDIT_ARCHIVE_*`: where the worker ships the audit log,
    /// write-once (S3 Object Lock). `None`: not archived.
    pub audit_archive: Option<AuditArchiveConfig>,
    /// `STARMAIL_BACKUP_MODE`: `online` (default) backs running cells up
    /// while they serve; `offline` always stops the cell for the copy.
    pub backup_online: bool,
    /// `STARMAIL_BACKUP_DIR_SHARED`: every cell host mounts the same backup
    /// directory, so a cell can move between hosts with local backups.
    pub backup_dir_shared: bool,
    /// `STARMAIL_CELL_HOST`: the host this worker runs cells on (default
    /// `default`). Each host's workers claim only its tenants' jobs.
    pub cell_host: String,
    /// `STARMAIL_WORKER_SCOPE=host`: this worker connects with its host's
    /// own database role (`cell_host_roles`) and does only that host's
    /// work: no fleet tasks, no webhooks, no audit archive, no migrations,
    /// and never the derivation root. `None` for a fleet worker.
    pub host_scope: Option<HostScope>,
    /// `STARMAIL_NETGUARD_STATUS`: the status file `starmail-netguard`
    /// writes on this host; the worker reports it with the host's check-in.
    pub netguard_status: Option<std::path::PathBuf>,
    /// `STARMAIL_METRICS_TOKEN`: bearer token of every metrics endpoint;
    /// without it they answer 404.
    pub metrics_token: Option<String>,
    /// `STARMAIL_METRICS_BIND`: where the worker serves its metrics, the
    /// cell target list and the cell metrics proxy (needs the token). An
    /// address, or `host:port` resolved at start: the worker's name on the
    /// Compose network binds that network's address only, so cells on the
    /// tenant networks it joins later cannot reach the listener.
    pub metrics_bind: Option<SocketAddr>,
    /// `STARMAIL_ALERTMANAGER_TOKEN`: bearer token Alertmanager presents to
    /// `POST /v1/alerts/alertmanager`; without it the receiver answers 404.
    pub alertmanager_token: Option<String>,
    /// `STARMAIL_MAIL_*`: the public mail host and the DNS records tenants
    /// publish for their domains.
    pub mail: MailConfig,
    /// `STARMAIL_EDGE_TOKEN`: bearer token the mail edge presents to read
    /// the mail routes; without it the route endpoint answers 404.
    pub edge_token: Option<String>,
    /// `STARMAIL_CELL_UPGRADE_IMAGES`: the images a cell upgrade may move
    /// cells to (comma separated, each pinned to a tag or digest), besides
    /// `STARMAIL_DOCKER_IMAGE`.
    pub cell_upgrade_images: Vec<String>,
    /// `STARMAIL_NOTIFY_SMTP_URL` and beside it: the relay the fleet's
    /// workers send security notices through. `None`: they wait.
    pub notify_relay: Option<crate::notify::SmtpConfig>,
    /// How long records holding personal data are kept (LGPD).
    pub retention: crate::privacy::Retention,
    /// The operator's and the DPO's public contact (`GET /privacy`).
    pub privacy: crate::privacy::Notice,
}

/// How mail reaches the cells: every tenant domain points its MX at one
/// public host, the StarMail mail edge, which routes each message to the
/// cell that owns its recipient domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailConfig {
    /// `STARMAIL_MAIL_HOSTNAME`: the MX host. Unset: no MX, SPF or DMARC
    /// records are suggested and cells keep their container name.
    pub hostname: Option<String>,
    /// `STARMAIL_MAIL_SPF`: the SPF record suggested for tenant domains.
    pub spf: String,
    /// `STARMAIL_MAIL_DMARC`: the DMARC record suggested for tenant domains.
    pub dmarc: String,
    /// `STARMAIL_MAIL_CLIENT_ACCESS`: the mail edge serves mail clients
    /// (IMAP 993, submission 465, POP3 995) on the mail host, so SRV records
    /// for them are suggested.
    pub client_access: bool,
}

impl Default for MailConfig {
    fn default() -> Self {
        Self {
            hostname: None,
            spf: DEFAULT_SPF.to_owned(),
            dmarc: DEFAULT_DMARC.to_owned(),
            client_access: false,
        }
    }
}

pub const DEFAULT_SPF: &str = "v=spf1 mx -all";
pub const DEFAULT_DMARC: &str = "v=DMARC1; p=quarantine; adkim=s; aspf=r";

impl MailConfig {
    fn from_env() -> Result<Self, ConfigError> {
        let hostname = match optional("STARMAIL_MAIL_HOSTNAME", "").trim() {
            "" => None,
            raw => Some(parse_hostname(raw).ok_or(ConfigError::Invalid("STARMAIL_MAIL_HOSTNAME"))?),
        };
        let spf = optional("STARMAIL_MAIL_SPF", DEFAULT_SPF).trim().to_owned();
        if !valid_txt(&spf, "v=spf1") {
            return Err(ConfigError::Invalid("STARMAIL_MAIL_SPF"));
        }
        let dmarc = optional("STARMAIL_MAIL_DMARC", DEFAULT_DMARC)
            .trim()
            .to_owned();
        if !valid_txt(&dmarc, "v=DMARC1") {
            return Err(ConfigError::Invalid("STARMAIL_MAIL_DMARC"));
        }
        let client_access = parse_bool("STARMAIL_MAIL_CLIENT_ACCESS", false)?;
        if client_access && hostname.is_none() {
            return Err(ConfigError::Missing("STARMAIL_MAIL_HOSTNAME"));
        }
        Ok(Self {
            hostname,
            spf,
            dmarc,
            client_access,
        })
    }
}

/// A TXT record value with the given version tag: printable ASCII, at most
/// one 255-byte string.
fn valid_txt(value: &str, tag: &str) -> bool {
    value.len() <= 255
        && value.starts_with(tag)
        && value
            .bytes()
            .all(|byte| (b' '..=b'~').contains(&byte) && byte != b'"' && byte != b'\\')
}

/// A DNS host name: lowercase letters, digits and hyphens in dot-separated
/// labels of at most 63 bytes, with at least two labels.
pub fn parse_hostname(raw: &str) -> Option<String> {
    let value = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let valid = !value.is_empty()
        && value.len() <= 253
        && value.contains('.')
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        });
    valid.then_some(value)
}

/// The address mail clients use for a tenant's cell, returned by login
/// discovery for the tenant's verified domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CellPublicUrl {
    /// Login discovery answers 404 for every domain.
    Disabled,
    /// `STARMAIL_CELL_PUBLIC_URL`, with `{slug}` or `{tenantId}` replaced.
    Template(String),
    /// Development only: the cell's HTTP port as published on the host.
    Published,
}

impl CellPublicUrl {
    /// Parses `STARMAIL_CELL_PUBLIC_URL`. With `dev` false the template must
    /// be https. Every tenant must get its own address, so the template needs
    /// a placeholder; it is a bare origin, without path, query or user info.
    pub fn parse(template: &str, dev: bool) -> Result<Self, ConfigError> {
        let template = template.trim().trim_end_matches('/');
        let invalid = ConfigError::Invalid("STARMAIL_CELL_PUBLIC_URL");
        if !template.contains("{slug}") && !template.contains("{tenantId}") {
            return Err(invalid);
        }
        let sample = Self::fill(template, "sample", "00000000-0000-0000-0000-000000000000");
        let url = url::Url::parse(&sample).map_err(|_| invalid)?;
        let scheme_ok = url.scheme() == "https" || (dev && url.scheme() == "http");
        if !scheme_ok
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(ConfigError::Invalid("STARMAIL_CELL_PUBLIC_URL"));
        }
        Ok(Self::Template(template.to_owned()))
    }

    fn fill(template: &str, slug: &str, tenant_id: &str) -> String {
        template
            .replace("{slug}", slug)
            .replace("{tenantId}", tenant_id)
    }

    /// The template's address for this tenant; None unless it is a template.
    pub fn templated(&self, slug: &str, tenant_id: uuid::Uuid) -> Option<String> {
        match self {
            Self::Template(template) => Some(Self::fill(template, slug, &tenant_id.to_string())),
            _ => None,
        }
    }

    /// The cell's address for this tenant, if one is known.
    pub fn resolve(
        &self,
        slug: &str,
        tenant_id: uuid::Uuid,
        cell_metadata: &serde_json::Value,
    ) -> Option<String> {
        match self {
            Self::Disabled => None,
            Self::Template(template) => Some(Self::fill(template, slug, &tenant_id.to_string())),
            Self::Published => cell_metadata
                .get("managementUrl")
                .and_then(serde_json::Value::as_str)
                .map(|url| url.trim_end_matches('/').to_owned()),
        }
    }
}

/// `STARMAIL_WEBMAIL_ORIGIN`: a bare https (http in development) origin, as
/// browsers send it in `Origin`.
pub fn parse_webmail_origin(raw: &str, dev: bool) -> Result<String, ConfigError> {
    let invalid = ConfigError::Invalid("STARMAIL_WEBMAIL_ORIGIN");
    let url = url::Url::parse(raw.trim()).map_err(|_| invalid)?;
    let scheme_ok = url.scheme() == "https" || (dev && url.scheme() == "http");
    if !scheme_ok
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || raw.trim().trim_end_matches('/') != url.origin().ascii_serialization()
    {
        return Err(ConfigError::Invalid("STARMAIL_WEBMAIL_ORIGIN"));
    }
    Ok(url.origin().ascii_serialization())
}

/// `STARMAIL_PUBLIC_API_URL`: an https (http in development) base URL with
/// no credentials, query or fragment; a path is kept, a trailing slash not.
pub fn parse_public_api_url(raw: &str, dev: bool) -> Result<String, ConfigError> {
    let invalid = ConfigError::Invalid("STARMAIL_PUBLIC_API_URL");
    let url = url::Url::parse(raw.trim()).map_err(|_| invalid)?;
    let scheme_ok = url.scheme() == "https" || (dev && url.scheme() == "http");
    if !scheme_ok
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ConfigError::Invalid("STARMAIL_PUBLIC_API_URL"));
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

/// `STARMAIL_SOURCE_URL`: an absolute http(s) URL with no credentials.
pub fn parse_source_url(raw: &str) -> Result<String, ConfigError> {
    let url =
        url::Url::parse(raw.trim()).map_err(|_| ConfigError::Invalid("STARMAIL_SOURCE_URL"))?;
    if !matches!(url.scheme(), "https" | "http")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(ConfigError::Invalid("STARMAIL_SOURCE_URL"));
    }
    Ok(url.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainVerificationMode {
    Dns,
    /// Development-only: every domain is treated as verified.
    AcceptAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellAccess {
    /// Reach the cell through its published loopback port (worker on host).
    Published,
    /// Attach the worker container to the tenant network and use the
    /// internal hostname (worker running inside Docker).
    Network,
}

#[derive(Debug, Clone)]
pub enum AuthConfig {
    Dev {
        admin_token: String,
        actor_tokens: Vec<(String, String)>,
    },
    Oidc {
        issuer: String,
        audience: String,
        allow_http: bool,
    },
}

/// A host-scoped worker's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostScope {
    /// `STARMAIL_HOST_KEY_FILE`: the host's own key, which its cells'
    /// metrics credentials come from; made when missing. Keep it on a
    /// volume of the host.
    pub key_file: std::path::PathBuf,
    /// `STARMAIL_HOST_SEALING_KEY`: the sealing key issued to this host
    /// (`POST /v1/platform/cell-hosts/{host}/sealing-key`). With it the
    /// worker runs without the master key and opens only the data keys of
    /// tenants granted to its host. Without it, `STARMAIL_MASTER_KEY`.
    pub sealing_key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeMode {
    Api,
    Worker,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvisionerMode {
    Disabled,
    Mock,
    Docker,
}

#[derive(Debug, Clone)]
pub struct DockerProvisionerConfig {
    pub image: String,
    pub resource_prefix: String,
    pub host_ip: String,
    pub publish_admin_port: bool,
    pub pull_missing_image: bool,
    pub ready_timeout_secs: u64,
    pub memory_bytes: i64,
    pub nano_cpus: i64,
    pub pids_limit: i64,
    pub cell_access: CellAccess,
    pub self_container: Option<String>,
    /// Where clients reach a cell, `STARMAIL_CELL_PUBLIC_URL`: the cell is
    /// told (`STALWART_PUBLIC_URL`) so the JMAP session, OAuth metadata and
    /// links it hands out name that address and not its container name.
    pub public_url: CellPublicUrl,
    /// `STARMAIL_MAIL_HOSTNAME`: the name cells use in SMTP and in the DNS
    /// records they suggest (`STALWART_HOSTNAME`).
    pub mail_hostname: Option<String>,
    /// `STARMAIL_EDGE_CONTAINER`: the mail edge container, attached to each
    /// tenant network so it reaches the cell's SMTP port; the cell trusts
    /// PROXY protocol headers from that network on port 25.
    pub edge_container: Option<String>,
    /// `STARMAIL_TENANT_SUBNETS`: the pool tenant networks take a /28 from,
    /// which `starmail-netguard` keeps away from the host. Unset, Docker
    /// picks the addresses and no guard can tell tenant traffic apart.
    pub tenant_subnets: Option<crate::netguard::TenantSubnets>,
    /// `STARMAIL_TENANT_DNS`: the resolvers cells forward DNS to, the only
    /// ones `starmail-netguard` lets DNS reach. Empty: Docker's default.
    pub tenant_dns: Vec<std::net::Ipv4Addr>,
    /// `STARMAIL_CELL_ENCRYPTION=luks`: cell data volumes are encrypted per
    /// tenant by `starmail-cellcrypt` (`STARMAIL_CELLCRYPT_URL`,
    /// `STARMAIL_CELLCRYPT_TOKEN`, `STARMAIL_CELL_VOLUME_BYTES`). `off`
    /// (default) leaves them plain.
    pub cell_crypt: Option<crate::cellcrypt::CellCryptConfig>,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let database_url = required("DATABASE_URL")?;
        // No default: a deployment that forgets the mode must not fall back
        // to static development tokens.
        let auth_mode = required("STARMAIL_AUTH_MODE")?;
        let auth = match auth_mode.as_str() {
            "dev" => {
                let admin_token = required("STARMAIL_DEV_ADMIN_TOKEN")?;
                if admin_token.len() < 32 {
                    return Err(ConfigError::WeakAdminToken);
                }
                AuthConfig::Dev {
                    admin_token,
                    actor_tokens: parse_actor_tokens(&optional("STARMAIL_DEV_ACTOR_TOKENS", ""))?,
                }
            }
            "oidc" => AuthConfig::Oidc {
                issuer: required("STARMAIL_OIDC_ISSUER")?,
                audience: required("STARMAIL_OIDC_AUDIENCE")?,
                allow_http: parse_bool("STARMAIL_OIDC_ALLOW_HTTP", false)?,
            },
            _ => return Err(ConfigError::Invalid("STARMAIL_AUTH_MODE")),
        };

        let runtime_mode = match optional("STARMAIL_RUNTIME_MODE", "all").as_str() {
            "api" => RuntimeMode::Api,
            "worker" => RuntimeMode::Worker,
            "all" => RuntimeMode::All,
            _ => return Err(ConfigError::Invalid("STARMAIL_RUNTIME_MODE")),
        };

        let provisioner = match optional("STARMAIL_PROVISIONER", "disabled").as_str() {
            "disabled" => ProvisionerMode::Disabled,
            "mock" if matches!(auth, AuthConfig::Dev { .. }) => ProvisionerMode::Mock,
            "mock" => return Err(ConfigError::MockProvisionerWithOidc),
            "docker" => ProvisionerMode::Docker,
            _ => return Err(ConfigError::Invalid("STARMAIL_PROVISIONER")),
        };

        let docker = DockerProvisionerConfig {
            image: optional("STARMAIL_DOCKER_IMAGE", "starmail/stalwart-oss:1.3.2"),
            resource_prefix: optional("STARMAIL_DOCKER_RESOURCE_PREFIX", "starmail"),
            host_ip: optional("STARMAIL_DOCKER_HOST_IP", "127.0.0.1"),
            publish_admin_port: parse_bool("STARMAIL_DOCKER_PUBLISH_ADMIN", true)?,
            pull_missing_image: parse_bool("STARMAIL_DOCKER_PULL_MISSING", false)?,
            ready_timeout_secs: parse("STARMAIL_DOCKER_READY_TIMEOUT_SECS", "180")?,
            memory_bytes: parse("STARMAIL_DOCKER_MEMORY_BYTES", "1073741824")?,
            nano_cpus: parse("STARMAIL_DOCKER_NANO_CPUS", "2000000000")?,
            pids_limit: parse("STARMAIL_DOCKER_PIDS_LIMIT", "512")?,
            cell_access: match optional("STARMAIL_DOCKER_CELL_ACCESS", "published").as_str() {
                "published" => CellAccess::Published,
                "network" => CellAccess::Network,
                _ => return Err(ConfigError::Invalid("STARMAIL_DOCKER_CELL_ACCESS")),
            },
            self_container: env::var("STARMAIL_DOCKER_SELF_CONTAINER")
                .ok()
                .or_else(|| env::var("HOSTNAME").ok())
                .filter(|value| !value.trim().is_empty()),
            public_url: CellPublicUrl::Disabled,
            mail_hostname: None,
            edge_container: env::var("STARMAIL_EDGE_CONTAINER")
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty()),
            cell_crypt: match optional("STARMAIL_CELL_ENCRYPTION", "off").as_str() {
                "off" => None,
                "luks" => {
                    let url = optional("STARMAIL_CELLCRYPT_URL", "");
                    if !(url.starts_with("http://") || url.starts_with("https://")) {
                        return Err(ConfigError::Invalid("STARMAIL_CELLCRYPT_URL"));
                    }
                    let token = optional("STARMAIL_CELLCRYPT_TOKEN", "");
                    if !valid_token(&token) {
                        return Err(ConfigError::Invalid("STARMAIL_CELLCRYPT_TOKEN"));
                    }
                    let volume_bytes = parse("STARMAIL_CELL_VOLUME_BYTES", "21474836480")?;
                    if !crate::cellcrypt::CellCryptConfig::volume_bytes_valid(volume_bytes) {
                        return Err(ConfigError::Invalid("STARMAIL_CELL_VOLUME_BYTES"));
                    }
                    let cert = url.starts_with("https://").then(|| {
                        std::path::PathBuf::from(optional(
                            "STARMAIL_CELLCRYPT_CERT",
                            "/cellcrypt-tls/cellcrypt.crt",
                        ))
                    });
                    Some(crate::cellcrypt::CellCryptConfig {
                        url,
                        cert,
                        token,
                        volume_bytes,
                    })
                }
                _ => return Err(ConfigError::Invalid("STARMAIL_CELL_ENCRYPTION")),
            },
            tenant_subnets: match optional("STARMAIL_TENANT_SUBNETS", "").trim() {
                "" => None,
                value => Some(
                    crate::netguard::TenantSubnets::parse(value)
                        .map_err(|_| ConfigError::Invalid("STARMAIL_TENANT_SUBNETS"))?,
                ),
            },
            tenant_dns: crate::netguard::parse_resolvers(&optional("STARMAIL_TENANT_DNS", ""))
                .map_err(|_| ConfigError::Invalid("STARMAIL_TENANT_DNS"))?,
        };
        let mut docker = docker;
        docker.validate()?;
        if provisioner == ProvisionerMode::Docker
            && docker.cell_access == CellAccess::Published
            && !docker.publish_admin_port
        {
            return Err(ConfigError::Invalid("STARMAIL_DOCKER_CELL_ACCESS"));
        }

        let domain_verification = match optional("STARMAIL_DOMAIN_VERIFICATION", "dns").as_str() {
            "dns" => DomainVerificationMode::Dns,
            "accept-all" if matches!(auth, AuthConfig::Dev { .. }) => {
                DomainVerificationMode::AcceptAll
            }
            "accept-all" => return Err(ConfigError::AcceptAllWithOidc),
            _ => return Err(ConfigError::Invalid("STARMAIL_DOMAIN_VERIFICATION")),
        };

        let mut cell_upgrade_images: Vec<String> = Vec::new();
        for image in optional("STARMAIL_CELL_UPGRADE_IMAGES", "").split(',') {
            let image = image.trim();
            if image.is_empty() {
                continue;
            }
            if !pinned_image(image) {
                return Err(ConfigError::Invalid("STARMAIL_CELL_UPGRADE_IMAGES"));
            }
            if image != docker.image && !cell_upgrade_images.iter().any(|known| known == image) {
                cell_upgrade_images.push(image.to_owned());
            }
        }
        let webhooks_allow_private = parse_bool("STARMAIL_WEBHOOK_ALLOW_PRIVATE", false)?;
        if webhooks_allow_private && !matches!(auth, AuthConfig::Dev { .. }) {
            return Err(ConfigError::PrivateWebhooksWithOidc);
        }

        let dev = matches!(auth, AuthConfig::Dev { .. });
        let sso_allow_http_issuer = parse_bool("STARMAIL_SSO_ALLOW_HTTP_ISSUER", false)?;
        if sso_allow_http_issuer && !dev {
            return Err(ConfigError::HttpSsoIssuerWithOidc);
        }
        let migration_allow_insecure = parse_bool("STARMAIL_MIGRATION_ALLOW_INSECURE", false)?;
        if migration_allow_insecure && !dev {
            return Err(ConfigError::InsecureMigrationsWithOidc);
        }
        let migration_slice_secs: u64 = parse("STARMAIL_MIGRATION_SLICE_SECS", "120")?;
        if !(10..=600).contains(&migration_slice_secs) {
            return Err(ConfigError::Invalid("STARMAIL_MIGRATION_SLICE_SECS"));
        }
        let cell_public_url = match optional("STARMAIL_CELL_PUBLIC_URL", "").trim() {
            // The API may run without the provisioner and still read the
            // ports the worker published.
            "" if dev && docker.cell_access == CellAccess::Published => CellPublicUrl::Published,
            "" => CellPublicUrl::Disabled,
            template => CellPublicUrl::parse(template, dev)?,
        };
        // Discovery names the published port in development whichever way the
        // worker itself reaches the cell, so the cell is told it in that case too.
        docker.public_url = match &cell_public_url {
            CellPublicUrl::Template(_) => cell_public_url.clone(),
            _ if dev && docker.publish_admin_port => CellPublicUrl::Published,
            _ => CellPublicUrl::Disabled,
        };

        let webmail_origin = match optional("STARMAIL_WEBMAIL_ORIGIN", "").trim() {
            "" => None,
            raw => Some(parse_webmail_origin(raw, dev)?),
        };

        let public_api_url = match optional("STARMAIL_PUBLIC_API_URL", "").trim() {
            "" => None,
            raw => Some(parse_public_api_url(raw, dev)?),
        };

        // Only workers send notices, and only they are given the relay's
        // password file and CA.
        let notify_relay = if runtime_mode == RuntimeMode::Api {
            None
        } else {
            crate::notify::SmtpConfig::from_env(dev).map_err(ConfigError::NotifyRelay)?
        };

        let source_url = match optional("STARMAIL_SOURCE_URL", "").trim() {
            "" => None,
            raw => Some(parse_source_url(raw)?),
        };

        let backup_dir = match optional("STARMAIL_BACKUP_DIR", "").trim() {
            "" => None,
            raw if std::path::Path::new(raw).is_absolute() => Some(std::path::PathBuf::from(raw)),
            _ => return Err(ConfigError::Invalid("STARMAIL_BACKUP_DIR")),
        };

        let backup_s3 = parse_backup_s3(dev)?;
        let audit_archive = parse_audit_archive(dev)?;
        let retention = crate::privacy::Retention::from_env()?;
        let privacy = crate::privacy::Notice::from_env(dev)?;
        let backup_online = match optional("STARMAIL_BACKUP_MODE", "online").trim() {
            "online" => true,
            "offline" => false,
            _ => return Err(ConfigError::Invalid("STARMAIL_BACKUP_MODE")),
        };

        let backup_dir_shared = parse_switch("STARMAIL_BACKUP_DIR_SHARED", false)?;
        let cell_host = match optional("STARMAIL_CELL_HOST", crate::placement::DEFAULT_HOST).trim()
        {
            host if crate::placement::valid_id(host) => host.to_owned(),
            _ => return Err(ConfigError::Invalid("STARMAIL_CELL_HOST")),
        };
        let host_scope = match optional("STARMAIL_WORKER_SCOPE", "fleet").trim() {
            "fleet" => None,
            "host" => {
                if runtime_mode != RuntimeMode::Worker {
                    return Err(ConfigError::Invalid("STARMAIL_WORKER_SCOPE"));
                }
                match optional("STARMAIL_HOST_KEY_FILE", "").trim() {
                    "" => return Err(ConfigError::Missing("STARMAIL_HOST_KEY_FILE")),
                    path => Some(HostScope {
                        key_file: std::path::PathBuf::from(path),
                        sealing_key: match optional("STARMAIL_HOST_SEALING_KEY", "").trim() {
                            "" => None,
                            key => {
                                crate::crypto::SecretBox::from_hex(key).map_err(|_| {
                                    ConfigError::Invalid("STARMAIL_HOST_SEALING_KEY")
                                })?;
                                Some(key.to_owned())
                            }
                        },
                    }),
                }
            }
            _ => return Err(ConfigError::Invalid("STARMAIL_WORKER_SCOPE")),
        };
        if host_scope.is_none() && !optional("STARMAIL_HOST_SEALING_KEY", "").trim().is_empty() {
            // A sealing key belongs to a host-scoped worker only.
            return Err(ConfigError::Invalid("STARMAIL_HOST_SEALING_KEY"));
        }
        let sealing_key_given = host_scope
            .as_ref()
            .is_some_and(|scope| scope.sealing_key.is_some());
        let netguard_status = match optional("STARMAIL_NETGUARD_STATUS", "").trim() {
            "" => None,
            path => Some(std::path::PathBuf::from(path)),
        };
        let metrics_token = optional_token("STARMAIL_METRICS_TOKEN")?;
        let metrics_bind = match optional("STARMAIL_METRICS_BIND", "").trim() {
            "" => None,
            raw => Some(resolve_bind(raw).ok_or(ConfigError::Invalid("STARMAIL_METRICS_BIND"))?),
        };
        if metrics_bind.is_some() && metrics_token.is_none() {
            return Err(ConfigError::Missing("STARMAIL_METRICS_TOKEN"));
        }
        let alertmanager_token = optional_token("STARMAIL_ALERTMANAGER_TOKEN")?;
        let mail = MailConfig::from_env()?;
        docker.mail_hostname = mail.hostname.clone();
        if let Some(edge) = &docker.edge_container
            && !valid_container_name(edge)
        {
            return Err(ConfigError::Invalid("STARMAIL_EDGE_CONTAINER"));
        }
        let edge_token = optional_token("STARMAIL_EDGE_TOKEN")?;

        let rate_limits = rate_limits()?;

        // A host given its own sealing key keeps no master key at all.
        let master_key = if sealing_key_given {
            if !optional("STARMAIL_MASTER_KEY", "").trim().is_empty()
                || !optional("STARMAIL_MASTER_KEY_PREVIOUS", "")
                    .trim()
                    .is_empty()
            {
                return Err(ConfigError::MasterKeyWithSealingKey);
            }
            String::new()
        } else {
            let master_key = required("STARMAIL_MASTER_KEY")?;
            crate::crypto::SecretBox::from_hex(&master_key)
                .map_err(|_| ConfigError::Invalid("STARMAIL_MASTER_KEY"))?;
            master_key
        };
        let master_key_previous: Vec<String> = optional("STARMAIL_MASTER_KEY_PREVIOUS", "")
            .split(',')
            .map(str::trim)
            .filter(|key| !key.is_empty())
            .map(str::to_owned)
            .collect();
        if !sealing_key_given {
            crate::crypto::SecretBox::from_keys(&master_key, &master_key_previous)
                .map_err(|_| ConfigError::Invalid("STARMAIL_MASTER_KEY_PREVIOUS"))?;
        }
        if !dev {
            refuse_published_secrets(
                &database_url,
                &master_key,
                &master_key_previous,
                [
                    ("STARMAIL_METRICS_TOKEN", metrics_token.as_deref()),
                    ("STARMAIL_ALERTMANAGER_TOKEN", alertmanager_token.as_deref()),
                    ("STARMAIL_EDGE_TOKEN", edge_token.as_deref()),
                    (
                        "STARMAIL_CELLCRYPT_TOKEN",
                        docker.cell_crypt.as_ref().map(|crypt| crypt.token.as_str()),
                    ),
                ],
            )?;
        }

        Ok(Self {
            bind: optional("STARMAIL_BIND", "127.0.0.1:8088")
                .parse()
                .map_err(|_| ConfigError::Invalid("STARMAIL_BIND"))?,
            database_url,
            database_max_connections: optional("STARMAIL_DATABASE_MAX_CONNECTIONS", "10")
                .parse()
                .map_err(|_| ConfigError::Invalid("STARMAIL_DATABASE_MAX_CONNECTIONS"))?,
            auth,
            runtime_mode,
            provisioner,
            docker,
            worker_id: worker_id(),
            worker_poll_ms: parse("STARMAIL_WORKER_POLL_MS", "1000")?,
            job_max_attempts: parse("STARMAIL_JOB_MAX_ATTEMPTS", "5")?,
            log_format: optional("RUST_LOG_FORMAT", "pretty"),
            master_key,
            master_key_previous,
            rate_limits,
            domain_verification,
            usage_interval_secs: parse("STARMAIL_USAGE_INTERVAL_SECS", "900")?,
            webhooks_allow_private,
            sso_allow_http_issuer,
            migration_allow_insecure,
            migration_slice_secs,
            cell_public_url,
            webmail_origin,
            public_api_url,
            source_url,
            backup_dir,
            backup_s3,
            audit_archive,
            retention,
            privacy,
            backup_online,
            backup_dir_shared,
            cell_host,
            host_scope,
            netguard_status,
            metrics_token,
            metrics_bind,
            alertmanager_token,
            mail,
            edge_token,
            cell_upgrade_images,
            notify_relay,
        })
    }

    /// Every image a cell may be upgraded (or rolled back) to: the default
    /// first, then `STARMAIL_CELL_UPGRADE_IMAGES`.
    pub fn cell_images(&self) -> Vec<String> {
        std::iter::once(self.docker.image.clone())
            .chain(self.cell_upgrade_images.iter().cloned())
            .collect()
    }
}

/// An image reference pinned to a tag or digest, never `latest`.
pub fn pinned_image(image: &str) -> bool {
    let name = image.rsplit('/').next().unwrap_or_default();
    let pinned = image.contains('@') || name.contains(':');
    !image.trim().is_empty()
        && image.len() <= 255
        && pinned
        && !image.ends_with(":latest")
        && !image.ends_with(':')
        && image
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/:@._-".contains(&byte))
}

/// A Docker container name or id.
fn valid_container_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

impl DockerProvisionerConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !pinned_image(&self.image) {
            return Err(ConfigError::UnpinnedDockerImage);
        }
        if self.resource_prefix.is_empty()
            || self.resource_prefix.len() > 24
            || !self
                .resource_prefix
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            || self.resource_prefix.starts_with('-')
            || self.resource_prefix.ends_with('-')
        {
            return Err(ConfigError::Invalid("STARMAIL_DOCKER_RESOURCE_PREFIX"));
        }
        self.host_ip
            .parse::<IpAddr>()
            .map_err(|_| ConfigError::Invalid("STARMAIL_DOCKER_HOST_IP"))?;
        if !(10..=900).contains(&self.ready_timeout_secs) {
            return Err(ConfigError::Invalid("STARMAIL_DOCKER_READY_TIMEOUT_SECS"));
        }
        if self.memory_bytes < 268_435_456 || self.nano_cpus < 100_000_000 || self.pids_limit < 64 {
            return Err(ConfigError::Invalid("STARMAIL_DOCKER_RESOURCE_LIMITS"));
        }
        Ok(())
    }
}

/// Parses `token=actor-id,token2=actor-id2` (development only).
fn parse_actor_tokens(value: &str) -> Result<Vec<(String, String)>, ConfigError> {
    value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let (token, actor) = entry
                .split_once('=')
                .ok_or(ConfigError::Invalid("STARMAIL_DEV_ACTOR_TOKENS"))?;
            let (token, actor) = (token.trim(), actor.trim());
            if token.len() < 32 || actor.is_empty() || actor.len() > 255 {
                return Err(ConfigError::Invalid("STARMAIL_DEV_ACTOR_TOKENS"));
            }
            Ok((token.to_owned(), actor.to_owned()))
        })
        .collect()
}

/// The development master key `compose.control-plane.yml` publishes. The
/// repository is public, so anything sealed with it is readable by anyone.
pub const PUBLISHED_DEV_MASTER_KEY: &str =
    "6b1f0c4e9d2a7b3f5e8c1a4d7f0b2e5c8a1d4f7b0e3c6a9d2f5b8e1c4a7d0f3b";

/// The database credentials the development compose file publishes.
const PUBLISHED_DEV_DATABASE_CREDENTIALS: &str = "starmail:starmail@";

/// True for a secret published in this public repository: the development
/// master key, or a development token (they all carry `change-me`).
pub fn published_dev_secret(value: &str) -> bool {
    let value = value.trim().to_ascii_lowercase();
    value == PUBLISHED_DEV_MASTER_KEY || value.contains("change-me")
}

/// Outside development, refuses to start with any secret the public
/// repository publishes (PRODUCTION.md, "Secrets").
fn refuse_published_secrets<'a>(
    database_url: &str,
    master_key: &str,
    master_key_previous: &[String],
    tokens: impl IntoIterator<Item = (&'static str, Option<&'a str>)>,
) -> Result<(), ConfigError> {
    if database_url.contains(PUBLISHED_DEV_DATABASE_CREDENTIALS) {
        return Err(ConfigError::PublishedSecret("DATABASE_URL"));
    }
    if published_dev_secret(master_key) {
        return Err(ConfigError::PublishedSecret("STARMAIL_MASTER_KEY"));
    }
    if master_key_previous
        .iter()
        .any(|key| published_dev_secret(key))
    {
        return Err(ConfigError::PublishedSecret("STARMAIL_MASTER_KEY_PREVIOUS"));
    }
    for (name, token) in tokens {
        if token.is_some_and(published_dev_secret) {
            return Err(ConfigError::PublishedSecret(name));
        }
    }
    Ok(())
}

/// An optional bearer token: at least 32 visible ASCII characters.
fn optional_token(name: &'static str) -> Result<Option<String>, ConfigError> {
    match optional(name, "").trim() {
        "" => Ok(None),
        token if valid_token(token) => Ok(Some(token.to_owned())),
        _ => Err(ConfigError::Invalid(name)),
    }
}

pub fn valid_token(token: &str) -> bool {
    token.len() >= 32 && token.len() <= 512 && token.bytes().all(|b| b.is_ascii_graphic())
}

/// The environment variables of one S3 bucket setting.
struct S3Env {
    bucket: &'static str,
    region: &'static str,
    endpoint: &'static str,
    prefix: &'static str,
    access_key_id: &'static str,
    secret_access_key: &'static str,
    session_token: &'static str,
    path_style: &'static str,
    part_mib: Option<&'static str>,
}

const BACKUP_S3: S3Env = S3Env {
    bucket: "STARMAIL_BACKUP_S3_BUCKET",
    region: "STARMAIL_BACKUP_S3_REGION",
    endpoint: "STARMAIL_BACKUP_S3_ENDPOINT",
    prefix: "STARMAIL_BACKUP_S3_PREFIX",
    access_key_id: "STARMAIL_BACKUP_S3_ACCESS_KEY_ID",
    secret_access_key: "STARMAIL_BACKUP_S3_SECRET_ACCESS_KEY",
    session_token: "STARMAIL_BACKUP_S3_SESSION_TOKEN",
    path_style: "STARMAIL_BACKUP_S3_PATH_STYLE",
    part_mib: Some("STARMAIL_BACKUP_S3_PART_MIB"),
};

const AUDIT_ARCHIVE_S3: S3Env = S3Env {
    bucket: "STARMAIL_AUDIT_ARCHIVE_S3_BUCKET",
    region: "STARMAIL_AUDIT_ARCHIVE_S3_REGION",
    endpoint: "STARMAIL_AUDIT_ARCHIVE_S3_ENDPOINT",
    prefix: "STARMAIL_AUDIT_ARCHIVE_S3_PREFIX",
    access_key_id: "STARMAIL_AUDIT_ARCHIVE_S3_ACCESS_KEY_ID",
    secret_access_key: "STARMAIL_AUDIT_ARCHIVE_S3_SECRET_ACCESS_KEY",
    session_token: "STARMAIL_AUDIT_ARCHIVE_S3_SESSION_TOKEN",
    path_style: "STARMAIL_AUDIT_ARCHIVE_S3_PATH_STYLE",
    part_mib: None,
};

/// The off-site backup bucket, from `STARMAIL_BACKUP_S3_*`; `None` unless
/// `STARMAIL_BACKUP_S3_BUCKET` is set. Without `dev` the endpoint must use
/// HTTPS.
fn parse_backup_s3(dev: bool) -> Result<Option<crate::s3::S3Config>, ConfigError> {
    parse_s3(&BACKUP_S3, dev)
}

/// The audit archive (`STARMAIL_AUDIT_ARCHIVE_*`): a bucket with S3 Object
/// Lock that the worker ships the audit log to. `None` unless
/// `STARMAIL_AUDIT_ARCHIVE_S3_BUCKET` is set.
fn parse_audit_archive(dev: bool) -> Result<Option<AuditArchiveConfig>, ConfigError> {
    let Some(s3) = parse_s3(&AUDIT_ARCHIVE_S3, dev)? else {
        return Ok(None);
    };
    let lock_mode = match optional("STARMAIL_AUDIT_ARCHIVE_LOCK_MODE", "COMPLIANCE")
        .trim()
        .to_ascii_uppercase()
        .as_str()
    {
        "COMPLIANCE" => crate::s3::LockMode::Compliance,
        "GOVERNANCE" => crate::s3::LockMode::Governance,
        _ => return Err(ConfigError::Invalid("STARMAIL_AUDIT_ARCHIVE_LOCK_MODE")),
    };
    let retention_days: u32 = parse("STARMAIL_AUDIT_ARCHIVE_RETENTION_DAYS", "2557")?;
    if !(1..=36_500).contains(&retention_days) {
        return Err(ConfigError::Invalid(
            "STARMAIL_AUDIT_ARCHIVE_RETENTION_DAYS",
        ));
    }
    let interval_secs: u64 = parse("STARMAIL_AUDIT_ARCHIVE_INTERVAL_SECS", "300")?;
    if !(10..=86_400).contains(&interval_secs) {
        return Err(ConfigError::Invalid("STARMAIL_AUDIT_ARCHIVE_INTERVAL_SECS"));
    }
    let on_commit = parse_switch("STARMAIL_AUDIT_ARCHIVE_ON_COMMIT", true)?;
    let batch_ms: u64 = parse("STARMAIL_AUDIT_ARCHIVE_BATCH_MS", "2000")?;
    if batch_ms > 60_000 {
        return Err(ConfigError::Invalid("STARMAIL_AUDIT_ARCHIVE_BATCH_MS"));
    }
    let verify_secs: u64 = parse("STARMAIL_AUDIT_ARCHIVE_VERIFY_SECS", "3600")?;
    if verify_secs != 0 && !(60..=604_800).contains(&verify_secs) {
        return Err(ConfigError::Invalid("STARMAIL_AUDIT_ARCHIVE_VERIFY_SECS"));
    }
    Ok(Some(AuditArchiveConfig {
        s3,
        lock_mode,
        retention_days,
        interval_secs,
        on_commit,
        batch_ms,
        verify_secs,
    }))
}

fn parse_s3(env: &S3Env, dev: bool) -> Result<Option<crate::s3::S3Config>, ConfigError> {
    use crate::s3;

    let bucket = optional(env.bucket, "").trim().to_owned();
    if bucket.is_empty() {
        return Ok(None);
    }
    if !s3::valid_bucket(&bucket) {
        return Err(ConfigError::Invalid(env.bucket));
    }
    let region = optional(env.region, "us-east-1").trim().to_owned();
    if region.is_empty()
        || region.len() > 64
        || !region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(ConfigError::Invalid(env.region));
    }
    let endpoint_raw = match optional(env.endpoint, "").trim() {
        "" => format!("https://s3.{region}.amazonaws.com"),
        raw => raw.to_owned(),
    };
    let endpoint = url::Url::parse(&endpoint_raw)
        .ok()
        .filter(|url| {
            (url.scheme() == "https" || (dev && url.scheme() == "http"))
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
        })
        .ok_or(ConfigError::Invalid(env.endpoint))?;
    let prefix =
        s3::normalize_prefix(&optional(env.prefix, "")).ok_or(ConfigError::Invalid(env.prefix))?;
    let access_key_id = required(env.access_key_id)?.trim().to_owned();
    let secret_access_key = required(env.secret_access_key)?.trim().to_owned();
    let printable = |value: &str| !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic());
    if !printable(&access_key_id) {
        return Err(ConfigError::Invalid(env.access_key_id));
    }
    if !printable(&secret_access_key) {
        return Err(ConfigError::Invalid(env.secret_access_key));
    }
    let session_token = match optional(env.session_token, "").trim() {
        "" => None,
        token if printable(token) => Some(token.to_owned()),
        _ => return Err(ConfigError::Invalid(env.session_token)),
    };
    let part_bytes = match env.part_mib {
        Some(name) => {
            let part_mib: usize = parse(name, "16")?;
            let part_bytes = part_mib.saturating_mul(1024 * 1024);
            if !(s3::MIN_PART_BYTES..=s3::MAX_PART_BYTES).contains(&part_bytes) {
                return Err(ConfigError::Invalid(name));
            }
            part_bytes
        }
        None => 16 * 1024 * 1024,
    };
    Ok(Some(s3::S3Config {
        endpoint,
        region,
        bucket,
        prefix,
        path_style: parse_bool(env.path_style, false)?,
        access_key_id,
        secret_access_key,
        session_token,
        part_bytes,
    }))
}

/// `STARMAIL_RATE_LIMIT` (`on` by default, or `off`), the four rates,
/// `STARMAIL_TRUSTED_PROXIES` and `STARMAIL_RATE_LIMIT_STORE` (`postgres`,
/// shared by every replica, by default; or `memory`, per process).
fn rate_limits() -> Result<Option<crate::rate_limit::RateLimitConfig>, ConfigError> {
    use crate::rate_limit::{Cidr, Rate, RateLimitConfig};
    if !parse_switch("STARMAIL_RATE_LIMIT", true)? {
        return Ok(None);
    }
    let defaults = RateLimitConfig::default();
    let rate = |name: &'static str, default: Rate| -> Result<Rate, ConfigError> {
        match optional(name, "").trim() {
            "" => Ok(default),
            value => Rate::parse(value).ok_or(ConfigError::Invalid(name)),
        }
    };
    let trusted_proxies = optional("STARMAIL_TRUSTED_PROXIES", "")
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| Cidr::parse(entry).ok_or(ConfigError::Invalid("STARMAIL_TRUSTED_PROXIES")))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(RateLimitConfig {
        per_ip: rate("STARMAIL_RATE_LIMIT_PER_IP", defaults.per_ip)?,
        per_token: rate("STARMAIL_RATE_LIMIT_PER_TOKEN", defaults.per_token)?,
        expensive: rate("STARMAIL_RATE_LIMIT_EXPENSIVE", defaults.expensive)?,
        auth_failures: rate("STARMAIL_RATE_LIMIT_AUTH_FAILURES", defaults.auth_failures)?,
        trusted_proxies,
        shared: match optional("STARMAIL_RATE_LIMIT_STORE", "postgres").trim() {
            "postgres" => true,
            "memory" => false,
            _ => return Err(ConfigError::Invalid("STARMAIL_RATE_LIMIT_STORE")),
        },
    }))
}

/// `STARMAIL_WORKER_ID`, or the host name with a random suffix: job leases
/// are held by worker id, so replicas must never share one.
fn worker_id() -> String {
    match optional("STARMAIL_WORKER_ID", "").trim() {
        "" => {
            let host = env::var("HOSTNAME").unwrap_or_else(|_| "worker".to_owned());
            let suffix = uuid::Uuid::new_v4().simple().to_string();
            format!("{}-{}", host.trim(), &suffix[..8])
        }
        id => id.to_owned(),
    }
}

/// `on`/`off` (also true/false, 1/0).
fn parse_switch(name: &'static str, default: bool) -> Result<bool, ConfigError> {
    match optional(name, "").trim().to_ascii_lowercase().as_str() {
        "" => Ok(default),
        "on" | "true" | "1" => Ok(true),
        "off" | "false" | "0" => Ok(false),
        _ => Err(ConfigError::Invalid(name)),
    }
}

/// `ip:port`, or `host:port` resolved now (IPv4 preferred).
/// An address, or `host:port` resolved now (IPv4 first).
pub(crate) fn resolve_bind(raw: &str) -> Option<SocketAddr> {
    if let Ok(address) = raw.parse::<SocketAddr>() {
        return Some(address);
    }
    let (host, port) = raw.rsplit_once(':')?;
    if host.is_empty() || port.parse::<u16>().is_err() {
        return None;
    }
    let addresses: Vec<SocketAddr> = std::net::ToSocketAddrs::to_socket_addrs(raw)
        .ok()?
        .collect();
    addresses
        .iter()
        .find(|address| address.is_ipv4())
        .or_else(|| addresses.first())
        .copied()
}

fn required(name: &'static str) -> Result<String, ConfigError> {
    env::var(name).map_err(|_| ConfigError::Missing(name))
}

fn optional(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.to_owned())
}

fn parse<T>(name: &'static str, default: &str) -> Result<T, ConfigError>
where
    T: std::str::FromStr,
{
    optional(name, default)
        .parse()
        .map_err(|_| ConfigError::Invalid(name))
}

fn parse_bool(name: &'static str, default: bool) -> Result<bool, ConfigError> {
    match optional(name, if default { "true" } else { "false" }).as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(ConfigError::Invalid(name)),
    }
}

/// The audit archive's bucket and retention.
#[derive(Clone, Debug)]
pub struct AuditArchiveConfig {
    pub s3: crate::s3::S3Config,
    pub lock_mode: crate::s3::LockMode,
    /// How long each segment stays locked.
    pub retention_days: u32,
    /// How often the worker ships new events without being told of a
    /// commit (the fallback when notifications are off or missed).
    pub interval_secs: u64,
    /// `STARMAIL_AUDIT_ARCHIVE_ON_COMMIT` (default on): ship as soon as a
    /// transaction that wrote audit events commits.
    pub on_commit: bool,
    /// `STARMAIL_AUDIT_ARCHIVE_BATCH_MS`: after a commit, wait this long
    /// for more before shipping, so a burst makes one segment.
    pub batch_ms: u64,
    /// `STARMAIL_AUDIT_ARCHIVE_VERIFY_SECS`: how often segments are read
    /// back and checked against the database; 0 turns it off.
    pub verify_secs: u64,
}

impl AuditArchiveConfig {
    /// The defaults for what is not the bucket, the lock or the retention.
    pub fn new(
        s3: crate::s3::S3Config,
        lock_mode: crate::s3::LockMode,
        retention_days: u32,
    ) -> Self {
        Self {
            s3,
            lock_mode,
            retention_days,
            interval_secs: 300,
            on_commit: true,
            batch_ms: 2_000,
            verify_secs: 3_600,
        }
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("the notice relay settings (STARMAIL_NOTIFY_*) are invalid: {0}")]
    NotifyRelay(String),
    #[error("required environment variable {0} is missing")]
    Missing(&'static str),
    #[error("environment variable {0} is invalid")]
    Invalid(&'static str),
    #[error("STARMAIL_DEV_ADMIN_TOKEN must contain at least 32 characters")]
    WeakAdminToken,
    #[error("the mock provisioner is only allowed with STARMAIL_AUTH_MODE=dev")]
    MockProvisionerWithOidc,
    #[error("STARMAIL_DOMAIN_VERIFICATION=accept-all is only allowed with STARMAIL_AUTH_MODE=dev")]
    AcceptAllWithOidc,
    #[error("STARMAIL_WEBHOOK_ALLOW_PRIVATE is only allowed with STARMAIL_AUTH_MODE=dev")]
    PrivateWebhooksWithOidc,
    #[error("STARMAIL_SSO_ALLOW_HTTP_ISSUER is only allowed with STARMAIL_AUTH_MODE=dev")]
    HttpSsoIssuerWithOidc,
    #[error("STARMAIL_MIGRATION_ALLOW_INSECURE is only allowed with STARMAIL_AUTH_MODE=dev")]
    InsecureMigrationsWithOidc,
    #[error("STARMAIL_DOCKER_IMAGE must use a fixed tag or digest and must not use latest")]
    UnpinnedDockerImage,
    #[error(
        "STARMAIL_HOST_SEALING_KEY replaces the master key on a cell host: unset STARMAIL_MASTER_KEY and STARMAIL_MASTER_KEY_PREVIOUS there"
    )]
    MasterKeyWithSealingKey,
    #[error(
        "{0} holds a development value published in the StarMail repository; outside STARMAIL_AUTH_MODE=dev generate a new one (PRODUCTION.md, \"Secrets\")"
    )]
    PublishedSecret(&'static str),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_development_secrets_are_refused_outside_dev() {
        let fresh = "a".repeat(64);
        let url = "postgres://app:s3cret@db:5432/starmail";
        assert!(refuse_published_secrets(url, &fresh, &[], []).is_ok());
        assert!(matches!(
            refuse_published_secrets(url, PUBLISHED_DEV_MASTER_KEY, &[], []),
            Err(ConfigError::PublishedSecret("STARMAIL_MASTER_KEY"))
        ));
        assert!(matches!(
            refuse_published_secrets(url, &fresh, &[PUBLISHED_DEV_MASTER_KEY.to_uppercase()], []),
            Err(ConfigError::PublishedSecret("STARMAIL_MASTER_KEY_PREVIOUS"))
        ));
        assert!(matches!(
            refuse_published_secrets(
                url,
                &fresh,
                &[],
                [(
                    "STARMAIL_EDGE_TOKEN",
                    Some("dev-edge-token-change-me-0000000000000000000000")
                )]
            ),
            Err(ConfigError::PublishedSecret("STARMAIL_EDGE_TOKEN"))
        ));
        assert!(matches!(
            refuse_published_secrets(
                "postgres://starmail:starmail@postgres:5432/starmail",
                &fresh,
                &[],
                []
            ),
            Err(ConfigError::PublishedSecret("DATABASE_URL"))
        ));
        assert!(
            refuse_published_secrets(url, &fresh, &[], [("STARMAIL_METRICS_TOKEN", None)]).is_ok()
        );
    }

    #[test]
    fn metrics_binds_accept_addresses_and_names() {
        assert_eq!(
            resolve_bind("0.0.0.0:9187"),
            Some("0.0.0.0:9187".parse().unwrap())
        );
        assert_eq!(resolve_bind("localhost:9187").map(|a| a.port()), Some(9187));
        assert!(resolve_bind("localhost:9187").unwrap().ip().is_loopback());
        assert_eq!(resolve_bind("localhost"), None);
        assert_eq!(resolve_bind(":9187"), None);
        assert_eq!(resolve_bind("localhost:x"), None);
    }

    #[test]
    fn mail_hostnames_and_records() {
        assert_eq!(
            parse_hostname("MX.StarMail.example."),
            Some("mx.starmail.example".into())
        );
        assert_eq!(parse_hostname("localhost"), None);
        assert_eq!(parse_hostname("-a.example"), None);
        assert_eq!(parse_hostname("a_b.example"), None);
        assert_eq!(parse_hostname("a..example"), None);
        assert!(valid_txt(DEFAULT_SPF, "v=spf1"));
        assert!(valid_txt(DEFAULT_DMARC, "v=DMARC1"));
        assert!(!valid_txt("v=spf1 \"x", "v=spf1"));
        assert!(!valid_txt("spf1 mx", "v=spf1"));
        assert!(valid_container_name("starmail-control-plane-mail-edge-1"));
        assert!(!valid_container_name("-x"));
        assert!(!valid_container_name("a/b"));
    }

    #[test]
    fn public_api_url_is_an_https_base() {
        assert_eq!(
            parse_public_api_url("https://api.example.com/", false).unwrap(),
            "https://api.example.com"
        );
        assert_eq!(
            parse_public_api_url("https://example.com/starmail/", false).unwrap(),
            "https://example.com/starmail"
        );
        assert!(parse_public_api_url("http://api.example.com", false).is_err());
        assert!(parse_public_api_url("http://localhost:8088", true).is_ok());
        assert!(parse_public_api_url("https://u:p@api.example.com", false).is_err());
        assert!(parse_public_api_url("https://api.example.com?x", false).is_err());
    }

    #[test]
    fn webmail_origin_is_a_bare_origin() {
        assert_eq!(
            parse_webmail_origin("https://mail.example.com/", false).unwrap(),
            "https://mail.example.com"
        );
        assert_eq!(
            parse_webmail_origin("http://localhost:3210", true).unwrap(),
            "http://localhost:3210"
        );
        for raw in [
            "http://localhost:3210",
            "https://mail.example.com/app",
            "https://u@mail.example.com",
            "https://mail.example.com?x",
            "*",
            "https://MAIL.example.com",
        ] {
            assert!(parse_webmail_origin(raw, false).is_err(), "{raw}");
        }
    }

    #[test]
    fn cell_public_url_needs_a_placeholder_and_a_bare_https_origin() {
        let tenant = uuid::Uuid::nil();
        let parsed = CellPublicUrl::parse("https://{slug}.mail.example.com/", false).unwrap();
        assert_eq!(
            parsed.resolve("acme", tenant, &serde_json::json!({})),
            Some("https://acme.mail.example.com".to_owned())
        );
        let by_id = CellPublicUrl::parse("https://mail.example.com:8443/{tenantId}", false);
        assert!(by_id.is_err(), "a path is refused");
        assert!(CellPublicUrl::parse("https://mail-{tenantId}.example.com", false).is_ok());
        for bad in [
            "https://mail.example.com",
            "http://{slug}.mail.example.com",
            "https://{slug}.mail.example.com/jmap",
            "https://{slug}.mail.example.com?x=1",
            "https://user@{slug}.mail.example.com",
            "ftp://{slug}.mail.example.com",
            "{slug}",
        ] {
            assert!(CellPublicUrl::parse(bad, false).is_err(), "{bad}");
        }
        assert!(CellPublicUrl::parse("http://{slug}.localhost:8080", true).is_ok());

        let published = CellPublicUrl::Published;
        let metadata = serde_json::json!({"managementUrl": "http://127.0.0.1:49153"});
        assert_eq!(
            published.resolve("acme", tenant, &metadata),
            Some("http://127.0.0.1:49153".to_owned())
        );
        assert_eq!(
            published.resolve("acme", tenant, &serde_json::json!({})),
            None
        );
        assert_eq!(
            CellPublicUrl::Disabled.resolve("acme", tenant, &metadata),
            None
        );
    }

    fn docker_config(image: &str) -> DockerProvisionerConfig {
        DockerProvisionerConfig {
            image: image.to_owned(),
            resource_prefix: "starmail".to_owned(),
            host_ip: "127.0.0.1".to_owned(),
            publish_admin_port: true,
            pull_missing_image: false,
            ready_timeout_secs: 180,
            memory_bytes: 1_073_741_824,
            nano_cpus: 2_000_000_000,
            pids_limit: 512,
            cell_access: CellAccess::Published,
            self_container: None,
            public_url: CellPublicUrl::Disabled,
            mail_hostname: None,
            edge_container: None,
            tenant_subnets: None,
            tenant_dns: Vec::new(),
            cell_crypt: None,
        }
    }

    #[test]
    fn bearer_tokens_are_long_and_visible() {
        assert!(valid_token(&"a".repeat(32)));
        assert!(!valid_token(&"a".repeat(31)));
        assert!(!valid_token(&format!("{} x", "a".repeat(32))));
        assert!(!valid_token(&"a".repeat(513)));
    }

    #[test]
    fn dev_actor_tokens_require_strong_tokens() {
        let token = "t".repeat(32);
        assert_eq!(
            parse_actor_tokens(&format!("{token}=oidc|alice, ")).unwrap(),
            vec![(token.clone(), "oidc|alice".to_owned())]
        );
        assert!(parse_actor_tokens("short=alice").is_err());
        assert!(parse_actor_tokens(&token).is_err());
        assert!(parse_actor_tokens("").unwrap().is_empty());
    }

    #[test]
    fn docker_image_must_be_pinned() {
        assert!(
            docker_config("starmail/stalwart-oss:1.3.2")
                .validate()
                .is_ok()
        );
        assert!(
            docker_config("registry.example/stalwart@sha256:abc")
                .validate()
                .is_ok()
        );
        assert!(matches!(
            docker_config("starmail/stalwart-oss").validate(),
            Err(ConfigError::UnpinnedDockerImage)
        ));
        assert!(matches!(
            docker_config("starmail/stalwart-oss:latest").validate(),
            Err(ConfigError::UnpinnedDockerImage)
        ));
        assert!(pinned_image("registry.example:5000/stalwart:1.3.3"));
        assert!(!pinned_image("registry.example:5000/stalwart"));
        assert!(!pinned_image("starmail/stalwart-oss:"));
        assert!(!pinned_image("starmail/stalwart-oss:1.3.3 --privileged"));
    }
}
