//! Client for the supported Stalwart management surface.
//!
//! Stalwart 1.3 manages domains and accounts through JMAP registry methods
//! (`x:Domain/*`, `x:Account/*`) under the `urn:stalwart:jmap` capability.
//! Every operation here is written to be idempotent so that a job retried
//! after a crash or a lost response converges without duplicating objects.
//!
//! Short-lived credentials: management calls never carry the cell's
//! long-lived administrator secret. Each client mints an OAuth access token
//! through the cell's own authorization-code flow (PKCE, public client
//! registered on the fly), presenting the secret only to the sign-in
//! endpoint, and sends that bearer token instead. Cells are configured so
//! tokens live `TOKEN_LIFETIME`, and rotating the cell credential also
//! rotates the token encryption key, which voids every token minted before.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::{
    crypto::base64_url,
    model::{MailPolicy, SsoConfig},
};

/// Description that marks the sending-rate throttle StarMail owns.
const SEND_RATE_THROTTLE: &str = "StarMail: sending rate per authenticated user";
/// Description that marks the OIDC directory StarMail owns (tenant SSO).
const SSO_DIRECTORY: &str = "StarMail: tenant SSO";
/// Prefix of the reload warning a directory that failed to load produces.
const DIRECTORY_WARNING: &str = "Directory:";
const USING: [&str; 2] = ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"];
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Lifetime of management access tokens, as configured on each cell.
pub const TOKEN_LIFETIME: Duration = Duration::from_secs(15 * 60);
const OAUTH_SCOPE: &str = "urn:stalwart:oauth:scope:full";
/// A token is reused for this long, then replaced before the cell expires it.
const TOKEN_REUSE: Duration = Duration::from_secs(12 * 60);
/// Never dereferenced: the code is read from the sign-in response.
const OAUTH_REDIRECT: &str = "http://127.0.0.1/starmail/control-plane";

#[derive(Clone)]
pub enum CellAdmin {
    /// Development-only stand-in that returns deterministic object ids.
    Mock,
    Stalwart(StalwartAdmin),
}

#[derive(Clone)]
pub struct StalwartAdmin {
    client: reqwest::Client,
    base_url: String,
    jmap_url: String,
    username: String,
    secret: String,
    /// The bearer token, minted on first use; shareable between clients of
    /// the same cell (see `with_token_slot`).
    token: TokenSlot,
}

/// Holds one cell's current management token. The worker keeps a slot per
/// tenant so jobs reuse a token instead of each minting one: the cell rate
/// limits the unauthenticated sign-in requests that minting needs.
#[derive(Clone, Default)]
pub struct TokenSlot(Arc<Mutex<Option<CachedToken>>>);

struct CachedToken {
    value: String,
    minted_at: Instant,
    /// Which endpoint and credential minted it; any change means a new one.
    credential: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountUsage {
    pub cell_object_id: String,
    pub used_bytes: i64,
}

/// An account as the cell holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellAccount {
    pub cell_object_id: String,
    pub name: String,
    pub domain_object_id: Option<String>,
    /// Signing in is revoked (see `set_account_state`).
    pub disabled: bool,
}

/// The cell listeners the mail edge connects to (Stalwart's default names):
/// SMTP on 25, submission on 465, IMAP on 993 and POP3 on 995.
pub const EDGE_LISTENERS: [&str; 4] = ["smtp", "submissions", "imaps", "pop3s"];

/// Where a cell writes its online backup: in its data volume (the root
/// filesystem is read-only), outside the store's own directory.
pub const ONLINE_BACKUP_DIR: &str = "/var/lib/stalwart/.starmail-backup";

/// The progress of a store backup task on the cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreBackupState {
    Running,
    /// The task is gone: the cell finished it.
    Done,
    Failed(String),
}

/// A DKIM public key the cell signs a domain's mail with, as the TXT record
/// the tenant publishes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DkimRecord {
    /// `<selector>._domainkey.<domain>`, without the trailing dot.
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountState {
    Enabled,
    Disabled,
}

impl CellAdmin {
    /// Trust PROXY protocol headers from these networks (the mail edge's)
    /// on the cell ports the edge connects to: SMTP, submission, IMAP and
    /// POP3. True when it changed the cell, which reads listener settings
    /// only at start: the caller restarts it.
    pub async fn apply_edge_proxy(&self, networks: &[String]) -> Result<bool, CellAdminError> {
        match self {
            Self::Mock => Ok(false),
            Self::Stalwart(admin) => admin.apply_edge_proxy(networks).await,
        }
    }

    /// The DKIM keys the cell publishes for a domain (it creates them when
    /// the domain is added and, with manually managed DNS, never rotates
    /// them by itself).
    pub async fn dkim_records(
        &self,
        domain_object_id: &str,
        domain: &str,
    ) -> Result<Vec<DkimRecord>, CellAdminError> {
        match self {
            Self::Mock => Ok(vec![DkimRecord {
                name: format!("mock._domainkey.{domain}"),
                value: "v=DKIM1; k=ed25519; p=bW9jaw==".to_owned(),
            }]),
            Self::Stalwart(admin) => admin.dkim_records(domain_object_id, domain).await,
        }
    }

    pub async fn apply_sso(&self, config: &SsoConfig) -> Result<(), CellAdminError> {
        match self {
            Self::Mock => Ok(()),
            Self::Stalwart(admin) => admin.apply_sso(config).await,
        }
    }

    pub async fn apply_metrics(
        &self,
        username: &str,
        password: &str,
    ) -> Result<bool, CellAdminError> {
        match self {
            Self::Mock => Ok(false),
            Self::Stalwart(admin) => admin.apply_metrics(username, password).await,
        }
    }

    pub async fn apply_tls_certificate(
        &self,
        identity: &crate::cell_tls::CellIdentity,
    ) -> Result<bool, CellAdminError> {
        match self {
            Self::Mock => Ok(false),
            Self::Stalwart(admin) => admin.apply_tls_certificate(identity).await,
        }
    }

    /// Point the cell's store backup at [`ONLINE_BACKUP_DIR`] and queue a
    /// backup task, returning its id (see `StalwartAdmin::start_store_backup`).
    pub async fn start_store_backup(&self) -> Result<String, CellAdminError> {
        match self {
            Self::Mock => Ok("mock".to_owned()),
            Self::Stalwart(admin) => admin.start_store_backup().await,
        }
    }

    pub async fn store_backup_state(
        &self,
        task_id: &str,
    ) -> Result<StoreBackupState, CellAdminError> {
        match self {
            Self::Mock => Ok(StoreBackupState::Done),
            Self::Stalwart(admin) => admin.store_backup_state(task_id).await,
        }
    }

    /// Stop the cell writing store backups, and drop the task if it is
    /// still queued.
    pub async fn disable_store_backup(&self, task_id: Option<&str>) -> Result<(), CellAdminError> {
        match self {
            Self::Mock => Ok(()),
            Self::Stalwart(admin) => admin.disable_store_backup(task_id).await,
        }
    }

    pub async fn list_accounts(&self) -> Result<Vec<CellAccount>, CellAdminError> {
        match self {
            Self::Mock => Ok(Vec::new()),
            Self::Stalwart(admin) => admin.list_accounts().await,
        }
    }

    pub async fn apply_mail_policy(
        &self,
        policy: &MailPolicy,
        purge_trash: bool,
    ) -> Result<(), CellAdminError> {
        match self {
            Self::Mock => Ok(()),
            Self::Stalwart(admin) => admin.apply_mail_policy(policy, purge_trash).await,
        }
    }

    pub async fn ensure_domain(&self, name: &str) -> Result<String, CellAdminError> {
        match self {
            Self::Mock => Ok(mock_id("domain", name)),
            Self::Stalwart(admin) => admin.ensure_domain(name).await,
        }
    }

    pub async fn destroy_domain(&self, cell_object_id: &str) -> Result<(), CellAdminError> {
        match self {
            Self::Mock => Ok(()),
            Self::Stalwart(admin) => admin.destroy("x:Domain/set", cell_object_id).await,
        }
    }

    pub async fn ensure_account(
        &self,
        domain_object_id: &str,
        local_part: &str,
        display_name: Option<&str>,
        password: &str,
        quota_bytes: i64,
    ) -> Result<String, CellAdminError> {
        match self {
            Self::Mock => Ok(mock_id(
                "account",
                &format!("{domain_object_id}/{local_part}"),
            )),
            Self::Stalwart(admin) => {
                admin
                    .ensure_account(
                        domain_object_id,
                        local_part,
                        display_name,
                        password,
                        quota_bytes,
                    )
                    .await
            }
        }
    }

    pub async fn set_account_password(
        &self,
        cell_object_id: &str,
        password: &str,
    ) -> Result<(), CellAdminError> {
        match self {
            Self::Mock => Ok(()),
            Self::Stalwart(admin) => {
                admin
                    .update(
                        "x:Account/set",
                        cell_object_id,
                        json!({"credentials": {"0": {"@type": "Password", "secret": password}}}),
                    )
                    .await
            }
        }
    }

    pub async fn set_account_state(
        &self,
        cell_object_id: &str,
        state: AccountState,
    ) -> Result<(), CellAdminError> {
        let permissions = match state {
            AccountState::Enabled => json!({"@type": "Inherit"}),
            AccountState::Disabled => json!({
                "@type": "Merge",
                "enabledPermissions": {},
                "disabledPermissions": {"authenticate": true}
            }),
        };
        match self {
            Self::Mock => Ok(()),
            Self::Stalwart(admin) => {
                admin
                    .update(
                        "x:Account/set",
                        cell_object_id,
                        json!({"permissions": permissions}),
                    )
                    .await
            }
        }
    }

    pub async fn set_account_description(
        &self,
        cell_object_id: &str,
        description: Option<&str>,
    ) -> Result<(), CellAdminError> {
        match self {
            Self::Mock => Ok(()),
            Self::Stalwart(admin) => {
                admin
                    .update(
                        "x:Account/set",
                        cell_object_id,
                        json!({"description": description}),
                    )
                    .await
            }
        }
    }

    pub async fn set_account_quota(
        &self,
        cell_object_id: &str,
        quota_bytes: i64,
    ) -> Result<(), CellAdminError> {
        match self {
            Self::Mock => Ok(()),
            Self::Stalwart(admin) => {
                admin
                    .update(
                        "x:Account/set",
                        cell_object_id,
                        json!({"quotas": {"maxDiskQuota": quota_bytes}}),
                    )
                    .await
            }
        }
    }

    pub async fn destroy_account(&self, cell_object_id: &str) -> Result<(), CellAdminError> {
        match self {
            Self::Mock => Ok(()),
            Self::Stalwart(admin) => admin.destroy("x:Account/set", cell_object_id).await,
        }
    }

    pub async fn account_usage(
        &self,
        cell_object_ids: &[String],
    ) -> Result<Vec<AccountUsage>, CellAdminError> {
        match self {
            Self::Mock => Ok(cell_object_ids
                .iter()
                .map(|id| AccountUsage {
                    cell_object_id: id.clone(),
                    used_bytes: 0,
                })
                .collect()),
            Self::Stalwart(admin) => admin.account_usage(cell_object_ids).await,
        }
    }
}

impl StalwartAdmin {
    pub fn new(base_url: &str, username: &str, secret: &str) -> Result<Self, CellAdminError> {
        let base = url::Url::parse(base_url).map_err(|_| CellAdminError::InvalidEndpoint)?;
        if !matches!(base.scheme(), "http" | "https") {
            return Err(CellAdminError::InvalidEndpoint);
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            // Reloading settings waits for the SSO provider's metadata,
            // which the cell retries for half a minute when it is down.
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(CellAdminError::Http)?;
        let base_url = base_url.trim_end_matches('/').to_owned();
        Ok(Self {
            client,
            jmap_url: format!("{base_url}/jmap/"),
            base_url,
            username: username.to_owned(),
            secret: secret.to_owned(),
            token: TokenSlot::default(),
        })
    }

    pub fn with_token_slot(mut self, slot: TokenSlot) -> Self {
        self.token = slot;
        self
    }

    fn credential_fingerprint(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        for part in [&self.base_url, &self.username, &self.secret] {
            digest.update((part.len() as u64).to_be_bytes());
            digest.update(part.as_bytes());
        }
        digest.finalize().into()
    }

    /// Lets the webmail at `origin` use the cell from the browser: CORS
    /// response headers for that one origin in the cell's HTTP settings
    /// (`Http.responseHeaders`; Stalwart only answers preflights by itself).
    /// Headers of others are kept; `None` removes ours. True when it changed
    /// the cell, which a reload applies at once.
    pub async fn apply_web_origin(&self, origin: Option<&str>) -> Result<bool, CellAdminError> {
        let current = self
            .call(json!([["x:Http/get", {"ids": ["singleton"], "properties": ["responseHeaders"]}, "g"]]))
            .await?;
        let existing = method_arguments(&current[0])?
            .get("list")
            .and_then(Value::as_array)
            .and_then(|list| list.first())
            .and_then(|http| http.get("responseHeaders"))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let wanted = web_origin_headers(&existing, origin);
        if wanted == existing {
            return Ok(false);
        }
        let responses = self
            .call(json!([
                ["x:Http/set", {"update": {"singleton": {"responseHeaders": wanted}}}, "s"],
                reload_call(),
            ]))
            .await?;
        let arguments = method_arguments(&responses[0])?;
        if arguments
            .get("updated")
            .and_then(|updated| updated.get("singleton"))
            .is_none()
        {
            return Err(set_error(arguments, "notUpdated", "singleton"));
        }
        check_reload(responses.get(1))?;
        Ok(true)
    }

    /// See [`CellAdmin::apply_edge_proxy`]. Only the listeners the edge
    /// connects to change ([`EDGE_LISTENERS`]); the HTTP port and the rest
    /// take direct connections, which a trusted network would otherwise
    /// have to prefix with a PROXY header.
    pub async fn apply_edge_proxy(&self, networks: &[String]) -> Result<bool, CellAdminError> {
        let current = self
            .call(json!([["x:NetworkListener/get", {"properties": ["name", "overrideProxyTrustedNetworks"]}, "g"]]))
            .await?;
        let listeners = method_arguments(&current[0])?
            .get("list")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let wanted: serde_json::Map<String, Value> = networks
            .iter()
            .map(|network| (network.clone(), Value::Bool(true)))
            .collect();
        let mut updates = serde_json::Map::new();
        for name in EDGE_LISTENERS {
            let listener = listeners
                .iter()
                .find(|listener| listener.get("name").and_then(Value::as_str) == Some(name))
                .ok_or_else(|| {
                    CellAdminError::Protocol(format!("the cell has no {name} listener"))
                })?;
            let id = listener
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| CellAdminError::Protocol(format!("{name} listener without id")))?;
            let existing = listener
                .get("overrideProxyTrustedNetworks")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            if existing != wanted {
                updates.insert(
                    id.to_owned(),
                    json!({"overrideProxyTrustedNetworks": wanted}),
                );
            }
        }
        if updates.is_empty() {
            return Ok(false);
        }
        let ids: Vec<String> = updates.keys().cloned().collect();
        let responses = self
            .call(json!([["x:NetworkListener/set", {"update": updates}, "s"]]))
            .await?;
        let arguments = method_arguments(&responses[0])?;
        for id in &ids {
            if arguments
                .get("updated")
                .and_then(|updated| updated.get(id))
                .is_none()
            {
                return Err(set_error(arguments, "notUpdated", id));
            }
        }
        Ok(true)
    }

    /// See [`CellAdmin::dkim_records`]: read from the zone the cell suggests
    /// for the domain (`dnsZoneFile`), keeping only its DKIM keys.
    pub async fn dkim_records(
        &self,
        domain_object_id: &str,
        domain: &str,
    ) -> Result<Vec<DkimRecord>, CellAdminError> {
        let responses = self
            .call(json!([["x:Domain/get", {"ids": [domain_object_id], "properties": ["name", "dnsZoneFile"]}, "g"]]))
            .await?;
        let found = method_arguments(&responses[0])?
            .get("list")
            .and_then(Value::as_array)
            .and_then(|list| list.first())
            .cloned()
            .ok_or_else(|| CellAdminError::Protocol("domain not found in the cell".into()))?;
        if found.get("name").and_then(Value::as_str) != Some(domain) {
            return Err(CellAdminError::Protocol(
                "domain object does not match".into(),
            ));
        }
        let zone = found
            .get("dnsZoneFile")
            .and_then(Value::as_str)
            .unwrap_or_default();
        Ok(dkim_records_from_zone(zone, domain))
    }

    /// Serve the cell's Prometheus metrics (`/metrics/prometheus`, OSS) to
    /// one Basic credential. The username carries a fingerprint of the
    /// password, so a changed password is noticed without reading it back.
    /// True when it changed the cell, which a reload applies at once.
    pub async fn apply_metrics(
        &self,
        username: &str,
        password: &str,
    ) -> Result<bool, CellAdminError> {
        let current = self
            .call(json!([["x:Metrics/get", {"ids": ["singleton"], "properties": ["prometheus"]}, "g"]]))
            .await?;
        let prometheus = method_arguments(&current[0])?
            .get("list")
            .and_then(Value::as_array)
            .and_then(|list| list.first())
            .and_then(|metrics| metrics.get("prometheus"))
            .cloned()
            .unwrap_or(Value::Null);
        if prometheus.get("@type").and_then(Value::as_str) == Some("Enabled")
            && prometheus.get("authUsername").and_then(Value::as_str) == Some(username)
        {
            return Ok(false);
        }
        let responses = self
            .call(json!([
                ["x:Metrics/set", {"update": {"singleton": {"prometheus": {
                    "@type": "Enabled",
                    "authUsername": username,
                    "authSecret": {"@type": "Value", "secret": password}
                }}}}, "s"],
                reload_call(),
            ]))
            .await?;
        let arguments = method_arguments(&responses[0])?;
        if arguments
            .get("updated")
            .and_then(|updated| updated.get("singleton"))
            .is_none()
        {
            return Err(set_error(arguments, "notUpdated", "singleton"));
        }
        check_reload(responses.get(1))?;
        Ok(true)
    }

    /// Make `identity` the cell's only TLS certificate (a `Certificate`
    /// registry object, OSS). Stalwart serves its single certificate for
    /// every name, SNI or not, so every TLS listener presents it and the
    /// edge's pin matches; the singleton system settings are left alone.
    /// True when it changed the cell; the certificates are reloaded at
    /// once, no restart needed. Any other certificate is removed.
    pub async fn apply_tls_certificate(
        &self,
        identity: &crate::cell_tls::CellIdentity,
    ) -> Result<bool, CellAdminError> {
        let wanted = identity.certificate.trim();
        let responses = self
            .call(json!([["x:Certificate/get", {"properties": ["certificate"]}, "c"]]))
            .await?;
        let certificates = method_arguments(&responses[0])?
            .get("list")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let pem_of = |certificate: &Value| {
            certificate
                .get("certificate")
                .and_then(|text| text.get("value"))
                .and_then(Value::as_str)
                .map(|pem| pem.trim().to_owned())
        };
        let id_of = |certificate: &Value| {
            certificate
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        if let [only] = certificates.as_slice()
            && pem_of(only).as_deref() == Some(wanted)
        {
            return Ok(false);
        }
        // Another certificate with the same PEM is reused, not duplicated.
        let existing = certificates
            .iter()
            .find(|certificate| pem_of(certificate).as_deref() == Some(wanted))
            .and_then(id_of);
        let id = match existing {
            Some(id) => id,
            None => {
                let responses = self
                    .call(json!([["x:Certificate/set", {"create": {"cell": {
                        "certificate": {"@type": "Text", "value": identity.certificate},
                        "privateKey": {"@type": "Text", "secret": identity.private_key},
                    }}}, "c"]]))
                    .await?;
                let arguments = method_arguments(&responses[0])?;
                arguments
                    .get("created")
                    .and_then(|created| created.get("cell"))
                    .and_then(|created| created.get("id"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| set_error(arguments, "notCreated", "cell"))?
            }
        };
        // Any other certificate goes: with two, a name could select the
        // wrong one and the edge would refuse the cell.
        let stale: Vec<String> = certificates
            .iter()
            .filter_map(id_of)
            .filter(|other| *other != id)
            .collect();
        let mut calls = Vec::new();
        if !stale.is_empty() {
            calls.push(json!(["x:Certificate/set", {"destroy": stale}, "d"]));
        }
        calls.push(
            json!(["x:Action/set", {"create": {"tls": {"@type": "ReloadTlsCertificates"}}}, "r"]),
        );
        let responses = self.call(Value::Array(calls)).await?;
        if !stale.is_empty() {
            let destroyed = method_arguments(&responses[0])?;
            if let Some(kept) = stale.iter().find(|other| {
                !destroyed
                    .get("destroyed")
                    .and_then(Value::as_array)
                    .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(other.as_str())))
            }) {
                return Err(set_error(destroyed, "notDestroyed", kept));
            }
        }
        let reload = method_arguments(responses.last().expect("reload response"))?;
        if reload
            .get("created")
            .and_then(|created| created.get("tls"))
            .is_none()
        {
            return Err(set_error(reload, "notCreated", "tls"));
        }
        Ok(true)
    }

    /// Start an online backup of the cell's store: Stalwart's own
    /// store-maintenance backup (OSS), a consistent RocksDB checkpoint
    /// copied while the cell keeps serving. The target is set only for the
    /// duration of a StarMail backup; the task reads it from the registry,
    /// so no reload is needed, and Stalwart's own schedule (which needs a
    /// target in the loaded settings) stays idle. The copy is verified in
    /// full and LZ4-compressed; StarMail encrypts it.
    pub async fn start_store_backup(&self) -> Result<String, CellAdminError> {
        let due = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let responses = self
            .call(json!([
                ["x:DataRetention/set", {"update": {"singleton": {
                    "backupTarget": {"@type": "FileSystem", "path": ONLINE_BACKUP_DIR},
                    "backupCompression": "lz4",
                    "backupVerify": "full",
                    "backupEncryptionKey": null
                }}}, "r"],
                ["x:Task/set", {"create": {"backup": {
                    "@type": "StoreMaintenance",
                    "maintenanceType": "backup",
                    "status": {"@type": "Pending", "due": due}
                }}}, "t"],
            ]))
            .await?;
        let retention = method_arguments(&responses[0])?;
        if retention
            .get("updated")
            .and_then(|updated| updated.get("singleton"))
            .is_none()
        {
            return Err(set_error(retention, "notUpdated", "singleton"));
        }
        let task = method_arguments(responses.get(1).unwrap_or(&Value::Null))?;
        task.get("created")
            .and_then(|created| created.get("backup"))
            .and_then(|backup| backup.get("id"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| set_error(task, "notCreated", "backup"))
    }

    /// A task the cell completed is removed; one that failed keeps its
    /// reason. A retried backup counts as failed: StarMail retries the
    /// whole job itself.
    pub async fn store_backup_state(
        &self,
        task_id: &str,
    ) -> Result<StoreBackupState, CellAdminError> {
        let responses = self
            .call(json!([["x:Task/get", {"ids": [task_id]}, "g"]]))
            .await?;
        Ok(store_backup_state_of(method_arguments(&responses[0])?))
    }

    pub async fn disable_store_backup(&self, task_id: Option<&str>) -> Result<(), CellAdminError> {
        let mut calls = vec![json!(["x:DataRetention/set", {"update": {"singleton": {
            "backupTarget": {"@type": "Disabled"}
        }}}, "r"])];
        if let Some(task_id) = task_id {
            calls.push(json!(["x:Task/set", {"destroy": [task_id]}, "t"]));
        }
        let responses = self.call(Value::Array(calls)).await?;
        let retention = method_arguments(&responses[0])?;
        if retention
            .get("updated")
            .and_then(|updated| updated.get("singleton"))
            .is_none()
        {
            return Err(set_error(retention, "notUpdated", "singleton"));
        }
        Ok(())
    }

    /// Write the tenant's mail policy into the cell's settings and reload
    /// them, which takes effect without a restart:
    ///
    /// * `MtaStageData.maxMessageSize` and `MtaStageRcpt.maxRecipients`;
    /// * a StarMail-owned `MtaInboundThrottle` keyed on the authenticated
    ///   user (found again by its description), for the sending rate;
    /// * `DataRetention.expungeTrashAfter`, cleared (Trash is never purged)
    ///   when `purge_trash` is false, as under a legal hold.
    pub async fn apply_mail_policy(
        &self,
        policy: &MailPolicy,
        purge_trash: bool,
    ) -> Result<(), CellAdminError> {
        let throttles = self
            .call(json!([[
                "x:MtaInboundThrottle/get",
                {"ids": null, "properties": ["description"]},
                "t"
            ]]))
            .await?;
        let existing = method_arguments(&throttles[0])?
            .get("list")
            .and_then(Value::as_array)
            .and_then(|list| {
                list.iter().find(|throttle| {
                    throttle.get("description").and_then(Value::as_str) == Some(SEND_RATE_THROTTLE)
                })
            })
            .and_then(|throttle| throttle.get("id"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let throttle = json!({
            "enable": true,
            "description": SEND_RATE_THROTTLE,
            "key": {"authenticatedAs": true},
            "match": expression("!is_empty(authenticated_as)"),
            "rate": {"count": policy.send_rate_per_hour, "period": 3_600_000},
        });
        let throttle_call = match &existing {
            Some(id) => json!(["x:MtaInboundThrottle/set", {"update": {id: throttle}}, "th"]),
            None => json!(["x:MtaInboundThrottle/set", {"create": {"rate": throttle}}, "th"]),
        };
        let trash_ms = if purge_trash {
            json!(policy.trash_retention_days * 24 * 3_600_000)
        } else {
            Value::Null
        };
        let responses = self
            .call(json!([
                ["x:MtaStageData/set", {"update": {"singleton": {
                    "maxMessageSize": expression(&policy.max_message_bytes.to_string())
                }}}, "data"],
                ["x:MtaStageRcpt/set", {"update": {"singleton": {
                    "maxRecipients": expression(&policy.max_recipients.to_string())
                }}}, "rcpt"],
                ["x:DataRetention/set", {"update": {"singleton": {
                    "expungeTrashAfter": trash_ms
                }}}, "retention"],
                throttle_call,
                ["x:Action/set", {"create": {"reload": {"@type": "ReloadSettings"}}}, "reload"],
            ]))
            .await?;
        if responses.len() != 5 {
            return Err(CellAdminError::Protocol(
                "incomplete policy response".into(),
            ));
        }
        for response in &responses[..3] {
            let arguments = method_arguments(response)?;
            if arguments
                .get("updated")
                .and_then(|u| u.get("singleton"))
                .is_none()
            {
                return Err(set_error(arguments, "notUpdated", "singleton"));
            }
        }
        let arguments = method_arguments(&responses[3])?;
        match &existing {
            Some(id) if arguments.get("updated").and_then(|u| u.get(id)).is_none() => {
                return Err(set_error(arguments, "notUpdated", id));
            }
            None if arguments
                .get("created")
                .and_then(|c| c.get("rate"))
                .is_none() =>
            {
                return Err(set_error(arguments, "notCreated", "rate"));
            }
            _ => {}
        }
        let arguments = method_arguments(&responses[4])?;
        if arguments
            .get("created")
            .and_then(|c| c.get("reload"))
            .is_none()
        {
            return Err(set_error(arguments, "notCreated", "reload"));
        }
        Ok(())
    }

    /// Make the cell's sign-in follow the tenant's SSO configuration.
    ///
    /// Enabled: a StarMail-owned OIDC directory (found again by its
    /// description) holds the provider and becomes the default directory.
    /// Disabled: the directory is removed and the cell's own accounts are
    /// the default again. Either way the settings are reloaded, which is
    /// when the cell fetches the provider's metadata and keys; if that
    /// fails, the cell gets back what it had and the call fails.
    pub async fn apply_sso(&self, config: &SsoConfig) -> Result<(), CellAdminError> {
        let current = self
            .call(json!([
                ["x:Directory/get", {"ids": null}, "d"],
                ["x:Authentication/get", {"ids": ["singleton"], "properties": ["directoryId"]}, "a"],
            ]))
            .await?;
        let owned = method_arguments(&current[0])?
            .get("list")
            .and_then(Value::as_array)
            .and_then(|list| {
                list.iter().find(|directory| {
                    directory.get("description").and_then(Value::as_str) == Some(SSO_DIRECTORY)
                })
            })
            .cloned();
        let owned_id = owned
            .as_ref()
            .and_then(|directory| directory.get("id"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let default_directory = method_arguments(&current[1])?
            .get("list")
            .and_then(Value::as_array)
            .and_then(|list| list.first())
            .and_then(|auth| auth.get("directoryId"))
            .cloned()
            .unwrap_or(Value::Null);

        if !config.enabled {
            let Some(id) = owned_id else {
                return Ok(());
            };
            let mut calls = Vec::new();
            if default_directory.as_str() == Some(id.as_str()) {
                calls.push(json!(["x:Authentication/set", {"update": {"singleton": {"directoryId": null}}}, "a"]));
            }
            calls.push(json!(["x:Directory/set", {"destroy": [id]}, "d"]));
            calls.push(reload_call());
            calls.push(invalidate_caches_call());
            let responses = self.call(Value::Array(calls)).await?;
            check_reload(responses.iter().rev().nth(1))?;
            return Ok(());
        }

        let directory = sso_directory(config);
        let (directory_call, directory_ref) = match &owned_id {
            Some(id) => (
                json!(["x:Directory/set", {"update": {id: directory}}, "d"]),
                Value::String(id.clone()),
            ),
            None => {
                let mut create = directory;
                create["@type"] = json!("Oidc");
                (
                    json!(["x:Directory/set", {"create": {"sso": create}}, "d"]),
                    json!("#sso"),
                )
            }
        };
        let responses = self
            .call(json!([
                directory_call,
                ["x:Authentication/set", {"update": {"singleton": {"directoryId": directory_ref}}}, "a"],
                reload_call(),
                // Sign-ins the cell validated before (passwords, tokens)
                // are cached: drop them so the change applies at once.
                invalidate_caches_call(),
            ]))
            .await?;
        if responses.len() != 4 {
            return Err(CellAdminError::Protocol("incomplete SSO response".into()));
        }
        let arguments = method_arguments(&responses[0])?;
        let directory_id = match &owned_id {
            Some(id) => {
                if arguments.get("updated").and_then(|u| u.get(id)).is_none() {
                    return Err(set_error(arguments, "notUpdated", id));
                }
                id.clone()
            }
            None => created_id(&responses[0], "sso")?,
        };
        let arguments = method_arguments(&responses[1])?;
        if arguments
            .get("updated")
            .and_then(|u| u.get("singleton"))
            .is_none()
        {
            return Err(set_error(arguments, "notUpdated", "singleton"));
        }
        let Err(failure) = check_reload(responses.get(2)) else {
            return Ok(());
        };

        // Give the cell back what it had: a cell whose default directory
        // cannot load refuses every user sign-in.
        let restore_directory = match &owned {
            Some(previous) => {
                let mut patch = serde_json::Map::new();
                for field in [
                    "issuerUrl",
                    "claimUsername",
                    "claimName",
                    "acceptedAudiences",
                    "unscopedTokens",
                ] {
                    if let Some(value) = previous.get(field) {
                        patch.insert(field.to_owned(), value.clone());
                    }
                }
                json!(["x:Directory/set", {"update": {&directory_id: patch}}, "d"])
            }
            None => json!(["x:Directory/set", {"destroy": [&directory_id]}, "d"]),
        };
        let rollback = self
            .call(json!([
                ["x:Authentication/set", {"update": {"singleton": {"directoryId": default_directory}}}, "a"],
                restore_directory,
                reload_call(),
            ]))
            .await;
        if let Err(error) = rollback {
            return Err(CellAdminError::Protocol(format!(
                "{failure}; restoring the previous sign-in configuration failed too: {error}"
            )));
        }
        Err(failure)
    }

    /// Every user account of the cell.
    pub async fn list_accounts(&self) -> Result<Vec<CellAccount>, CellAdminError> {
        const PAGE: usize = 500;
        let mut ids: Vec<String> = Vec::new();
        loop {
            let responses = self
                .call(json!([[
                    "x:Account/query",
                    {"position": ids.len(), "limit": PAGE},
                    "q"
                ]]))
                .await?;
            let page: Vec<String> = method_arguments(&responses[0])?
                .get("ids")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            let done = page.len() < PAGE;
            ids.extend(page);
            if done || ids.len() >= 100_000 {
                break;
            }
        }
        let mut accounts = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(250) {
            let responses = self
                .call(json!([[
                    "x:Account/get",
                    {"ids": chunk, "properties": ["@type", "name", "domainId", "permissions"]},
                    "g"
                ]]))
                .await?;
            let arguments = method_arguments(&responses[0])?;
            for item in arguments
                .get("list")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if item
                    .get("@type")
                    .and_then(Value::as_str)
                    .is_some_and(|kind| kind != "User")
                {
                    continue;
                }
                let (Some(id), Some(name)) = (
                    item.get("id").and_then(Value::as_str),
                    item.get("name").and_then(Value::as_str),
                ) else {
                    continue;
                };
                let permissions = item.get("permissions");
                let disabled = permissions
                    .and_then(|p| p.get("disabledPermissions"))
                    .and_then(|d| d.get("authenticate"))
                    .and_then(Value::as_bool)
                    == Some(true);
                accounts.push(CellAccount {
                    cell_object_id: id.to_owned(),
                    name: name.to_owned(),
                    domain_object_id: item
                        .get("domainId")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    disabled,
                });
            }
        }
        Ok(accounts)
    }

    /// Make the cell issue short-lived management tokens. With `rotate_key`
    /// the token encryption key is replaced too, which voids every token
    /// issued before. Returns whether anything changed: the cell reads these
    /// settings at start, so a change needs a restart to apply.
    pub async fn configure_oauth(&self, rotate_key: bool) -> Result<bool, CellAdminError> {
        let lifetime_ms = TOKEN_LIFETIME.as_millis() as u64;
        let current = self
            .call_with(
                Auth::Basic,
                json!([["x:OidcProvider/get", {"ids": null, "properties": ["accessTokenExpiry"]}, "g"]]),
            )
            .await?;
        let configured = method_arguments(&current[0])?
            .get("list")
            .and_then(Value::as_array)
            .and_then(|list| list.first())
            .and_then(|provider| provider.get("accessTokenExpiry"))
            .and_then(Value::as_u64)
            == Some(lifetime_ms);
        if configured && !rotate_key {
            return Ok(false);
        }
        let mut patch = json!({"accessTokenExpiry": lifetime_ms});
        if rotate_key || !configured {
            let key = crate::crypto::random_secret()
                .map_err(|_| CellAdminError::Protocol("no randomness for the token key".into()))?;
            patch["encryptionKey"] = json!({"@type": "Value", "secret": key});
        }
        let responses = self
            .call_with(
                Auth::Basic,
                json!([["x:OidcProvider/set", {"update": {"singleton": patch}}, "s"]]),
            )
            .await?;
        let arguments = method_arguments(&responses[0])?;
        if arguments
            .get("updated")
            .and_then(|updated| updated.get("singleton"))
            .is_none()
        {
            return Err(set_error(arguments, "notUpdated", "singleton"));
        }
        Ok(true)
    }

    /// Mint an access token: register a public client (stateless on the
    /// cell), sign in with PKCE and exchange the code.
    async fn mint_token(&self) -> Result<String, CellAdminError> {
        let registration: Value = self
            .post_json(
                "/auth/register",
                &json!({
                    "redirect_uris": [OAUTH_REDIRECT],
                    "token_endpoint_auth_method": "none",
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "scope": OAUTH_SCOPE,
                    "client_name": "StarMail control plane",
                }),
            )
            .await?;
        let client_id = registration
            .get("client_id")
            .and_then(Value::as_str)
            .ok_or_else(|| CellAdminError::Protocol("client registration failed".into()))?
            .to_owned();

        let verifier = random_token()?;
        let state = random_token()?;
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", OAUTH_REDIRECT)
            .append_pair("scope", OAUTH_SCOPE)
            .append_pair("state", &state)
            .append_pair("code_challenge", &pkce_challenge(&verifier))
            .append_pair("code_challenge_method", "S256")
            .finish();
        let login: Value = self
            .post_json(
                "/api/auth",
                &json!({
                    "type": "authCode",
                    "accountName": self.username,
                    "accountSecret": self.secret,
                    "query": query,
                    "consent": true,
                }),
            )
            .await?;
        let code = authorization_code(&login, &state)?;

        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", &code)
            .append_pair("redirect_uri", OAUTH_REDIRECT)
            .append_pair("client_id", &client_id)
            .append_pair("code_verifier", &verifier)
            .finish();
        let response = self
            .client
            .post(format!("{}/auth/token", self.base_url))
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(form)
            .send()
            .await
            .map_err(CellAdminError::Http)?;
        let token: Value = read_json(response).await?;
        token
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|_| {
                token
                    .get("token_type")
                    .and_then(Value::as_str)
                    .is_some_and(|kind| kind.eq_ignore_ascii_case("bearer"))
            })
            .map(str::to_owned)
            .ok_or(CellAdminError::Unauthorized)
    }

    async fn post_json(&self, path: &str, body: &Value) -> Result<Value, CellAdminError> {
        let response = self
            .client
            .post(format!("{}{path}", self.base_url))
            .json(body)
            .send()
            .await
            .map_err(CellAdminError::Http)?;
        read_json(response).await
    }

    async fn bearer(&self, renew: bool) -> Result<String, CellAdminError> {
        let credential = self.credential_fingerprint();
        let mut slot = self.token.0.lock().await;
        if let Some(cached) = slot.as_ref()
            && !renew
            && cached.credential == credential
            && cached.minted_at.elapsed() < TOKEN_REUSE
        {
            return Ok(cached.value.clone());
        }
        *slot = None;
        let value = self.mint_token().await?;
        tracing::debug!(endpoint = %self.base_url, "minted a cell management token");
        *slot = Some(CachedToken {
            value: value.clone(),
            minted_at: Instant::now(),
            credential,
        });
        Ok(value)
    }

    async fn ensure_domain(&self, name: &str) -> Result<String, CellAdminError> {
        let responses = self
            .call(json!([["x:Domain/query", {"filter": {"name": name}}, "q"]]))
            .await?;
        if let Some(id) = first_query_id(&responses[0])? {
            return Ok(id);
        }
        let responses = self
            .call(json!([[
                "x:Domain/set",
                {"create": {"d": {"name": name, "description": "Managed by StarMail"}}},
                "c"
            ]]))
            .await?;
        created_id(&responses[0], "d")
    }

    async fn ensure_account(
        &self,
        domain_object_id: &str,
        local_part: &str,
        display_name: Option<&str>,
        password: &str,
        quota_bytes: i64,
    ) -> Result<String, CellAdminError> {
        let responses = self
            .call(json!([[
                "x:Account/query",
                {"filter": {"name": local_part, "domainId": domain_object_id}},
                "q"
            ]]))
            .await?;
        if let Some(id) = first_query_id(&responses[0])? {
            // A previous attempt created the account but its result was lost:
            // converge the credential and quota to the requested state. Also
            // signing in: the account may be one the cell created for an SSO
            // user, which reconciliation disabled.
            let mut patch = json!({
                "credentials": {"0": {"@type": "Password", "secret": password}},
                "quotas": {"maxDiskQuota": quota_bytes},
                "permissions": {"@type": "Inherit"}
            });
            match self.update("x:Account/set", &id, patch.clone()).await {
                // With SSO the cell keeps no passwords.
                Err(error) if error.is_external_directory_refusal() => {
                    patch
                        .as_object_mut()
                        .map(|patch| patch.remove("credentials"));
                    self.update("x:Account/set", &id, patch).await?;
                }
                result => result?,
            }
            return Ok(id);
        }
        let mut account = json!({
            "@type": "User",
            "name": local_part,
            "domainId": domain_object_id,
            "credentials": {"0": {"@type": "Password", "secret": password}},
            "quotas": {"maxDiskQuota": quota_bytes}
        });
        if let Some(display_name) = display_name {
            account["description"] = Value::String(display_name.to_owned());
        }
        let responses = self
            .call(json!([["x:Account/set", {"create": {"a": account.clone()}}, "c"]]))
            .await?;
        match created_id(&responses[0], "a") {
            // With SSO the cell keeps no passwords: users sign in through
            // the provider.
            Err(error) if error.is_external_directory_refusal() => {
                account
                    .as_object_mut()
                    .map(|account| account.remove("credentials"));
                let responses = self
                    .call(json!([["x:Account/set", {"create": {"a": account}}, "c"]]))
                    .await?;
                created_id(&responses[0], "a")
            }
            result => result,
        }
    }

    async fn update(&self, method: &str, id: &str, patch: Value) -> Result<(), CellAdminError> {
        let responses = self
            .call(json!([[method, {"update": {id: patch}}, "u"]]))
            .await?;
        let arguments = method_arguments(&responses[0])?;
        if arguments
            .get("updated")
            .and_then(|updated| updated.as_object())
            .is_some_and(|updated| updated.contains_key(id))
        {
            Ok(())
        } else {
            Err(set_error(arguments, "notUpdated", id))
        }
    }

    async fn destroy(&self, method: &str, id: &str) -> Result<(), CellAdminError> {
        let responses = self.call(json!([[method, {"destroy": [id]}, "d"]])).await?;
        let arguments = method_arguments(&responses[0])?;
        let destroyed = arguments
            .get("destroyed")
            .and_then(Value::as_array)
            .is_some_and(|ids| ids.iter().any(|value| value == id));
        if destroyed {
            return Ok(());
        }
        let error = arguments
            .get("notDestroyed")
            .and_then(|value| value.get(id))
            .and_then(|value| value.get("type"))
            .and_then(Value::as_str);
        // Already gone: destroying is idempotent.
        if error == Some("notFound") {
            return Ok(());
        }
        Err(set_error(arguments, "notDestroyed", id))
    }

    async fn account_usage(
        &self,
        cell_object_ids: &[String],
    ) -> Result<Vec<AccountUsage>, CellAdminError> {
        let mut usage = Vec::with_capacity(cell_object_ids.len());
        for chunk in cell_object_ids.chunks(250) {
            let responses = self
                .call(json!([[
                    "x:Account/get",
                    {"ids": chunk, "properties": ["usedDiskQuota"]},
                    "g"
                ]]))
                .await?;
            let arguments = method_arguments(&responses[0])?;
            for item in arguments
                .get("list")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Some(id) = item.get("id").and_then(Value::as_str) else {
                    continue;
                };
                usage.push(AccountUsage {
                    cell_object_id: id.to_owned(),
                    used_bytes: item
                        .get("usedDiskQuota")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        .max(0),
                });
            }
        }
        Ok(usage)
    }

    /// A management call with the short-lived token, minting a fresh one
    /// once if the cell no longer accepts it.
    async fn call(&self, method_calls: Value) -> Result<Vec<Value>, CellAdminError> {
        let token = self.bearer(false).await?;
        match self
            .call_with(Auth::Bearer(&token), method_calls.clone())
            .await
        {
            Err(CellAdminError::Unauthorized) => {
                let token = self.bearer(true).await?;
                self.call_with(Auth::Bearer(&token), method_calls).await
            }
            result => result,
        }
    }

    async fn call_with(
        &self,
        auth: Auth<'_>,
        method_calls: Value,
    ) -> Result<Vec<Value>, CellAdminError> {
        let request = self
            .client
            .post(&self.jmap_url)
            .json(&json!({"using": USING, "methodCalls": method_calls}));
        let request = match auth {
            Auth::Basic => request.basic_auth(&self.username, Some(&self.secret)),
            Auth::Bearer(token) => request.bearer_auth(token),
        };
        let response = request.send().await.map_err(CellAdminError::Http)?;
        let body = read_json(response).await?;
        let responses = body
            .get("methodResponses")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| CellAdminError::Protocol("missing methodResponses".to_owned()))?;
        if responses.is_empty() {
            return Err(CellAdminError::Protocol("empty methodResponses".to_owned()));
        }
        Ok(responses)
    }
}

enum Auth<'a> {
    /// The long-lived secret: only to configure the token settings.
    Basic,
    Bearer(&'a str),
}

async fn read_json(response: reqwest::Response) -> Result<Value, CellAdminError> {
    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(CellAdminError::Unauthorized);
    }
    if !status.is_success() {
        return Err(CellAdminError::Status(status.as_u16()));
    }
    let bytes = response.bytes().await.map_err(CellAdminError::Http)?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(CellAdminError::Protocol("response too large".to_owned()));
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| CellAdminError::Protocol("response is not JSON".to_owned()))
}

/// The authorization code from the cell's sign-in answer, after checking
/// that it is for this request (`state`).
fn authorization_code(login: &Value, state: &str) -> Result<String, CellAdminError> {
    match login.get("type").and_then(Value::as_str) {
        Some("authenticated") => {}
        Some("invalid" | "denied" | "mfaRequired" | "failure") => {
            return Err(CellAdminError::Unauthorized);
        }
        other => {
            return Err(CellAdminError::Protocol(format!(
                "unexpected sign-in answer: {}",
                other.unwrap_or("none")
            )));
        }
    }
    let location = login
        .get("location")
        .and_then(Value::as_str)
        .and_then(|location| url::Url::parse(location).ok())
        .ok_or_else(|| CellAdminError::Protocol("sign-in answer has no location".into()))?;
    let mut code = None;
    let mut returned_state = None;
    for (name, value) in location.query_pairs() {
        match name.as_ref() {
            "code" => code = Some(value.into_owned()),
            "state" => returned_state = Some(value.into_owned()),
            _ => {}
        }
    }
    if returned_state.as_deref() != Some(state) {
        return Err(CellAdminError::Protocol("sign-in state mismatch".into()));
    }
    code.ok_or_else(|| CellAdminError::Protocol("sign-in answer has no code".into()))
}

fn random_token() -> Result<String, CellAdminError> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|_| CellAdminError::Protocol("no randomness available".into()))?;
    Ok(base64_url(&bytes))
}

/// RFC 7636 S256: base64url(SHA-256(verifier)) without padding.
fn pkce_challenge(verifier: &str) -> String {
    base64_url(&Sha256::digest(verifier.as_bytes()))
}

fn method_arguments(response: &Value) -> Result<&Value, CellAdminError> {
    let name = response.get(0).and_then(Value::as_str).unwrap_or_default();
    let arguments = response
        .get(1)
        .ok_or_else(|| CellAdminError::Protocol("malformed method response".to_owned()))?;
    if name == "error" {
        let kind = arguments
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        return Err(CellAdminError::Rejected(kind.to_owned()));
    }
    Ok(arguments)
}

fn first_query_id(response: &Value) -> Result<Option<String>, CellAdminError> {
    let arguments = method_arguments(response)?;
    Ok(arguments
        .get("ids")
        .and_then(Value::as_array)
        .and_then(|ids| ids.first())
        .and_then(Value::as_str)
        .map(str::to_owned))
}

fn created_id(response: &Value, creation_id: &str) -> Result<String, CellAdminError> {
    let arguments = method_arguments(response)?;
    arguments
        .get("created")
        .and_then(|created| created.get(creation_id))
        .and_then(|object| object.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| set_error(arguments, "notCreated", creation_id))
}

/// The OIDC directory for `config` (without `@type`, for updates).
///
/// No name claim: display names are the control plane's, and the cell
/// would overwrite them from the token on each sign-in.
fn sso_directory(config: &SsoConfig) -> Value {
    let audiences: serde_json::Map<String, Value> = config
        .accepted_audiences()
        .into_iter()
        .map(|audience| (audience.to_owned(), Value::Bool(true)))
        .collect();
    json!({
        "description": SSO_DIRECTORY,
        "issuerUrl": config.issuer_url.as_deref().unwrap_or_default(),
        "claimUsername": config.username_claim,
        "claimName": null,
        "acceptedAudiences": audiences,
        "opaqueTokenValidation": "none",
        "unscopedTokens": if config.require_scopes { "reject" } else { "interoperable" },
    })
}

/// The DKIM TXT records of `domain` in a BIND zone as the cell writes it:
/// one record per line, or a parenthesised group of quoted strings over
/// several lines, which are concatenated.
fn dkim_records_from_zone(zone: &str, domain: &str) -> Vec<DkimRecord> {
    let suffix = format!("._domainkey.{domain}");
    let mut records = Vec::new();
    let mut lines = zone.lines();
    while let Some(line) = lines.next() {
        let mut fields = line.split_whitespace();
        let (Some(name), Some("IN"), Some("TXT")) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let Some(selector) = name.strip_suffix(&suffix) else {
            continue;
        };
        if selector.is_empty() || selector.contains('.') {
            continue;
        }
        let rest = line
            .splitn(4, char::is_whitespace)
            .nth(3)
            .unwrap_or_default();
        let mut text = rest.to_owned();
        if rest.trim_start().starts_with('(') {
            for next in lines.by_ref() {
                text.push('\n');
                text.push_str(next);
                if next.trim_end().ends_with(')') {
                    break;
                }
            }
        }
        let value = quoted_strings(&text);
        if value.starts_with("v=DKIM1") {
            records.push(DkimRecord { name, value });
        }
    }
    records
}

/// The concatenated contents of the double-quoted strings in `text`.
fn quoted_strings(text: &str) -> String {
    let mut value = String::new();
    let mut inside = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match (inside, c) {
            (false, '"') => inside = true,
            (true, '"') => inside = false,
            (true, '\\') => {
                if let Some(escaped) = chars.next() {
                    value.push(escaped);
                }
            }
            (true, c) => value.push(c),
            _ => {}
        }
    }
    value
}

fn invalidate_caches_call() -> Value {
    json!(["x:Action/set", {"create": {"caches": {"@type": "InvalidateCaches"}}}, "caches"])
}

/// The CORS headers the cell sends for the webmail.
const CORS_HEADERS: [&str; 4] = [
    "Access-Control-Allow-Origin",
    "Access-Control-Allow-Headers",
    "Access-Control-Allow-Methods",
    "Vary",
];

/// `existing` with the CORS headers for `origin` (removed for `None`).
fn web_origin_headers(
    existing: &serde_json::Map<String, Value>,
    origin: Option<&str>,
) -> serde_json::Map<String, Value> {
    let mut headers: serde_json::Map<String, Value> = existing
        .iter()
        .filter(|(name, _)| {
            !CORS_HEADERS
                .iter()
                .any(|ours| ours.eq_ignore_ascii_case(name))
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    if let Some(origin) = origin {
        let values = [
            origin,
            "Authorization, Content-Type, Accept, X-Requested-With, Cache-Control",
            "POST, GET, PATCH, PUT, DELETE, HEAD, OPTIONS",
            "Origin",
        ];
        for (name, value) in CORS_HEADERS.iter().zip(values) {
            headers.insert((*name).to_owned(), json!(value));
        }
    }
    headers
}

/// A task the cell completed is removed (so absent from `x:Task/get`);
/// one that failed keeps its reason.
fn store_backup_state_of(arguments: &Value) -> StoreBackupState {
    let Some(task) = arguments
        .get("list")
        .and_then(Value::as_array)
        .and_then(|list| list.first())
    else {
        return StoreBackupState::Done;
    };
    let status = task.get("status").cloned().unwrap_or(Value::Null);
    match status.get("@type").and_then(Value::as_str) {
        Some("Failed" | "Retry" | "Stalled") => StoreBackupState::Failed(
            status
                .get("failureReason")
                .and_then(Value::as_str)
                .unwrap_or("the cell reported a failed backup")
                .chars()
                .take(500)
                .collect(),
        ),
        _ => StoreBackupState::Running,
    }
}

fn reload_call() -> Value {
    json!(["x:Action/set", {"create": {"reload": {"@type": "ReloadSettings"}}}, "reload"])
}

/// A reload succeeded and loaded the directory: a directory that fails to
/// load is only a warning to the cell.
fn check_reload(response: Option<&Value>) -> Result<(), CellAdminError> {
    let response =
        response.ok_or_else(|| CellAdminError::Protocol("missing reload response".into()))?;
    let arguments = method_arguments(response)?;
    let Some(created) = arguments.get("created").and_then(|c| c.get("reload")) else {
        return Err(set_error(arguments, "notCreated", "reload"));
    };
    let failure = created
        .get("warnings")
        .and_then(Value::as_object)
        .and_then(|warnings| warnings.keys().find(|w| w.starts_with(DIRECTORY_WARNING)));
    match failure {
        Some(warning) => Err(CellAdminError::Rejected(format!(
            "the cell could not load the SSO provider ({})",
            warning.trim_start_matches(DIRECTORY_WARNING).trim()
        ))),
        None => Ok(()),
    }
}

/// A constant settings expression.
fn expression(value: &str) -> Value {
    json!({"match": {}, "else": value})
}

fn set_error(arguments: &Value, field: &str, id: &str) -> CellAdminError {
    let detail = arguments
        .get(field)
        .and_then(|value| value.get(id))
        .map(|error| {
            let kind = error
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let mut detail = match error.get("description").and_then(Value::as_str) {
                Some(description) => format!("{kind}: {description}"),
                None => kind.to_owned(),
            };
            // Which properties failed, never their values (a value may be
            // secret material).
            let failed: Vec<String> = error
                .get("validationErrors")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .chain(
                    error
                        .get("properties")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten(),
                )
                .filter_map(|entry| {
                    entry.as_str().map(str::to_owned).or_else(|| {
                        let property = entry.get("property").and_then(Value::as_str)?;
                        let kind = entry
                            .get("type")
                            .and_then(Value::as_str)
                            .unwrap_or("invalid");
                        Some(format!("{property} ({kind})"))
                    })
                })
                .collect();
            if !failed.is_empty() {
                detail.push_str(&format!(" [{}]", failed.join(", ")));
            }
            detail
        })
        .unwrap_or_else(|| "no result for object".to_owned());
    CellAdminError::Rejected(detail)
}

fn mock_id(kind: &str, name: &str) -> String {
    format!(
        "mock-{kind}-{}",
        Uuid::new_v5(&Uuid::NAMESPACE_OID, name.as_bytes()).simple()
    )
}

impl CellAdminError {
    /// The cell refused a password because its accounts sign in through an
    /// external directory (tenant SSO).
    pub fn is_external_directory_refusal(&self) -> bool {
        matches!(self, Self::Rejected(detail) if detail.contains("in an external directory"))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CellAdminError {
    #[error("the cell management endpoint is invalid")]
    InvalidEndpoint,
    #[error("cell management request failed: {0}")]
    Http(reqwest::Error),
    #[error("cell management credentials were rejected")]
    Unauthorized,
    #[error("cell management endpoint returned HTTP {0}")]
    Status(u16),
    #[error("cell management protocol error: {0}")]
    Protocol(String),
    #[error("cell rejected the operation: {0}")]
    Rejected(String),
}

#[cfg(test)]
mod tests {

    #[test]
    fn dkim_records_are_read_from_the_zone() {
        let zone = "v1-ed25519-20261228._domainkey.example.com. IN TXT \"v=DKIM1; k=ed25519; h=sha256; p=l7+3=\"\n\
v1-rsa-20261228._domainkey.example.com. IN TXT (\n    \"v=DKIM1; k=rsa; h=sha256; p=MIIB\"\n    \"QAB\"\n)\n\
example.com. IN TXT \"v=spf1 mx -all\"\n\
x._domainkey.other.example. IN TXT \"v=DKIM1; p=zz\"\n\
a.b._domainkey.example.com. IN TXT \"v=DKIM1; p=nested\"\n\
example.com. IN MX 10 mx.example.\n";
        assert_eq!(
            dkim_records_from_zone(zone, "example.com"),
            vec![
                DkimRecord {
                    name: "v1-ed25519-20261228._domainkey.example.com".into(),
                    value: "v=DKIM1; k=ed25519; h=sha256; p=l7+3=".into(),
                },
                DkimRecord {
                    name: "v1-rsa-20261228._domainkey.example.com".into(),
                    value: "v=DKIM1; k=rsa; h=sha256; p=MIIBQAB".into(),
                },
            ]
        );
        assert!(dkim_records_from_zone("", "example.com").is_empty());
    }

    #[test]
    fn store_backup_states() {
        assert_eq!(
            store_backup_state_of(&json!({"list": [], "notFound": ["t1"]})),
            StoreBackupState::Done
        );
        assert_eq!(
            store_backup_state_of(&json!({"list": [{"id": "t1", "status": {"@type": "Pending"}}]})),
            StoreBackupState::Running
        );
        assert_eq!(
            store_backup_state_of(&json!({"list": [{"status": {
                "@type": "Retry", "failureReason": "No space left on device"
            }}]})),
            StoreBackupState::Failed("No space left on device".to_owned())
        );
        assert!(matches!(
            store_backup_state_of(&json!({"list": [{"status": {"@type": "Failed"}}]})),
            StoreBackupState::Failed(_)
        ));
    }

    use super::*;

    #[test]
    fn web_origin_headers_name_one_origin_and_keep_the_rest() {
        let existing = json!({"X-Frame-Options": "DENY", "access-control-allow-origin": "*"});
        let existing = existing.as_object().unwrap();
        let set = web_origin_headers(existing, Some("https://mail.example.com"));
        assert_eq!(
            set["Access-Control-Allow-Origin"],
            "https://mail.example.com"
        );
        assert_eq!(set["Vary"], "Origin");
        assert_eq!(set["X-Frame-Options"], "DENY");
        assert!(!set.contains_key("access-control-allow-origin"));
        let cleared = web_origin_headers(&set, None);
        assert_eq!(cleared.len(), 1);
        assert_eq!(cleared["X-Frame-Options"], "DENY");
    }

    #[test]
    fn sso_directory_follows_the_configuration() {
        let config = SsoConfig {
            enabled: true,
            issuer_url: Some("https://idp.example.com".into()),
            client_id: Some("mail".into()),
            audiences: vec!["api://mail".into(), "mail".into()],
            username_claim: "upn".into(),
            require_scopes: false,
        };
        let directory = sso_directory(&config);
        assert_eq!(directory["description"], SSO_DIRECTORY);
        assert_eq!(directory["issuerUrl"], "https://idp.example.com");
        assert_eq!(directory["claimUsername"], "upn");
        assert_eq!(directory["claimName"], Value::Null);
        assert_eq!(
            directory["acceptedAudiences"],
            json!({"mail": true, "api://mail": true})
        );
        assert_eq!(directory["unscopedTokens"], "interoperable");
        assert!(directory.get("@type").is_none());
        let strict = SsoConfig {
            require_scopes: true,
            ..config
        };
        assert_eq!(sso_directory(&strict)["unscopedTokens"], "reject");
    }

    #[test]
    fn a_directory_that_fails_to_load_fails_the_reload() {
        let ok = json!(["x:Action/set", {"created": {"reload": {"id": "r", "warnings": {
            "DnsResolver: cannot validate DNSSEC": true
        }}}}, "reload"]);
        assert!(check_reload(Some(&ok)).is_ok());
        let failed = json!(["x:Action/set", {"created": {"reload": {"id": "r", "warnings": {
            "Directory: Network error: Metadata fetch failed": true
        }}}}, "reload"]);
        match check_reload(Some(&failed)) {
            Err(CellAdminError::Rejected(message)) => {
                assert!(
                    message.contains("Network error: Metadata fetch failed"),
                    "{message}"
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        let refused =
            json!(["x:Action/set", {"notCreated": {"reload": {"type": "forbidden"}}}, "reload"]);
        assert!(check_reload(Some(&refused)).is_err());
        assert!(check_reload(None).is_err());
    }

    #[test]
    fn base64url_matches_rfc4648_without_padding() {
        let vectors: [(&[u8], &str); 8] = [
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff], "-_8"),
        ];
        for (input, expected) in vectors {
            assert_eq!(base64_url(input), expected);
        }
        // Expected value computed with Python's hashlib and base64.
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mJ92K9ZvHA4KbJm-QWiRw9-hHCBDbw"),
            "_2TB58ipx_rso6EBLztUhq4KUKALpIGbnHS7Xy34HMo"
        );
        let token = random_token().unwrap();
        assert_eq!(token.len(), 43);
        assert_ne!(token, random_token().unwrap());
    }

    #[test]
    fn sign_in_answers_are_checked() {
        let ok = json!({
            "type": "authenticated",
            "location": "http://127.0.0.1/starmail/control-plane?code=abc123&state=s1&iss=x"
        });
        assert_eq!(authorization_code(&ok, "s1").unwrap(), "abc123");
        assert!(matches!(
            authorization_code(&ok, "other"),
            Err(CellAdminError::Protocol(_))
        ));
        let refused = json!({"type": "invalid", "error": "invalid_grant", "reason": "x"});
        assert!(matches!(
            authorization_code(&refused, "s1"),
            Err(CellAdminError::Unauthorized)
        ));
        let consent = json!({"type": "consentRequired", "token": "t"});
        assert!(matches!(
            authorization_code(&consent, "s1"),
            Err(CellAdminError::Protocol(_))
        ));
        let no_code = json!({"type": "authenticated", "location": "http://127.0.0.1/?state=s1"});
        assert!(authorization_code(&no_code, "s1").is_err());
    }

    #[test]
    fn parses_created_ids_and_set_errors() {
        let ok = json!(["x:Domain/set", {"created": {"d": {"id": "b"}}}, "c"]);
        assert_eq!(created_id(&ok, "d").unwrap(), "b");

        let rejected = json!([
            "x:Domain/set",
            {"notCreated": {"d": {"type": "invalidProperties", "description": "bad name"}}},
            "c"
        ]);
        let error = created_id(&rejected, "d").unwrap_err().to_string();
        assert!(error.contains("invalidProperties: bad name"));

        let method_error = json!(["error", {"type": "forbidden"}, "c"]);
        assert!(matches!(
            first_query_id(&method_error),
            Err(CellAdminError::Rejected(kind)) if kind == "forbidden"
        ));
    }

    #[test]
    fn query_without_results_returns_none() {
        let empty = json!(["x:Account/query", {"ids": []}, "q"]);
        assert_eq!(first_query_id(&empty).unwrap(), None);
    }

    #[test]
    fn mock_ids_are_deterministic() {
        assert_eq!(
            mock_id("domain", "a.example"),
            mock_id("domain", "a.example")
        );
        assert_ne!(
            mock_id("domain", "a.example"),
            mock_id("domain", "b.example")
        );
    }
}
