use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

pub const TENANT_COLUMNS: &str =
    "id, slug, display_name, status, plan, branding, version, created_at, updated_at";
pub const ROLE_BINDING_COLUMNS: &str =
    "id, actor_id, tenant_id, role, kind, expires_at, reason, created_by, created_at";
pub const DOMAIN_COLUMNS: &str = "id, tenant_id, name, status, verification_token, verified_at, \
     last_checked_at, version, created_at, updated_at";
pub const MAILBOX_COLUMNS: &str = "id, tenant_id, domain_id, local_part, address, display_name, \
     status, quota_bytes, used_bytes, usage_observed_at, version, created_at, updated_at";
pub const QUOTA_COLUMNS: &str = "tenant_id, max_domains, max_mailboxes, max_storage_bytes, \
     default_mailbox_quota_bytes, soft_limit_percent, version, updated_at";

#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct Tenant {
    pub id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub status: String,
    pub plan: String,
    pub branding: serde_json::Value,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateTenantRequest {
    pub slug: String,
    pub display_name: String,
    #[serde(default = "default_plan")]
    pub plan: String,
    /// Place the cell on this host (platform administrators); omitted, the
    /// placement chooses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cell_host: Option<String>,
    /// Place the cell on a host of this zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
}

fn default_plan() -> String {
    "standard".to_owned()
}

#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct Domain {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub status: String,
    pub verification_token: String,
    pub verified_at: Option<DateTime<Utc>>,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateDomainRequest {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct Mailbox {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub domain_id: Uuid,
    pub local_part: String,
    pub address: String,
    pub display_name: Option<String>,
    pub status: String,
    pub quota_bytes: i64,
    pub used_bytes: Option<i64>,
    pub usage_observed_at: Option<DateTime<Utc>>,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateMailboxRequest {
    pub domain_id: Uuid,
    pub local_part: String,
    #[serde(default)]
    pub display_name: Option<String>,
    pub password: String,
    #[serde(default)]
    pub quota_bytes: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RotateMailboxCredentialsRequest {
    pub password: String,
}

#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct TenantQuota {
    pub tenant_id: Uuid,
    pub max_domains: i32,
    pub max_mailboxes: i32,
    pub max_storage_bytes: i64,
    pub default_mailbox_quota_bytes: i64,
    pub soft_limit_percent: i32,
    pub version: i64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateQuotaRequest {
    pub max_domains: i32,
    pub max_mailboxes: i32,
    pub max_storage_bytes: i64,
    pub default_mailbox_quota_bytes: i64,
    #[serde(default = "default_soft_limit")]
    pub soft_limit_percent: i32,
}

const fn default_soft_limit() -> i32 {
    80
}

/// Plan defaults applied when a tenant is created.
pub fn plan_quota(plan: &str) -> (i32, i32, i64, i64) {
    const GIB: i64 = 1024 * 1024 * 1024;
    match plan {
        "enterprise" => (100, 5000, 20 * 1024 * GIB, 25 * GIB),
        "business" => (10, 250, 1024 * GIB, 5 * GIB),
        _ => (3, 25, 50 * GIB, 2 * GIB),
    }
}

#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct Job {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub kind: String,
    pub status: String,
    pub resource_id: Option<Uuid>,
    pub attempts: i32,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub id: Uuid,
    pub tenant_id: Option<Uuid>,
    pub actor_id: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct RoleBinding {
    pub id: Uuid,
    pub actor_id: String,
    pub tenant_id: Option<Uuid>,
    pub role: String,
    /// `standard`, or `break_glass` for time-bound support access.
    pub kind: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub reason: Option<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateRoleBindingRequest {
    pub actor_id: String,
    pub tenant_id: Option<Uuid>,
    pub role: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenBreakGlassRequest {
    pub role: String,
    pub duration_minutes: i64,
    pub reason: String,
}

/// Tenant branding. Every field is optional; an empty object clears it.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Branding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_email: Option<String>,
}

#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct Cell {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub provider: String,
    pub status: String,
    pub hostname: String,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub const WEBHOOK_COLUMNS: &str = "id, tenant_id, url, description, event_types, enabled, \
     secret_generation, version, created_by, created_at, updated_at";

#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct WebhookEndpoint {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub url: String,
    pub description: Option<String>,
    pub event_types: Vec<String>,
    pub enabled: bool,
    pub secret_generation: i32,
    pub version: i64,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Body of `POST` (create) and `PUT` (replace) on webhook endpoints.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebhookRequest {
    pub url: String,
    #[serde(default)]
    pub description: Option<String>,
    pub event_types: Vec<String>,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
}

const fn enabled_by_default() -> bool {
    true
}

pub const WEBHOOK_DELIVERY_COLUMNS: &str = "id, endpoint_id, event_id, event_type, status, attempts, \
     next_attempt_at, last_status_code, last_error, delivered_at, created_at";

#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct WebhookDelivery {
    pub id: Uuid,
    pub endpoint_id: Uuid,
    pub event_id: Uuid,
    pub event_type: String,
    pub status: String,
    pub attempts: i32,
    pub next_attempt_at: DateTime<Utc>,
    pub last_status_code: Option<i32>,
    pub last_error: Option<String>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Effective mail policy of a tenant, as applied to its cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MailPolicy {
    /// Largest message accepted over SMTP, in bytes.
    pub max_message_bytes: i64,
    /// Recipients accepted per message.
    pub max_recipients: i64,
    /// Messages each authenticated user may submit per hour.
    pub send_rate_per_hour: i64,
    /// Days before messages in Trash are purged.
    pub trash_retention_days: i64,
}

/// A tenant's overrides of its plan defaults; an absent field means the
/// plan default. Also the body of `PUT /v1/tenants/{id}/mail-policy`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MailPolicyOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_message_bytes: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_recipients: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_rate_per_hour: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trash_retention_days: Option<i64>,
}

impl MailPolicy {
    pub fn with(self, overrides: &MailPolicyOverrides) -> Self {
        Self {
            max_message_bytes: overrides
                .max_message_bytes
                .unwrap_or(self.max_message_bytes),
            max_recipients: overrides.max_recipients.unwrap_or(self.max_recipients),
            send_rate_per_hour: overrides
                .send_rate_per_hour
                .unwrap_or(self.send_rate_per_hour),
            trash_retention_days: overrides
                .trash_retention_days
                .unwrap_or(self.trash_retention_days),
        }
    }
}

/// Lowest values a policy may set.
pub const MAIL_POLICY_MINIMUM: MailPolicy = MailPolicy {
    max_message_bytes: 1024 * 1024,
    max_recipients: 1,
    send_rate_per_hour: 1,
    trash_retention_days: 1,
};

/// Plan defaults and the highest values a tenant may choose on the plan.
pub fn plan_mail_policy(plan: &str) -> (MailPolicy, MailPolicy) {
    const MIB: i64 = 1024 * 1024;
    let policy = |bytes, recipients, rate, days| MailPolicy {
        max_message_bytes: bytes * MIB,
        max_recipients: recipients,
        send_rate_per_hour: rate,
        trash_retention_days: days,
    };
    match plan {
        "enterprise" => (policy(100, 500, 2000, 30), policy(150, 1000, 10_000, 365)),
        "business" => (policy(50, 100, 500, 30), policy(100, 500, 2000, 365)),
        _ => (policy(25, 50, 200, 30), policy(50, 100, 500, 365)),
    }
}

/// A tenant's single sign-on: its OpenID provider, applied to the cell as an
/// OIDC directory. Also the body of `PUT /v1/tenants/{id}/sso`.
///
/// With SSO on, the cell accepts the provider's access tokens (JWT) as
/// bearer credentials, and account passwords stop working for sign-in (app
/// passwords still do).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SsoConfig {
    pub enabled: bool,
    /// Issuer identifier, exactly as the provider's metadata states it.
    #[serde(default)]
    pub issuer_url: Option<String>,
    /// Client that StarMail's mail apps use at the provider; published by
    /// login discovery and accepted as a token audience.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Further accepted token audiences.
    #[serde(default)]
    pub audiences: Vec<String>,
    /// Claim that holds the user's address.
    #[serde(default = "default_username_claim")]
    pub username_claim: String,
    /// Accept only tokens that carry the mail/contacts/calendars/files
    /// scopes; otherwise a token without them gets those four.
    #[serde(default)]
    pub require_scopes: bool,
}

fn default_username_claim() -> String {
    "email".to_owned()
}

impl Default for SsoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer_url: None,
            client_id: None,
            audiences: Vec::new(),
            username_claim: default_username_claim(),
            require_scopes: false,
        }
    }
}

impl SsoConfig {
    /// Token audiences the cell accepts: the client id, then the others.
    pub fn accepted_audiences(&self) -> Vec<&str> {
        let mut audiences: Vec<&str> = self.client_id.iter().map(String::as_str).collect();
        for audience in &self.audiences {
            if !audiences.contains(&audience.as_str()) {
                audiences.push(audience);
            }
        }
        audiences
    }
}

/// A tenant's backup schedule and retention. Also the body of
/// `PUT /v1/tenants/{id}/backup-policy`; absent fields take the defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupPolicy {
    /// Take scheduled backups.
    #[serde(default)]
    pub enabled: bool,
    /// Hours between scheduled backups.
    #[serde(default = "default_backup_interval")]
    pub interval_hours: i64,
    /// Days a completed backup is kept, then erased (unless a legal hold
    /// is active). Counted from its completion, for every kind of backup.
    #[serde(default = "default_backup_retention")]
    pub retention_days: i64,
}

fn default_backup_interval() -> i64 {
    24
}

fn default_backup_retention() -> i64 {
    30
}

impl Default for BackupPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_hours: default_backup_interval(),
            retention_days: default_backup_retention(),
        }
    }
}

/// Bounds of a backup policy: `(lowest, highest)` interval hours and
/// retention days.
pub const BACKUP_INTERVAL_HOURS: (i64, i64) = (1, 24 * 7);
pub const BACKUP_RETENTION_DAYS: (i64, i64) = (1, 3650);

pub const BACKUP_COLUMNS: &str = "id, tenant_id, trigger, status, requested_by, location, \
     (format = 'stalwart') AS online, size_bytes, plaintext_bytes, sha256, image, error, \
     created_at, started_at, completed_at, expires_at, deleted_at, deleted_by, restored_at";

/// A backup as the API shows it: never its key or file path, only whether
/// it is kept locally or in the S3 bucket.
#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct Backup {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub trigger: String,
    pub status: String,
    pub requested_by: String,
    /// `local` or `s3`, once the file is written.
    pub location: Option<String>,
    /// Taken while the cell served (a Stalwart store backup), once the
    /// file is written; false for a copy made with the cell stopped.
    pub online: Option<bool>,
    pub size_bytes: Option<i64>,
    pub plaintext_bytes: Option<i64>,
    pub sha256: Option<String>,
    pub image: Option<String>,
    pub error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub deleted_by: Option<String>,
    pub restored_at: Option<DateTime<Utc>>,
}

pub const LEGAL_HOLD_COLUMNS: &str = "id, tenant_id, mailbox_id, reason, case_reference, \
     placed_by, placed_by_platform, placed_at, released_by, released_at, release_reason";

#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct LegalHold {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub mailbox_id: Option<Uuid>,
    pub reason: String,
    pub case_reference: Option<String>,
    pub placed_by: String,
    pub placed_by_platform: bool,
    pub placed_at: DateTime<Utc>,
    pub released_by: Option<String>,
    pub released_at: Option<DateTime<Utc>>,
    pub release_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlaceLegalHoldRequest {
    pub reason: String,
    #[serde(default)]
    pub case_reference: Option<String>,
    /// Hold one mailbox instead of the whole tenant.
    #[serde(default)]
    pub mailbox_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseLegalHoldRequest {
    pub reason: String,
}

pub const ALERT_COLUMNS: &str = "id, tenant_id, audience, name, severity, status, summary, \
     description, labels, fingerprint, starts_at, ends_at, resolved_at, notifications, \
     last_received_at";

/// An alert occurrence received from Alertmanager (`api::alerts`).
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct Alert {
    pub id: Uuid,
    pub tenant_id: Option<Uuid>,
    /// `tenant` (shown to the tenant) or `platform`.
    pub audience: String,
    pub name: String,
    pub severity: String,
    /// `firing` or `resolved`.
    pub status: String,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub labels: serde_json::Value,
    pub fingerprint: String,
    pub starts_at: DateTime<Utc>,
    pub ends_at: Option<DateTime<Utc>>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub notifications: i32,
    pub last_received_at: DateTime<Utc>,
}

impl Alert {
    /// What a tenant sees: no labels or fingerprint, which may name
    /// platform internals.
    pub fn tenant_view(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "name": self.name,
            "severity": self.severity,
            "status": self.status,
            "summary": self.summary,
            "description": self.description,
            "startsAt": self.starts_at,
            "resolvedAt": self.resolved_at,
        })
    }
}

pub const MAIL_MIGRATION_COLUMNS: &str = "m.id, m.tenant_id, m.mailbox_id, mb.address AS mailbox_address, \
     m.status, m.source_host, m.source_port, m.source_security, m.source_username, \
     m.exclude_folders, m.folders_total, m.folders_done, m.messages_imported, m.messages_skipped, \
     m.bytes_imported, m.error, m.requested_by, m.version, m.created_at, m.updated_at, \
     m.started_at, m.finished_at";

/// A mail migration from an external IMAP account (`api::migrations`).
/// Its source password and checkpoint are never returned.
#[derive(Debug, Clone, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct MailMigration {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub mailbox_id: Uuid,
    pub mailbox_address: String,
    /// `queued`, `running`, `succeeded`, `failed` or `cancelled`.
    pub status: String,
    pub source_host: String,
    pub source_port: i32,
    /// `tls`, `starttls` or `none` (development only).
    pub source_security: String,
    pub source_username: String,
    pub exclude_folders: serde_json::Value,
    pub folders_total: i32,
    pub folders_done: i32,
    pub messages_imported: i64,
    pub messages_skipped: i64,
    pub bytes_imported: i64,
    pub error: Option<String>,
    pub requested_by: String,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
}
