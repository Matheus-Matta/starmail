//! Asynchronous reconciler.
//!
//! HTTP handlers only record desired state and enqueue jobs; this worker
//! converges the data plane. Guarantees:
//!
//! * Jobs are claimed with `FOR UPDATE SKIP LOCKED` and leased; a heartbeat
//!   extends the lease while a job runs, and expired leases are recovered.
//! * Jobs that mutate a tenant cell run strictly in creation order per tenant
//!   (create mailbox → disable → delete can never be reordered). DNS checks
//!   and usage collection are read-only and run outside that queue.
//! * Every step is idempotent: a retried job converges instead of creating
//!   duplicate domains, accounts or containers.
//! * Completion is conditional on still holding the lease, so a worker that
//!   lost its lease can never overwrite the result of the worker that
//!   recovered the job.

mod migrate;
mod moves;
mod upgrade;

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use futures_util::TryStreamExt;
use serde_json::{Value, json};
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::{
    backup::{BackupError, BackupStore, DataKey, Location, Staged, StoredBackup},
    cell_admin::{
        AccountState, CellAdmin, CellAdminError, DkimRecord, StalwartAdmin, StoreBackupState,
        TokenSlot,
    },
    cell_metrics::MetricsServer,
    cell_tls::{self, CellIdentity},
    crypto::{self, CryptoError, SecretBox},
    dns::{DnsError, DomainVerifier, VerificationOutcome},
    metrics::WorkerMetrics,
    model::{MailPolicy, MailPolicyOverrides, SsoConfig, plan_mail_policy},
    provisioner::{
        ArchiveFormat, CELL_ADMIN_USER, CellRuntime, DockerProvisioner, Provisioner,
        ProvisionerError,
    },
    webhooks::Dispatcher,
};

const CELL_ADMIN_PURPOSE: &str = "cell_admin";
const MAILBOX_PASSWORD_PURPOSE: &str = "mailbox_password";
const LEASE_SECONDS: i64 = 300;
const HEARTBEAT: Duration = Duration::from_secs(30);
const RECOVERY_INTERVAL: Duration = Duration::from_secs(60);
/// How often a worker checks whether a periodic task is due.
const MAINTENANCE_CHECK: Duration = Duration::from_secs(5);
/// The advisory lock of periodic maintenance; different from every other
/// advisory lock StarMail takes.
const MAINTENANCE_LOCK: i64 = 0x5354_4152_4d41_494e; // "STARMAIN"

const SUPPORTED_KINDS: &[&str] = &[
    "upgrade_cell",
    "rollback_cell",
    "provision_tenant",
    "suspend_tenant",
    "rotate_cell_credentials",
    "delete_tenant",
    "verify_domain",
    "provision_domain",
    "provision_mailbox",
    "update_mailbox",
    "delete_mailbox",
    "collect_usage",
    "apply_mail_policy",
    "apply_sso",
    "reconcile_accounts",
    "backup_tenant",
    "restore_tenant",
    "migrate_mailbox",
    "move_tenant",
    "move_tenant_in",
    "release_cell",
];
/// Kinds that never mutate a cell and therefore bypass per-tenant ordering.
///
/// `release_cell` removes a cell from a host the tenant has left, so it
/// never holds back the tenant's jobs on its new host.
const UNORDERED_KINDS: &[&str] = &["verify_domain", "collect_usage", "release_cell"];
/// How often the accounts of a cell with SSO are checked against the
/// control plane's mailboxes.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(60);
/// A wrong SSO provider is a configuration mistake, not a passing fault:
/// each attempt waits for the cell to give up on the provider.
const SSO_MAX_ATTEMPTS: i32 = 2;
/// DNS propagation can take hours: poll for roughly two days.
const VERIFY_MAX_ATTEMPTS: i32 = 120;

#[derive(Clone)]
pub struct Worker {
    pool: PgPool,
    worker_id: String,
    poll_interval: Duration,
    max_attempts: i32,
    provisioner: Provisioner,
    secrets: SecretBox,
    verifier: DomainVerifier,
    usage_interval: Duration,
    /// One management-token slot per tenant cell, shared by its jobs.
    tokens: Arc<std::sync::Mutex<HashMap<Uuid, TokenSlot>>>,
    /// Development only: deliver webhooks to http:// and private addresses.
    webhooks_allow_private: bool,
    webmail_origin: Option<String>,
    /// Where backups are written (`STARMAIL_BACKUP_DIR`).
    backups: Option<BackupStore>,
    /// Back running cells up online (`STARMAIL_BACKUP_MODE=online`).
    online_backups: bool,
    metrics: Arc<WorkerMetrics>,
    /// `STARMAIL_METRICS_BIND` and `STARMAIL_METRICS_TOKEN`.
    metrics_listener: Option<(SocketAddr, String)>,
    /// Development only: migration sources may be private, unencrypted or
    /// present certificates that do not verify.
    migration_allow_insecure: bool,
    /// How long one `migrate_mailbox` job copies before yielding.
    migration_slice: Duration,
    /// The host this worker runs cells on (`STARMAIL_CELL_HOST`): it claims
    /// only the jobs of tenants placed there.
    cell_host: String,
    /// The local backup directory is shared by every host
    /// (`STARMAIL_BACKUP_DIR_SHARED`), so a cell can move with local backups.
    backups_shared: bool,
    /// The tenant network guard's status file on this host
    /// (`STARMAIL_NETGUARD_STATUS`), reported with each check-in.
    netguard_status: Option<std::path::PathBuf>,
    /// Connected with the host's own database role
    /// (`STARMAIL_WORKER_SCOPE=host`): only the host's work.
    host_scoped: bool,
    /// The relay security notices go out through
    /// (`STARMAIL_NOTIFY_SMTP_URL`); without one they wait in the outbox.
    notify_relay: Option<crate::notify::SmtpConfig>,
    /// The API's public URL, for links in notices.
    public_api_url: Option<String>,
    /// How long records holding personal data are kept (LGPD).
    retention: crate::privacy::Retention,
    /// The audit log is shipped to an archive: pruned events must be in a
    /// verified segment first.
    audit_archived: bool,
}

#[derive(Debug, FromRow)]
struct ClaimedJob {
    id: Uuid,
    tenant_id: Uuid,
    kind: String,
    attempts: i32,
    resource_id: Option<Uuid>,
    payload: Value,
}

#[derive(Debug, FromRow)]
struct DomainRow {
    name: String,
    status: String,
    verification_token: String,
}

#[derive(Debug, FromRow)]
struct MailboxRow {
    domain_id: Uuid,
    local_part: String,
    display_name: Option<String>,
    status: String,
    quota_bytes: i64,
    cell_object_id: Option<String>,
}

#[derive(Debug, FromRow)]
struct RestoredMailbox {
    id: Uuid,
    domain_id: Uuid,
    local_part: String,
    address: String,
    display_name: Option<String>,
    status: String,
    quota_bytes: i64,
    cell_object_id: Option<String>,
}

#[derive(Debug, FromRow)]
struct CellRow {
    provider: String,
    status: String,
    metadata: Value,
}

/// How a successful job is recorded.
struct Completion {
    audit_action: Option<&'static str>,
    metadata: Value,
}

impl Completion {
    fn audited(action: &'static str) -> Self {
        Self {
            audit_action: Some(action),
            metadata: json!({}),
        }
    }

    fn with(action: &'static str, metadata: Value) -> Self {
        Self {
            audit_action: Some(action),
            metadata,
        }
    }

    fn silent() -> Self {
        Self {
            audit_action: None,
            metadata: json!({}),
        }
    }
}

impl Worker {
    pub fn new(
        pool: PgPool,
        worker_id: String,
        poll_interval: Duration,
        max_attempts: i32,
        provisioner: Provisioner,
        secrets: SecretBox,
        verifier: DomainVerifier,
    ) -> Self {
        Self {
            pool,
            worker_id,
            poll_interval,
            max_attempts,
            provisioner,
            secrets,
            verifier,
            usage_interval: Duration::from_secs(900),
            tokens: Arc::default(),
            webhooks_allow_private: false,
            webmail_origin: None,
            backups: None,
            online_backups: true,
            metrics: Arc::default(),
            metrics_listener: None,
            migration_allow_insecure: false,
            migration_slice: Duration::from_secs(120),
            cell_host: crate::placement::DEFAULT_HOST.to_owned(),
            backups_shared: false,
            netguard_status: None,
            host_scoped: false,
            notify_relay: None,
            public_api_url: None,
            retention: crate::privacy::Retention::default(),
            audit_archived: false,
        }
    }

    /// Where security notices are submitted, and the API URL they link to.
    /// Retention of personal data, and whether the audit log is archived.
    pub fn with_retention(mut self, retention: crate::privacy::Retention, archived: bool) -> Self {
        self.retention = retention;
        self.audit_archived = archived;
        self
    }

    pub fn with_notices(
        mut self,
        relay: Option<crate::notify::SmtpConfig>,
        public_api_url: Option<String>,
    ) -> Self {
        self.notify_relay = relay;
        self.public_api_url = public_api_url;
        self
    }

    /// Run as a host-scoped worker: its pool connects as the host's own
    /// database role, which must map to this worker's host. It then does
    /// only that host's jobs and periodic tasks: no fleet-wide sweeps or
    /// schedulers, no webhook deliveries.
    pub fn with_host_scope(mut self, scoped: bool) -> Self {
        self.host_scoped = scoped;
        self
    }

    /// The host this worker runs cells on (`STARMAIL_CELL_HOST`).
    pub fn with_cell_host(mut self, host: impl Into<String>) -> Self {
        self.cell_host = host.into();
        self
    }

    /// The guard's status file on this host (`STARMAIL_NETGUARD_STATUS`).
    pub fn with_netguard_status(mut self, path: Option<std::path::PathBuf>) -> Self {
        self.netguard_status = path;
        self
    }

    fn host_report(&self) -> crate::placement::HostReport {
        crate::placement::HostReport::read(
            self.netguard_status.as_deref(),
            self.provisioner.cell_resolvers(),
            self.secrets.holds_master_key(),
        )
    }

    fn token_slot(&self, tenant_id: Uuid) -> TokenSlot {
        let mut slots = self
            .tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slots.entry(tenant_id).or_default().clone()
    }

    pub fn with_usage_interval(mut self, interval: Duration) -> Self {
        self.usage_interval = interval;
        self
    }

    /// The webmail origin cells answer CORS for (`STARMAIL_WEBMAIL_ORIGIN`).
    pub fn with_webmail_origin(mut self, origin: Option<String>) -> Self {
        self.webmail_origin = origin;
        self
    }

    /// The backup store (`STARMAIL_BACKUP_DIR`).
    pub fn with_backup_store(mut self, store: Option<BackupStore>) -> Self {
        self.backups = store;
        self
    }

    /// Whether every host sees the same local backup directory.
    pub fn with_shared_backups(mut self, shared: bool) -> Self {
        self.backups_shared = shared;
        self
    }

    /// Back running cells up online (the default) or always offline.
    pub fn with_online_backups(mut self, online: bool) -> Self {
        self.online_backups = online;
        self
    }

    pub fn with_private_webhooks(mut self, allow: bool) -> Self {
        self.webhooks_allow_private = allow;
        self
    }

    /// Serve worker and cell metrics on `bind` (see `cell_metrics`).
    pub fn with_metrics_listener(mut self, listener: Option<(SocketAddr, String)>) -> Self {
        self.metrics_listener = listener;
        self
    }

    /// Mail migration settings: whether insecure sources are allowed
    /// (development only) and how long one job copies before yielding.
    pub fn with_migrations(mut self, allow_insecure: bool, slice: Duration) -> Self {
        self.migration_allow_insecure = allow_insecure;
        self.migration_slice = slice;
        self
    }

    pub fn metrics(&self) -> Arc<WorkerMetrics> {
        self.metrics.clone()
    }

    /// Run the job loop and, next to it, the webhook dispatcher. Webhooks
    /// are delivered even when the provisioner is disabled.
    pub async fn run(self) -> Result<(), WorkerRunError> {
        if self.host_scoped {
            self.check_host_scope().await?;
        }
        // A host-scoped worker cannot read webhook endpoints: the fleet's
        // workers deliver.
        let dispatcher = if self.host_scoped {
            None
        } else {
            Some(Dispatcher::new(
                self.pool.clone(),
                self.secrets.clone(),
                self.webhooks_allow_private,
            )?)
        };
        let deliver = async move {
            match dispatcher {
                Some(dispatcher) => dispatcher.run().await,
                None => std::future::pending().await,
            }
        };
        // Host-scoped workers have no grant on the outbox.
        let mailer = match (&self.notify_relay, self.host_scoped) {
            (Some(relay), false) => Some(crate::notify::Mailer::new(
                self.pool.clone(),
                relay.clone(),
                self.metrics.clone(),
            )),
            _ => None,
        };
        let mail = async move {
            match mailer {
                Some(mailer) => mailer.run().await,
                None => std::future::pending().await,
            }
        };
        let metrics_server = match &self.metrics_listener {
            Some((bind, token)) => Some((
                *bind,
                MetricsServer::new(
                    self.pool.clone(),
                    self.secrets.clone(),
                    self.provisioner.clone(),
                    token,
                    self.metrics.clone(),
                    &self.worker_id,
                    &self.cell_host,
                )?,
            )),
            None => None,
        };
        let serve_metrics = async move {
            match metrics_server {
                Some((bind, server)) => server.serve(bind).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            result = self.run_jobs() => result,
            () = deliver => Ok(()),
            () = mail => Ok(()),
            result = serve_metrics => result.map_err(WorkerRunError::MetricsListener),
        }
    }

    async fn run_jobs(&self) -> Result<(), WorkerRunError> {
        self.provisioner.check_ready().await?;
        crate::placement::check_in(
            &self.pool,
            &self.cell_host,
            &self.worker_id,
            true,
            &self.host_report(),
        )
        .await?;
        self.recover_stale_jobs().await?;
        info!(worker_id = %self.worker_id, cell_host = %self.cell_host, "job worker started");
        let mut last_maintenance: Option<Instant> = None;
        let maintenance_check = MAINTENANCE_CHECK.min(self.usage_interval);

        loop {
            if last_maintenance.is_none_or(|at| at.elapsed() >= maintenance_check) {
                if let Err(error) = crate::placement::check_in(
                    &self.pool,
                    &self.cell_host,
                    &self.worker_id,
                    false,
                    &self.host_report(),
                )
                .await
                {
                    warn!(%error, "cell host check-in failed");
                }
                if !self.host_scoped
                    && let Err(error) = self.maintain().await
                {
                    warn!(%error, "periodic maintenance failed");
                }
                if let Err(error) = self.maintain_host().await {
                    warn!(%error, "host maintenance failed");
                }
                last_maintenance = Some(Instant::now());
            }
            if self.provisioner.is_disabled() {
                tokio::time::sleep(Duration::from_secs(30)).await;
                continue;
            }

            match self.claim_job().await {
                Ok(Some(job)) => self.execute(job).await,
                Ok(None) => tokio::time::sleep(self.poll_interval).await,
                Err(error) => {
                    warn!(%error, "job claim failed");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }
    }

    /// A host-scoped worker's database role must be mapped to its host;
    /// otherwise it would run with the wrong (or no) restrictions.
    async fn check_host_scope(&self) -> Result<(), WorkerRunError> {
        let scoped: Option<String> = sqlx::query_scalar("SELECT starmail_scoped_host()")
            .fetch_one(&self.pool)
            .await?;
        match scoped {
            Some(host) if host == self.cell_host => {
                info!(cell_host = %host, "host-scoped worker: database role checked");
                if self.secrets.holds_master_key() {
                    warn!(
                        cell_host = %host,
                        "this host's worker holds the master key: issue the host a sealing key \
                         (POST /v1/platform/cell-hosts/{{host}}/sealing-key) and start it with \
                         STARMAIL_HOST_SEALING_KEY instead"
                    );
                    return Ok(());
                }
                let issued: Option<String> =
                    sqlx::query_scalar("SELECT starmail_host_sealing_key_id()")
                        .fetch_one(&self.pool)
                        .await?;
                if issued.as_deref() != Some(self.secrets.key_id()) {
                    return Err(WorkerRunError::HostSealingKey {
                        host,
                        issued: issued.is_some(),
                    });
                }
                info!(cell_host = %host, "host sealing key checked; no master key held");
                Ok(())
            }
            other => Err(WorkerRunError::HostScope {
                expected: self.cell_host.clone(),
                found: other,
            }),
        }
    }

    /// The periodic tasks: sweeps and schedulers. However many workers
    /// run, one at a time holds the maintenance lock, and each task runs
    /// once per interval across all of them (`worker_task_runs`). A worker
    /// that dies releases the lock with its connection, and the next one to
    /// check takes over.
    async fn maintain(&self) -> Result<(), sqlx::Error> {
        // Held by this transaction, which only takes the lock: it writes
        // nothing, so it holds back no vacuum while the tasks run.
        let mut lock = self.pool.begin().await?;
        let held: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
            .bind(MAINTENANCE_LOCK)
            .fetch_one(&mut *lock)
            .await?;
        if !held {
            return Ok(());
        }
        // Hosts without the master key reach their tenants' data keys only
        // through grants: kept current on every check, so a cell placed or
        // moved there waits seconds, not an interval.
        if let Err(error) = self.maintain_tenant_keys().await {
            warn!(%error, "tenant data key maintenance failed");
        }
        if self.due("expiry", RECOVERY_INTERVAL).await? {
            // Expired access already grants nothing; this removes it and
            // records the expiry, and runs even without a provisioner.
            if let Err(error) = self.expire_access().await {
                warn!(%error, "break-glass expiry sweep failed");
            }
            match crate::api::prune_alerts(&self.pool).await {
                Ok(0) => {}
                Ok(pruned) => info!(pruned, "resolved alerts past retention deleted"),
                Err(error) => warn!(%error, "alert retention sweep failed"),
            }
            if let Err(error) = prune_rate_limits(&self.pool).await {
                warn!(%error, "rate-limit bucket pruning failed");
            }
            // Personal data past its retention (LGPD). A host-scoped worker's
            // role reaches none of these tables: the fleet's worker prunes.
            if !self.host_scoped {
                match crate::privacy::prune(&self.pool, &self.retention, self.audit_archived).await
                {
                    Ok(pruned) if pruned.any() => info!(
                        idempotency_keys = pruned.idempotency_keys,
                        notices = pruned.notices,
                        audit_events = pruned.audit_events,
                        audit_segments = pruned.audit_segments,
                        "records past their retention deleted"
                    ),
                    Ok(_) => {}
                    Err(error) => warn!(%error, "personal data retention sweep failed"),
                }
            }
            // A root rotation's deadline: reminders before it, the
            // previous root retired with force once it passes. Only a
            // worker holding the master key can open the roots.
            if self.secrets.holds_master_key() {
                self.enforce_root_deadline().await;
            }
            // After a master-key rotation, move every stored value to
            // the current key (a no-op scan otherwise).
            match crate::keys::reseal_all(&self.pool, &self.secrets).await {
                Ok(report) if report.unreadable > 0 => warn!(
                    unreadable = report.unreadable,
                    "some sealed values open with no configured master key"
                ),
                Ok(_) => {}
                Err(error) => warn!(%error, "re-sealing under the current master key failed"),
            }
        }
        if !self.provisioner.is_disabled() {
            if self.due("recovery", RECOVERY_INTERVAL).await?
                && let Err(error) = self.recover_stale_jobs().await
            {
                warn!(%error, "stale job recovery failed");
            }
            if self.due("usage", self.usage_interval).await?
                && let Err(error) = self.schedule_usage_collection().await
            {
                warn!(%error, "usage collection scheduling failed");
            }
            if self.due("reconcile", RECONCILE_INTERVAL).await? {
                if let Err(error) = self.schedule_reconciliation().await {
                    warn!(%error, "account reconciliation scheduling failed");
                }
                if let Err(error) = self.schedule_backups().await {
                    warn!(%error, "backup scheduling failed");
                }
                if let Err(error) = self.sweep_backups().await {
                    warn!(%error, "backup retention sweep failed");
                }
            }
        }
        lock.commit().await
    }

    async fn enforce_root_deadline(&self) {
        let api_url = self.public_api_url.as_deref();
        match crate::api::retire_overdue_root(&self.pool, &self.secrets, &self.worker_id, api_url)
            .await
        {
            Ok(Some(retired)) => info!(
                retired_root_id = retired["data"]["retiredRootId"]
                    .as_str()
                    .unwrap_or_default(),
                tenants_notified = retired["data"]["tenantsNotified"]
                    .as_u64()
                    .unwrap_or_default(),
                "rotation deadline passed: previous derivation root retired"
            ),
            Ok(None) => {}
            Err(error) => warn!(?error, "retiring the overdue derivation root failed"),
        }
        match crate::api::queue_root_reminders(&self.pool, &self.secrets, api_url).await {
            Ok(0) => {}
            Ok(queued) => info!(queued, "root rotation reminders queued"),
            Err(error) => warn!(?error, "queuing root rotation reminders failed"),
        }
    }

    /// Tenant data keys: grants made and dropped (a host losing a tenant
    /// asks for its key to rotate), due rotations started and their new
    /// keys granted, values moved to their current keys, and previous keys
    /// dropped once nothing needs them.
    async fn maintain_tenant_keys(&self) -> Result<(), crate::keys::KeyError> {
        let mut report = crate::keys::sync_grants(&self.pool, &self.secrets).await?;
        let rotated = crate::keys::rotate_due(
            &self.pool,
            &self.secrets,
            &format!("system:{}", self.worker_id),
        )
        .await?;
        if !rotated.is_empty() {
            let again = crate::keys::sync_grants(&self.pool, &self.secrets).await?;
            report.granted += again.granted;
        }
        // Values still under the master key, or under a previous data key,
        // would not open where only the current key is granted.
        if report.granted > 0 || !rotated.is_empty() {
            crate::keys::reseal_all(&self.pool, &self.secrets).await?;
        }
        if crate::keys::retire_previous_keys(&self.pool).await? > 0 {
            crate::keys::sync_grants(&self.pool, &self.secrets).await?;
        }
        Ok(())
    }

    /// The periodic tasks that touch this host's cells or storage: each
    /// runs once per interval per host, by any of the host's workers.
    async fn maintain_host(&self) -> Result<(), sqlx::Error> {
        if self.provisioner.is_disabled() {
            return Ok(());
        }
        if self
            .due(&format!("host:{}", self.cell_host), RECONCILE_INTERVAL)
            .await?
        {
            if let Err(error) = self.schedule_volume_unlocks().await {
                warn!(%error, "encrypted volume check failed");
            }
            if let Err(error) = self.remove_backup_files().await {
                warn!(%error, "backup file removal failed");
            }
            match self.schedule_resolver_updates().await {
                Ok(0) => {}
                Ok(scheduled) => info!(scheduled, "cells re-provisioned for new resolvers"),
                Err(error) => warn!(%error, "resolver update scheduling failed"),
            }
        }
        Ok(())
    }

    /// Claims a run of a periodic task when its interval has passed since
    /// the last run by any worker.
    async fn due(&self, task: &str, interval: Duration) -> Result<bool, sqlx::Error> {
        let claimed: Option<String> = sqlx::query_scalar(
            r#"
            INSERT INTO worker_task_runs (task, last_run_at, last_worker)
            VALUES ($1, clock_timestamp(), $3)
            ON CONFLICT (task) DO UPDATE
                SET last_run_at = EXCLUDED.last_run_at, last_worker = EXCLUDED.last_worker
                WHERE worker_task_runs.last_run_at
                    <= clock_timestamp() - make_interval(secs => $2)
            RETURNING task
            "#,
        )
        .bind(task)
        .bind(interval.as_secs_f64())
        .bind(&self.worker_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(claimed.is_some())
    }

    async fn execute(&self, job: ClaimedJob) {
        let heartbeat = self.spawn_heartbeat(job.id);
        let started = Instant::now();
        let result = self.process(&job).await;
        heartbeat.abort();
        let outcome = match &result {
            Ok(()) => "succeeded",
            Err(WorkerError::LeaseLost) => "lease_lost",
            Err(WorkerError::VerificationPending | WorkerError::DependencyNotReady) => "deferred",
            Err(_) => "error",
        };
        self.metrics.jobs.inc(&[&job.kind, outcome]);
        self.metrics
            .duration
            .observe(&[&job.kind], started.elapsed().as_secs_f64());
        if let Err(process_error) = result {
            if matches!(process_error, WorkerError::LeaseLost) {
                warn!(job_id = %job.id, "job lease was lost; leaving it to the new owner");
                return;
            }
            let level_is_expected = matches!(
                process_error,
                WorkerError::VerificationPending | WorkerError::DependencyNotReady
            );
            if level_is_expected {
                info!(job_id = %job.id, kind = %job.kind, reason = %process_error, "job deferred");
            } else {
                error!(job_id = %job.id, kind = %job.kind, error = %process_error, "job execution failed");
            }
            if let Err(update_error) = self.retry_or_fail(&job, &process_error).await {
                error!(job_id = %job.id, error = %update_error, "failed to persist job failure");
            }
        }
    }

    fn spawn_heartbeat(&self, job_id: Uuid) -> tokio::task::JoinHandle<()> {
        let pool = self.pool.clone();
        let worker_id = self.worker_id.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(HEARTBEAT).await;
                let result = sqlx::query(
                    "UPDATE jobs SET locked_at = now() WHERE id = $1 AND locked_by = $2 AND status = 'running'",
                )
                .bind(job_id)
                .bind(&worker_id)
                .execute(&pool)
                .await;
                if let Err(error) = result {
                    warn!(%job_id, %error, "job heartbeat failed");
                }
            }
        })
    }

    /// Remove expired break-glass bindings and audit each expiry.
    pub async fn expire_access(&self) -> Result<u64, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        let expired = crate::api::break_glass::expire_bindings(
            &mut tx,
            None,
            &format!("system:{}", self.worker_id),
        )
        .await?;
        tx.commit().await?;
        if expired > 0 {
            info!(expired, "expired break-glass access removed");
        }
        Ok(expired)
    }

    async fn recover_stale_jobs(&self) -> Result<(), sqlx::Error> {
        let recovered = sqlx::query(
            r#"
            UPDATE jobs
            SET status = 'pending', locked_at = NULL, locked_by = NULL,
                available_at = now(), updated_at = now(),
                last_error = 'worker lease expired; job recovered'
            WHERE status = 'running' AND locked_at < now() - ($1 * interval '1 second')
            "#,
        )
        .bind(LEASE_SECONDS)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if recovered > 0 {
            warn!(recovered, "recovered jobs with expired worker leases");
        }
        Ok(())
    }

    async fn schedule_usage_collection(&self) -> Result<(), sqlx::Error> {
        let scheduled = sqlx::query(
            r#"
            INSERT INTO jobs (id, tenant_id, kind)
            SELECT gen_random_uuid(), t.id, 'collect_usage'
            FROM tenants t
            JOIN cells c ON c.tenant_id = t.id AND c.status = 'ready'
            WHERE t.status = 'active'
              AND NOT EXISTS (
                  SELECT 1 FROM jobs j
                  WHERE j.tenant_id = t.id AND j.kind = 'collect_usage'
                    AND j.status IN ('pending', 'running')
              )
            "#,
        )
        .execute(&self.pool)
        .await?
        .rows_affected();
        if scheduled > 0 {
            info!(scheduled, "scheduled tenant usage collection");
        }
        Ok(())
    }

    /// With encrypted volumes: reconcile every active cell whose data volume
    /// is not mounted, after a host reboot (the cell cannot run until it is
    /// opened) or when encryption was just turned on (its plaintext is
    /// moved in). The reconciliation stops the cell, opens the volume and
    /// starts the cell again.
    async fn schedule_volume_unlocks(&self) -> Result<(), WorkerError> {
        let Provisioner::Docker(docker) = &self.provisioner else {
            return Ok(());
        };
        let Some(volumes) = docker.volume_states().await? else {
            return Ok(());
        };
        let tenants: Vec<Uuid> = sqlx::query_scalar(
            r#"
            SELECT t.id FROM tenants t
            JOIN cells c ON c.tenant_id = t.id AND c.provider = 'docker' AND c.status = 'ready'
            WHERE t.status = 'active' AND t.cell_host = $1
            "#,
        )
        .bind(&self.cell_host)
        .fetch_all(&self.pool)
        .await?;
        let locked: Vec<Uuid> = tenants
            .into_iter()
            .filter(|tenant| {
                !volumes
                    .get(&docker.data_volume(*tenant))
                    .is_some_and(|state| state.mounted)
            })
            .collect();
        if locked.is_empty() {
            return Ok(());
        }
        let scheduled = sqlx::query(
            r#"
            INSERT INTO jobs (id, tenant_id, kind)
            SELECT gen_random_uuid(), t, 'provision_tenant'
            FROM unnest($1::uuid[]) AS t
            WHERE NOT EXISTS (
                SELECT 1 FROM jobs j
                WHERE j.tenant_id = t AND j.kind = 'provision_tenant'
                  AND j.status IN ('pending', 'running')
            )
            "#,
        )
        .bind(&locked)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if scheduled > 0 {
            warn!(
                scheduled,
                "cells with a closed or unencrypted data volume queued for reconciliation"
            );
        }
        Ok(())
    }

    /// Queue `provision_tenant` for this host's running cells that were
    /// given other resolvers than `STARMAIL_TENANT_DNS` names now: once the
    /// guard allows only the new ones, the old ones' DNS would be dropped.
    /// The cell is recreated with its volumes.
    pub async fn schedule_resolver_updates(&self) -> Result<u64, sqlx::Error> {
        let Some(resolvers) = self.provisioner.cell_resolvers() else {
            return Ok(0);
        };
        let scheduled = sqlx::query(
            r#"
            INSERT INTO jobs (id, tenant_id, kind, cell_host)
            SELECT gen_random_uuid(), t.id, 'provision_tenant', $1
            FROM tenants t
            JOIN cells c ON c.tenant_id = t.id
            WHERE t.status = 'active' AND t.cell_host = $1
              AND c.provider = 'docker' AND c.status = 'ready'
              AND COALESCE(c.metadata->'dns', '[]'::jsonb) <> $2
              -- Not twice, and not behind a job that recreates, stops or
              -- moves the cell anyway. Other jobs (usage, backups) are
              -- run before it in the tenant's order.
              AND NOT EXISTS (
                  SELECT 1 FROM jobs j
                  WHERE j.tenant_id = t.id AND j.status IN ('pending', 'running')
                    AND j.kind IN ('provision_tenant', 'suspend_tenant', 'delete_tenant',
                                   'upgrade_cell', 'rollback_cell', 'rotate_cell_credentials',
                                   'restore_tenant', 'move_tenant', 'move_tenant_in')
              )
            "#,
        )
        .bind(&self.cell_host)
        .bind(serde_json::json!(resolvers))
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(scheduled)
    }

    /// Queue `reconcile_accounts` for active tenants whose cell runs SSO.
    pub async fn schedule_reconciliation(&self) -> Result<u64, sqlx::Error> {
        let scheduled = sqlx::query(
            r#"
            INSERT INTO jobs (id, tenant_id, kind)
            SELECT gen_random_uuid(), t.id, 'reconcile_accounts'
            FROM tenants t
            JOIN cells c ON c.tenant_id = t.id AND c.status = 'ready'
            WHERE t.status = 'active'
              AND t.sso_applied_generation > 0
              AND (t.sso->>'enabled')::boolean IS TRUE
              AND NOT EXISTS (
                  SELECT 1 FROM jobs j
                  WHERE j.tenant_id = t.id AND j.kind = 'reconcile_accounts'
                    AND j.status IN ('pending', 'running')
              )
            "#,
        )
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(scheduled)
    }

    async fn claim_job(&self) -> Result<Option<ClaimedJob>, sqlx::Error> {
        let kinds: Vec<String> = SUPPORTED_KINDS
            .iter()
            .map(|kind| (*kind).to_owned())
            .collect();
        let unordered: Vec<String> = UNORDERED_KINDS
            .iter()
            .map(|kind| (*kind).to_owned())
            .collect();
        sqlx::query_as::<_, ClaimedJob>(
            r#"
            WITH candidate AS (
                SELECT j.id
                FROM jobs j
                JOIN tenants t ON t.id = j.tenant_id
                WHERE j.status = 'pending'
                  AND j.available_at <= now()
                  AND j.kind = ANY($2)
                  -- The tenant's host, or the one the job names; a tenant
                  -- not placed yet goes to the first worker to claim it.
                  AND COALESCE(j.cell_host, t.cell_host, $4) = $4
                  -- Without the master key, only tenants whose data key
                  -- this host was granted.
                  AND (NOT $5 OR EXISTS (
                      SELECT 1 FROM tenant_key_grants g
                      WHERE g.tenant_id = j.tenant_id AND g.host = $4))
                  AND (
                      j.kind = ANY($3)
                      OR NOT EXISTS (
                          SELECT 1 FROM jobs earlier
                          WHERE earlier.tenant_id = j.tenant_id
                            AND earlier.status IN ('pending', 'running')
                            AND NOT (earlier.kind = ANY($3))
                            AND (earlier.created_at, earlier.id) < (j.created_at, j.id)
                      )
                  )
                ORDER BY j.available_at, j.created_at, j.id
                FOR UPDATE OF j SKIP LOCKED
                LIMIT 1
            )
            UPDATE jobs AS job
            SET status = 'running', attempts = attempts + 1,
                locked_at = now(), locked_by = $1, updated_at = now()
            FROM candidate
            WHERE job.id = candidate.id
            RETURNING job.id, job.tenant_id, job.kind, job.attempts, job.resource_id, job.payload
            "#,
        )
        .bind(&self.worker_id)
        .bind(&kinds)
        .bind(&unordered)
        .bind(&self.cell_host)
        .bind(!self.secrets.holds_master_key())
        .fetch_optional(&self.pool)
        .await
    }

    async fn process(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        if self.provisioner.is_disabled() {
            return Err(WorkerError::ProvisionerDisabled);
        }
        // The tenant's data key, for every value the job seals or opens. A
        // host's worker claims only tenants it has a grant for; one
        // dropped meanwhile defers the job.
        if !crate::keys::ensure_tenant_key(&self.pool, &self.secrets, job.tenant_id).await?
            && !self.secrets.holds_master_key()
        {
            return Err(WorkerError::DependencyNotReady);
        }
        match job.kind.as_str() {
            "provision_tenant" => self.provision_tenant(job).await,
            "suspend_tenant" => self.suspend_tenant(job).await,
            "rotate_cell_credentials" => self.rotate_cell_credentials(job).await,
            "delete_tenant" => self.delete_tenant(job).await,
            "verify_domain" => self.verify_domain(job).await,
            "provision_domain" => self.provision_domain(job).await,
            "provision_mailbox" => self.provision_mailbox(job).await,
            "update_mailbox" => self.update_mailbox(job).await,
            "delete_mailbox" => self.delete_mailbox(job).await,
            "collect_usage" => self.collect_usage(job).await,
            "apply_mail_policy" => self.apply_mail_policy(job).await,
            "apply_sso" => self.apply_sso(job).await,
            "reconcile_accounts" => self.reconcile_accounts(job).await,
            "backup_tenant" => self.backup_tenant(job).await,
            "restore_tenant" => self.restore_tenant(job).await,
            "migrate_mailbox" => self.migrate_mailbox(job).await,
            "upgrade_cell" => self.upgrade_cell(job).await,
            "rollback_cell" => self.rollback_cell(job).await,
            "move_tenant" => self.move_tenant(job).await,
            "move_tenant_in" => self.move_tenant_in(job).await,
            "release_cell" => self.release_cell(job).await,
            other => Err(WorkerError::UnsupportedJob(other.to_owned())),
        }
    }

    // ---------------------------------------------------------------- tenants

    async fn provision_tenant(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        // A tenant created before any host checked in is placed on the
        // host of the first worker to claim it.
        sqlx::query("UPDATE tenants SET cell_host = $2 WHERE id = $1 AND cell_host IS NULL")
            .bind(job.tenant_id)
            .bind(&self.cell_host)
            .execute(&self.pool)
            .await?;
        let status = self.tenant_status(job.tenant_id).await?;
        if matches!(status.as_str(), "deleting" | "deleted") {
            return self
                .finish(job, Completion::audited("tenant.provision_skipped"))
                .await;
        }
        let secret = self.cell_admin_secret(job.tenant_id).await?;
        let slug = self.tenant_slug(job.tenant_id).await?;
        let (policy, generation, purge_trash) = self.mail_policy(job.tenant_id).await?;
        // An SSO change made while the cell was stopped (suspended).
        let pending_sso = self.pending_sso(job.tenant_id).await?;
        let sso_applied = pending_sso.as_ref().map(|(_, generation)| *generation);
        let (provider, runtime) = match &self.provisioner {
            Provisioner::Docker(docker) => {
                let image = self.cell_image(job.tenant_id).await?;
                let runtime = self
                    .start_configured_cell(
                        docker,
                        job.tenant_id,
                        &slug,
                        &secret,
                        &image,
                        &policy,
                        purge_trash,
                        pending_sso.as_ref().map(|(config, _)| config),
                    )
                    .await?;
                ("docker", runtime)
            }
            Provisioner::Mock => {
                self.cell_image(job.tenant_id).await?;
                ("mock", mock_runtime(job.tenant_id))
            }
            Provisioner::Disabled => return Err(WorkerError::ProvisionerDisabled),
        };

        let mut tx = self.pool.begin().await?;
        let status = lock_tenant_status(&mut tx, job.tenant_id).await?;
        match status.as_str() {
            "provisioning" | "active" => {
                upsert_cell(&mut tx, job.tenant_id, provider, "ready", &runtime).await?;
                record_policy_applied(&mut tx, job.tenant_id, generation).await?;
                if let Some(sso_generation) = sso_applied {
                    record_sso_applied(&mut tx, job.tenant_id, sso_generation).await?;
                }
                sqlx::query(
                    r#"
                    UPDATE tenants SET status = 'active', version = version + 1, updated_at = now()
                    WHERE id = $1 AND status = 'provisioning'
                    "#,
                )
                .bind(job.tenant_id)
                .execute(&mut *tx)
                .await?;
                self.complete(&mut tx, job, Completion::audited("tenant.provisioned"))
                    .await?;
                tx.commit().await?;
            }
            "suspended" => {
                // Suspended while provisioning: keep the resources but stop them.
                tx.rollback().await?;
                if let Provisioner::Docker(docker) = &self.provisioner {
                    docker.stop_tenant(job.tenant_id).await?;
                }
                let mut tx = self.pool.begin().await?;
                if lock_tenant_status(&mut tx, job.tenant_id).await? != "suspended" {
                    return Err(WorkerError::InvalidTenantState);
                }
                upsert_cell(&mut tx, job.tenant_id, provider, "suspended", &runtime).await?;
                self.complete(
                    &mut tx,
                    job,
                    Completion::audited("tenant.provisioned_suspended"),
                )
                .await?;
                tx.commit().await?;
            }
            _ => return Err(WorkerError::InvalidTenantState),
        }
        info!(job_id = %job.id, tenant_id = %job.tenant_id, provider, "tenant cell reconciled");
        Ok(())
    }

    /// Start the tenant's cell (creating what is missing) and give it its
    /// configuration: management tokens, the mail policy, the webmail
    /// origin and, when given, the SSO configuration.
    #[allow(clippy::too_many_arguments)]
    async fn start_configured_cell(
        &self,
        docker: &DockerProvisioner,
        tenant_id: Uuid,
        slug: &str,
        secret: &str,
        image: &str,
        policy: &MailPolicy,
        purge_trash: bool,
        sso: Option<&SsoConfig>,
    ) -> Result<CellRuntime, WorkerError> {
        let volume_key = self.volume_key(docker, tenant_id).await?;
        let mut runtime = docker
            .ensure_tenant(tenant_id, slug, secret, image, volume_key.as_ref())
            .await?;
        // Short-lived management tokens: the cell reads the token settings
        // at start, so a change is followed by a restart (which may move the
        // published port, hence the new runtime).
        let endpoint = docker
            .admin_endpoint(&runtime.metadata)
            .ok_or(WorkerError::DependencyNotReady)?;
        let admin = StalwartAdmin::new(&endpoint, CELL_ADMIN_USER, secret)?;
        let mut restart = admin.configure_oauth(false).await?;
        // The mail edge hands SMTP and client connections over with a PROXY
        // protocol header; the cell reads that setting at start too.
        if let Some(networks) = docker.attach_edge(tenant_id).await? {
            restart |= admin.apply_edge_proxy(&networks).await?;
        }
        if restart {
            docker.restart_tenant(tenant_id).await?;
            runtime = docker
                .ensure_tenant(tenant_id, slug, secret, image, volume_key.as_ref())
                .await?;
        }
        // The mail policy is cell configuration too: a new or resumed cell
        // gets the current one before it is ready.
        let endpoint = docker
            .admin_endpoint(&runtime.metadata)
            .ok_or(WorkerError::DependencyNotReady)?;
        let admin = StalwartAdmin::new(&endpoint, CELL_ADMIN_USER, secret)?
            .with_token_slot(self.token_slot(tenant_id));
        admin.apply_mail_policy(policy, purge_trash).await?;
        admin
            .apply_web_origin(self.webmail_origin.as_deref())
            .await?;
        let (username, password) = self.secrets.cell_metrics_credential(tenant_id);
        admin.apply_metrics(&username, &password).await?;
        if let Some(config) = sso {
            admin.apply_sso(config).await?;
        }
        // The certificate the edge pins, recorded with the cell.
        let identity = self.cell_identity(tenant_id).await?;
        admin.apply_tls_certificate(&identity).await?;
        set_fingerprint(&mut runtime, &identity)?;
        Ok(runtime)
    }

    /// Installs the cell's certificate if it is missing and records the pin.
    async fn pin_cell(&self, tenant_id: Uuid, admin: &CellAdmin) -> Result<(), WorkerError> {
        let identity = self.cell_identity(tenant_id).await?;
        admin.apply_tls_certificate(&identity).await?;
        sqlx::query(
            "UPDATE cells SET metadata = jsonb_set(metadata, '{tlsFingerprint}', to_jsonb($2::text))
             WHERE tenant_id = $1 AND metadata->>'tlsFingerprint' IS DISTINCT FROM $2",
        )
        .bind(tenant_id)
        .bind(identity.fingerprint()?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The tenant's data volume key on this host when volumes are
    /// encrypted, created on first use and kept sealed (`cell_volume_keys`).
    /// Each host formats its volume under a key of its own, so a cell moved
    /// here is not under a key the host it left knew. A volume of an
    /// earlier release, still under the tenant-wide key, keeps it: the key
    /// is moved to this host's row, but only by the host holding that
    /// volume. Concurrent creators converge on whichever row is inserted
    /// first.
    async fn volume_key(
        &self,
        docker: &DockerProvisioner,
        tenant_id: Uuid,
    ) -> Result<Option<crate::provisioner::VolumeKey>, WorkerError> {
        if !docker.encrypts_volumes() {
            return Ok(None);
        }
        let purpose = volume_key_purpose(&self.cell_host);
        let load = || async {
            sqlx::query_scalar::<_, String>(
                "SELECT sealed FROM cell_volume_keys WHERE tenant_id = $1 AND host = $2",
            )
            .bind(tenant_id)
            .bind(&self.cell_host)
            .fetch_optional(&self.pool)
            .await
        };
        let sealed = match load().await? {
            Some(sealed) => sealed,
            None => {
                let legacy: Option<String> = sqlx::query_scalar(
                    "SELECT sealed FROM tenant_secrets WHERE tenant_id = $1 AND purpose = $2",
                )
                .bind(tenant_id)
                .bind(crate::cellcrypt::KEY_PURPOSE)
                .fetch_optional(&self.pool)
                .await?;
                let legacy = match legacy {
                    Some(sealed) if docker.has_encrypted_volume(tenant_id).await? => Some(sealed),
                    _ => None,
                };
                let key = match &legacy {
                    Some(sealed) => {
                        self.secrets
                            .open(tenant_id, crate::cellcrypt::KEY_PURPOSE, sealed)?
                    }
                    None => {
                        let mut key = vec![0_u8; 32];
                        getrandom::fill(&mut key).map_err(|_| WorkerError::DependencyNotReady)?;
                        key
                    }
                };
                let sealed = self.secrets.seal(tenant_id, &purpose, &key)?;
                let mut tx = self.pool.begin().await?;
                sqlx::query(
                    "INSERT INTO cell_volume_keys (tenant_id, host, sealed)
                     VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                )
                .bind(tenant_id)
                .bind(&self.cell_host)
                .bind(&sealed)
                .execute(&mut *tx)
                .await?;
                if let Some(legacy) = &legacy {
                    sqlx::query(
                        "DELETE FROM tenant_secrets WHERE tenant_id = $1 AND purpose = $2 AND sealed = $3",
                    )
                    .bind(tenant_id)
                    .bind(crate::cellcrypt::KEY_PURPOSE)
                    .bind(legacy)
                    .execute(&mut *tx)
                    .await?;
                }
                tx.commit().await?;
                load().await?.ok_or(WorkerError::DependencyNotReady)?
            }
        };
        let key = self.secrets.open(tenant_id, &purpose, &sealed)?;
        let key: crate::provisioner::VolumeKey = key
            .as_slice()
            .try_into()
            .map_err(|_| WorkerError::DependencyNotReady)?;
        Ok(Some(key))
    }

    /// The tenant cell's TLS identity, created on first use. Concurrent
    /// creators converge on whichever row is inserted first.
    async fn cell_identity(&self, tenant_id: Uuid) -> Result<CellIdentity, WorkerError> {
        let load = || async {
            sqlx::query_scalar::<_, String>(
                "SELECT sealed FROM tenant_secrets WHERE tenant_id = $1 AND purpose = $2",
            )
            .bind(tenant_id)
            .bind(cell_tls::PURPOSE)
            .fetch_optional(&self.pool)
            .await
        };
        let sealed = match load().await? {
            Some(sealed) => sealed,
            None => {
                let identity = CellIdentity::generate(tenant_id)?;
                let sealed = self.secrets.seal(
                    tenant_id,
                    cell_tls::PURPOSE,
                    identity.to_json().as_bytes(),
                )?;
                sqlx::query(
                    "INSERT INTO tenant_secrets (tenant_id, purpose, sealed)
                     VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                )
                .bind(tenant_id)
                .bind(cell_tls::PURPOSE)
                .bind(&sealed)
                .execute(&self.pool)
                .await?;
                load().await?.ok_or(WorkerError::DependencyNotReady)?
            }
        };
        let json = self
            .secrets
            .open_string(tenant_id, cell_tls::PURPOSE, &sealed)?;
        Ok(CellIdentity::from_json(&json)?)
    }

    /// The tenant's effective mail policy, its generation, and whether the
    /// cell may purge Trash (not while a legal hold is active).
    async fn mail_policy(&self, tenant_id: Uuid) -> Result<(MailPolicy, i64, bool), WorkerError> {
        let (plan, overrides, generation, held): (String, Value, i64, bool) = sqlx::query_as(
            r#"
            SELECT plan, mail_policy, mail_policy_generation,
                EXISTS (SELECT 1 FROM legal_holds h WHERE h.tenant_id = t.id AND h.released_at IS NULL)
            FROM tenants t WHERE id = $1
            "#,
        )
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(WorkerError::TenantNotFound)?;
        let overrides: MailPolicyOverrides = serde_json::from_value(overrides).unwrap_or_default();
        Ok((
            plan_mail_policy(&plan).0.with(&overrides),
            generation,
            !held,
        ))
    }

    /// Apply the current mail policy to a running cell. A suspended cell
    /// gets it when it is resumed (provisioning applies it).
    async fn apply_mail_policy(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let status = self.tenant_status(job.tenant_id).await?;
        if !matches!(status.as_str(), "active" | "provisioning") {
            return self.finish(job, Completion::silent()).await;
        }
        let (policy, generation, purge_trash) = self.mail_policy(job.tenant_id).await?;
        self.cell_admin(job.tenant_id)
            .await?
            .apply_mail_policy(&policy, purge_trash)
            .await?;
        let mut tx = self.pool.begin().await?;
        record_policy_applied(&mut tx, job.tenant_id, generation).await?;
        self.complete(
            &mut tx,
            job,
            Completion::with(
                "tenant.mail_policy_applied",
                json!({"generation": generation, "policy": policy, "trashPurge": purge_trash}),
            ),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The tenant's SSO configuration and its generation.
    async fn sso(&self, tenant_id: Uuid) -> Result<(SsoConfig, i64, i64), WorkerError> {
        let (config, generation, applied): (Value, i64, i64) = sqlx::query_as(
            "SELECT sso, sso_generation, sso_applied_generation FROM tenants WHERE id = $1",
        )
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(WorkerError::TenantNotFound)?;
        Ok((
            serde_json::from_value(config).unwrap_or_default(),
            generation,
            applied,
        ))
    }

    /// The SSO configuration, when the cell has not got its latest version.
    async fn pending_sso(&self, tenant_id: Uuid) -> Result<Option<(SsoConfig, i64)>, WorkerError> {
        let (config, generation, applied) = self.sso(tenant_id).await?;
        Ok((generation > applied).then_some((config, generation)))
    }

    /// Apply the SSO configuration to a running cell. A suspended cell gets
    /// it when it is resumed (provisioning applies a pending one).
    async fn apply_sso(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let status = self.tenant_status(job.tenant_id).await?;
        if !matches!(status.as_str(), "active" | "provisioning") {
            return self.finish(job, Completion::silent()).await;
        }
        let (config, generation, applied) = self.sso(job.tenant_id).await?;
        if applied >= generation {
            // An earlier job (or provisioning) already applied this one.
            return self.finish(job, Completion::silent()).await;
        }
        self.cell_admin(job.tenant_id)
            .await?
            .apply_sso(&config)
            .await?;
        let mut tx = self.pool.begin().await?;
        record_sso_applied(&mut tx, job.tenant_id, generation).await?;
        self.complete(
            &mut tx,
            job,
            Completion::with(
                "tenant.sso_applied",
                json!({
                    "generation": generation,
                    "enabled": config.enabled,
                    "issuerUrl": config.issuer_url,
                }),
            ),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// With SSO the cell creates an account for any address of its domains
    /// the provider vouches for. The control plane is the source of truth
    /// (and of quotas): accounts it did not create are disabled, each
    /// audited. Ordered with the tenant's other jobs, so a mailbox being
    /// provisioned is never mistaken for an unknown account. A run that
    /// finds nothing leaves no job behind.
    async fn reconcile_accounts(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let (config, _, applied) = self.sso(job.tenant_id).await?;
        if self.tenant_status(job.tenant_id).await? != "active" || !config.enabled || applied == 0 {
            return self.discard(job).await;
        }
        let admin = match self.cell_admin(job.tenant_id).await {
            Ok(admin) => admin,
            Err(WorkerError::DependencyNotReady) => return self.discard(job).await,
            Err(error) => return Err(error),
        };
        let known: Vec<String> = sqlx::query_scalar(
            "SELECT cell_object_id FROM mailboxes WHERE tenant_id = $1 AND cell_object_id IS NOT NULL",
        )
        .bind(job.tenant_id)
        .fetch_all(&self.pool)
        .await?;
        let domains: Vec<(String, String)> = sqlx::query_as(
            "SELECT cell_object_id, name FROM domains WHERE tenant_id = $1 AND cell_object_id IS NOT NULL",
        )
        .bind(job.tenant_id)
        .fetch_all(&self.pool)
        .await?;
        let unknown: Vec<_> = admin
            .list_accounts()
            .await?
            .into_iter()
            .filter(|account| !account.disabled && !known.contains(&account.cell_object_id))
            .collect();
        if unknown.is_empty() {
            return self.discard(job).await;
        }
        for account in &unknown {
            admin
                .set_account_state(&account.cell_object_id, AccountState::Disabled)
                .await?;
        }
        let mut tx = self.pool.begin().await?;
        for account in &unknown {
            let domain = account.domain_object_id.as_ref().and_then(|id| {
                domains
                    .iter()
                    .find(|(object, _)| object == id)
                    .map(|(_, name)| name.as_str())
            });
            let address = match domain {
                Some(domain) => format!("{}@{domain}", account.name),
                None => account.name.clone(),
            };
            insert_system_audit(
                &mut tx,
                job.tenant_id,
                &self.worker_id,
                "cell.unknown_account_disabled",
                "cell_account",
                account.cell_object_id.clone(),
                json!({"address": address, "reason": "not a mailbox of the control plane"}),
            )
            .await?;
        }
        self.complete(
            &mut tx,
            job,
            Completion::with(
                "cell.accounts_reconciled",
                json!({"disabled": unknown.len()}),
            ),
        )
        .await?;
        tx.commit().await?;
        info!(tenant_id = %job.tenant_id, disabled = unknown.len(), "unknown cell accounts disabled");
        Ok(())
    }

    /// End a job that did nothing worth keeping by removing it.
    async fn discard(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let deleted =
            sqlx::query("DELETE FROM jobs WHERE id = $1 AND locked_by = $2 AND status = 'running'")
                .bind(job.id)
                .bind(&self.worker_id)
                .execute(&self.pool)
                .await?
                .rows_affected();
        if deleted == 0 {
            return Err(WorkerError::LeaseLost);
        }
        Ok(())
    }

    async fn suspend_tenant(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let has_cell = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM cells WHERE tenant_id = $1)",
        )
        .bind(job.tenant_id)
        .fetch_one(&self.pool)
        .await?;
        if !has_cell {
            // Provisioning never produced a cell (it failed terminally): there
            // is nothing to stop.
            return self
                .finish(job, Completion::audited("tenant.suspend_no_cell"))
                .await;
        }
        if let Provisioner::Docker(docker) = &self.provisioner {
            match docker.stop_tenant(job.tenant_id).await {
                Ok(()) | Err(ProvisionerError::ContainerMissing(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE cells SET status = 'suspended', updated_at = now() WHERE tenant_id = $1",
        )
        .bind(job.tenant_id)
        .execute(&mut *tx)
        .await?;
        self.complete(&mut tx, job, Completion::audited("tenant.cell_suspended"))
            .await?;
        tx.commit().await?;
        info!(job_id = %job.id, tenant_id = %job.tenant_id, "tenant cell suspended");
        Ok(())
    }

    async fn rotate_cell_credentials(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        if self.tenant_status(job.tenant_id).await? != "active" {
            return self
                .finish(
                    job,
                    Completion::audited("tenant.credentials_rotation_skipped"),
                )
                .await;
        }
        // After a move the TLS identity is replaced too (`rotateTls`): the
        // host the cell left knew its private key.
        let rotate_tls = job
            .payload
            .get("rotateTls")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let reason = job
            .payload
            .get("reason")
            .and_then(Value::as_str)
            .map(str::to_owned);
        // The new secret is generated once and parked (sealed) in the job
        // payload, so a retry after a crash reuses it instead of diverging.
        // (Parked values live seconds; a data-key rotation keeps the
        // previous key an hour, longer than any such job.)
        let sealed = match job.payload.get("sealedSecret").and_then(Value::as_str) {
            Some(sealed) => sealed.to_owned(),
            None => {
                let sealed = self.secrets.seal(
                    job.tenant_id,
                    CELL_ADMIN_PURPOSE,
                    crypto::random_secret()?.as_bytes(),
                )?;
                let updated = sqlx::query(
                    r#"
                    UPDATE jobs SET payload = payload || jsonb_build_object('sealedSecret', $3::text)
                    WHERE id = $1 AND locked_by = $2 AND status = 'running'
                    "#,
                )
                .bind(job.id)
                .bind(&self.worker_id)
                .bind(&sealed)
                .execute(&self.pool)
                .await?
                .rows_affected();
                if updated == 0 {
                    return Err(WorkerError::LeaseLost);
                }
                sealed
            }
        };
        let secret = self
            .secrets
            .open_string(job.tenant_id, CELL_ADMIN_PURPOSE, &sealed)?;
        let new_identity = if rotate_tls {
            let sealed = match job.payload.get("sealedIdentity").and_then(Value::as_str) {
                Some(sealed) => sealed.to_owned(),
                None => {
                    let sealed = self.secrets.seal(
                        job.tenant_id,
                        cell_tls::PURPOSE,
                        CellIdentity::generate(job.tenant_id)?.to_json().as_bytes(),
                    )?;
                    let updated = sqlx::query(
                        r#"
                        UPDATE jobs SET payload = payload || jsonb_build_object('sealedIdentity', $3::text)
                        WHERE id = $1 AND locked_by = $2 AND status = 'running'
                        "#,
                    )
                    .bind(job.id)
                    .bind(&self.worker_id)
                    .bind(&sealed)
                    .execute(&self.pool)
                    .await?
                    .rows_affected();
                    if updated == 0 {
                        return Err(WorkerError::LeaseLost);
                    }
                    sealed
                }
            };
            let json = self
                .secrets
                .open_string(job.tenant_id, cell_tls::PURPOSE, &sealed)?;
            Some((CellIdentity::from_json(&json)?, sealed))
        } else {
            None
        };
        // Replace the token encryption key, and the certificate when asked,
        // while the current credential still works; recreating the container
        // below loads the key, voiding every token issued before. A cell that
        // cannot be reached is still given a new credential (its tokens then
        // lapse within their short lifetime) but keeps its certificate, and
        // the audit event says so.
        let admin = self.cell_admin(job.tenant_id).await;
        let token_key_rotated = match &admin {
            Ok(CellAdmin::Stalwart(admin)) => match admin.configure_oauth(true).await {
                Ok(_) => true,
                Err(error) => {
                    warn!(tenant_id = %job.tenant_id, %error, "token key rotation failed");
                    false
                }
            },
            Ok(CellAdmin::Mock) => true,
            Err(error) => {
                warn!(tenant_id = %job.tenant_id, %error, "token key rotation skipped");
                false
            }
        };
        let tls_rotated = match (&new_identity, &admin) {
            (Some((identity, _)), Ok(admin)) => match admin.apply_tls_certificate(identity).await {
                Ok(_) => true,
                Err(error) => {
                    warn!(tenant_id = %job.tenant_id, %error, "certificate rotation failed");
                    false
                }
            },
            _ => false,
        };
        let new_identity = new_identity.filter(|_| tls_rotated);
        let slug = self.tenant_slug(job.tenant_id).await?;
        let runtime = match &self.provisioner {
            Provisioner::Docker(docker) => {
                let image = self.cell_image(job.tenant_id).await?;
                let volume_key = self.volume_key(docker, job.tenant_id).await?;
                let mut runtime = docker
                    .ensure_tenant(job.tenant_id, &slug, &secret, &image, volume_key.as_ref())
                    .await?;
                // The recreated container keeps its registry, and with it
                // the certificate: the pin stays with the cell (the new one
                // when it was just replaced).
                let identity = match &new_identity {
                    Some((identity, _)) => identity.clone(),
                    None => self.cell_identity(job.tenant_id).await?,
                };
                set_fingerprint(&mut runtime, &identity)?;
                Some(runtime)
            }
            _ => None,
        };

        let mut tx = self.pool.begin().await?;
        sqlx::query(
            r#"
            INSERT INTO tenant_secrets (tenant_id, purpose, sealed)
            VALUES ($1, $2, $3)
            ON CONFLICT (tenant_id, purpose) DO UPDATE
            SET sealed = EXCLUDED.sealed, generation = tenant_secrets.generation + 1,
                rotated_at = now()
            "#,
        )
        .bind(job.tenant_id)
        .bind(CELL_ADMIN_PURPOSE)
        .bind(&sealed)
        .execute(&mut *tx)
        .await?;
        if let Some((identity, sealed_identity)) = &new_identity {
            sqlx::query(
                r#"
                INSERT INTO tenant_secrets (tenant_id, purpose, sealed)
                VALUES ($1, $2, $3)
                ON CONFLICT (tenant_id, purpose) DO UPDATE
                SET sealed = EXCLUDED.sealed, generation = tenant_secrets.generation + 1,
                    rotated_at = now()
                "#,
            )
            .bind(job.tenant_id)
            .bind(cell_tls::PURPOSE)
            .bind(sealed_identity)
            .execute(&mut *tx)
            .await?;
            // The edge pins the new certificate from its next route refresh.
            sqlx::query(
                "UPDATE cells SET metadata = jsonb_set(metadata, '{tlsFingerprint}', to_jsonb($2::text))
                 WHERE tenant_id = $1",
            )
            .bind(job.tenant_id)
            .bind(identity.fingerprint()?)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(runtime) = runtime {
            upsert_cell(&mut tx, job.tenant_id, "docker", "ready", &runtime).await?;
        }
        self.complete(
            &mut tx,
            job,
            Completion::with(
                "tenant.credentials_rotated",
                json!({
                    "tokenKeyRotated": token_key_rotated,
                    "tlsRotated": rotate_tls.then_some(tls_rotated),
                    "reason": reason,
                }),
            ),
        )
        .await?;
        tx.commit().await?;
        info!(job_id = %job.id, tenant_id = %job.tenant_id, "cell credentials rotated");
        Ok(())
    }

    async fn delete_tenant(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        if let Provisioner::Docker(docker) = &self.provisioner {
            docker.destroy_tenant(job.tenant_id).await?;
        }
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&job.tenant_id);
        let mut tx = self.pool.begin().await?;
        let status = lock_tenant_status(&mut tx, job.tenant_id).await?;
        if status != "deleting" && status != "deleted" {
            return Err(WorkerError::InvalidTenantState);
        }
        // Erase the sealed credentials (crypto-shredding of control-plane
        // secrets), release domain names and revoke every tenant role.
        let secrets = sqlx::query("DELETE FROM tenant_secrets WHERE tenant_id = $1")
            .bind(job.tenant_id)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            + sqlx::query("DELETE FROM cell_volume_keys WHERE tenant_id = $1")
                .bind(job.tenant_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        let domains = sqlx::query("DELETE FROM domains WHERE tenant_id = $1")
            .bind(job.tenant_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        sqlx::query("DELETE FROM cells WHERE tenant_id = $1")
            .bind(job.tenant_id)
            .execute(&mut *tx)
            .await?;
        let roles = sqlx::query("DELETE FROM role_bindings WHERE tenant_id = $1")
            .bind(job.tenant_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        // The backups go with the tenant: their keys now, their files at
        // the next retention sweep.
        let backups = sqlx::query(
            r#"
            UPDATE backups SET status = 'deleted', sealed_key = NULL,
                deleted_at = now(), deleted_by = $2
            WHERE tenant_id = $1 AND status <> 'deleted'
            "#,
        )
        .bind(job.tenant_id)
        .bind(format!("system:{}", self.worker_id))
        .execute(&mut *tx)
        .await?
        .rows_affected();
        sqlx::query(
            "UPDATE tenants SET status = 'deleted', version = version + 1, updated_at = now() WHERE id = $1",
        )
        .bind(job.tenant_id)
        .execute(&mut *tx)
        .await?;
        self.complete(
            &mut tx,
            job,
            Completion::with(
                "tenant.deleted",
                json!({
                    "erasedSecrets": secrets,
                    "releasedDomains": domains,
                    "revokedRoles": roles,
                    "erasedBackups": backups,
                }),
            ),
        )
        .await?;
        tx.commit().await?;
        info!(job_id = %job.id, tenant_id = %job.tenant_id, "tenant deleted");
        Ok(())
    }

    // ---------------------------------------------------------------- backups

    /// Queue a scheduled backup for each tenant whose policy asks for one
    /// and that has no backup (of any outcome) within its interval.
    pub async fn schedule_backups(&self) -> Result<u64, sqlx::Error> {
        let scheduled = sqlx::query(
            r#"
            WITH due AS (
                SELECT t.id
                FROM tenants t
                JOIN cells c ON c.tenant_id = t.id AND c.status IN ('ready', 'suspended')
                WHERE t.status IN ('active', 'suspended')
                  AND (t.backup_policy->>'enabled')::boolean IS TRUE
                  AND NOT EXISTS (
                      SELECT 1 FROM jobs j
                      WHERE j.tenant_id = t.id AND j.kind IN ('backup_tenant', 'restore_tenant')
                        AND j.status IN ('pending', 'running')
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM backups b
                      WHERE b.tenant_id = t.id AND b.trigger <> 'pre_restore'
                        AND b.created_at > now() - make_interval(
                            hours => COALESCE((t.backup_policy->>'intervalHours')::int, 24))
                  )
                FOR UPDATE OF t SKIP LOCKED
            ), made AS (
                INSERT INTO backups (id, tenant_id, trigger, requested_by)
                SELECT gen_random_uuid(), id, 'scheduled', $1 FROM due
                RETURNING id, tenant_id
            )
            INSERT INTO jobs (id, tenant_id, kind, resource_id)
            SELECT gen_random_uuid(), tenant_id, 'backup_tenant', id FROM made
            "#,
        )
        .bind(format!("system:{}", self.worker_id))
        .execute(&self.pool)
        .await?
        .rows_affected();
        if scheduled > 0 {
            info!(scheduled, "scheduled tenant backups");
        }
        Ok(scheduled)
    }

    /// Erase expired backups (their keys, in one transaction with the
    /// audit), unless a legal hold of the tenant is active; then remove the
    /// files of deleted backups.
    pub async fn sweep_backups(&self) -> Result<u64, String> {
        self.sweep_backups_once()
            .await
            .map_err(|error| error.to_string())
    }

    async fn sweep_backups_once(&self) -> Result<u64, WorkerError> {
        let mut tx = self.pool.begin().await?;
        let expired: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
            r#"
            UPDATE backups b
            SET status = 'deleted', sealed_key = NULL, deleted_at = now(), deleted_by = $1
            WHERE b.status = 'completed' AND b.expires_at <= now()
              AND NOT EXISTS (
                  SELECT 1 FROM legal_holds h
                  WHERE h.tenant_id = b.tenant_id AND h.released_at IS NULL
              )
            RETURNING b.id, b.tenant_id, b.trigger
            "#,
        )
        .bind(format!("system:{}", self.worker_id))
        .fetch_all(&mut *tx)
        .await?;
        for (backup_id, tenant_id, trigger) in &expired {
            insert_system_audit(
                &mut tx,
                *tenant_id,
                &self.worker_id,
                "tenant.backup_expired",
                "backup",
                backup_id.to_string(),
                json!({"trigger": trigger, "keyErased": true}),
            )
            .await?;
        }
        tx.commit().await?;
        if !expired.is_empty() {
            info!(expired = expired.len(), "expired backups erased");
        }

        self.remove_backup_files().await?;
        Ok(expired.len() as u64)
    }

    /// Remove the files of deleted and failed backups: those in the bucket,
    /// and those in local storage that this host wrote (another host's
    /// local files are only on that host).
    async fn remove_backup_files(&self) -> Result<(), WorkerError> {
        let Some(store) = &self.backups else {
            return Ok(());
        };
        // Files in a location no longer configured wait until it is again.
        let files: Vec<(Uuid, String, String)> = sqlx::query_as(
            r#"
            SELECT id, location, storage_key FROM backups
            WHERE status IN ('deleted', 'failed') AND storage_key IS NOT NULL
              AND location = ANY($1)
              AND (location <> 'local' OR $3 OR cell_host IS NOT DISTINCT FROM $2)
            ORDER BY deleted_at NULLS FIRST
            LIMIT 100
            "#,
        )
        .bind(store.locations())
        .bind(&self.cell_host)
        .bind(self.backups_shared)
        .fetch_all(&self.pool)
        .await?;
        if let Err(error) = store.sweep_staging().await {
            warn!(%error, "could not clean the backup staging directory");
        }
        for (backup_id, location, storage_key) in files {
            let location = Location::parse(&location).ok_or(BackupError::Corrupt)?;
            store.remove(location, &storage_key).await?;
            sqlx::query("UPDATE backups SET storage_key = NULL WHERE id = $1")
                .bind(backup_id)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    /// Copy the cell's data into the store as backup `backup_id`.
    ///
    /// A running cell that will keep running (`restart`) is backed up
    /// online, unless `STARMAIL_BACKUP_MODE=offline`: Stalwart checkpoints
    /// its store while serving, and the copy is streamed out. Otherwise the
    /// cell is stopped and its data volume copied; `restart` starts it
    /// again afterwards (whether or not the copy succeeded). A restore's
    /// safety backup leaves the cell stopped, so no mail arrives between
    /// it and the restore.
    async fn snapshot(
        &self,
        tenant_id: Uuid,
        backup_id: Uuid,
        restart: bool,
    ) -> Result<Snapshot, WorkerError> {
        let store = self
            .backups
            .as_ref()
            .ok_or(WorkerError::BackupStoreMissing)?;
        let key = DataKey::generate(&self.secrets, tenant_id, backup_id)?;
        let mut writer = store.create(&key, tenant_id, backup_id).await?;
        let copied: Result<(ArchiveFormat, Option<String>), WorkerError> = match &self.provisioner {
            Provisioner::Docker(docker) => {
                let image = match self.cell_image(tenant_id).await {
                    Ok(image) => image,
                    Err(error) => {
                        writer.abandon().await;
                        return Err(error);
                    }
                };
                let online = match (
                    self.online_backups && restart,
                    docker.is_running(tenant_id).await,
                ) {
                    (true, Ok(running)) => running,
                    (_, Ok(_)) => false,
                    (_, Err(error)) => {
                        writer.abandon().await;
                        return Err(error.into());
                    }
                };
                if online {
                    self.online_snapshot(docker, tenant_id, &mut writer)
                        .await
                        .map(|()| (ArchiveFormat::StalwartBackup, Some(image.clone())))
                } else {
                    let copy = async {
                        docker.stop_tenant(tenant_id).await?;
                        // After a host reboot the volume may not be open yet:
                        // the copy would read the empty directory beneath.
                        let volume_key = self.volume_key(docker, tenant_id).await?;
                        docker.open_volume(tenant_id, volume_key.as_ref()).await?;
                        let archive = docker.data_archive(tenant_id).await?;
                        futures_util::pin_mut!(archive);
                        while let Some(block) =
                            archive.try_next().await.map_err(ProvisionerError::from)?
                        {
                            writer.write(&block).await?;
                        }
                        Ok::<_, WorkerError>(())
                    }
                    .await;
                    let started = if restart {
                        docker
                            .start_tenant(tenant_id)
                            .await
                            .map_err(WorkerError::from)
                    } else {
                        Ok(())
                    };
                    copy.and(started)
                        .map(|()| (ArchiveFormat::Volume, Some(image)))
                }
            }
            Provisioner::Mock => {
                // Development stand-in: a small archive naming the tenant.
                match writer.write(&mock_archive(tenant_id)).await {
                    Ok(()) => Ok((ArchiveFormat::Volume, None)),
                    Err(error) => Err(error.into()),
                }
            }
            Provisioner::Disabled => Err(WorkerError::ProvisionerDisabled),
        };
        match copied {
            Ok((format, image)) => Ok(Snapshot {
                stored: writer.commit().await?,
                sealed_key: key.sealed,
                image,
                format,
            }),
            Err(error) => {
                writer.abandon().await;
                Err(error)
            }
        }
    }

    /// An online backup: the cell writes a Stalwart store backup into its
    /// data volume, which is streamed into `writer` and then removed. The
    /// cell's backup target is switched off again whatever happens.
    async fn online_snapshot(
        &self,
        docker: &crate::provisioner::DockerProvisioner,
        tenant_id: Uuid,
        writer: &mut crate::backup::BackupWriter,
    ) -> Result<(), WorkerError> {
        let admin = self.cell_admin(tenant_id).await?;
        docker.clear_online_backup(tenant_id).await?;
        let task = admin.start_store_backup().await?;
        let waited = self.wait_store_backup(&admin, &task).await;
        let disabled = admin
            .disable_store_backup(waited.is_err().then_some(task.as_str()))
            .await;
        let copied = match waited {
            Ok(()) => {
                async {
                    let archive = docker.online_backup_archive(tenant_id).await?;
                    futures_util::pin_mut!(archive);
                    while let Some(block) =
                        archive.try_next().await.map_err(ProvisionerError::from)?
                    {
                        writer.write(&block).await?;
                    }
                    Ok::<_, WorkerError>(())
                }
                .await
            }
            Err(error) => Err(error),
        };
        let cleared = docker.clear_online_backup(tenant_id).await;
        copied?;
        disabled?;
        cleared?;
        Ok(())
    }

    async fn wait_store_backup(&self, admin: &CellAdmin, task: &str) -> Result<(), WorkerError> {
        let deadline = tokio::time::Instant::now() + ONLINE_BACKUP_TIMEOUT;
        let mut delay = Duration::from_millis(500);
        loop {
            match admin.store_backup_state(task).await? {
                StoreBackupState::Done => return Ok(()),
                StoreBackupState::Failed(reason) => return Err(WorkerError::OnlineBackup(reason)),
                StoreBackupState::Running => {}
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(WorkerError::OnlineBackup(format!(
                    "not finished after {} minutes",
                    ONLINE_BACKUP_TIMEOUT.as_secs() / 60
                )));
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(5));
        }
    }

    /// Record a finished backup; its retention counts from now. Returns
    /// false when the backup was meanwhile erased (its tenant deleted), in
    /// which case the file is removed again.
    async fn record_backup_completed(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
        backup_id: Uuid,
        snapshot: &Snapshot,
    ) -> Result<bool, WorkerError> {
        let Snapshot {
            stored,
            sealed_key,
            image,
            format,
        } = snapshot;
        let updated = sqlx::query(
            r#"
            UPDATE backups b
            SET status = 'completed', storage_key = $3, sealed_key = $4, size_bytes = $5,
                plaintext_bytes = $6, sha256 = $7, image = $8, location = $9, format = $10,
                error = NULL, cell_host = $11,
                completed_at = now(),
                expires_at = now() + make_interval(days => COALESCE(
                    (SELECT (t.backup_policy->>'retentionDays')::int FROM tenants t
                     WHERE t.id = b.tenant_id), 30))
            WHERE b.tenant_id = $1 AND b.id = $2 AND b.status = 'running'
            "#,
        )
        .bind(tenant_id)
        .bind(backup_id)
        .bind(&stored.storage_key)
        .bind(sealed_key)
        .bind(stored.size_bytes)
        .bind(stored.plaintext_bytes)
        .bind(&stored.sha256)
        .bind(image)
        .bind(stored.location.as_str())
        .bind(format.as_str())
        .bind(&self.cell_host)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        if updated == 0
            && let Some(store) = &self.backups
        {
            store.remove(stored.location, &stored.storage_key).await?;
        }
        Ok(updated == 1)
    }

    async fn mark_backup_running(
        &self,
        tenant_id: Uuid,
        backup_id: Uuid,
    ) -> Result<(), WorkerError> {
        sqlx::query(
            r#"
            UPDATE backups SET status = 'running', started_at = COALESCE(started_at, now()), error = NULL,
                cell_host = $3
            WHERE tenant_id = $1 AND id = $2 AND status IN ('pending', 'running', 'failed')
            "#,
        )
        .bind(tenant_id)
        .bind(backup_id)
        .bind(&self.cell_host)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn backup_tenant(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let backup_id = job.resource_id.ok_or(WorkerError::MissingResource)?;
        let found: Option<(String, String)> =
            sqlx::query_as("SELECT status, trigger FROM backups WHERE tenant_id = $1 AND id = $2")
                .bind(job.tenant_id)
                .bind(backup_id)
                .fetch_optional(&self.pool)
                .await?;
        let Some((status, trigger)) = found else {
            return self.finish(job, Completion::silent()).await;
        };
        if !matches!(status.as_str(), "pending" | "running") {
            return self.finish(job, Completion::silent()).await;
        }
        let tenant_status = self.tenant_status(job.tenant_id).await?;
        if !matches!(tenant_status.as_str(), "active" | "suspended") {
            let mut tx = self.pool.begin().await?;
            sqlx::query(
                "UPDATE backups SET status = 'failed', error = $3 WHERE tenant_id = $1 AND id = $2",
            )
            .bind(job.tenant_id)
            .bind(backup_id)
            .bind(format!("the tenant is {tenant_status}"))
            .execute(&mut *tx)
            .await?;
            self.complete(
                &mut tx,
                job,
                Completion::with(
                    "tenant.backup_skipped",
                    json!({"backupId": backup_id, "tenantStatus": tenant_status}),
                ),
            )
            .await?;
            tx.commit().await?;
            return Ok(());
        }
        self.mark_backup_running(job.tenant_id, backup_id).await?;
        let snapshot = self
            .snapshot(job.tenant_id, backup_id, tenant_status == "active")
            .await?;
        let stored = &snapshot.stored;
        let mut tx = self.pool.begin().await?;
        let recorded = self
            .record_backup_completed(&mut tx, job.tenant_id, backup_id, &snapshot)
            .await?;
        let completion = if recorded {
            Completion::with(
                "tenant.backup_completed",
                json!({
                    "backupId": backup_id,
                    "trigger": trigger,
                    "sizeBytes": stored.size_bytes,
                    "sha256": stored.sha256,
                    "online": snapshot.format == ArchiveFormat::StalwartBackup,
                }),
            )
        } else {
            Completion::silent()
        };
        self.complete(&mut tx, job, completion).await?;
        tx.commit().await?;
        info!(job_id = %job.id, %backup_id, bytes = stored.size_bytes, "tenant backup completed");
        Ok(())
    }

    /// Replace an active tenant's cell data with a backup's. Unless told
    /// otherwise it first takes a safety backup of the current data. The
    /// cell then gets the current configuration again, and its accounts are
    /// brought back in line with the control plane: mailboxes missing from
    /// the backup are created again (with a random password; an
    /// administrator sets a new one), accounts the control plane does not
    /// know (such as mailboxes deleted since) are disabled, never deleted.
    async fn restore_tenant(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let backup_id = job.resource_id.ok_or(WorkerError::MissingResource)?;
        let take_safety_backup = job
            .payload
            .get("safetyBackup")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let skip = |reason: &str| {
            Completion::with(
                "tenant.restore_skipped",
                json!({"backupId": backup_id, "reason": reason}),
            )
        };
        if self.tenant_status(job.tenant_id).await? != "active" {
            return self.finish(job, skip("tenant_not_active")).await;
        }
        if crate::api::has_active_hold(&self.pool, job.tenant_id).await? {
            return self.finish(job, skip("legal_hold_active")).await;
        }
        // Only a completed backup has its file and key.
        let found: Option<(String, String, String, String, String, Option<String>)> =
            sqlx::query_as(
                r#"
                SELECT location, storage_key, sealed_key, sha256, format, cell_host FROM backups
                WHERE tenant_id = $1 AND id = $2 AND status = 'completed'
                "#,
            )
            .bind(job.tenant_id)
            .bind(backup_id)
            .fetch_optional(&self.pool)
            .await?;
        let Some((location, storage_key, sealed_key, sha256, format, written_on)) = found else {
            return self.finish(job, skip("backup_unavailable")).await;
        };
        // A backup in another host's local storage is not here.
        if location == Location::Local.as_str()
            && !self.backups_shared
            && written_on.is_some_and(|host| host != self.cell_host)
        {
            return self.finish(job, skip("backup_on_another_host")).await;
        }
        let store = self
            .backups
            .as_ref()
            .ok_or(WorkerError::BackupStoreMissing)?;
        let location = Location::parse(&location).ok_or(BackupError::Corrupt)?;
        let format = ArchiveFormat::parse(&format).ok_or(BackupError::Corrupt)?;
        if !store.has(location) {
            return Err(WorkerError::BackupStoreMissing);
        }
        // Nothing is touched unless the file is exactly what was written;
        // a backup in the bucket is downloaded (and checked) first.
        let Some(staged) = store.stage(location, &storage_key, &sha256).await? else {
            return Err(WorkerError::BackupDigestMismatch);
        };
        let restored = self
            .restore_staged(
                job,
                backup_id,
                take_safety_backup,
                &staged,
                &sealed_key,
                format,
            )
            .await;
        staged.discard().await;
        let (restored_bytes, safety_backup, generation, sso_generation) = restored?;
        let accounts = self.converge_accounts(job.tenant_id).await?;

        let mut tx = self.pool.begin().await?;
        record_policy_applied(&mut tx, job.tenant_id, generation).await?;
        if sso_generation > 0 {
            record_sso_applied(&mut tx, job.tenant_id, sso_generation).await?;
        }
        sqlx::query("UPDATE backups SET restored_at = now() WHERE tenant_id = $1 AND id = $2")
            .bind(job.tenant_id)
            .bind(backup_id)
            .execute(&mut *tx)
            .await?;
        let mut metadata = json!({
            "backupId": backup_id,
            "safetyBackupId": safety_backup,
            "restoredBytes": restored_bytes,
        });
        if let (Some(target), Some(extra)) = (metadata.as_object_mut(), accounts.as_object()) {
            target.extend(extra.clone());
        }
        self.complete(&mut tx, job, Completion::with("tenant.restored", metadata))
            .await?;
        tx.commit().await?;
        info!(job_id = %job.id, %backup_id, "tenant restored from backup");
        Ok(())
    }

    /// Replace the cell's data with a staged backup. Returns the bytes
    /// restored, the safety backup taken, and the mail policy and SSO
    /// generations applied.
    async fn restore_staged(
        &self,
        job: &ClaimedJob,
        backup_id: Uuid,
        take_safety_backup: bool,
        staged: &Staged,
        sealed_key: &str,
        format: ArchiveFormat,
    ) -> Result<(u64, Option<Uuid>, i64, i64), WorkerError> {
        let store = self
            .backups
            .as_ref()
            .ok_or(WorkerError::BackupStoreMissing)?;
        let key = DataKey::open(&self.secrets, job.tenant_id, backup_id, sealed_key)?;

        let safety_backup = if take_safety_backup {
            Some(self.safety_backup(job, "pre_restore").await?)
        } else {
            None
        };

        let mut reader = store.open(staged, &key, job.tenant_id, backup_id).await?;
        let (policy, generation, purge_trash) = self.mail_policy(job.tenant_id).await?;
        let (sso, sso_generation, _) = self.sso(job.tenant_id).await?;
        let restored_bytes = match &self.provisioner {
            Provisioner::Docker(docker) => {
                let secret = self.cell_admin_secret(job.tenant_id).await?;
                let slug = self.tenant_slug(job.tenant_id).await?;
                let counter = Arc::new(std::sync::atomic::AtomicU64::new(0));
                let seen = counter.clone();
                let archive = futures_util::stream::try_unfold(reader, move |mut reader| {
                    let seen = seen.clone();
                    async move {
                        match reader.next_block().await {
                            Ok(Some(block)) => {
                                seen.fetch_add(
                                    block.len() as u64,
                                    std::sync::atomic::Ordering::Relaxed,
                                );
                                Ok(Some((bytes::Bytes::from(block), reader)))
                            }
                            Ok(None) => Ok(None),
                            Err(error) => Err(std::io::Error::other(error)),
                        }
                    }
                });
                let image = self.cell_image(job.tenant_id).await?;
                let volume_key = self.volume_key(docker, job.tenant_id).await?;
                docker
                    .replace_data(
                        job.tenant_id,
                        &slug,
                        &secret,
                        &image,
                        volume_key.as_ref(),
                        format,
                        archive,
                    )
                    .await?;
                // Tokens the old store issued mean nothing to the restored one.
                self.tokens
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&job.tenant_id);
                let runtime = self
                    .start_configured_cell(
                        docker,
                        job.tenant_id,
                        &slug,
                        &secret,
                        &image,
                        &policy,
                        purge_trash,
                        (sso_generation > 0).then_some(&sso),
                    )
                    .await?;
                let mut tx = self.pool.begin().await?;
                upsert_cell(&mut tx, job.tenant_id, "docker", "ready", &runtime).await?;
                tx.commit().await?;
                counter.load(std::sync::atomic::Ordering::Relaxed)
            }
            Provisioner::Mock => {
                let mut total = 0_u64;
                while let Some(block) = reader.next_block().await? {
                    total += block.len() as u64;
                }
                total
            }
            Provisioner::Disabled => return Err(WorkerError::ProvisionerDisabled),
        };
        Ok((restored_bytes, safety_backup, generation, sso_generation))
    }

    /// A restore's or an upgrade's safety backup of the current data
    /// (`trigger` `pre_restore` or `pre_upgrade`), taken once even when the
    /// job is retried. The cell is left stopped.
    async fn safety_backup(
        &self,
        job: &ClaimedJob,
        trigger: &'static str,
    ) -> Result<Uuid, WorkerError> {
        let existing: Option<(Uuid, String)> =
            sqlx::query_as("SELECT id, status FROM backups WHERE source_job_id = $1")
                .bind(job.id)
                .fetch_optional(&self.pool)
                .await?;
        let backup_id = match existing {
            Some((id, status)) if status == "completed" => return Ok(id),
            Some((id, _)) => id,
            None => {
                let id = Uuid::now_v7();
                sqlx::query(
                    r#"
                    INSERT INTO backups (id, tenant_id, trigger, requested_by, source_job_id)
                    VALUES ($1, $2, $5, $3, $4)
                    "#,
                )
                .bind(id)
                .bind(job.tenant_id)
                .bind(format!("system:{}", self.worker_id))
                .bind(job.id)
                .bind(trigger)
                .execute(&self.pool)
                .await?;
                id
            }
        };
        self.mark_backup_running(job.tenant_id, backup_id).await?;
        let snapshot = self.snapshot(job.tenant_id, backup_id, false).await?;
        let mut tx = self.pool.begin().await?;
        self.record_backup_completed(&mut tx, job.tenant_id, backup_id, &snapshot)
            .await?;
        insert_system_audit(
            &mut tx,
            job.tenant_id,
            &self.worker_id,
            "tenant.backup_completed",
            "backup",
            backup_id.to_string(),
            {
                let mut metadata = json!({
                    "backupId": backup_id,
                    "trigger": trigger,
                    "sizeBytes": snapshot.stored.size_bytes,
                    "sha256": snapshot.stored.sha256,
                    "online": snapshot.format == ArchiveFormat::StalwartBackup,
                });
                let job_key = match trigger {
                    "pre_restore" => "restoreJobId",
                    "pre_move" => "moveJobId",
                    _ => "upgradeJobId",
                };
                metadata[job_key] = json!(job.id);
                metadata
            },
        )
        .await?;
        tx.commit().await?;
        Ok(backup_id)
    }

    /// Bring the cell's domains and accounts in line with the control
    /// plane after its data was replaced.
    async fn converge_accounts(&self, tenant_id: Uuid) -> Result<Value, WorkerError> {
        let admin = self.cell_admin(tenant_id).await?;
        let domains: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT id, name FROM domains WHERE tenant_id = $1 AND status = 'active' ORDER BY name",
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;
        let mut domain_objects = HashMap::new();
        for (domain_id, name) in &domains {
            let object_id = admin.ensure_domain(name).await?;
            sqlx::query("UPDATE domains SET cell_object_id = $2 WHERE id = $1")
                .bind(domain_id)
                .bind(&object_id)
                .execute(&self.pool)
                .await?;
            domain_objects.insert(*domain_id, object_id);
        }

        let accounts = admin.list_accounts().await?;
        let mailboxes: Vec<RestoredMailbox> = sqlx::query_as(
            r#"
            SELECT id, domain_id, local_part, address, display_name, status, quota_bytes,
                cell_object_id
            FROM mailboxes
            WHERE tenant_id = $1 AND status IN ('active', 'disabled')
            ORDER BY address
            "#,
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;
        let mut matched = std::collections::HashSet::new();
        let mut recreated = Vec::new();
        for mailbox in &mailboxes {
            let Some(domain_object) = domain_objects.get(&mailbox.domain_id) else {
                continue;
            };
            let found = accounts
                .iter()
                .find(|account| mailbox.cell_object_id.as_ref() == Some(&account.cell_object_id))
                .or_else(|| {
                    accounts.iter().find(|account| {
                        account.name == mailbox.local_part
                            && account.domain_object_id.as_ref() == Some(domain_object)
                    })
                });
            let object_id = match found {
                Some(account) => account.cell_object_id.clone(),
                None => {
                    let password = crypto::random_secret()?;
                    let object_id = admin
                        .ensure_account(
                            domain_object,
                            &mailbox.local_part,
                            mailbox.display_name.as_deref(),
                            &password,
                            mailbox.quota_bytes,
                        )
                        .await?;
                    recreated.push(mailbox.address.clone());
                    object_id
                }
            };
            admin
                .set_account_quota(&object_id, mailbox.quota_bytes)
                .await?;
            let state = if mailbox.status == "disabled" {
                AccountState::Disabled
            } else {
                AccountState::Enabled
            };
            admin.set_account_state(&object_id, state).await?;
            if mailbox.cell_object_id.as_deref() != Some(object_id.as_str()) {
                sqlx::query("UPDATE mailboxes SET cell_object_id = $2 WHERE id = $1")
                    .bind(mailbox.id)
                    .bind(&object_id)
                    .execute(&self.pool)
                    .await?;
            }
            matched.insert(object_id);
        }
        let mut disabled = Vec::new();
        for account in &accounts {
            if matched.contains(&account.cell_object_id) || account.disabled {
                continue;
            }
            admin
                .set_account_state(&account.cell_object_id, AccountState::Disabled)
                .await?;
            disabled.push(account.cell_object_id.clone());
        }
        Ok(json!({
            "recreatedMailboxes": recreated,
            "disabledAccounts": disabled,
        }))
    }

    // ---------------------------------------------------------------- domains

    async fn verify_domain(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let Some(domain) = self.load_domain(job).await? else {
            return self.finish(job, Completion::silent()).await;
        };
        if domain.status != "pending_verification" {
            return self.finish(job, Completion::silent()).await;
        }
        let outcome = self
            .verifier
            .verify(&domain.name, &domain.verification_token)
            .await?;
        let domain_id = job.resource_id.ok_or(WorkerError::MissingResource)?;
        if outcome == VerificationOutcome::NotYetPresent {
            sqlx::query("UPDATE domains SET last_checked_at = now() WHERE id = $1")
                .bind(domain_id)
                .execute(&self.pool)
                .await?;
            return Err(WorkerError::VerificationPending);
        }

        let mut tx = self.pool.begin().await?;
        let updated = sqlx::query(
            r#"
            UPDATE domains
            SET status = 'verified', verified_at = now(), last_checked_at = now(),
                version = version + 1, updated_at = now()
            WHERE id = $1 AND tenant_id = $2 AND status = 'pending_verification'
            "#,
        )
        .bind(domain_id)
        .bind(job.tenant_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if updated == 1 {
            enqueue(&mut tx, job.tenant_id, "provision_domain", Some(domain_id)).await?;
        }
        self.complete(
            &mut tx,
            job,
            Completion::with(
                "domain.verified",
                json!({"domainId": domain_id, "name": domain.name}),
            ),
        )
        .await?;
        tx.commit().await?;
        info!(job_id = %job.id, domain = %domain.name, "domain ownership verified");
        Ok(())
    }

    async fn provision_domain(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let Some(domain) = self.load_domain(job).await? else {
            return self.finish(job, Completion::silent()).await;
        };
        if domain.status != "verified" {
            return self.finish(job, Completion::silent()).await;
        }
        let admin = self.cell_admin(job.tenant_id).await?;
        let object_id = admin.ensure_domain(&domain.name).await?;
        // The cell creates the domain's DKIM keys in the background: read
        // what is there now; the usage collection picks up the rest.
        let dkim = match admin.dkim_records(&object_id, &domain.name).await {
            Ok(records) => Some(records),
            Err(error) => {
                warn!(domain = %domain.name, %error, "reading DKIM keys failed");
                None
            }
        };
        let mut tx = self.pool.begin().await?;
        if let (Some(records), Some(domain_id)) = (&dkim, job.resource_id) {
            store_dkim_records(&mut tx, domain_id, records).await?;
        }
        sqlx::query(
            r#"
            UPDATE domains SET status = 'active', cell_object_id = $3,
                version = version + 1, updated_at = now()
            WHERE id = $1 AND tenant_id = $2 AND status = 'verified'
            "#,
        )
        .bind(job.resource_id)
        .bind(job.tenant_id)
        .bind(&object_id)
        .execute(&mut *tx)
        .await?;
        self.complete(
            &mut tx,
            job,
            Completion::with("domain.provisioned", json!({"name": domain.name})),
        )
        .await?;
        tx.commit().await?;
        info!(job_id = %job.id, domain = %domain.name, "domain provisioned in cell");
        Ok(())
    }

    // -------------------------------------------------------------- mailboxes

    async fn provision_mailbox(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let Some(mailbox) = self.load_mailbox(job).await? else {
            return self.finish(job, Completion::silent()).await;
        };
        if mailbox.status != "provisioning" {
            return self.finish(job, Completion::silent()).await;
        }
        let domain_object = sqlx::query_scalar::<_, Option<String>>(
            "SELECT cell_object_id FROM domains WHERE id = $1 AND tenant_id = $2",
        )
        .bind(mailbox.domain_id)
        .bind(job.tenant_id)
        .fetch_optional(&self.pool)
        .await?
        .flatten()
        .ok_or(WorkerError::DependencyNotReady)?;
        let password = self.payload_password(job)?;
        let admin = self.cell_admin(job.tenant_id).await?;
        let object_id = admin
            .ensure_account(
                &domain_object,
                &mailbox.local_part,
                mailbox.display_name.as_deref(),
                &password,
                mailbox.quota_bytes,
            )
            .await?;

        // The account id is kept even if the mailbox was meanwhile marked for
        // deletion, so the queued deletion removes the account it created.
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            r#"
            UPDATE mailboxes SET cell_object_id = $3,
                status = CASE WHEN status = 'provisioning' THEN 'active' ELSE status END,
                version = version + 1, updated_at = now()
            WHERE id = $1 AND tenant_id = $2
            "#,
        )
        .bind(job.resource_id)
        .bind(job.tenant_id)
        .bind(&object_id)
        .execute(&mut *tx)
        .await?;
        self.complete(&mut tx, job, Completion::audited("mailbox.provisioned"))
            .await?;
        tx.commit().await?;
        info!(job_id = %job.id, "mailbox provisioned in cell");
        Ok(())
    }

    async fn update_mailbox(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let Some(mailbox) = self.load_mailbox(job).await? else {
            return self.finish(job, Completion::silent()).await;
        };
        let Some(object_id) = mailbox.cell_object_id.as_deref() else {
            // Not in the cell yet: wait for provisioning. A mailbox deleted or
            // failed before it got there has nothing to update, and waiting
            // would hold back the tenant's later jobs.
            if mailbox.status == "provisioning" {
                return Err(WorkerError::DependencyNotReady);
            }
            return self.finish(job, Completion::silent()).await;
        };
        let admin = self.cell_admin(job.tenant_id).await?;
        let action = job
            .payload
            .get("action")
            .and_then(Value::as_str)
            .ok_or(WorkerError::MissingPayload("action"))?;
        let audit = match action {
            "disable" => {
                admin
                    .set_account_state(object_id, AccountState::Disabled)
                    .await?;
                "mailbox.disable_applied"
            }
            "enable" => {
                admin
                    .set_account_state(object_id, AccountState::Enabled)
                    .await?;
                "mailbox.enable_applied"
            }
            "set_password" => {
                let password = self.payload_password(job)?;
                match admin.set_account_password(object_id, &password).await {
                    Ok(()) => "mailbox.credentials_applied",
                    // SSO was turned on after the change was queued: the
                    // cell keeps no passwords then.
                    Err(error) if error.is_external_directory_refusal() => {
                        "mailbox.credentials_skipped_sso"
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            "set_quota" => {
                admin
                    .set_account_quota(object_id, mailbox.quota_bytes)
                    .await?;
                "mailbox.quota_applied"
            }
            "set_display_name" => {
                admin
                    .set_account_description(object_id, mailbox.display_name.as_deref())
                    .await?;
                "mailbox.profile_applied"
            }
            _ => return Err(WorkerError::MissingPayload("action")),
        };
        let mut tx = self.pool.begin().await?;
        // SCIM enable/disable jobs carry the status the mailbox ends in, so
        // the last of several queued changes wins.
        if let Some(status) = job
            .payload
            .get("status")
            .and_then(Value::as_str)
            .filter(|status| matches!(*status, "active" | "disabled"))
        {
            sqlx::query(
                r#"
                UPDATE mailboxes SET status = $3, version = version + 1, updated_at = now()
                WHERE id = $1 AND tenant_id = $2
                  AND status IN ('active', 'disabled') AND status <> $3
                "#,
            )
            .bind(job.resource_id)
            .bind(job.tenant_id)
            .bind(status)
            .execute(&mut *tx)
            .await?;
        }
        self.complete(&mut tx, job, Completion::audited(audit))
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_mailbox(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        let Some(mailbox) = self.load_mailbox(job).await? else {
            return self.finish(job, Completion::silent()).await;
        };
        if let Some(object_id) = mailbox.cell_object_id.as_deref() {
            self.cell_admin(job.tenant_id)
                .await?
                .destroy_account(object_id)
                .await?;
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            r#"
            UPDATE mailboxes SET status = 'deleted', version = version + 1, updated_at = now()
            WHERE id = $1 AND tenant_id = $2
            "#,
        )
        .bind(job.resource_id)
        .bind(job.tenant_id)
        .execute(&mut *tx)
        .await?;
        self.complete(&mut tx, job, Completion::audited("mailbox.deleted"))
            .await?;
        tx.commit().await?;
        Ok(())
    }

    // ------------------------------------------------------------------ usage

    async fn collect_usage(&self, job: &ClaimedJob) -> Result<(), WorkerError> {
        if self.tenant_status(job.tenant_id).await? != "active" {
            return self.finish(job, Completion::silent()).await;
        }
        let admin = match self.cell_admin(job.tenant_id).await {
            Ok(admin) => admin,
            Err(WorkerError::DependencyNotReady) => {
                return self.finish(job, Completion::silent()).await;
            }
            Err(error) => return Err(error),
        };
        // Cells created before metrics existed (or after a master key
        // change) get their metrics credential here; a no-op otherwise.
        let (username, password) = self.secrets.cell_metrics_credential(job.tenant_id);
        if let Err(error) = admin.apply_metrics(&username, &password).await {
            warn!(tenant_id = %job.tenant_id, %error, "cell metrics configuration failed");
        }
        // Cells created before certificate pinning get their identity here.
        if let CellAdmin::Stalwart(_) = &admin
            && let Err(error) = self.pin_cell(job.tenant_id, &admin).await
        {
            warn!(tenant_id = %job.tenant_id, %error, "cell certificate configuration failed");
        }
        // A recreated mail edge container has lost its tenant networks.
        if let Provisioner::Docker(docker) = &self.provisioner
            && let Err(error) = docker.attach_edge(job.tenant_id).await
        {
            warn!(tenant_id = %job.tenant_id, %error, "attaching the mail edge failed");
        }
        self.refresh_dkim_records(job.tenant_id, &admin).await;
        let mailboxes: Vec<(Uuid, String)> = sqlx::query_as(
            r#"
            SELECT id, cell_object_id FROM mailboxes
            WHERE tenant_id = $1 AND status IN ('active', 'disabled') AND cell_object_id IS NOT NULL
            "#,
        )
        .bind(job.tenant_id)
        .fetch_all(&self.pool)
        .await?;
        let object_ids: Vec<String> = mailboxes.iter().map(|(_, object)| object.clone()).collect();
        let usage = admin.account_usage(&object_ids).await?;
        let observed_at = chrono::Utc::now();

        let mut tx = self.pool.begin().await?;
        let mut total = 0_i64;
        for sample in &usage {
            let Some((mailbox_id, _)) = mailboxes
                .iter()
                .find(|(_, object)| object == &sample.cell_object_id)
            else {
                continue;
            };
            total = total.saturating_add(sample.used_bytes);
            insert_sample(
                &mut tx,
                job,
                Some(*mailbox_id),
                "mailbox_storage_bytes",
                sample.used_bytes,
                observed_at,
            )
            .await?;
            // Out-of-order (delayed) observations never overwrite newer ones.
            sqlx::query(
                r#"
                UPDATE mailboxes SET used_bytes = $2, usage_observed_at = $3
                WHERE id = $1 AND (usage_observed_at IS NULL OR usage_observed_at < $3)
                "#,
            )
            .bind(mailbox_id)
            .bind(sample.used_bytes)
            .bind(observed_at)
            .execute(&mut *tx)
            .await?;
        }
        insert_sample(
            &mut tx,
            job,
            None,
            "tenant_storage_bytes",
            total,
            observed_at,
        )
        .await?;

        let soft_limit: Option<(i64, i32)> = sqlx::query_as(
            "SELECT max_storage_bytes, soft_limit_percent FROM tenant_quotas WHERE tenant_id = $1",
        )
        .bind(job.tenant_id)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((max_storage, percent)) = soft_limit {
            let threshold = max_storage / 100 * i64::from(percent);
            let recently_alerted = sqlx::query_scalar::<_, bool>(
                r#"
                SELECT EXISTS (
                    SELECT 1 FROM audit_events
                    WHERE tenant_id = $1 AND action = 'quota.soft_limit_exceeded'
                      AND created_at > now() - interval '24 hours'
                )
                "#,
            )
            .bind(job.tenant_id)
            .fetch_one(&mut *tx)
            .await?;
            if total > threshold && !recently_alerted {
                insert_system_audit(
                    &mut tx,
                    job.tenant_id,
                    &self.worker_id,
                    "quota.soft_limit_exceeded",
                    "tenant_quota",
                    job.tenant_id.to_string(),
                    json!({"usedBytes": total, "softLimitBytes": threshold, "maxBytes": max_storage}),
                )
                .await?;
                warn!(tenant_id = %job.tenant_id, total, threshold, "tenant storage soft limit exceeded");
            }
        }
        self.complete(&mut tx, job, Completion::silent()).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Keep the DKIM records shown to the tenant in step with the keys its
    /// cell signs with. Failures only log: the records are advisory.
    async fn refresh_dkim_records(&self, tenant_id: Uuid, admin: &CellAdmin) {
        let domains: Vec<(Uuid, String, String)> = match sqlx::query_as(
            r#"
            SELECT id, name, cell_object_id FROM domains
            WHERE tenant_id = $1 AND status = 'active' AND cell_object_id IS NOT NULL
            "#,
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await
        {
            Ok(domains) => domains,
            Err(error) => {
                warn!(%tenant_id, %error, "listing domains for DKIM failed");
                return;
            }
        };
        for (domain_id, name, object_id) in domains {
            let records = match admin.dkim_records(&object_id, &name).await {
                Ok(records) => records,
                Err(error) => {
                    warn!(domain = %name, %error, "reading DKIM keys failed");
                    continue;
                }
            };
            let result = async {
                let mut tx = self.pool.begin().await?;
                store_dkim_records(&mut tx, domain_id, &records).await?;
                tx.commit().await
            }
            .await;
            if let Err(error) = result {
                warn!(domain = %name, %error, "storing DKIM keys failed");
            }
        }
    }

    // ---------------------------------------------------------------- helpers

    async fn tenant_slug(&self, tenant_id: Uuid) -> Result<String, WorkerError> {
        sqlx::query_scalar::<_, String>("SELECT slug FROM tenants WHERE id = $1")
            .bind(tenant_id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(WorkerError::TenantNotFound)
    }

    /// The image the tenant's cell runs. A cell is pinned to the default
    /// image when first started; only a cell upgrade changes it after.
    async fn cell_image(&self, tenant_id: Uuid) -> Result<String, WorkerError> {
        sqlx::query_scalar::<_, String>(
            r#"
            WITH pinned AS (
                UPDATE tenants SET cell_image = $2
                WHERE id = $1 AND cell_image IS NULL
                RETURNING cell_image
            )
            SELECT cell_image FROM pinned
            UNION ALL
            SELECT cell_image FROM tenants WHERE id = $1 AND cell_image IS NOT NULL
            "#,
        )
        .bind(tenant_id)
        .bind(self.provisioner.default_image())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(WorkerError::TenantNotFound)
    }

    async fn tenant_status(&self, tenant_id: Uuid) -> Result<String, WorkerError> {
        sqlx::query_scalar::<_, String>("SELECT status FROM tenants WHERE id = $1")
            .bind(tenant_id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(WorkerError::TenantNotFound)
    }

    async fn load_domain(&self, job: &ClaimedJob) -> Result<Option<DomainRow>, WorkerError> {
        let domain_id = job.resource_id.ok_or(WorkerError::MissingResource)?;
        Ok(sqlx::query_as::<_, DomainRow>(
            r#"
            SELECT name, status, verification_token
            FROM domains WHERE id = $1 AND tenant_id = $2
            "#,
        )
        .bind(domain_id)
        .bind(job.tenant_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    async fn load_mailbox(&self, job: &ClaimedJob) -> Result<Option<MailboxRow>, WorkerError> {
        let mailbox_id = job.resource_id.ok_or(WorkerError::MissingResource)?;
        Ok(sqlx::query_as::<_, MailboxRow>(
            r#"
            SELECT domain_id, local_part, display_name, status, quota_bytes, cell_object_id
            FROM mailboxes WHERE id = $1 AND tenant_id = $2 AND status <> 'deleted'
            "#,
        )
        .bind(mailbox_id)
        .bind(job.tenant_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    fn payload_password(&self, job: &ClaimedJob) -> Result<String, WorkerError> {
        let sealed = job
            .payload
            .get("sealedPassword")
            .and_then(Value::as_str)
            .ok_or(WorkerError::MissingPayload("sealedPassword"))?;
        Ok(self
            .secrets
            .open_string(job.tenant_id, MAILBOX_PASSWORD_PURPOSE, sealed)?)
    }

    /// Returns the tenant's cell administrator secret, creating it on first
    /// use. Concurrent creators converge on whichever row is inserted first.
    async fn cell_admin_secret(&self, tenant_id: Uuid) -> Result<String, WorkerError> {
        let existing = self.load_secret(tenant_id).await?;
        let sealed = match existing {
            Some(sealed) => sealed,
            None => {
                let sealed = self.secrets.seal(
                    tenant_id,
                    CELL_ADMIN_PURPOSE,
                    crypto::random_secret()?.as_bytes(),
                )?;
                sqlx::query(
                    r#"
                    INSERT INTO tenant_secrets (tenant_id, purpose, sealed)
                    VALUES ($1, $2, $3) ON CONFLICT DO NOTHING
                    "#,
                )
                .bind(tenant_id)
                .bind(CELL_ADMIN_PURPOSE)
                .bind(&sealed)
                .execute(&self.pool)
                .await?;
                self.load_secret(tenant_id)
                    .await?
                    .ok_or(WorkerError::DependencyNotReady)?
            }
        };
        Ok(self
            .secrets
            .open_string(tenant_id, CELL_ADMIN_PURPOSE, &sealed)?)
    }

    async fn load_secret(&self, tenant_id: Uuid) -> Result<Option<String>, sqlx::Error> {
        sqlx::query_scalar::<_, String>(
            "SELECT sealed FROM tenant_secrets WHERE tenant_id = $1 AND purpose = $2",
        )
        .bind(tenant_id)
        .bind(CELL_ADMIN_PURPOSE)
        .fetch_optional(&self.pool)
        .await
    }

    async fn cell_admin(&self, tenant_id: Uuid) -> Result<CellAdmin, WorkerError> {
        let cell = sqlx::query_as::<_, CellRow>(
            "SELECT provider, status, metadata FROM cells WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(WorkerError::DependencyNotReady)?;
        if cell.status != "ready" {
            return Err(WorkerError::DependencyNotReady);
        }
        match (cell.provider.as_str(), &self.provisioner) {
            ("mock", Provisioner::Mock) => Ok(CellAdmin::Mock),
            ("docker", Provisioner::Docker(docker)) => {
                docker.reach_cell(tenant_id).await?;
                let endpoint = docker
                    .admin_endpoint(&cell.metadata)
                    .ok_or(WorkerError::DependencyNotReady)?;
                let secret = self.cell_admin_secret(tenant_id).await?;
                Ok(CellAdmin::Stalwart(
                    StalwartAdmin::new(&endpoint, CELL_ADMIN_USER, &secret)?
                        .with_token_slot(self.token_slot(tenant_id)),
                ))
            }
            (provider, _) => Err(WorkerError::ProvisionerMismatch(provider.to_owned())),
        }
    }

    /// Completes a job that needs no data-plane change.
    async fn finish(&self, job: &ClaimedJob, completion: Completion) -> Result<(), WorkerError> {
        let mut tx = self.pool.begin().await?;
        self.complete(&mut tx, job, completion).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn complete(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        job: &ClaimedJob,
        completion: Completion,
    ) -> Result<(), WorkerError> {
        let updated = sqlx::query(
            r#"
            UPDATE jobs SET status = 'succeeded', last_error = NULL, payload = '{}'::jsonb,
                locked_at = NULL, locked_by = NULL, updated_at = now()
            WHERE id = $1 AND locked_by = $2 AND status = 'running'
            "#,
        )
        .bind(job.id)
        .bind(&self.worker_id)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        if updated == 0 {
            return Err(WorkerError::LeaseLost);
        }
        if let Some(action) = completion.audit_action {
            let mut metadata = json!({"jobKind": job.kind, "attempt": job.attempts});
            if let (Some(target), Some(extra)) =
                (metadata.as_object_mut(), completion.metadata.as_object())
            {
                target.extend(extra.clone());
            }
            if let Some(resource_id) = job.resource_id {
                metadata["resourceId"] = json!(resource_id);
            }
            insert_system_audit(
                tx,
                job.tenant_id,
                &self.worker_id,
                action,
                "job",
                job.id.to_string(),
                metadata,
            )
            .await?;
        }
        Ok(())
    }

    fn policy(&self, job: &ClaimedJob) -> (i32, i64) {
        if job.kind == "verify_domain" {
            let backoff = (60 * i64::from(job.attempts)).clamp(30, 1800);
            (VERIFY_MAX_ATTEMPTS, backoff)
        } else if job.kind == "apply_sso" {
            (SSO_MAX_ATTEMPTS.min(self.max_attempts), 10)
        } else {
            (
                self.max_attempts,
                2_i64.pow(job.attempts.clamp(1, 8) as u32),
            )
        }
    }

    async fn retry_or_fail(
        &self,
        job: &ClaimedJob,
        process_error: &WorkerError,
    ) -> Result<(), sqlx::Error> {
        let message: String = process_error.to_string().chars().take(1000).collect();
        let (max_attempts, backoff_seconds) = self.policy(job);
        if job.attempts < max_attempts {
            sqlx::query(
                r#"
                UPDATE jobs SET status = 'pending', last_error = $3,
                    locked_at = NULL, locked_by = NULL,
                    available_at = now() + ($4 * interval '1 second'), updated_at = now()
                WHERE id = $1 AND locked_by = $2 AND status = 'running'
                "#,
            )
            .bind(job.id)
            .bind(&self.worker_id)
            .bind(&message)
            .bind(backoff_seconds)
            .execute(&self.pool)
            .await?;
            return Ok(());
        }

        let mut tx = self.pool.begin().await?;
        let updated = sqlx::query(
            r#"
            UPDATE jobs SET status = 'failed', last_error = $3, payload = '{}'::jsonb,
                locked_at = NULL, locked_by = NULL, updated_at = now()
            WHERE id = $1 AND locked_by = $2 AND status = 'running'
            "#,
        )
        .bind(job.id)
        .bind(&self.worker_id)
        .bind(&message)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if updated == 0 {
            return Ok(());
        }
        let resource_update = match job.kind.as_str() {
            "provision_tenant" => Some(
                "UPDATE tenants SET status = 'failed', version = version + 1, updated_at = now() WHERE id = $1 AND status = 'provisioning' AND $2::uuid IS NULL",
            ),
            "verify_domain" | "provision_domain" => Some(
                "UPDATE domains SET status = 'failed', version = version + 1, updated_at = now() WHERE tenant_id = $1 AND id = $2 AND status IN ('pending_verification', 'verified')",
            ),
            "provision_mailbox" => Some(
                "UPDATE mailboxes SET status = 'failed', version = version + 1, updated_at = now() WHERE tenant_id = $1 AND id = $2 AND status = 'provisioning'",
            ),
            _ => None,
        };
        if let Some(statement) = resource_update {
            sqlx::query(statement)
                .bind(job.tenant_id)
                .bind(job.resource_id)
                .execute(&mut *tx)
                .await?;
        }
        // A backup that will not complete, and a restore's safety backup.
        if matches!(job.kind.as_str(), "backup_tenant" | "restore_tenant") {
            sqlx::query(
                r#"
                UPDATE backups SET status = 'failed', error = $4
                WHERE tenant_id = $1 AND status IN ('pending', 'running')
                  AND ((id = $2 AND $5) OR source_job_id = $3)
                "#,
            )
            .bind(job.tenant_id)
            .bind(job.resource_id)
            .bind(job.id)
            .bind(&message)
            .bind(job.kind == "backup_tenant")
            .execute(&mut *tx)
            .await?;
        }
        // A move that cannot finish: back to the old host.
        if matches!(job.kind.as_str(), "move_tenant" | "move_tenant_in") {
            self.roll_back_move(&mut tx, job).await?;
        }
        // A migration whose slice keeps failing.
        if job.kind == "migrate_mailbox" {
            let failed = sqlx::query(
                r#"
                UPDATE mail_migrations
                SET status = 'failed', sealed_password = NULL, error = $3,
                    finished_at = now(), version = version + 1, updated_at = now()
                WHERE tenant_id = $1 AND id = $2 AND status IN ('queued', 'running')
                "#,
            )
            .bind(job.tenant_id)
            .bind(job.resource_id)
            .bind(&message)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if failed > 0 {
                insert_system_audit(
                    &mut tx,
                    job.tenant_id,
                    &self.worker_id,
                    "mailbox.migration_failed",
                    "job",
                    job.id.to_string(),
                    json!({"migrationId": job.resource_id, "error": message}),
                )
                .await?;
            }
        }
        insert_system_audit(
            &mut tx,
            job.tenant_id,
            &self.worker_id,
            "job.failed",
            "job",
            job.id.to_string(),
            json!({"jobKind": job.kind, "attempts": job.attempts, "error": message}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

/// What the mock provisioner backs up: not a real archive.
fn mock_archive(tenant_id: Uuid) -> Vec<u8> {
    format!("starmail mock cell data for tenant {tenant_id}\n").into_bytes()
}

fn mock_runtime(tenant_id: Uuid) -> CellRuntime {
    CellRuntime {
        hostname: format!("stalwart-{}", tenant_id.simple()),
        metadata: json!({"developmentOnly": true}),
    }
}

async fn lock_tenant_status(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
) -> Result<String, WorkerError> {
    sqlx::query_scalar::<_, String>("SELECT status FROM tenants WHERE id = $1 FOR UPDATE")
        .bind(tenant_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(WorkerError::TenantNotFound)
}

async fn store_dkim_records(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    domain_id: Uuid,
    records: &[DkimRecord],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        UPDATE domains SET dkim_records = $2, dkim_observed_at = now()
        WHERE id = $1
        "#,
    )
    .bind(domain_id)
    .bind(sqlx::types::Json(records))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Records the certificate the edge pins in the cell's metadata.
/// The sealing purpose of a host's volume key for a tenant.
pub(crate) fn volume_key_purpose(host: &str) -> String {
    format!("{}:{host}", crate::cellcrypt::KEY_PURPOSE)
}

fn set_fingerprint(runtime: &mut CellRuntime, identity: &CellIdentity) -> Result<(), WorkerError> {
    let fingerprint = identity.fingerprint()?;
    if let Some(metadata) = runtime.metadata.as_object_mut() {
        metadata.insert("tlsFingerprint".to_owned(), Value::from(fingerprint));
    }
    Ok(())
}

async fn upsert_cell(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    provider: &str,
    status: &str,
    runtime: &CellRuntime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        INSERT INTO cells (id, tenant_id, provider, status, hostname, metadata)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (tenant_id) DO UPDATE
        SET provider = EXCLUDED.provider, status = EXCLUDED.status,
            hostname = EXCLUDED.hostname, metadata = EXCLUDED.metadata,
            updated_at = now()
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(provider)
    .bind(status)
    .bind(&runtime.hostname)
    .bind(&runtime.metadata)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn enqueue(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    kind: &str,
    resource_id: Option<Uuid>,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO jobs (id, tenant_id, kind, resource_id) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(tenant_id)
        .bind(kind)
        .bind(resource_id)
        .execute(&mut **tx)
        .await?;
    Ok(id)
}

async fn insert_sample(
    tx: &mut Transaction<'_, Postgres>,
    job: &ClaimedJob,
    mailbox_id: Option<Uuid>,
    metric: &str,
    value: i64,
    observed_at: chrono::DateTime<chrono::Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        INSERT INTO usage_samples (id, tenant_id, mailbox_id, metric, value, observed_at, job_id)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT DO NOTHING
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(job.tenant_id)
    .bind(mailbox_id)
    .bind(metric)
    .bind(value)
    .bind(observed_at)
    .bind(job.id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Record that the cell holds mail-policy `generation` (never going back).
async fn record_policy_applied(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    generation: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        UPDATE tenants
        SET mail_policy_applied_generation = GREATEST(mail_policy_applied_generation, $2)
        WHERE id = $1
        "#,
    )
    .bind(tenant_id)
    .bind(generation)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Record that the cell holds SSO `generation` (never going back).
async fn record_sso_applied(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    generation: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE tenants SET sso_applied_generation = GREATEST(sso_applied_generation, $2) WHERE id = $1",
    )
    .bind(tenant_id)
    .bind(generation)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn insert_system_audit(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    worker_id: &str,
    action: &str,
    resource_type: &str,
    resource_id: String,
    metadata: Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        INSERT INTO audit_events
            (id, tenant_id, actor_id, action, resource_type, resource_id, metadata)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(format!("system:{worker_id}"))
    .bind(action)
    .bind(resource_type)
    .bind(resource_id)
    .bind(metadata)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
enum WorkerError {
    #[error("database operation failed: {0}")]
    Database(#[from] sqlx::Error),
    #[error("the provisioner is disabled")]
    ProvisionerDisabled,
    #[error("unsupported job kind: {0}")]
    UnsupportedJob(String),
    #[error("tenant was not found")]
    TenantNotFound,
    #[error("tenant is not in a state that allows this job")]
    InvalidTenantState,
    #[error("a dependency (cell, domain or account) is not ready yet")]
    DependencyNotReady,
    #[error("DNS verification record is not present yet")]
    VerificationPending,
    #[error("job has no target resource")]
    MissingResource,
    #[error("job payload is missing {0}")]
    MissingPayload(&'static str),
    #[error("the worker lost the job lease")]
    LeaseLost,
    #[error("cell provider {0} does not match the configured provisioner")]
    ProvisionerMismatch(String),
    #[error("cell provisioning failed: {0}")]
    Provisioner(#[from] ProvisionerError),
    #[error("cell administration failed: {0}")]
    CellAdmin(#[from] CellAdminError),
    #[error("secret handling failed: {0}")]
    Crypto(#[from] CryptoError),
    #[error("tenant data key: {0}")]
    TenantKey(#[from] crate::keys::KeyError),
    #[error("{0}")]
    Dns(#[from] DnsError),
    #[error("backups are not configured: set STARMAIL_BACKUP_DIR on the worker")]
    BackupStoreMissing,
    #[error("the cell's online backup failed: {0}")]
    OnlineBackup(String),
    #[error("{0}")]
    Backup(#[from] BackupError),
    #[error("the backup file does not match its recorded digest")]
    BackupDigestMismatch,
    #[error("mail migration: {0}")]
    Migration(String),
    #[error("{0}")]
    CellTls(#[from] crate::cell_tls::CellTlsError),
    #[error("the upgraded cell failed its check: {0}")]
    UpgradeCheck(String),
    #[error(
        "a cell moves through its backup, which the target host must be able to read: \
         configure the S3 backup location, or set STARMAIL_BACKUP_DIR_SHARED=true when \
         every host mounts the same backup directory"
    )]
    MoveNeedsSharedBackups,
}

/// The longest an online backup may take on the cell.
const ONLINE_BACKUP_TIMEOUT: Duration = Duration::from_secs(2 * 3600);

/// A backup written to the store, ready to record.
struct Snapshot {
    stored: StoredBackup,
    sealed_key: String,
    image: Option<String>,
    format: ArchiveFormat,
}

#[derive(Debug, thiserror::Error)]
pub enum WorkerRunError {
    #[error("database operation failed: {0}")]
    Database(#[from] sqlx::Error),
    #[error("provisioner initialization failed: {0}")]
    Provisioner(#[from] ProvisionerError),
    #[error("webhook HTTP client could not be created: {0}")]
    WebhookClient(#[from] reqwest::Error),
    #[error("metrics listener failed: {0}")]
    MetricsListener(std::io::Error),
    #[error(
        "STARMAIL_WORKER_SCOPE=host, but the database role is mapped to {found:?}, not to host {expected}: connect with the host's own role (cell_host_roles)"
    )]
    HostScope {
        expected: String,
        found: Option<String>,
    },
    #[error(
        "STARMAIL_HOST_SEALING_KEY is not host {host}'s current sealing key{}: issue one with POST /v1/platform/cell-hosts/{host}/sealing-key and start the worker with it",
        if *issued { " (a newer one was issued)" } else { " (none was issued)" }
    )]
    HostSealingKey { host: String, issued: bool },
}

/// Drops rate-limit buckets that are full again (indistinguishable from
/// missing ones) and lapsed known-good marks.
async fn prune_rate_limits(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM rate_limit_buckets WHERE full_at < clock_timestamp()")
        .execute(pool)
        .await?;
    sqlx::query(
        "DELETE FROM rate_limit_known_good WHERE seen_at < clock_timestamp() - interval '15 minutes'",
    )
    .execute(pool)
    .await?;
    Ok(())
}
