use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tracing::{info, warn};

use starmail_control_plane::{
    api,
    api::AppState,
    audit_archive::{self, AuditArchiver},
    audit_export,
    auth::Authenticator,
    backup::BackupStore,
    bootstrap,
    config::{Config, DomainVerificationMode, RuntimeMode},
    crypto::SecretBox,
    dns::DomainVerifier,
    keys,
    provisioner::Provisioner,
    worker::Worker,
};

#[tokio::main]
async fn main() {
    // Startup errors are for operators: print the message and its causes,
    // not the Debug form.
    if let Err(error) = run().await {
        let mut message = format!("Error: {error}");
        let mut source = error.source();
        while let Some(cause) = source {
            message.push_str(&format!(": {cause}"));
            source = cause.source();
        }
        eprintln!("{message}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("verify-audit-export") {
        std::process::exit(verify_audit_export(&args[2..]));
    }
    if args.get(1).map(String::as_str) == Some("verify-audit-archive") {
        std::process::exit(verify_audit_archive(&args[2..]));
    }
    dotenvy::dotenv().ok();
    if args.get(1).map(String::as_str) == Some("bootstrap-platform-admin") {
        return bootstrap_platform_admin(&args[2..]).await;
    }
    let config = Config::from_env()?;
    init_tracing(&config.log_format)?;

    let pool = PgPoolOptions::new()
        .max_connections(config.database_max_connections)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&config.database_url)
        .await?;

    if let Some(scope) = &config.host_scope {
        // A host-scoped worker: its role can neither migrate nor read the
        // derivation root. Its own key derives its cells' metrics
        // credentials, the only derived secret it uses. Given a sealing
        // key, it holds no master key: tenant data keys come from grants.
        let secrets = match &scope.sealing_key {
            Some(key) => SecretBox::from_hex(key)?.with_host_grants(&config.cell_host),
            // Warned about once the worker checks its role.
            None => SecretBox::from_keys(&config.master_key, &config.master_key_previous)?,
        };
        let host_key = keys::load_host_key(&scope.key_file)?;
        let worker =
            build_worker(&config, pool, secrets.with_root(&host_key))?.with_host_scope(true);
        tokio::select! {
            result = worker.run() => result?,
            _ = shutdown_signal() => {},
        }
        return Ok(());
    }
    sqlx::migrate!("./migrations").run(&pool).await?;
    let secrets = SecretBox::from_keys(&config.master_key, &config.master_key_previous)?;
    let secrets = keys::load_root(&pool, secrets).await?;
    // A root rotated by another process reaches this one.
    tokio::spawn(keys::follow_roots(pool.clone(), secrets.clone()));
    if secrets.root_is_master_key() {
        tracing::warn!(
            "the derivation root is still the master key: rotate it before giving any cell host \
             its own database role (POST /v1/platform/keys/root/rotate)"
        );
    }

    // LGPD art. 41 § 1: the DPO's contact must be public (`GET /privacy`).
    if !matches!(config.runtime_mode, RuntimeMode::Worker) && !config.privacy.has_dpo_contact() {
        warn!("STARMAIL_DPO_EMAIL is not set: GET /privacy publishes no DPO contact");
    }
    match config.runtime_mode {
        RuntimeMode::Api => {
            let auth = Authenticator::from_config(&config.auth).await?;
            let state = AppState::with_auth(pool, auth, secrets)
                .with_private_webhooks(config.webhooks_allow_private)
                .with_cell_public_url(config.cell_public_url.clone())
                .with_public_api_url(config.public_api_url.clone())
                .with_source_url(config.source_url.clone())
                .with_privacy(config.privacy.clone(), config.retention)
                .with_http_sso_issuers(config.sso_allow_http_issuer)
                .with_metrics_token(config.metrics_token.clone())
                .with_alertmanager_token(config.alertmanager_token.clone())
                .with_insecure_migrations(config.migration_allow_insecure)
                .with_audit_archive(config.audit_archive.is_some())
                .with_cell_images(config.cell_images())
                .with_cell_encryption(config.docker.cell_crypt.is_some())
                .with_mail(
                    config.mail.clone(),
                    config.edge_token.clone(),
                    api_dns(&config)?,
                )
                .with_rate_limits(config.rate_limits.clone());
            serve_api(&config, state).await?;
        }
        RuntimeMode::Worker => {
            spawn_audit_archive(&config, &pool, &secrets)?;
            let worker = build_worker(&config, pool, secrets)?;
            tokio::select! {
                result = worker.run() => result?,
                _ = shutdown_signal() => {},
            }
        }
        RuntimeMode::All => {
            let auth = Authenticator::from_config(&config.auth).await?;
            spawn_audit_archive(&config, &pool, &secrets)?;
            let worker = build_worker(&config, pool.clone(), secrets.clone())?;
            let worker_handle = tokio::spawn(worker.run());
            let state = AppState::with_auth(pool, auth, secrets)
                .with_private_webhooks(config.webhooks_allow_private)
                .with_cell_public_url(config.cell_public_url.clone())
                .with_public_api_url(config.public_api_url.clone())
                .with_source_url(config.source_url.clone())
                .with_privacy(config.privacy.clone(), config.retention)
                .with_http_sso_issuers(config.sso_allow_http_issuer)
                .with_metrics_token(config.metrics_token.clone())
                .with_alertmanager_token(config.alertmanager_token.clone())
                .with_insecure_migrations(config.migration_allow_insecure)
                .with_audit_archive(config.audit_archive.is_some())
                .with_cell_images(config.cell_images())
                .with_cell_encryption(config.docker.cell_crypt.is_some())
                .with_mail(
                    config.mail.clone(),
                    config.edge_token.clone(),
                    api_dns(&config)?,
                )
                .with_rate_limits(config.rate_limits.clone());
            serve_api(&config, state).await?;
            worker_handle.abort();
        }
    }

    Ok(())
}

/// The worker ships the audit log to the archive bucket, when one is set.
fn spawn_audit_archive(
    config: &Config,
    pool: &sqlx::PgPool,
    secrets: &SecretBox,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(archive) = &config.audit_archive {
        let archiver = AuditArchiver::new(pool.clone(), secrets.clone(), archive)?;
        tokio::spawn(archiver.run());
    }
    Ok(())
}

/// `verify-audit-archive <directory> <public-key>...`: check downloaded
/// archive segments offline (every `*.ndjson` in the directory, by name):
/// signatures, numbering and the hash chain. Give every key the archive may
/// be signed with (the `x` values of `GET /v1/audit-export/keys`).
fn verify_audit_archive(args: &[String]) -> i32 {
    let usage = "usage: starmail-control-plane verify-audit-archive <directory> <public-key>...";
    let Some((dir, keys)) = args.split_first().filter(|(_, keys)| !keys.is_empty()) else {
        eprintln!("{usage}");
        return 2;
    };
    let mut parsed = Vec::new();
    for key in keys {
        match audit_export::parse_public_key(key) {
            Some(key) => parsed.push(key),
            None => {
                eprintln!("the public key {key} must be 32 bytes as base64url or hex");
                return 2;
            }
        }
    }
    let mut names: Vec<std::path::PathBuf> = match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "ndjson"))
            .collect(),
        Err(error) => {
            eprintln!("cannot read {dir}: {error}");
            return 2;
        }
    };
    names.sort();
    let mut segments = Vec::with_capacity(names.len());
    for path in names {
        match std::fs::read(&path) {
            Ok(bytes) => segments.push((path.display().to_string(), bytes)),
            Err(error) => {
                eprintln!("cannot read {}: {error}", path.display());
                return 2;
            }
        }
    }
    match audit_archive::verify_archive(&segments, &parsed) {
        Ok(summary) => {
            println!(
                "valid: segments {}-{} ({} files), {} events, head sha256 {}",
                summary.first_segment,
                summary.last_segment,
                summary.segments,
                summary.events,
                summary.head
            );
            0
        }
        Err(error) => {
            eprintln!("INVALID: {error}");
            1
        }
    }
}

/// `verify-audit-export <file> <public-key>`: check a signed audit export
/// offline. The key is the `x` of `GET /v1/audit-export/keys` (or hex).
/// `bootstrap-platform-admin <oidc-subject>`: the first platform
/// administrator of an OIDC deployment (PRODUCTION.md). Needs only
/// `DATABASE_URL`; applies pending migrations first, as the API does.
async fn bootstrap_platform_admin(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let [subject] = args else {
        return Err("usage: starmail-control-plane bootstrap-platform-admin <oidc-subject>".into());
    };
    let database_url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is required")?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&database_url)
        .await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    let binding = bootstrap::platform_admin(&pool, subject).await?;
    println!(
        "platform_admin granted to {}: role binding {binding}",
        subject.trim()
    );
    Ok(())
}

fn verify_audit_export(args: &[String]) -> i32 {
    let [path, key] = args else {
        eprintln!("usage: starmail-control-plane verify-audit-export <file> <public-key>");
        return 2;
    };
    let Some(key) = audit_export::parse_public_key(key) else {
        eprintln!("the public key must be 32 bytes as base64url or hex");
        return 2;
    };
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("cannot read {path}: {error}");
            return 2;
        }
    };
    match audit_export::verify(&bytes, &key) {
        Ok(verified) => {
            println!(
                "valid: tenant {}, {} events, {}, signed by key {}",
                verified.tenant_id,
                verified.event_count,
                match &verified.next {
                    None if verified.complete => "complete".to_owned(),
                    next => format!(
                        "partial (continue with after={})",
                        next.as_deref().unwrap_or("?")
                    ),
                },
                verified.key_id
            );
            0
        }
        Err(error) => {
            eprintln!("INVALID: {error}");
            1
        }
    }
}

/// The resolver the API checks tenants' DNS records with; none (records
/// shown as unchecked) when development accepts every domain.
fn api_dns(config: &Config) -> Result<DomainVerifier, Box<dyn std::error::Error>> {
    Ok(match config.domain_verification {
        DomainVerificationMode::Dns => DomainVerifier::system()?,
        DomainVerificationMode::AcceptAll => DomainVerifier::AcceptAll,
    })
}

fn build_worker(
    config: &Config,
    pool: sqlx::PgPool,
    secrets: SecretBox,
) -> Result<Worker, Box<dyn std::error::Error>> {
    let provisioner = Provisioner::from_config(config.provisioner, &config.docker)?;
    let verifier = match config.domain_verification {
        DomainVerificationMode::Dns => DomainVerifier::system()?,
        DomainVerificationMode::AcceptAll => {
            warn!("STARMAIL_DOMAIN_VERIFICATION=accept-all: domain ownership is NOT verified");
            DomainVerifier::AcceptAll
        }
    };
    let s3 = config
        .backup_s3
        .clone()
        .map(starmail_control_plane::s3::S3Client::new)
        .transpose()?;
    if let Some(client) = &s3 {
        let bucket = client.config();
        info!(
            endpoint = %bucket.endpoint,
            bucket = %bucket.bucket,
            prefix = %bucket.prefix,
            "new backups go to the S3 bucket"
        );
    }
    let backups = BackupStore::configure(config.backup_dir.clone(), s3);
    if let Some(store) = backups.clone() {
        // A store that cannot be written makes every backup fail; say so
        // at start rather than at the first backup, without stopping the
        // worker's other duties.
        tokio::spawn(async move {
            if let Err(error) = store.check_writable().await {
                tracing::error!(%error, "the backup store cannot be written");
            }
        });
    }
    Ok(Worker::new(
        pool,
        config.worker_id.clone(),
        Duration::from_millis(config.worker_poll_ms),
        config.job_max_attempts,
        provisioner,
        secrets,
        verifier,
    )
    .with_usage_interval(Duration::from_secs(config.usage_interval_secs.max(60)))
    .with_private_webhooks(config.webhooks_allow_private)
    .with_webmail_origin(config.webmail_origin.clone())
    .with_backup_store(backups)
    .with_online_backups(config.backup_online)
    .with_shared_backups(config.backup_dir_shared)
    .with_cell_host(config.cell_host.clone())
    .with_netguard_status(config.netguard_status.clone())
    .with_notices(config.notify_relay.clone(), config.public_api_url.clone())
    .with_retention(config.retention, config.audit_archive.is_some())
    .with_metrics_listener(config.metrics_bind.zip(config.metrics_token.clone()))
    .with_migrations(
        config.migration_allow_insecure,
        Duration::from_secs(config.migration_slice_secs),
    ))
}

async fn serve_api(config: &Config, state: AppState) -> Result<(), Box<dyn std::error::Error>> {
    let app = api::router(state);
    let listener = TcpListener::bind(config.bind).await?;
    info!(address = %config.bind, "StarMail control plane listening");
    // The peer address feeds the rate limiter.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

fn init_tracing(format: &str) -> Result<(), Box<dyn std::error::Error>> {
    use tracing_subscriber::{EnvFilter, fmt, prelude::*};

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("starmail_control_plane=info,tower_http=info"));
    let registry = tracing_subscriber::registry().with(filter);

    if format.eq_ignore_ascii_case("json") {
        registry.with(fmt::layer().json()).try_init()?;
    } else {
        registry.with(fmt::layer().pretty()).try_init()?;
    }

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    warn!("shutdown signal received");
}
