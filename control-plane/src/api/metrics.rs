//! `GET /metrics`: the API's Prometheus metrics.
//!
//! Request metrics come from the middleware; the rest is read from the
//! database at scrape time, so one API instance answers for the whole
//! control plane: tenants, the job and webhook queues, alerts, and a set of
//! per-tenant gauges (labels `tenant` = slug and `tenant_id`) for capacity,
//! cell state, backups and legal holds. Worker execution metrics and the
//! cells' own metrics are served by the worker (`STARMAIL_METRICS_BIND`).
//!
//! Per-tenant series: about a dozen per tenant. A database failure is not a
//! scrape failure: the request metrics are still returned, with
//! `starmail_metrics_scrape_error 1`.

use std::time::{Duration, Instant};

use axum::{extract::State, http::HeaderMap, response::Response};
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::metrics::{self, Family};

use super::AppState;

const QUERY_TIMEOUT: Duration = Duration::from_secs(10);
const TENANT_STATUSES: [&str; 5] = ["provisioning", "active", "suspended", "deleting", "failed"];

pub async fn scrape(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = metrics::check(&headers, state.metrics_token.as_deref()) {
        return response;
    }
    let started = Instant::now();
    let mut out = String::with_capacity(16 * 1024);
    Family::gauge(
        &mut out,
        "starmail_build_info",
        "Control plane build; the value is always 1.",
    )
    .sample(&[("version", env!("CARGO_PKG_VERSION"))], 1.0);
    state.http_metrics.render(&mut out);

    let error = match tokio::time::timeout(QUERY_TIMEOUT, database_metrics(&state, &mut out)).await
    {
        Ok(Ok(())) => false,
        Ok(Err(error)) => {
            tracing::warn!(%error, "metrics database query failed");
            true
        }
        Err(_) => {
            tracing::warn!("metrics database query timed out");
            true
        }
    };
    Family::gauge(
        &mut out,
        "starmail_metrics_scrape_error",
        "1 when the database part of this scrape failed.",
    )
    .sample(&[], if error { 1.0 } else { 0.0 });
    Family::gauge(
        &mut out,
        "starmail_metrics_scrape_duration_seconds",
        "Time spent producing this scrape.",
    )
    .sample(&[], started.elapsed().as_secs_f64());
    metrics::respond(out)
}

#[derive(sqlx::FromRow)]
struct TenantRow {
    id: Uuid,
    slug: String,
    status: String,
    plan: String,
    max_storage_bytes: Option<i64>,
    soft_limit_percent: Option<i32>,
    max_mailboxes: Option<i32>,
    storage_used: Option<i64>,
    usage_observed_at: Option<DateTime<Utc>>,
    mailboxes: i64,
    cell_status: Option<String>,
    backup_enabled: bool,
    backup_interval_hours: i32,
    last_backup_age: Option<f64>,
    holds: i64,
    alerts_firing: i64,
}

/// A cell host: id, state, zone, capacity, seconds since a worker checked
/// in, and its cells.
type HostRow = (
    String,
    String,
    Option<String>,
    Option<i32>,
    Option<f64>,
    i64,
);

/// Write into `out` only once every query succeeded, so a failure never
/// leaves half a metric family.
async fn database_metrics(state: &AppState, out: &mut String) -> Result<(), sqlx::Error> {
    let mut body = String::with_capacity(16 * 1024);
    let pool = &state.pool;

    let tenants: Vec<(String, i64)> = sqlx::query_as(
        "SELECT status, count(*) FROM tenants WHERE status <> 'deleted' GROUP BY status",
    )
    .fetch_all(pool)
    .await?;
    let mut family = Family::gauge(&mut body, "starmail_tenants", "Tenants by status.");
    for status in TENANT_STATUSES {
        let count = tenants
            .iter()
            .find(|(name, _)| name == status)
            .map_or(0, |(_, count)| *count);
        family.sample(&[("status", status)], count as f64);
    }

    let queue: Vec<(String, String, i64)> = sqlx::query_as(
        r#"
        SELECT kind, status, count(*) FROM jobs
        WHERE status IN ('pending', 'running')
        GROUP BY kind, status ORDER BY kind, status
        "#,
    )
    .fetch_all(pool)
    .await?;
    let mut family = Family::gauge(
        &mut body,
        "starmail_jobs",
        "Jobs waiting or running, by kind and status.",
    );
    for (kind, status, count) in &queue {
        family.sample(&[("kind", kind), ("status", status)], *count as f64);
    }
    let (oldest, running_longest): (f64, f64) = sqlx::query_as(
        r#"
        SELECT
            COALESCE(EXTRACT(EPOCH FROM now() - min(available_at)
                FILTER (WHERE status = 'pending' AND available_at <= now())), 0)::float8,
            COALESCE(EXTRACT(EPOCH FROM now()
                - min(locked_at) FILTER (WHERE status = 'running')), 0)::float8
        FROM jobs WHERE status IN ('pending', 'running')
        "#,
    )
    .fetch_one(pool)
    .await?;
    Family::gauge(
        &mut body,
        "starmail_jobs_oldest_pending_age_seconds",
        "Age of the oldest job due and not yet started (queue lag).",
    )
    .sample(&[], oldest);
    Family::gauge(
        &mut body,
        "starmail_jobs_longest_running_seconds",
        "How long the oldest running job has been running.",
    )
    .sample(&[], running_longest);
    let failed: Vec<(String, i64)> = sqlx::query_as(
        r#"
        SELECT kind, count(*) FROM jobs
        WHERE status = 'failed' AND updated_at > now() - interval '1 hour'
        GROUP BY kind ORDER BY kind
        "#,
    )
    .fetch_all(pool)
    .await?;
    let mut family = Family::gauge(
        &mut body,
        "starmail_jobs_failed_last_hour",
        "Jobs that ran out of attempts in the last hour, by kind.",
    );
    for (kind, count) in &failed {
        family.sample(&[("kind", kind)], *count as f64);
    }

    let (pending, pending_age, failed_day): (i64, f64, i64) = sqlx::query_as(
        r#"
        SELECT
            count(*) FILTER (WHERE status = 'pending'),
            COALESCE(EXTRACT(EPOCH FROM now()
                - min(created_at) FILTER (WHERE status = 'pending')), 0)::float8,
            count(*) FILTER (WHERE status = 'failed' AND updated_at > now() - interval '1 day')
        FROM webhook_deliveries
        "#,
    )
    .fetch_one(pool)
    .await?;
    Family::gauge(
        &mut body,
        "starmail_webhook_deliveries_pending",
        "Webhook deliveries not yet delivered (including retries).",
    )
    .sample(&[], pending as f64);
    Family::gauge(
        &mut body,
        "starmail_webhook_oldest_pending_age_seconds",
        "Age of the oldest webhook delivery not yet delivered.",
    )
    .sample(&[], pending_age);
    Family::gauge(
        &mut body,
        "starmail_webhook_deliveries_failed_last_day",
        "Webhook deliveries abandoned after every retry in the last day.",
    )
    .sample(&[], failed_day as f64);

    // Security notices by e-mail: waiting (no relay, or a relay that
    // keeps failing) and abandoned.
    let (pending, pending_age, failed_day): (i64, f64, i64) = sqlx::query_as(
        r#"
        SELECT
            count(*) FILTER (WHERE status = 'pending'),
            COALESCE(EXTRACT(EPOCH FROM now()
                - min(created_at) FILTER (WHERE status = 'pending')), 0)::float8,
            count(*) FILTER (WHERE status = 'failed' AND updated_at > now() - interval '1 day')
        FROM notification_emails
        "#,
    )
    .fetch_one(pool)
    .await?;
    Family::gauge(
        &mut body,
        "starmail_notification_emails_pending",
        "Security notice e-mails not yet sent (including retries).",
    )
    .sample(&[], pending as f64);
    Family::gauge(
        &mut body,
        "starmail_notification_email_oldest_pending_age_seconds",
        "Age of the oldest security notice e-mail not yet sent.",
    )
    .sample(&[], pending_age);
    Family::gauge(
        &mut body,
        "starmail_notification_emails_failed_last_day",
        "Security notice e-mails abandoned (refused, or out of retries) in the last day.",
    )
    .sample(&[], failed_day as f64);

    // Cell hosts: whether their workers check in, and how full they are.
    let hosts: Vec<HostRow> = sqlx::query_as(
        r#"
            SELECT h.id, h.state, h.zone, h.capacity,
                   EXTRACT(EPOCH FROM now() - h.last_seen_at)::float8,
                   (SELECT count(*) FROM tenants t
                    WHERE t.cell_host = h.id AND t.status <> 'deleted')
            FROM cell_hosts h ORDER BY h.id
            "#,
    )
    .fetch_all(pool)
    .await?;
    let mut family = Family::gauge(
        &mut body,
        "starmail_cell_host_info",
        "Cell hosts, by state and zone; the value is always 1.",
    );
    for (host, state, zone, _, _, _) in &hosts {
        family.sample(
            &[
                ("host", host),
                ("state", state),
                ("zone", zone.as_deref().unwrap_or("")),
            ],
            1.0,
        );
    }
    let mut family = Family::gauge(
        &mut body,
        "starmail_cell_host_last_seen_age_seconds",
        "Time since a worker of the host last checked in.",
    );
    for (host, _, _, _, age, _) in &hosts {
        if let Some(age) = age {
            family.sample(&[("host", host)], *age);
        }
    }
    let mut family = Family::gauge(
        &mut body,
        "starmail_cell_host_cells",
        "Cells placed on the host.",
    );
    for (host, _, _, _, _, cells) in &hosts {
        family.sample(&[("host", host)], *cells as f64);
    }
    let mut family = Family::gauge(
        &mut body,
        "starmail_cell_host_capacity",
        "The most cells the host takes (hosts with a limit).",
    );
    for (host, _, _, capacity, _, _) in &hosts {
        if let Some(capacity) = capacity {
            family.sample(&[("host", host)], f64::from(*capacity));
        }
    }
    // The tenant network guard on each host, as its workers report it.
    let guards: Vec<(String, Option<f64>, bool)> = sqlx::query_as(
        r#"
            SELECT id, EXTRACT(EPOCH FROM now() - guard_applied_at)::float8,
                   COALESCE(cardinality(guard_resolvers) > 0
                            AND cardinality(cell_resolvers) > 0
                            AND cell_resolvers <@ guard_resolvers, false)
            FROM cell_hosts ORDER BY id
            "#,
    )
    .fetch_all(pool)
    .await?;
    let mut family = Family::gauge(
        &mut body,
        "starmail_cell_host_guard_age_seconds",
        "Time since the host's tenant network guard last applied its rules.",
    );
    for (host, age, _) in &guards {
        if let Some(age) = age {
            family.sample(&[("host", host)], age.max(0.0));
        }
    }
    let mut family = Family::gauge(
        &mut body,
        "starmail_cell_host_guarded",
        "1 when the host's tenant network guard applied its rules lately.",
    );
    for (host, age, _) in &guards {
        let guarded = age.is_some_and(|age| age <= crate::placement::GUARD_FRESH.as_secs_f64());
        family.sample(&[("host", host)], if guarded { 1.0 } else { 0.0 });
    }
    let mut family = Family::gauge(
        &mut body,
        "starmail_cell_host_guard_dns_restricted",
        "1 when cells on the host send DNS only to resolvers the guard allows.",
    );
    for (host, _, restricted) in &guards {
        family.sample(&[("host", host)], if *restricted { 1.0 } else { 0.0 });
    }
    let scoped: Vec<(String, bool)> = sqlx::query_as(
        "SELECT h.id, EXISTS (SELECT 1 FROM cell_host_roles r WHERE r.host = h.id)
         FROM cell_hosts h ORDER BY h.id",
    )
    .fetch_all(&state.pool)
    .await?;
    let mut family = Family::gauge(
        &mut body,
        "starmail_cell_host_database_scoped",
        "1 when the host has its own database role (cell_host_roles), limited to its tenants.",
    );
    for (host, scoped) in &scoped {
        family.sample(&[("host", host)], if *scoped { 1.0 } else { 0.0 });
    }
    let sealing: Vec<(String, bool, Option<bool>, i64)> = sqlx::query_as(
        "SELECT h.id, k.host IS NOT NULL, h.holds_master_key,
                (SELECT count(*) FROM tenant_key_grants g WHERE g.host = h.id)
         FROM cell_hosts h LEFT JOIN cell_host_sealing_keys k ON k.host = h.id ORDER BY h.id",
    )
    .fetch_all(&state.pool)
    .await?;
    let mut family = Family::gauge(
        &mut body,
        "starmail_cell_host_sealing_key",
        "1 when the host was issued a sealing key, so its workers can run without the master key.",
    );
    for (host, issued, _, _) in &sealing {
        family.sample(&[("host", host)], if *issued { 1.0 } else { 0.0 });
    }
    let mut family = Family::gauge(
        &mut body,
        "starmail_cell_host_holds_master_key",
        "1 when the host's workers last reported holding the master key; absent before any reported.",
    );
    for (host, _, holds, _) in &sealing {
        if let Some(holds) = holds {
            family.sample(&[("host", host)], if *holds { 1.0 } else { 0.0 });
        }
    }
    let mut family = Family::gauge(
        &mut body,
        "starmail_cell_host_tenant_key_grants",
        "Tenants whose data key is granted to the host (sealed under its sealing key).",
    );
    for (host, _, _, grants) in &sealing {
        family.sample(&[("host", host)], *grants as f64);
    }
    let (requested, finishing, oldest): (i64, i64, f64) = sqlx::query_as(
        r#"
        SELECT count(*) FILTER (WHERE rotation_requested_at IS NOT NULL),
               count(*) FILTER (WHERE previous_sealed IS NOT NULL),
               COALESCE(EXTRACT(EPOCH FROM now() - min(LEAST(
                   rotation_requested_at,
                   CASE WHEN previous_sealed IS NOT NULL THEN rotated_at END))), 0)::float8
        FROM tenant_keys
        "#,
    )
    .fetch_one(&state.pool)
    .await?;
    let mut family = Family::gauge(
        &mut body,
        "starmail_tenant_data_key_rotations",
        "Tenant data-key rotations: requested (not started) and finishing (previous key still kept).",
    );
    family.sample(&[("state", "requested")], requested as f64);
    family.sample(&[("state", "finishing")], finishing as f64);
    Family::gauge(
        &mut body,
        "starmail_tenant_data_key_rotation_oldest_seconds",
        "Age of the oldest data-key rotation not finished (requested, or its previous key still kept); 0 when none.",
    )
    .sample(&[], oldest);
    Family::gauge(
        &mut body,
        "starmail_derivation_root_is_master_key",
        "1 while the derivation root was never rotated and is a master key: whoever holds the master key derives every tenant's secrets.",
    )
    .sample(&[], if state.secrets.root_is_master_key() { 1.0 } else { 0.0 });
    let (moving, oldest_move): (i64, f64) = sqlx::query_as(
        r#"
        SELECT (SELECT count(*) FROM tenants WHERE cell_host_previous IS NOT NULL),
               COALESCE((SELECT EXTRACT(EPOCH FROM now() - min(created_at)) FROM jobs
                         WHERE kind IN ('move_tenant', 'move_tenant_in')
                           AND status IN ('pending', 'running')), 0)::float8
        "#,
    )
    .fetch_one(pool)
    .await?;
    Family::gauge(
        &mut body,
        "starmail_cell_moves_in_progress",
        "Cells being moved to another host.",
    )
    .sample(&[], moving as f64);
    Family::gauge(
        &mut body,
        "starmail_cell_move_oldest_age_seconds",
        "Age of the oldest unfinished move (its mail is deferred meanwhile).",
    )
    .sample(&[], oldest_move);

    if state.audit_archive {
        // Events not archived yet: everything after the last segment's
        // cursor. Their age is how much of the log a superuser could still
        // rewrite unseen.
        let (pending, oldest, segments, last_shipped): (i64, f64, i64, f64) = sqlx::query_as(
            r#"
            WITH cursor AS (
                SELECT last_txid, last_event_id FROM audit_archive_segments
                ORDER BY seq DESC LIMIT 1
            ), pending AS (
                SELECT e.created_at FROM audit_events e
                WHERE NOT EXISTS (SELECT 1 FROM cursor)
                   OR (e.txid, e.id) > (SELECT last_txid, last_event_id FROM cursor)
            )
            SELECT
                (SELECT count(*) FROM pending),
                COALESCE((SELECT EXTRACT(EPOCH FROM now() - min(created_at)) FROM pending), 0)::float8,
                (SELECT count(*) FROM audit_archive_segments),
                COALESCE((SELECT EXTRACT(EPOCH FROM max(created_at)) FROM audit_archive_segments), 0)::float8
            "#,
        )
        .fetch_one(pool)
        .await?;
        Family::gauge(
            &mut body,
            "starmail_audit_archive_pending_events",
            "Audit events not yet shipped to the write-once archive.",
        )
        .sample(&[], pending as f64);
        Family::gauge(
            &mut body,
            "starmail_audit_archive_oldest_pending_age_seconds",
            "Age of the oldest audit event not yet archived.",
        )
        .sample(&[], oldest);
        Family::gauge(
            &mut body,
            "starmail_audit_archive_segments",
            "Segments shipped to the audit archive.",
        )
        .sample(&[], segments as f64);
        Family::gauge(
            &mut body,
            "starmail_audit_archive_last_segment_timestamp_seconds",
            "When the last audit archive segment was shipped (Unix time, 0 if none).",
        )
        .sample(&[], last_shipped);
        // The scheduled check of the archive against the database.
        let (failures, oldest_unverified, last_verified): (i64, f64, f64) = sqlx::query_as(
            r#"
            SELECT
                (SELECT count(*) FROM audit_archive_segments WHERE verify_error IS NOT NULL),
                COALESCE((SELECT EXTRACT(EPOCH FROM now() - min(created_at))
                          FROM audit_archive_segments WHERE verified_at IS NULL), 0)::float8,
                COALESCE((SELECT EXTRACT(EPOCH FROM max(verified_at)) FROM audit_archive_segments), 0)::float8
            "#,
        )
        .fetch_one(pool)
        .await?;
        Family::gauge(
            &mut body,
            "starmail_audit_archive_verify_failures",
            "Archive segments whose last check found them not matching the database or the bucket.",
        )
        .sample(&[], failures as f64);
        Family::gauge(
            &mut body,
            "starmail_audit_archive_oldest_unverified_age_seconds",
            "Age of the oldest archive segment never checked (0 if none).",
        )
        .sample(&[], oldest_unverified.max(0.0));
        Family::gauge(
            &mut body,
            "starmail_audit_archive_last_verified_timestamp_seconds",
            "When an archive segment was last checked (Unix time, 0 if never).",
        )
        .sample(&[], last_verified);
    }

    let alerts: Vec<(String, String, i64)> = sqlx::query_as(
        r#"
        SELECT audience, severity, count(*) FROM alerts
        WHERE status = 'firing' GROUP BY audience, severity ORDER BY audience, severity
        "#,
    )
    .fetch_all(pool)
    .await?;
    let mut family = Family::gauge(
        &mut body,
        "starmail_alerts_firing",
        "Alerts received from Alertmanager and still firing.",
    );
    for (audience, severity, count) in &alerts {
        family.sample(
            &[("audience", audience), ("severity", severity)],
            *count as f64,
        );
    }

    // Finished migrations are kept; only the live ones are counted by
    // status, so the family stays small.
    let migrations: Vec<(String, i64)> = sqlx::query_as(
        "SELECT status, count(*) FROM mail_migrations WHERE status IN ('queued', 'running') GROUP BY status",
    )
    .fetch_all(pool)
    .await?;
    let failed_migrations: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mail_migrations WHERE status = 'failed' AND finished_at > now() - interval '1 day'",
    )
    .fetch_one(pool)
    .await?;
    let mut family = Family::gauge(
        &mut body,
        "starmail_mail_migrations",
        "Mail migrations queued or running, and failed in the last day.",
    );
    for status in ["queued", "running"] {
        let count = migrations
            .iter()
            .find(|(name, _)| name == status)
            .map_or(0, |(_, count)| *count);
        family.sample(&[("status", status)], count as f64);
    }
    family.sample(&[("status", "failed_last_day")], failed_migrations as f64);

    // Which image the cells run (a fleet mid-upgrade runs two), and the
    // upgrades: one halted, or a cell its rollback could not return,
    // needs an operator.
    let images: Vec<(String, i64)> = sqlx::query_as(
        r#"
        SELECT cell_image, count(*) FROM tenants
        WHERE status IN ('active', 'suspended') AND cell_image IS NOT NULL
        GROUP BY cell_image ORDER BY cell_image
        "#,
    )
    .fetch_all(pool)
    .await?;
    let mut family = Family::gauge(
        &mut body,
        "starmail_cells_by_image",
        "Active and suspended tenant cells, by the image they are pinned to.",
    );
    for (image, count) in &images {
        family.sample(&[("image", image)], *count as f64);
    }
    if state.cell_encryption {
        let (encrypted, plain): (i64, i64) = sqlx::query_as(
            r#"
            SELECT count(*) FILTER (WHERE c.metadata->>'volumeEncryption' = 'luks2'),
                   count(*) FILTER (WHERE c.metadata->>'volumeEncryption' IS DISTINCT FROM 'luks2')
            FROM tenants t JOIN cells c ON c.tenant_id = t.id AND c.provider = 'docker'
            WHERE t.status IN ('active', 'suspended')
            "#,
        )
        .fetch_one(pool)
        .await?;
        let mut family = Family::gauge(
            &mut body,
            "starmail_cell_volumes",
            "Tenant cells by data volume encryption (reported with STARMAIL_CELL_ENCRYPTION=luks).",
        );
        family.sample(&[("encryption", "luks2")], encrypted as f64);
        family.sample(&[("encryption", "none")], plain as f64);
    }
    let upgrades: Vec<(String, i64)> =
        sqlx::query_as("SELECT status, count(*) FROM cell_upgrades GROUP BY status")
            .fetch_all(pool)
            .await?;
    let mut family = Family::gauge(
        &mut body,
        "starmail_cell_upgrades",
        "Cell upgrades, by status.",
    );
    for status in [
        "canary",
        "awaiting_promotion",
        "rolling",
        "completed",
        "halted",
        "rolling_back",
        "rolled_back",
    ] {
        let count = upgrades
            .iter()
            .find(|(name, _)| name == status)
            .map_or(0, |(_, count)| *count);
        family.sample(&[("status", status)], count as f64);
    }
    // A cell left on neither image: the latest attempt for each live
    // tenant, so a later successful rollback or upgrade clears it.
    let stranded: i64 = sqlx::query_scalar(
        r#"
        SELECT count(*) FROM (
            SELECT DISTINCT ON (c.tenant_id) c.status
            FROM cell_upgrade_cells c JOIN tenants t ON t.id = c.tenant_id
            WHERE t.status IN ('active', 'suspended')
            ORDER BY c.tenant_id, c.updated_at DESC
        ) latest WHERE status = 'rollback_failed'
        "#,
    )
    .fetch_one(pool)
    .await?;
    Family::gauge(
        &mut body,
        "starmail_cell_upgrade_rollback_failed_cells",
        "Cells an upgrade could not return to their previous image.",
    )
    .sample(&[], stranded as f64);

    let rows = sqlx::query_as::<_, TenantRow>(
        r#"
        SELECT t.id, t.slug, t.status, t.plan,
               q.max_storage_bytes, q.soft_limit_percent, q.max_mailboxes,
               usage.value AS storage_used, usage.observed_at AS usage_observed_at,
               (SELECT count(*) FROM mailboxes m
                 WHERE m.tenant_id = t.id AND m.status NOT IN ('deleted', 'deleting')) AS mailboxes,
               c.status AS cell_status,
               COALESCE((t.backup_policy->>'enabled')::boolean, false) AS backup_enabled,
               COALESCE((t.backup_policy->>'intervalHours')::int, 24) AS backup_interval_hours,
               (SELECT EXTRACT(EPOCH FROM now() - max(b.completed_at))::float8 FROM backups b
                 WHERE b.tenant_id = t.id AND b.status = 'completed') AS last_backup_age,
               (SELECT count(*) FROM legal_holds h
                 WHERE h.tenant_id = t.id AND h.released_at IS NULL) AS holds,
               (SELECT count(*) FROM alerts a
                 WHERE a.tenant_id = t.id AND a.status = 'firing' AND a.audience = 'tenant')
                 AS alerts_firing
        FROM tenants t
        LEFT JOIN tenant_quotas q ON q.tenant_id = t.id
        LEFT JOIN cells c ON c.tenant_id = t.id
        LEFT JOIN LATERAL (
            SELECT s.value, s.observed_at FROM usage_samples s
            WHERE s.tenant_id = t.id AND s.metric = 'tenant_storage_bytes'
            ORDER BY s.observed_at DESC LIMIT 1
        ) usage ON true
        WHERE t.status <> 'deleted'
        ORDER BY t.slug
        "#,
    )
    .fetch_all(pool)
    .await?;
    write_tenant_metrics(&mut body, &rows);

    out.push_str(&body);
    Ok(())
}

fn write_tenant_metrics(out: &mut String, rows: &[TenantRow]) {
    let ids: Vec<String> = rows.iter().map(|row| row.id.to_string()).collect();
    let labels = |index: usize| {
        [
            ("tenant", rows[index].slug.as_str()),
            ("tenant_id", ids[index].as_str()),
        ]
    };

    let mut family = Family::gauge(
        out,
        "starmail_tenant_info",
        "One series per tenant with its status and plan; the value is always 1.",
    );
    for (index, row) in rows.iter().enumerate() {
        let [tenant, tenant_id] = labels(index);
        family.sample(
            &[
                tenant,
                tenant_id,
                ("status", &row.status),
                ("plan", &row.plan),
            ],
            1.0,
        );
    }

    type Getter = fn(&TenantRow) -> Option<f64>;
    let gauges: [(&str, &str, Getter); 12] = [
        (
            "starmail_tenant_storage_used_bytes",
            "Storage used by the tenant at the last usage collection.",
            |row| row.storage_used.map(|value| value as f64),
        ),
        (
            "starmail_tenant_storage_limit_bytes",
            "The tenant's storage quota.",
            |row| row.max_storage_bytes.map(|value| value as f64),
        ),
        (
            "starmail_tenant_storage_soft_limit_bytes",
            "Storage above which the tenant is warned (soft limit).",
            |row| Some((row.max_storage_bytes? / 100 * i64::from(row.soft_limit_percent?)) as f64),
        ),
        (
            "starmail_tenant_usage_observed_timestamp_seconds",
            "When the tenant's usage was last collected (Unix time).",
            |row| row.usage_observed_at.map(|at| at.timestamp() as f64),
        ),
        (
            "starmail_tenant_mailboxes",
            "Mailboxes of the tenant, deleted ones excluded.",
            |row| Some(row.mailboxes as f64),
        ),
        (
            "starmail_tenant_mailbox_limit",
            "The tenant's mailbox quota.",
            |row| row.max_mailboxes.map(f64::from),
        ),
        (
            "starmail_tenant_cell_ready",
            "1 when the tenant's cell is ready, 0 otherwise (absent without a cell).",
            |row| {
                row.cell_status
                    .as_deref()
                    .map(|status| if status == "ready" { 1.0 } else { 0.0 })
            },
        ),
        (
            "starmail_tenant_backup_enabled",
            "1 when scheduled backups are enabled for the tenant.",
            |row| Some(if row.backup_enabled { 1.0 } else { 0.0 }),
        ),
        (
            "starmail_tenant_backup_interval_seconds",
            "The tenant's scheduled backup interval.",
            |row| Some(f64::from(row.backup_interval_hours) * 3600.0),
        ),
        (
            "starmail_tenant_last_backup_age_seconds",
            "Time since the tenant's last completed backup (absent without one).",
            |row| row.last_backup_age,
        ),
        (
            "starmail_tenant_legal_holds_active",
            "Legal holds in force for the tenant.",
            |row| Some(row.holds as f64),
        ),
        (
            "starmail_tenant_alerts_firing",
            "Tenant-facing alerts firing for the tenant.",
            |row| Some(row.alerts_firing as f64),
        ),
    ];
    for (name, help, get) in gauges {
        let mut family = Family::gauge(out, name, help);
        for (index, row) in rows.iter().enumerate() {
            if let Some(value) = get(row) {
                family.sample(&labels(index), value);
            }
        }
    }
}
