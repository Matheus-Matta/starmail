//! Cells across several hosts.
//!
//! Each host runs its own workers (`STARMAIL_CELL_HOST`), which check in
//! here, and its own mail edge. A tenant's cell is placed on one host when
//! the tenant is created: the active host, seen lately and below its
//! capacity, with the fewest cells. Only that host's workers claim the
//! tenant's jobs (see `worker::claim_job`).

use std::time::Duration;

use sqlx::{PgPool, Postgres, Transaction};

/// The host of a single-host deployment, and of cells placed before hosts
/// were named.
pub const DEFAULT_HOST: &str = "default";
/// A host whose workers have not checked in for this long gets no new cells.
pub const ONLINE_WINDOW: Duration = Duration::from_secs(120);
/// A guard that applied its rules this recently counts as running: it
/// re-applies every 30 s and a worker reports it at most 30 s later. The
/// same window as `ONLINE_WINDOW`, which the host queries share.
pub const GUARD_FRESH: Duration = ONLINE_WINDOW;
/// How often a worker records that its host is alive.
const CHECK_IN_EVERY: Duration = Duration::from_secs(30);
/// Placements are made one at a time, so capacities hold.
const PLACEMENT_LOCK: i64 = 0x5354_4152_504c_4143;

/// `[a-z0-9][a-z0-9-]{0,62}`, as `cell_hosts.id` and `cell_hosts.zone`.
pub fn valid_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// What a worker reports about its host with each check-in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostReport {
    /// The tenant network guard's last status on this host, if any.
    pub guard: Option<crate::netguard::GuardStatus>,
    /// The resolvers cells on this host are given; `None` without Docker.
    pub cell_resolvers: Option<Vec<String>>,
    /// The reporting worker holds the master key (it was not started with
    /// a host sealing key).
    pub holds_master_key: bool,
}

impl HostReport {
    /// Reads the guard's status file (`STARMAIL_NETGUARD_STATUS`). A file
    /// that cannot be read reports no guard, so the host shows unguarded.
    pub fn read(
        status_path: Option<&std::path::Path>,
        cell_resolvers: Option<Vec<String>>,
        holds_master_key: bool,
    ) -> Self {
        let guard = status_path.and_then(|path| match crate::netguard::read_status(path) {
            Ok(status) => status,
            Err(error) => {
                tracing::warn!(%error, path = %path.display(), "cannot read the tenant network guard status");
                None
            }
        });
        Self {
            guard,
            cell_resolvers,
            holds_master_key,
        }
    }
}

/// Record that `host` has a live worker, with what it reports. The row is
/// created on the first check-in (active, no capacity limit); afterwards it
/// is written at most every 30 seconds, unless `force`.
pub async fn check_in(
    pool: &PgPool,
    host: &str,
    worker_id: &str,
    force: bool,
    report: &HostReport,
) -> Result<(), sqlx::Error> {
    // The guard's age, not its time: the database's clock decides.
    let guard_age = report
        .guard
        .as_ref()
        .map(|guard| guard.age_secs().min(10 * 365 * 86_400) as f64);
    let guard_resolvers = report.guard.as_ref().map(|guard| guard.resolvers.clone());
    sqlx::query(
        r#"
        INSERT INTO cell_hosts (id, last_seen_at, last_worker, guard_applied_at,
                                guard_resolvers, cell_resolvers, holds_master_key)
        VALUES ($1, now(), $2, now() - make_interval(secs => $5), $6, $7, $8)
        ON CONFLICT (id) DO UPDATE
            SET last_seen_at = now(), last_worker = EXCLUDED.last_worker,
                guard_applied_at = EXCLUDED.guard_applied_at,
                guard_resolvers = EXCLUDED.guard_resolvers,
                cell_resolvers = EXCLUDED.cell_resolvers,
                holds_master_key = EXCLUDED.holds_master_key
            WHERE $3 OR cell_hosts.last_seen_at IS NULL
               OR cell_hosts.last_seen_at < now() - make_interval(secs => $4)
        "#,
    )
    .bind(host)
    .bind(worker_id)
    .bind(force)
    .bind(CHECK_IN_EVERY.as_secs_f64())
    .bind(guard_age)
    .bind(guard_resolvers)
    .bind(&report.cell_resolvers)
    .bind(report.holds_master_key)
    .execute(pool)
    .await?;
    Ok(())
}

/// What a placement may choose from.
#[derive(Debug, Default, Clone)]
pub struct Constraints<'a> {
    /// Only this host (it must still be able to take the cell).
    pub host: Option<&'a str>,
    /// Only hosts of this zone.
    pub zone: Option<&'a str>,
    /// Never this host (the one a cell moves away from).
    pub exclude: Option<&'a str>,
}

/// The outcome of a placement.
#[derive(Debug, PartialEq, Eq)]
pub enum Placement {
    /// Place the cell on this host.
    Host(String),
    /// No host is registered yet: the first worker to claim the tenant's
    /// first job takes it (a single-host deployment starting up).
    Unregistered,
    /// Hosts exist, but none can take the cell now.
    NoCapacity,
}

/// Choose the host for one more cell. Takes a lock held until `tx` ends,
/// so two placements never both take a host's last place; the caller
/// records the choice (`tenants.cell_host`) in the same transaction.
pub async fn choose(
    tx: &mut Transaction<'_, Postgres>,
    constraints: &Constraints<'_>,
) -> Result<Placement, sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(PLACEMENT_LOCK)
        .execute(&mut **tx)
        .await?;
    let registered: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM cell_hosts)")
        .fetch_one(&mut **tx)
        .await?;
    if !registered {
        return Ok(Placement::Unregistered);
    }
    let chosen: Option<String> = sqlx::query_scalar(
        r#"
        WITH load AS (
            SELECT h.id, h.capacity,
                   (SELECT count(*) FROM tenants t
                    WHERE t.cell_host = h.id AND t.status <> 'deleted') AS cells
            FROM cell_hosts h
            WHERE h.state = 'active'
              AND h.last_seen_at > now() - make_interval(secs => $1)
              AND ($2::text IS NULL OR h.id = $2)
              AND ($3::text IS NULL OR h.zone = $3)
              AND ($4::text IS NULL OR h.id <> $4)
        )
        SELECT id FROM load
        WHERE capacity IS NULL OR cells < capacity
        ORDER BY cells, id
        LIMIT 1
        "#,
    )
    .bind(ONLINE_WINDOW.as_secs_f64())
    .bind(constraints.host)
    .bind(constraints.zone)
    .bind(constraints.exclude)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(chosen.map_or(Placement::NoCapacity, Placement::Host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_ids() {
        assert!(valid_id("default"));
        assert!(valid_id("host-a"));
        assert!(valid_id("3"));
        assert!(!valid_id(""));
        assert!(!valid_id("-a"));
        assert!(!valid_id("Host"));
        assert!(!valid_id("a_b"));
        assert!(!valid_id("a.b"));
        assert!(!valid_id(&"a".repeat(64)));
        assert!(valid_id(&"a".repeat(63)));
    }
}
