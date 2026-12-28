//! Tenant network egress guard.
//!
//! Tenant cells run on their own Docker bridge networks. Docker keeps those
//! networks apart from each other, but not from the host: a cell could reach
//! the bridge gateway, every host service listening on all interfaces,
//! ports published on them, and private networks the host routes to.
//!
//! Tenant networks therefore take their subnets from one pool
//! (`STARMAIL_TENANT_SUBNETS`, a /28 each), and `starmail-netguard`, run in
//! the host's network namespace, keeps an nftables table that drops traffic
//! from the pool:
//!
//! - to the host itself, except DNS;
//! - to private, loopback, link-local, shared, multicast and reserved
//!   addresses, except other addresses in the pool (the worker and the edge
//!   on the tenant's own network; Docker still isolates one tenant network
//!   from another), DNS, and `STARMAIL_TENANT_EGRESS_ALLOW`;
//! - but never replies to connections made to the cell.
//!
//! The table is its own (`inet starmail_netguard`), replaced atomically and
//! re-applied periodically, and left in place when the guard stops: the
//! guard fails closed. nftables and iptables (Docker's) tables are evaluated
//! independently, so a drop here holds whatever Docker accepts.

use std::{fmt, net::Ipv4Addr, str::FromStr, time::Duration};

use tokio::{io::AsyncWriteExt, process::Command};
use tracing::{error, info};

/// The prefix length of one tenant network.
pub const TENANT_PREFIX: u8 = 28;
/// The nftables table the guard owns.
pub const TABLE: &str = "starmail_netguard";

/// An IPv4 network in CIDR notation, normalized to its network address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Net {
    pub address: Ipv4Addr,
    pub prefix: u8,
}

impl Ipv4Net {
    fn mask(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(prefix))
        }
    }

    fn start(&self) -> u32 {
        u32::from(self.address)
    }

    fn end(&self) -> u32 {
        self.start() | !Self::mask(self.prefix)
    }

    /// `other` lies entirely within this network.
    pub fn contains_net(&self, other: &Ipv4Net) -> bool {
        other.prefix >= self.prefix && other.start() & Self::mask(self.prefix) == self.start()
    }

    fn overlaps(&self, other: &Ipv4Net) -> bool {
        self.start() <= other.end() && other.start() <= self.end()
    }
}

impl FromStr for Ipv4Net {
    type Err = String;

    /// `a.b.c.d/n`; host bits must be zero.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = value
            .trim()
            .split_once('/')
            .ok_or_else(|| format!("{value} is not in CIDR notation"))?;
        let address: Ipv4Addr = address
            .parse()
            .map_err(|_| format!("{value} is not an IPv4 network"))?;
        let prefix: u8 = prefix
            .parse()
            .ok()
            .filter(|prefix| *prefix <= 32)
            .ok_or_else(|| format!("{value} has an invalid prefix length"))?;
        if u32::from(address) & !Self::mask(prefix) != 0 {
            return Err(format!("{value} has host bits set"));
        }
        Ok(Self { address, prefix })
    }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

/// Addresses no tenant may open connections to, outside its own pool.
const PRIVATE: [&str; 10] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/3",
];

/// The pool tenant network subnets come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantSubnets {
    pool: Ipv4Net,
}

impl TenantSubnets {
    /// A pool of at least one tenant network, inside private address space
    /// (so the rule that tenants may reach the pool opens nothing public).
    pub fn parse(value: &str) -> Result<Self, String> {
        let pool: Ipv4Net = value.parse()?;
        if pool.prefix > TENANT_PREFIX {
            return Err(format!(
                "{value} is smaller than one tenant network (/{TENANT_PREFIX})"
            ));
        }
        let private = [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
        ];
        if !private.iter().any(|range| {
            range
                .parse::<Ipv4Net>()
                .is_ok_and(|range| range.contains_net(&pool))
        }) {
            return Err(format!("{value} is not private address space"));
        }
        Ok(Self { pool })
    }

    pub fn pool(&self) -> Ipv4Net {
        self.pool
    }

    /// How many tenant networks fit.
    pub fn slots(&self) -> u32 {
        1 << (TENANT_PREFIX - self.pool.prefix)
    }

    /// The `index`th tenant subnet (wrapping).
    pub fn subnet(&self, index: u32) -> Ipv4Net {
        let offset = (index % self.slots()) << (32 - u32::from(TENANT_PREFIX));
        Ipv4Net {
            address: Ipv4Addr::from(self.pool.start() + offset),
            prefix: TENANT_PREFIX,
        }
    }

    /// Where a tenant's search for a free subnet starts: spread by its id,
    /// so tenants rarely collide.
    pub fn first_slot(&self, tenant_id: uuid::Uuid) -> u32 {
        let bytes = tenant_id.as_bytes();
        let mixed = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]])
            ^ u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        mixed % self.slots()
    }

    /// `subnet` (CIDR text) is a network inside the pool.
    pub fn contains(&self, subnet: &str) -> bool {
        subnet
            .parse::<Ipv4Net>()
            .is_ok_and(|subnet| self.pool.contains_net(&subnet))
    }
}

/// The guard's configuration.
#[derive(Debug, Clone)]
pub struct GuardConfig {
    pub subnets: TenantSubnets,
    /// Private destinations tenants may still reach (an internal relay,
    /// an identity provider on a private address).
    pub allow: Vec<Ipv4Net>,
    pub interval: Duration,
}

impl GuardConfig {
    pub fn from_env() -> Result<Self, String> {
        let var = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let subnets = TenantSubnets::parse(
            &var("STARMAIL_TENANT_SUBNETS").ok_or("STARMAIL_TENANT_SUBNETS is required")?,
        )
        .map_err(|error| format!("STARMAIL_TENANT_SUBNETS: {error}"))?;
        let allow = var("STARMAIL_TENANT_EGRESS_ALLOW")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                entry
                    .parse()
                    .map_err(|error| format!("STARMAIL_TENANT_EGRESS_ALLOW: {error}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let interval = var("STARMAIL_NETGUARD_INTERVAL_SECS")
            .map(|value| value.parse::<u64>())
            .transpose()
            .map_err(|_| "STARMAIL_NETGUARD_INTERVAL_SECS is not a number")?
            .unwrap_or(30)
            .max(5);
        Ok(Self {
            subnets,
            allow,
            interval: Duration::from_secs(interval),
        })
    }
}

fn set(name: &str, elements: &[String]) -> String {
    let mut text = format!("    set {name} {{\n        type ipv4_addr\n        flags interval\n");
    if !elements.is_empty() {
        text.push_str(&format!(
            "        elements = {{ {} }}\n",
            elements.join(", ")
        ));
    }
    text.push_str("    }\n");
    text
}

/// The nftables script that replaces the guard's table, atomically.
pub fn ruleset(config: &GuardConfig) -> String {
    let pool = config.subnets.pool().to_string();
    // Interval sets refuse overlapping elements: the pool is listed apart.
    let private: Vec<String> = PRIVATE.iter().map(|range| (*range).to_owned()).collect();
    let allow: Vec<String> = config
        .allow
        .iter()
        .filter(|net| !config.subnets.pool().overlaps(net))
        .map(ToString::to_string)
        .collect();
    let mut script =
        format!("table inet {TABLE} {{}}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n");
    script.push_str(&set("tenants", &[pool]));
    script.push_str(&set("private", &private));
    script.push_str(&set("allowed", &allow));
    script.push_str(
        r#"    chain tenant_egress {
        ct state established,related return
        ip daddr @tenants return
        ip daddr @allowed return
        meta l4proto { tcp, udp } th dport 53 return
        ip daddr @private counter drop
    }
    chain tenant_to_host {
        ct state established,related return
        meta l4proto { tcp, udp } th dport 53 return
        counter drop
    }
    chain forward {
        type filter hook forward priority filter - 10; policy accept;
        ip saddr @tenants jump tenant_egress
    }
    chain input {
        type filter hook input priority filter - 10; policy accept;
        ip saddr @tenants jump tenant_to_host
    }
}
"#,
    );
    script
}

/// Applies the ruleset with `nft -f -`.
pub async fn apply(script: &str) -> Result<(), String> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|error| format!("cannot run nft: {error}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .await
            .map_err(|error| format!("writing to nft failed: {error}"))?;
    }
    let output = child
        .wait_with_output()
        .await
        .map_err(|error| format!("nft failed: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "nft refused the ruleset: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

/// Applies the ruleset now and again every interval, forever. The first
/// failure is returned, so a guard that cannot work does not look healthy.
pub async fn run(config: GuardConfig) -> Result<(), String> {
    let script = ruleset(&config);
    apply(&script).await?;
    info!(
        pool = %config.subnets.pool(),
        allow = ?config.allow.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "tenant network guard applied"
    );
    let mut interval = tokio::time::interval(config.interval);
    interval.tick().await;
    loop {
        interval.tick().await;
        // Re-applied in case something flushed the ruleset.
        if let Err(cause) = apply(&script).await {
            error!(error = %cause, "re-applying the tenant network guard failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks_parse_and_contain() {
        let pool: Ipv4Net = "10.240.0.0/12".parse().unwrap();
        assert!(pool.contains_net(&"10.255.255.240/28".parse().unwrap()));
        assert!(!pool.contains_net(&"10.239.255.240/28".parse().unwrap()));
        assert!(!pool.contains_net(&"10.0.0.0/8".parse().unwrap()), "larger");
        for bad in [
            "10.240.0.1/12",
            "10.240.0.0",
            "10.240.0.0/33",
            "x/8",
            "::1/128",
        ] {
            assert!(bad.parse::<Ipv4Net>().is_err(), "{bad}");
        }
    }

    #[test]
    fn the_pool_hands_out_private_slash_28s() {
        let subnets = TenantSubnets::parse("10.240.0.0/12").unwrap();
        assert_eq!(subnets.slots(), 1 << 16);
        assert_eq!(subnets.subnet(0).to_string(), "10.240.0.0/28");
        assert_eq!(subnets.subnet(1).to_string(), "10.240.0.16/28");
        assert_eq!(subnets.subnet(65_535).to_string(), "10.255.255.240/28");
        assert_eq!(subnets.subnet(65_536), subnets.subnet(0), "wraps");
        assert!(subnets.contains("10.250.1.32/28"));
        assert!(!subnets.contains("172.18.0.0/16"));
        assert!(!subnets.contains("10.240.0.0/8"));
        let tenant = uuid::Uuid::now_v7();
        assert!(subnets.first_slot(tenant) < subnets.slots());
        for bad in ["8.8.0.0/16", "10.240.0.0/29", "0.0.0.0/0", "10.0.0.0/7"] {
            assert!(TenantSubnets::parse(bad).is_err(), "{bad}");
        }
        assert!(TenantSubnets::parse("192.168.240.0/28").is_ok());
    }

    #[test]
    fn the_ruleset_drops_host_and_private_traffic_from_tenants() {
        let config = GuardConfig {
            subnets: TenantSubnets::parse("10.240.0.0/12").unwrap(),
            allow: vec![
                "192.168.10.5/32".parse().unwrap(),
                "10.241.0.0/16".parse().unwrap(),
            ],
            interval: Duration::from_secs(30),
        };
        let script = ruleset(&config);
        assert!(
            script.starts_with(
                "table inet starmail_netguard {}\ndelete table inet starmail_netguard\n"
            )
        );
        assert!(script.contains("elements = { 10.240.0.0/12 }"));
        assert!(script.contains("192.168.0.0/16"));
        assert!(
            script.contains("elements = { 192.168.10.5/32 }"),
            "{script}"
        );
        assert!(!script.contains("10.241.0.0/16"), "inside the pool already");
        let egress = script.split("chain tenant_egress").nth(1).unwrap();
        let order: Vec<usize> = [
            "established,related return",
            "@tenants return",
            "@allowed return",
            "dport 53 return",
            "@private counter drop",
        ]
        .iter()
        .map(|rule| egress.find(rule).unwrap_or_else(|| panic!("{rule}")))
        .collect();
        assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{order:?}");
        assert!(script.contains("hook input priority filter - 10; policy accept;"));
        assert!(script.contains("ip saddr @tenants jump tenant_to_host"));
        // Without exceptions the set is declared empty.
        let bare = ruleset(&GuardConfig {
            allow: Vec::new(),
            ..config
        });
        assert!(
            bare.contains("set allowed {\n        type ipv4_addr\n        flags interval\n    }")
        );
    }
}
