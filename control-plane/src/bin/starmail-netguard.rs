//! Keeps tenant networks away from the host and private networks: see
//! `starmail_control_plane::netguard`. Runs in the host's network namespace
//! with CAP_NET_ADMIN.

use starmail_control_plane::netguard::{self, GuardConfig};

#[tokio::main]
async fn main() {
    let json = std::env::var("RUST_LOG_FORMAT").is_ok_and(|format| format == "json");
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "starmail_control_plane=info".into());
    if json {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
    let config = match GuardConfig::from_env() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("Error: {error}");
            std::process::exit(1);
        }
    };
    if std::env::args().nth(1).as_deref() == Some("print") {
        print!("{}", netguard::ruleset(&config));
        return;
    }
    if let Err(error) = netguard::run(config).await {
        eprintln!("Error: {error}");
        std::process::exit(1);
    }
}
