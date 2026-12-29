//! Per-tenant encryption at rest for cell data volumes: see
//! `starmail_control_plane::cellcrypt`. Runs on the cell host with the
//! privileges dm-crypt, loop devices and mounts need.

use starmail_control_plane::cellcrypt::{self, ServerConfig};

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
    let config = match ServerConfig::from_env() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("Error: {error}");
            std::process::exit(1);
        }
    };
    if let Err(error) = cellcrypt::serve(config).await {
        eprintln!("Error: {error}");
        std::process::exit(1);
    }
}
