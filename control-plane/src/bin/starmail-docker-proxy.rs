//! The worker's only path to the Docker daemon: see
//! `starmail_control_plane::docker_proxy`.

use starmail_control_plane::docker_proxy::{self, ProxyConfig};
use tokio::net::TcpListener;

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
    let config = match ProxyConfig::from_env() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("Error: {error}");
            std::process::exit(1);
        }
    };
    let listener = match TcpListener::bind(config.bind).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("Error: cannot listen on {}: {error}", config.bind);
            std::process::exit(1);
        }
    };
    tracing::info!(
        address = %config.bind,
        images = ?config.policy.images,
        peers = ?config.policy.peers,
        "docker proxy listening"
    );
    docker_proxy::serve(listener, config.upstream, config.policy).await;
}
