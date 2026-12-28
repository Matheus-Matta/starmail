//! `starmail-edge`: the public SMTP endpoint that routes inbound mail to
//! tenant cells. See `starmail_control_plane::edge`.

use std::sync::Arc;

use starmail_control_plane::edge::{self, EdgeConfig, Routes};
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if std::env::var("RUST_LOG_FORMAT").as_deref() == Ok("json") {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
    let config = Arc::new(EdgeConfig::from_env()?);
    let routes = Arc::new(Routes::default());
    let listener = TcpListener::bind(config.bind).await?;
    info!(
        bind = %config.bind,
        hostname = %config.hostname,
        starttls = config.tls.is_some(),
        "mail edge listening"
    );
    tokio::spawn(edge::refresh_routes(config.clone(), routes.clone()));
    tokio::select! {
        result = edge::serve(listener, config, routes) => result?,
        _ = tokio::signal::ctrl_c() => info!("mail edge stopping"),
    }
    Ok(())
}
