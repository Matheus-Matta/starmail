//! `starmail-edge`: the public endpoint that routes inbound mail (SMTP) and
//! mail clients (IMAP, submission, POP3) to tenant cells. See
//! `starmail_control_plane::edge`.

use std::sync::Arc;

use starmail_control_plane::edge::{
    self, EdgeConfig, Routes,
    client::{self, Protocol},
};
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
    let mut tasks = tokio::task::JoinSet::new();
    for (bind, protocol) in [
        (config.clients.imaps, Protocol::Imap),
        (config.clients.submissions, Protocol::Submission),
        (config.clients.pop3s, Protocol::Pop3),
    ] {
        let Some(bind) = bind else { continue };
        edge::metrics::METRICS.serve_protocol(protocol.name());
        let listener = TcpListener::bind(bind).await?;
        info!(%bind, ?protocol, "mail edge: client listener");
        tasks.spawn(client::serve(
            listener,
            protocol,
            config.tls.clone(),
            config.clone(),
            routes.clone(),
        ));
    }
    tasks.spawn(edge::serve(listener, config.clone(), routes.clone()));
    if let Some(relay) = config.relay.clone() {
        let listener = TcpListener::bind(relay.bind).await?;
        tasks.spawn(edge::relay::serve(
            listener,
            relay,
            config.clone(),
            routes.clone(),
        ));
    }
    if let Some((bind, token)) = config.metrics.clone() {
        tasks.spawn(edge::metrics::serve(bind, token));
    }
    tokio::spawn(edge::refresh_routes(config.clone(), routes.clone()));
    tokio::select! {
        Some(result) = tasks.join_next() => result??,
        _ = tokio::signal::ctrl_c() => info!("mail edge stopping"),
    }
    Ok(())
}
