//! Confidential S3 gateway — the S3 data plane described in ADR-001 §1.

mod config;
mod server;

use std::env;

use tracing_subscriber::EnvFilter;

use crate::config::Config;

const DEFAULT_CONFIG_PATH: &str = "gateway.yaml";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let path = env::args()
        .nth(1)
        .or_else(|| env::var("GATEWAY_CONFIG").ok())
        .unwrap_or_else(|| DEFAULT_CONFIG_PATH.to_string());

    let config = match Config::load(&path) {
        Ok(config) => config,
        Err(err) if !std::path::Path::new(&path).exists() => {
            tracing::warn!(%err, "no config file at {path}; starting with defaults");
            Config::from_yaml("{}")?
        }
        Err(err) => return Err(err.into()),
    };

    let addr = config.server.bind_addr();
    let app = server::build(&config)?;

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("gateway listening on {addr}");
    axum::serve(listener, app).await?;

    Ok(())
}
