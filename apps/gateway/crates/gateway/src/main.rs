//! Confidential S3 gateway — the S3 data plane described in ADR-001 §1.
//!
//! Everything of substance is in the library beside this file; `main` only settles the
//! configuration and starts serving.

use std::env;

use tracing_subscriber::EnvFilter;

use gateway::config::{process_env, Config};
use gateway::server;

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

    // Running with no file at all is legitimate: every required value can come from the
    // environment, which is how the Helm chart supplies them.
    let config = match Config::load(&path) {
        Ok(config) => config,
        Err(err) if !std::path::Path::new(&path).exists() => {
            tracing::info!(%err, "no config file at {path}; taking everything from defaults and the environment");
            Config::default()
        }
        Err(err) => return Err(err.into()),
    };

    let resolved = config.resolve(&process_env)?;
    let addr = resolved.server.bind_addr();
    let app = server::build_resolved(&resolved).await?;

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("gateway listening on {addr}");
    axum::serve(listener, app).await?;

    Ok(())
}
