#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use pigcode_relay::config::{CliArgs, RelayConfig};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    pigcode_relay::install_crypto_provider();

    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("pigcode_relay=info,warn"));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .init();

    let args = CliArgs::parse();
    let config = match RelayConfig::from_cli(args) {
        Ok(config) => config,
        Err(err) => {
            tracing::error!(error = %err, "invalid relay configuration");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = pigcode_relay::serve(config, shutdown_signal()).await {
        tracing::error!(error = %err, "pigcode-relay exited with error");
        return ExitCode::FAILURE;
    }

    tracing::info!("pigcode-relay stopped cleanly");
    ExitCode::SUCCESS
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to listen for Ctrl+C signal");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
