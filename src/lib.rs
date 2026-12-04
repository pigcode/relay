#![forbid(unsafe_code)]

pub mod apns;
pub mod config;
pub mod protocol;
pub mod router;
pub mod state;
pub mod status_store;

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum_server::tls_rustls::RustlsConfig;
use thiserror::Error;
use tokio::net::TcpListener;

use crate::apns::{ApnsError, ApnsProvider, DisabledApnsProvider, LiveApnsProvider};
use crate::config::RelayConfig;
use crate::router::build_router;
use crate::state::RelayState;
use crate::status_store::StatusStoreError;

/// Top-level runtime errors returned by [`serve`].
#[derive(Debug, Error)]
pub enum RelayServerError {
    #[error(transparent)]
    StatusStore(#[from] StatusStoreError),
    #[error(transparent)]
    Apns(#[from] ApnsError),
    #[error("server I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Installs the `rustls` `ring` crypto provider as process default (idempotent).
pub fn install_crypto_provider() {
    if rustls::crypto::ring::default_provider()
        .install_default()
        .is_err()
    {
        tracing::debug!("rustls crypto provider already installed");
    }
}

/// Serves the relay over a pre-bound plain HTTP/WS [`TcpListener`] until `shutdown` resolves.
///
/// Primarily useful for embedded usage and deterministic loopback integration tests.
pub async fn serve_with_listener<F>(
    listener: TcpListener,
    state: Arc<RelayState>,
    shutdown: F,
) -> Result<(), std::io::Error>
where
    F: Future<Output = ()> + Send + 'static,
{
    let app = build_router(Arc::clone(&state));
    let shutdown_state = Arc::clone(&state);

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown.await;
            shutdown_state.shutdown_all().await;
        })
        .await
}

/// Runs the relay server according to [`RelayConfig`] (plain WS or direct TLS WSS)
/// until `shutdown` resolves.
pub async fn serve<F>(config: RelayConfig, shutdown: F) -> Result<(), RelayServerError>
where
    F: Future<Output = ()> + Send + 'static,
{
    install_crypto_provider();

    if !config.token_verifier.is_configured() {
        tracing::warn!(
            "PIGCODE_RELAY_TOKEN is unset or empty; relay is running fail-closed and will reject all WebSocket clients"
        );
    }

    let listen_addr = config.listen_addr;
    let tls_paths = config.tls.clone();
    let apns: Arc<dyn ApnsProvider> = match &config.apns {
        Some(apns_cfg) => {
            let live = LiveApnsProvider::from_config(apns_cfg)?;
            tracing::info!(
                environments = ?apns_cfg.environments,
                bundle_id = %apns_cfg.bundle_id,
                "APNs offline push delivery enabled"
            );
            Arc::new(live)
        }
        None => Arc::new(DisabledApnsProvider),
    };
    let state = RelayState::with_apns(config, apns)?;

    if let Some(tls) = tls_paths {
        let tls_config = RustlsConfig::from_pem_file(&tls.cert_path, &tls.key_path).await?;
        let app = build_router(Arc::clone(&state));
        let handle = axum_server::Handle::new();
        let shutdown_handle = handle.clone();
        let shutdown_state = Arc::clone(&state);

        tokio::spawn(async move {
            shutdown.await;
            tracing::info!("received shutdown signal, draining TLS relay connections");
            shutdown_state.shutdown_all().await;
            shutdown_handle.graceful_shutdown(Some(Duration::from_secs(5)));
        });

        tracing::info!(addr = %listen_addr, "pigcode-relay listening with TLS (WSS)");
        axum_server::bind_rustls(listen_addr, tls_config)
            .handle(handle)
            .serve(app.into_make_service())
            .await?;
    } else {
        let listener = TcpListener::bind(listen_addr).await?;
        let bound_addr = listener.local_addr()?;
        tracing::info!(addr = %bound_addr, "pigcode-relay listening (WS)");
        serve_with_listener(listener, state, shutdown).await?;
    }

    Ok(())
}
