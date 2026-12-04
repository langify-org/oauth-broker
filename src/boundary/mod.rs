pub mod auth;
pub mod token;

use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::info;

use crate::dispenser::TokenDispenser;
use crate::handshake::AuthController;
use crate::kernel::{BrokerError, ServerSettings, UiSettings};

/// Runs both the internal token listener (`server.token_listen`) and the
/// operator auth UI listener (`server.ui_listen`) concurrently with strict
/// listener/router separation and graceful `SIGINT` / `SIGTERM` shutdown.
pub async fn serve(
    server: ServerSettings,
    ui: UiSettings,
    dispenser: Arc<TokenDispenser>,
    controller: Arc<AuthController>,
) -> Result<(), BrokerError> {
    let token_listener = TcpListener::bind(server.token_listen).await.map_err(|e| {
        BrokerError::Serve(format!(
            "failed to bind token listener on {}: {e}",
            server.token_listen
        ))
    })?;
    let ui_listener = TcpListener::bind(server.ui_listen).await.map_err(|e| {
        BrokerError::Serve(format!(
            "failed to bind UI listener on {}: {e}",
            server.ui_listen
        ))
    })?;

    let token_addr = token_listener.local_addr().unwrap_or(server.token_listen);
    let ui_addr = ui_listener.local_addr().unwrap_or(server.ui_listen);

    info!(%token_addr, "token forward_auth listener started");
    info!(%ui_addr, "auth UI listener started");

    let token_app = token::router(dispenser);
    let ui_app = auth::router(controller, ui);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_task = tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    let mut token_shutdown_rx = shutdown_rx.clone();
    let mut ui_shutdown_rx = shutdown_rx;

    let token_server = axum::serve(token_listener, token_app).with_graceful_shutdown(async move {
        let _ = token_shutdown_rx.wait_for(|&v| v).await;
    });

    let ui_server = axum::serve(ui_listener, ui_app).with_graceful_shutdown(async move {
        let _ = ui_shutdown_rx.wait_for(|&v| v).await;
    });

    let res = tokio::try_join!(token_server, ui_server);
    signal_task.abort();

    res.map(|_| ())
        .map_err(|e| BrokerError::Serve(format!("HTTP server error: {e}")))
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %err, "failed to install Ctrl+C handler");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => info!("received SIGINT; shutting down HTTP listeners"),
        _ = terminate => info!("received SIGTERM; shutting down HTTP listeners"),
    }
}
