#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use oauth_broker::config::{self, CliError};
use oauth_broker::{proxy, ui};
use tokio::net::TcpListener;
use tokio::sync::watch;

const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Parser)]
#[command(
    name = "oauth-broker",
    version,
    about = "OAuth 2.1 Token Broker daemon"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the proxy and operator UI HTTP listeners.
    Serve {
        #[arg(short, long, env = "OAUTH_BROKER_CONFIG")]
        config: PathBuf,
    },
    /// Validate configuration (use --offline at build time to skip secret file checks).
    Check {
        #[arg(short, long, env = "OAUTH_BROKER_CONFIG")]
        config: PathBuf,
        #[arg(long)]
        offline: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), CliError> {
    match cli.command {
        Command::Check { config, offline } => run_check(config, offline),
        Command::Serve { config } => run_serve(config).await,
    }
}

fn run_check(config_path: PathBuf, offline: bool) -> Result<(), CliError> {
    let spec = config::load_spec(&config_path)?;
    let creds_dir = config::credentials_directory();
    broker_core::validate_spec(&spec, creds_dir.as_deref())?;
    if !offline {
        config::check_runtime_files(&spec, creds_dir.as_deref())?;
    }
    let mode = if offline { "offline" } else { "online" };
    println!(
        "ok ({mode}): {} clients, {} credentials, {} routes",
        spec.clients.len(),
        spec.credentials.len(),
        spec.routes.len()
    );
    Ok(())
}

async fn run_serve(config_path: PathBuf) -> Result<(), CliError> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let spec = config::load_spec(&config_path)?;
    let creds_dir = config::credentials_directory();
    let (proxy_listen, ui_listen, max_concurrent) = (
        spec.server.proxy_listen,
        spec.server.ui_listen,
        spec.server.max_concurrent_proxy_requests,
    );

    let (dataplane, operator) = broker_core::open(spec, creds_dir.as_deref())?;
    let ui_cfg = operator.ui_config().clone();
    if ui_cfg.is_unauthenticated {
        tracing::warn!(
            ui_listen = %ui_listen,
            "UI authentication is DISABLED (allow_unauthenticated = true); ensure ui_listen remains loopback-only"
        );
    }

    let proxy_listener = TcpListener::bind(proxy_listen)
        .await
        .map_err(|source| CliError::Io {
            context: format!("bind proxy listener {proxy_listen}"),
            source,
        })?;
    let ui_listener = TcpListener::bind(ui_listen)
        .await
        .map_err(|source| CliError::Io {
            context: format!("bind UI listener {ui_listen}"),
            source,
        })?;

    tracing::info!(
        proxy_listen = %proxy_listen,
        ui_listen = %ui_listen,
        public_base_url = %ui_cfg.public_base_url,
        "oauth-broker listening"
    );

    // Strict listener separation: Dataplane -> proxy only, Operator -> UI only.
    let (shutdown_tx, _) = watch::channel(false);
    let mut rx_proxy = shutdown_tx.subscribe();
    let mut rx_ui = shutdown_tx.subscribe();

    let mut proxy_task = tokio::spawn(async move {
        axum::serve(proxy_listener, proxy::router(dataplane, max_concurrent))
            .with_graceful_shutdown(async move {
                let _ = rx_proxy.wait_for(|&s| s).await;
            })
            .await
    });
    let mut ui_task = tokio::spawn(async move {
        axum::serve(ui_listener, ui::router(operator))
            .with_graceful_shutdown(async move {
                let _ = rx_ui.wait_for(|&s| s).await;
            })
            .await
    });

    tokio::select! {
        () = shutdown_signal() => {
            tracing::info!("shutdown signal received; draining connections");
            let _ = shutdown_tx.send(true);
            let drain = async {
                let (p, u) = tokio::join!(proxy_task, ui_task);
                for (name, res) in [("proxy", p), ("ui", u)] {
                    match res {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => tracing::error!(server = name, error = %e, "shutdown error"),
                        Err(e) => tracing::error!(server = name, error = %e, "server task panicked"),
                    }
                }
            };
            if tokio::time::timeout(SHUTDOWN_TIMEOUT, drain).await.is_err() {
                tracing::warn!(timeout_secs = SHUTDOWN_TIMEOUT.as_secs(), "shutdown timed out");
            }
            Ok(())
        }
        res = &mut proxy_task => {
            let _ = shutdown_tx.send(true);
            let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, ui_task).await;
            Err(unexpected_exit("proxy", res))
        }
        res = &mut ui_task => {
            let _ = shutdown_tx.send(true);
            let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, proxy_task).await;
            Err(unexpected_exit("ui", res))
        }
    }
}

fn unexpected_exit(
    server: &'static str,
    res: Result<Result<(), std::io::Error>, tokio::task::JoinError>,
) -> CliError {
    let detail = match res {
        Ok(Ok(())) => "stopped unexpectedly".to_string(),
        Ok(Err(err)) => err.to_string(),
        Err(err) => format!("task join error: {err}"),
    };
    CliError::ServerExited { server, detail }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { () = ctrl_c => {} () = terminate => {} }
}
