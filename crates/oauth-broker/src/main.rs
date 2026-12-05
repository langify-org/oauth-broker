#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use broker_core::UiPublicInfo;
use clap::{Parser, Subcommand};
use oauth_broker::config::{self, CliError};
use oauth_broker::{proxy, serve, ui};
use tokio::net::TcpListener;
use tokio::sync::watch;

const HTTP_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const REFRESH_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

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
    let res = match Cli::parse().command {
        Command::Check { config, offline } => run_check(config, offline),
        Command::Serve { config } => run_serve(config).await,
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_check(config_path: PathBuf, offline: bool) -> Result<(), CliError> {
    let spec = config::load_spec(&config_path)?;
    config::check_spec(&spec, config::credentials_directory().as_deref(), offline)?;
    let mode = if offline { "offline" } else { "online" };
    println!(
        "ok ({mode}): {} clients, {} credentials, {} routes",
        spec.clients.len(),
        spec.credentials.len(),
        spec.routes.len()
    );
    Ok(())
}

async fn bind(addr: SocketAddr, label: &str) -> Result<TcpListener, CliError> {
    TcpListener::bind(addr)
        .await
        .map_err(|source| CliError::Io {
            context: format!("bind {label} listener {addr}"),
            source,
        })
}

type ServerTask = tokio::task::JoinHandle<std::io::Result<()>>;

fn spawn_server(
    listener: TcpListener,
    router: axum::Router,
    rx: watch::Receiver<bool>,
) -> ServerTask {
    tokio::spawn(serve::serve(
        listener,
        router,
        rx,
        serve::HEADER_READ_TIMEOUT,
    ))
}

/// Says out loud, at startup, which deployment assumptions this configuration leans on.
///
/// The broker serves plain HTTP, never caps inbound connections, and shares its UI cookies
/// with whatever else lives on the UI's hostname. None of that is checkable from the
/// inside, so the least it can do is not stay silent when the configuration makes one of
/// those assumptions load-bearing (Tier 3 in `docs/architecture.md`).
fn warn_about_exposure(proxy_listen: SocketAddr, ui_listen: SocketAddr, ui: &UiPublicInfo) {
    if proxy_listen.ip().is_unspecified() {
        tracing::warn!(
            %proxy_listen,
            "proxy listens on every interface over plain HTTP: client tokens and proxied \
             traffic are readable on any network that can reach it. Bind a loopback or \
             private-overlay address, or make sure a firewall restricts the port"
        );
    } else if !proxy_listen.ip().is_loopback() {
        tracing::info!(
            %proxy_listen,
            "proxy listens on a non-loopback address over plain HTTP; encryption and \
             reachability are left to the network (e.g. a private overlay)"
        );
    }
    if !ui_listen.ip().is_loopback() {
        tracing::warn!(
            %ui_listen,
            "operator UI listens on a non-loopback address over plain HTTP; it is meant to \
             sit behind a TLS-terminating reverse proxy on the same host"
        );
    }
    if !ui.public_base_url.base_path().is_empty() {
        tracing::warn!(
            public_base_url = %ui.public_base_url,
            "operator UI is mounted under a subpath: every other application on this origin \
             can act as the operator. Prefer a dedicated hostname"
        );
    }
}

async fn run_serve(config_path: PathBuf) -> Result<(), CliError> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let spec = config::load_spec(&config_path)?;
    let (proxy_listen, ui_listen) = (spec.server.proxy_listen, spec.server.ui_listen);
    let (dataplane, operator, shutdown_handle) =
        broker_core::open(spec, config::credentials_directory().as_deref())?;
    let ui_cfg = operator.ui_config().clone();
    if ui_cfg.is_unauthenticated {
        tracing::warn!(
            ui_listen = %ui_listen,
            "UI authentication is DISABLED (allow_unauthenticated = true); ensure ui_listen remains loopback-only"
        );
    }

    warn_about_exposure(proxy_listen, ui_listen, &ui_cfg);

    let proxy_listener = bind(proxy_listen, "proxy").await?;
    let ui_listener = bind(ui_listen, "UI").await?;
    tracing::info!(
        proxy_listen = %proxy_listen,
        ui_listen = %ui_listen,
        public_base_url = %ui_cfg.public_base_url,
        "oauth-broker listening"
    );

    // Strict listener separation: Dataplane -> proxy only, Operator -> UI only.
    let (tx, _) = watch::channel(false);
    let mut proxy_task = spawn_server(proxy_listener, proxy::router(dataplane), tx.subscribe());
    let mut ui_task = spawn_server(ui_listener, ui::router(operator), tx.subscribe());

    let outcome = tokio::select! {
        () = shutdown_signal() => {
            tracing::info!("shutdown signal received; draining HTTP listeners");
            let _ = tx.send(true);
            let drain = async {
                let (p, u) = tokio::join!(proxy_task, ui_task);
                for (name, res) in [("proxy", p), ("ui", u)] {
                    if let Err(err) = res.map_err(|e| e.to_string()).and_then(|r| r.map_err(|e| e.to_string())) {
                        tracing::error!(server = name, error = %err, "shutdown error");
                    }
                }
            };
            if tokio::time::timeout(HTTP_SHUTDOWN_TIMEOUT, drain).await.is_err() {
                tracing::warn!(timeout_secs = HTTP_SHUTDOWN_TIMEOUT.as_secs(), "HTTP shutdown timed out");
            }
            Ok(())
        }
        res = &mut proxy_task => abort_other(&tx, ui_task, "proxy", res).await,
        res = &mut ui_task => abort_other(&tx, proxy_task, "ui", res).await,
    };

    tracing::info!("draining in-flight token refresh tasks");
    shutdown_handle.drain(REFRESH_DRAIN_TIMEOUT).await;
    outcome
}

async fn abort_other(
    tx: &watch::Sender<bool>,
    other: ServerTask,
    server: &'static str,
    res: Result<std::io::Result<()>, tokio::task::JoinError>,
) -> Result<(), CliError> {
    let _ = tx.send(true);
    let _ = tokio::time::timeout(HTTP_SHUTDOWN_TIMEOUT, other).await;
    let detail = match res {
        Ok(Ok(())) => "stopped unexpectedly".into(),
        Ok(Err(e)) => e.to_string(),
        Err(e) => format!("task join error: {e}"),
    };
    Err(CliError::ServerExited { server, detail })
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
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { () = ctrl_c => {} () = terminate => {} }
}
