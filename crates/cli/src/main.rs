use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::info;
use tracing_subscriber::EnvFilter;

use oauth_broker::config::{ResolvedConfig, SyntaxCheckedConfig};
use oauth_broker_auth::AuthController;
use oauth_broker_infra::protocol::ReqwestOAuthClient;
use oauth_broker_infra::vault;
use oauth_broker_kernel::{
    BrokerError, Clock, CredentialHealth, CredentialKind, CredentialLocks, CredentialStatusView,
    LastErrors, OAuthClient, SystemClock,
};
use oauth_broker_proxy::TokenDispenser;

#[derive(Debug, Parser)]
#[command(
    name = "oauth-broker",
    version,
    about = "OAuth 2.1 Token Broker daemon with integrated streaming reverse proxy"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Args)]
struct ConfigArg {
    /// Path to the read-only TOML configuration file.
    #[arg(short, long, env = "OAUTH_BROKER_CONFIG")]
    config: PathBuf,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the OAuth broker daemon (streaming proxy listener + auth UI listener).
    Serve {
        #[command(flatten)]
        cfg: ConfigArg,
    },
    /// Validate configuration file syntax and (by default) runtime secret references.
    Check {
        #[command(flatten)]
        cfg: ConfigArg,
        /// Validate TOML syntax and schema only without resolving *_env / *_file secrets.
        #[arg(long)]
        syntax_only: bool,
    },
    /// Print secret-free status of all configured credentials.
    Status {
        #[command(flatten)]
        cfg: ConfigArg,
        /// Output machine-readable JSON instead of a human-readable table.
        #[arg(long)]
        json: bool,
    },
}

/// Secret-free JSON DTO for `oauth-broker status --json`.
#[derive(Debug, Serialize)]
struct StatusViewJson<'a> {
    id: &'a str,
    kind: &'static str,
    health: &'static str,
    has_access_token: bool,
    has_refresh_token: bool,
    has_registered_client: bool,
    expires_at: Option<String>,
    scopes: &'a [String],
    last_error: Option<&'a str>,
    supports_oauth_flow: bool,
    supports_manual_paste: bool,
}

impl<'a> From<&'a CredentialStatusView> for StatusViewJson<'a> {
    fn from(view: &'a CredentialStatusView) -> Self {
        Self {
            id: view.id.as_str(),
            kind: view.kind.as_str(),
            health: view.health.as_str(),
            has_access_token: view.has_access_token,
            has_refresh_token: view.has_refresh_token,
            has_registered_client: view.has_registered_client,
            expires_at: view.expires_at.map(|dt| dt.to_rfc3339()),
            scopes: &view.scopes,
            last_error: view.last_error.as_deref(),
            supports_oauth_flow: view.supports_oauth_flow,
            supports_manual_paste: view.supports_manual_paste,
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), BrokerError> {
    match cli.command {
        Command::Check { cfg, syntax_only } => {
            if syntax_only {
                let checked = SyntaxCheckedConfig::from_file(&cfg.config)?;
                println!(
                    "configuration syntax valid ({} credential(s), {} route(s))",
                    checked.credential_count(),
                    checked.route_count()
                );
            } else {
                let resolved = ResolvedConfig::from_file(&cfg.config)?;
                println!(
                    "configuration valid ({} credential(s), {} route(s))",
                    resolved.credentials().len(),
                    resolved.routes().len()
                );
            }
            Ok(())
        }
        Command::Serve { cfg } => {
            let resolved = ResolvedConfig::from_file(&cfg.config)?;
            serve_resolved(resolved).await
        }
        Command::Status { cfg, json } => {
            let resolved = ResolvedConfig::from_file(&cfg.config)?;
            run_status(resolved, json).await
        }
    }
}

async fn serve_resolved(resolved: ResolvedConfig) -> Result<(), BrokerError> {
    let (server, proxy, ui, storage, credentials, routes) = resolved.into_parts();
    server.validate()?;
    proxy.validate()?;

    let store = vault::build_store(&storage)?;
    let oauth: Arc<dyn OAuthClient> = Arc::new(ReqwestOAuthClient::new()?);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let locks = CredentialLocks::for_ids(credentials.keys().cloned());
    let last_errors = LastErrors::new();
    let credentials = Arc::new(credentials);

    let dispenser = Arc::new(TokenDispenser::new(
        Arc::clone(&credentials),
        server.refresh_margin,
        Arc::clone(&store),
        Arc::clone(&oauth),
        Arc::clone(&clock),
        locks.clone(),
        last_errors.clone(),
    ));

    let controller = Arc::new(AuthController::new(
        credentials,
        server.refresh_margin,
        server.pending_auth_ttl,
        store,
        oauth,
        clock,
        locks,
        last_errors,
    ));

    let proxy_listener = TcpListener::bind(server.proxy_listen).await.map_err(|e| {
        BrokerError::Serve(format!(
            "failed to bind proxy listener on {}: {e}",
            server.proxy_listen
        ))
    })?;
    let ui_listener = TcpListener::bind(server.ui_listen).await.map_err(|e| {
        BrokerError::Serve(format!(
            "failed to bind UI listener on {}: {e}",
            server.ui_listen
        ))
    })?;

    let proxy_addr = proxy_listener.local_addr().unwrap_or(server.proxy_listen);
    let ui_addr = ui_listener.local_addr().unwrap_or(server.ui_listen);
    let route_count = routes.len();
    let gateway_authenticated = proxy.auth.is_authenticated();

    info!(
        %proxy_addr,
        route_count,
        gateway_authenticated,
        "streaming reverse proxy listener started"
    );
    info!(%ui_addr, "auth UI listener started");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_task = tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    let res = tokio::try_join!(
        oauth_broker_proxy::serve(
            proxy_listener,
            dispenser,
            proxy,
            routes,
            shutdown_rx.clone()
        ),
        oauth_broker_auth::serve(ui_listener, controller, ui, shutdown_rx),
    );
    signal_task.abort();
    res.map(|_| ())
}

async fn run_status(resolved: ResolvedConfig, json: bool) -> Result<(), BrokerError> {
    let (server, _proxy, _ui, storage, credentials, _routes) = resolved.into_parts();
    let store = vault::build_store(&storage)?;
    let oauth: Arc<dyn OAuthClient> = Arc::new(ReqwestOAuthClient::new()?);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let locks = CredentialLocks::for_ids(credentials.keys().cloned());
    let last_errors = LastErrors::new();

    // `status` deliberately constructs ONLY `AuthController` (never `TokenDispenser`).
    let controller = AuthController::new(
        Arc::new(credentials),
        server.refresh_margin,
        server.pending_auth_ttl,
        store,
        oauth,
        clock,
        locks,
        last_errors,
    );

    let statuses = controller.status_all().await?;
    if json {
        let rendered = format_status_json(&statuses)?;
        println!("{rendered}");
    } else {
        print!("{}", format_status_table(&statuses));
    }
    Ok(())
}

fn format_status_json(statuses: &[CredentialStatusView]) -> Result<String, BrokerError> {
    let payload: Vec<StatusViewJson<'_>> = statuses.iter().map(StatusViewJson::from).collect();
    serde_json::to_string_pretty(&payload).map_err(|e| BrokerError::Serve(e.to_string()))
}

fn format_status_table(statuses: &[CredentialStatusView]) -> String {
    if statuses.is_empty() {
        return "No credentials configured.\n".to_owned();
    }

    let has_any_error = statuses.iter().any(|s| s.last_error.is_some());
    let mut headers = vec!["CREDENTIAL", "KIND", "STATUS", "EXPIRES (UTC)", "REFRESH"];
    if has_any_error {
        headers.push("ERROR");
    }

    let rows: Vec<Vec<String>> = statuses
        .iter()
        .map(|s| {
            let kind = s.kind.as_str();
            let status = if s.kind == CredentialKind::Static {
                "Static"
            } else {
                match s.health {
                    CredentialHealth::Active => "OK",
                    CredentialHealth::Expiring => "Expiring",
                    CredentialHealth::Expired => "Expired",
                    CredentialHealth::NeedsAuth => "Not authorized",
                    CredentialHealth::Error => "Error",
                }
            };
            let expires = s
                .expires_at
                .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
                .unwrap_or_else(|| "-".to_owned());
            let refresh = if s.kind == CredentialKind::Static {
                "-"
            } else if s.has_refresh_token {
                "yes"
            } else {
                "no"
            };

            let mut row = vec![
                s.id.as_str().to_owned(),
                kind.to_owned(),
                status.to_owned(),
                expires,
                refresh.to_owned(),
            ];
            if has_any_error {
                row.push(s.last_error.clone().unwrap_or_else(|| "-".to_owned()));
            }
            row
        })
        .collect();

    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.len());
        }
    }

    let mut out = String::new();
    append_aligned_row(
        &mut out,
        &headers.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        &widths,
    );
    for row in &rows {
        append_aligned_row(&mut out, row, &widths);
    }
    out
}

fn append_aligned_row(out: &mut String, cells: &[String], widths: &[usize]) {
    let last_idx = cells.len().saturating_sub(1);
    for (i, cell) in cells.iter().enumerate() {
        if i == last_idx {
            out.push_str(cell);
        } else {
            out.push_str(cell);
            let pad = widths[i].saturating_sub(cell.len()) + 2;
            for _ in 0..pad {
                out.push(' ');
            }
        }
    }
    out.push('\n');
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

#[cfg(test)]
mod tests {
    use super::*;
    use oauth_broker_kernel::{CredentialId, DateTime};

    #[test]
    fn format_status_table_and_json_render_cleanly() {
        assert_eq!(format_status_table(&[]), "No credentials configured.\n");
        assert_eq!(format_status_json(&[]).unwrap(), "[]");

        let views = vec![
            CredentialStatusView {
                id: CredentialId::new("google").unwrap(),
                kind: CredentialKind::OAuthStatic,
                health: CredentialHealth::Active,
                has_access_token: true,
                has_refresh_token: true,
                has_registered_client: false,
                expires_at: Some(DateTime::from_timestamp(1_700_000_000, 0).unwrap()),
                scopes: vec!["openid".to_owned()],
                last_error: None,
                supports_oauth_flow: true,
                supports_manual_paste: true,
            },
            CredentialStatusView {
                id: CredentialId::new("static-key").unwrap(),
                kind: CredentialKind::Static,
                health: CredentialHealth::Active,
                has_access_token: true,
                has_refresh_token: false,
                has_registered_client: false,
                expires_at: None,
                scopes: vec![],
                last_error: None,
                supports_oauth_flow: false,
                supports_manual_paste: false,
            },
        ];

        let table = format_status_table(&views);
        assert!(table.contains("CREDENTIAL"));
        assert!(table.contains("google"));
        assert!(table.contains("oauth_static"));
        assert!(table.contains("2023-11-14 22:13:20"));
        assert!(table.contains("static-key"));
        assert!(table.contains("Static"));
        assert!(!table.contains("ERROR"));

        let json_str = format_status_json(&views).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed.as_array().unwrap().len(), 2);
        assert_eq!(parsed[0]["id"], "google");
        assert_eq!(parsed[0]["kind"], "oauth_static");
        assert_eq!(parsed[0]["health"], "active");
        assert_eq!(parsed[0]["expires_at"], "2023-11-14T22:13:20+00:00");
        assert_eq!(parsed[1]["id"], "static-key");
        assert_eq!(parsed[1]["kind"], "static");
        assert!(parsed[1]["expires_at"].is_null());

        let err_views = vec![CredentialStatusView {
            id: CredentialId::new("slack").unwrap(),
            kind: CredentialKind::OAuthDcr,
            health: CredentialHealth::Error,
            has_access_token: false,
            has_refresh_token: false,
            has_registered_client: true,
            expires_at: None,
            scopes: vec![],
            last_error: Some("invalid_grant: re-auth required".to_owned()),
            supports_oauth_flow: true,
            supports_manual_paste: true,
        }];
        let err_table = format_status_table(&err_views);
        assert!(err_table.contains("ERROR"));
        assert!(err_table.contains("invalid_grant: re-auth required"));
    }
}
