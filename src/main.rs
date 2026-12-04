use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use oauth_broker::config::{Config, RawConfig};
use oauth_broker::error::BrokerError;
use oauth_broker::http;
use oauth_broker::manager::TokenManager;
use oauth_broker::oauth::ReqwestOAuthClient;
use oauth_broker::store;
use oauth_broker::traits::SystemClock;
use oauth_broker::types::{CredentialHealth, CredentialKind, CredentialStatusView};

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

#[derive(Debug, Args)]
struct ConfigArg {
    /// Path to the read-only TOML configuration file.
    #[arg(short, long, env = "OAUTH_BROKER_CONFIG")]
    config: PathBuf,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the OAuth broker daemon (token listener + auth UI listener).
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
                let raw = RawConfig::from_file(&cfg.config)?;
                println!(
                    "configuration syntax valid ({} credential(s))",
                    raw.credentials.len()
                );
            } else {
                let resolved = Config::from_file(&cfg.config)?;
                println!(
                    "configuration valid ({} credential(s))",
                    resolved.credentials.len()
                );
            }
            Ok(())
        }
        Command::Serve { cfg } => {
            let config = Arc::new(Config::from_file(&cfg.config)?);
            let cred_store = store::build_store(&config.storage)?;
            let oauth_client = Arc::new(ReqwestOAuthClient::new()?);
            let clock = Arc::new(SystemClock);
            let manager = Arc::new(TokenManager::new(
                Arc::clone(&config),
                cred_store,
                oauth_client,
                clock,
            ));
            http::serve(config, manager).await
        }
        Command::Status { cfg, json } => {
            let config = Arc::new(Config::from_file(&cfg.config)?);
            let cred_store = store::build_store(&config.storage)?;
            let oauth_client = Arc::new(ReqwestOAuthClient::new()?);
            let clock = Arc::new(SystemClock);
            let manager = TokenManager::new(config, cred_store, oauth_client, clock);
            let statuses = manager.status_all().await?;
            if json {
                let rendered = serde_json::to_string_pretty(&statuses)
                    .map_err(|e| BrokerError::Internal(e.to_string()))?;
                println!("{rendered}");
            } else {
                print!("{}", format_status_table(&statuses));
            }
            Ok(())
        }
    }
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
            let kind = match s.kind {
                CredentialKind::Static => "static",
                CredentialKind::OAuthStatic => "oauth_static",
                CredentialKind::OAuthDcr => "oauth_dcr",
            };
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

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::DateTime;
    use oauth_broker::types::CredentialId;

    #[test]
    fn format_status_table_empty_and_populated() {
        assert_eq!(format_status_table(&[]), "No credentials configured.\n");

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
