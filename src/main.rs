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
                for s in statuses {
                    println!("{}\t{:?}\t{:?}", s.id, s.kind, s.health);
                }
            }
            Ok(())
        }
    }
}
