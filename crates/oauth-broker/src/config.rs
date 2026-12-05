//! Direct TOML configuration loader into `broker_core::Spec<Parsed>`.
//!
//! Never reads or opens secret files directly — online file verification is
//! delegated entirely to `broker_core::Spec::check_secret_files`.

use std::path::{Path, PathBuf};

use broker_core::{ConfigError, OpenError, Parsed, Spec};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CliError {
    #[error("failed to read config `{path}`: {source}")]
    ReadConfig {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML config: {0}")]
    ParseToml(#[from] toml::de::Error),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Open(#[from] OpenError),
    #[error("I/O error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{server} server exited unexpectedly: {detail}")]
    ServerExited {
        server: &'static str,
        detail: String,
    },
}

/// Reads `$CREDENTIALS_DIRECTORY` (systemd `LoadCredential=`), if set and non-empty.
pub fn credentials_directory() -> Option<PathBuf> {
    std::env::var_os("CREDENTIALS_DIRECTORY")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Reads and deserializes a TOML config file directly into `Spec<Parsed>`.
pub fn load_spec(path: &Path) -> Result<Spec<Parsed>, CliError> {
    let raw = std::fs::read_to_string(path).map_err(|source| CliError::ReadConfig {
        path: path.to_path_buf(),
        source,
    })?;
    parse_spec_str(&raw)
}

/// Deserializes a TOML configuration string directly into `Spec<Parsed>`.
pub fn parse_spec_str(toml_str: &str) -> Result<Spec<Parsed>, CliError> {
    Ok(toml::from_str(toml_str)?)
}

/// Validates a parsed configuration, plus non-destructive secret-file checks in online mode.
pub fn check_spec(
    spec: &Spec<Parsed>,
    creds_dir: Option<&Path>,
    offline: bool,
) -> Result<(), CliError> {
    spec.validate(creds_dir)?;
    if !offline {
        spec.check_secret_files(creds_dir)?;
    }
    Ok(())
}
