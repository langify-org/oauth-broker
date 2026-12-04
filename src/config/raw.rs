use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use url::Url;

use crate::kernel::{
    ConfigError, CredentialId, DEFAULT_AUTH_SCHEME, DEFAULT_PENDING_AUTH_TTL_SECS,
    DEFAULT_REFRESH_MARGIN_SECS, DEFAULT_TOKEN_LISTEN, DEFAULT_UI_LISTEN,
};

use super::SyntaxCheckedConfig;

fn default_token_listen() -> SocketAddr {
    DEFAULT_TOKEN_LISTEN
}

fn default_ui_listen() -> SocketAddr {
    DEFAULT_UI_LISTEN
}

fn default_refresh_margin_secs() -> u64 {
    DEFAULT_REFRESH_MARGIN_SECS
}

fn default_pending_auth_ttl_secs() -> u64 {
    DEFAULT_PENDING_AUTH_TTL_SECS
}

fn default_scheme() -> String {
    DEFAULT_AUTH_SCHEME.to_owned()
}

fn default_true() -> bool {
    true
}

/// Stage 1 of the configuration proof pipeline: raw TOML representation of
/// read-only `config.toml` before structural validation or runtime secret
/// resolution (`*_env` / `*_file`).
///
/// Field names and tags match `nix/module.nix` 1:1 with `deny_unknown_fields`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawConfig {
    #[serde(default)]
    pub server: RawServerConfig,
    pub ui: RawUiConfig,
    pub storage: RawStorageConfig,
    #[serde(default)]
    pub credentials: BTreeMap<CredentialId, RawCredentialConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawServerConfig {
    #[serde(default = "default_token_listen")]
    pub token_listen: SocketAddr,
    #[serde(default = "default_ui_listen")]
    pub ui_listen: SocketAddr,
    #[serde(default = "default_refresh_margin_secs")]
    pub refresh_margin_secs: u64,
    #[serde(default = "default_pending_auth_ttl_secs")]
    pub pending_auth_ttl_secs: u64,
}

impl Default for RawServerConfig {
    fn default() -> Self {
        Self {
            token_listen: DEFAULT_TOKEN_LISTEN,
            ui_listen: DEFAULT_UI_LISTEN,
            refresh_margin_secs: DEFAULT_REFRESH_MARGIN_SECS,
            pending_auth_ttl_secs: DEFAULT_PENDING_AUTH_TTL_SECS,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawUiConfig {
    pub public_base_url: Url,
    #[serde(default)]
    pub title: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RawStorageConfig {
    File {
        dir: PathBuf,
    },
    EncryptedFile {
        dir: PathBuf,
        #[serde(default)]
        key_file: Option<PathBuf>,
        #[serde(default)]
        key_env: Option<String>,
    },
    Memory,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RawCredentialConfig {
    Static(RawStaticCredentialConfig),
    #[serde(rename = "oauth_static")]
    OAuthStatic(Box<RawOAuthStaticConfig>),
    #[serde(rename = "oauth_dcr")]
    OAuthDcr(Box<RawOAuthDcrConfig>),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawStaticCredentialConfig {
    #[serde(default)]
    pub token_env: Option<String>,
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    #[serde(default = "default_scheme")]
    pub scheme: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawOAuthStaticConfig {
    #[serde(default)]
    pub auth_server: Option<Url>,
    #[serde(default)]
    pub resource: Option<Url>,
    #[serde(default)]
    pub authorization_endpoint: Option<Url>,
    #[serde(default)]
    pub token_endpoint: Option<Url>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_id_env: Option<String>,
    #[serde(default)]
    pub client_id_file: Option<PathBuf>,
    #[serde(default)]
    pub client_secret_env: Option<String>,
    #[serde(default)]
    pub client_secret_file: Option<PathBuf>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub redirect_uri: Option<Url>,
    #[serde(default = "default_true")]
    pub pkce: bool,
    #[serde(default)]
    pub extra_auth_params: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawOAuthDcrConfig {
    pub resource: Url,
    #[serde(default)]
    pub auth_server: Option<Url>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub redirect_uri: Option<Url>,
    #[serde(default = "default_true")]
    pub pkce: bool,
    #[serde(default)]
    pub extra_auth_params: BTreeMap<String, String>,
    #[serde(default)]
    pub client_name: Option<String>,
}

impl RawConfig {
    /// Parses a TOML string into a raw unvalidated `RawConfig`.
    pub fn parse(input: &str) -> Result<Self, ConfigError> {
        toml::from_str(input).map_err(|err| ConfigError::Parse(err.to_string()))
    }

    /// Reads and parses a TOML file into a raw unvalidated `RawConfig`.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&content)
    }

    /// Transitions Stage 1 -> Stage 2: validates schema, URLs, listen addresses,
    /// endpoint modes, and secret reference arities without reading runtime
    /// environment variables or secret files.
    pub fn check_syntax(self) -> Result<SyntaxCheckedConfig, ConfigError> {
        SyntaxCheckedConfig::from_raw(self)
    }
}
