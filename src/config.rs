use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use chrono::Duration;
use serde::Deserialize;
use url::Url;

use crate::error::ConfigError;
use crate::types::{CredentialId, CredentialKind, EncryptionKey, SecretString};

pub const DEFAULT_TOKEN_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8091);
pub const DEFAULT_UI_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8092);
pub const DEFAULT_REFRESH_MARGIN_SECS: u64 = 300;
pub const DEFAULT_PENDING_AUTH_TTL_SECS: u64 = 600;
pub const DEFAULT_UI_TITLE: &str = "OAuth Broker";
pub const DEFAULT_AUTH_SCHEME: &str = "Bearer";
pub const DEFAULT_DCR_CLIENT_NAME: &str = "oauth-broker";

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

/// Raw deserialized representation of read-only `config.toml` before runtime
/// secret resolution (`*_env` / `*_file`).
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

/// Validated, secret-resolved runtime configuration.
#[derive(Clone, Debug)]
pub struct Config {
    pub server: ServerConfig,
    pub ui: UiConfig,
    pub storage: StorageConfig,
    pub credentials: BTreeMap<CredentialId, CredentialConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerConfig {
    pub token_listen: SocketAddr,
    pub ui_listen: SocketAddr,
    pub refresh_margin_secs: u64,
    pub pending_auth_ttl_secs: u64,
}

impl ServerConfig {
    pub fn refresh_margin(&self) -> Duration {
        Duration::seconds(self.refresh_margin_secs as i64)
    }

    pub fn pending_auth_ttl(&self) -> Duration {
        Duration::seconds(self.pending_auth_ttl_secs as i64)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiConfig {
    pub public_base_url: Url,
    pub title: String,
}

impl UiConfig {
    /// Builds the default OAuth callback URL (`{public_base_url}/auth/callback`).
    pub fn callback_url(&self) -> Url {
        join_url_path(&self.public_base_url, "/auth/callback")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageConfig {
    File { dir: PathBuf },
    EncryptedFile { dir: PathBuf, key: EncryptionKey },
    Memory,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialConfig {
    Static(StaticCredentialConfig),
    OAuthStatic(OAuthStaticConfig),
    OAuthDcr(OAuthDcrConfig),
}

impl CredentialConfig {
    pub fn kind(&self) -> CredentialKind {
        match self {
            Self::Static(_) => CredentialKind::Static,
            Self::OAuthStatic(_) => CredentialKind::OAuthStatic,
            Self::OAuthDcr(_) => CredentialKind::OAuthDcr,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticCredentialConfig {
    pub token: SecretString,
    pub scheme: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthStaticConfig {
    pub auth_server: Option<Url>,
    pub resource: Option<Url>,
    pub authorization_endpoint: Option<Url>,
    pub token_endpoint: Option<Url>,
    pub client_id: String,
    pub client_secret: Option<SecretString>,
    pub scopes: Vec<String>,
    pub redirect_uri: Url,
    pub pkce: bool,
    pub extra_auth_params: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthDcrConfig {
    pub resource: Url,
    pub auth_server: Option<Url>,
    pub scopes: Vec<String>,
    pub redirect_uri: Url,
    pub pkce: bool,
    pub extra_auth_params: BTreeMap<String, String>,
    pub client_name: String,
}

impl RawConfig {
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let raw: Self = toml::from_str(input)?;
        raw.validate_structure()?;
        Ok(raw)
    }

    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&content)
    }

    /// Validates config schema, URLs, listen addresses, and secret reference
    /// invariants without reading runtime environment variables or secret files.
    /// Useful for build-time / `--syntax-only` validation.
    pub fn validate_structure(&self) -> Result<(), ConfigError> {
        if self.server.token_listen.port() != 0 && self.server.token_listen == self.server.ui_listen
        {
            return Err(ConfigError::InvalidValue {
                field: "server.ui_listen".to_owned(),
                message: "token_listen and ui_listen must be distinct addresses".to_owned(),
            });
        }
        if self.server.pending_auth_ttl_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "server.pending_auth_ttl_secs".to_owned(),
                message: "must be greater than 0".to_owned(),
            });
        }

        validate_base_url("ui.public_base_url", &self.ui.public_base_url)?;
        if let Some(title) = &self.ui.title {
            if title.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "ui.title".to_owned(),
                    message: "must not be blank when specified".to_owned(),
                });
            }
        }

        match &self.storage {
            RawStorageConfig::File { dir } => {
                if dir.as_os_str().is_empty() {
                    return Err(ConfigError::InvalidValue {
                        field: "storage.dir".to_owned(),
                        message: "must not be empty".to_owned(),
                    });
                }
            }
            RawStorageConfig::EncryptedFile {
                dir,
                key_file,
                key_env,
            } => {
                if dir.as_os_str().is_empty() {
                    return Err(ConfigError::InvalidValue {
                        field: "storage.dir".to_owned(),
                        message: "must not be empty".to_owned(),
                    });
                }
                match (key_file, key_env) {
                    (Some(_), Some(_)) => {
                        return Err(ConfigError::InvalidSecretSource {
                            field: "storage".to_owned(),
                            message: "specify only one of key_file or key_env, not both".to_owned(),
                        });
                    }
                    (None, None) => {
                        return Err(ConfigError::InvalidSecretSource {
                            field: "storage".to_owned(),
                            message: "encrypted_file storage requires either key_file or key_env"
                                .to_owned(),
                        });
                    }
                    (None, Some(var)) if var.trim().is_empty() => {
                        return Err(ConfigError::InvalidSecretSource {
                            field: "storage.key_env".to_owned(),
                            message: "environment variable name must not be empty".to_owned(),
                        });
                    }
                    (Some(p), None) if p.as_os_str().is_empty() => {
                        return Err(ConfigError::InvalidSecretSource {
                            field: "storage.key_file".to_owned(),
                            message: "path must not be empty".to_owned(),
                        });
                    }
                    _ => {}
                }
            }
            RawStorageConfig::Memory => {}
        }

        for (id, cred) in &self.credentials {
            let prefix = format!("credentials.{id}");
            match cred {
                RawCredentialConfig::Static(raw) => {
                    validate_exactly_one_secret_ref(
                        &prefix,
                        "token",
                        &raw.token_env,
                        &raw.token_file,
                    )?;
                    validate_auth_scheme(&format!("{prefix}.scheme"), &raw.scheme)?;
                }
                RawCredentialConfig::OAuthStatic(raw) => {
                    if let Some(u) = &raw.auth_server {
                        validate_http_url(&format!("{prefix}.auth_server"), u)?;
                    }
                    if let Some(u) = &raw.resource {
                        validate_http_url(&format!("{prefix}.resource"), u)?;
                    }
                    if let Some(u) = &raw.authorization_endpoint {
                        validate_http_url(&format!("{prefix}.authorization_endpoint"), u)?;
                    }
                    if let Some(u) = &raw.token_endpoint {
                        validate_http_url(&format!("{prefix}.token_endpoint"), u)?;
                    }
                    if let Some(u) = &raw.redirect_uri {
                        validate_http_url(&format!("{prefix}.redirect_uri"), u)?;
                    }

                    let has_explicit_pair =
                        raw.authorization_endpoint.is_some() && raw.token_endpoint.is_some();
                    let has_partial_explicit =
                        raw.authorization_endpoint.is_some() ^ raw.token_endpoint.is_some();
                    let has_discovery = raw.auth_server.is_some() || raw.resource.is_some();

                    if !has_explicit_pair && !has_discovery {
                        return Err(ConfigError::InvalidEndpoint {
                            credential: id.to_string(),
                            message: "oauth_static requires auth_server, resource, or both authorization_endpoint and token_endpoint".to_owned(),
                        });
                    }
                    if has_partial_explicit && !has_discovery {
                        return Err(ConfigError::InvalidEndpoint {
                            credential: id.to_string(),
                            message: "both authorization_endpoint and token_endpoint must be set when neither auth_server nor resource is provided".to_owned(),
                        });
                    }

                    let cid_sources = usize::from(raw.client_id.is_some())
                        + usize::from(raw.client_id_env.is_some())
                        + usize::from(raw.client_id_file.is_some());
                    if cid_sources != 1 {
                        return Err(ConfigError::InvalidSecretSource {
                            field: format!("{prefix}.client_id"),
                            message:
                                "specify exactly one of client_id, client_id_env, or client_id_file"
                                    .to_owned(),
                        });
                    }
                    if let Some(inline) = &raw.client_id {
                        if inline.trim().is_empty() {
                            return Err(ConfigError::EmptySecret {
                                field: format!("{prefix}.client_id"),
                            });
                        }
                    }
                    if let Some(var) = &raw.client_id_env {
                        if var.trim().is_empty() {
                            return Err(ConfigError::InvalidSecretSource {
                                field: format!("{prefix}.client_id_env"),
                                message: "environment variable name must not be empty".to_owned(),
                            });
                        }
                    }
                    if let Some(path) = &raw.client_id_file {
                        if path.as_os_str().is_empty() {
                            return Err(ConfigError::InvalidSecretSource {
                                field: format!("{prefix}.client_id_file"),
                                message: "path must not be empty".to_owned(),
                            });
                        }
                    }

                    validate_at_most_one_secret_ref(
                        &prefix,
                        "client_secret",
                        &raw.client_secret_env,
                        &raw.client_secret_file,
                    )?;
                }
                RawCredentialConfig::OAuthDcr(raw) => {
                    validate_http_url(&format!("{prefix}.resource"), &raw.resource)?;
                    if let Some(u) = &raw.auth_server {
                        validate_http_url(&format!("{prefix}.auth_server"), u)?;
                    }
                    if let Some(u) = &raw.redirect_uri {
                        validate_http_url(&format!("{prefix}.redirect_uri"), u)?;
                    }
                    if let Some(name) = &raw.client_name {
                        if name.trim().is_empty() {
                            return Err(ConfigError::InvalidValue {
                                field: format!("{prefix}.client_name"),
                                message: "must not be blank when specified".to_owned(),
                            });
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// Resolves all `*_env` and `*_file` secret references using the current
    /// process environment and filesystem.
    pub fn resolve(&self) -> Result<Config, ConfigError> {
        self.resolve_with(|var| std::env::var(var).ok())
    }

    /// Resolves all `*_env` and `*_file` references using a custom environment
    /// lookup function (enables race-free deterministic unit testing).
    pub fn resolve_with<F>(&self, env_lookup: F) -> Result<Config, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        self.validate_structure()?;

        let server = ServerConfig {
            token_listen: self.server.token_listen,
            ui_listen: self.server.ui_listen,
            refresh_margin_secs: self.server.refresh_margin_secs,
            pending_auth_ttl_secs: self.server.pending_auth_ttl_secs,
        };

        let ui = UiConfig {
            public_base_url: self.ui.public_base_url.clone(),
            title: self
                .ui
                .title
                .as_deref()
                .map(str::trim)
                .map(str::to_owned)
                .unwrap_or_else(|| DEFAULT_UI_TITLE.to_owned()),
        };

        let default_callback_url = ui.callback_url();

        let storage = match &self.storage {
            RawStorageConfig::File { dir } => StorageConfig::File { dir: dir.clone() },
            RawStorageConfig::EncryptedFile {
                dir,
                key_file,
                key_env,
            } => {
                let key =
                    resolve_encryption_key(key_file.as_deref(), key_env.as_deref(), &env_lookup)?;
                StorageConfig::EncryptedFile {
                    dir: dir.clone(),
                    key,
                }
            }
            RawStorageConfig::Memory => StorageConfig::Memory,
        };

        let mut credentials = BTreeMap::new();
        for (id, raw_cred) in &self.credentials {
            let prefix = format!("credentials.{id}");
            let resolved = match raw_cred {
                RawCredentialConfig::Static(raw) => {
                    let token = resolve_required_secret(
                        &format!("{prefix}.token"),
                        raw.token_env.as_deref(),
                        raw.token_file.as_deref(),
                        &env_lookup,
                    )?;
                    CredentialConfig::Static(StaticCredentialConfig {
                        token,
                        scheme: raw.scheme.trim().to_owned(),
                    })
                }
                RawCredentialConfig::OAuthStatic(raw) => {
                    let resolved_client_id = if let Some(inline) = &raw.client_id {
                        inline.trim().to_owned()
                    } else {
                        resolve_required_secret(
                            &format!("{prefix}.client_id"),
                            raw.client_id_env.as_deref(),
                            raw.client_id_file.as_deref(),
                            &env_lookup,
                        )?
                        .expose_secret()
                        .to_owned()
                    };

                    let resolved_client_secret = resolve_optional_secret(
                        &format!("{prefix}.client_secret"),
                        raw.client_secret_env.as_deref(),
                        raw.client_secret_file.as_deref(),
                        &env_lookup,
                    )?;

                    CredentialConfig::OAuthStatic(OAuthStaticConfig {
                        auth_server: raw.auth_server.clone(),
                        resource: raw.resource.clone(),
                        authorization_endpoint: raw.authorization_endpoint.clone(),
                        token_endpoint: raw.token_endpoint.clone(),
                        client_id: resolved_client_id,
                        client_secret: resolved_client_secret,
                        scopes: raw.scopes.clone(),
                        redirect_uri: raw
                            .redirect_uri
                            .clone()
                            .unwrap_or_else(|| default_callback_url.clone()),
                        pkce: raw.pkce,
                        extra_auth_params: raw.extra_auth_params.clone(),
                    })
                }
                RawCredentialConfig::OAuthDcr(raw) => CredentialConfig::OAuthDcr(OAuthDcrConfig {
                    resource: raw.resource.clone(),
                    auth_server: raw.auth_server.clone(),
                    scopes: raw.scopes.clone(),
                    redirect_uri: raw
                        .redirect_uri
                        .clone()
                        .unwrap_or_else(|| default_callback_url.clone()),
                    pkce: raw.pkce,
                    extra_auth_params: raw.extra_auth_params.clone(),
                    client_name: raw
                        .client_name
                        .as_deref()
                        .map(str::trim)
                        .map(str::to_owned)
                        .unwrap_or_else(|| DEFAULT_DCR_CLIENT_NAME.to_owned()),
                }),
            };
            credentials.insert(id.clone(), resolved);
        }

        Ok(Config {
            server,
            ui,
            storage,
            credentials,
        })
    }
}

impl Config {
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        RawConfig::from_toml_str(input)?.resolve()
    }

    pub fn from_toml_str_with_env<F>(input: &str, env_lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        RawConfig::from_toml_str(input)?.resolve_with(env_lookup)
    }

    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        RawConfig::from_file(path)?.resolve()
    }

    pub fn credential(&self, id: &CredentialId) -> Option<&CredentialConfig> {
        self.credentials.get(id)
    }
}

fn validate_http_url(field: &str, url: &Url) -> Result<(), ConfigError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ConfigError::InvalidUrl {
            field: field.to_owned(),
            message: format!(
                "unsupported scheme '{}'; expected http or https",
                url.scheme()
            ),
        });
    }
    if url.host_str().is_none() {
        return Err(ConfigError::InvalidUrl {
            field: field.to_owned(),
            message: "URL must contain a host".to_owned(),
        });
    }
    Ok(())
}

fn validate_base_url(field: &str, url: &Url) -> Result<(), ConfigError> {
    validate_http_url(field, url)?;
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ConfigError::InvalidUrl {
            field: field.to_owned(),
            message: "base URL must not include a query string or fragment".to_owned(),
        });
    }
    Ok(())
}

fn validate_auth_scheme(field: &str, scheme: &str) -> Result<(), ConfigError> {
    let trimmed = scheme.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::InvalidValue {
            field: field.to_owned(),
            message: "authorization scheme must not be empty".to_owned(),
        });
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(ConfigError::InvalidValue {
            field: field.to_owned(),
            message: "authorization scheme must not contain whitespace or control characters"
                .to_owned(),
        });
    }
    Ok(())
}

fn validate_exactly_one_secret_ref(
    prefix: &str,
    name: &str,
    env_var: &Option<String>,
    file_path: &Option<PathBuf>,
) -> Result<(), ConfigError> {
    match (env_var, file_path) {
        (Some(_), Some(_)) => Err(ConfigError::InvalidSecretSource {
            field: format!("{prefix}.{name}"),
            message: format!("specify only one of {name}_env or {name}_file, not both"),
        }),
        (None, None) => Err(ConfigError::InvalidSecretSource {
            field: format!("{prefix}.{name}"),
            message: format!("must specify either {name}_env or {name}_file"),
        }),
        (Some(var), None) if var.trim().is_empty() => Err(ConfigError::InvalidSecretSource {
            field: format!("{prefix}.{name}_env"),
            message: "environment variable name must not be empty".to_owned(),
        }),
        (None, Some(path)) if path.as_os_str().is_empty() => {
            Err(ConfigError::InvalidSecretSource {
                field: format!("{prefix}.{name}_file"),
                message: "path must not be empty".to_owned(),
            })
        }
        _ => Ok(()),
    }
}

fn validate_at_most_one_secret_ref(
    prefix: &str,
    name: &str,
    env_var: &Option<String>,
    file_path: &Option<PathBuf>,
) -> Result<(), ConfigError> {
    match (env_var, file_path) {
        (Some(_), Some(_)) => Err(ConfigError::InvalidSecretSource {
            field: format!("{prefix}.{name}"),
            message: format!("specify at most one of {name}_env or {name}_file, not both"),
        }),
        (Some(var), None) if var.trim().is_empty() => Err(ConfigError::InvalidSecretSource {
            field: format!("{prefix}.{name}_env"),
            message: "environment variable name must not be empty".to_owned(),
        }),
        (None, Some(path)) if path.as_os_str().is_empty() => {
            Err(ConfigError::InvalidSecretSource {
                field: format!("{prefix}.{name}_file"),
                message: "path must not be empty".to_owned(),
            })
        }
        _ => Ok(()),
    }
}

fn resolve_required_secret<F>(
    field: &str,
    env_var: Option<&str>,
    file_path: Option<&Path>,
    env_lookup: &F,
) -> Result<SecretString, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match (env_var, file_path) {
        (Some(var), None) => {
            let val = env_lookup(var).ok_or_else(|| ConfigError::MissingEnvVar {
                field: field.to_owned(),
                var: var.to_owned(),
            })?;
            let trimmed = trim_trailing_newlines(&val);
            if trimmed.is_empty() {
                return Err(ConfigError::EmptySecret {
                    field: field.to_owned(),
                });
            }
            Ok(SecretString::new(trimmed))
        }
        (None, Some(path)) => {
            let val =
                std::fs::read_to_string(path).map_err(|source| ConfigError::SecretFileRead {
                    field: field.to_owned(),
                    path: path.to_path_buf(),
                    source,
                })?;
            let trimmed = trim_trailing_newlines(&val);
            if trimmed.is_empty() {
                return Err(ConfigError::EmptySecret {
                    field: field.to_owned(),
                });
            }
            Ok(SecretString::new(trimmed))
        }
        _ => Err(ConfigError::InvalidSecretSource {
            field: field.to_owned(),
            message: "expected exactly one secret reference".to_owned(),
        }),
    }
}

fn resolve_optional_secret<F>(
    field: &str,
    env_var: Option<&str>,
    file_path: Option<&Path>,
    env_lookup: &F,
) -> Result<Option<SecretString>, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    if env_var.is_none() && file_path.is_none() {
        return Ok(None);
    }
    resolve_required_secret(field, env_var, file_path, env_lookup).map(Some)
}

fn resolve_encryption_key<F>(
    key_file: Option<&Path>,
    key_env: Option<&str>,
    env_lookup: &F,
) -> Result<EncryptionKey, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match (key_file, key_env) {
        (Some(path), None) => {
            let bytes = std::fs::read(path).map_err(|source| ConfigError::SecretFileRead {
                field: "storage.key_file".to_owned(),
                path: path.to_path_buf(),
                source,
            })?;
            parse_encryption_key_bytes("storage.key_file", &bytes)
        }
        (None, Some(var)) => {
            let val = env_lookup(var).ok_or_else(|| ConfigError::MissingEnvVar {
                field: "storage.key_env".to_owned(),
                var: var.to_owned(),
            })?;
            parse_encryption_key_str("storage.key_env", &val)
        }
        _ => Err(ConfigError::InvalidSecretSource {
            field: "storage".to_owned(),
            message: "expected exactly one of key_file or key_env".to_owned(),
        }),
    }
}

/// Decodes a 32-byte ChaCha20-Poly1305 encryption key from either raw 32 bytes,
/// a 64-character hex string, or base64 (standard or URL-safe, padded or unpadded).
pub fn parse_encryption_key_bytes(field: &str, raw: &[u8]) -> Result<EncryptionKey, ConfigError> {
    if raw.len() == 32 {
        let mut buf = [0u8; 32];
        buf.copy_from_slice(raw);
        return Ok(EncryptionKey::from_bytes(buf));
    }
    let text = std::str::from_utf8(raw).map_err(|_| ConfigError::InvalidEncryptionKey {
        field: field.to_owned(),
        message: "key must be raw 32 bytes, 64-char hex, or 32-byte base64".to_owned(),
    })?;
    parse_encryption_key_str(field, text)
}

/// Decodes a 32-byte ChaCha20-Poly1305 encryption key from a 64-character hex
/// string or base64 (standard or URL-safe, padded or unpadded).
pub fn parse_encryption_key_str(field: &str, raw: &str) -> Result<EncryptionKey, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::EmptySecret {
            field: field.to_owned(),
        });
    }

    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut buf = [0u8; 32];
        for (i, chunk) in trimmed.as_bytes().chunks_exact(2).enumerate() {
            let hi = hex_nibble(chunk[0]).unwrap();
            let lo = hex_nibble(chunk[1]).unwrap();
            buf[i] = (hi << 4) | lo;
        }
        return Ok(EncryptionKey::from_bytes(buf));
    }

    for engine in [
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::STANDARD_NO_PAD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(decoded) = engine.decode(trimmed) {
            if decoded.len() == 32 {
                let mut buf = [0u8; 32];
                buf.copy_from_slice(&decoded);
                return Ok(EncryptionKey::from_bytes(buf));
            }
        }
    }

    Err(ConfigError::InvalidEncryptionKey {
        field: field.to_owned(),
        message: "key must decode to exactly 32 bytes (64-char hex or base64)".to_owned(),
    })
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn trim_trailing_newlines(s: &str) -> &str {
    s.trim_end_matches(['\r', '\n'])
}

fn join_url_path(base: &Url, suffix: &str) -> Url {
    let mut joined = base.clone();
    let base_path = joined.path().trim_end_matches('/');
    let clean_suffix = suffix.trim_start_matches('/');
    let new_path = if base_path.is_empty() {
        format!("/{clean_suffix}")
    } else {
        format!("{base_path}/{clean_suffix}")
    };
    joined.set_path(&new_path);
    joined.set_query(None);
    joined.set_fragment(None);
    joined
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use tempfile::TempDir;

    use super::*;

    fn map_env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key: &str| map.get(key).cloned()
    }

    #[test]
    fn parses_full_config_with_all_credential_and_storage_types() {
        let dir = TempDir::new().unwrap();
        let token_file = dir.path().join("static_token");
        std::fs::write(&token_file, "file-secret-token\n").unwrap();
        let client_secret_file = dir.path().join("google_secret");
        std::fs::write(&client_secret_file, "google-client-secret\r\n").unwrap();
        let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let toml = format!(
            r#"
[server]
token_listen = "127.0.0.1:9091"
ui_listen = "127.0.0.1:9092"
refresh_margin_secs = 180
pending_auth_ttl_secs = 900

[ui]
public_base_url = "https://homelab.example.ts.net"
title = "Homelab Auth"

[storage]
type = "encrypted_file"
dir = "/var/lib/oauth-broker"
key_env = "BROKER_KEY"

[credentials.api-key]
type = "static"
token_file = "{token_file}"
scheme = "Token"

[credentials.google-work]
type = "oauth_static"
auth_server = "https://accounts.google.com"
client_id_env = "GOOGLE_CLIENT_ID"
client_secret_file = "{client_secret_file}"
scopes = ["openid", "email", "https://www.googleapis.com/auth/drive.readonly"]
pkce = true

[credentials.google-work.extra_auth_params]
access_type = "offline"
prompt = "consent"

[credentials.notion-dcr]
type = "oauth_dcr"
resource = "https://api.notion.example/v1"
scopes = ["read"]
client_name = "Homelab Broker"
"#,
            token_file = token_file.display(),
            client_secret_file = client_secret_file.display()
        );

        let cfg = Config::from_toml_str_with_env(
            &toml,
            map_env(&[
                ("BROKER_KEY", key_hex),
                ("GOOGLE_CLIENT_ID", "google-cid-123"),
            ]),
        )
        .unwrap();

        assert_eq!(cfg.server.token_listen, "127.0.0.1:9091".parse().unwrap());
        assert_eq!(cfg.server.ui_listen, "127.0.0.1:9092".parse().unwrap());
        assert_eq!(cfg.server.refresh_margin_secs, 180);
        assert_eq!(cfg.server.pending_auth_ttl_secs, 900);
        assert_eq!(cfg.ui.title, "Homelab Auth");
        assert_eq!(
            cfg.ui.callback_url().as_str(),
            "https://homelab.example.ts.net/auth/callback"
        );

        match &cfg.storage {
            StorageConfig::EncryptedFile { dir, key } => {
                assert_eq!(dir, Path::new("/var/lib/oauth-broker"));
                assert_eq!(key.as_bytes()[0], 0x01);
                assert_eq!(key.as_bytes()[31], 0xef);
            }
            other => panic!("unexpected storage: {other:?}"),
        }

        let static_cred = cfg
            .credential(&CredentialId::new("api-key").unwrap())
            .unwrap();
        match static_cred {
            CredentialConfig::Static(s) => {
                assert_eq!(s.token.expose_secret(), "file-secret-token");
                assert_eq!(s.scheme, "Token");
            }
            other => panic!("unexpected cred: {other:?}"),
        }

        let google = cfg
            .credential(&CredentialId::new("google-work").unwrap())
            .unwrap();
        match google {
            CredentialConfig::OAuthStatic(o) => {
                assert_eq!(o.client_id, "google-cid-123");
                assert_eq!(
                    o.client_secret.as_ref().unwrap().expose_secret(),
                    "google-client-secret"
                );
                assert_eq!(
                    o.redirect_uri.as_str(),
                    "https://homelab.example.ts.net/auth/callback"
                );
                assert_eq!(
                    o.extra_auth_params.get("access_type").map(String::as_str),
                    Some("offline")
                );
            }
            other => panic!("unexpected cred: {other:?}"),
        }

        let dcr = cfg
            .credential(&CredentialId::new("notion-dcr").unwrap())
            .unwrap();
        match dcr {
            CredentialConfig::OAuthDcr(d) => {
                assert_eq!(d.resource.as_str(), "https://api.notion.example/v1");
                assert!(d.pkce);
                assert_eq!(d.client_name, "Homelab Broker");
                assert_eq!(
                    d.redirect_uri.as_str(),
                    "https://homelab.example.ts.net/auth/callback"
                );
            }
            other => panic!("unexpected cred: {other:?}"),
        }

        // Verify Config Debug output never leaks any resolved secret.
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("file-secret-token"));
        assert!(!debug.contains("google-client-secret"));
        assert!(!debug.contains(key_hex));
    }

    #[test]
    fn defaults_are_applied_for_minimal_config() {
        let toml = r#"
[ui]
public_base_url = "https://auth.example.com/broker/"

[storage]
type = "memory"

[credentials.slack]
type = "oauth_static"
authorization_endpoint = "https://slack.com/oauth/v2/authorize"
token_endpoint = "https://slack.com/api/oauth.v2.access"
client_id = "slack-cid"
"#;

        let cfg = Config::from_toml_str_with_env(toml, map_env(&[])).unwrap();
        assert_eq!(cfg.server.token_listen, DEFAULT_TOKEN_LISTEN);
        assert_eq!(cfg.server.ui_listen, DEFAULT_UI_LISTEN);
        assert_eq!(cfg.server.refresh_margin_secs, DEFAULT_REFRESH_MARGIN_SECS);
        assert_eq!(
            cfg.server.pending_auth_ttl_secs,
            DEFAULT_PENDING_AUTH_TTL_SECS
        );
        assert_eq!(cfg.ui.title, DEFAULT_UI_TITLE);
        assert_eq!(
            cfg.ui.callback_url().as_str(),
            "https://auth.example.com/broker/auth/callback"
        );
        assert_eq!(cfg.storage, StorageConfig::Memory);

        match cfg
            .credential(&CredentialId::new("slack").unwrap())
            .unwrap()
        {
            CredentialConfig::OAuthStatic(o) => {
                assert!(o.pkce);
                assert!(o.client_secret.is_none());
                assert_eq!(
                    o.redirect_uri.as_str(),
                    "https://auth.example.com/broker/auth/callback"
                );
            }
            other => panic!("unexpected cred: {other:?}"),
        }
    }

    #[test]
    fn supports_base64_and_raw_encryption_keys() {
        let dir = TempDir::new().unwrap();
        let raw_bytes = [0x42u8; 32];
        let raw_path = dir.path().join("raw.key");
        std::fs::write(&raw_path, raw_bytes).unwrap();

        let b64 = base64::engine::general_purpose::STANDARD.encode(raw_bytes);
        let b64_path = dir.path().join("b64.key");
        std::fs::write(&b64_path, format!("{b64}\n")).unwrap();

        let from_raw =
            parse_encryption_key_bytes("storage.key_file", &std::fs::read(&raw_path).unwrap())
                .unwrap();
        let from_b64_file =
            parse_encryption_key_bytes("storage.key_file", &std::fs::read(&b64_path).unwrap())
                .unwrap();
        let from_b64_env = parse_encryption_key_str("storage.key_env", &b64).unwrap();

        assert_eq!(from_raw, from_b64_file);
        assert_eq!(from_raw, from_b64_env);
        assert_eq!(from_raw.as_bytes(), &raw_bytes);

        assert!(matches!(
            parse_encryption_key_str("storage.key_env", "too-short"),
            Err(ConfigError::InvalidEncryptionKey { .. })
        ));
    }

    #[test]
    fn rejects_invalid_configs() {
        // 1. Unknown field rejected
        let unknown_field = r#"
[ui]
public_base_url = "https://example.com"
bogus = true
[storage]
type = "memory"
"#;
        assert!(matches!(
            RawConfig::from_toml_str(unknown_field),
            Err(ConfigError::Parse(_))
        ));

        // 2. Identical token_listen and ui_listen rejected
        let same_listen = r#"
[server]
token_listen = "127.0.0.1:8091"
ui_listen = "127.0.0.1:8091"
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
"#;
        assert!(matches!(
            RawConfig::from_toml_str(same_listen),
            Err(ConfigError::InvalidValue { .. })
        ));

        // 3. Invalid credential id rejected
        let bad_id = r#"
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials."Bad/Name"]
type = "static"
token_env = "TOK"
"#;
        assert!(matches!(
            RawConfig::from_toml_str(bad_id),
            Err(ConfigError::Parse(_))
        ));

        // 4. Both token_env and token_file rejected
        let both_tokens = r#"
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "static"
token_env = "TOK"
token_file = "/run/secrets/tok"
"#;
        assert!(matches!(
            RawConfig::from_toml_str(both_tokens),
            Err(ConfigError::InvalidSecretSource { .. })
        ));

        // 5. oauth_static missing endpoints rejected
        let missing_endpoints = r#"
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "oauth_static"
client_id = "cid"
"#;
        assert!(matches!(
            RawConfig::from_toml_str(missing_endpoints),
            Err(ConfigError::InvalidEndpoint { .. })
        ));

        // 6. encrypted_file missing key_file and key_env rejected
        let missing_key = r#"
[ui]
public_base_url = "https://example.com"
[storage]
type = "encrypted_file"
dir = "/tmp/broker"
"#;
        assert!(matches!(
            RawConfig::from_toml_str(missing_key),
            Err(ConfigError::InvalidSecretSource { .. })
        ));

        // 7. Missing env var caught at resolve() while validate_structure() succeeds
        let missing_env = r#"
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "static"
token_env = "MISSING_VAR"
"#;
        let raw = RawConfig::from_toml_str(missing_env).unwrap();
        assert!(matches!(
            raw.resolve_with(map_env(&[])),
            Err(ConfigError::MissingEnvVar { .. })
        ));

        // 8. Non-http/https public_base_url rejected
        let bad_scheme = r#"
[ui]
public_base_url = "ftp://example.com"
[storage]
type = "memory"
"#;
        assert!(matches!(
            RawConfig::from_toml_str(bad_scheme),
            Err(ConfigError::InvalidUrl { .. })
        ));

        // 9. Unknown field inside credential table rejected
        let bad_cred_field = r#"
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "static"
token_env = "TOK"
unknown_key = 123
"#;
        assert!(matches!(
            RawConfig::from_toml_str(bad_cred_field),
            Err(ConfigError::Parse(_))
        ));

        // 10. Partial explicit endpoints without discovery rejected
        let partial_endpoints = r#"
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "oauth_static"
authorization_endpoint = "https://auth.example/authorize"
client_id = "cid"
"#;
        assert!(matches!(
            RawConfig::from_toml_str(partial_endpoints),
            Err(ConfigError::InvalidEndpoint { .. })
        ));

        // 11. Multiple client_id sources rejected
        let dup_client_id = r#"
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "oauth_static"
auth_server = "https://auth.example"
client_id = "inline"
client_id_env = "CID_ENV"
"#;
        assert!(matches!(
            RawConfig::from_toml_str(dup_client_id),
            Err(ConfigError::InvalidSecretSource { .. })
        ));

        // 12. Multiple client_secret sources rejected
        let dup_client_secret = r#"
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "oauth_static"
auth_server = "https://auth.example"
client_id = "inline"
client_secret_env = "SEC_ENV"
client_secret_file = "/run/secrets/sec"
"#;
        assert!(matches!(
            RawConfig::from_toml_str(dup_client_secret),
            Err(ConfigError::InvalidSecretSource { .. })
        ));
    }

    #[test]
    fn loads_config_from_file_with_file_storage_and_overrides() {
        let dir = TempDir::new().unwrap();
        let cid_file = dir.path().join("client_id");
        std::fs::write(&cid_file, "file-client-id\n").unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            format!(
                r#"
[ui]
public_base_url = "https://broker.example.net/sub"

[storage]
type = "file"
dir = "{state_dir}"

[credentials.static-env]
type = "static"
token_env = "STATIC_TOK"

[credentials.oauth-resource]
type = "oauth_static"
resource = "https://api.example.net/v1"
client_id_file = "{cid_file}"
redirect_uri = "https://custom.example.net/cb"
pkce = false

[credentials.dcr-custom]
type = "oauth_dcr"
resource = "https://service.example.net"
auth_server = "https://id.example.net"
redirect_uri = "https://custom.example.net/dcr-cb"
"#,
                state_dir = dir.path().display(),
                cid_file = cid_file.display()
            ),
        )
        .unwrap();

        let raw = RawConfig::from_file(&cfg_path).unwrap();
        assert_eq!(raw.credentials.len(), 3);

        let cfg = raw
            .resolve_with(map_env(&[("STATIC_TOK", "env-token-val")]))
            .unwrap();
        assert_eq!(
            cfg.storage,
            StorageConfig::File {
                dir: dir.path().to_path_buf()
            }
        );
        assert_eq!(
            cfg.ui.callback_url().as_str(),
            "https://broker.example.net/sub/auth/callback"
        );

        match cfg
            .credential(&CredentialId::new("static-env").unwrap())
            .unwrap()
        {
            CredentialConfig::Static(s) => {
                assert_eq!(s.scheme, "Bearer");
                assert_eq!(s.token.expose_secret(), "env-token-val");
            }
            other => panic!("unexpected cred: {other:?}"),
        }

        match cfg
            .credential(&CredentialId::new("oauth-resource").unwrap())
            .unwrap()
        {
            CredentialConfig::OAuthStatic(o) => {
                assert_eq!(o.client_id, "file-client-id");
                assert!(!o.pkce);
                assert_eq!(o.redirect_uri.as_str(), "https://custom.example.net/cb");
            }
            other => panic!("unexpected cred: {other:?}"),
        }

        match cfg
            .credential(&CredentialId::new("dcr-custom").unwrap())
            .unwrap()
        {
            CredentialConfig::OAuthDcr(d) => {
                assert_eq!(d.client_name, DEFAULT_DCR_CLIENT_NAME);
                assert_eq!(
                    d.auth_server.as_ref().unwrap().as_str(),
                    "https://id.example.net/"
                );
                assert_eq!(d.redirect_uri.as_str(), "https://custom.example.net/dcr-cb");
            }
            other => panic!("unexpected cred: {other:?}"),
        }
    }
}
