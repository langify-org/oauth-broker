use std::path::PathBuf;

use thiserror::Error;

use crate::types::CredentialId;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse config TOML: {0}")]
    Parse(#[from] toml::de::Error),

    #[error("invalid credential id '{value}': {reason}")]
    InvalidCredentialId { value: String, reason: String },

    #[error("missing environment variable '{var}' required by {field}")]
    MissingEnvVar { field: String, var: String },

    #[error("secret value for {field} is empty")]
    EmptySecret { field: String },

    #[error("failed to read secret file {path} for {field}: {source}")]
    SecretFileRead {
        field: String,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid secret source for {field}: {message}")]
    InvalidSecretSource { field: String, message: String },

    #[error("invalid OAuth endpoint configuration for credential '{credential}': {message}")]
    InvalidEndpoint { credential: String, message: String },

    #[error("invalid URL for {field}: {message}")]
    InvalidUrl { field: String, message: String },

    #[error("invalid value for {field}: {message}")]
    InvalidValue { field: String, message: String },

    #[error("invalid encryption key for {field}: {message}")]
    InvalidEncryptionKey { field: String, message: String },
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("store I/O error{}: {source}", path.as_ref().map(|p| format!(" ({})", p.display())).unwrap_or_default())]
    Io {
        path: Option<PathBuf>,
        #[source]
        source: std::io::Error,
    },

    #[error("store serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("encryption error: {0}")]
    Encryption(String),

    #[error("decryption error: {0}")]
    Decryption(String),

    #[error("corrupted stored credential data: {0}")]
    CorruptedData(String),

    #[error("invalid storage encryption key: {0}")]
    InvalidKey(String),

    #[error("store backend error: {0}")]
    Backend(String),
}

#[derive(Debug, Error)]
pub enum OAuthError {
    #[error("HTTP transport error during {context}: {message}")]
    Transport { context: String, message: String },

    #[error("unexpected HTTP status {status} during {context}: {body}")]
    HttpStatus {
        context: String,
        status: u16,
        body: String,
    },

    #[error("OAuth discovery error: {0}")]
    Discovery(String),

    #[error("dynamic client registration failed: {0}")]
    Registration(String),

    #[error("authorization code exchange failed: {0}")]
    TokenExchange(String),

    #[error("token refresh failed: {0}")]
    TokenRefresh(String),

    #[error("upstream rejected refresh token (invalid_grant): {0}")]
    InvalidGrant(String),

    #[error("invalid OAuth server response: {0}")]
    InvalidResponse(String),

    #[error("missing required OAuth endpoint: {0}")]
    MissingEndpoint(&'static str),

    #[error("OAuth configuration error: {0}")]
    Configuration(String),
}

impl OAuthError {
    pub fn from_reqwest(context: impl Into<String>, err: reqwest::Error) -> Self {
        Self::Transport {
            context: context.into(),
            message: err.to_string(),
        }
    }
}

#[derive(Debug, Error)]
pub enum BrokerError {
    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error(transparent)]
    Store(#[from] StoreError),

    #[error(transparent)]
    OAuth(#[from] OAuthError),

    #[error("unknown credential '{0}'")]
    UnknownCredential(CredentialId),

    #[error("credential '{credential}' is not authorized: {reason}")]
    NotAuthorized {
        credential: CredentialId,
        reason: String,
    },

    #[error("credential '{credential}' cannot be refreshed: {reason}")]
    RefreshUnavailable {
        credential: CredentialId,
        reason: String,
    },

    #[error("invalid or expired authorization state: {0}")]
    InvalidAuthState(String),

    #[error("operation unsupported for credential '{credential}': {message}")]
    UnsupportedOperation {
        credential: CredentialId,
        message: String,
    },

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("internal broker error: {0}")]
    Internal(String),
}
