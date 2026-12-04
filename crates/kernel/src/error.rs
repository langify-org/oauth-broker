use std::path::PathBuf;

use thiserror::Error;

pub use crate::id::InvalidCredentialId;
pub use crate::route::{InvalidRoute, InvalidRoutePrefix};
pub use crate::secret::{InvalidAuthHeader, InvalidPkceVerifier};

use crate::id::CredentialId;

/// Errors raised while parsing, syntax-checking, or resolving `config.toml`.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse config TOML: {0}")]
    Parse(String),

    #[error(transparent)]
    InvalidCredentialId(#[from] InvalidCredentialId),

    #[error(transparent)]
    InvalidRoutePrefix(#[from] InvalidRoutePrefix),

    #[error(transparent)]
    InvalidRoute(#[from] InvalidRoute),

    #[error("route '{prefix}' references unknown credential '{credential}'")]
    UnknownRouteCredential { prefix: String, credential: String },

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

    #[error("invalid authorization header for {field}: {source}")]
    InvalidAuthHeader {
        field: String,
        #[source]
        source: InvalidAuthHeader,
    },
}

/// Errors raised by `CredentialStore` backends.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("store I/O error{}: {source}", path.as_ref().map(|p| format!(" ({})", p.display())).unwrap_or_default())]
    Io {
        path: Option<PathBuf>,
        #[source]
        source: std::io::Error,
    },

    #[error("store serialization error: {0}")]
    Serialization(String),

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

/// Errors raised by outbound OAuth 2.1 / RFC 9728 / RFC 8414 / RFC 7591 calls.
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
    pub fn transport(context: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Transport {
            context: context.into(),
            message: message.into(),
        }
    }
}

/// Exact failure domain of `TokenDispenser::dispense` inside `oauth-broker-proxy`.
#[derive(Debug, Error)]
pub enum DispenseError {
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

    #[error(transparent)]
    OAuth(#[from] OAuthError),

    #[error(transparent)]
    Store(#[from] StoreError),

    #[error("credential '{credential}' produced an invalid authorization header: {source}")]
    InvalidHeader {
        credential: CredentialId,
        #[source]
        source: InvalidAuthHeader,
    },
}

/// Exact failure domain of the streaming HTTP/SSE reverse proxy (`oauth-broker-proxy`).
#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("failed to initialize upstream HTTP client: {0}")]
    ClientInit(String),

    #[error("gateway authorization required")]
    Unauthorized,

    #[error("no proxy route matches request path")]
    RouteNotFound,

    #[error("invalid proxy request: {0}")]
    BadRequest(String),

    #[error(transparent)]
    Dispense(#[from] DispenseError),

    #[error("upstream request timed out")]
    UpstreamTimeout,

    #[error("upstream HTTP transport error: {0}")]
    UpstreamTransport(String),
}

/// Exact failure domain of `AuthController` inside `oauth-broker-auth`.
#[derive(Debug, Error)]
pub enum HandshakeError {
    #[error("unknown credential '{0}'")]
    UnknownCredential(CredentialId),

    #[error("operation unsupported for credential '{credential}': {message}")]
    UnsupportedOperation {
        credential: CredentialId,
        message: String,
    },

    #[error("invalid or expired authorization state: {0}")]
    InvalidAuthState(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error(transparent)]
    OAuth(#[from] OAuthError),

    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Top-level composition-root error used by `oauth-broker` CLI and listeners.
#[derive(Debug, Error)]
pub enum BrokerError {
    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error(transparent)]
    Store(#[from] StoreError),

    #[error(transparent)]
    OAuth(#[from] OAuthError),

    #[error(transparent)]
    Dispense(#[from] DispenseError),

    #[error(transparent)]
    Proxy(#[from] ProxyError),

    #[error(transparent)]
    Handshake(#[from] HandshakeError),

    #[error("server error: {0}")]
    Serve(String),
}
