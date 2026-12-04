use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use url::Url;

use crate::error::ConfigError;
use crate::secret::{
    validate_auth_scheme, AuthorizedHeader, EncryptionKey, InvalidAuthHeader, SecretString,
};

pub const DEFAULT_PROXY_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8090);
pub const DEFAULT_UI_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8092);
pub const DEFAULT_REFRESH_MARGIN_SECS: u64 = 300;
pub const DEFAULT_PENDING_AUTH_TTL_SECS: u64 = 600;
pub const DEFAULT_REFRESH_MARGIN: Duration = Duration::from_secs(DEFAULT_REFRESH_MARGIN_SECS);
pub const DEFAULT_PENDING_AUTH_TTL: Duration = Duration::from_secs(DEFAULT_PENDING_AUTH_TTL_SECS);
pub const DEFAULT_UI_TITLE: &str = "OAuth Broker";
pub const DEFAULT_AUTH_SCHEME: &str = "Bearer";
pub const DEFAULT_DCR_CLIENT_NAME: &str = "oauth-broker";

/// Network and timing parameters for the broker listeners and token lifecycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerSettings {
    pub proxy_listen: SocketAddr,
    pub ui_listen: SocketAddr,
    pub refresh_margin: Duration,
    pub pending_auth_ttl: Duration,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            proxy_listen: DEFAULT_PROXY_LISTEN,
            ui_listen: DEFAULT_UI_LISTEN,
            refresh_margin: DEFAULT_REFRESH_MARGIN,
            pending_auth_ttl: DEFAULT_PENDING_AUTH_TTL,
        }
    }
}

impl ServerSettings {
    /// Validates listener separation and positive TTL invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.proxy_listen.port() != 0 && self.proxy_listen == self.ui_listen {
            return Err(ConfigError::InvalidValue {
                field: "server.proxy_listen / server.ui_listen".to_owned(),
                message: format!(
                    "proxy_listen and ui_listen must be distinct addresses (both are {})",
                    self.proxy_listen
                ),
            });
        }
        if self.pending_auth_ttl.is_zero() {
            return Err(ConfigError::InvalidValue {
                field: "server.pending_auth_ttl_secs".to_owned(),
                message: "must be greater than zero".to_owned(),
            });
        }
        Ok(())
    }
}

/// Public presentation settings for the operator authorization UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiSettings {
    pub public_base_url: Url,
    pub title: String,
}

impl UiSettings {
    /// Builds the default OAuth callback URL (`{public_base_url}/auth/callback`).
    pub fn callback_url(&self) -> Url {
        join_url_path(&self.public_base_url, "/auth/callback")
    }
}

/// Pure domain specification of the credential storage backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageSpec {
    Memory,
    File { dir: PathBuf },
    EncryptedFile { dir: PathBuf, key: EncryptionKey },
}

/// Secret-free discriminant of a credential's authentication strategy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialKind {
    Static,
    OAuthStatic,
    OAuthDcr,
}

impl CredentialKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::OAuthStatic => "oauth_static",
            Self::OAuthDcr => "oauth_dcr",
        }
    }
}

/// Validated static credential that infallibly dispenses affine `AuthorizedHeader`s.
///
/// Constructing `StaticSpec` proves at config resolution time that `scheme`
/// and `token` form a valid HTTP `Authorization` header, making dispensing
/// static credentials infallible at request time while never exposing the raw
/// secret back to callers outside `oauth-broker-kernel`.
#[derive(Clone, PartialEq, Eq)]
pub struct StaticSpec {
    scheme: String,
    token: SecretString,
}

impl StaticSpec {
    pub fn new(scheme: impl Into<String>, token: SecretString) -> Result<Self, InvalidAuthHeader> {
        let raw_scheme = scheme.into();
        let normalized_scheme = validate_auth_scheme(&raw_scheme)?;
        // Proof witness: verify header bytes are valid before constructing StaticSpec.
        let _validated = AuthorizedHeader::from_scheme_and_token(&normalized_scheme, &token)?;
        Ok(Self {
            scheme: normalized_scheme,
            token,
        })
    }

    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Dispenses a fresh affine HTTP `Authorization` header value.
    ///
    /// Infallible because `StaticSpec::new` proved `(scheme, token)` valid at
    /// construction and both fields are immutable.
    pub fn dispense_header(&self) -> AuthorizedHeader {
        AuthorizedHeader::from_scheme_and_token(&self.scheme, &self.token)
            .expect("StaticSpec validated authorization header at construction")
    }
}

impl fmt::Debug for StaticSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticSpec")
            .field("scheme", &self.scheme)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// How an OAuth 2.1 credential identifies its client to the authorization server.
#[derive(Clone, PartialEq, Eq)]
pub enum OAuthClientMode {
    StaticClient {
        client_id: String,
        client_secret: Option<SecretString>,
    },
    DynamicRegistration {
        client_name: String,
    },
}

impl fmt::Debug for OAuthClientMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaticClient {
                client_id,
                client_secret,
            } => f
                .debug_struct("StaticClient")
                .field("client_id", client_id)
                .field(
                    "client_secret",
                    &client_secret.as_ref().map(|_| "[REDACTED]"),
                )
                .finish(),
            Self::DynamicRegistration { client_name } => f
                .debug_struct("DynamicRegistration")
                .field("client_name", client_name)
                .finish(),
        }
    }
}

/// Exhaustive algebraic representation of OAuth endpoint discovery modes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscoveryMode {
    /// Both authorization and token endpoints are known statically (no network discovery).
    Explicit {
        authorization_endpoint: Url,
        token_endpoint: Url,
        resource: Option<Url>,
    },
    /// Discover metadata directly from an authorization server issuer URL (RFC 8414 / OIDC).
    Issuer {
        auth_server: Url,
        resource: Option<Url>,
    },
    /// Discover protected resource metadata (RFC 9728), then its authorization server (RFC 8414).
    Resource { resource: Url },
}

impl DiscoveryMode {
    /// Returns the RFC 8707 `resource` indicator URL if configured.
    pub fn resource(&self) -> Option<&Url> {
        match self {
            Self::Explicit { resource, .. } | Self::Issuer { resource, .. } => resource.as_ref(),
            Self::Resource { resource } => Some(resource),
        }
    }
}

/// Resolved OAuth 2.1 credential specification with invalid states eliminated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthSpec {
    pub client: OAuthClientMode,
    pub discovery: DiscoveryMode,
    pub scopes: Vec<String>,
    pub redirect_uri: Url,
    pub pkce: bool,
    pub extra_auth_params: BTreeMap<String, String>,
}

impl OAuthSpec {
    pub fn kind(&self) -> CredentialKind {
        match self.client {
            OAuthClientMode::StaticClient { .. } => CredentialKind::OAuthStatic,
            OAuthClientMode::DynamicRegistration { .. } => CredentialKind::OAuthDcr,
        }
    }

    pub fn resource(&self) -> Option<&Url> {
        self.discovery.resource()
    }

    /// Returns `true` when `redirect_uri` targets a loopback host (`localhost`,
    /// `127.0.0.1`, `::1`), typical of Desktop OAuth apps using manual paste.
    pub fn is_loopback_redirect(&self) -> bool {
        matches!(
            self.redirect_uri.host_str(),
            Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
        )
    }
}

/// Resolved credential specification (static token or OAuth 2.1 flow).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialSpec {
    Static(StaticSpec),
    OAuth(Box<OAuthSpec>),
}

impl CredentialSpec {
    pub fn oauth(spec: OAuthSpec) -> Self {
        Self::OAuth(Box::new(spec))
    }

    pub fn kind(&self) -> CredentialKind {
        match self {
            Self::Static(_) => CredentialKind::Static,
            Self::OAuth(oauth) => oauth.kind(),
        }
    }

    pub fn as_oauth(&self) -> Option<&OAuthSpec> {
        match self {
            Self::Static(_) => None,
            Self::OAuth(oauth) => Some(oauth),
        }
    }

    pub fn is_loopback_redirect(&self) -> bool {
        self.as_oauth().is_some_and(OAuthSpec::is_loopback_redirect)
    }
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
