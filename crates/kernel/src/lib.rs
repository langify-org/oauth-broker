//! Pure domain kernel, secret wrappers, reverse proxy routing table, and
//! abstract trait boundaries for `oauth-broker`.
//!
//! This crate sits at the root of the workspace dependency DAG and deliberately
//! excludes HTTP servers (`axum`), HTTP clients (`reqwest`, `oauth2`), HTML
//! templates (`maud`), cryptography (`chacha20poly1305`), serialization
//! (`serde`, `toml`), and CLI parsers (`clap`).

pub mod clock;
pub mod error;
pub mod id;
pub mod oauth;
pub mod route;
pub mod secret;
pub mod spec;
pub mod store;
pub mod token;

pub use chrono::{DateTime, Utc};
pub use clock::{add_duration, sub_duration, Clock, FakeClock, SystemClock};
pub use error::{
    BrokerError, ConfigError, DispenseError, HandshakeError, InvalidAuthHeader,
    InvalidCredentialId, InvalidPkceVerifier, InvalidRoute, InvalidRoutePrefix, OAuthError,
    ProxyError, StoreError,
};
pub use http::{HeaderMap, HeaderName, HeaderValue};
pub use id::CredentialId;
pub use oauth::{
    build_authorization_url, discover_metadata, generate_pkce_verifier, generate_state,
    validate_http_url, AuthorizationUrlParams, BuiltAuthorizationUrl, ClientRegistrationRequest,
    OAuthClient, TokenExchangeRequest, TokenRefreshRequest, RESERVED_AUTH_PARAMS,
};
pub use route::{
    is_forbidden_route_header, is_hop_by_hop_header, GatewayAuthMode, ProxySettings, RoutePrefix,
    RouteSpec, RouteTable, DEFAULT_PROXY_CONNECT_TIMEOUT, DEFAULT_PROXY_CONNECT_TIMEOUT_SECS,
    DEFAULT_STRIP_WWW_AUTHENTICATE,
};
pub use secret::{
    validate_auth_scheme, AuthorizedHeader, EncryptionKey, GatewayToken, PkceVerifier, SecretString,
};
pub use spec::{
    CredentialKind, CredentialSpec, DiscoveryMode, OAuthClientMode, OAuthSpec, ServerSettings,
    StaticSpec, StorageSpec, UiSettings, DEFAULT_AUTH_SCHEME, DEFAULT_DCR_CLIENT_NAME,
    DEFAULT_PENDING_AUTH_TTL, DEFAULT_PENDING_AUTH_TTL_SECS, DEFAULT_PROXY_LISTEN,
    DEFAULT_REFRESH_MARGIN, DEFAULT_REFRESH_MARGIN_SECS, DEFAULT_UI_LISTEN, DEFAULT_UI_TITLE,
};
pub use store::CredentialStore;
pub use token::{
    AuthServerMetadata, CredentialHealth, CredentialLocks, CredentialStatusView, LastErrors,
    ProtectedResourceMetadata, RefreshDecision, RegisteredClient, StoredRecord, TokenFreshness,
    TokenSet,
};
