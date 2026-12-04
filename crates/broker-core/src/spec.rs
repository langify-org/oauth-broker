//! Parametric broker configuration specification, strongly-typed domain IDs,
//! cross-field validation, and canonical credential binding hashes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use http::header::{self, HeaderName, HeaderValue};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::url::{OutboundUrl, PublicBaseUrl, RedirectUrl};

pub const DEFAULT_REFRESH_MARGIN_SECS: u64 = 300;
pub const DEFAULT_PENDING_AUTH_TTL_SECS: u64 = 600;
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_MAX_CONCURRENT_PROXY_REQUESTS: usize = 256;

/// OAuth authorization query parameters reserved by the broker's own OAuth 2.1
/// / PKCE / RFC 8707 flow and forbidden in `extra_auth_params`.
pub const RESERVED_AUTH_PARAMS: &[&str] = &[
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method",
    "scope",
    "resource",
];

const FORBIDDEN_INJECT_HEADERS: &[&str] = &[
    "host",
    "connection",
    "transfer-encoding",
    "content-length",
    "te",
    "upgrade",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "trailer",
];

const FORBIDDEN_ROUTE_EXTRA_HEADERS: &[&str] = &[
    "host",
    "authorization",
    "cookie",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
];

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigError {
    #[error("invalid identifier `{value}`: must match [a-zA-Z0-9_-]{{1,64}}")]
    InvalidIdentifier { value: String },
    #[error("invalid route prefix `{value}`: {reason}")]
    InvalidRoutePrefix { value: String, reason: &'static str },
    #[error("invalid secret path: {reason}")]
    InvalidSecretPath { reason: &'static str },
    #[error("header `{header}` is forbidden for credential injection")]
    ForbiddenInjectHeader { header: String },
    #[error("invalid credential injection prefix: contains invalid HTTP header value characters")]
    InvalidInjectPrefix,
    #[error("proxy_listen and ui_listen must not be identical ({addr})")]
    IdenticalListenAddresses { addr: SocketAddr },
    #[error("invalid server setting `{field}`: must be at least {min}")]
    InvalidServerThreshold { field: &'static str, min: u64 },
    #[error("unauthenticated UI mode is only permitted on loopback ui_listen (got {addr})")]
    UnauthenticatedUiNonLoopback { addr: SocketAddr },
    #[error("storage.dir must not be empty")]
    EmptyStorageDir,
    #[error("storage.key `{key}` must not be located inside storage.dir `{dir}`")]
    KeyInsideStorageDir { key: PathBuf, dir: PathBuf },
    #[error("at least one client must be configured")]
    NoClients,
    #[error("at least one route must be configured")]
    NoRoutes,
    #[error("client `{client}` allowlist must not be empty")]
    EmptyClientRoutes { client: ClientName },
    #[error("client `{client}` references unknown route prefix `{route}`")]
    UnknownClientRoute {
        client: ClientName,
        route: RoutePrefix,
    },
    #[error("route `{route}` references unknown credential `{credential}`")]
    UnknownRouteCredential {
        route: RoutePrefix,
        credential: CredentialId,
    },
    #[error("credential `{credential}` has an empty OAuth `{field}`")]
    EmptyOAuthField {
        credential: CredentialId,
        field: &'static str,
    },
    #[error("credential `{credential}` cannot use a confidential client_secret with EndpointSource::Resource discovery (use AuthServer or Explicit)")]
    ConfidentialClientWithResourceDiscovery { credential: CredentialId },
    #[error(
        "credential `{credential}` uses DCR with Explicit endpoints but omits registration_url"
    )]
    DcrRequiresRegistrationUrl { credential: CredentialId },
    #[error("credential `{credential}` sets reserved or empty extra_auth_params key `{param}`")]
    ReservedAuthParam {
        credential: CredentialId,
        param: String,
    },
    #[error("credential `{credential}` contains invalid scope `{scope}`")]
    InvalidScope {
        credential: CredentialId,
        scope: String,
    },
    #[error("route `{route}` has invalid extra_headers name `{header}`")]
    InvalidExtraHeaderName { route: RoutePrefix, header: String },
    #[error("route `{route}` has invalid extra_headers value for `{header}`")]
    InvalidExtraHeaderValue { route: RoutePrefix, header: String },
    #[error("route `{route}` forbids extra_headers entry `{header}`")]
    ForbiddenExtraHeader { route: RoutePrefix, header: String },
    #[error("route `{route}` extra_headers `{header}` collides with credential `{credential}` injection header")]
    ExtraHeaderCollidesWithInject {
        route: RoutePrefix,
        credential: CredentialId,
        header: String,
    },
}

fn validate_identifier(raw: &str) -> Result<(), ConfigError> {
    if raw.is_empty()
        || raw.len() > 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ConfigError::InvalidIdentifier {
            value: raw.to_string(),
        });
    }
    Ok(())
}

macro_rules! define_id_type {
    ($name:ident, $doc:expr) => {
        #[doc = $doc]
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn parse(raw: &str) -> Result<Self, ConfigError> {
                validate_identifier(raw)?;
                Ok(Self(raw.to_string()))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = ConfigError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Self::parse(&raw).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_id_type!(
    CredentialId,
    "Validated credential identifier (`[a-zA-Z0-9_-]{1,64}`)."
);
define_id_type!(
    ClientName,
    "Validated proxy client identifier (`[a-zA-Z0-9_-]{1,64}`)."
);

/// Validated route path prefix.
///
/// Must start with `/`, have no trailing `/` unless `/`, no `..`, no `//`, no
/// query/fragment, and no whitespace or control characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RoutePrefix(String);

impl RoutePrefix {
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let err = |reason| ConfigError::InvalidRoutePrefix {
            value: raw.to_string(),
            reason,
        };
        if !raw.starts_with('/') {
            return Err(err("must start with `/`"));
        }
        if raw.len() > 1 && raw.ends_with('/') {
            return Err(err("must not end with `/` unless prefix is `/`"));
        }
        if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(err("must not contain whitespace or control characters"));
        }
        if raw.contains('?') || raw.contains('#') {
            return Err(err("must not contain query or fragment"));
        }
        if raw.contains("..") {
            return Err(err("must not contain `..`"));
        }
        if raw.contains("//") || raw.contains('\\') {
            return Err(err("must not contain `//` or `\\`"));
        }
        Ok(Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for RoutePrefix {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for RoutePrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for RoutePrefix {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RoutePrefix {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Filesystem path to a secret file (relative paths resolve against
/// `$CREDENTIALS_DIRECTORY` when provided).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretPath(PathBuf);

impl SecretPath {
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, ConfigError> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err(ConfigError::InvalidSecretPath {
                reason: "path must not be empty",
            });
        }
        if path.to_string_lossy().contains('\0') {
            return Err(ConfigError::InvalidSecretPath {
                reason: "path must not contain NUL bytes",
            });
        }
        Ok(Self(path))
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Resolves a relative secret path against `creds_dir` (`$CREDENTIALS_DIRECTORY`).
    pub fn resolve(&self, creds_dir: Option<&Path>) -> PathBuf {
        if self.0.is_absolute() {
            self.0.clone()
        } else if let Some(dir) = creds_dir {
            dir.join(&self.0)
        } else {
            self.0.clone()
        }
    }
}

impl fmt::Display for SecretPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.display())
    }
}

impl Serialize for SecretPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0.to_str() {
            Some(s) => serializer.serialize_str(s),
            None => Err(serde::ser::Error::custom("secret path is not valid UTF-8")),
        }
    }
}

impl<'de> Deserialize<'de> for SecretPath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

/// Top-level parametric broker specification.
///
/// Public callers construct `Spec<SecretPath>` and pass it to `broker-core`.
/// Inside `broker-core`, [`Spec::try_map`] resolves paths into crate-private
/// secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec<S = SecretPath> {
    pub server: ServerSpec,
    pub storage: StorageSpec<S>,
    pub ui: UiSpec<S>,
    pub clients: BTreeMap<ClientName, ClientSpec<S>>,
    pub credentials: BTreeMap<CredentialId, CredentialSpec<S>>,
    pub routes: BTreeMap<RoutePrefix, RouteSpec>,
}

impl<S> Spec<S> {
    /// Transforms every secret slot `S` into `T`, short-circuiting on the
    /// first error.
    pub fn try_map<T, E>(self, mut f: impl FnMut(S) -> Result<T, E>) -> Result<Spec<T>, E> {
        let storage = StorageSpec {
            dir: self.storage.dir,
            key: f(self.storage.key)?,
        };
        let ui = UiSpec {
            public_base_url: self.ui.public_base_url,
            title: self.ui.title,
            auth: match self.ui.auth {
                UiAuthSpec::OperatorToken(s) => UiAuthSpec::OperatorToken(f(s)?),
                UiAuthSpec::AllowUnauthenticated => UiAuthSpec::AllowUnauthenticated,
            },
        };
        let mut clients = BTreeMap::new();
        for (name, client) in self.clients {
            clients.insert(
                name,
                ClientSpec {
                    token: f(client.token)?,
                    routes: client.routes,
                },
            );
        }
        let mut credentials = BTreeMap::new();
        for (id, cred) in self.credentials {
            let mapped = match cred {
                CredentialSpec::Static { token, inject } => CredentialSpec::Static {
                    token: f(token)?,
                    inject,
                },
                CredentialSpec::OAuth {
                    endpoints,
                    client,
                    scopes,
                    redirect_uri,
                    extra_auth_params,
                } => {
                    let mapped_client = match client {
                        OAuthClientSpec::Static {
                            client_id,
                            client_secret,
                        } => OAuthClientSpec::Static {
                            client_id,
                            client_secret: client_secret.map(&mut f).transpose()?,
                        },
                        OAuthClientSpec::Dcr { client_name } => {
                            OAuthClientSpec::Dcr { client_name }
                        }
                    };
                    CredentialSpec::OAuth {
                        endpoints,
                        client: mapped_client,
                        scopes,
                        redirect_uri,
                        extra_auth_params,
                    }
                }
            };
            credentials.insert(id, mapped);
        }
        Ok(Spec {
            server: self.server,
            storage,
            ui,
            clients,
            credentials,
            routes: self.routes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSpec {
    pub proxy_listen: SocketAddr,
    pub ui_listen: SocketAddr,
    pub refresh_margin_secs: u64,
    pub pending_auth_ttl_secs: u64,
    pub connect_timeout_secs: u64,
    pub max_concurrent_proxy_requests: usize,
}

impl Default for ServerSpec {
    fn default() -> Self {
        Self {
            proxy_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8090),
            ui_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8092),
            refresh_margin_secs: DEFAULT_REFRESH_MARGIN_SECS,
            pending_auth_ttl_secs: DEFAULT_PENDING_AUTH_TTL_SECS,
            connect_timeout_secs: DEFAULT_CONNECT_TIMEOUT_SECS,
            max_concurrent_proxy_requests: DEFAULT_MAX_CONCURRENT_PROXY_REQUESTS,
        }
    }
}

/// Mandatory AEAD-encrypted vault storage specification (no plaintext or
/// in-memory fallback modes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageSpec<S = SecretPath> {
    pub dir: PathBuf,
    pub key: S,
}

/// Operator auth UI authentication mode (strict XOR enforced by enum).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiAuthSpec<S = SecretPath> {
    OperatorToken(S),
    AllowUnauthenticated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiSpec<S = SecretPath> {
    pub public_base_url: PublicBaseUrl,
    pub title: String,
    pub auth: UiAuthSpec<S>,
}

/// Set of routes a proxy client is authorized to invoke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientRoutes {
    /// Wildcard access (`["*"]`).
    All,
    /// Explicit set of allowed route prefixes.
    AllowList(BTreeSet<RoutePrefix>),
}

impl ClientRoutes {
    pub fn allows(&self, prefix: &RoutePrefix) -> bool {
        match self {
            Self::All => true,
            Self::AllowList(set) => set.contains(prefix),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSpec<S = SecretPath> {
    pub token: S,
    pub routes: ClientRoutes,
}

/// Outbound HTTP header name and prefix used to inject a static credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectAs {
    header: HeaderName,
    prefix: String,
}

impl InjectAs {
    pub fn new(header: HeaderName, prefix: impl Into<String>) -> Result<Self, ConfigError> {
        let name = header.as_str();
        if FORBIDDEN_INJECT_HEADERS.contains(&name) {
            return Err(ConfigError::ForbiddenInjectHeader {
                header: name.to_string(),
            });
        }
        let prefix = prefix.into();
        let probe = format!("{prefix}x");
        if HeaderValue::from_str(&probe).is_err() {
            return Err(ConfigError::InvalidInjectPrefix);
        }
        Ok(Self { header, prefix })
    }

    pub fn bearer() -> Self {
        Self {
            header: header::AUTHORIZATION,
            prefix: "Bearer ".to_string(),
        }
    }

    pub fn header(&self) -> &HeaderName {
        &self.header
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }
}

impl Default for InjectAs {
    fn default() -> Self {
        Self::bearer()
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointSource {
    Explicit {
        auth_url: OutboundUrl,
        token_url: OutboundUrl,
        revocation_url: Option<OutboundUrl>,
        registration_url: Option<OutboundUrl>,
    },
    AuthServer(OutboundUrl),
    Resource(OutboundUrl),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OAuthClientSpec<S = SecretPath> {
    Static {
        client_id: String,
        client_secret: Option<S>,
    },
    Dcr {
        client_name: String,
    },
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialSpec<S = SecretPath> {
    Static {
        token: S,
        inject: InjectAs,
    },
    OAuth {
        endpoints: EndpointSource,
        client: OAuthClientSpec<S>,
        scopes: Vec<String>,
        redirect_uri: Option<RedirectUrl>,
        extra_auth_params: BTreeMap<String, String>,
    },
}

impl<S> CredentialSpec<S> {
    /// Returns the outbound HTTP header name injected by this credential.
    pub fn inject_header(&self) -> HeaderName {
        match self {
            Self::Static { inject, .. } => inject.header().clone(),
            Self::OAuth { .. } => header::AUTHORIZATION,
        }
    }

    /// Computes the effective OAuth redirect URI for this credential, if OAuth.
    pub fn effective_redirect_uri(
        &self,
        public_base: &PublicBaseUrl,
        id: &CredentialId,
    ) -> Option<String> {
        match self {
            Self::Static { .. } => None,
            Self::OAuth { redirect_uri, .. } => Some(match redirect_uri {
                Some(explicit) => explicit.as_str().to_string(),
                None => public_base.callback_url(id),
            }),
        }
    }

    /// Canonical SHA-256 binding hash over
    /// `(endpoint_source, client_id_or_dcr_name, effective_redirect_uri, sorted_scopes)`.
    pub fn binding_hash(&self, public_base: &PublicBaseUrl, id: &CredentialId) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"oauth-broker/binding/v1\0");

        match self {
            Self::Static { inject, .. } => {
                hash_str(&mut h, "static");
                hash_str(&mut h, inject.header().as_str());
                hash_str(&mut h, inject.prefix());
            }
            Self::OAuth {
                endpoints,
                client,
                scopes,
                redirect_uri,
                ..
            } => {
                hash_str(&mut h, "oauth");
                match endpoints {
                    EndpointSource::Explicit {
                        auth_url,
                        token_url,
                        revocation_url,
                        registration_url,
                    } => {
                        hash_str(&mut h, "explicit");
                        hash_str(&mut h, auth_url.as_str());
                        hash_str(&mut h, token_url.as_str());
                        hash_opt_str(&mut h, revocation_url.as_ref().map(OutboundUrl::as_str));
                        hash_opt_str(&mut h, registration_url.as_ref().map(OutboundUrl::as_str));
                    }
                    EndpointSource::AuthServer(url) => {
                        hash_str(&mut h, "auth_server");
                        hash_str(&mut h, url.as_str());
                    }
                    EndpointSource::Resource(url) => {
                        hash_str(&mut h, "resource");
                        hash_str(&mut h, url.as_str());
                    }
                }

                match client {
                    OAuthClientSpec::Static { client_id, .. } => {
                        hash_str(&mut h, "static_client");
                        hash_str(&mut h, client_id);
                    }
                    OAuthClientSpec::Dcr { client_name } => {
                        hash_str(&mut h, "dcr_client");
                        hash_str(&mut h, client_name);
                    }
                }

                let effective_redirect = match redirect_uri {
                    Some(explicit) => explicit.as_str().to_string(),
                    None => public_base.callback_url(id),
                };
                hash_str(&mut h, &effective_redirect);

                let sorted_scopes: BTreeSet<&str> = scopes.iter().map(String::as_str).collect();
                h.update((sorted_scopes.len() as u64).to_be_bytes());
                for scope in sorted_scopes {
                    hash_str(&mut h, scope);
                }
            }
        }

        h.finalize().into()
    }
}

fn hash_str(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}

fn hash_opt_str(h: &mut Sha256, opt: Option<&str>) {
    match opt {
        None => h.update([0u8]),
        Some(s) => {
            h.update([1u8]);
            hash_str(h, s);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSpec {
    pub credential: CredentialId,
    pub upstream: OutboundUrl,
    pub extra_headers: BTreeMap<String, String>,
}

/// Validates all cross-field security and operational invariants of a
/// [`Spec<SecretPath>`].
pub fn validate_spec(spec: &Spec<SecretPath>, creds_dir: Option<&Path>) -> Result<(), ConfigError> {
    if spec.server.proxy_listen == spec.server.ui_listen {
        return Err(ConfigError::IdenticalListenAddresses {
            addr: spec.server.proxy_listen,
        });
    }
    if spec.server.refresh_margin_secs < 1 {
        return Err(ConfigError::InvalidServerThreshold {
            field: "refresh_margin_secs",
            min: 1,
        });
    }
    if spec.server.pending_auth_ttl_secs < 30 {
        return Err(ConfigError::InvalidServerThreshold {
            field: "pending_auth_ttl_secs",
            min: 30,
        });
    }
    if spec.server.connect_timeout_secs < 1 {
        return Err(ConfigError::InvalidServerThreshold {
            field: "connect_timeout_secs",
            min: 1,
        });
    }
    if spec.server.max_concurrent_proxy_requests < 1 {
        return Err(ConfigError::InvalidServerThreshold {
            field: "max_concurrent_proxy_requests",
            min: 1,
        });
    }

    if matches!(spec.ui.auth, UiAuthSpec::AllowUnauthenticated)
        && !spec.server.ui_listen.ip().is_loopback()
    {
        return Err(ConfigError::UnauthenticatedUiNonLoopback {
            addr: spec.server.ui_listen,
        });
    }

    if spec.storage.dir.as_os_str().is_empty() {
        return Err(ConfigError::EmptyStorageDir);
    }
    let resolved_key = spec.storage.key.resolve(creds_dir);
    let norm_dir = normalize_lexical(&spec.storage.dir);
    let norm_key = normalize_lexical(&resolved_key);
    if norm_key.starts_with(&norm_dir) {
        return Err(ConfigError::KeyInsideStorageDir {
            key: resolved_key,
            dir: spec.storage.dir.clone(),
        });
    }
    // Best-effort canonical check when paths already exist on disk (catches symlink aliases).
    if let (Ok(canon_dir), Some(Ok(canon_key_parent))) = (
        std::fs::canonicalize(&spec.storage.dir),
        resolved_key.parent().map(std::fs::canonicalize),
    ) {
        let canon_key = match resolved_key.file_name() {
            Some(name) => canon_key_parent.join(name),
            None => canon_key_parent,
        };
        if canon_key.starts_with(&canon_dir) {
            return Err(ConfigError::KeyInsideStorageDir {
                key: resolved_key,
                dir: spec.storage.dir.clone(),
            });
        }
    }

    if spec.clients.is_empty() {
        return Err(ConfigError::NoClients);
    }
    if spec.routes.is_empty() {
        return Err(ConfigError::NoRoutes);
    }

    for (client_name, client) in &spec.clients {
        if let ClientRoutes::AllowList(allowed) = &client.routes {
            if allowed.is_empty() {
                return Err(ConfigError::EmptyClientRoutes {
                    client: client_name.clone(),
                });
            }
            for prefix in allowed {
                if !spec.routes.contains_key(prefix) {
                    return Err(ConfigError::UnknownClientRoute {
                        client: client_name.clone(),
                        route: prefix.clone(),
                    });
                }
            }
        }
    }

    for (cred_id, cred) in &spec.credentials {
        if let CredentialSpec::OAuth {
            endpoints,
            client,
            scopes,
            extra_auth_params,
            ..
        } = cred
        {
            match client {
                OAuthClientSpec::Static {
                    client_id,
                    client_secret,
                } => {
                    if client_id.trim().is_empty() {
                        return Err(ConfigError::EmptyOAuthField {
                            credential: cred_id.clone(),
                            field: "client_id",
                        });
                    }
                    if client_secret.is_some() && matches!(endpoints, EndpointSource::Resource(_)) {
                        return Err(ConfigError::ConfidentialClientWithResourceDiscovery {
                            credential: cred_id.clone(),
                        });
                    }
                }
                OAuthClientSpec::Dcr { client_name } => {
                    if client_name.trim().is_empty() {
                        return Err(ConfigError::EmptyOAuthField {
                            credential: cred_id.clone(),
                            field: "client_name",
                        });
                    }
                    if matches!(
                        endpoints,
                        EndpointSource::Explicit {
                            registration_url: None,
                            ..
                        }
                    ) {
                        return Err(ConfigError::DcrRequiresRegistrationUrl {
                            credential: cred_id.clone(),
                        });
                    }
                }
            }

            for param in extra_auth_params.keys() {
                if param.is_empty()
                    || RESERVED_AUTH_PARAMS
                        .iter()
                        .any(|reserved| reserved.eq_ignore_ascii_case(param))
                {
                    return Err(ConfigError::ReservedAuthParam {
                        credential: cred_id.clone(),
                        param: param.clone(),
                    });
                }
            }

            for scope in scopes {
                if scope.is_empty() || scope.chars().any(char::is_whitespace) {
                    return Err(ConfigError::InvalidScope {
                        credential: cred_id.clone(),
                        scope: scope.clone(),
                    });
                }
            }
        }
    }

    for (prefix, route) in &spec.routes {
        let Some(cred) = spec.credentials.get(&route.credential) else {
            return Err(ConfigError::UnknownRouteCredential {
                route: prefix.clone(),
                credential: route.credential.clone(),
            });
        };
        let inject_header = cred.inject_header();
        for (raw_name, raw_val) in &route.extra_headers {
            let header_name = HeaderName::from_bytes(raw_name.as_bytes()).map_err(|_| {
                ConfigError::InvalidExtraHeaderName {
                    route: prefix.clone(),
                    header: raw_name.clone(),
                }
            })?;
            HeaderValue::from_str(raw_val).map_err(|_| ConfigError::InvalidExtraHeaderValue {
                route: prefix.clone(),
                header: raw_name.clone(),
            })?;
            if FORBIDDEN_ROUTE_EXTRA_HEADERS.contains(&header_name.as_str()) {
                return Err(ConfigError::ForbiddenExtraHeader {
                    route: prefix.clone(),
                    header: raw_name.clone(),
                });
            }
            if header_name == inject_header {
                return Err(ConfigError::ExtraHeaderCollidesWithInject {
                    route: prefix.clone(),
                    credential: route.credential.clone(),
                    header: raw_name.clone(),
                });
            }
        }
    }

    Ok(())
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let base = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    let mut out = PathBuf::new();
    for comp in base.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> Spec<SecretPath> {
        let mut clients = BTreeMap::new();
        clients.insert(
            ClientName::parse("agent_1").unwrap(),
            ClientSpec {
                token: SecretPath::new("/run/creds/client.tok").unwrap(),
                routes: ClientRoutes::All,
            },
        );

        let mut credentials = BTreeMap::new();
        credentials.insert(
            CredentialId::parse("static_api").unwrap(),
            CredentialSpec::Static {
                token: SecretPath::new("/run/creds/static.tok").unwrap(),
                inject: InjectAs::new(HeaderName::from_static("x-api-key"), "").unwrap(),
            },
        );
        credentials.insert(
            CredentialId::parse("oauth_main").unwrap(),
            CredentialSpec::OAuth {
                endpoints: EndpointSource::AuthServer(
                    OutboundUrl::parse("https://accounts.example.com").unwrap(),
                ),
                client: OAuthClientSpec::Static {
                    client_id: "cid-1".into(),
                    client_secret: Some(SecretPath::new("/run/creds/oauth.sec").unwrap()),
                },
                scopes: vec!["write".into(), "read".into()],
                redirect_uri: None,
                extra_auth_params: BTreeMap::from([("prompt".into(), "consent".into())]),
            },
        );

        let mut routes = BTreeMap::new();
        routes.insert(
            RoutePrefix::parse("/api").unwrap(),
            RouteSpec {
                credential: CredentialId::parse("static_api").unwrap(),
                upstream: OutboundUrl::parse("https://api.example.com/v1").unwrap(),
                extra_headers: BTreeMap::from([("X-Trace".into(), "broker".into())]),
            },
        );
        routes.insert(
            RoutePrefix::parse("/oauth").unwrap(),
            RouteSpec {
                credential: CredentialId::parse("oauth_main").unwrap(),
                upstream: OutboundUrl::parse("https://oauth-api.example.com").unwrap(),
                extra_headers: BTreeMap::new(),
            },
        );

        Spec {
            server: ServerSpec::default(),
            storage: StorageSpec {
                dir: PathBuf::from("/var/lib/oauth-broker"),
                key: SecretPath::new("/run/creds/vault.key").unwrap(),
            },
            ui: UiSpec {
                public_base_url: PublicBaseUrl::parse("https://auth.example.com").unwrap(),
                title: "Broker".into(),
                auth: UiAuthSpec::OperatorToken(SecretPath::new("/run/creds/op.tok").unwrap()),
            },
            clients,
            credentials,
            routes,
        }
    }

    #[test]
    fn valid_spec_passes() {
        let spec = sample_spec();
        assert!(validate_spec(&spec, None).is_ok());
    }

    #[test]
    fn domain_id_and_route_prefix_validation() {
        assert!(CredentialId::parse("abc_123-XYZ").is_ok());
        assert!(CredentialId::parse("").is_err());
        assert!(CredentialId::parse(&"a".repeat(65)).is_err());
        assert!(CredentialId::parse("bad/id").is_err());
        assert!(ClientName::parse("client-01").is_ok());
        assert!(ClientName::parse("client.01").is_err());

        assert!(RoutePrefix::parse("/").is_ok());
        assert!(RoutePrefix::parse("/api/v1").is_ok());
        assert!(RoutePrefix::parse("api").is_err());
        assert!(RoutePrefix::parse("/api/").is_err());
        assert!(RoutePrefix::parse("/api/../secret").is_err());
        assert!(RoutePrefix::parse("/api?a=1").is_err());
        assert!(RoutePrefix::parse("/api#frag").is_err());
        assert!(RoutePrefix::parse("/api v1").is_err());
    }

    #[test]
    fn inject_as_rejects_forbidden_headers_and_bad_prefix() {
        for bad in FORBIDDEN_INJECT_HEADERS {
            let hdr = HeaderName::from_bytes(bad.as_bytes()).unwrap();
            assert!(InjectAs::new(hdr, "Bearer ").is_err());
        }
        assert!(InjectAs::new(header::AUTHORIZATION, "Bearer ").is_ok());
        assert!(InjectAs::new(HeaderName::from_static("x-api-key"), "bad\r\n").is_err());
    }

    #[test]
    fn validate_spec_catches_all_security_violations() {
        // Identical listen addresses.
        let mut s = sample_spec();
        s.server.ui_listen = s.server.proxy_listen;
        assert!(matches!(
            validate_spec(&s, None),
            Err(ConfigError::IdenticalListenAddresses { .. })
        ));

        // Unauthenticated UI on non-loopback rejected, loopback accepted.
        let mut s = sample_spec();
        s.ui.auth = UiAuthSpec::AllowUnauthenticated;
        assert!(validate_spec(&s, None).is_ok());
        s.server.ui_listen = "0.0.0.0:8092".parse().unwrap();
        assert!(matches!(
            validate_spec(&s, None),
            Err(ConfigError::UnauthenticatedUiNonLoopback { .. })
        ));

        // Storage key inside storage dir (direct, via `..`, and via creds_dir).
        let mut s = sample_spec();
        s.storage.key = SecretPath::new("/var/lib/oauth-broker/storage.key").unwrap();
        assert!(matches!(
            validate_spec(&s, None),
            Err(ConfigError::KeyInsideStorageDir { .. })
        ));

        let mut s = sample_spec();
        s.storage.key = SecretPath::new("/var/lib/oauth-broker/sub/../vault.key").unwrap();
        assert!(matches!(
            validate_spec(&s, None),
            Err(ConfigError::KeyInsideStorageDir { .. })
        ));

        let mut s = sample_spec();
        s.storage.key = SecretPath::new("vault.key").unwrap();
        assert!(matches!(
            validate_spec(&s, Some(Path::new("/var/lib/oauth-broker"))),
            Err(ConfigError::KeyInsideStorageDir { .. })
        ));
        // Sibling directory sharing string prefix must NOT false-positive!
        assert!(validate_spec(&s, Some(Path::new("/var/lib/oauth-broker-keys"))).is_ok());

        // Confidential OAuth client with Resource discovery forbidden.
        let mut s = sample_spec();
        if let Some(CredentialSpec::OAuth { endpoints, .. }) = s
            .credentials
            .get_mut(&CredentialId::parse("oauth_main").unwrap())
        {
            *endpoints =
                EndpointSource::Resource(OutboundUrl::parse("https://api.example.com").unwrap());
        }
        assert!(matches!(
            validate_spec(&s, None),
            Err(ConfigError::ConfidentialClientWithResourceDiscovery { .. })
        ));

        // DCR with Explicit endpoints requires registration_url.
        let mut s = sample_spec();
        s.credentials.insert(
            CredentialId::parse("dcr_bad").unwrap(),
            CredentialSpec::OAuth {
                endpoints: EndpointSource::Explicit {
                    auth_url: OutboundUrl::parse("https://idp.example.com/auth").unwrap(),
                    token_url: OutboundUrl::parse("https://idp.example.com/token").unwrap(),
                    revocation_url: None,
                    registration_url: None,
                },
                client: OAuthClientSpec::Dcr {
                    client_name: "broker".into(),
                },
                scopes: vec![],
                redirect_uri: None,
                extra_auth_params: BTreeMap::new(),
            },
        );
        assert!(matches!(
            validate_spec(&s, None),
            Err(ConfigError::DcrRequiresRegistrationUrl { .. })
        ));

        // Reserved auth params rejected (case-insensitive).
        for reserved in RESERVED_AUTH_PARAMS {
            let mut s = sample_spec();
            if let Some(CredentialSpec::OAuth {
                extra_auth_params, ..
            }) = s
                .credentials
                .get_mut(&CredentialId::parse("oauth_main").unwrap())
            {
                extra_auth_params.insert(reserved.to_ascii_uppercase(), "x".into());
            }
            assert!(matches!(
                validate_spec(&s, None),
                Err(ConfigError::ReservedAuthParam { .. })
            ));
        }

        // Route extra_headers colliding with InjectAs.header rejected.
        let mut s = sample_spec();
        s.routes
            .get_mut(&RoutePrefix::parse("/api").unwrap())
            .unwrap()
            .extra_headers
            .insert("X-API-Key".into(), "override".into());
        assert!(matches!(
            validate_spec(&s, None),
            Err(ConfigError::ExtraHeaderCollidesWithInject { .. })
        ));

        // Forbidden extra_headers (Cookie, Authorization, Host, Connection).
        for forbidden in ["Cookie", "Authorization", "Host", "Connection"] {
            let mut s = sample_spec();
            s.routes
                .get_mut(&RoutePrefix::parse("/api").unwrap())
                .unwrap()
                .extra_headers
                .insert(forbidden.into(), "val".into());
            assert!(matches!(
                validate_spec(&s, None),
                Err(ConfigError::ForbiddenExtraHeader { .. })
            ));
        }

        // Unknown client allowlist route rejected.
        let mut s = sample_spec();
        s.clients.insert(
            ClientName::parse("restricted").unwrap(),
            ClientSpec {
                token: SecretPath::new("/run/creds/r.tok").unwrap(),
                routes: ClientRoutes::AllowList(BTreeSet::from([
                    RoutePrefix::parse("/missing").unwrap()
                ])),
            },
        );
        assert!(matches!(
            validate_spec(&s, None),
            Err(ConfigError::UnknownClientRoute { .. })
        ));

        // Server thresholds.
        let mut s = sample_spec();
        s.server.pending_auth_ttl_secs = 29;
        assert!(matches!(
            validate_spec(&s, None),
            Err(ConfigError::InvalidServerThreshold {
                field: "pending_auth_ttl_secs",
                ..
            })
        ));
    }

    #[test]
    fn binding_hash_is_canonical_over_scopes_and_redirect() {
        let base1 = PublicBaseUrl::parse("https://auth1.example.com").unwrap();
        let base2 = PublicBaseUrl::parse("https://auth2.example.com").unwrap();
        let id = CredentialId::parse("svc").unwrap();

        let mk = |scopes: Vec<&str>, redirect_uri: Option<RedirectUrl>| CredentialSpec::<
            SecretPath,
        >::OAuth {
            endpoints: EndpointSource::AuthServer(
                OutboundUrl::parse("https://idp.example.com").unwrap(),
            ),
            client: OAuthClientSpec::Static {
                client_id: "cid".into(),
                client_secret: None,
            },
            scopes: scopes.into_iter().map(String::from).collect(),
            redirect_uri,
            extra_auth_params: BTreeMap::new(),
        };

        // Scope order independence.
        let c1 = mk(vec!["a", "b"], None);
        let c2 = mk(vec!["b", "a"], None);
        assert_eq!(c1.binding_hash(&base1, &id), c2.binding_hash(&base1, &id));

        // Different public_base_url changes hash when redirect_uri is None.
        assert_ne!(c1.binding_hash(&base1, &id), c1.binding_hash(&base2, &id));

        // Explicit redirect_uri decouples hash from public_base_url.
        let explicit = mk(
            vec!["a", "b"],
            Some(RedirectUrl::parse("http://localhost:3118/oauth/callback").unwrap()),
        );
        assert_eq!(
            explicit.binding_hash(&base1, &id),
            explicit.binding_hash(&base2, &id)
        );
    }

    #[test]
    fn spec_try_map_transforms_every_secret_slot() {
        let spec = sample_spec();
        let mut count = 0usize;
        let mapped = spec
            .try_map(|p| -> Result<String, ()> {
                count += 1;
                Ok(p.to_string())
            })
            .unwrap();
        // storage.key + ui.auth + 1 client + 1 static cred + 1 oauth client_secret = 5
        assert_eq!(count, 5);
        assert_eq!(mapped.storage.key, "/run/creds/vault.key");
    }
}
