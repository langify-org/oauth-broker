use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::RngCore as _;
use url::Url;
use zeroize::Zeroizing;

use crate::error::OAuthError;
use crate::secret::{PkceVerifier, SecretString};
use crate::spec::DiscoveryMode;
use crate::token::{AuthServerMetadata, ProtectedResourceMetadata, RegisteredClient, TokenSet};

/// OAuth 2.1 authorization query parameters owned by the broker that may not
/// be overridden via `extra_auth_params`.
pub const RESERVED_AUTH_PARAMS: &[&str] = &[
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method",
];

/// Validates that a caller-supplied OAuth URL uses `http` or `https` and includes a host.
pub fn validate_http_url(field: &str, url: &Url) -> Result<(), OAuthError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(OAuthError::Configuration(format!(
            "{field} must use http or https scheme, got '{}'",
            url.scheme()
        )));
    }
    if url.host_str().is_none() {
        return Err(OAuthError::Configuration(format!(
            "{field} must include a host"
        )));
    }
    Ok(())
}

/// Generates a cryptographically random affine PKCE `code_verifier` (RFC 7636 §4.1).
pub fn generate_pkce_verifier() -> PkceVerifier {
    PkceVerifier::generate()
}

/// Generates a cryptographically random 256-bit OAuth 2.1 CSRF `state` token
/// encoded as 43 unpadded URL-safe base64 characters.
pub fn generate_state() -> String {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(bytes.as_mut());
    URL_SAFE_NO_PAD.encode(bytes.as_slice())
}

/// Parameters for building an OAuth 2.1 authorization redirect URL (with optional PKCE S256).
#[derive(Clone, Debug)]
pub struct AuthorizationUrlParams<'a> {
    pub authorization_endpoint: &'a Url,
    pub client_id: &'a str,
    pub redirect_uri: &'a Url,
    pub scopes: &'a [String],
    pub state: &'a str,
    pub pkce: bool,
    pub resource: Option<&'a Url>,
    pub extra_auth_params: &'a BTreeMap<String, String>,
}

/// Output of building an OAuth 2.1 authorization URL.
///
/// Deliberately omits `Clone` and `Copy` because `pkce_verifier` is affine.
pub struct BuiltAuthorizationUrl {
    pub url: Url,
    pub pkce_verifier: Option<PkceVerifier>,
}

impl fmt::Debug for BuiltAuthorizationUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuiltAuthorizationUrl")
            .field("url", &self.url)
            .field(
                "pkce_verifier",
                &self.pkce_verifier.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Builds an OAuth 2.1 authorization URL and generates an affine PKCE S256
/// verifier when enabled.
///
/// Computes the S256 challenge via `PkceVerifier::s256_challenge()` without
/// unwrapping the underlying secret. Preserves existing query parameters on
/// `authorization_endpoint`, enforces the reserved-parameter guard against
/// `extra_auth_params`, appends RFC 8707 `resource` when present, and emits
/// `extra_auth_params` in deterministic `BTreeMap` key order.
pub fn build_authorization_url(
    params: &AuthorizationUrlParams<'_>,
) -> Result<BuiltAuthorizationUrl, OAuthError> {
    validate_http_url("authorization_endpoint", params.authorization_endpoint)?;
    validate_http_url("redirect_uri", params.redirect_uri)?;
    if let Some(resource) = params.resource {
        validate_http_url("resource", resource)?;
    }

    let client_id = params.client_id.trim();
    if client_id.is_empty() {
        return Err(OAuthError::Configuration(
            "client_id must not be empty".to_owned(),
        ));
    }
    if params.state.trim().is_empty() {
        return Err(OAuthError::Configuration(
            "state must not be empty".to_owned(),
        ));
    }

    for key in params.extra_auth_params.keys() {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            return Err(OAuthError::Configuration(
                "extra_auth_params must not contain an empty parameter name".to_owned(),
            ));
        }
        if trimmed != key {
            return Err(OAuthError::Configuration(format!(
                "extra_auth_params key '{key}' must not have leading or trailing whitespace"
            )));
        }
        if RESERVED_AUTH_PARAMS.contains(&trimmed) {
            return Err(OAuthError::Configuration(format!(
                "extra_auth_params must not override reserved OAuth parameter '{key}'"
            )));
        }
    }

    let pkce_pair = if params.pkce {
        let verifier = generate_pkce_verifier();
        let challenge = verifier.s256_challenge();
        Some((verifier, challenge))
    } else {
        None
    };

    let scope_value = {
        let joined = params
            .scopes
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        (!joined.is_empty()).then_some(joined)
    };

    let mut url = params.authorization_endpoint.clone();
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("response_type", "code");
        pairs.append_pair("client_id", client_id);
        pairs.append_pair("state", params.state);
        if let Some((_, ref challenge)) = pkce_pair {
            pairs.append_pair("code_challenge", challenge);
            pairs.append_pair("code_challenge_method", "S256");
        }
        pairs.append_pair("redirect_uri", params.redirect_uri.as_str());
        if let Some(ref scope) = scope_value {
            pairs.append_pair("scope", scope);
        }
        if let Some(resource) = params.resource {
            pairs.append_pair("resource", resource.as_str());
        }
        for (key, value) in params.extra_auth_params {
            if key == "resource" && params.resource.is_some() {
                continue;
            }
            pairs.append_pair(key, value);
        }
    }

    let pkce_verifier = pkce_pair.map(|(verifier, _)| verifier);
    Ok(BuiltAuthorizationUrl { url, pkce_verifier })
}

/// Request parameters for RFC 7591 dynamic client registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientRegistrationRequest {
    pub registration_endpoint: Url,
    pub redirect_uri: Url,
    pub client_name: String,
    pub scopes: Vec<String>,
}

/// Request parameters for OAuth 2.1 authorization code exchange.
#[derive(Clone)]
pub struct TokenExchangeRequest {
    pub token_endpoint: Url,
    pub client_id: String,
    pub client_secret: Option<SecretString>,
    pub code: SecretString,
    pub redirect_uri: Url,
    pub pkce_verifier: Option<SecretString>,
    pub resource: Option<Url>,
}

impl fmt::Debug for TokenExchangeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenExchangeRequest")
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("code", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field(
                "pkce_verifier",
                &self.pkce_verifier.as_ref().map(|_| "[REDACTED]"),
            )
            .field("resource", &self.resource)
            .finish()
    }
}

/// Request parameters for OAuth 2.1 refresh-token exchange.
#[derive(Clone)]
pub struct TokenRefreshRequest {
    pub token_endpoint: Url,
    pub client_id: String,
    pub client_secret: Option<SecretString>,
    pub refresh_token: SecretString,
    pub scopes: Vec<String>,
    pub resource: Option<Url>,
}

impl fmt::Debug for TokenRefreshRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRefreshRequest")
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("refresh_token", &"[REDACTED]")
            .field("scopes", &self.scopes)
            .field("resource", &self.resource)
            .finish()
    }
}

/// Outbound OAuth 2.1 / RFC 9728 / RFC 8414 / RFC 7591 HTTP client boundary.
///
/// Implemented in `oauth-broker-infra::protocol::ReqwestOAuthClient` and
/// mocked directly in unit tests without pulling HTTP libraries into `kernel`.
#[async_trait]
pub trait OAuthClient: Send + Sync {
    async fn discover_protected_resource(
        &self,
        resource_url: &Url,
    ) -> Result<ProtectedResourceMetadata, OAuthError>;

    async fn discover_auth_server(
        &self,
        server_url: &Url,
    ) -> Result<AuthServerMetadata, OAuthError>;

    async fn register_client(
        &self,
        req: &ClientRegistrationRequest,
    ) -> Result<RegisteredClient, OAuthError>;

    async fn exchange_code(&self, req: &TokenExchangeRequest) -> Result<TokenSet, OAuthError>;

    async fn refresh_token(&self, req: &TokenRefreshRequest) -> Result<TokenSet, OAuthError>;
}

/// Resolves `AuthServerMetadata` for any `DiscoveryMode` via `OAuthClient`.
///
/// Defined once in `oauth-broker-kernel` so `oauth-broker-proxy` (refresh) and
/// `oauth-broker-auth` (interactive start) share identical discovery logic
/// with zero dependency between them.
pub async fn discover_metadata(
    client: &dyn OAuthClient,
    mode: &DiscoveryMode,
) -> Result<AuthServerMetadata, OAuthError> {
    match mode {
        DiscoveryMode::Explicit {
            authorization_endpoint,
            token_endpoint,
            ..
        } => {
            validate_http_url("authorization_endpoint", authorization_endpoint)?;
            validate_http_url("token_endpoint", token_endpoint)?;
            Ok(AuthServerMetadata {
                issuer: None,
                authorization_endpoint: authorization_endpoint.clone(),
                token_endpoint: token_endpoint.clone(),
                registration_endpoint: None,
                revocation_endpoint: None,
                scopes_supported: Vec::new(),
                code_challenge_methods_supported: Vec::new(),
                token_endpoint_auth_methods_supported: Vec::new(),
            })
        }
        DiscoveryMode::Issuer { auth_server, .. } => client.discover_auth_server(auth_server).await,
        DiscoveryMode::Resource { resource } => {
            let prm = client.discover_protected_resource(resource).await?;
            let auth_server = prm.authorization_servers.first().ok_or_else(|| {
                OAuthError::Discovery(format!(
                    "protected resource metadata for {resource} contained no authorization_servers"
                ))
            })?;
            client.discover_auth_server(auth_server).await
        }
    }
}
