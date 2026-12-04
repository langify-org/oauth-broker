pub mod auth_url;
pub mod client;
pub mod dcr;
pub mod discovery;
pub mod pkce;

use std::fmt;

use async_trait::async_trait;
use url::Url;

use crate::kernel::{
    AuthServerMetadata, DiscoveryMode, OAuthError, ProtectedResourceMetadata, RegisteredClient,
    SecretString, TokenSet,
};

pub use auth_url::{build_authorization_url, AuthorizationUrlParams, BuiltAuthorizationUrl};
pub use client::ReqwestOAuthClient;
pub use pkce::{generate_pkce_verifier, generate_state, pkce_s256_challenge};

use discovery::validate_config_http_url;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientRegistrationRequest {
    pub registration_endpoint: Url,
    pub redirect_uri: Url,
    pub client_name: String,
    pub scopes: Vec<String>,
}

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
/// Shared by both `dispenser` and `handshake` through `protocol`, keeping them
/// mutually independent without duplicating discovery logic.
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
            validate_config_http_url("authorization_endpoint", authorization_endpoint)?;
            validate_config_http_url("token_endpoint", token_endpoint)?;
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
