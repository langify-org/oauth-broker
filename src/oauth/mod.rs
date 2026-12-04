use std::collections::BTreeMap;

use async_trait::async_trait;
use url::Url;

use crate::error::OAuthError;
use crate::traits::{
    ClientRegistrationRequest, OAuthProviderClient, TokenExchangeRequest, TokenRefreshRequest,
};
use crate::types::{
    AuthServerMetadata, ProtectedResourceMetadata, RegisteredClient, SecretString, TokenSet,
};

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

/// Output of building an authorization request.
#[derive(Clone, Debug)]
pub struct BuiltAuthorizationUrl {
    pub url: Url,
    pub pkce_verifier: Option<SecretString>,
}

/// Builds an OAuth 2.1 authorization URL and generates a PKCE S256 verifier when enabled.
pub fn build_authorization_url(
    _params: &AuthorizationUrlParams<'_>,
) -> Result<BuiltAuthorizationUrl, OAuthError> {
    todo!("oauth::build_authorization_url")
}

/// Production HTTP implementation of `OAuthProviderClient` backed by `reqwest` (rustls)
/// and `oauth2`.
#[derive(Clone, Debug)]
pub struct ReqwestOAuthClient;

impl ReqwestOAuthClient {
    pub fn new() -> Result<Self, OAuthError> {
        Ok(Self)
    }
}

#[async_trait]
impl OAuthProviderClient for ReqwestOAuthClient {
    async fn discover_protected_resource(
        &self,
        _resource_url: &Url,
    ) -> Result<ProtectedResourceMetadata, OAuthError> {
        todo!("ReqwestOAuthClient::discover_protected_resource")
    }

    async fn discover_auth_server(
        &self,
        _server_url: &Url,
    ) -> Result<AuthServerMetadata, OAuthError> {
        todo!("ReqwestOAuthClient::discover_auth_server")
    }

    async fn register_client(
        &self,
        _req: &ClientRegistrationRequest,
    ) -> Result<RegisteredClient, OAuthError> {
        todo!("ReqwestOAuthClient::register_client")
    }

    async fn exchange_code(&self, _req: &TokenExchangeRequest) -> Result<TokenSet, OAuthError> {
        todo!("ReqwestOAuthClient::exchange_code")
    }

    async fn refresh_token(&self, _req: &TokenRefreshRequest) -> Result<TokenSet, OAuthError> {
        todo!("ReqwestOAuthClient::refresh_token")
    }
}
