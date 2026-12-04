use std::sync::Arc;

use url::Url;

use crate::config::Config;
use crate::error::BrokerError;
use crate::traits::{Clock, CredentialStore, OAuthProviderClient};
use crate::types::{CredentialId, CredentialStatusView, SecretString, TokenSet};

/// Coordinates credential retrieval, singleflight token refresh, pending OAuth
/// authorization state (CSRF + PKCE), manual token paste, revocation, and status.
pub struct TokenManager {
    _config: Arc<Config>,
    _store: Arc<dyn CredentialStore>,
    _oauth: Arc<dyn OAuthProviderClient>,
    _clock: Arc<dyn Clock>,
}

impl TokenManager {
    pub fn new(
        config: Arc<Config>,
        store: Arc<dyn CredentialStore>,
        oauth: Arc<dyn OAuthProviderClient>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            _config: config,
            _store: store,
            _oauth: oauth,
            _clock: clock,
        }
    }

    /// Returns the full HTTP `Authorization` header value (e.g. `Bearer <token>`)
    /// for `id`, transparently running singleflight refresh when needed.
    pub async fn get_authorization_header(
        &self,
        _id: &CredentialId,
    ) -> Result<SecretString, BrokerError> {
        todo!("TokenManager::get_authorization_header")
    }

    /// Starts an interactive OAuth 2.1 authorization flow (running discovery and
    /// DCR as required) and returns the upstream authorization redirect URL.
    pub async fn start_auth(&self, _id: &CredentialId) -> Result<Url, BrokerError> {
        todo!("TokenManager::start_auth")
    }

    /// Completes an OAuth 2.1 callback by validating `state`, exchanging `code`,
    /// persisting the resulting token set, and returning the credential ID.
    pub async fn handle_callback(
        &self,
        _state: &str,
        _code: &str,
    ) -> Result<CredentialId, BrokerError> {
        todo!("TokenManager::handle_callback")
    }

    /// Stores a manually pasted token set for a configured credential.
    pub async fn paste_token(
        &self,
        _id: &CredentialId,
        _token: TokenSet,
    ) -> Result<(), BrokerError> {
        todo!("TokenManager::paste_token")
    }

    /// Revokes / clears stored token state for a credential.
    pub async fn revoke(&self, _id: &CredentialId) -> Result<(), BrokerError> {
        todo!("TokenManager::revoke")
    }

    /// Returns secret-free status views for all configured credentials.
    pub async fn status_all(&self) -> Result<Vec<CredentialStatusView>, BrokerError> {
        todo!("TokenManager::status_all")
    }

    /// Returns a secret-free status view for a single configured credential.
    pub async fn status(&self, _id: &CredentialId) -> Result<CredentialStatusView, BrokerError> {
        todo!("TokenManager::status")
    }
}
