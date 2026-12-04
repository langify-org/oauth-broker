use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use url::Url;

use crate::error::{OAuthError, StoreError};
use crate::types::{
    AuthServerMetadata, CredentialId, ProtectedResourceMetadata, RegisteredClient, SecretString,
    StoredCredential, TokenSet,
};

/// Persistent or in-memory storage backend for OAuth credentials, tokens,
/// dynamically registered clients, and cached discovery metadata.
#[async_trait]
pub trait CredentialStore: Send + Sync {
    async fn load(&self, id: &CredentialId) -> Result<Option<StoredCredential>, StoreError>;
    async fn save(&self, id: &CredentialId, cred: &StoredCredential) -> Result<(), StoreError>;
    async fn delete(&self, id: &CredentialId) -> Result<(), StoreError>;
    async fn list(&self) -> Result<Vec<CredentialId>, StoreError>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientRegistrationRequest {
    pub registration_endpoint: Url,
    pub redirect_uri: Url,
    pub client_name: String,
    pub scopes: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct TokenExchangeRequest {
    pub token_endpoint: Url,
    pub client_id: String,
    pub client_secret: Option<SecretString>,
    pub code: SecretString,
    pub redirect_uri: Url,
    pub pkce_verifier: Option<SecretString>,
    pub resource: Option<Url>,
}

#[derive(Clone, Debug)]
pub struct TokenRefreshRequest {
    pub token_endpoint: Url,
    pub client_id: String,
    pub client_secret: Option<SecretString>,
    pub refresh_token: SecretString,
    pub scopes: Vec<String>,
    pub resource: Option<Url>,
}

/// Outbound OAuth 2.1 / RFC 9728 / RFC 8414 / RFC 7591 HTTP client boundary.
#[async_trait]
pub trait OAuthProviderClient: Send + Sync {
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

/// Abstraction over wall-clock time for deterministic expiry and TTL tests.
pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Thread-safe, clonable fake clock sharing an internal timestamp.
#[derive(Clone, Debug)]
pub struct FakeClock {
    inner: Arc<Mutex<DateTime<Utc>>>,
}

impl FakeClock {
    pub fn new(initial: DateTime<Utc>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(initial)),
        }
    }

    pub fn from_timestamp_secs(secs: i64) -> Self {
        let dt = DateTime::from_timestamp(secs, 0).expect("valid unix timestamp");
        Self::new(dt)
    }

    pub fn set(&self, time: DateTime<Utc>) {
        let mut guard = self.inner.lock().expect("FakeClock mutex poisoned");
        *guard = time;
    }

    pub fn advance(&self, delta: Duration) {
        let mut guard = self.inner.lock().expect("FakeClock mutex poisoned");
        *guard += delta;
    }

    pub fn now(&self) -> DateTime<Utc> {
        *self.inner.lock().expect("FakeClock mutex poisoned")
    }
}

impl Clock for FakeClock {
    fn now(&self) -> DateTime<Utc> {
        FakeClock::now(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_clock_advances_and_shares_state_across_clones() {
        let clock = FakeClock::from_timestamp_secs(1_700_000_000);
        let shared: Arc<dyn Clock> = Arc::new(clock.clone());

        assert_eq!(shared.now().timestamp(), 1_700_000_000);

        clock.advance(Duration::seconds(120));
        assert_eq!(shared.now().timestamp(), 1_700_000_120);

        let target = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        clock.set(target);
        assert_eq!(shared.now(), target);
    }
}
