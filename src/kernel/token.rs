use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use tokio::sync::{Mutex, OwnedMutexGuard};
use url::Url;

use super::id::CredentialId;
use super::secret::{normalize_auth_scheme, AuthorizedHeader, InvalidAuthHeader, SecretString};
use super::spec::{CredentialKind, OAuthSpec};

/// Pure classification of a `TokenSet`'s freshness at `(now, margin)` (L2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenFreshness {
    /// Valid and either outside the refresh margin or unrefreshable while still valid.
    Fresh,
    /// Within the refresh margin (or expired) and carries a refresh token.
    NeedsRefresh,
    /// Expired and has no refresh token; re-authorization is required.
    ExpiredUnrefreshable,
}

/// Evidence-carrying refresh plan produced by `TokenSet::refresh_decision`,
/// eliminating `Option` unwrapping in `dispenser`.
#[derive(Clone, Copy)]
pub enum RefreshDecision<'a> {
    /// Serve the existing access token without calling the upstream token endpoint.
    Serve,
    /// Acquire the per-credential lock and refresh using the witnessed refresh token.
    Refresh {
        refresh_token: &'a SecretString,
        expired: bool,
    },
    /// Access token is expired and cannot be refreshed; fail with 401.
    ExpiredUnrefreshable,
}

/// OAuth 2.1 access/refresh token bundle.
///
/// S1 proof: deliberately does NOT implement `serde::Serialize` or `Display`;
/// persistence uses dedicated zeroizing DTOs private to `vault`.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenSet {
    pub access_token: SecretString,
    pub refresh_token: Option<SecretString>,
    pub token_type: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub scopes: Vec<String>,
}

impl TokenSet {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|exp| now >= exp)
    }

    pub fn needs_refresh(&self, now: DateTime<Utc>, margin: Duration) -> bool {
        self.expires_at.is_some_and(|exp| now + margin >= exp)
    }

    /// Pure token freshness evaluation at `(now, margin)`.
    pub fn evaluate(&self, now: DateTime<Utc>, margin: Duration) -> TokenFreshness {
        match self.refresh_decision(now, margin) {
            RefreshDecision::Serve => TokenFreshness::Fresh,
            RefreshDecision::Refresh { .. } => TokenFreshness::NeedsRefresh,
            RefreshDecision::ExpiredUnrefreshable => TokenFreshness::ExpiredUnrefreshable,
        }
    }

    /// Evidence-carrying dispense/refresh decision for `dispenser`.
    pub fn refresh_decision(&self, now: DateTime<Utc>, margin: Duration) -> RefreshDecision<'_> {
        if !self.needs_refresh(now, margin) {
            return RefreshDecision::Serve;
        }
        let expired = self.is_expired(now);
        match self.refresh_token.as_ref() {
            Some(refresh_token) => RefreshDecision::Refresh {
                refresh_token,
                expired,
            },
            None if !expired => RefreshDecision::Serve,
            None => RefreshDecision::ExpiredUnrefreshable,
        }
    }

    /// Pure health projection for operator status views.
    pub fn health(&self, now: DateTime<Utc>, margin: Duration) -> CredentialHealth {
        if self.is_expired(now) {
            CredentialHealth::Expired
        } else if self.needs_refresh(now, margin) {
            CredentialHealth::Expiring
        } else {
            CredentialHealth::Active
        }
    }

    /// Builds a validated HTTP `Authorization` header value from this token set.
    pub fn to_authorized_header(&self) -> Result<AuthorizedHeader, InvalidAuthHeader> {
        let scheme = normalize_auth_scheme(&self.token_type);
        AuthorizedHeader::from_scheme_and_token(&scheme, &self.access_token)
    }

    /// Returns this token set with `token_type` normalized (e.g. `"bearer"` -> `"Bearer"`).
    pub fn with_normalized_token_type(mut self) -> Self {
        self.token_type = normalize_auth_scheme(&self.token_type);
        self
    }

    /// Merges a freshly refreshed `TokenSet` against `self`, preserving the
    /// prior refresh token when the upstream does not rotate it, preserving
    /// granted scopes when omitted, and normalizing `token_type`.
    pub fn merge_refreshed(&self, mut refreshed: TokenSet) -> TokenSet {
        if refreshed.refresh_token.is_none() {
            refreshed.refresh_token = self.refresh_token.clone();
        }
        if refreshed.scopes.is_empty() {
            refreshed.scopes = self.scopes.clone();
        }
        refreshed.with_normalized_token_type()
    }
}

impl fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenSet")
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token_type", &self.token_type)
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .finish()
    }
}

/// Dynamically registered OAuth 2.1 client credentials (RFC 7591).
///
/// S1 proof: deliberately omits `serde::Serialize` and `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct RegisteredClient {
    pub client_id: String,
    pub client_secret: Option<SecretString>,
    pub redirect_uri: String,
    pub registered_at: DateTime<Utc>,
}

impl fmt::Debug for RegisteredClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredClient")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("redirect_uri", &self.redirect_uri)
            .field("registered_at", &self.registered_at)
            .finish()
    }
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::<T>::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

/// RFC 8414 Authorization Server Metadata (secret-free).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthServerMetadata {
    #[serde(default)]
    pub issuer: Option<Url>,
    pub authorization_endpoint: Url,
    pub token_endpoint: Url,
    #[serde(default)]
    pub registration_endpoint: Option<Url>,
    #[serde(default)]
    pub revocation_endpoint: Option<Url>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub scopes_supported: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub code_challenge_methods_supported: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub token_endpoint_auth_methods_supported: Vec<String>,
}

/// RFC 9728 OAuth 2.0 Protected Resource Metadata (secret-free).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    pub resource: Url,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub authorization_servers: Vec<Url>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub scopes_supported: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub bearer_methods_supported: Vec<String>,
}

/// Persisted state for a single credential in `vault::CredentialStore`.
///
/// S1 proof: deliberately omits `serde::Serialize` and `Display`; `vault`
/// converts through private zeroizing persistence DTOs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoredRecord {
    pub token: Option<TokenSet>,
    pub registered_client: Option<RegisteredClient>,
    pub auth_server_metadata: Option<AuthServerMetadata>,
}

impl StoredRecord {
    /// Returns the dynamically registered client if its `redirect_uri` matches.
    pub fn reusable_client(&self, redirect_uri: &Url) -> Option<&RegisteredClient> {
        self.registered_client
            .as_ref()
            .filter(|c| c.redirect_uri == redirect_uri.as_str())
    }

    /// Clears the stored token while retaining any registered DCR client and
    /// cached discovery metadata for smooth re-authorization.
    pub fn clear_token(&mut self) {
        self.token = None;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialHealth {
    Active,
    Expiring,
    Expired,
    NeedsAuth,
    Error,
}

/// Secret-free projection of credential status for the HTML UI and CLI `status`.
///
/// Structurally contains ZERO `SecretString` / `EncryptionKey` / `AuthorizedHeader` fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialStatusView {
    pub id: CredentialId,
    pub kind: CredentialKind,
    pub health: CredentialHealth,
    pub has_access_token: bool,
    pub has_refresh_token: bool,
    pub has_registered_client: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub scopes: Vec<String>,
    pub last_error: Option<String>,
    pub supports_oauth_flow: bool,
    pub supports_manual_paste: bool,
}

impl CredentialStatusView {
    /// Pure status projection for a configured static credential.
    pub fn for_static(id: CredentialId) -> Self {
        Self {
            id,
            kind: CredentialKind::Static,
            health: CredentialHealth::Active,
            has_access_token: true,
            has_refresh_token: false,
            has_registered_client: false,
            expires_at: None,
            scopes: Vec::new(),
            last_error: None,
            supports_oauth_flow: false,
            supports_manual_paste: false,
        }
    }

    /// Pure status projection for a configured OAuth 2.1 credential.
    pub fn for_oauth(
        id: CredentialId,
        spec: &OAuthSpec,
        stored: Option<&StoredRecord>,
        last_error: Option<String>,
        now: DateTime<Utc>,
        margin: Duration,
    ) -> Self {
        let token = stored.and_then(|record| record.token.as_ref());
        let health = if last_error.is_some() {
            CredentialHealth::Error
        } else {
            match token {
                None => CredentialHealth::NeedsAuth,
                Some(tok) => tok.health(now, margin),
            }
        };

        let scopes = match token {
            Some(tok) if !tok.scopes.is_empty() => tok.scopes.clone(),
            Some(_) => spec.scopes.clone(),
            None => Vec::new(),
        };

        Self {
            id,
            kind: spec.kind(),
            health,
            has_access_token: token.is_some(),
            has_refresh_token: token.and_then(|t| t.refresh_token.as_ref()).is_some(),
            has_registered_client: stored.and_then(|s| s.registered_client.as_ref()).is_some(),
            expires_at: token.and_then(|t| t.expires_at),
            scopes,
            last_error,
            supports_oauth_flow: true,
            supports_manual_paste: true,
        }
    }
}

/// Thread-safe, secret-free map of the latest error message per credential.
///
/// Decouples `dispenser` (writer on refresh failures) from `handshake` (reader
/// for status views, clearer on re-auth/revoke) with zero mutual dependency.
#[derive(Clone, Debug, Default)]
pub struct LastErrors {
    inner: Arc<RwLock<HashMap<CredentialId, String>>>,
}

impl LastErrors {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, id: &CredentialId, message: impl Into<String>) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(id.clone(), message.into());
    }

    pub fn clear(&self, id: &CredentialId) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(id);
    }

    pub fn get(&self, id: &CredentialId) -> Option<String> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.get(id).cloned()
    }
}

/// Per-credential async mutex table shared between `dispenser` (singleflight
/// refresh) and `handshake` (token save / revoke) without coupling the modules.
#[derive(Clone, Debug, Default)]
pub struct CredentialLocks {
    locks: Arc<HashMap<CredentialId, Arc<Mutex<()>>>>,
}

impl CredentialLocks {
    pub fn for_ids(ids: impl IntoIterator<Item = CredentialId>) -> Self {
        let map = ids
            .into_iter()
            .map(|id| (id, Arc::new(Mutex::new(()))))
            .collect();
        Self {
            locks: Arc::new(map),
        }
    }

    pub fn get(&self, id: &CredentialId) -> Option<Arc<Mutex<()>>> {
        self.locks.get(id).cloned()
    }

    pub async fn lock(&self, id: &CredentialId) -> Option<OwnedMutexGuard<()>> {
        let mutex = self.get(id)?;
        Some(mutex.lock_owned().await)
    }
}
