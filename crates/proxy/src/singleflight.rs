use std::sync::Arc;
use std::time::Duration;

use tokio::sync::OwnedMutexGuard;
use tracing::{debug, info, warn};

use oauth_broker_kernel::{
    discover_metadata, AuthServerMetadata, AuthorizedHeader, Clock, CredentialId, CredentialLocks,
    CredentialStore, DiscoveryMode, DispenseError, LastErrors, OAuthClient, OAuthClientMode,
    OAuthError, OAuthSpec, RefreshDecision, SecretString, StoredRecord, TokenRefreshRequest,
    TokenSet,
};

use crate::dispenser::{not_authorized_missing, token_header};

/// Curry-Howard witness proving the caller holds the per-credential singleflight
/// mutex for `id`.
///
/// Private to `singleflight.rs`: cannot be forged or constructed outside
/// `RefreshPermit::acquire`, and binds the locked `CredentialId` directly so a
/// refresh helper cannot lock one credential while mutating another.
struct RefreshPermit<'a> {
    id: &'a CredentialId,
    _guard: OwnedMutexGuard<()>,
}

impl<'a> RefreshPermit<'a> {
    async fn acquire(locks: &CredentialLocks, id: &'a CredentialId) -> Result<Self, DispenseError> {
        let guard = locks
            .lock(id)
            .await
            .ok_or_else(|| DispenseError::UnknownCredential(id.clone()))?;
        Ok(Self { id, _guard: guard })
    }

    fn credential_id(&self) -> &'a CredentialId {
        self.id
    }
}

/// Sole owner of `OAuthClient` and `CredentialLocks` inside `oauth-broker-proxy`.
///
/// Keeping `oauth` and `locks` private to this module enforces Lemma L3 at
/// compile time: `dispenser.rs` cannot invoke outbound token refresh without
/// going through double-checked locking and acquiring a `RefreshPermit`.
pub(crate) struct SingleflightRefresher {
    refresh_margin: Duration,
    store: Arc<dyn CredentialStore>,
    oauth: Arc<dyn OAuthClient>,
    clock: Arc<dyn Clock>,
    locks: CredentialLocks,
    last_errors: LastErrors,
}

impl SingleflightRefresher {
    pub(crate) fn new(
        refresh_margin: Duration,
        store: Arc<dyn CredentialStore>,
        oauth: Arc<dyn OAuthClient>,
        clock: Arc<dyn Clock>,
        locks: CredentialLocks,
        last_errors: LastErrors,
    ) -> Self {
        Self {
            refresh_margin,
            store,
            oauth,
            clock,
            locks,
            last_errors,
        }
    }

    /// Acquires the per-credential `RefreshPermit`, re-loads the `StoredRecord`
    /// (double-checked locking), and serves or refreshes based on `RefreshDecision`.
    pub(crate) async fn refresh_and_dispense(
        &self,
        id: &CredentialId,
        spec: &OAuthSpec,
    ) -> Result<AuthorizedHeader, DispenseError> {
        let permit = RefreshPermit::acquire(&self.locks, id).await?;
        let cred_id = permit.credential_id();

        let mut stored = self
            .store
            .load(cred_id)
            .await?
            .ok_or_else(|| not_authorized_missing(cred_id))?;

        let token = stored
            .token
            .take()
            .ok_or_else(|| not_authorized_missing(cred_id))?;

        match token.refresh_decision(self.clock.now(), self.refresh_margin) {
            RefreshDecision::Serve => {
                debug!(
                    credential = %cred_id,
                    "reusing freshly refreshed token after lock acquisition"
                );
                token_header(cred_id, &token)
            }
            RefreshDecision::ExpiredUnrefreshable => Err(DispenseError::RefreshUnavailable {
                credential: cred_id.clone(),
                reason:
                    "access token expired and no refresh token is stored; re-authorization required"
                        .to_owned(),
            }),
            RefreshDecision::Refresh {
                refresh_token,
                expired,
            } => {
                self.execute_refresh(&permit, spec, &mut stored, &token, refresh_token, expired)
                    .await
            }
        }
    }

    async fn execute_refresh(
        &self,
        permit: &RefreshPermit<'_>,
        spec: &OAuthSpec,
        stored: &mut StoredRecord,
        current_token: &TokenSet,
        refresh_token: &SecretString,
        expired: bool,
    ) -> Result<AuthorizedHeader, DispenseError> {
        let id = permit.credential_id();

        let (client_id, client_secret) = match resolve_client(spec, stored) {
            Some(creds) => creds,
            None => {
                let reason =
                    "no dynamically registered OAuth client stored; re-authorization required"
                        .to_owned();
                self.last_errors.record(id, reason.clone());
                if !expired {
                    warn!(
                        credential = %id,
                        "proactive refresh skipped: missing dynamically registered client; serving still-valid access token"
                    );
                    return token_header(id, current_token);
                }
                return Err(DispenseError::RefreshUnavailable {
                    credential: id.clone(),
                    reason,
                });
            }
        };

        match self
            .attempt_refresh(
                permit,
                spec,
                stored,
                refresh_token,
                client_id,
                client_secret,
            )
            .await
        {
            Ok((refreshed, metadata)) => {
                let merged = current_token.merge_refreshed(refreshed);
                let header = match token_header(id, &merged) {
                    Ok(header) => header,
                    Err(err) => {
                        self.last_errors.record(id, err.to_string());
                        return Err(err);
                    }
                };
                stored.token = Some(merged);
                stored.auth_server_metadata = Some(metadata);
                self.store.save(id, stored).await?;
                self.last_errors.clear(id);
                Ok(header)
            }
            Err(OAuthError::InvalidGrant(detail)) => {
                self.handle_invalid_grant(permit, spec, stored, &detail)
                    .await
            }
            Err(err) => self.handle_transient_failure(permit, current_token, expired, err),
        }
    }

    async fn attempt_refresh(
        &self,
        permit: &RefreshPermit<'_>,
        spec: &OAuthSpec,
        stored: &StoredRecord,
        refresh_token: &SecretString,
        client_id: String,
        client_secret: Option<SecretString>,
    ) -> Result<(TokenSet, AuthServerMetadata), OAuthError> {
        let metadata = self
            .resolve_metadata(spec, stored.auth_server_metadata.as_ref())
            .await?;

        // Per RFC 6749 §6 / OAuth 2.1 §4.3, omit `scope` on routine refresh
        // requests so the authorization server preserves the originally granted
        // scopes (even if a subset was granted or config scopes later changed).
        let refresh_req = TokenRefreshRequest {
            token_endpoint: metadata.token_endpoint.clone(),
            client_id,
            client_secret,
            refresh_token: refresh_token.clone(),
            scopes: Vec::new(),
            resource: spec.resource().cloned(),
        };

        info!(credential = %permit.credential_id(), "refreshing OAuth access token");
        let refreshed = self.oauth.refresh_token(&refresh_req).await?;
        Ok((refreshed, metadata))
    }

    async fn resolve_metadata(
        &self,
        spec: &OAuthSpec,
        cached: Option<&AuthServerMetadata>,
    ) -> Result<AuthServerMetadata, OAuthError> {
        match (&spec.discovery, cached) {
            (
                DiscoveryMode::Explicit {
                    authorization_endpoint,
                    token_endpoint,
                    ..
                },
                Some(existing),
            ) => {
                let mut meta = existing.clone();
                meta.authorization_endpoint = authorization_endpoint.clone();
                meta.token_endpoint = token_endpoint.clone();
                Ok(meta)
            }
            (_, Some(existing)) => Ok(existing.clone()),
            (_, None) => discover_metadata(self.oauth.as_ref(), &spec.discovery).await,
        }
    }

    async fn handle_invalid_grant(
        &self,
        permit: &RefreshPermit<'_>,
        spec: &OAuthSpec,
        stored: &mut StoredRecord,
        detail: &str,
    ) -> Result<AuthorizedHeader, DispenseError> {
        let id = permit.credential_id();
        let reason =
            format!("refresh token rejected (invalid_grant: {detail}); re-authorization required");
        warn!(credential = %id, "upstream rejected refresh token with invalid_grant");
        self.last_errors.record(id, reason.clone());

        // Clear the invalidated token so subsequent requests fail fast without
        // hammering the upstream token endpoint. Preserve DCR registration and
        // discovery metadata for smooth re-auth; delete static-client records.
        let clear_result = if matches!(spec.client, OAuthClientMode::DynamicRegistration { .. })
            || stored.registered_client.is_some()
        {
            stored.clear_token();
            self.store.save(id, stored).await
        } else {
            self.store.delete(id).await
        };

        if let Err(store_err) = clear_result {
            warn!(
                credential = %id,
                error = %store_err,
                "failed to clear invalidated token from store"
            );
        }

        Err(DispenseError::NotAuthorized {
            credential: id.clone(),
            reason,
        })
    }

    fn handle_transient_failure(
        &self,
        permit: &RefreshPermit<'_>,
        current_token: &TokenSet,
        expired: bool,
        err: OAuthError,
    ) -> Result<AuthorizedHeader, DispenseError> {
        let id = permit.credential_id();
        self.last_errors.record(id, err.to_string());

        if !expired {
            warn!(
                credential = %id,
                error = %err,
                "proactive token refresh failed; serving still-valid access token"
            );
            token_header(id, current_token)
        } else {
            warn!(
                credential = %id,
                error = %err,
                "token refresh failed for expired credential"
            );
            Err(DispenseError::OAuth(err))
        }
    }
}

fn resolve_client(
    spec: &OAuthSpec,
    stored: &StoredRecord,
) -> Option<(String, Option<SecretString>)> {
    match &spec.client {
        OAuthClientMode::StaticClient {
            client_id,
            client_secret,
        } => Some((client_id.clone(), client_secret.clone())),
        OAuthClientMode::DynamicRegistration { .. } => stored
            .registered_client
            .as_ref()
            .map(|reg| (reg.client_id.clone(), reg.client_secret.clone())),
    }
}
