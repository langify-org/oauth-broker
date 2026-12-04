mod singleflight;

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::Duration;

use crate::kernel::{
    AuthorizedHeader, Clock, CredentialId, CredentialLocks, CredentialSpec, DispenseError,
    LastErrors, OAuthSpec, RefreshDecision, TokenSet,
};
use crate::protocol::OAuthClient;
use crate::vault::CredentialStore;

use self::singleflight::SingleflightRefresher;

/// Dispenses validated HTTP `Authorization` headers for configured credentials,
/// running singleflight proactive/reactive OAuth token refresh when required.
///
/// S2 proof: exposes ONLY `new` and `dispense` — zero interactive auth, UI, or
/// callback responsibilities, and zero dependency on `handshake`, `boundary`,
/// or `config`.
///
/// L3 proof: delegates all outbound OAuth refresh calls to `SingleflightRefresher`,
/// which holds `OAuthClient` privately and requires a per-credential `RefreshPermit`.
pub struct TokenDispenser {
    credentials: Arc<BTreeMap<CredentialId, CredentialSpec>>,
    refresh_margin: Duration,
    store: Arc<dyn CredentialStore>,
    clock: Arc<dyn Clock>,
    singleflight: SingleflightRefresher,
}

impl TokenDispenser {
    pub fn new(
        credentials: Arc<BTreeMap<CredentialId, CredentialSpec>>,
        refresh_margin: Duration,
        store: Arc<dyn CredentialStore>,
        oauth: Arc<dyn OAuthClient>,
        clock: Arc<dyn Clock>,
        locks: CredentialLocks,
        last_errors: LastErrors,
    ) -> Self {
        let singleflight = SingleflightRefresher::new(
            refresh_margin,
            Arc::clone(&store),
            oauth,
            Arc::clone(&clock),
            locks,
            last_errors,
        );
        Self {
            credentials,
            refresh_margin,
            store,
            clock,
            singleflight,
        }
    }

    /// Dispenses a pre-validated HTTP `Authorization` header for `id`, running
    /// singleflight OAuth refresh when the stored token is within `refresh_margin`.
    pub async fn dispense(&self, id: &CredentialId) -> Result<AuthorizedHeader, DispenseError> {
        let spec = self
            .credentials
            .get(id)
            .ok_or_else(|| DispenseError::UnknownCredential(id.clone()))?;

        match spec {
            CredentialSpec::Static(static_spec) => Ok(static_spec.authorization_header()),
            CredentialSpec::OAuth(oauth_spec) => self.dispense_oauth(id, oauth_spec).await,
        }
    }

    async fn dispense_oauth(
        &self,
        id: &CredentialId,
        spec: &OAuthSpec,
    ) -> Result<AuthorizedHeader, DispenseError> {
        // Fast path: load without taking the per-credential singleflight lock.
        let stored = self.store.load(id).await?;
        let token = stored
            .as_ref()
            .and_then(|record| record.token.as_ref())
            .ok_or_else(|| not_authorized_missing(id))?;

        if matches!(
            token.refresh_decision(self.clock.now(), self.refresh_margin),
            RefreshDecision::Serve
        ) {
            return token_header(id, token);
        }

        // Slow path: acquire RefreshPermit, re-check store, and refresh once.
        self.singleflight.refresh_and_dispense(id, spec).await
    }
}

pub(super) fn not_authorized_missing(id: &CredentialId) -> DispenseError {
    DispenseError::NotAuthorized {
        credential: id.clone(),
        reason: "no stored token; login required".to_owned(),
    }
}

pub(super) fn token_header(
    id: &CredentialId,
    token: &TokenSet,
) -> Result<AuthorizedHeader, DispenseError> {
    token
        .to_authorized_header()
        .map_err(|source| DispenseError::InvalidHeader {
            credential: id.clone(),
            source,
        })
}
