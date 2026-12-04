use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use oauth_broker_kernel::oauth::{
    build_authorization_url, generate_state, AuthorizationUrlParams, OAuthClient,
};
use oauth_broker_kernel::{
    add_duration, Clock, CredentialId, CredentialLocks, CredentialSpec, CredentialStatusView,
    CredentialStore, HandshakeError, LastErrors, OAuthClientMode, OAuthError, OAuthSpec,
    SecretString,
};
use tracing::info;
use url::Url;

use crate::pending::{PendingAuth, PendingTable, VerifiedHandshake};
use crate::resolve;

/// Controls interactive OAuth 2.1 authorization flows (`start`, `complete`,
/// `complete_from_url`, `revoke`) and secret-free operator status inspection.
///
/// S1/S2 compile-time proof: deliberately exposes ZERO token dispensing methods
/// and returns neither `AuthorizedHeader` nor `SecretString` anywhere on its
/// public API. Structurally isolated from `oauth-broker-proxy` and
/// `oauth-broker-infra`.
pub struct AuthController {
    credentials: Arc<BTreeMap<CredentialId, CredentialSpec>>,
    refresh_margin: Duration,
    pending_auth_ttl: Duration,
    store: Arc<dyn CredentialStore>,
    oauth: Arc<dyn OAuthClient>,
    clock: Arc<dyn Clock>,
    locks: CredentialLocks,
    last_errors: LastErrors,
    pending: PendingTable,
}

impl AuthController {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        credentials: Arc<BTreeMap<CredentialId, CredentialSpec>>,
        refresh_margin: Duration,
        pending_auth_ttl: Duration,
        store: Arc<dyn CredentialStore>,
        oauth: Arc<dyn OAuthClient>,
        clock: Arc<dyn Clock>,
        locks: CredentialLocks,
        last_errors: LastErrors,
    ) -> Self {
        Self {
            credentials,
            refresh_margin,
            pending_auth_ttl,
            store,
            oauth,
            clock,
            locks,
            last_errors,
            pending: PendingTable::new(),
        }
    }

    /// Returns `true` if `id` is an OAuth credential configured with a loopback
    /// (`localhost` / `127.0.0.1` / `::1`) redirect URI.
    pub fn is_loopback_redirect(&self, id: &CredentialId) -> bool {
        self.credentials
            .get(id)
            .is_some_and(CredentialSpec::is_loopback_redirect)
    }

    /// Starts an interactive OAuth 2.1 authorization flow (running proactive
    /// discovery and DCR as needed) and returns the upstream authorization URL.
    pub async fn start(&self, id: &CredentialId) -> Result<Url, HandshakeError> {
        let spec = self.oauth_spec(
            id,
            "static credentials do not support OAuth authorization flows",
        )?;
        let stored = self.store.load(id).await?;
        let resolved =
            resolve::resolve_for_start(id, spec, stored.as_ref(), self.oauth.as_ref()).await?;

        let state = generate_state();
        let built = build_authorization_url(&AuthorizationUrlParams {
            authorization_endpoint: &resolved.metadata.authorization_endpoint,
            client_id: resolved.client.client_id(),
            redirect_uri: &spec.redirect_uri,
            scopes: &spec.scopes,
            state: &state,
            pkce: spec.pkce,
            resource: spec.resource(),
            extra_auth_params: &spec.extra_auth_params,
        })?;

        let now = self.clock.now();
        let pending = PendingAuth::new(
            id.clone(),
            built.pkce_verifier,
            spec.redirect_uri.clone(),
            add_duration(now, self.pending_auth_ttl),
            resolved.metadata,
            resolved.client,
            spec.resource().cloned(),
        );
        self.pending.insert(state, pending, now);

        info!(credential = %id, "started interactive OAuth authorization flow");
        Ok(built.url)
    }

    /// Completes an OAuth 2.1 callback by atomically consuming one-time `state`,
    /// checking TTL, exchanging `code`, and persisting the resulting record.
    pub async fn complete(&self, state: &str, code: &str) -> Result<CredentialId, HandshakeError> {
        if state.trim().is_empty() {
            return Err(HandshakeError::InvalidAuthState(
                "missing state parameter".to_owned(),
            ));
        }
        if code.trim().is_empty() {
            return Err(HandshakeError::InvalidInput(
                "missing authorization code".to_owned(),
            ));
        }

        let verified = self.pending.consume(state, None, self.clock.now())?;
        self.finish_callback(verified, SecretString::new(code))
            .await
    }

    /// Completes an OAuth 2.1 flow from a user-pasted browser redirect URL
    /// (for Desktop OAuth apps whose `redirect_uri` targets loopback).
    pub async fn complete_from_url(
        &self,
        expected_id: &CredentialId,
        raw_url: &str,
    ) -> Result<CredentialId, HandshakeError> {
        let _spec = self.oauth_spec(
            expected_id,
            "static credentials do not support OAuth callbacks",
        )?;
        let callback = parse_callback_url(raw_url)?;
        let verified =
            self.pending
                .consume(&callback.state, Some(expected_id), self.clock.now())?;
        self.finish_callback(verified, callback.code).await
    }

    /// Revokes / clears stored token state for a configured OAuth credential.
    ///
    /// For `DynamicRegistration`, preserves any stored `registered_client` and
    /// `auth_server_metadata` while clearing `token = None` so re-authorization
    /// reuses the registered client. For `StaticClient`, deletes the backing
    /// record cleanly.
    pub async fn revoke(&self, id: &CredentialId) -> Result<(), HandshakeError> {
        let spec = self.oauth_spec(id, "static credentials cannot be revoked")?;
        let _guard = self
            .locks
            .lock(id)
            .await
            .ok_or_else(|| HandshakeError::UnknownCredential(id.clone()))?;

        if let Some(mut stored) = self.store.load(id).await? {
            let preserve_dcr = matches!(spec.client, OAuthClientMode::DynamicRegistration { .. })
                && (stored.registered_client.is_some() || stored.auth_server_metadata.is_some());
            if preserve_dcr {
                stored.clear_token();
                self.store.save(id, &stored).await?;
            } else {
                self.store.delete(id).await?;
            }
        }

        self.pending.clear_for_credential(id);
        self.last_errors.clear(id);

        info!(credential = %id, "revoked stored OAuth token");
        Ok(())
    }

    /// Returns a secret-free status view for a single configured credential.
    pub async fn status(&self, id: &CredentialId) -> Result<CredentialStatusView, HandshakeError> {
        let spec = self
            .credentials
            .get(id)
            .ok_or_else(|| HandshakeError::UnknownCredential(id.clone()))?;

        match spec {
            CredentialSpec::Static(_) => Ok(CredentialStatusView::for_static(id.clone())),
            CredentialSpec::OAuth(oauth_spec) => {
                let stored = self.store.load(id).await?;
                let last_error = self.last_errors.get(id);
                Ok(CredentialStatusView::for_oauth(
                    id.clone(),
                    oauth_spec,
                    stored.as_ref(),
                    last_error,
                    self.clock.now(),
                    self.refresh_margin,
                ))
            }
        }
    }

    /// Returns secret-free status views for all configured credentials in sorted ID order.
    pub async fn status_all(&self) -> Result<Vec<CredentialStatusView>, HandshakeError> {
        let mut views = Vec::with_capacity(self.credentials.len());
        for id in self.credentials.keys() {
            views.push(self.status(id).await?);
        }
        Ok(views)
    }

    fn oauth_spec(
        &self,
        id: &CredentialId,
        static_message: &str,
    ) -> Result<&OAuthSpec, HandshakeError> {
        let spec = self
            .credentials
            .get(id)
            .ok_or_else(|| HandshakeError::UnknownCredential(id.clone()))?;
        spec.as_oauth()
            .ok_or_else(|| HandshakeError::UnsupportedOperation {
                credential: id.clone(),
                message: static_message.to_owned(),
            })
    }

    async fn finish_callback(
        &self,
        verified: VerifiedHandshake,
        code: SecretString,
    ) -> Result<CredentialId, HandshakeError> {
        let (exchange_req, commit) = verified.into_exchange(code);
        let token = self
            .oauth
            .exchange_code(&exchange_req)
            .await?
            .with_normalized_token_type();

        let cred_id = commit.credential_id;
        let _guard = self
            .locks
            .lock(&cred_id)
            .await
            .ok_or_else(|| HandshakeError::UnknownCredential(cred_id.clone()))?;

        let mut stored = self.store.load(&cred_id).await?.unwrap_or_default();
        stored.token = Some(token);
        if let Some(registered_client) = commit.registered_client {
            stored.registered_client = Some(registered_client);
        }
        stored.auth_server_metadata = Some(commit.metadata);

        self.store.save(&cred_id, &stored).await?;
        self.last_errors.clear(&cred_id);

        info!(credential = %cred_id, "completed OAuth authorization flow and saved token");
        Ok(cred_id)
    }
}

struct ParsedCallback {
    state: String,
    code: SecretString,
}

fn parse_callback_url(raw_url: &str) -> Result<ParsedCallback, HandshakeError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(HandshakeError::InvalidInput(
            "callback URL must not be empty".to_owned(),
        ));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|e| HandshakeError::InvalidInput(format!("invalid callback URL: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(HandshakeError::InvalidInput(format!(
            "unsupported callback URL scheme '{}'; expected http or https",
            parsed.scheme()
        )));
    }

    let mut error_param: Option<String> = None;
    let mut error_description: Option<String> = None;
    let mut state_param: Option<String> = None;
    let mut code_param: Option<SecretString> = None;

    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "error" if !v.trim().is_empty() => error_param = Some(v.into_owned()),
            "error_description" if !v.trim().is_empty() => {
                error_description = Some(v.into_owned());
            }
            "state" if !v.trim().is_empty() => state_param = Some(v.into_owned()),
            "code" if !v.trim().is_empty() => code_param = Some(SecretString::new(v.into_owned())),
            _ => {}
        }
    }

    if let Some(err) = error_param {
        let detail = match error_description {
            Some(desc) => format!("provider returned error '{err}': {desc}"),
            None => format!("provider returned error '{err}'"),
        };
        return Err(HandshakeError::OAuth(OAuthError::TokenExchange(detail)));
    }

    let state = state_param.ok_or_else(|| {
        HandshakeError::InvalidInput(
            "callback URL is missing the 'state' query parameter".to_owned(),
        )
    })?;
    let code = code_param.ok_or_else(|| {
        HandshakeError::InvalidInput(
            "callback URL is missing the 'code' query parameter".to_owned(),
        )
    })?;

    Ok(ParsedCallback { state, code })
}
