use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use tokio::sync::{Mutex, RwLock};
use tracing::{debug, info, warn};
use url::Url;

use crate::config::{Config, CredentialConfig, OAuthDcrConfig, OAuthStaticConfig};
use crate::error::{BrokerError, OAuthError};
use crate::oauth::{self, AuthorizationUrlParams};
use crate::traits::{
    ClientRegistrationRequest, Clock, CredentialStore, OAuthProviderClient, TokenExchangeRequest,
    TokenRefreshRequest,
};
use crate::types::{
    AuthServerMetadata, CredentialHealth, CredentialId, CredentialStatusView, RegisteredClient,
    SecretString, TokenSet,
};

#[derive(Clone, Debug)]
struct PendingAuth {
    credential_id: CredentialId,
    pkce_verifier: Option<SecretString>,
    redirect_uri: Url,
    expires_at: DateTime<Utc>,
    metadata: AuthServerMetadata,
    client_id: String,
    client_secret: Option<SecretString>,
    registered_client: Option<RegisteredClient>,
    resource: Option<Url>,
}

/// Coordinates credential retrieval, singleflight token refresh, pending OAuth
/// authorization state (CSRF + PKCE), manual callback/token paste, revocation,
/// and secret-free status inspection.
pub struct TokenManager {
    config: Arc<Config>,
    store: Arc<dyn CredentialStore>,
    oauth: Arc<dyn OAuthProviderClient>,
    clock: Arc<dyn Clock>,
    refresh_locks: HashMap<CredentialId, Arc<Mutex<()>>>,
    pending_auth: RwLock<HashMap<String, PendingAuth>>,
    last_errors: RwLock<HashMap<CredentialId, String>>,
}

impl TokenManager {
    pub fn new(
        config: Arc<Config>,
        store: Arc<dyn CredentialStore>,
        oauth: Arc<dyn OAuthProviderClient>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let refresh_locks = config
            .credentials
            .keys()
            .map(|id| (id.clone(), Arc::new(Mutex::new(()))))
            .collect();

        Self {
            config,
            store,
            oauth,
            clock,
            refresh_locks,
            pending_auth: RwLock::new(HashMap::new()),
            last_errors: RwLock::new(HashMap::new()),
        }
    }

    /// Exposes the read-only broker configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Returns the current timestamp according to the configured `Clock`.
    pub fn now(&self) -> DateTime<Utc> {
        self.clock.now()
    }

    /// Returns `true` if `id` is an OAuth credential configured with a loopback
    /// (`localhost` / `127.0.0.1` / `::1`) redirect URI (typical for Desktop OAuth apps).
    pub fn is_loopback_redirect(&self, id: &CredentialId) -> bool {
        let Some(cred) = self.config.credential(id) else {
            return false;
        };
        let redirect_uri = match cred {
            CredentialConfig::Static(_) => return false,
            CredentialConfig::OAuthStatic(cfg) => &cfg.redirect_uri,
            CredentialConfig::OAuthDcr(cfg) => &cfg.redirect_uri,
        };
        matches!(
            redirect_uri.host_str(),
            Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
        )
    }

    fn credential_config(&self, id: &CredentialId) -> Result<&CredentialConfig, BrokerError> {
        self.config
            .credential(id)
            .ok_or_else(|| BrokerError::UnknownCredential(id.clone()))
    }

    fn refresh_lock(&self, id: &CredentialId) -> Result<Arc<Mutex<()>>, BrokerError> {
        self.refresh_locks
            .get(id)
            .cloned()
            .ok_or_else(|| BrokerError::UnknownCredential(id.clone()))
    }

    async fn record_error(&self, id: &CredentialId, message: String) {
        self.last_errors.write().await.insert(id.clone(), message);
    }

    async fn clear_error(&self, id: &CredentialId) {
        self.last_errors.write().await.remove(id);
    }

    /// Returns the full HTTP `Authorization` header value (e.g. `Bearer <token>`)
    /// for `id`, transparently running singleflight refresh when needed.
    pub async fn get_authorization_header(
        &self,
        id: &CredentialId,
    ) -> Result<SecretString, BrokerError> {
        let cred_cfg = self.credential_config(id)?;
        match cred_cfg {
            CredentialConfig::Static(static_cfg) => Ok(format_authorization_header(
                &static_cfg.scheme,
                &static_cfg.token,
            )),
            CredentialConfig::OAuthStatic(_) | CredentialConfig::OAuthDcr(_) => {
                self.get_oauth_authorization_header(id, cred_cfg).await
            }
        }
    }

    async fn get_oauth_authorization_header(
        &self,
        id: &CredentialId,
        cred_cfg: &CredentialConfig,
    ) -> Result<SecretString, BrokerError> {
        let margin = self.config.server.refresh_margin();

        // Fast path: load without taking the per-credential refresh lock.
        let stored = self.store.load(id).await?;
        let token = stored
            .as_ref()
            .and_then(|s| s.token.as_ref())
            .ok_or_else(|| BrokerError::NotAuthorized {
                credential: id.clone(),
                reason: "no stored token; login required".to_owned(),
            })?;

        let now = self.clock.now();
        if !token.needs_refresh(now, margin) {
            return Ok(token.authorization_header_value());
        }
        if !token.is_expired(now) && token.refresh_token.is_none() {
            return Ok(token.authorization_header_value());
        }

        // Slow path: acquire the per-credential singleflight lock and re-check the store.
        let lock = self.refresh_lock(id)?;
        let _guard = lock.lock().await;

        let mut stored = self
            .store
            .load(id)
            .await?
            .ok_or_else(|| BrokerError::NotAuthorized {
                credential: id.clone(),
                reason: "no stored token; login required".to_owned(),
            })?;

        let token = stored
            .token
            .clone()
            .ok_or_else(|| BrokerError::NotAuthorized {
                credential: id.clone(),
                reason: "no stored token; login required".to_owned(),
            })?;

        let now = self.clock.now();
        if !token.needs_refresh(now, margin) {
            debug!(credential = %id, "reusing freshly refreshed token after lock acquisition");
            return Ok(token.authorization_header_value());
        }

        let Some(old_refresh_token) = token.refresh_token.clone() else {
            if !token.is_expired(now) {
                return Ok(token.authorization_header_value());
            }
            return Err(BrokerError::RefreshUnavailable {
                credential: id.clone(),
                reason:
                    "access token expired and no refresh token is stored; re-authorization required"
                        .to_owned(),
            });
        };

        let (metadata, client_id, client_secret, resource) = match cred_cfg {
            CredentialConfig::OAuthStatic(cfg) => {
                let meta = match (&cfg.token_endpoint, &stored.auth_server_metadata) {
                    (Some(token_ep), Some(cached)) => {
                        let mut m = cached.clone();
                        m.token_endpoint = token_ep.clone();
                        m
                    }
                    (Some(_), None) if cfg.authorization_endpoint.is_some() => {
                        self.resolve_static_metadata(cfg).await?
                    }
                    (_, Some(cached)) => cached.clone(),
                    _ => self.resolve_static_metadata(cfg).await?,
                };
                (
                    meta,
                    cfg.client_id.clone(),
                    cfg.client_secret.clone(),
                    cfg.resource.clone(),
                )
            }
            CredentialConfig::OAuthDcr(cfg) => {
                let reg = stored.registered_client.as_ref().ok_or_else(|| {
                    BrokerError::RefreshUnavailable {
                        credential: id.clone(),
                        reason: "no dynamically registered OAuth client stored; re-authorization required".to_owned(),
                    }
                })?;
                let meta = match &stored.auth_server_metadata {
                    Some(cached) => cached.clone(),
                    None => self.resolve_dcr_metadata(cfg).await?,
                };
                (
                    meta,
                    reg.client_id.clone(),
                    reg.client_secret.clone(),
                    Some(cfg.resource.clone()),
                )
            }
            CredentialConfig::Static(_) => unreachable!("handled by caller"),
        };

        // Per RFC 6749 §6 / OAuth 2.1 §4.3, omit `scope` on routine refresh requests
        // so the authorization server refreshes with the originally granted scopes
        // (even if the user granted a subset or new scopes were added in config.toml).
        let refresh_req = TokenRefreshRequest {
            token_endpoint: metadata.token_endpoint.clone(),
            client_id,
            client_secret,
            refresh_token: old_refresh_token.clone(),
            scopes: Vec::new(),
            resource,
        };

        info!(credential = %id, "refreshing OAuth access token");
        match self.oauth.refresh_token(&refresh_req).await {
            Ok(mut refreshed) => {
                // Preserve previous refresh token when the provider does not rotate it.
                if refreshed.refresh_token.is_none() {
                    refreshed.refresh_token = Some(old_refresh_token);
                }
                if refreshed.scopes.is_empty() {
                    refreshed.scopes = token.scopes;
                }
                refreshed.token_type = normalize_auth_scheme(&refreshed.token_type);

                let header = refreshed.authorization_header_value();
                stored.token = Some(refreshed);
                stored.auth_server_metadata = Some(metadata);
                self.store.save(id, &stored).await?;
                self.clear_error(id).await;
                Ok(header)
            }
            Err(OAuthError::InvalidGrant(detail)) => {
                let msg = format!(
                    "refresh token rejected (invalid_grant: {detail}); re-authorization required"
                );
                warn!(credential = %id, "upstream rejected refresh token with invalid_grant");
                self.record_error(id, msg.clone()).await;

                // Clear the invalidated token so subsequent requests fail fast without
                // hammering the upstream token endpoint, while keeping registered_client
                // and auth_server_metadata intact for smooth re-auth.
                stored.token = None;
                if let Err(save_err) = self.store.save(id, &stored).await {
                    warn!(
                        credential = %id,
                        error = %save_err,
                        "failed to clear invalidated token from store"
                    );
                }

                Err(BrokerError::NotAuthorized {
                    credential: id.clone(),
                    reason: msg,
                })
            }
            Err(err) => {
                self.record_error(id, err.to_string()).await;
                if !token.is_expired(now) {
                    warn!(
                        credential = %id,
                        error = %err,
                        "proactive token refresh failed; serving still-valid access token"
                    );
                    Ok(token.authorization_header_value())
                } else {
                    warn!(
                        credential = %id,
                        error = %err,
                        "token refresh failed for expired credential"
                    );
                    Err(BrokerError::OAuth(err))
                }
            }
        }
    }

    async fn resolve_static_metadata(
        &self,
        cfg: &OAuthStaticConfig,
    ) -> Result<AuthServerMetadata, BrokerError> {
        if let (Some(auth_ep), Some(token_ep)) = (&cfg.authorization_endpoint, &cfg.token_endpoint)
        {
            return Ok(AuthServerMetadata {
                issuer: cfg.auth_server.clone(),
                authorization_endpoint: auth_ep.clone(),
                token_endpoint: token_ep.clone(),
                registration_endpoint: None,
                revocation_endpoint: None,
                scopes_supported: Vec::new(),
                code_challenge_methods_supported: Vec::new(),
                token_endpoint_auth_methods_supported: Vec::new(),
            });
        }

        let mut meta = if let Some(auth_server) = &cfg.auth_server {
            self.oauth.discover_auth_server(auth_server).await?
        } else if let Some(resource) = &cfg.resource {
            let prm = self.oauth.discover_protected_resource(resource).await?;
            let auth_server = prm.authorization_servers.first().ok_or_else(|| {
                OAuthError::Discovery(format!(
                    "protected resource metadata for {resource} contained no authorization_servers"
                ))
            })?;
            self.oauth.discover_auth_server(auth_server).await?
        } else {
            return Err(BrokerError::OAuth(OAuthError::Configuration(
                "oauth_static credential has neither discovery endpoints nor explicit authorization/token endpoints".to_owned(),
            )));
        };

        if let Some(auth_ep) = &cfg.authorization_endpoint {
            meta.authorization_endpoint = auth_ep.clone();
        }
        if let Some(token_ep) = &cfg.token_endpoint {
            meta.token_endpoint = token_ep.clone();
        }
        Ok(meta)
    }

    async fn resolve_dcr_metadata(
        &self,
        cfg: &OAuthDcrConfig,
    ) -> Result<AuthServerMetadata, BrokerError> {
        if let Some(auth_server) = &cfg.auth_server {
            Ok(self.oauth.discover_auth_server(auth_server).await?)
        } else {
            let prm = self
                .oauth
                .discover_protected_resource(&cfg.resource)
                .await?;
            let auth_server = prm.authorization_servers.first().ok_or_else(|| {
                OAuthError::Discovery(format!(
                    "protected resource metadata for {} contained no authorization_servers",
                    cfg.resource
                ))
            })?;
            Ok(self.oauth.discover_auth_server(auth_server).await?)
        }
    }

    /// Starts an interactive OAuth 2.1 authorization flow (running discovery and
    /// DCR as required) and returns the upstream authorization redirect URL.
    pub async fn start_auth(&self, id: &CredentialId) -> Result<Url, BrokerError> {
        let cred_cfg = self.credential_config(id)?;
        let stored = self.store.load(id).await?;

        let (
            metadata,
            client_id,
            client_secret,
            registered_client,
            redirect_uri,
            scopes,
            pkce,
            resource,
            extra_auth_params,
        ) = match cred_cfg {
            CredentialConfig::Static(_) => {
                return Err(BrokerError::UnsupportedOperation {
                    credential: id.clone(),
                    message: "static credentials do not support OAuth authorization flows"
                        .to_owned(),
                });
            }
            CredentialConfig::OAuthStatic(cfg) => {
                let metadata = self.resolve_static_metadata(cfg).await?;
                (
                    metadata,
                    cfg.client_id.clone(),
                    cfg.client_secret.clone(),
                    None,
                    cfg.redirect_uri.clone(),
                    cfg.scopes.as_slice(),
                    cfg.pkce,
                    cfg.resource.clone(),
                    &cfg.extra_auth_params,
                )
            }
            CredentialConfig::OAuthDcr(cfg) => {
                let metadata = self.resolve_dcr_metadata(cfg).await?;
                let existing_client = stored
                    .as_ref()
                    .and_then(|s| s.registered_client.as_ref())
                    .filter(|c| c.redirect_uri == cfg.redirect_uri.as_str())
                    .cloned();

                let reg_client = match existing_client {
                    Some(existing) => {
                        debug!(
                            credential = %id,
                            "reusing existing dynamically registered OAuth client"
                        );
                        existing
                    }
                    None => {
                        let reg_endpoint = metadata
                            .registration_endpoint
                            .clone()
                            .ok_or(OAuthError::MissingEndpoint("registration_endpoint"))?;
                        info!(credential = %id, "performing OAuth dynamic client registration");
                        let reg_req = ClientRegistrationRequest {
                            registration_endpoint: reg_endpoint,
                            redirect_uri: cfg.redirect_uri.clone(),
                            client_name: cfg.client_name.clone(),
                            scopes: cfg.scopes.clone(),
                        };
                        self.oauth.register_client(&reg_req).await?
                    }
                };

                (
                    metadata,
                    reg_client.client_id.clone(),
                    reg_client.client_secret.clone(),
                    Some(reg_client),
                    cfg.redirect_uri.clone(),
                    cfg.scopes.as_slice(),
                    cfg.pkce,
                    Some(cfg.resource.clone()),
                    &cfg.extra_auth_params,
                )
            }
        };

        let state = oauth::generate_state();
        let built = oauth::build_authorization_url(&AuthorizationUrlParams {
            authorization_endpoint: &metadata.authorization_endpoint,
            client_id: &client_id,
            redirect_uri: &redirect_uri,
            scopes,
            state: &state,
            pkce,
            resource: resource.as_ref(),
            extra_auth_params,
        })?;

        let now = self.clock.now();
        let expires_at = now + self.config.server.pending_auth_ttl();
        let pending = PendingAuth {
            credential_id: id.clone(),
            pkce_verifier: built.pkce_verifier,
            redirect_uri,
            expires_at,
            metadata,
            client_id,
            client_secret,
            registered_client,
            resource,
        };

        {
            let mut guard = self.pending_auth.write().await;
            guard.retain(|_, v| v.expires_at > now);
            guard.insert(state, pending);
        }

        info!(credential = %id, "started interactive OAuth authorization flow");
        Ok(built.url)
    }

    /// Completes an OAuth 2.1 callback by atomically consuming `state`, validating
    /// TTL, exchanging `code`, persisting the resulting token set (plus any DCR
    /// client and discovered metadata), and returning the credential ID.
    pub async fn handle_callback(
        &self,
        state: &str,
        code: &str,
    ) -> Result<CredentialId, BrokerError> {
        if state.trim().is_empty() {
            return Err(BrokerError::InvalidAuthState(
                "missing state parameter".to_owned(),
            ));
        }
        if code.trim().is_empty() {
            return Err(BrokerError::InvalidInput(
                "missing authorization code".to_owned(),
            ));
        }

        let now = self.clock.now();
        let pending = {
            let mut guard = self.pending_auth.write().await;
            let entry = guard.remove(state);
            guard.retain(|_, v| v.expires_at > now);
            entry
        };

        let pending = pending.ok_or_else(|| {
            BrokerError::InvalidAuthState("unknown or already-consumed state parameter".to_owned())
        })?;

        if now >= pending.expires_at {
            return Err(BrokerError::InvalidAuthState(
                "authorization state has expired; please restart login".to_owned(),
            ));
        }

        self.finish_callback(pending, code).await
    }

    /// Completes an OAuth 2.1 flow from a user-pasted browser redirect URL
    /// (for Desktop OAuth apps whose `redirect_uri` targets `http://localhost:...`).
    pub async fn handle_callback_url(
        &self,
        expected_id: &CredentialId,
        raw_url: &str,
    ) -> Result<CredentialId, BrokerError> {
        let cred_cfg = self.credential_config(expected_id)?;
        if matches!(cred_cfg, CredentialConfig::Static(_)) {
            return Err(BrokerError::UnsupportedOperation {
                credential: expected_id.clone(),
                message: "static credentials do not support OAuth callbacks".to_owned(),
            });
        }

        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err(BrokerError::InvalidInput(
                "callback URL must not be empty".to_owned(),
            ));
        }

        let parsed = Url::parse(trimmed)
            .map_err(|e| BrokerError::InvalidInput(format!("invalid callback URL: {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(BrokerError::InvalidInput(format!(
                "unsupported callback URL scheme '{}'; expected http or https",
                parsed.scheme()
            )));
        }

        let mut error_param: Option<String> = None;
        let mut error_description: Option<String> = None;
        let mut state_param: Option<String> = None;
        let mut code_param: Option<String> = None;

        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "error" if !v.is_empty() => error_param = Some(v.into_owned()),
                "error_description" if !v.is_empty() => error_description = Some(v.into_owned()),
                "state" if !v.is_empty() => state_param = Some(v.into_owned()),
                "code" if !v.is_empty() => code_param = Some(v.into_owned()),
                _ => {}
            }
        }

        if let Some(err) = error_param {
            let detail = match error_description {
                Some(desc) => format!("provider returned error '{err}': {desc}"),
                None => format!("provider returned error '{err}'"),
            };
            return Err(BrokerError::OAuth(OAuthError::TokenExchange(detail)));
        }

        let state = state_param.ok_or_else(|| {
            BrokerError::InvalidInput(
                "callback URL is missing the 'state' query parameter".to_owned(),
            )
        })?;
        let code = code_param.ok_or_else(|| {
            BrokerError::InvalidInput(
                "callback URL is missing the 'code' query parameter".to_owned(),
            )
        })?;

        let now = self.clock.now();
        let pending = {
            let mut guard = self.pending_auth.write().await;
            let state_status = guard
                .get(&state)
                .map(|entry| (now >= entry.expires_at, entry.credential_id == *expected_id));

            let outcome = match state_status {
                None => Err(BrokerError::InvalidAuthState(
                    "unknown or already-consumed state parameter".to_owned(),
                )),
                Some((true, _)) => {
                    guard.remove(&state);
                    Err(BrokerError::InvalidAuthState(
                        "authorization state has expired; please restart login".to_owned(),
                    ))
                }
                Some((false, false)) => Err(BrokerError::InvalidAuthState(format!(
                    "callback state does not belong to credential '{expected_id}'"
                ))),
                Some((false, true)) => Ok(guard
                    .remove(&state)
                    .expect("state verified present under write lock")),
            };

            guard.retain(|_, v| v.expires_at > now);
            outcome?
        };

        self.finish_callback(pending, &code).await
    }

    async fn finish_callback(
        &self,
        pending: PendingAuth,
        code: &str,
    ) -> Result<CredentialId, BrokerError> {
        let exchange_req = TokenExchangeRequest {
            token_endpoint: pending.metadata.token_endpoint.clone(),
            client_id: pending.client_id,
            client_secret: pending.client_secret,
            code: SecretString::new(code),
            redirect_uri: pending.redirect_uri,
            pkce_verifier: pending.pkce_verifier,
            resource: pending.resource,
        };

        let mut token = self.oauth.exchange_code(&exchange_req).await?;
        token.token_type = normalize_auth_scheme(&token.token_type);

        let cred_id = pending.credential_id;
        let lock = self.refresh_lock(&cred_id)?;
        let _guard = lock.lock().await;

        let mut stored = self.store.load(&cred_id).await?.unwrap_or_default();
        stored.token = Some(token);
        if let Some(reg_client) = pending.registered_client {
            stored.registered_client = Some(reg_client);
        }
        stored.auth_server_metadata = Some(pending.metadata);

        self.store.save(&cred_id, &stored).await?;
        self.clear_error(&cred_id).await;

        info!(credential = %cred_id, "completed OAuth authorization flow and saved token");
        Ok(cred_id)
    }

    /// Stores a manually pasted token set for a configured OAuth credential.
    pub async fn paste_token(
        &self,
        id: &CredentialId,
        mut token: TokenSet,
    ) -> Result<(), BrokerError> {
        let cred_cfg = self.credential_config(id)?;
        if matches!(cred_cfg, CredentialConfig::Static(_)) {
            return Err(BrokerError::UnsupportedOperation {
                credential: id.clone(),
                message: "static credentials cannot accept pasted tokens".to_owned(),
            });
        }
        if token.access_token.is_empty() {
            return Err(BrokerError::InvalidInput(
                "access token must not be empty".to_owned(),
            ));
        }
        token.token_type = normalize_auth_scheme(&token.token_type);

        let lock = self.refresh_lock(id)?;
        let _guard = lock.lock().await;

        let mut stored = self.store.load(id).await?.unwrap_or_default();
        stored.token = Some(token);
        self.store.save(id, &stored).await?;
        self.clear_error(id).await;
        Ok(())
    }

    /// Revokes / clears stored token state for a configured OAuth credential.
    ///
    /// Preserves any dynamically registered client and cached discovery metadata
    /// when present so re-authorization does not create orphaned client registrations;
    /// otherwise deletes the backing store entry completely.
    pub async fn revoke(&self, id: &CredentialId) -> Result<(), BrokerError> {
        let cred_cfg = self.credential_config(id)?;
        if matches!(cred_cfg, CredentialConfig::Static(_)) {
            return Err(BrokerError::UnsupportedOperation {
                credential: id.clone(),
                message: "static credentials cannot be revoked".to_owned(),
            });
        }

        let lock = self.refresh_lock(id)?;
        let _guard = lock.lock().await;

        if let Some(mut stored) = self.store.load(id).await? {
            if stored.registered_client.is_some() {
                stored.token = None;
                self.store.save(id, &stored).await?;
            } else {
                self.store.delete(id).await?;
            }
        }

        self.pending_auth
            .write()
            .await
            .retain(|_, pending| pending.credential_id != *id);
        self.clear_error(id).await;

        info!(credential = %id, "revoked stored OAuth token");
        Ok(())
    }

    /// Returns secret-free status views for all configured credentials in sorted ID order.
    pub async fn status_all(&self) -> Result<Vec<CredentialStatusView>, BrokerError> {
        let mut views = Vec::with_capacity(self.config.credentials.len());
        for id in self.config.credentials.keys() {
            views.push(self.status(id).await?);
        }
        Ok(views)
    }

    /// Returns a secret-free status view for a single configured credential.
    pub async fn status(&self, id: &CredentialId) -> Result<CredentialStatusView, BrokerError> {
        let cred_cfg = self.credential_config(id)?;
        match cred_cfg {
            CredentialConfig::Static(_) => Ok(CredentialStatusView {
                id: id.clone(),
                kind: cred_cfg.kind(),
                health: CredentialHealth::Active,
                has_access_token: true,
                has_refresh_token: false,
                has_registered_client: false,
                expires_at: None,
                scopes: Vec::new(),
                last_error: None,
                supports_oauth_flow: false,
                supports_manual_paste: false,
            }),
            CredentialConfig::OAuthStatic(_) | CredentialConfig::OAuthDcr(_) => {
                let stored = self.store.load(id).await?;
                let token = stored.as_ref().and_then(|s| s.token.as_ref());
                let last_error = self.last_errors.read().await.get(id).cloned();

                let now = self.clock.now();
                let margin = self.config.server.refresh_margin();
                let health = if last_error.is_some() {
                    CredentialHealth::Error
                } else {
                    match token {
                        None => CredentialHealth::NeedsAuth,
                        Some(tok) if tok.is_expired(now) => CredentialHealth::Expired,
                        Some(tok) if tok.needs_refresh(now, margin) => CredentialHealth::Expiring,
                        Some(_) => CredentialHealth::Active,
                    }
                };

                let configured_scopes = match cred_cfg {
                    CredentialConfig::OAuthStatic(cfg) => &cfg.scopes,
                    CredentialConfig::OAuthDcr(cfg) => &cfg.scopes,
                    CredentialConfig::Static(_) => unreachable!(),
                };

                let scopes = match token {
                    Some(tok) if !tok.scopes.is_empty() => tok.scopes.clone(),
                    Some(_) => configured_scopes.clone(),
                    None => Vec::new(),
                };

                Ok(CredentialStatusView {
                    id: id.clone(),
                    kind: cred_cfg.kind(),
                    health,
                    has_access_token: token.is_some(),
                    has_refresh_token: token.and_then(|t| t.refresh_token.as_ref()).is_some(),
                    has_registered_client: stored
                        .as_ref()
                        .and_then(|s| s.registered_client.as_ref())
                        .is_some(),
                    expires_at: token.and_then(|t| t.expires_at),
                    scopes,
                    last_error,
                    supports_oauth_flow: true,
                    supports_manual_paste: true,
                })
            }
        }
    }
}

fn normalize_auth_scheme(scheme: &str) -> String {
    let trimmed = scheme.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("bearer") {
        "Bearer".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn format_authorization_header(scheme: &str, token: &SecretString) -> SecretString {
    let normalized = normalize_auth_scheme(scheme);
    SecretString::new(format!("{normalized} {}", token.expose_secret()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use std::collections::{BTreeMap, VecDeque};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use chrono::Duration;
    use tokio::sync::Notify;

    use crate::config::{
        OAuthDcrConfig, OAuthStaticConfig, ServerConfig, StaticCredentialConfig, StorageConfig,
        UiConfig,
    };
    use crate::error::StoreError;
    use crate::traits::FakeClock;
    use crate::types::{CredentialKind, ProtectedResourceMetadata, StoredCredential};

    #[derive(Default)]
    pub(crate) struct TestStore {
        inner: RwLock<BTreeMap<CredentialId, StoredCredential>>,
    }

    impl TestStore {
        pub(crate) fn new() -> Self {
            Self::default()
        }

        pub(crate) async fn seed(&self, id: &CredentialId, cred: StoredCredential) {
            self.inner.write().await.insert(id.clone(), cred);
        }
    }

    #[async_trait]
    impl CredentialStore for TestStore {
        async fn load(&self, id: &CredentialId) -> Result<Option<StoredCredential>, StoreError> {
            Ok(self.inner.read().await.get(id).cloned())
        }

        async fn save(&self, id: &CredentialId, cred: &StoredCredential) -> Result<(), StoreError> {
            self.inner.write().await.insert(id.clone(), cred.clone());
            Ok(())
        }

        async fn delete(&self, id: &CredentialId) -> Result<(), StoreError> {
            self.inner.write().await.remove(id);
            Ok(())
        }

        async fn list(&self) -> Result<Vec<CredentialId>, StoreError> {
            Ok(self.inner.read().await.keys().cloned().collect())
        }
    }

    pub(crate) struct MockOAuthClient {
        pub(crate) prm: std::sync::Mutex<Option<ProtectedResourceMetadata>>,
        pub(crate) auth_meta: std::sync::Mutex<Option<AuthServerMetadata>>,
        pub(crate) registered_client: std::sync::Mutex<Option<RegisteredClient>>,
        pub(crate) exchange_results: std::sync::Mutex<VecDeque<Result<TokenSet, OAuthError>>>,
        pub(crate) refresh_results: std::sync::Mutex<VecDeque<Result<TokenSet, OAuthError>>>,
        pub(crate) discover_prm_calls: AtomicUsize,
        pub(crate) discover_as_calls: AtomicUsize,
        pub(crate) register_calls: AtomicUsize,
        pub(crate) exchange_calls: AtomicUsize,
        pub(crate) refresh_calls: AtomicUsize,
        pub(crate) last_exchange_req: std::sync::Mutex<Option<TokenExchangeRequest>>,
        pub(crate) last_refresh_req: std::sync::Mutex<Option<TokenRefreshRequest>>,
        pub(crate) refresh_delay_ms: u64,
        pub(crate) refresh_started: Option<Arc<Notify>>,
        pub(crate) refresh_release: Option<Arc<Notify>>,
    }

    impl MockOAuthClient {
        pub(crate) fn new() -> Self {
            Self {
                prm: std::sync::Mutex::new(None),
                auth_meta: std::sync::Mutex::new(Some(sample_auth_meta())),
                registered_client: std::sync::Mutex::new(None),
                exchange_results: std::sync::Mutex::new(VecDeque::new()),
                refresh_results: std::sync::Mutex::new(VecDeque::new()),
                discover_prm_calls: AtomicUsize::new(0),
                discover_as_calls: AtomicUsize::new(0),
                register_calls: AtomicUsize::new(0),
                exchange_calls: AtomicUsize::new(0),
                refresh_calls: AtomicUsize::new(0),
                last_exchange_req: std::sync::Mutex::new(None),
                last_refresh_req: std::sync::Mutex::new(None),
                refresh_delay_ms: 0,
                refresh_started: None,
                refresh_release: None,
            }
        }

        pub(crate) fn push_exchange(&self, res: Result<TokenSet, OAuthError>) {
            self.exchange_results.lock().unwrap().push_back(res);
        }

        pub(crate) fn push_refresh(&self, res: Result<TokenSet, OAuthError>) {
            self.refresh_results.lock().unwrap().push_back(res);
        }
    }

    #[async_trait]
    impl OAuthProviderClient for MockOAuthClient {
        async fn discover_protected_resource(
            &self,
            _resource_url: &Url,
        ) -> Result<ProtectedResourceMetadata, OAuthError> {
            self.discover_prm_calls.fetch_add(1, Ordering::SeqCst);
            self.prm
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| OAuthError::Discovery("mock prm not configured".to_owned()))
        }

        async fn discover_auth_server(
            &self,
            _server_url: &Url,
        ) -> Result<AuthServerMetadata, OAuthError> {
            self.discover_as_calls.fetch_add(1, Ordering::SeqCst);
            self.auth_meta
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| OAuthError::Discovery("mock auth_meta not configured".to_owned()))
        }

        async fn register_client(
            &self,
            req: &ClientRegistrationRequest,
        ) -> Result<RegisteredClient, OAuthError> {
            self.register_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(client) = self.registered_client.lock().unwrap().clone() {
                return Ok(client);
            }
            Ok(RegisteredClient {
                client_id: format!("dcr-client-{}", self.register_calls.load(Ordering::SeqCst)),
                client_secret: Some(SecretString::new("dcr-secret")),
                redirect_uri: req.redirect_uri.to_string(),
                registered_at: DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
            })
        }

        async fn exchange_code(&self, req: &TokenExchangeRequest) -> Result<TokenSet, OAuthError> {
            self.exchange_calls.fetch_add(1, Ordering::SeqCst);
            *self.last_exchange_req.lock().unwrap() = Some(req.clone());
            self.exchange_results
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| {
                    Err(OAuthError::TokenExchange(
                        "no mock exchange response".to_owned(),
                    ))
                })
        }

        async fn refresh_token(&self, req: &TokenRefreshRequest) -> Result<TokenSet, OAuthError> {
            self.refresh_calls.fetch_add(1, Ordering::SeqCst);
            *self.last_refresh_req.lock().unwrap() = Some(req.clone());
            if let Some(started) = &self.refresh_started {
                started.notify_waiters();
            }
            if let Some(release) = &self.refresh_release {
                release.notified().await;
            }
            if self.refresh_delay_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(self.refresh_delay_ms)).await;
            }
            self.refresh_results
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| {
                    Err(OAuthError::TokenRefresh(
                        "no mock refresh response".to_owned(),
                    ))
                })
        }
    }

    pub(crate) fn sample_auth_meta() -> AuthServerMetadata {
        AuthServerMetadata {
            issuer: Some(Url::parse("https://auth.example.com").unwrap()),
            authorization_endpoint: Url::parse("https://auth.example.com/authorize").unwrap(),
            token_endpoint: Url::parse("https://auth.example.com/token").unwrap(),
            registration_endpoint: Some(Url::parse("https://auth.example.com/register").unwrap()),
            revocation_endpoint: None,
            scopes_supported: vec!["read".to_owned(), "write".to_owned()],
            code_challenge_methods_supported: vec!["S256".to_owned()],
            token_endpoint_auth_methods_supported: vec!["none".to_owned()],
        }
    }

    pub(crate) fn base_config(credentials: BTreeMap<CredentialId, CredentialConfig>) -> Config {
        Config {
            server: ServerConfig {
                token_listen: "127.0.0.1:8091".parse().unwrap(),
                ui_listen: "127.0.0.1:8092".parse().unwrap(),
                refresh_margin_secs: 300,
                pending_auth_ttl_secs: 600,
            },
            ui: UiConfig {
                public_base_url: Url::parse("https://broker.example.com").unwrap(),
                title: "Test Broker".to_owned(),
            },
            storage: StorageConfig::Memory,
            credentials,
        }
    }

    fn oauth_static_cred(redirect_uri: &str) -> CredentialConfig {
        let mut extra = BTreeMap::new();
        extra.insert("access_type".to_owned(), "offline".to_owned());
        extra.insert("prompt".to_owned(), "consent".to_owned());

        CredentialConfig::OAuthStatic(OAuthStaticConfig {
            auth_server: None,
            resource: Some(Url::parse("https://api.example.com/v1").unwrap()),
            authorization_endpoint: Some(Url::parse("https://auth.example.com/authorize").unwrap()),
            token_endpoint: Some(Url::parse("https://auth.example.com/token").unwrap()),
            client_id: "static-client-id".to_owned(),
            client_secret: Some(SecretString::new("static-client-secret")),
            scopes: vec!["openid".to_owned(), "email".to_owned()],
            redirect_uri: Url::parse(redirect_uri).unwrap(),
            pkce: true,
            extra_auth_params: extra,
        })
    }

    fn oauth_dcr_cred() -> CredentialConfig {
        CredentialConfig::OAuthDcr(OAuthDcrConfig {
            resource: Url::parse("https://resource.example.com/api").unwrap(),
            auth_server: None,
            scopes: vec!["read".to_owned()],
            redirect_uri: Url::parse("https://broker.example.com/auth/callback").unwrap(),
            pkce: true,
            extra_auth_params: BTreeMap::new(),
            client_name: "oauth-broker".to_owned(),
        })
    }

    #[tokio::test]
    async fn static_credential_returns_formatted_header() {
        let mut creds = BTreeMap::new();
        let bearer_id = CredentialId::new("static-bearer").unwrap();
        creds.insert(
            bearer_id.clone(),
            CredentialConfig::Static(StaticCredentialConfig {
                token: SecretString::new("tok_static_123"),
                scheme: "bearer".to_owned(),
            }),
        );
        let custom_id = CredentialId::new("static-custom").unwrap();
        creds.insert(
            custom_id.clone(),
            CredentialConfig::Static(StaticCredentialConfig {
                token: SecretString::new("tok_custom_456"),
                scheme: "Token".to_owned(),
            }),
        );

        let manager = TokenManager::new(
            Arc::new(base_config(creds)),
            Arc::new(TestStore::new()),
            Arc::new(MockOAuthClient::new()),
            Arc::new(FakeClock::from_timestamp_secs(1_700_000_000)),
        );

        let h1 = manager.get_authorization_header(&bearer_id).await.unwrap();
        assert_eq!(h1.expose_secret(), "Bearer tok_static_123");

        let h2 = manager.get_authorization_header(&custom_id).await.unwrap();
        assert_eq!(h2.expose_secret(), "Token tok_custom_456");

        let unknown = CredentialId::new("missing").unwrap();
        assert!(matches!(
            manager.get_authorization_header(&unknown).await,
            Err(BrokerError::UnknownCredential(_))
        ));
    }

    #[tokio::test]
    async fn singleflight_refresh_executes_once_under_10_concurrent_callers() {
        let id = CredentialId::new("google").unwrap();
        let mut creds = BTreeMap::new();
        creds.insert(
            id.clone(),
            oauth_static_cred("https://broker.example.com/auth/callback"),
        );

        let clock = FakeClock::from_timestamp_secs(1_700_000_000);
        let store = Arc::new(TestStore::new());
        store
            .seed(
                &id,
                StoredCredential {
                    token: Some(TokenSet {
                        access_token: SecretString::new("old-access"),
                        refresh_token: Some(SecretString::new("old-refresh")),
                        token_type: "bearer".to_owned(),
                        // Within the 300s refresh margin!
                        expires_at: Some(clock.now() + Duration::seconds(100)),
                        scopes: vec!["openid".to_owned()],
                    }),
                    registered_client: None,
                    auth_server_metadata: Some(sample_auth_meta()),
                },
            )
            .await;

        let mut oauth = MockOAuthClient::new();
        oauth.refresh_delay_ms = 40;
        oauth.push_refresh(Ok(TokenSet {
            access_token: SecretString::new("fresh-access"),
            // Provider omits refresh_token -> must preserve old-refresh!
            refresh_token: None,
            token_type: "bearer".to_owned(),
            expires_at: Some(clock.now() + Duration::seconds(3600)),
            scopes: Vec::new(),
        }));
        let oauth = Arc::new(oauth);

        let manager = Arc::new(TokenManager::new(
            Arc::new(base_config(creds)),
            store.clone(),
            oauth.clone(),
            Arc::new(clock),
        ));

        let mut handles = Vec::new();
        for _ in 0..10 {
            let mgr = Arc::clone(&manager);
            let cred_id = id.clone();
            handles.push(tokio::spawn(async move {
                mgr.get_authorization_header(&cred_id).await.unwrap()
            }));
        }

        for handle in handles {
            let header = handle.await.unwrap();
            assert_eq!(header.expose_secret(), "Bearer fresh-access");
        }

        assert_eq!(
            oauth.refresh_calls.load(Ordering::SeqCst),
            1,
            "refresh_token must be called exactly once for 10 concurrent callers"
        );
        // Routine refresh requests must omit `scope` (RFC 6749 §6 / OAuth 2.1 §4.3).
        assert!(
            oauth
                .last_refresh_req
                .lock()
                .unwrap()
                .as_ref()
                .expect("refresh request recorded")
                .scopes
                .is_empty(),
            "routine refresh must omit scope so granted subset is preserved"
        );

        // Verify old refresh token and scopes were preserved in storage.
        let saved = store.load(&id).await.unwrap().unwrap();
        let tok = saved.token.unwrap();
        assert_eq!(tok.access_token.expose_secret(), "fresh-access");
        assert_eq!(tok.refresh_token.unwrap().expose_secret(), "old-refresh");
        assert_eq!(tok.scopes, vec!["openid".to_owned()]);
    }

    #[tokio::test]
    async fn refresh_margin_triggers_only_after_crossing_threshold() {
        let id = CredentialId::new("slack").unwrap();
        let mut creds = BTreeMap::new();
        creds.insert(
            id.clone(),
            oauth_static_cred("https://broker.example.com/auth/callback"),
        );

        let clock = FakeClock::from_timestamp_secs(1_700_000_000);
        let store = Arc::new(TestStore::new());
        store
            .seed(
                &id,
                StoredCredential {
                    token: Some(TokenSet {
                        access_token: SecretString::new("tok-v1"),
                        refresh_token: Some(SecretString::new("ref-v1")),
                        token_type: "Bearer".to_owned(),
                        // Expires in 600s; refresh_margin is 300s.
                        expires_at: Some(clock.now() + Duration::seconds(600)),
                        scopes: vec!["read".to_owned()],
                    }),
                    registered_client: None,
                    auth_server_metadata: Some(sample_auth_meta()),
                },
            )
            .await;

        let oauth = Arc::new(MockOAuthClient::new());
        oauth.push_refresh(Ok(TokenSet {
            access_token: SecretString::new("tok-v2"),
            refresh_token: Some(SecretString::new("ref-v2-rotated")),
            token_type: "Bearer".to_owned(),
            expires_at: Some(clock.now() + Duration::seconds(4200)),
            scopes: vec!["read".to_owned()],
        }));

        let manager = TokenManager::new(
            Arc::new(base_config(creds)),
            store.clone(),
            oauth.clone(),
            Arc::new(clock.clone()),
        );

        // At t=0 (600s left > 300s margin): no refresh.
        assert_eq!(
            manager
                .get_authorization_header(&id)
                .await
                .unwrap()
                .expose_secret(),
            "Bearer tok-v1"
        );
        assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 0);

        // Advance +299s (301s left > 300s margin): still no refresh.
        clock.advance(Duration::seconds(299));
        assert_eq!(
            manager
                .get_authorization_header(&id)
                .await
                .unwrap()
                .expose_secret(),
            "Bearer tok-v1"
        );
        assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            manager.status(&id).await.unwrap().health,
            CredentialHealth::Active
        );

        // Advance +1s (300s left == 300s margin): now expiring -> triggers refresh!
        clock.advance(Duration::seconds(1));
        assert_eq!(
            manager.status(&id).await.unwrap().health,
            CredentialHealth::Expiring
        );
        assert_eq!(
            manager
                .get_authorization_header(&id)
                .await
                .unwrap()
                .expose_secret(),
            "Bearer tok-v2"
        );
        assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 1);

        // Verify rotated refresh token was stored.
        let saved = store.load(&id).await.unwrap().unwrap().token.unwrap();
        assert_eq!(
            saved.refresh_token.unwrap().expose_secret(),
            "ref-v2-rotated"
        );
    }

    #[tokio::test]
    async fn invalid_grant_clears_token_records_error_and_requires_reauth() {
        let id = CredentialId::new("google").unwrap();
        let mut creds = BTreeMap::new();
        creds.insert(
            id.clone(),
            oauth_static_cred("https://broker.example.com/auth/callback"),
        );

        let clock = FakeClock::from_timestamp_secs(1_700_000_000);
        let store = Arc::new(TestStore::new());
        store
            .seed(
                &id,
                StoredCredential {
                    token: Some(TokenSet {
                        access_token: SecretString::new("expiring-tok"),
                        refresh_token: Some(SecretString::new("revoked-ref")),
                        token_type: "Bearer".to_owned(),
                        expires_at: Some(clock.now() + Duration::seconds(60)),
                        scopes: vec![],
                    }),
                    registered_client: None,
                    auth_server_metadata: Some(sample_auth_meta()),
                },
            )
            .await;

        let oauth = Arc::new(MockOAuthClient::new());
        oauth.push_refresh(Err(OAuthError::InvalidGrant(
            "Token has been expired or revoked".to_owned(),
        )));

        let manager = TokenManager::new(
            Arc::new(base_config(creds)),
            store.clone(),
            oauth.clone(),
            Arc::new(clock),
        );

        let err = manager.get_authorization_header(&id).await.unwrap_err();
        match err {
            BrokerError::NotAuthorized { credential, reason } => {
                assert_eq!(credential, id);
                assert!(reason.contains("invalid_grant"));
                assert!(reason.contains("re-authorization"));
            }
            other => panic!("expected BrokerError::NotAuthorized, got {other:?}"),
        }

        // Token was cleared so a second call does not re-hit upstream.
        let second_err = manager.get_authorization_header(&id).await.unwrap_err();
        assert!(matches!(second_err, BrokerError::NotAuthorized { .. }));
        assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 1);

        // Status reflects Error health and exposes the secret-free reason.
        let view = manager.status(&id).await.unwrap();
        assert_eq!(view.health, CredentialHealth::Error);
        assert!(!view.has_access_token);
        assert!(!view.has_refresh_token);
        assert!(view
            .last_error
            .as_deref()
            .unwrap()
            .contains("invalid_grant"));
    }

    #[tokio::test]
    async fn state_is_one_time_use_and_respects_ttl() {
        let id = CredentialId::new("google").unwrap();
        let mut creds = BTreeMap::new();
        creds.insert(
            id.clone(),
            oauth_static_cred("https://broker.example.com/auth/callback"),
        );

        let clock = FakeClock::from_timestamp_secs(1_700_000_000);
        let store = Arc::new(TestStore::new());
        let oauth = Arc::new(MockOAuthClient::new());
        oauth.push_exchange(Ok(TokenSet {
            access_token: SecretString::new("code-access-1"),
            refresh_token: Some(SecretString::new("code-refresh-1")),
            token_type: "Bearer".to_owned(),
            expires_at: Some(clock.now() + Duration::seconds(3600)),
            scopes: vec!["openid".to_owned()],
        }));

        let manager = TokenManager::new(
            Arc::new(base_config(creds)),
            store.clone(),
            oauth.clone(),
            Arc::new(clock.clone()),
        );

        // Flow 1: valid exchange, then replay must fail.
        let auth_url = manager.start_auth(&id).await.unwrap();
        let state1 = auth_url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned())
            .expect("state query param");
        assert!(auth_url
            .query_pairs()
            .any(|(k, v)| k == "access_type" && v == "offline"));
        assert!(auth_url
            .query_pairs()
            .any(|(k, v)| k == "prompt" && v == "consent"));

        let returned_id = manager
            .handle_callback(&state1, "auth-code-1")
            .await
            .unwrap();
        assert_eq!(returned_id, id);

        let replay = manager.handle_callback(&state1, "auth-code-1").await;
        assert!(
            matches!(replay, Err(BrokerError::InvalidAuthState(_))),
            "replaying consumed state must fail"
        );
        assert_eq!(oauth.exchange_calls.load(Ordering::SeqCst), 1);

        // Flow 2: advance clock past pending_auth_ttl_secs (600s) -> must reject.
        let auth_url2 = manager.start_auth(&id).await.unwrap();
        let state2 = auth_url2
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned())
            .expect("state query param");

        clock.advance(Duration::seconds(600));
        let expired = manager.handle_callback(&state2, "auth-code-2").await;
        assert!(
            matches!(expired, Err(BrokerError::InvalidAuthState(ref m)) if m.contains("expired")),
            "expired state must fail with InvalidAuthState, got {expired:?}"
        );
        assert_eq!(oauth.exchange_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn handle_callback_url_validates_credential_match_and_exchanges_code() {
        let cred_a = CredentialId::new("desktop-google").unwrap();
        let cred_b = CredentialId::new("other-oauth").unwrap();
        let mut creds = BTreeMap::new();
        creds.insert(
            cred_a.clone(),
            oauth_static_cred("http://localhost:8085/callback"),
        );
        creds.insert(
            cred_b.clone(),
            oauth_static_cred("https://broker.example.com/auth/callback"),
        );

        let clock = FakeClock::from_timestamp_secs(1_700_000_000);
        let store = Arc::new(TestStore::new());
        let oauth = Arc::new(MockOAuthClient::new());
        oauth.push_exchange(Ok(TokenSet {
            access_token: SecretString::new("desktop-tok"),
            refresh_token: Some(SecretString::new("desktop-ref")),
            token_type: "Bearer".to_owned(),
            expires_at: Some(clock.now() + Duration::seconds(3600)),
            scopes: vec!["openid".to_owned()],
        }));

        let manager = TokenManager::new(
            Arc::new(base_config(creds)),
            store.clone(),
            oauth.clone(),
            Arc::new(clock),
        );

        assert!(manager.is_loopback_redirect(&cred_a));
        assert!(!manager.is_loopback_redirect(&cred_b));

        let auth_url = manager.start_auth(&cred_a).await.unwrap();
        let state = auth_url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned())
            .unwrap();

        let pasted_url = format!("http://localhost:8085/callback?code=my-code&state={state}");

        // Pasting cred_a's redirect URL into cred_b MUST fail AND preserve cred_a's state.
        let mismatch = manager.handle_callback_url(&cred_b, &pasted_url).await;
        assert!(
            matches!(mismatch, Err(BrokerError::InvalidAuthState(ref m)) if m.contains("does not belong")),
            "expected credential mismatch error, got {mismatch:?}"
        );

        // Provider error in pasted URL is surfaced clearly.
        let err_url =
            "http://localhost:8085/callback?error=access_denied&error_description=User+cancelled";
        let provider_err = manager.handle_callback_url(&cred_a, err_url).await;
        assert!(matches!(
            provider_err,
            Err(BrokerError::OAuth(OAuthError::TokenExchange(ref m))) if m.contains("access_denied")
        ));

        // Now pasting into cred_a succeeds!
        let authed = manager
            .handle_callback_url(&cred_a, &pasted_url)
            .await
            .unwrap();
        assert_eq!(authed, cred_a);

        let header = manager.get_authorization_header(&cred_a).await.unwrap();
        assert_eq!(header.expose_secret(), "Bearer desktop-tok");
    }

    #[tokio::test]
    async fn oauth_dcr_discovers_registers_only_saves_on_approval_and_reuses_client() {
        let id = CredentialId::new("notion").unwrap();
        let mut creds = BTreeMap::new();
        creds.insert(id.clone(), oauth_dcr_cred());

        let clock = FakeClock::from_timestamp_secs(1_700_000_000);
        let store = Arc::new(TestStore::new());
        let oauth = Arc::new(MockOAuthClient::new());
        *oauth.prm.lock().unwrap() = Some(ProtectedResourceMetadata {
            resource: Url::parse("https://resource.example.com/api").unwrap(),
            authorization_servers: vec![Url::parse("https://auth.example.com").unwrap()],
            scopes_supported: vec!["read".to_owned()],
            bearer_methods_supported: vec!["header".to_owned()],
        });
        oauth.push_exchange(Ok(TokenSet {
            access_token: SecretString::new("dcr-access-1"),
            refresh_token: Some(SecretString::new("dcr-refresh-1")),
            token_type: "Bearer".to_owned(),
            expires_at: Some(clock.now() + Duration::seconds(3600)),
            scopes: vec!["read".to_owned()],
        }));

        let manager = TokenManager::new(
            Arc::new(base_config(creds)),
            store.clone(),
            oauth.clone(),
            Arc::new(clock),
        );

        // Start auth -> triggers PRM discovery, AS discovery, and DCR,
        // but does NOT persist RegisteredClient until callback approval!
        let url1 = manager.start_auth(&id).await.unwrap();
        assert_eq!(oauth.discover_prm_calls.load(Ordering::SeqCst), 1);
        assert_eq!(oauth.discover_as_calls.load(Ordering::SeqCst), 1);
        assert_eq!(oauth.register_calls.load(Ordering::SeqCst), 1);
        assert!(store.load(&id).await.unwrap().is_none());

        let state1 = url1
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        manager.handle_callback(&state1, "code-1").await.unwrap();

        let saved = store.load(&id).await.unwrap().unwrap();
        assert!(saved.registered_client.is_some());
        assert!(saved.auth_server_metadata.is_some());

        // Revoke clears token while preserving registered_client!
        manager.revoke(&id).await.unwrap();
        let after_revoke = store.load(&id).await.unwrap().unwrap();
        assert!(after_revoke.token.is_none());
        assert!(after_revoke.registered_client.is_some());

        // Starting auth again reuses the saved RegisteredClient without calling register_client again!
        let _url2 = manager.start_auth(&id).await.unwrap();
        assert_eq!(oauth.register_calls.load(Ordering::SeqCst), 1);

        let view = manager.status(&id).await.unwrap();
        assert_eq!(view.kind, CredentialKind::OAuthDcr);
        assert_eq!(view.health, CredentialHealth::NeedsAuth);
        assert!(view.has_registered_client);
        assert!(!view.has_access_token);
    }

    #[tokio::test]
    async fn oauth_dcr_reregisters_when_redirect_uri_changes_and_only_persists_on_approval() {
        let id = CredentialId::new("notion").unwrap();
        let mut creds = BTreeMap::new();
        creds.insert(id.clone(), oauth_dcr_cred());

        let clock = FakeClock::from_timestamp_secs(1_700_000_000);
        let store = Arc::new(TestStore::new());
        // Seed an old client registered against a different redirect_uri.
        store
            .seed(
                &id,
                StoredCredential {
                    token: None,
                    registered_client: Some(RegisteredClient {
                        client_id: "stale-dcr-client".to_owned(),
                        client_secret: None,
                        redirect_uri: "https://old-host.example.com/auth/callback".to_owned(),
                        registered_at: clock.now(),
                    }),
                    auth_server_metadata: None,
                },
            )
            .await;

        let oauth = Arc::new(MockOAuthClient::new());
        *oauth.prm.lock().unwrap() = Some(ProtectedResourceMetadata {
            resource: Url::parse("https://resource.example.com/api").unwrap(),
            authorization_servers: vec![Url::parse("https://auth.example.com").unwrap()],
            scopes_supported: vec![],
            bearer_methods_supported: vec![],
        });
        oauth.push_exchange(Ok(TokenSet {
            access_token: SecretString::new("new-dcr-tok"),
            refresh_token: None,
            token_type: "Bearer".to_owned(),
            expires_at: Some(clock.now() + Duration::seconds(3600)),
            scopes: vec!["read".to_owned()],
        }));

        let manager = TokenManager::new(
            Arc::new(base_config(creds)),
            store.clone(),
            oauth.clone(),
            Arc::new(clock),
        );

        let url = manager.start_auth(&id).await.unwrap();
        assert_eq!(oauth.register_calls.load(Ordering::SeqCst), 1);
        // Before approval, store still holds the previous client unchanged.
        assert_eq!(
            store
                .load(&id)
                .await
                .unwrap()
                .unwrap()
                .registered_client
                .unwrap()
                .client_id,
            "stale-dcr-client"
        );

        let state = url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        manager.handle_callback(&state, "new-code").await.unwrap();

        let saved = store.load(&id).await.unwrap().unwrap();
        let client = saved.registered_client.unwrap();
        assert_eq!(client.client_id, "dcr-client-1");
        assert_eq!(
            client.redirect_uri,
            "https://broker.example.com/auth/callback"
        );
    }

    #[tokio::test]
    async fn paste_token_and_static_unsupported_operations() {
        let static_id = CredentialId::new("static-cred").unwrap();
        let oauth_id = CredentialId::new("oauth-cred").unwrap();
        let mut creds = BTreeMap::new();
        creds.insert(
            static_id.clone(),
            CredentialConfig::Static(StaticCredentialConfig {
                token: SecretString::new("static-secret"),
                scheme: "Bearer".to_owned(),
            }),
        );
        creds.insert(
            oauth_id.clone(),
            oauth_static_cred("https://broker.example.com/auth/callback"),
        );

        let clock = FakeClock::from_timestamp_secs(1_700_000_000);
        let manager = TokenManager::new(
            Arc::new(base_config(creds)),
            Arc::new(TestStore::new()),
            Arc::new(MockOAuthClient::new()),
            Arc::new(clock.clone()),
        );

        assert!(matches!(
            manager.start_auth(&static_id).await,
            Err(BrokerError::UnsupportedOperation { .. })
        ));
        assert!(matches!(
            manager.revoke(&static_id).await,
            Err(BrokerError::UnsupportedOperation { .. })
        ));

        manager
            .paste_token(
                &oauth_id,
                TokenSet {
                    access_token: SecretString::new("pasted-tok"),
                    refresh_token: None,
                    token_type: String::new(),
                    expires_at: Some(clock.now() + Duration::seconds(100)),
                    scopes: vec![],
                },
            )
            .await
            .unwrap();

        // Expiring without refresh token still serves the valid token until actually expired.
        let hdr = manager.get_authorization_header(&oauth_id).await.unwrap();
        assert_eq!(hdr.expose_secret(), "Bearer pasted-tok");

        clock.advance(Duration::seconds(100));
        assert!(matches!(
            manager.get_authorization_header(&oauth_id).await,
            Err(BrokerError::RefreshUnavailable { .. })
        ));
    }
}
