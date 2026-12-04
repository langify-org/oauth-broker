pub mod dcr;
pub mod discovery;
pub mod pkce;

#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use oauth2::basic::{
    BasicClient, BasicErrorResponseType, BasicRequestTokenError, BasicTokenResponse, BasicTokenType,
};
use oauth2::{
    AsyncHttpClient, AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken,
    HttpClientError, HttpRequest, HttpResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl,
    RefreshToken, RequestTokenError, Scope, TokenResponse as _, TokenUrl,
};
use tracing::debug;
use url::Url;

use crate::error::OAuthError;
use crate::traits::{
    ClientRegistrationRequest, OAuthProviderClient, TokenExchangeRequest, TokenRefreshRequest,
};
use crate::types::{
    AuthServerMetadata, ProtectedResourceMetadata, RegisteredClient, SecretString, TokenSet,
};

pub use pkce::{generate_pkce_verifier, generate_state, pkce_s256_challenge};

use discovery::{truncate_utf8, validate_config_http_url};

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ERROR_BODY_LEN: usize = 512;

const RESERVED_AUTH_PARAMS: &[&str] = &[
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method",
];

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
    params: &AuthorizationUrlParams<'_>,
) -> Result<BuiltAuthorizationUrl, OAuthError> {
    validate_config_http_url("authorization_endpoint", params.authorization_endpoint)?;
    validate_config_http_url("redirect_uri", params.redirect_uri)?;
    if let Some(resource) = params.resource {
        validate_config_http_url("resource", resource)?;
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
        if key.trim().is_empty() {
            return Err(OAuthError::Configuration(
                "extra_auth_params must not contain an empty parameter name".to_owned(),
            ));
        }
        if RESERVED_AUTH_PARAMS.contains(&key.as_str()) {
            return Err(OAuthError::Configuration(format!(
                "extra_auth_params must not override reserved OAuth parameter '{key}'"
            )));
        }
    }

    let client = BasicClient::new(ClientId::new(client_id.to_owned()))
        .set_auth_uri(AuthUrl::from_url(params.authorization_endpoint.clone()))
        .set_redirect_uri(RedirectUrl::from_url(params.redirect_uri.clone()));

    let mut request = client.authorize_url(|| CsrfToken::new(params.state.to_owned()));

    let pkce_verifier = if params.pkce {
        let verifier = generate_pkce_verifier();
        let challenge = PkceCodeChallenge::from_code_verifier_sha256(&PkceCodeVerifier::new(
            verifier.expose_secret().to_owned(),
        ));
        request = request.set_pkce_challenge(challenge);
        Some(verifier)
    } else {
        None
    };

    for scope in params
        .scopes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        request = request.add_scope(Scope::new(scope.to_owned()));
    }

    if let Some(resource) = params.resource {
        request = request.add_extra_param("resource", resource.as_str());
    }

    for (key, value) in params.extra_auth_params {
        if key == "resource" && params.resource.is_some() {
            continue;
        }
        request = request.add_extra_param(key.as_str(), value.as_str());
    }

    let (url, _csrf) = request.url();
    Ok(BuiltAuthorizationUrl { url, pkce_verifier })
}

/// Production HTTP implementation of `OAuthProviderClient` backed by `reqwest` (rustls)
/// and `oauth2`.
#[derive(Clone, Debug)]
pub struct ReqwestOAuthClient {
    http: reqwest::Client,
}

impl ReqwestOAuthClient {
    /// Builds a rustls-only `reqwest::Client` with conservative timeouts and
    /// redirects disabled to prevent credential leaks across redirect targets.
    pub fn new() -> Result<Self, OAuthError> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(HTTP_CONNECT_TIMEOUT)
            .timeout(HTTP_REQUEST_TIMEOUT)
            .user_agent(concat!("oauth-broker/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|err| OAuthError::from_reqwest("initializing OAuth HTTP client", err))?;

        Ok(Self { http })
    }

    /// Creates a client wrapping a pre-configured `reqwest::Client`.
    pub fn with_http_client(http: reqwest::Client) -> Self {
        Self { http }
    }
}

#[derive(Clone, Copy, Debug)]
enum TokenOp {
    Exchange,
    Refresh,
}

impl TokenOp {
    fn context(self) -> &'static str {
        match self {
            Self::Exchange => "authorization code exchange",
            Self::Refresh => "token refresh",
        }
    }
}

struct StatusTrackingClient {
    inner: reqwest::Client,
    last_status: AtomicU16,
}

impl StatusTrackingClient {
    fn new(inner: &reqwest::Client) -> Self {
        Self {
            inner: inner.clone(),
            last_status: AtomicU16::new(0),
        }
    }

    fn status(&self) -> u16 {
        self.last_status.load(Ordering::Relaxed)
    }
}

impl<'c> AsyncHttpClient<'c> for StatusTrackingClient {
    type Error = HttpClientError<reqwest::Error>;
    type Future =
        Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + Sync + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            let response = self.inner.call(request).await?;
            self.last_status
                .store(response.status().as_u16(), Ordering::Relaxed);
            Ok(response)
        })
    }
}

#[async_trait]
impl OAuthProviderClient for ReqwestOAuthClient {
    async fn discover_protected_resource(
        &self,
        resource_url: &Url,
    ) -> Result<ProtectedResourceMetadata, OAuthError> {
        discovery::discover_protected_resource(&self.http, resource_url).await
    }

    async fn discover_auth_server(
        &self,
        server_url: &Url,
    ) -> Result<AuthServerMetadata, OAuthError> {
        discovery::discover_auth_server(&self.http, server_url).await
    }

    async fn register_client(
        &self,
        req: &ClientRegistrationRequest,
    ) -> Result<RegisteredClient, OAuthError> {
        dcr::register_client(&self.http, req).await
    }

    async fn exchange_code(&self, req: &TokenExchangeRequest) -> Result<TokenSet, OAuthError> {
        validate_config_http_url("token_endpoint", &req.token_endpoint)?;
        validate_config_http_url("redirect_uri", &req.redirect_uri)?;
        if let Some(ref resource) = req.resource {
            validate_config_http_url("resource", resource)?;
        }

        let client_id = req.client_id.trim();
        if client_id.is_empty() {
            return Err(OAuthError::Configuration(
                "client_id must not be empty".to_owned(),
            ));
        }
        if req.code.is_empty() {
            return Err(OAuthError::Configuration(
                "authorization code must not be empty".to_owned(),
            ));
        }

        let client_secret = req.client_secret.as_ref().filter(|s| !s.is_empty());
        let mut client = BasicClient::new(ClientId::new(client_id.to_owned()))
            .set_token_uri(TokenUrl::from_url(req.token_endpoint.clone()));
        if let Some(secret) = client_secret {
            client = client.set_client_secret(ClientSecret::new(secret.expose_secret().to_owned()));
        }

        let redirect_uri = RedirectUrl::from_url(req.redirect_uri.clone());
        let mut request = client
            .exchange_code(AuthorizationCode::new(req.code.expose_secret().to_owned()))
            .set_redirect_uri(Cow::Borrowed(&redirect_uri));

        if let Some(verifier) = req.pkce_verifier.as_ref().filter(|v| !v.is_empty()) {
            request = request
                .set_pkce_verifier(PkceCodeVerifier::new(verifier.expose_secret().to_owned()));
        }

        if let Some(ref resource) = req.resource {
            request = request.add_extra_param("resource", resource.as_str());
        }

        debug!(
            token_endpoint = %req.token_endpoint,
            client_id,
            confidential = client_secret.is_some(),
            has_pkce_verifier = req.pkce_verifier.as_ref().is_some_and(|v| !v.is_empty()),
            has_resource = req.resource.is_some(),
            "exchanging authorization code for tokens"
        );

        let tracked = StatusTrackingClient::new(&self.http);
        let resp = request
            .request_async(&tracked)
            .await
            .map_err(|err| map_token_error(TokenOp::Exchange, tracked.status(), err))?;

        let token_set = token_response_to_token_set(&resp, Utc::now())?;
        debug!(
            token_endpoint = %req.token_endpoint,
            client_id,
            token_type = %token_set.token_type,
            has_refresh_token = token_set.refresh_token.is_some(),
            expires_at = ?token_set.expires_at,
            "authorization code exchange succeeded"
        );

        Ok(token_set)
    }

    async fn refresh_token(&self, req: &TokenRefreshRequest) -> Result<TokenSet, OAuthError> {
        validate_config_http_url("token_endpoint", &req.token_endpoint)?;
        if let Some(ref resource) = req.resource {
            validate_config_http_url("resource", resource)?;
        }

        let client_id = req.client_id.trim();
        if client_id.is_empty() {
            return Err(OAuthError::Configuration(
                "client_id must not be empty".to_owned(),
            ));
        }
        if req.refresh_token.is_empty() {
            return Err(OAuthError::Configuration(
                "refresh_token must not be empty".to_owned(),
            ));
        }

        let client_secret = req.client_secret.as_ref().filter(|s| !s.is_empty());
        let mut client = BasicClient::new(ClientId::new(client_id.to_owned()))
            .set_token_uri(TokenUrl::from_url(req.token_endpoint.clone()));
        if let Some(secret) = client_secret {
            client = client.set_client_secret(ClientSecret::new(secret.expose_secret().to_owned()));
        }

        let refresh_token = RefreshToken::new(req.refresh_token.expose_secret().to_owned());
        let mut request = client.exchange_refresh_token(&refresh_token);

        for scope in req
            .scopes
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            request = request.add_scope(Scope::new(scope.to_owned()));
        }

        if let Some(ref resource) = req.resource {
            request = request.add_extra_param("resource", resource.as_str());
        }

        debug!(
            token_endpoint = %req.token_endpoint,
            client_id,
            confidential = client_secret.is_some(),
            scope_count = req.scopes.len(),
            has_resource = req.resource.is_some(),
            "refreshing OAuth access token"
        );

        let tracked = StatusTrackingClient::new(&self.http);
        let resp = request
            .request_async(&tracked)
            .await
            .map_err(|err| map_token_error(TokenOp::Refresh, tracked.status(), err))?;

        let token_set = token_response_to_token_set(&resp, Utc::now())?;
        debug!(
            token_endpoint = %req.token_endpoint,
            client_id,
            token_type = %token_set.token_type,
            rotated_refresh_token = token_set.refresh_token.is_some(),
            expires_at = ?token_set.expires_at,
            "token refresh succeeded"
        );

        Ok(token_set)
    }
}

fn token_response_to_token_set(
    resp: &BasicTokenResponse,
    now: DateTime<Utc>,
) -> Result<TokenSet, OAuthError> {
    let raw_access = resp.access_token().secret();
    if raw_access.is_empty() {
        return Err(OAuthError::InvalidResponse(
            "token endpoint returned an empty access_token".to_owned(),
        ));
    }

    let token_type = match resp.token_type() {
        BasicTokenType::Bearer => "Bearer".to_owned(),
        BasicTokenType::Mac => "MAC".to_owned(),
        BasicTokenType::Extension(ext) => {
            let trimmed = ext.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("bearer") {
                "Bearer".to_owned()
            } else {
                trimmed.to_owned()
            }
        }
    };

    let expires_at = resp
        .expires_in()
        .and_then(|dur| chrono::Duration::from_std(dur).ok())
        .map(|dur| now + dur);

    let refresh_token = resp
        .refresh_token()
        .map(|rt| SecretString::new(rt.secret().clone()))
        .filter(|rt| !rt.is_empty());

    let scopes = resp
        .scopes()
        .map(|list| {
            list.iter()
                .map(|s| s.as_str().trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    Ok(TokenSet {
        access_token: SecretString::new(raw_access.clone()),
        refresh_token,
        token_type,
        expires_at,
        scopes,
    })
}

fn map_token_error(
    op: TokenOp,
    status: u16,
    err: BasicRequestTokenError<HttpClientError<reqwest::Error>>,
) -> OAuthError {
    match err {
        RequestTokenError::ServerResponse(server_err) => {
            if matches!(server_err.error(), BasicErrorResponseType::InvalidGrant)
                || server_err
                    .error()
                    .as_ref()
                    .eq_ignore_ascii_case("invalid_grant")
            {
                OAuthError::InvalidGrant(server_err.to_string())
            } else {
                match op {
                    TokenOp::Exchange => OAuthError::TokenExchange(server_err.to_string()),
                    TokenOp::Refresh => OAuthError::TokenRefresh(server_err.to_string()),
                }
            }
        }
        RequestTokenError::Request(http_err) => match http_err {
            HttpClientError::Reqwest(req_err) => OAuthError::from_reqwest(op.context(), *req_err),
            other => OAuthError::Transport {
                context: op.context().to_owned(),
                message: other.to_string(),
            },
        },
        RequestTokenError::Parse(parse_err, raw_body) => {
            if status != 0 && status != 200 {
                if let Some(detail) = extract_invalid_grant_fallback(&raw_body) {
                    return OAuthError::InvalidGrant(detail);
                }
                return OAuthError::HttpStatus {
                    context: op.context().to_owned(),
                    status,
                    body: sanitize_error_body(&raw_body),
                };
            }
            // Never include raw 200 OK body bytes because they may contain tokens.
            OAuthError::InvalidResponse(format!(
                "failed to parse {} response: {parse_err}",
                op.context()
            ))
        }
        RequestTokenError::Other(msg) => {
            if status != 0 && status != 200 {
                OAuthError::HttpStatus {
                    context: op.context().to_owned(),
                    status,
                    body: msg,
                }
            } else {
                match op {
                    TokenOp::Exchange => OAuthError::TokenExchange(msg),
                    TokenOp::Refresh => OAuthError::TokenRefresh(msg),
                }
            }
        }
    }
}

fn extract_invalid_grant_fallback(body: &[u8]) -> Option<String> {
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    let error = val.get("error")?.as_str()?;
    if !error.eq_ignore_ascii_case("invalid_grant") {
        return None;
    }
    let desc = val
        .get("error_description")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    Some(match desc {
        Some(desc) => format!("invalid_grant: {desc}"),
        None => "invalid_grant".to_owned(),
    })
}

fn sanitize_error_body(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let lower = text.to_ascii_lowercase();
    if lower.contains("access_token")
        || lower.contains("refresh_token")
        || lower.contains("client_secret")
    {
        return "[redacted response body]".to_owned();
    }
    truncate_utf8(body, MAX_ERROR_BODY_LEN)
}
