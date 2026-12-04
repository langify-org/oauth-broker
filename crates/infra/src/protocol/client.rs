use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use oauth2::basic::{
    BasicClient, BasicErrorResponseType, BasicRequestTokenError, BasicTokenResponse, BasicTokenType,
};
use oauth2::{
    AsyncHttpClient, AuthorizationCode, ClientId, ClientSecret, EndpointNotSet, EndpointSet,
    HttpClientError, HttpRequest, HttpResponse, PkceCodeVerifier, RedirectUrl, RefreshToken,
    RequestTokenError, Scope, TokenResponse as _, TokenUrl,
};
use tracing::debug;
use url::Url;

use oauth_broker_kernel::{
    validate_auth_scheme, validate_http_url, AuthServerMetadata, ClientRegistrationRequest,
    OAuthClient, OAuthError, ProtectedResourceMetadata, RegisteredClient, SecretString,
    TokenExchangeRequest, TokenRefreshRequest, TokenSet,
};

use super::dcr;
use super::discovery::{self, sanitize_error_body};

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Production HTTP implementation of `OAuthClient` backed by `reqwest` (rustls)
/// and `oauth2`.
///
/// TCB boundary (#3 of 3): sole site in `protocol` permitted to call
/// `SecretString::expose_secret()` to construct outbound OAuth 2.1 token
/// exchange and refresh requests.
#[derive(Clone, Debug)]
pub struct ReqwestOAuthClient {
    http: reqwest::Client,
}

impl ReqwestOAuthClient {
    /// Builds a rustls-only `reqwest::Client` with conservative timeouts and
    /// redirects disabled to prevent credential leaks across redirect targets.
    pub fn new() -> Result<Self, OAuthError> {
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(HTTP_CONNECT_TIMEOUT)
            .timeout(HTTP_REQUEST_TIMEOUT)
            .user_agent(concat!("oauth-broker/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|err| {
                OAuthError::transport("initializing OAuth HTTP client", err.to_string())
            })?;

        Ok(Self { http })
    }

    /// Creates a client wrapping a pre-configured `reqwest::Client`.
    pub fn with_http_client(http: reqwest::Client) -> Self {
        Self { http }
    }
}

type TokenClient =
    BasicClient<EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointSet>;

fn build_token_client<'a>(
    token_endpoint: &Url,
    resource: Option<&Url>,
    raw_client_id: &'a str,
    client_secret: Option<&SecretString>,
) -> Result<(TokenClient, &'a str, bool), OAuthError> {
    validate_http_url("token_endpoint", token_endpoint)?;
    if let Some(resource) = resource {
        validate_http_url("resource", resource)?;
    }

    let client_id = raw_client_id.trim();
    if client_id.is_empty() {
        return Err(OAuthError::Configuration(
            "client_id must not be empty".to_owned(),
        ));
    }

    let active_secret = client_secret.filter(|s| !s.is_empty());
    let mut client = BasicClient::new(ClientId::new(client_id.to_owned()))
        .set_token_uri(TokenUrl::from_url(token_endpoint.clone()));
    if let Some(secret) = active_secret {
        client = client.set_client_secret(ClientSecret::new(secret.expose_secret().to_owned()));
    }

    Ok((client, client_id, active_secret.is_some()))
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
impl OAuthClient for ReqwestOAuthClient {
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
        validate_http_url("redirect_uri", &req.redirect_uri)?;
        if req.code.is_empty() {
            return Err(OAuthError::Configuration(
                "authorization code must not be empty".to_owned(),
            ));
        }
        let (client, client_id, confidential) = build_token_client(
            &req.token_endpoint,
            req.resource.as_ref(),
            &req.client_id,
            req.client_secret.as_ref(),
        )?;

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
            confidential,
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
        if req.refresh_token.is_empty() {
            return Err(OAuthError::Configuration(
                "refresh_token must not be empty".to_owned(),
            ));
        }
        let (client, client_id, confidential) = build_token_client(
            &req.token_endpoint,
            req.resource.as_ref(),
            &req.client_id,
            req.client_secret.as_ref(),
        )?;

        let refresh_token = RefreshToken::new(req.refresh_token.expose_secret().to_owned());
        let mut request = client.exchange_refresh_token(&refresh_token);

        // RFC 6749 §6: omit `scope` completely when `req.scopes` is empty.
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
            confidential,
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
            if ext.trim().is_empty() {
                "Bearer".to_owned()
            } else {
                validate_auth_scheme(ext).map_err(|err| {
                    OAuthError::InvalidResponse(format!(
                        "token endpoint returned invalid token_type: {}",
                        err.reason
                    ))
                })?
            }
        }
    };

    let expires_at = resp
        .expires_in()
        .and_then(|dur| TimeDelta::from_std(dur).ok())
        .and_then(|dur| now.checked_add_signed(dur));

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
    }
    .with_normalized_token_type())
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
        RequestTokenError::Request(http_err) => OAuthError::transport(
            op.context(),
            match http_err {
                HttpClientError::Reqwest(req_err) => req_err.to_string(),
                other => other.to_string(),
            },
        ),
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
                    body: sanitize_error_body(msg.as_bytes()),
                }
            } else {
                let safe_msg = sanitize_error_body(msg.as_bytes());
                match op {
                    TokenOp::Exchange => OAuthError::TokenExchange(safe_msg),
                    TokenOp::Refresh => OAuthError::TokenRefresh(safe_msg),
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
        Some(desc) => format!("invalid_grant: {}", sanitize_error_body(desc.as_bytes())),
        None => "invalid_grant".to_owned(),
    })
}
