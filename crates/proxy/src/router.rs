use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, StatusCode};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::warn;

use oauth_broker_kernel::{
    BrokerError, DispenseError, GatewayAuthMode, ProxyError, ProxySettings, RouteTable,
};

use crate::dispenser::TokenDispenser;
use crate::forward::{build_upstream_client, forward_request};
use crate::gateway_auth::{HasGatewayAuth, VerifiedGatewayToken};

struct ProxyStateInner {
    dispenser: Arc<TokenDispenser>,
    settings: ProxySettings,
    routes: RouteTable,
    client: reqwest::Client,
}

#[derive(Clone)]
struct ProxyState(Arc<ProxyStateInner>);

impl HasGatewayAuth for ProxyState {
    fn gateway_auth(&self) -> &GatewayAuthMode {
        &self.0.settings.auth
    }
}

/// Builds the streaming HTTP/SSE reverse proxy router with a freshly
/// configured rustls `reqwest::Client`.
pub fn build_router(
    dispenser: Arc<TokenDispenser>,
    settings: ProxySettings,
    routes: RouteTable,
) -> Result<Router, ProxyError> {
    let client = build_upstream_client(&settings)?;
    Ok(build_router_with_client(
        dispenser, settings, routes, client,
    ))
}

/// Builds the streaming HTTP/SSE reverse proxy router using a caller-supplied
/// `reqwest::Client`.
///
/// Mounts ONLY unauthenticated health probes (`GET /_healthz`, `GET /healthz`)
/// and the gateway-authenticated streaming proxy fallback handler. Exposes
/// zero `/token/*` and zero `/auth/*` endpoints.
pub fn build_router_with_client(
    dispenser: Arc<TokenDispenser>,
    settings: ProxySettings,
    routes: RouteTable,
    client: reqwest::Client,
) -> Router {
    let state = ProxyState(Arc::new(ProxyStateInner {
        dispenser,
        settings,
        routes,
        client,
    }));

    Router::new()
        .route("/_healthz", get(healthz))
        .route("/healthz", get(healthz))
        .fallback(proxy_handler)
        .with_state(state)
}

/// Serves the streaming reverse proxy listener until `shutdown` signals `true`.
pub async fn serve(
    listener: TcpListener,
    dispenser: Arc<TokenDispenser>,
    settings: ProxySettings,
    routes: RouteTable,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), BrokerError> {
    let app = build_router(dispenser, settings, routes)?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown.wait_for(|&v| v).await;
        })
        .await
        .map_err(|err| BrokerError::Serve(format!("proxy HTTP server error: {err}")))
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok\n")
}

async fn proxy_handler(
    auth: VerifiedGatewayToken,
    State(state): State<ProxyState>,
    req: Request<Body>,
) -> Response {
    match proxy_request(auth, &state, req).await {
        Ok(resp) => resp,
        Err(err) => proxy_error_response(err),
    }
}

async fn proxy_request(
    auth: VerifiedGatewayToken,
    state: &ProxyState,
    req: Request<Body>,
) -> Result<Response, ProxyError> {
    if req.method() == Method::CONNECT {
        return Err(ProxyError::BadRequest(
            "CONNECT method is not supported by reverse proxy".to_owned(),
        ));
    }

    let path = req.uri().path();
    let query = req.uri().query();
    let (route, target_url) = state
        .0
        .routes
        .resolve(path, query)
        .ok_or(ProxyError::RouteNotFound)?;

    let upstream_auth = state.0.dispenser.dispense(route.credential()).await?;
    let sanitized =
        forward_request(auth, &state.0.client, route, target_url, upstream_auth, req).await?;
    Ok(sanitized.into_response())
}

/// Converts internal proxy/dispense errors into secret-free plain-text HTTP
/// responses. Strictly NEVER emits a `WWW-Authenticate` header.
fn proxy_error_response(err: ProxyError) -> Response {
    match err {
        ProxyError::Unauthorized => {
            plain_error_response(StatusCode::UNAUTHORIZED, "gateway authorization required\n")
        }
        ProxyError::RouteNotFound => plain_error_response(
            StatusCode::NOT_FOUND,
            "no proxy route matches request path\n",
        ),
        ProxyError::BadRequest(reason) => {
            warn!(error = %reason, "rejected invalid proxy request");
            plain_error_response(StatusCode::BAD_REQUEST, "invalid proxy request\n")
        }
        ProxyError::Dispense(dispense_err) => match dispense_err {
            DispenseError::NotAuthorized { credential, reason } => {
                warn!(
                    credential = %credential,
                    reason = %reason,
                    "proxy request rejected: credential not authorized"
                );
                plain_error_response(
                    StatusCode::UNAUTHORIZED,
                    "upstream credential is not authorized; sign in via the broker UI\n",
                )
            }
            DispenseError::RefreshUnavailable { credential, reason } => {
                warn!(
                    credential = %credential,
                    reason = %reason,
                    "proxy request rejected: credential refresh unavailable"
                );
                plain_error_response(
                    StatusCode::UNAUTHORIZED,
                    "upstream credential cannot be refreshed; re-authorization required\n",
                )
            }
            DispenseError::UnknownCredential(credential) => {
                warn!(
                    credential = %credential,
                    "proxy route references unknown credential"
                );
                plain_error_response(
                    StatusCode::BAD_GATEWAY,
                    "proxy route credential is not configured\n",
                )
            }
            DispenseError::OAuth(oauth_err) => {
                warn!(error = %oauth_err, "upstream OAuth refresh failed");
                plain_error_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream OAuth token refresh failed\n",
                )
            }
            DispenseError::Store(store_err) => {
                warn!(error = %store_err, "credential store error during proxy request");
                plain_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "credential store unavailable\n",
                )
            }
            DispenseError::InvalidHeader { credential, source } => {
                warn!(
                    credential = %credential,
                    error = %source,
                    "credential produced an invalid authorization header"
                );
                plain_error_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream credential produced an invalid authorization header\n",
                )
            }
        },
        ProxyError::ClientInit(reason) => {
            warn!(error = %reason, "upstream HTTP client initialization failed");
            plain_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream HTTP client unavailable\n",
            )
        }
        ProxyError::UpstreamTimeout => {
            warn!("upstream proxy request timed out");
            plain_error_response(StatusCode::GATEWAY_TIMEOUT, "upstream request timed out\n")
        }
        ProxyError::UpstreamTransport(reason) => {
            warn!(error = %reason, "upstream HTTP transport error");
            plain_error_response(StatusCode::BAD_GATEWAY, "upstream HTTP transport error\n")
        }
    }
}

fn plain_error_response(status: StatusCode, body: &'static str) -> Response {
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}
