use axum::extract::FromRequestParts;
use axum::response::{IntoResponse, Response};
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::request::Parts;
use http::{HeaderValue, StatusCode};

use oauth_broker_kernel::GatewayAuthMode;

/// State capability trait exposing the configured inbound gateway authentication
/// mode without cloning secret tokens on every request.
pub(crate) trait HasGatewayAuth {
    fn gateway_auth(&self) -> &GatewayAuthMode;
}

/// Curry-Howard witness proving the inbound HTTP request satisfied the proxy
/// gateway's configured `GatewayAuthMode`.
///
/// Private inner unit field guarantees `VerifiedGatewayToken` cannot be forged
/// outside `gateway_auth.rs`; requiring it as the first extractor on the proxy
/// handler and as a parameter to `forward_request` enforces fail-closed inbound
/// authorization at compile time (Lemma S2).
pub(crate) struct VerifiedGatewayToken(());

/// Secret-free `401 Unauthorized` rejection returned when inbound gateway
/// authentication fails. Deliberately emits NO `WWW-Authenticate` header.
pub(crate) struct UnauthorizedGateway;

impl IntoResponse for UnauthorizedGateway {
    fn into_response(self) -> Response {
        let mut resp =
            (StatusCode::UNAUTHORIZED, "gateway authorization required\n").into_response();
        resp.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        resp
    }
}

impl<S> FromRequestParts<S> for VerifiedGatewayToken
where
    S: HasGatewayAuth + Send + Sync,
{
    type Rejection = UnauthorizedGateway;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        if state.gateway_auth().verify_request_headers(&parts.headers) {
            Ok(Self(()))
        } else {
            Err(UnauthorizedGateway)
        }
    }
}
