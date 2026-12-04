use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use tracing::{error, warn};

use crate::dispenser::TokenDispenser;
use crate::kernel::{CredentialId, DispenseError, OAuthError};

/// Builds the localhost-only `forward_auth` router serving ONLY `GET /token/{cred}`
/// and health endpoints (`/_healthz`, `/healthz`).
///
/// S2 proof: imports ONLY `kernel` and `dispenser` (never `handshake`, `vault`,
/// `protocol`, or `config`). Auth UI routes (`/`, `/auth/*`) cannot be mounted here.
pub fn router(dispenser: Arc<TokenDispenser>) -> Router {
    Router::new()
        .route("/token/{cred}", get(get_token))
        .route("/_healthz", get(healthz))
        .route("/healthz", get(healthz))
        .with_state(dispenser)
}

async fn healthz() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        "ok\n",
    )
        .into_response()
}

async fn get_token(
    State(dispenser): State<Arc<TokenDispenser>>,
    Path(raw_cred): Path<String>,
) -> Response {
    let Ok(cred_id) = CredentialId::new(raw_cred) else {
        return error_response(StatusCode::NOT_FOUND, "unknown credential");
    };

    match dispenser.dispense(&cred_id).await {
        Ok(auth_header) => (
            StatusCode::OK,
            [
                (header::AUTHORIZATION, auth_header.into_header_value()),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            ],
        )
            .into_response(),
        Err(DispenseError::UnknownCredential(_)) => {
            error_response(StatusCode::NOT_FOUND, "unknown credential")
        }
        Err(
            DispenseError::NotAuthorized { .. }
            | DispenseError::RefreshUnavailable { .. }
            | DispenseError::OAuth(OAuthError::InvalidGrant(_)),
        ) => {
            warn!(credential = %cred_id, "token request denied: credential requires authorization");
            error_response(
                StatusCode::UNAUTHORIZED,
                "credential is not authorized; sign in via oauth-broker UI",
            )
        }
        Err(DispenseError::OAuth(err)) => {
            warn!(credential = %cred_id, error = %err, "upstream OAuth error while serving token");
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream OAuth provider temporarily unavailable",
            )
        }
        Err(DispenseError::Store(err)) => {
            warn!(credential = %cred_id, error = %err, "credential store error while serving token");
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "credential store unavailable",
            )
        }
        Err(DispenseError::InvalidHeader { .. }) => {
            error!(
                credential = %cred_id,
                "resolved authorization header contains invalid HTTP header characters"
            );
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid authorization header value",
            )
        }
    }
}

/// Builds a plain-text error response with `Cache-Control: no-store` and
/// strictly NO `WWW-Authenticate` header (so reverse-proxied clients never
/// initiate their own client-side OAuth flows). Accepting `&'static str`
/// guarantees no dynamic secret value can enter the error body.
fn error_response(status: StatusCode, message: &'static str) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        message,
    )
        .into_response()
}
