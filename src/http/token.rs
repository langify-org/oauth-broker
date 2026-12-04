use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use tracing::{error, warn};

use crate::error::{BrokerError, OAuthError};
use crate::manager::TokenManager;
use crate::types::CredentialId;

/// Builds the localhost-only token router serving ONLY `GET /token/{cred}`
/// (for reverse proxy `forward_auth`) and health checks (`/_healthz`, `/healthz`).
///
/// Auth UI routes (`/`, `/auth/*`) are deliberately never mounted here.
pub fn token_router(manager: Arc<TokenManager>) -> Router {
    Router::new()
        .route("/token/{cred}", get(get_token))
        .route("/_healthz", get(healthz))
        .route("/healthz", get(healthz))
        .with_state(manager)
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
    State(manager): State<Arc<TokenManager>>,
    Path(raw_cred): Path<String>,
) -> Response {
    let Ok(cred_id) = CredentialId::new(raw_cred) else {
        return error_response(StatusCode::NOT_FOUND, "unknown credential");
    };

    match manager.get_authorization_header(&cred_id).await {
        Ok(auth_header) => match HeaderValue::from_str(auth_header.expose_secret()) {
            Ok(header_value) => Response::builder()
                .status(StatusCode::OK)
                .header(header::AUTHORIZATION, header_value)
                .header(header::CACHE_CONTROL, "no-store")
                .body(Body::empty())
                .unwrap_or_else(|_| {
                    error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "failed to build response",
                    )
                }),
            Err(_) => {
                error!(
                    credential = %cred_id,
                    "resolved authorization header contains invalid HTTP header characters"
                );
                error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "invalid authorization header value",
                )
            }
        },
        Err(BrokerError::UnknownCredential(_)) => {
            error_response(StatusCode::NOT_FOUND, "unknown credential")
        }
        Err(
            BrokerError::NotAuthorized { .. }
            | BrokerError::RefreshUnavailable { .. }
            | BrokerError::OAuth(OAuthError::InvalidGrant(_)),
        ) => {
            warn!(credential = %cred_id, "token request denied: credential requires authorization");
            error_response(
                StatusCode::UNAUTHORIZED,
                "credential is not authorized; sign in via oauth-broker UI",
            )
        }
        Err(BrokerError::OAuth(err)) => {
            warn!(credential = %cred_id, error = %err, "upstream OAuth error while serving token");
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream OAuth provider temporarily unavailable",
            )
        }
        Err(BrokerError::Store(err)) => {
            error!(credential = %cred_id, error = %err, "credential store error while serving token");
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "credential store unavailable",
            )
        }
        Err(
            BrokerError::InvalidInput(_)
            | BrokerError::InvalidAuthState(_)
            | BrokerError::UnsupportedOperation { .. },
        ) => error_response(StatusCode::BAD_REQUEST, "invalid token request"),
        Err(err @ (BrokerError::Config(_) | BrokerError::Internal(_))) => {
            error!(credential = %cred_id, error = %err, "internal error while serving token");
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "token broker temporarily unavailable",
            )
        }
    }
}

/// Builds a plain-text error response with `Cache-Control: no-store` and
/// strictly NO `WWW-Authenticate` header (so reverse-proxied clients never
/// trigger their own client-side OAuth flows).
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
