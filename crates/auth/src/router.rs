use std::sync::Arc;

use axum::extract::{Form, FromRef, Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use oauth_broker_kernel::{BrokerError, CredentialId, HandshakeError, UiSettings};
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::warn;

use crate::csrf::SameOriginPost;
use crate::handshake::AuthController;
use crate::views;

#[derive(Clone)]
struct UiState {
    controller: Arc<AuthController>,
    ui: UiSettings,
}

impl FromRef<UiState> for UiSettings {
    fn from_ref(state: &UiState) -> Self {
        state.ui.clone()
    }
}

#[derive(Debug, Deserialize)]
struct IndexQuery {
    msg: Option<String>,
    err: Option<String>,
}

// Deliberately omits `Debug` (S1) so OAuth authorization codes cannot be accidentally logged.
#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

// Deliberately omits `Debug` (S1) so OAuth authorization codes inside pasted callback
// URLs cannot be accidentally logged.
#[derive(Deserialize)]
struct PasteCallbackForm {
    callback_url: String,
}

/// Builds the zero-JS HTML authorization UI router serving `/`,
/// `/auth/start/{cred}`, `/auth/callback`, `/auth/paste/{cred}`,
/// `/auth/revoke/{cred}`, `/_healthz`, and `/healthz`.
///
/// S2 proof: this crate depends ONLY on `oauth-broker-kernel` (never
/// `oauth-broker-proxy` or `oauth-broker-infra`), making it impossible at
/// compile time for the UI listener to dispense tokens or proxy traffic.
pub fn router(controller: Arc<AuthController>, ui: UiSettings) -> Router {
    let state = UiState { controller, ui };
    Router::new()
        .route("/", get(index))
        .route("/auth/start/{cred}", post(start_auth))
        .route("/auth/callback", get(auth_callback))
        .route("/auth/paste/{cred}", post(paste_callback))
        .route("/auth/revoke/{cred}", post(revoke_credential))
        .route("/_healthz", get(healthz))
        .route("/healthz", get(healthz))
        .with_state(state)
}

/// Serves the operator auth UI listener until `shutdown` signals `true`.
pub async fn serve(
    listener: TcpListener,
    controller: Arc<AuthController>,
    ui: UiSettings,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), BrokerError> {
    let app = router(controller, ui);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown.wait_for(|&v| v).await;
        })
        .await
        .map_err(|err| BrokerError::Serve(format!("auth UI HTTP server error: {err}")))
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

async fn index(State(state): State<UiState>, Query(query): Query<IndexQuery>) -> Response {
    let statuses = match state.controller.status_all().await {
        Ok(list) => list,
        Err(err) => {
            warn!(error = %err, "failed to load credential statuses for UI");
            return views::error_page(
                &state.ui,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to load credential status",
                &err.to_string(),
            );
        }
    };

    views::index_page(
        &state.ui,
        &statuses,
        |id| state.controller.is_loopback_redirect(id),
        query.msg.as_deref(),
        query.err.as_deref(),
    )
}

async fn start_auth(
    _csrf: SameOriginPost,
    State(state): State<UiState>,
    Path(raw_cred): Path<String>,
) -> Response {
    let Ok(cred_id) = CredentialId::new(raw_cred) else {
        return unknown_credential_page(&state.ui);
    };

    match state.controller.start(&cred_id).await {
        Ok(auth_url) => redirect_see_other(auth_url.as_str()),
        Err(err) => {
            warn!(credential = %cred_id, error = %err, "failed to start OAuth authorization flow");
            handshake_error_page(&state.ui, "Failed to start authorization", &err)
        }
    }
}

async fn auth_callback(
    State(state): State<UiState>,
    Query(query): Query<CallbackQuery>,
) -> Response {
    if let Some(provider_err) = query.error.as_deref().filter(|s| !s.trim().is_empty()) {
        let detail = match query
            .error_description
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            Some(desc) => format!("Provider returned error '{provider_err}': {desc}"),
            None => format!("Provider returned error '{provider_err}'."),
        };
        return views::error_page(
            &state.ui,
            StatusCode::BAD_REQUEST,
            "Authorization denied by provider",
            &detail,
        );
    }

    let Some(oauth_state) = query.state.as_deref().filter(|s| !s.trim().is_empty()) else {
        return views::error_page(
            &state.ui,
            StatusCode::BAD_REQUEST,
            "Invalid OAuth callback",
            "Missing required 'state' query parameter.",
        );
    };

    let Some(code) = query.code.as_deref().filter(|s| !s.trim().is_empty()) else {
        return views::error_page(
            &state.ui,
            StatusCode::BAD_REQUEST,
            "Invalid OAuth callback",
            "Missing required 'code' query parameter.",
        );
    };

    match state.controller.complete(oauth_state, code).await {
        Ok(cred_id) => redirect_with_message(&format!("Authorized credential '{cred_id}'.")),
        Err(err) => {
            warn!(error = %err, "OAuth callback failed");
            handshake_error_page(&state.ui, "Authorization callback failed", &err)
        }
    }
}

async fn paste_callback(
    _csrf: SameOriginPost,
    State(state): State<UiState>,
    Path(raw_cred): Path<String>,
    Form(form): Form<PasteCallbackForm>,
) -> Response {
    let Ok(cred_id) = CredentialId::new(raw_cred) else {
        return unknown_credential_page(&state.ui);
    };

    match state
        .controller
        .complete_from_url(&cred_id, &form.callback_url)
        .await
    {
        Ok(authed_id) => redirect_with_message(&format!("Authorized credential '{authed_id}'.")),
        Err(err) => {
            warn!(credential = %cred_id, error = %err, "manual redirect URL callback failed");
            handshake_error_page(&state.ui, "Failed to complete pasted callback", &err)
        }
    }
}

async fn revoke_credential(
    _csrf: SameOriginPost,
    State(state): State<UiState>,
    Path(raw_cred): Path<String>,
) -> Response {
    let Ok(cred_id) = CredentialId::new(raw_cred) else {
        return unknown_credential_page(&state.ui);
    };

    match state.controller.revoke(&cred_id).await {
        Ok(()) => redirect_with_message(&format!("Revoked credential '{cred_id}'.")),
        Err(err) => {
            warn!(credential = %cred_id, error = %err, "failed to revoke credential");
            handshake_error_page(&state.ui, "Failed to revoke credential", &err)
        }
    }
}

fn unknown_credential_page(ui: &UiSettings) -> Response {
    views::error_page(
        ui,
        StatusCode::NOT_FOUND,
        "Unknown credential",
        "The requested credential identifier is invalid.",
    )
}

fn handshake_error_page(ui: &UiSettings, heading: &str, err: &HandshakeError) -> Response {
    let status = match err {
        HandshakeError::UnknownCredential(_) => StatusCode::NOT_FOUND,
        HandshakeError::UnsupportedOperation { .. }
        | HandshakeError::InvalidAuthState(_)
        | HandshakeError::InvalidInput(_) => StatusCode::BAD_REQUEST,
        HandshakeError::OAuth(_) => StatusCode::BAD_GATEWAY,
        HandshakeError::Store(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    views::error_page(ui, status, heading, &err.to_string())
}

fn redirect_see_other(location: &str) -> Response {
    let Ok(header_val) = HeaderValue::from_str(location) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            [(header::CACHE_CONTROL, "no-store")],
            "invalid redirect location",
        )
            .into_response();
    };
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, header_val),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
        ],
    )
        .into_response()
}

fn redirect_with_message(msg: &str) -> Response {
    let encoded: String = url::form_urlencoded::byte_serialize(msg.as_bytes()).collect();
    redirect_see_other(&format!("/?msg={encoded}"))
}
