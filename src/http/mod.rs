use std::sync::Arc;

use axum::Router;

use crate::config::{Config, UiConfig};
use crate::error::BrokerError;
use crate::manager::TokenManager;

/// Builds the localhost-only router serving `/token/{cred}` (for reverse proxy
/// `forward_auth`) and `/healthz`.
pub fn token_router(_manager: Arc<TokenManager>) -> Router {
    todo!("http::token_router")
}

/// Builds the auth UI router serving `/`, `/auth/start/{cred}`, `/auth/callback`,
/// `/auth/paste/{cred}`, `/auth/revoke/{cred}`, and `/healthz` (zero-JS plain HTML).
pub fn ui_router(_manager: Arc<TokenManager>, _ui_config: UiConfig) -> Router {
    todo!("http::ui_router")
}

/// Runs both the token listener (`server.token_listen`) and UI listener
/// (`server.ui_listen`) concurrently with graceful shutdown on SIGINT/SIGTERM.
pub async fn serve(_config: Arc<Config>, _manager: Arc<TokenManager>) -> Result<(), BrokerError> {
    todo!("http::serve")
}
