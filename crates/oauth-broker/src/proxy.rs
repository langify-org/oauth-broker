//! Thin Axum streaming wrapper around `broker_core::Dataplane`.

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use broker_core::{Dataplane, ProxyBody};
use http_body_util::BodyExt;
use serde_json::json;

/// Builds the proxy HTTP router bound to `server.proxy_listen`.
///
/// Serves `GET /healthz` directly and forwards all other requests to
/// `Dataplane::handle`, preserving exact `size_hint()` for bounded reactive-401
/// replay while delegating concurrency load-shedding and SSE permit lifetime
/// entirely to `Dataplane` / `PermitBody`.
pub fn router(dataplane: Dataplane) -> Router {
    let proxy_service = Router::new()
        .fallback(handle_proxy)
        .with_state(dataplane)
        .layer(DefaultBodyLimit::disable());

    Router::new()
        .route("/healthz", get(healthz))
        .fallback_service(proxy_service)
}

async fn healthz() -> impl IntoResponse {
    Json(json!({ "status": "ok" }))
}

async fn handle_proxy(State(dataplane): State<Dataplane>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let proxy_body: ProxyBody = body.map_err(std::io::Error::other).boxed_unsync();
    let core_resp = dataplane
        .handle(http::Request::from_parts(parts, proxy_body))
        .await;
    let (resp_parts, resp_body) = core_resp.into_parts();
    Response::from_parts(resp_parts, Body::new(resp_body))
}
