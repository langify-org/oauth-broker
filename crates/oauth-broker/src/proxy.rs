//! Thin Axum streaming wrapper around `broker_core::Dataplane`.

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use broker_core::{Dataplane, ProxyBody};
use http_body_util::BodyExt;
use serde_json::json;
use tower::limit::ConcurrencyLimitLayer;

/// Builds the proxy HTTP router bound to `server.proxy_listen`.
///
/// Serves `GET /healthz` directly and forwards every other request through
/// `Dataplane::handle` with a Tower concurrency limit and streaming body
/// passthrough (preserving exact `size_hint()` for `broker-core`'s bounded
/// reactive-401 replay buffer).
pub fn router(dataplane: Dataplane, max_concurrent_proxy_requests: usize) -> Router {
    let proxy_service = Router::new()
        .fallback(handle_proxy)
        .with_state(dataplane)
        .layer(DefaultBodyLimit::disable())
        .layer(ConcurrencyLimitLayer::new(
            max_concurrent_proxy_requests.max(1),
        ));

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
    let core_req = http::Request::from_parts(parts, proxy_body);

    let core_resp = dataplane.handle(core_req).await;
    let (resp_parts, resp_body) = core_resp.into_parts();
    Response::from_parts(resp_parts, Body::new(resp_body))
}
