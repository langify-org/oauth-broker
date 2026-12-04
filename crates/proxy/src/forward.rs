use std::collections::HashSet;

use axum::body::{Body, HttpBody as _};
use axum::response::Response;
use bytes::Bytes;
use http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING, WWW_AUTHENTICATE,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use url::Url;

use oauth_broker_kernel::{
    is_forbidden_route_header, is_hop_by_hop_header, AuthorizedHeader, ProxyError, ProxySettings,
    RouteSpec,
};

use crate::gateway_auth::VerifiedGatewayToken;

/// Builds a rustls-only `reqwest::Client` configured for streaming reverse
/// proxy forwarding.
///
/// Security invariants:
/// - TLS strictly uses `rustls` (`.use_rustls_tls()`).
/// - Redirects are disabled (`.redirect(Policy::none())`) so injected upstream
///   `Authorization` headers can NEVER be forwarded to a redirected third-party
///   host.
/// - `request_timeout` is optional (`None` allows long-lived SSE streams).
pub fn build_upstream_client(settings: &ProxySettings) -> Result<reqwest::Client, ProxyError> {
    let mut builder = reqwest::Client::builder()
        .use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(settings.connect_timeout)
        .user_agent(concat!("oauth-broker/", env!("CARGO_PKG_VERSION")));
    if let Some(timeout) = settings.request_timeout {
        builder = builder.timeout(timeout);
    }
    builder
        .build()
        .map_err(|err| ProxyError::ClientInit(err.to_string()))
}

/// Security witness proving an upstream HTTP response has had all RFC 9110
/// §7.6.1 hop-by-hop headers (including `Connection`-nominated headers) and
/// optionally `WWW-Authenticate` stripped before streaming back to the client.
///
/// Both fields and `from_upstream` are private to `forward.rs`; the sole
/// outward conversion is `into_response(self)`.
pub(crate) struct SanitizedUpstreamResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Body,
}

impl SanitizedUpstreamResponse {
    fn from_upstream(resp: reqwest::Response, strip_www_authenticate: bool) -> Self {
        let status = resp.status();
        let headers = filter_response_headers(resp.headers(), strip_www_authenticate);
        let body = Body::from_stream(resp.bytes_stream());
        Self {
            status,
            headers,
            body,
        }
    }

    pub(crate) fn into_response(self) -> Response {
        let mut response = Response::new(self.body);
        *response.status_mut() = self.status;
        *response.headers_mut() = self.headers;
        response
    }
}

/// Forwards an authenticated inbound HTTP request to `target_url`, streaming
/// both request and response bodies without full-body RAM buffering and
/// consuming the affine `AuthorizedHeader` witness by move.
pub(crate) async fn forward_request(
    _auth: VerifiedGatewayToken,
    client: &reqwest::Client,
    route: &RouteSpec,
    target_url: Url,
    upstream_auth: AuthorizedHeader,
    req: Request<Body>,
) -> Result<SanitizedUpstreamResponse, ProxyError> {
    if req.method() == Method::CONNECT {
        return Err(ProxyError::BadRequest(
            "CONNECT method is not supported by reverse proxy".to_owned(),
        ));
    }

    let (parts, body) = req.into_parts();
    let exact_len = body.size_hint().exact();

    let outbound_headers = build_outbound_headers(
        &parts.headers,
        upstream_auth,
        route.extra_headers(),
        exact_len,
    );

    let mut builder = client
        .request(parts.method.clone(), target_url)
        .headers(outbound_headers);

    match exact_len {
        Some(0) => {
            if method_prefers_zero_content_length(&parts.method) {
                builder = builder.body(Bytes::new());
            }
        }
        Some(_) | None => {
            builder = builder.body(reqwest::Body::wrap_stream(body.into_data_stream()));
        }
    }

    let upstream_resp = builder.send().await.map_err(|err| {
        if err.is_timeout() {
            ProxyError::UpstreamTimeout
        } else {
            ProxyError::UpstreamTransport(err.without_url().to_string())
        }
    })?;

    Ok(SanitizedUpstreamResponse::from_upstream(
        upstream_resp,
        route.strip_www_authenticate(),
    ))
}

fn method_prefers_zero_content_length(method: &Method) -> bool {
    matches!(*method, Method::POST | Method::PUT | Method::PATCH)
}

/// Collects header names dynamically nominated for removal in any `Connection`
/// header (RFC 9110 §7.6.1).
fn connection_nominated_headers(headers: &HeaderMap) -> HashSet<HeaderName> {
    let mut nominated = HashSet::new();
    for value in headers.get_all(CONNECTION) {
        for raw_token in value.as_bytes().split(|&b| b == b',') {
            let trimmed = trim_ascii_whitespace(raw_token);
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(name) = HeaderName::from_bytes(trimmed) {
                nominated.insert(name);
            }
        }
    }
    nominated
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn is_hop_by_hop(name: &HeaderName, nominated: &HashSet<HeaderName>) -> bool {
    is_hop_by_hop_header(name) || name.as_str() == "trailers" || nominated.contains(name)
}

/// Pure outbound header builder:
/// - Strips all RFC 9110 §7.6.1 hop-by-hop headers plus any `Connection`-nominated headers.
/// - Strips inbound `Authorization`, `Host`, and `Content-Length`.
/// - Re-applies `Content-Length` strictly from the verified body `size_hint().exact()`
///   when non-zero so fixed-length bodies keep `Content-Length` while streaming.
/// - Applies route-configured `extra_headers` authoritatively (overriding any
///   client-supplied values of the same header name).
/// - Injects `AUTHORIZATION` last by consuming the affine `AuthorizedHeader` witness.
fn build_outbound_headers(
    inbound: &HeaderMap,
    upstream_auth: AuthorizedHeader,
    extra_headers: &[(HeaderName, HeaderValue)],
    exact_content_length: Option<u64>,
) -> HeaderMap {
    let nominated = connection_nominated_headers(inbound);
    let mut outbound = HeaderMap::with_capacity(inbound.len() + extra_headers.len() + 2);

    for (name, value) in inbound {
        if is_hop_by_hop(name, &nominated)
            || *name == AUTHORIZATION
            || *name == HOST
            || *name == CONTENT_LENGTH
        {
            continue;
        }
        outbound.append(name.clone(), value.clone());
    }

    if let Some(len) = exact_content_length.filter(|&len| len > 0) {
        outbound.insert(CONTENT_LENGTH, HeaderValue::from(len));
    }

    for (name, _) in extra_headers {
        if !is_forbidden_route_header(name) && name.as_str() != "trailers" {
            outbound.remove(name);
        }
    }
    for (name, value) in extra_headers {
        if !is_forbidden_route_header(name) && name.as_str() != "trailers" {
            outbound.append(name.clone(), value.clone());
        }
    }

    // Consume affine AuthorizedHeader witness by move as the final step so no
    // inbound or static route header can ever overwrite or duplicate it.
    outbound.insert(AUTHORIZATION, upstream_auth.into_header_value());
    outbound
}

/// Pure response header filter:
/// - Strips all RFC 9110 §7.6.1 hop-by-hop headers plus any `Connection`-nominated headers.
/// - Strips `WWW-Authenticate` when `strip_www_authenticate == true`.
/// - Strips `Content-Length` if upstream illegally sent both `Transfer-Encoding` and `Content-Length`.
fn filter_response_headers(upstream: &HeaderMap, strip_www_authenticate: bool) -> HeaderMap {
    let nominated = connection_nominated_headers(upstream);
    let has_transfer_encoding = upstream.contains_key(TRANSFER_ENCODING);
    let mut out = HeaderMap::with_capacity(upstream.len());

    for (name, value) in upstream {
        if is_hop_by_hop(name, &nominated) {
            continue;
        }
        if strip_www_authenticate && *name == WWW_AUTHENTICATE {
            continue;
        }
        if has_transfer_encoding && *name == CONTENT_LENGTH {
            continue;
        }
        out.append(name.clone(), value.clone());
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use oauth_broker_kernel::{SecretString, StaticSpec};

    #[test]
    fn outbound_headers_strip_hop_by_hop_connection_nominated_and_swap_auth() {
        let mut inbound = HeaderMap::new();
        inbound.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer gateway-tok"),
        );
        inbound.insert(HOST, HeaderValue::from_static("127.0.0.1:8090"));
        inbound.insert(CONTENT_LENGTH, HeaderValue::from_static("999"));
        inbound.insert(
            CONNECTION,
            HeaderValue::from_static("keep-alive, X-Custom-Hop, X-Second-Hop, X-Route-Hdr"),
        );
        inbound.insert(
            HeaderName::from_static("keep-alive"),
            HeaderValue::from_static("timeout=5"),
        );
        inbound.insert(
            HeaderName::from_static("proxy-authenticate"),
            HeaderValue::from_static("Basic"),
        );
        inbound.insert(
            HeaderName::from_static("proxy-authorization"),
            HeaderValue::from_static("Basic abc"),
        );
        inbound.insert(
            HeaderName::from_static("te"),
            HeaderValue::from_static("trailers"),
        );
        inbound.insert(
            HeaderName::from_static("trailer"),
            HeaderValue::from_static("Expires"),
        );
        inbound.insert(
            HeaderName::from_static("trailers"),
            HeaderValue::from_static("X-Sig"),
        );
        inbound.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        inbound.insert(
            HeaderName::from_static("upgrade"),
            HeaderValue::from_static("websocket"),
        );
        inbound.insert(
            HeaderName::from_static("x-custom-hop"),
            HeaderValue::from_static("drop-me"),
        );
        inbound.insert(
            HeaderName::from_static("x-second-hop"),
            HeaderValue::from_static("drop-me-too"),
        );
        inbound.insert(
            HeaderName::from_static("x-trace-id"),
            HeaderValue::from_static("trace-123"),
        );
        inbound.insert(
            HeaderName::from_static("x-route-hdr"),
            HeaderValue::from_static("client-spoof"),
        );

        let spec = StaticSpec::new("Bearer", SecretString::new("upstream-secret")).unwrap();
        let extra = vec![(
            HeaderName::from_static("x-route-hdr"),
            HeaderValue::from_static("route-authoritative"),
        )];

        let out = build_outbound_headers(&inbound, spec.dispense_header(), &extra, Some(42));

        assert_eq!(out.get(AUTHORIZATION).unwrap(), "Bearer upstream-secret");
        assert!(out.get(AUTHORIZATION).unwrap().is_sensitive());
        assert_eq!(out.get(CONTENT_LENGTH).unwrap(), "42");
        assert_eq!(out.get("x-trace-id").unwrap(), "trace-123");
        assert_eq!(out.get("x-route-hdr").unwrap(), "route-authoritative");

        for stripped in [
            "host",
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
            "trailer",
            "trailers",
            "transfer-encoding",
            "upgrade",
            "x-custom-hop",
            "x-second-hop",
        ] {
            assert!(
                !out.contains_key(stripped),
                "header '{stripped}' must be stripped"
            );
        }
    }

    #[test]
    fn response_headers_strip_hop_by_hop_and_optional_www_authenticate() {
        let mut upstream = HeaderMap::new();
        upstream.insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"upstream\""),
        );
        upstream.insert(CONNECTION, HeaderValue::from_static("X-Internal-Hop"));
        upstream.insert(
            HeaderName::from_static("x-internal-hop"),
            HeaderValue::from_static("secret-hop"),
        );
        upstream.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        upstream.insert(CONTENT_LENGTH, HeaderValue::from_static("123"));
        upstream.insert(
            HeaderName::from_static("x-upstream-ok"),
            HeaderValue::from_static("yes"),
        );

        let stripped = filter_response_headers(&upstream, true);
        assert!(!stripped.contains_key(WWW_AUTHENTICATE));
        assert!(!stripped.contains_key(CONNECTION));
        assert!(!stripped.contains_key("x-internal-hop"));
        assert!(!stripped.contains_key(TRANSFER_ENCODING));
        assert!(!stripped.contains_key(CONTENT_LENGTH));
        assert_eq!(stripped.get("x-upstream-ok").unwrap(), "yes");

        let preserved = filter_response_headers(&upstream, false);
        assert_eq!(
            preserved.get(WWW_AUTHENTICATE).unwrap(),
            "Bearer realm=\"upstream\""
        );
        assert!(!preserved.contains_key("x-internal-hop"));
        assert_eq!(preserved.get("x-upstream-ok").unwrap(), "yes");
    }
}
