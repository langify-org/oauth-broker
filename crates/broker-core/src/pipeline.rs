use std::collections::BTreeMap;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body::{Body, Frame, SizeHint};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use tokio::sync::OwnedSemaphorePermit;

use crate::refined::{CleanPath, CredentialId, OutboundUrl, RoutePrefix};
use crate::secret::KeyedVerifier;
use crate::spec::ClientRoutes;

/// Boxed streaming HTTP body compatible with `http` and `axum`.
pub type ProxyBody = UnsyncBoxBody<Bytes, std::io::Error>;

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];
const INBOUND_STRIP: &[&str] = &["authorization", "host"];
const RESPONSE_STRIP: &[&str] = &["www-authenticate", "set-cookie"];

pub fn empty_body() -> ProxyBody {
    Empty::<Bytes>::new().map_err(|n| match n {}).boxed_unsync()
}
pub fn full_body(bytes: impl Into<Bytes>) -> ProxyBody {
    Full::new(bytes.into())
        .map_err(|n| match n {})
        .boxed_unsync()
}

/// Pre-authentication / routing rejections — the ONLY place HTTP `401` exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pre {
    MethodNotAllowed,
    Unauthorized,
    Forbidden,
    NotFound,
    BadPath,
}

impl Pre {
    pub(crate) fn into_response(self) -> Response<ProxyBody> {
        let (st, code, msg) = match self {
            Self::MethodNotAllowed => (405, "method_not_allowed", "method forbidden"),
            Self::Unauthorized => (401, "unauthorized", "invalid credentials"),
            Self::Forbidden => (403, "forbidden", "route forbidden"),
            Self::NotFound => (404, "not_found", "no matching route"),
            Self::BadPath => (400, "bad_path", "unsafe request path"),
        };
        let extra =
            matches!(self, Self::Unauthorized).then_some((header::WWW_AUTHENTICATE, "Bearer"));
        json_error(st, code, msg, extra)
    }
}

/// Post-authentication errors: HTTP `401` is unrepresentable by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Post {
    NeedsLogin,
    Refreshing,
    Busy,
    UpstreamUnauthorized,
    UpstreamRedirect,
    UpstreamFailed,
    Backoff,
}

impl Post {
    pub(crate) const fn status(self) -> StatusCode {
        match self {
            Self::NeedsLogin | Self::Refreshing | Self::Busy => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::BAD_GATEWAY,
        }
    }
    pub(crate) fn into_response(self) -> Response<ProxyBody> {
        let (code, msg) = match self {
            Self::NeedsLogin => ("needs_login", "credential requires login"),
            Self::Refreshing => ("upstream_token_refreshing", "token refreshing; retry"),
            Self::Busy => ("too_many_requests", "concurrency limit reached"),
            Self::UpstreamUnauthorized => ("upstream_unauthorized", "upstream rejected token"),
            Self::UpstreamRedirect => ("upstream_redirect", "upstream attempted redirect"),
            Self::UpstreamFailed => ("upstream_failed", "upstream request failed"),
            Self::Backoff => ("refresh_backoff", "refresh in backoff"),
        };
        let extra = matches!(self, Self::Refreshing).then_some((header::RETRY_AFTER, "1"));
        json_error(self.status().as_u16(), code, msg, extra)
    }
}

// Compile-time proof that `Post` can never emit HTTP 401.
const _: () = {
    const ALL: [Post; 7] = [
        Post::NeedsLogin,
        Post::Refreshing,
        Post::Busy,
        Post::UpstreamUnauthorized,
        Post::UpstreamRedirect,
        Post::UpstreamFailed,
        Post::Backoff,
    ];
    let mut i = 0;
    while i < 7 {
        assert!(ALL[i].status().as_u16() != 401);
        i += 1;
    }
};

fn json_error(
    status: u16,
    code: &str,
    msg: &str,
    hdr: Option<(HeaderName, &'static str)>,
) -> Response<ProxyBody> {
    let body = serde_json::json!({ "error": code, "message": msg }).to_string();
    let mut b = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some((k, v)) = hdr {
        b = b.header(k, v);
    }
    b.body(full_body(body)).expect("valid error response")
}

/// Unified header sanitizer for BOTH inbound requests and upstream responses.
pub(crate) fn strip_headers(headers: &mut HeaderMap, extra: &[&str], strip_fwd: bool) {
    let nom: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .filter_map(|raw| HeaderName::from_bytes(raw.trim_ascii()).ok())
        .collect();
    for &h in HOP_BY_HOP.iter().chain(extra) {
        headers.remove(h);
    }
    for h in &nom {
        headers.remove(h);
    }
    if strip_fwd {
        headers.remove(header::FORWARDED);
        let xf: Vec<_> = headers
            .keys()
            .filter(|k| k.as_str().starts_with("x-forwarded-"))
            .cloned()
            .collect();
        for h in xf {
            headers.remove(&h);
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RouteEntry {
    pub(crate) prefix: RoutePrefix,
    pub(crate) credential: CredentialId,
    pub(crate) upstream: OutboundUrl,
    pub(crate) upstream_base_path: CleanPath,
    pub(crate) inject_header: HeaderName,
    pub(crate) extra_headers: Vec<(HeaderName, HeaderValue)>,
}

#[derive(Clone, Debug)]
pub(crate) struct ClientAcl(BTreeMap<String, ClientRoutes>);
impl ClientAcl {
    pub(crate) fn new(rules: BTreeMap<String, ClientRoutes>) -> Self {
        Self(rules)
    }
    pub(crate) fn allows(&self, client: &str, prefix: &RoutePrefix) -> bool {
        self.0.get(client).is_some_and(|r| r.allows(prefix))
    }
}

// =============================================================================
// Definition #4 — Typestate Request Pipeline `Req<S, B>`
// =============================================================================

pub(crate) struct Raw;
pub(crate) struct Authed(String);
pub(crate) struct Routed<'r>(&'r RouteEntry, CleanPath);

pub(crate) struct Req<S, B> {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: B,
    state: S,
}

impl<B> Req<Raw, B> {
    pub(crate) fn from_http(req: Request<B>) -> Self {
        let (p, body) = req.into_parts();
        Self {
            method: p.method,
            uri: p.uri,
            headers: p.headers,
            body,
            state: Raw,
        }
    }
    /// Rejects `TRACE`/`CONNECT` (405), verifies Bearer auth FIRST (401; L1), strips headers.
    pub(crate) fn authenticate(mut self, verifier: &KeyedVerifier) -> Result<Req<Authed, B>, Pre> {
        if matches!(self.method, Method::TRACE | Method::CONNECT) {
            return Err(Pre::MethodNotAllowed);
        }
        let mut all = self.headers.get_all(header::AUTHORIZATION).iter();
        let (Some(first), None) = (all.next(), all.next()) else {
            return Err(Pre::Unauthorized);
        };
        let (scheme, tok) = first
            .to_str()
            .ok()
            .and_then(|s| s.split_once(' '))
            .ok_or(Pre::Unauthorized)?;
        if !scheme.eq_ignore_ascii_case("bearer") || tok.is_empty() {
            return Err(Pre::Unauthorized);
        }
        let client = verifier
            .verify(tok.as_bytes())
            .ok_or(Pre::Unauthorized)?
            .to_owned();
        strip_headers(&mut self.headers, INBOUND_STRIP, true);
        let Req {
            method,
            uri,
            headers,
            body,
            ..
        } = self;
        Ok(Req {
            method,
            uri,
            headers,
            body,
            state: Authed(client),
        })
    }
}

impl<B> Req<Authed, B> {
    /// Name of the authenticated client (for the audit trail; never the token).
    pub(crate) fn client(&self) -> &str {
        &self.state.0
    }
    /// Parses `CleanPath` (400; H1), matches longest prefix (404), enforces ACL (403), strips `inject_header`.
    pub(crate) fn route<'r>(
        mut self,
        routes: &'r [RouteEntry],
        acl: &ClientAcl,
    ) -> Result<Req<Routed<'r>, B>, Pre> {
        let clean = CleanPath::parse(self.uri.path()).map_err(|_| Pre::BadPath)?;
        let (route, rem) = routes
            .iter()
            .find_map(|r| {
                clean
                    .strip_prefix(r.prefix.as_clean_path())
                    .map(|rem| (r, rem))
            })
            .ok_or(Pre::NotFound)?;
        if !acl.allows(&self.state.0, &route.prefix) {
            return Err(Pre::Forbidden);
        }
        self.headers.remove(&route.inject_header);
        let Req {
            method,
            uri,
            headers,
            body,
            ..
        } = self;
        Ok(Req {
            method,
            uri,
            headers,
            body,
            state: Routed(route, rem),
        })
    }
}

pub(crate) struct Armed<'r, B> {
    pub(crate) method: Method,
    pub(crate) target: OutboundUrl,
    pub(crate) headers: HeaderMap,
    pub(crate) body: B,
    pub(crate) route: &'r RouteEntry,
}

impl<'r, B> Req<Routed<'r>, B> {
    pub(crate) fn arm(mut self) -> Result<Armed<'r, B>, Post> {
        let Routed(route, rem) = self.state;
        let mut url = route.upstream.as_url().clone();
        url.set_path(&route.upstream_base_path.join(&rem).to_url_path());
        url.set_query(self.uri.query());
        let target = OutboundUrl::new(url).map_err(|_| Post::UpstreamFailed)?;
        for (k, v) in &route.extra_headers {
            self.headers.insert(k.clone(), v.clone());
        }
        let Req {
            method,
            headers,
            body,
            ..
        } = self;
        Ok(Armed {
            method,
            target,
            headers,
            body,
            route,
        })
    }
}

impl<'r, B> Armed<'r, B> {
    pub(crate) fn with_body<B2>(&self, body: B2) -> Armed<'r, B2> {
        let (method, target, headers) = (
            self.method.clone(),
            self.target.clone(),
            self.headers.clone(),
        );
        Armed {
            method,
            target,
            headers,
            body,
            route: self.route,
        }
    }
    pub(crate) fn map_body<B2>(self, f: impl FnOnce(B) -> B2) -> Armed<'r, B2> {
        let Armed {
            method,
            target,
            headers,
            body,
            route,
        } = self;
        Armed {
            method,
            target,
            headers,
            body: f(body),
            route,
        }
    }
}

/// Rejects `401` and `301|302|303|307|308` as `Post` (502); passes `304 Not Modified` through (M4).
pub(crate) fn check_upstream_status(status: StatusCode) -> Result<StatusCode, Post> {
    match status.as_u16() {
        401 => Err(Post::UpstreamUnauthorized),
        301 | 302 | 303 | 307 | 308 => Err(Post::UpstreamRedirect),
        _ => Ok(status),
    }
}

/// Holds `OwnedSemaphorePermit` until the streaming response reaches EOF, errors, or drops (M5).
pub(crate) struct PermitBody<B> {
    inner: B,
    permit: Option<OwnedSemaphorePermit>,
}
impl<B> PermitBody<B> {
    pub(crate) fn new(inner: B, permit: OwnedSemaphorePermit) -> Self {
        Self {
            inner,
            permit: Some(permit),
        }
    }
}
impl<B: Body + Unpin> Body for PermitBody<B> {
    type Data = B::Data;
    type Error = B::Error;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let res = Pin::new(&mut this.inner).poll_frame(cx);
        if matches!(res, Poll::Ready(None | Some(Err(_)))) {
            this.permit = None;
        }
        res
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pub(crate) fn finalize_upstream_response(
    resp: reqwest::Response,
    permit: OwnedSemaphorePermit,
) -> Response<ProxyBody> {
    if let Err(post) = check_upstream_status(resp.status()) {
        return post.into_response();
    }
    let (mut parts, body) = Response::<reqwest::Body>::from(resp).into_parts();
    strip_headers(&mut parts.headers, RESPONSE_STRIP, false);
    let mapped = body.map_err(std::io::Error::other);
    let body = if mapped.is_end_stream() {
        drop(permit);
        mapped.boxed_unsync()
    } else {
        PermitBody::new(mapped, permit).boxed_unsync()
    };
    Response::from_parts(parts, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use std::sync::Arc;
    use tokio::sync::Semaphore;

    fn test_routes() -> Vec<RouteEntry> {
        vec![RouteEntry {
            prefix: RoutePrefix::from_str("/svc").unwrap(),
            credential: CredentialId::from_str("cred").unwrap(),
            upstream: OutboundUrl::from_str("https://up.example.com/base").unwrap(),
            upstream_base_path: CleanPath::parse("/base").unwrap(),
            inject_header: header::AUTHORIZATION,
            extra_headers: vec![(
                HeaderName::from_static("x-broker"),
                HeaderValue::from_static("1"),
            )],
        }]
    }

    #[test]
    fn pipeline_auth_before_route_blocks_traversal_and_strips_headers() {
        let tok = "client-token-0123456789abcdef0123456789";
        let verifier = KeyedVerifier::new([("c1".into(), tok.as_bytes())]).unwrap();
        let routes = test_routes();
        let acl = ClientAcl::new(BTreeMap::from([("c1".into(), ClientRoutes::All)]));

        assert_eq!(
            Req::from_http(Request::builder().uri("/nonexistent").body(()).unwrap())
                .authenticate(&verifier)
                .err(),
            Some(Pre::Unauthorized)
        );
        assert_eq!(
            Req::from_http(
                Request::builder()
                    .method(Method::TRACE)
                    .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                    .uri("/svc/ok")
                    .body(())
                    .unwrap()
            )
            .authenticate(&verifier)
            .err(),
            Some(Pre::MethodNotAllowed)
        );
        for bad in [
            "/svc/%2e%2e/secret",
            "/svc/.%2E/x",
            "/svc/%2e./x",
            "/svc/a%2fb",
            "/svc/..;/secret",
            "/svc/.;/secret",
            "/svc//foo",
        ] {
            let r = Request::builder()
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .uri(bad)
                .body(())
                .unwrap();
            assert_eq!(
                Req::from_http(r)
                    .authenticate(&verifier)
                    .unwrap()
                    .route(&routes, &acl)
                    .err(),
                Some(Pre::BadPath),
                "expected 400 BadPath for {bad}"
            );
        }
        for (req_uri, expected_target) in [
            ("/svc/users/", "https://up.example.com/base/users/"),
            ("/svc/", "https://up.example.com/base/"),
            ("/svc", "https://up.example.com/base"),
        ] {
            let r = Request::builder()
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .uri(req_uri)
                .body(())
                .unwrap();
            let armed = Req::from_http(r)
                .authenticate(&verifier)
                .unwrap()
                .route(&routes, &acl)
                .unwrap()
                .arm()
                .unwrap();
            assert_eq!(armed.target.as_str(), expected_target);
        }
        let r = Request::builder()
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .header(header::HOST, "proxy.local")
            .header(header::CONNECTION, "x-hop")
            .header("x-hop", "drop-me")
            .header("x-forwarded-for", "1.2.3.4")
            .header("x-forwarded-custom", "drop")
            .header(header::FORWARDED, "for=1.2.3.4")
            .header("x-keep", "yes")
            .uri("/svc/items/42?a=1")
            .body(())
            .unwrap();
        let armed = Req::from_http(r)
            .authenticate(&verifier)
            .unwrap()
            .route(&routes, &acl)
            .unwrap()
            .arm()
            .unwrap();
        assert_eq!(
            armed.target.as_str(),
            "https://up.example.com/base/items/42?a=1"
        );
        for gone in [
            "authorization",
            "host",
            "x-hop",
            "x-forwarded-for",
            "x-forwarded-custom",
            "forwarded",
        ] {
            assert!(!armed.headers.contains_key(gone));
        }
        assert_eq!(armed.headers.get("x-keep").unwrap(), "yes");
        assert_eq!(armed.headers.get("x-broker").unwrap(), "1");
    }

    #[test]
    fn status_check_passes_304_and_rejects_redirects() {
        assert_eq!(
            check_upstream_status(StatusCode::NOT_MODIFIED),
            Ok(StatusCode::NOT_MODIFIED)
        );
        for code in [301, 302, 303, 307, 308] {
            assert_eq!(
                check_upstream_status(StatusCode::from_u16(code).unwrap()),
                Err(Post::UpstreamRedirect)
            );
        }
        assert_eq!(
            check_upstream_status(StatusCode::UNAUTHORIZED),
            Err(Post::UpstreamUnauthorized)
        );
    }

    #[tokio::test]
    async fn permit_body_holds_permit_until_eof_or_drop() {
        let sem = Arc::new(Semaphore::new(1));
        let mut body =
            PermitBody::new(full_body("hello"), sem.clone().try_acquire_owned().unwrap());
        assert_eq!(sem.available_permits(), 0);
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            Bytes::from_static(b"hello")
        );
        assert_eq!(sem.available_permits(), 0);
        assert!(body.frame().await.is_none());
        assert_eq!(sem.available_permits(), 1);
    }

    #[test]
    fn clean_path_unreserved_normalization_closes_nested_route_acl_bypass() {
        let tok_user = "user-client-token-0123456789abcdef012345";
        let tok_admin = "admin-client-token-0123456789abcdef01234";
        let verifier = KeyedVerifier::new([
            ("user".into(), tok_user.as_bytes()),
            ("admin".into(), tok_admin.as_bytes()),
        ])
        .unwrap();
        // Longest-prefix sorted order (same as runtime::build_routes).
        let routes = vec![
            RouteEntry {
                prefix: RoutePrefix::from_str("/api/admin").unwrap(),
                credential: CredentialId::from_str("cred").unwrap(),
                upstream: OutboundUrl::from_str("https://up.example.com/admin").unwrap(),
                upstream_base_path: CleanPath::parse("/admin").unwrap(),
                inject_header: header::AUTHORIZATION,
                extra_headers: vec![],
            },
            RouteEntry {
                prefix: RoutePrefix::from_str("/api").unwrap(),
                credential: CredentialId::from_str("cred").unwrap(),
                upstream: OutboundUrl::from_str("https://up.example.com/api").unwrap(),
                upstream_base_path: CleanPath::parse("/api").unwrap(),
                inject_header: header::AUTHORIZATION,
                extra_headers: vec![],
            },
        ];
        let acl = ClientAcl::new(BTreeMap::from([
            (
                "user".into(),
                ClientRoutes::Only(std::collections::BTreeSet::from([RoutePrefix::from_str(
                    "/api",
                )
                .unwrap()])),
            ),
            ("admin".into(), ClientRoutes::All),
        ]));

        // M2: `/api/%61dmin/x` canonicalizes to `/api/admin/x`, matches `/api/admin`, and is 403 for `user`!
        let r_user = Request::builder()
            .header(header::AUTHORIZATION, format!("Bearer {tok_user}"))
            .uri("/api/%61dmin/x")
            .body(())
            .unwrap();
        assert_eq!(
            Req::from_http(r_user)
                .authenticate(&verifier)
                .unwrap()
                .route(&routes, &acl)
                .err(),
            Some(Pre::Forbidden)
        );

        // Authorized `admin` reaches the canonical `/admin/x` target.
        let r_admin = Request::builder()
            .header(header::AUTHORIZATION, format!("Bearer {tok_admin}"))
            .uri("/api/%61dmin/x")
            .body(())
            .unwrap();
        let armed = Req::from_http(r_admin)
            .authenticate(&verifier)
            .unwrap()
            .route(&routes, &acl)
            .unwrap()
            .arm()
            .unwrap();
        assert_eq!(armed.target.as_str(), "https://up.example.com/admin/x");
    }
}
