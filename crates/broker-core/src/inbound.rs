//! Separation-logic destructive linear splitting of inbound proxy requests:
//!
//! `http::Request<B> ⊸ InboundAuthSlot ⊗ HopStrippedReq<B>`
//!
//! Inbound `Authorization`, `Host`, RFC 9110 hop-by-hop headers, any
//! `Connection`-nominated headers, and the matched route's credential
//! injection header are physically stripped BEFORE [`HopStrippedReq`] exists.
//! Constructing an [`ArmedRequest`] requires consuming a linear [`GatewayProof`]
//! minted exclusively by constant-time [`KeyedVerifier`] verification.

use std::fmt;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Uri};
use thiserror::Error;
use zeroize::Zeroizing;

#[allow(unused_imports)]
use crate::secret::KeyedVerifier;
#[allow(unused_imports)]
use crate::url::OutboundUrl;

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-connection",
];

/// Structural errors from splitting an inbound proxy HTTP request.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InboundError {
    #[error("HTTP method `{0}` is not allowed by the proxy")]
    MethodNotAllowed(Method),
}

/// Opaque 401 rejection returned when inbound client authentication fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("unauthorized")]
pub struct Reject401;

/// Linear, non-cloneable slot holding the extracted inbound proxy bearer token.
///
/// Consumed by value on verification; its heap buffer is zeroized on drop.
pub struct InboundAuthSlot {
    token: Option<Zeroizing<Vec<u8>>>,
}

impl InboundAuthSlot {
    #[allow(dead_code)]
    pub(crate) fn verify(self, verifier: &KeyedVerifier) -> Result<GatewayProof, Reject401> {
        let Some(token) = self.token else {
            return Err(Reject401);
        };
        let client_idx = verifier.verify(&token).ok_or(Reject401)?;
        Ok(GatewayProof { client_idx })
    }
}

impl fmt::Debug for InboundAuthSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InboundAuthSlot([redacted])")
    }
}

/// Linear capability proof that an inbound request authenticated as
/// `client_idx`. Cannot be forged or cloned.
#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct GatewayProof {
    client_idx: usize,
}

#[allow(dead_code)]
impl GatewayProof {
    pub(crate) fn client_idx(&self) -> usize {
        self.client_idx
    }
}

/// Inbound HTTP request structurally guaranteed to be free of `Authorization`,
/// `Host`, hop-by-hop headers, `Connection`-nominated headers, and the matched
/// route's credential injection header.
#[derive(Debug)]
pub struct HopStrippedReq<B> {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: B,
}

impl<B> HopStrippedReq<B> {
    pub fn method(&self) -> &Method {
        &self.method
    }

    pub fn uri(&self) -> &Uri {
        &self.uri
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Consumes a verified [`GatewayProof`] and this clean request to produce
    /// an outbound-ready [`ArmedRequest`].
    #[allow(dead_code)]
    pub(crate) fn arm(
        mut self,
        proof: GatewayProof,
        target: OutboundUrl,
        extra_headers: &[(HeaderName, HeaderValue)],
    ) -> ArmedRequest<B> {
        for (name, value) in extra_headers {
            self.headers.insert(name.clone(), value.clone());
        }
        ArmedRequest {
            method: self.method,
            target,
            headers: self.headers,
            body: self.body,
            client_idx: proof.client_idx,
        }
    }
}

/// Authenticated, stripped, and route-targeted request ready for outbound
/// credential injection inside `broker-core`.
#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct ArmedRequest<B> {
    method: Method,
    target: OutboundUrl,
    headers: HeaderMap,
    body: B,
    client_idx: usize,
}

#[allow(dead_code)]
impl<B> ArmedRequest<B> {
    pub(crate) fn method(&self) -> &Method {
        &self.method
    }

    pub(crate) fn target(&self) -> &OutboundUrl {
        &self.target
    }

    pub(crate) fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub(crate) fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    pub(crate) fn client_idx(&self) -> usize {
        self.client_idx
    }

    pub(crate) fn body(&self) -> &B {
        &self.body
    }

    pub(crate) fn map_body<B2>(self, f: impl FnOnce(B) -> B2) -> ArmedRequest<B2> {
        ArmedRequest {
            method: self.method,
            target: self.target,
            headers: self.headers,
            body: f(self.body),
            client_idx: self.client_idx,
        }
    }

    pub(crate) fn clone_with_body<B2>(&self, body: B2) -> ArmedRequest<B2> {
        ArmedRequest {
            method: self.method.clone(),
            target: self.target.clone(),
            headers: self.headers.clone(),
            body,
            client_idx: self.client_idx,
        }
    }

    pub(crate) fn into_parts(self) -> (Method, OutboundUrl, HeaderMap, B) {
        (self.method, self.target, self.headers, self.body)
    }
}

/// Destructively splits an inbound HTTP request into a linear
/// [`InboundAuthSlot`] and a sanitized [`HopStrippedReq`].
pub fn split_inbound<B>(
    req: Request<B>,
    extra_strip: &[HeaderName],
) -> Result<(InboundAuthSlot, HopStrippedReq<B>), InboundError> {
    if matches!(*req.method(), Method::TRACE | Method::CONNECT) {
        return Err(InboundError::MethodNotAllowed(req.method().clone()));
    }

    let (mut parts, body) = req.into_parts();

    // Extract single Bearer token before stripping all Authorization headers.
    let token = extract_single_bearer(&parts.headers);

    // Collect every header name nominated in `Connection` before stripping.
    let mut nominated = Vec::new();
    for val in parts.headers.get_all(header::CONNECTION) {
        for raw_token in val.as_bytes().split(|&b| b == b',') {
            let trimmed = trim_ascii_ows(raw_token);
            if !trimmed.is_empty() {
                if let Ok(name) = HeaderName::from_bytes(trimmed) {
                    nominated.push(name);
                }
            }
        }
    }

    // Physically strip inbound auth, Host, hop-by-hop, Connection-nominated,
    // and route-specific injection headers.
    parts.headers.remove(header::AUTHORIZATION);
    parts.headers.remove(header::HOST);
    for &hdr in HOP_BY_HOP_HEADERS {
        parts.headers.remove(hdr);
    }
    for hdr in &nominated {
        parts.headers.remove(hdr);
    }
    for hdr in extra_strip {
        parts.headers.remove(hdr);
    }

    let auth_slot = InboundAuthSlot { token };
    let clean = HopStrippedReq {
        method: parts.method,
        uri: parts.uri,
        headers: parts.headers,
        body,
    };
    Ok((auth_slot, clean))
}

fn extract_single_bearer(headers: &HeaderMap) -> Option<Zeroizing<Vec<u8>>> {
    let mut iter = headers.get_all(header::AUTHORIZATION).iter();
    let first = iter.next()?;
    // Reject ambiguous duplicate Authorization headers.
    if iter.next().is_some() {
        return None;
    }
    let bytes = first.as_bytes();
    if bytes.len() <= 7 || !bytes[..7].eq_ignore_ascii_case(b"bearer ") {
        return None;
    }
    let token = &bytes[7..];
    if token.is_empty() || token.iter().any(|&b| b <= 0x20 || b >= 0x7f) {
        return None;
    }
    Some(Zeroizing::new(token.to_vec()))
}

fn trim_ascii_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first == b' ' || first == b'\t' {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last == b' ' || last == b'\t' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_trace_and_connect() {
        let trace = Request::builder()
            .method(Method::TRACE)
            .uri("/api/items")
            .body(())
            .unwrap();
        assert_eq!(
            split_inbound(trace, &[]).unwrap_err(),
            InboundError::MethodNotAllowed(Method::TRACE)
        );

        let connect = Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .body(())
            .unwrap();
        assert_eq!(
            split_inbound(connect, &[]).unwrap_err(),
            InboundError::MethodNotAllowed(Method::CONNECT)
        );
    }

    #[test]
    fn strips_auth_host_hop_by_hop_connection_nominated_and_extra_headers() {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/test?q=1")
            .header(header::AUTHORIZATION, "Bearer gw-token-1")
            .header(header::HOST, "proxy.local:8090")
            .header(header::CONNECTION, "keep-alive, x-hop-custom, X-Secret-Hop")
            .header("keep-alive", "timeout=5")
            .header("proxy-connection", "keep-alive")
            .header(header::PROXY_AUTHORIZATION, "Basic foo")
            .header(header::TE, "trailers")
            .header(header::TRANSFER_ENCODING, "chunked")
            .header(header::UPGRADE, "h2c")
            .header("x-hop-custom", "strip-me")
            .header("x-secret-hop", "strip-me-too")
            .header("x-api-key", "spoofed-attacker-key")
            .header("x-client-keep", "preserve-me")
            .body("payload")
            .unwrap();

        let (slot, clean) = split_inbound(req, &[HeaderName::from_static("x-api-key")]).unwrap();

        assert_eq!(format!("{slot:?}"), "InboundAuthSlot([redacted])");
        assert_eq!(clean.method(), &Method::POST);
        assert_eq!(clean.uri(), "/api/v1/test?q=1");

        // All sensitive / hop-by-hop / nominated / extra_strip headers are physically gone.
        for forbidden in [
            "authorization",
            "host",
            "connection",
            "keep-alive",
            "proxy-connection",
            "proxy-authorization",
            "te",
            "transfer-encoding",
            "upgrade",
            "x-hop-custom",
            "x-secret-hop",
            "x-api-key",
        ] {
            assert!(
                !clean.headers().contains_key(forbidden),
                "header `{forbidden}` should have been stripped"
            );
        }
        assert_eq!(clean.headers().get("x-client-keep").unwrap(), "preserve-me");

        let verifier = KeyedVerifier::new([b"other".as_slice(), b"gw-token-1".as_slice()]).unwrap();
        let proof = slot.verify(&verifier).unwrap();
        assert_eq!(proof.client_idx(), 1);

        let target = OutboundUrl::parse("https://upstream.example.com/v1/test?q=1").unwrap();
        let armed = clean.arm(
            proof,
            target.clone(),
            &[(
                HeaderName::from_static("x-broker-extra"),
                HeaderValue::from_static("ok"),
            )],
        );
        assert_eq!(armed.client_idx(), 1);
        assert_eq!(armed.target(), &target);
        assert_eq!(armed.headers().get("x-broker-extra").unwrap(), "ok");
        assert_eq!(armed.headers().get("x-client-keep").unwrap(), "preserve-me");
    }

    #[test]
    fn duplicate_or_non_bearer_authorization_rejected_but_still_stripped() {
        let mut req = Request::builder()
            .method(Method::GET)
            .uri("/api")
            .body(())
            .unwrap();
        req.headers_mut().append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer valid-token"),
        );
        req.headers_mut().append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer second-token"),
        );

        let (slot, clean) = split_inbound(req, &[]).unwrap();
        assert!(!clean.headers().contains_key(header::AUTHORIZATION));

        let verifier = KeyedVerifier::single(b"valid-token").unwrap();
        assert_eq!(slot.verify(&verifier).unwrap_err(), Reject401);
    }

    #[test]
    fn wrong_token_or_missing_header_returns_401() {
        let verifier = KeyedVerifier::single(b"expected").unwrap();

        let missing = Request::builder()
            .method(Method::GET)
            .uri("/")
            .body(())
            .unwrap();
        let (slot, _) = split_inbound(missing, &[]).unwrap();
        assert_eq!(slot.verify(&verifier).unwrap_err(), Reject401);

        let wrong = Request::builder()
            .method(Method::GET)
            .uri("/")
            .header(header::AUTHORIZATION, "Bearer nope")
            .body(())
            .unwrap();
        let (slot, _) = split_inbound(wrong, &[]).unwrap();
        assert_eq!(slot.verify(&verifier).unwrap_err(), Reject401);

        let basic = Request::builder()
            .method(Method::GET)
            .uri("/")
            .header(header::AUTHORIZATION, "Basic dXNlcjpwYXNz")
            .body(())
            .unwrap();
        let (slot, clean) = split_inbound(basic, &[]).unwrap();
        assert!(!clean.headers().contains_key(header::AUTHORIZATION));
        assert_eq!(slot.verify(&verifier).unwrap_err(), Reject401);
    }
}
