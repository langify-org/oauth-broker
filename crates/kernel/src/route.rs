use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use http::{HeaderMap, HeaderName, HeaderValue};
use thiserror::Error;
use url::Url;

use crate::error::ConfigError;
use crate::id::CredentialId;
use crate::secret::GatewayToken;

pub const DEFAULT_PROXY_CONNECT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_PROXY_CONNECT_TIMEOUT: Duration =
    Duration::from_secs(DEFAULT_PROXY_CONNECT_TIMEOUT_SECS);
pub const DEFAULT_STRIP_WWW_AUTHENTICATE: bool = true;

/// Error returned when a raw string fails `RoutePrefix` validation.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("invalid route prefix '{value}': {reason}")]
pub struct InvalidRoutePrefix {
    pub value: String,
    pub reason: String,
}

/// Error returned when a `RouteSpec` or `RouteTable` violates proxy routing invariants.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum InvalidRoute {
    #[error("invalid upstream URL for route '{prefix}': {reason}")]
    InvalidUpstream { prefix: String, reason: String },

    #[error("route '{prefix}' forbids extra header '{header}'")]
    ForbiddenHeader { prefix: String, header: String },

    #[error("duplicate route prefix '{prefix}'")]
    DuplicatePrefix { prefix: String },
}

/// Validated HTTP route prefix (e.g. `"/"`, `"/google/drive"`).
///
/// Invariants enforced by construction:
/// - Starts with `'/'`.
/// - Has no trailing `'/'` unless it is `"/"`.
/// - Contains no empty segments (`"//"`), no `".."`, and no `"."` segments.
/// - Contains no `'?'`, `'#'`, `'\\'`, whitespace, or control characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RoutePrefix(String);

impl RoutePrefix {
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidRoutePrefix> {
        let value = value.into();
        Self::validate(&value)?;
        Ok(Self(value))
    }

    pub fn validate(value: &str) -> Result<(), InvalidRoutePrefix> {
        let err = |reason: &str| InvalidRoutePrefix {
            value: value.to_owned(),
            reason: reason.to_owned(),
        };

        if value.is_empty() {
            return Err(err("must not be empty"));
        }
        if !value.starts_with('/') {
            return Err(err("must start with '/'"));
        }
        if value.len() > 1 && value.ends_with('/') {
            return Err(err("must not end with '/' unless it is '/'"));
        }
        if value.contains("//") {
            return Err(err("must not contain empty path segments ('//')"));
        }
        if value.contains("..") {
            return Err(err("must not contain '..'"));
        }
        if value
            .chars()
            .any(|c| matches!(c, '?' | '#' | '\\') || c.is_whitespace() || c.is_control())
        {
            return Err(err(
                "must not contain '?', '#', '\\', whitespace, or control characters",
            ));
        }
        if value.split('/').skip(1).any(|seg| seg == ".") || contains_traversal_segment(value) {
            return Err(err("must not contain dot or traversal path segments"));
        }

        Ok(())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_root(&self) -> bool {
        self.0 == "/"
    }

    /// Matches `path` against this prefix on exact or path-segment boundaries.
    ///
    /// Returns the unmatched suffix:
    /// - `Some("")` for an exact match (including `"/"` matching `"/"`),
    /// - `Some("/...")` for a subpath match (always starts with `'/'`),
    /// - `None` for non-matching or sibling paths (e.g. `"/google/driver"` against `"/google/drive"`).
    pub fn strip_from<'a>(&self, path: &'a str) -> Option<&'a str> {
        if !path.starts_with('/') {
            return None;
        }
        if self.is_root() {
            if path == "/" {
                Some("")
            } else {
                Some(path)
            }
        } else {
            let rest = path.strip_prefix(self.0.as_str())?;
            if rest.is_empty() || rest.starts_with('/') {
                Some(rest)
            } else {
                None
            }
        }
    }
}

impl fmt::Display for RoutePrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for RoutePrefix {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RoutePrefix {
    type Error = InvalidRoutePrefix;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for RoutePrefix {
    type Error = InvalidRoutePrefix;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl FromStr for RoutePrefix {
    type Err = InvalidRoutePrefix;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// Fail-closed inbound authentication mode for the reverse proxy listener.
///
/// Deliberately omits `Default` so callers must explicitly choose either
/// bearer-token authentication or opt-in unauthenticated mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GatewayAuthMode {
    Bearer(GatewayToken),
    Unauthenticated,
}

impl GatewayAuthMode {
    /// Verifies inbound proxy request headers according to the configured mode.
    pub fn verify_request_headers(&self, headers: &HeaderMap) -> bool {
        match self {
            Self::Bearer(token) => token.verify_authorization_header(headers),
            Self::Unauthenticated => true,
        }
    }

    pub fn is_authenticated(&self) -> bool {
        matches!(self, Self::Bearer(_))
    }
}

/// Transport and authentication settings for the streaming HTTP/SSE reverse proxy.
///
/// Note that streaming SSE responses may remain open indefinitely, so
/// `request_timeout` defaults to `None` while `connect_timeout` defaults to 10s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxySettings {
    pub auth: GatewayAuthMode,
    pub connect_timeout: Duration,
    pub request_timeout: Option<Duration>,
    pub strip_www_authenticate: bool,
}

impl ProxySettings {
    pub fn new(auth: GatewayAuthMode) -> Self {
        Self {
            auth,
            connect_timeout: DEFAULT_PROXY_CONNECT_TIMEOUT,
            request_timeout: None,
            strip_www_authenticate: DEFAULT_STRIP_WWW_AUTHENTICATE,
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.connect_timeout.is_zero() {
            return Err(ConfigError::InvalidValue {
                field: "proxy.connect_timeout_secs".to_owned(),
                message: "must be greater than zero".to_owned(),
            });
        }
        if let Some(timeout) = self.request_timeout {
            if timeout.is_zero() {
                return Err(ConfigError::InvalidValue {
                    field: "proxy.request_timeout_secs".to_owned(),
                    message: "must be greater than zero when specified".to_owned(),
                });
            }
        }
        Ok(())
    }
}

/// Returns `true` if `name` is an RFC 9110 §7.6.1 / HTTP hop-by-hop header
/// that proxies must not forward verbatim.
pub fn is_hop_by_hop_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// Returns `true` if `name` is forbidden in static route `extra_headers`
/// (`authorization`, `host`, `content-length`, or any hop-by-hop header).
pub fn is_forbidden_route_header(name: &HeaderName) -> bool {
    matches!(name.as_str(), "authorization" | "host" | "content-length")
        || is_hop_by_hop_header(name)
}

/// Validated reverse proxy route specification.
///
/// Private fields enforce that every `RouteSpec` was constructed through
/// `RouteSpec::new`, proving that `upstream` is a clean `http`/`https` URL
/// without query/fragment/userinfo and that `extra_headers` never overrides
/// `Authorization`, `Host`, `Content-Length`, or hop-by-hop headers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteSpec {
    prefix: RoutePrefix,
    credential: CredentialId,
    upstream: Url,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
    strip_www_authenticate: bool,
}

impl RouteSpec {
    pub fn new(
        prefix: RoutePrefix,
        credential: CredentialId,
        upstream: Url,
        extra_headers: Vec<(HeaderName, HeaderValue)>,
        strip_www_authenticate: bool,
    ) -> Result<Self, InvalidRoute> {
        validate_upstream_url(&prefix, &upstream)?;
        for (name, _) in &extra_headers {
            if is_forbidden_route_header(name) {
                return Err(InvalidRoute::ForbiddenHeader {
                    prefix: prefix.as_str().to_owned(),
                    header: name.as_str().to_owned(),
                });
            }
        }

        Ok(Self {
            prefix,
            credential,
            upstream,
            extra_headers,
            strip_www_authenticate,
        })
    }

    pub fn prefix(&self) -> &RoutePrefix {
        &self.prefix
    }

    pub fn credential(&self) -> &CredentialId {
        &self.credential
    }

    pub fn upstream(&self) -> &Url {
        &self.upstream
    }

    pub fn extra_headers(&self) -> &[(HeaderName, HeaderValue)] {
        &self.extra_headers
    }

    pub fn strip_www_authenticate(&self) -> bool {
        self.strip_www_authenticate
    }

    fn build_upstream_url(&self, remainder: &str, query: Option<&str>) -> Url {
        let mut target = self.upstream.clone();
        if !remainder.is_empty() {
            let base = target.path().trim_end_matches('/');
            let joined = format!("{base}{remainder}");
            target.set_path(&joined);
        }
        target.set_query(query.filter(|q| !q.is_empty()));
        target.set_fragment(None);
        target
    }
}

/// Pre-sorted, longest-prefix-first reverse proxy routing table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteTable {
    routes: Vec<RouteSpec>,
}

impl RouteTable {
    pub fn empty() -> Self {
        Self { routes: Vec::new() }
    }

    /// Validates uniqueness of route prefixes and sorts routes longest-prefix-first
    /// (breaking equal-length ties lexicographically for deterministic ordering).
    pub fn new(mut routes: Vec<RouteSpec>) -> Result<Self, InvalidRoute> {
        let mut seen = BTreeSet::new();
        for route in &routes {
            if !seen.insert(route.prefix().clone()) {
                return Err(InvalidRoute::DuplicatePrefix {
                    prefix: route.prefix().as_str().to_owned(),
                });
            }
        }

        routes.sort_by(|a, b| {
            b.prefix()
                .as_str()
                .len()
                .cmp(&a.prefix().as_str().len())
                .then_with(|| a.prefix().as_str().cmp(b.prefix().as_str()))
        });

        Ok(Self { routes })
    }

    pub fn routes(&self) -> &[RouteSpec] {
        &self.routes
    }

    pub fn len(&self) -> usize {
        self.routes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Resolves an incoming HTTP request `(path, query)` against the longest
    /// matching route prefix and computes the rewritten upstream target URL.
    ///
    /// Returns `None` if `path` is malformed, attempts path traversal (raw or
    /// percent-encoded `.` / `..` segments or backslashes), or does not match
    /// any configured route on a path-segment boundary.
    pub fn resolve(&self, path: &str, query: Option<&str>) -> Option<(&RouteSpec, Url)> {
        if !is_safe_request_path(path) {
            return None;
        }

        for route in &self.routes {
            if let Some(remainder) = route.prefix().strip_from(path) {
                let target = route.build_upstream_url(remainder, query);
                return Some((route, target));
            }
        }
        None
    }
}

fn validate_upstream_url(prefix: &RoutePrefix, url: &Url) -> Result<(), InvalidRoute> {
    let err = |reason: String| InvalidRoute::InvalidUpstream {
        prefix: prefix.as_str().to_owned(),
        reason,
    };

    if !matches!(url.scheme(), "http" | "https") {
        return Err(err(format!(
            "must use http or https scheme, got '{}'",
            url.scheme()
        )));
    }
    if url.host_str().is_none() {
        return Err(err("must include a host".to_owned()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(err("must not contain embedded userinfo".to_owned()));
    }
    if url.query().is_some() {
        return Err(err("must not contain a query string".to_owned()));
    }
    if url.fragment().is_some() {
        return Err(err("must not contain a fragment".to_owned()));
    }
    Ok(())
}

fn is_safe_request_path(path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    if path
        .bytes()
        .any(|b| matches!(b, b'?' | b'#' | b'\\') || b.is_ascii_control())
    {
        return false;
    }
    !contains_traversal_segment(path)
}

/// Detects raw or percent-encoded `.` / `..` segments (including across
/// percent-encoded slash `%2f` or backslash `%5c` separators) without modifying
/// the original path.
fn contains_traversal_segment(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut i = 0usize;
    let mut seg = Vec::with_capacity(16);

    while i < bytes.len() {
        if let Some((decoded, advance)) = decode_pct_or_byte(bytes, i) {
            if decoded == b'/' || decoded == b'\\' {
                if seg.as_slice() == b"." || seg.as_slice() == b".." {
                    return true;
                }
                seg.clear();
            } else {
                // Only need to track up to 3 bytes since "." and ".." are <= 2 bytes.
                if seg.len() < 3 {
                    seg.push(decoded);
                }
            }
            i += advance;
        } else {
            // Raw '%' not forming a valid %XX escape cannot be a dot segment.
            if seg.len() < 3 {
                seg.push(bytes[i]);
            }
            i += 1;
        }
    }

    seg.as_slice() == b"." || seg.as_slice() == b".."
}

fn decode_pct_or_byte(bytes: &[u8], idx: usize) -> Option<(u8, usize)> {
    let b = bytes[idx];
    if b == b'%' {
        if idx + 2 < bytes.len() {
            let hi = hex_val(bytes[idx + 1])?;
            let lo = hex_val(bytes[idx + 2])?;
            return Some(((hi << 4) | lo, 3));
        }
        return None;
    }
    Some((b, 1))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
