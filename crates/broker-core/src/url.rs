//! Validated URL newtypes separating outbound network targets from OAuth
//! redirect URIs and public UI base URLs.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use url::{Host, Url};

use crate::spec::CredentialId;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UrlError {
    #[error("URL must not contain ASCII whitespace or control characters")]
    ControlOrWhitespace,
    #[error("invalid URL: {0}")]
    Parse(#[from] url::ParseError),
    #[error("URL must be hierarchical (cannot be a base URL)")]
    CannotBeABase,
    #[error("URL must include a host")]
    MissingHost,
    #[error("URL must not contain userinfo")]
    UserinfoNotAllowed,
    #[error("URL must not contain a fragment")]
    FragmentNotAllowed,
    #[error("public base URL must not contain a query string")]
    QueryNotAllowed,
    #[error("unsupported URL scheme `{0}` (expected `https` or loopback `http`)")]
    UnsupportedScheme(String),
    #[error("`http://localhost` is disallowed for outbound URLs (use `https://` or `http://127.0.0.1` / `http://[::1]`)")]
    HttpLocalhostDisallowed,
    #[error("plain `http://` is only permitted for loopback targets")]
    InsecureHttpDisallowed,
}

macro_rules! impl_str_traits {
    ($ty:ident) => {
        impl FromStr for $ty {
            type Err = UrlError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }
        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                Self::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
            }
        }
    };
}

fn parse_common(raw: &str) -> Result<Url, UrlError> {
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(UrlError::ControlOrWhitespace);
    }
    let url = Url::parse(raw)?;
    if url.cannot_be_a_base() {
        return Err(UrlError::CannotBeABase);
    }
    if url.host().is_none() {
        return Err(UrlError::MissingHost);
    }
    let has_raw_at = raw
        .split_once("://")
        .and_then(|(_, rest)| rest.split(['/', '?', '#']).next())
        .is_some_and(|auth| auth.contains('@'));
    if !url.username().is_empty() || url.password().is_some() || has_raw_at {
        return Err(UrlError::UserinfoNotAllowed);
    }
    if url.fragment().is_some() || raw.contains('#') {
        return Err(UrlError::FragmentNotAllowed);
    }
    Ok(url)
}

/// Validated outbound HTTP(S) target URL (`https://` or loopback IP literal
/// `127.0.0.1` / `[::1]` over `http://`). Rejects `http://localhost`, userinfo,
/// and fragments.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutboundUrl(Url);

impl OutboundUrl {
    pub fn parse(raw: &str) -> Result<Self, UrlError> {
        let url = parse_common(raw)?;
        match url.scheme() {
            "https" => {}
            "http" => match url.host() {
                Some(Host::Ipv4(ip)) if ip.is_loopback() => {}
                Some(Host::Ipv6(ip)) if ip.is_loopback() => {}
                Some(Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => {
                    return Err(UrlError::HttpLocalhostDisallowed);
                }
                _ => return Err(UrlError::InsecureHttpDisallowed),
            },
            other => return Err(UrlError::UnsupportedScheme(other.to_string())),
        }
        Ok(Self(url))
    }

    pub fn as_url(&self) -> &Url {
        &self.0
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn is_https(&self) -> bool {
        self.0.scheme() == "https"
    }

    pub fn is_loopback_http(&self) -> bool {
        self.0.scheme() == "http"
    }

    /// Normalized `host[:port]` authority matching an HTTP `Host` header.
    pub fn authority(&self) -> String {
        let host = self
            .0
            .host_str()
            .expect("validated OutboundUrl always has a host");
        match self.0.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        }
    }

    /// Origin string (`scheme://authority`).
    pub fn origin(&self) -> String {
        format!("{}://{}", self.0.scheme(), self.authority())
    }

    /// Returns the URL string with any trailing `/` stripped.
    pub fn strip_trailing_slash(&self) -> &str {
        self.0.as_str().trim_end_matches('/')
    }
}
impl_str_traits!(OutboundUrl);

/// Validated OAuth redirect URI (`https://` or RFC 8252 loopback
/// `http://localhost`, `http://127.0.0.1`, `http://[::1]`). Never accepted as
/// an [`OutboundUrl`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectUrl(Url);

impl RedirectUrl {
    pub fn parse(raw: &str) -> Result<Self, UrlError> {
        let url = parse_common(raw)?;
        match url.scheme() {
            "https" => {}
            "http" => match url.host() {
                Some(Host::Ipv4(ip)) if ip.is_loopback() => {}
                Some(Host::Ipv6(ip)) if ip.is_loopback() => {}
                Some(Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => {}
                _ => return Err(UrlError::InsecureHttpDisallowed),
            },
            other => return Err(UrlError::UnsupportedScheme(other.to_string())),
        }
        Ok(Self(url))
    }

    pub fn as_url(&self) -> &Url {
        &self.0
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn is_https(&self) -> bool {
        self.0.scheme() == "https"
    }

    pub fn is_loopback_http(&self) -> bool {
        self.0.scheme() == "http"
    }
}
impl_str_traits!(RedirectUrl);

/// Validated public base URL for the auth UI: wraps [`OutboundUrl`] without
/// query or fragment and with trailing slash stripped.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicBaseUrl(OutboundUrl);

impl PublicBaseUrl {
    pub fn parse(raw: &str) -> Result<Self, UrlError> {
        let mut outbound = OutboundUrl::parse(raw)?;
        if outbound.0.query().is_some() || raw.contains('?') {
            return Err(UrlError::QueryNotAllowed);
        }
        let trimmed = outbound.0.path().trim_end_matches('/').to_string();
        outbound
            .0
            .set_path(if trimmed.is_empty() { "/" } else { &trimmed });
        Ok(Self(outbound))
    }

    pub fn as_outbound(&self) -> &OutboundUrl {
        &self.0
    }

    pub fn as_str(&self) -> &str {
        self.0.strip_trailing_slash()
    }

    pub fn authority(&self) -> String {
        self.0.authority()
    }

    pub fn origin(&self) -> String {
        self.0.origin()
    }

    pub fn is_https(&self) -> bool {
        self.0.is_https()
    }

    pub fn callback_url(&self, id: &CredentialId) -> String {
        format!("{}/auth/callback/{id}", self.as_str())
    }
}
impl_str_traits!(PublicBaseUrl);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbound_url_accepts_https_and_loopback_ips() {
        let https = OutboundUrl::parse("https://Example.COM:443/v1/").unwrap();
        assert!(https.is_https());
        assert!(!https.is_loopback_http());
        assert_eq!(https.authority(), "example.com");
        assert_eq!(https.origin(), "https://example.com");
        assert_eq!(https.strip_trailing_slash(), "https://example.com/v1");

        let v4 = OutboundUrl::parse("http://127.0.0.1:8080/api").unwrap();
        assert!(!v4.is_https());
        assert!(v4.is_loopback_http());
        assert_eq!(v4.authority(), "127.0.0.1:8080");
        assert_eq!(v4.origin(), "http://127.0.0.1:8080");

        let v6 = OutboundUrl::parse("http://[::1]:9000/api").unwrap();
        assert!(v6.is_loopback_http());
        assert_eq!(v6.authority(), "[::1]:9000");
        assert_eq!(v6.origin(), "http://[::1]:9000");

        let v6_default = OutboundUrl::parse("http://[::1]:80/api").unwrap();
        assert_eq!(v6_default.authority(), "[::1]");
    }

    #[test]
    fn outbound_url_rejects_localhost_http_userinfo_fragment_and_other_schemes() {
        assert_eq!(
            OutboundUrl::parse("http://localhost:8080/api").unwrap_err(),
            UrlError::HttpLocalhostDisallowed
        );
        assert_eq!(
            OutboundUrl::parse("http://LOCALHOST/api").unwrap_err(),
            UrlError::HttpLocalhostDisallowed
        );
        assert_eq!(
            OutboundUrl::parse("http://example.com/api").unwrap_err(),
            UrlError::InsecureHttpDisallowed
        );
        assert_eq!(
            OutboundUrl::parse("http://0.0.0.0:8080/api").unwrap_err(),
            UrlError::InsecureHttpDisallowed
        );
        assert_eq!(
            OutboundUrl::parse("https://user:pass@example.com/api").unwrap_err(),
            UrlError::UserinfoNotAllowed
        );
        assert_eq!(
            OutboundUrl::parse("https://@example.com/api").unwrap_err(),
            UrlError::UserinfoNotAllowed
        );
        assert_eq!(
            OutboundUrl::parse("https://example.com/api#frag").unwrap_err(),
            UrlError::FragmentNotAllowed
        );
        assert_eq!(
            OutboundUrl::parse("https://example.com/api#").unwrap_err(),
            UrlError::FragmentNotAllowed
        );
        assert!(matches!(
            OutboundUrl::parse("ftp://example.com/file").unwrap_err(),
            UrlError::UnsupportedScheme(_)
        ));
        assert_eq!(
            OutboundUrl::parse("https://example.com/a\nb").unwrap_err(),
            UrlError::ControlOrWhitespace
        );
    }

    #[test]
    fn redirect_url_accepts_localhost_and_rejects_remote_http() {
        let slack = RedirectUrl::parse("http://localhost:3118/oauth/callback").unwrap();
        assert!(slack.is_loopback_http());
        assert!(!slack.is_https());

        assert!(RedirectUrl::parse("http://127.0.0.1:3118/cb").is_ok());
        assert!(RedirectUrl::parse("http://[::1]:3118/cb").is_ok());
        assert!(RedirectUrl::parse("https://auth.example.com/cb").is_ok());

        assert_eq!(
            RedirectUrl::parse("http://evil.localhost:3118/cb").unwrap_err(),
            UrlError::InsecureHttpDisallowed
        );
        assert_eq!(
            RedirectUrl::parse("http://example.com/cb").unwrap_err(),
            UrlError::InsecureHttpDisallowed
        );
        assert_eq!(
            RedirectUrl::parse("https://user@example.com/cb").unwrap_err(),
            UrlError::UserinfoNotAllowed
        );
        assert_eq!(
            RedirectUrl::parse("https://example.com/cb#top").unwrap_err(),
            UrlError::FragmentNotAllowed
        );
    }

    #[test]
    fn public_base_url_normalizes_and_builds_callback() {
        let cred = CredentialId::parse("github_main").unwrap();

        let root = PublicBaseUrl::parse("https://auth.example.com/").unwrap();
        assert_eq!(root.as_str(), "https://auth.example.com");
        assert_eq!(root.authority(), "auth.example.com");
        assert_eq!(root.origin(), "https://auth.example.com");
        assert!(root.is_https());
        assert_eq!(
            root.callback_url(&cred),
            "https://auth.example.com/auth/callback/github_main"
        );

        let sub = PublicBaseUrl::parse("https://auth.example.com/broker///").unwrap();
        assert_eq!(sub.as_str(), "https://auth.example.com/broker");
        assert_eq!(
            sub.callback_url(&cred),
            "https://auth.example.com/broker/auth/callback/github_main"
        );

        assert_eq!(
            PublicBaseUrl::parse("https://auth.example.com/?a=1").unwrap_err(),
            UrlError::QueryNotAllowed
        );
        assert_eq!(
            PublicBaseUrl::parse("https://auth.example.com?").unwrap_err(),
            UrlError::QueryNotAllowed
        );
        assert_eq!(
            PublicBaseUrl::parse("http://localhost:8092").unwrap_err(),
            UrlError::HttpLocalhostDisallowed
        );
    }

    #[test]
    fn serde_roundtrip_validates() {
        let json =
            serde_json::to_string(&PublicBaseUrl::parse("https://auth.example.com/").unwrap())
                .unwrap();
        assert_eq!(json, "\"https://auth.example.com\"");
        let parsed: PublicBaseUrl = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.as_str(), "https://auth.example.com");

        assert!(serde_json::from_str::<OutboundUrl>("\"http://localhost:8080\"").is_err());
        assert!(serde_json::from_str::<RedirectUrl>("\"http://localhost:3118/cb\"").is_ok());
    }
}
