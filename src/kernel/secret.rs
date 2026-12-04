use std::fmt;

use axum::http::HeaderValue;
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Deserializer};
use thiserror::Error;
use zeroize::Zeroizing;

/// Error returned when an authorization scheme or token cannot form a valid
/// HTTP `Authorization` header value. Deliberately never includes secret data.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("invalid authorization header: {reason}")]
pub struct InvalidAuthHeader {
    pub reason: String,
}

/// Zeroizing wrapper for secret strings (access tokens, refresh tokens, client
/// secrets, authorization codes, PKCE verifiers).
///
/// S1 compile-time proof: deliberately implements NONE of `Debug`, `Display`,
/// or `serde::Serialize`. Any outer struct containing a `SecretString` cannot
/// accidentally `#[derive(Debug)]` or `#[derive(Serialize)]`; secrets can only
/// be accessed through an explicit `.expose_secret()` audit boundary.
pub struct SecretString(secrecy::SecretString);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(secrecy::SecretString::from(value.into()))
    }

    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }

    pub fn is_empty(&self) -> bool {
        self.expose_secret().is_empty()
    }

    pub fn len(&self) -> usize {
        self.expose_secret().len()
    }
}

impl Clone for SecretString {
    fn clone(&self) -> Self {
        Self::new(self.expose_secret())
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(
            self.expose_secret().as_bytes(),
            other.expose_secret().as_bytes(),
        )
    }
}

impl Eq for SecretString {}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<Box<str>> for SecretString {
    fn from(value: Box<str>) -> Self {
        Self(secrecy::SecretString::from(value))
    }
}

impl From<secrecy::SecretString> for SecretString {
    fn from(value: secrecy::SecretString) -> Self {
        Self(value)
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let inner = secrecy::SecretString::deserialize(deserializer)?;
        Ok(Self(inner))
    }
}

/// 32-byte symmetric encryption key (ChaCha20-Poly1305) zeroized on drop,
/// redacted in `Debug`, and deliberately without `Display` or `Serialize`.
pub struct EncryptionKey(SecretBox<[u8; 32]>);

impl EncryptionKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretBox::new(Box::new(bytes)))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.expose_secret()
    }
}

impl Clone for EncryptionKey {
    fn clone(&self) -> Self {
        Self::from_bytes(*self.as_bytes())
    }
}

impl fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for EncryptionKey {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.as_bytes(), other.as_bytes())
    }
}

impl Eq for EncryptionKey {}

/// Pre-validated HTTP `Authorization` header value (e.g. `Bearer <token>`).
///
/// S1 proof witness: can ONLY be constructed inside `crate::kernel` from a
/// validated `StaticSpec` or `TokenSet`, is marked `sensitive` on the inner
/// `HeaderValue`, redacts `Debug`, and implements neither `Display` nor
/// `Serialize`. `boundary::token` receives this directly without ever touching
/// raw `SecretString` values.
#[derive(Clone)]
pub struct AuthorizedHeader(HeaderValue);

impl AuthorizedHeader {
    pub(super) fn from_scheme_and_token(
        scheme: &str,
        token: &SecretString,
    ) -> Result<Self, InvalidAuthHeader> {
        let normalized = validate_auth_scheme(scheme)?;
        if token.is_empty() {
            return Err(InvalidAuthHeader {
                reason: "authorization token must not be empty".to_owned(),
            });
        }

        let formatted = Zeroizing::new(format!("{normalized} {}", token.expose_secret()));
        let mut hv = HeaderValue::from_str(&formatted).map_err(|_| InvalidAuthHeader {
            reason: "authorization header contains invalid HTTP header bytes".to_owned(),
        })?;
        hv.set_sensitive(true);
        Ok(Self(hv))
    }

    pub fn as_header_value(&self) -> &HeaderValue {
        &self.0
    }

    pub fn into_header_value(self) -> HeaderValue {
        self.0
    }
}

impl fmt::Debug for AuthorizedHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for AuthorizedHeader {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for AuthorizedHeader {}

/// Normalizes an HTTP authorization scheme (`""` or case-insensitive `"bearer"`
/// becomes `"Bearer"`; other schemes are trimmed).
pub(super) fn normalize_auth_scheme(scheme: &str) -> String {
    let trimmed = scheme.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("bearer") {
        "Bearer".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Validates and normalizes an authorization scheme for use in an HTTP
/// `Authorization` header.
pub fn validate_auth_scheme(scheme: &str) -> Result<String, InvalidAuthHeader> {
    let trimmed = scheme.trim();
    if trimmed.is_empty() {
        return Err(InvalidAuthHeader {
            reason: "authorization scheme must not be empty".to_owned(),
        });
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(InvalidAuthHeader {
            reason: "authorization scheme must not contain whitespace or control characters"
                .to_owned(),
        });
    }
    if trimmed.eq_ignore_ascii_case("bearer") {
        Ok("Bearer".to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
