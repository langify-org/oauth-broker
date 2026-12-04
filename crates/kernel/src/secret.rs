use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use http::header::AUTHORIZATION;
use http::{HeaderMap, HeaderValue};
use rand::rngs::OsRng;
use rand::RngCore as _;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use zeroize::{Zeroize as _, ZeroizeOnDrop, Zeroizing};

/// Error returned when an authorization scheme or token cannot form a valid
/// HTTP `Authorization` header value. Deliberately never includes secret data.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("invalid authorization header: {reason}")]
pub struct InvalidAuthHeader {
    pub reason: String,
}

/// Error returned when a PKCE `code_verifier` violates RFC 7636 §4.1.
/// Deliberately never includes secret data.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("invalid PKCE code verifier: {reason}")]
pub struct InvalidPkceVerifier {
    pub reason: String,
}

/// Zeroizing wrapper for secret strings (access tokens, refresh tokens, client
/// secrets, authorization codes, PKCE verifiers, gateway tokens).
///
/// Compile-time secrecy proof (TCB): deliberately implements NONE of `Debug`,
/// `Display`, or `Serialize`. Any outer struct containing a `SecretString`
/// cannot accidentally `#[derive(Debug)]`, and secrets can only be read through
/// an explicit `.expose_secret()` audit boundary.
///
/// ```compile_fail
/// use oauth_broker_kernel::SecretString;
/// let s = SecretString::new("secret");
/// let _ = format!("{s:?}");
/// ```
///
/// ```compile_fail
/// use oauth_broker_kernel::SecretString;
/// let s = SecretString::new("secret");
/// let _ = format!("{s}");
/// ```
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SecretString {}

impl Clone for SecretString {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_bytes().ct_eq(other.0.as_bytes()))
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
        Self::new(value.into_string())
    }
}

/// 32-byte symmetric encryption key (ChaCha20-Poly1305) zeroized on drop,
/// redacted in `Debug`, and deliberately without `Display` or `Serialize`.
pub struct EncryptionKey([u8; 32]);

impl EncryptionKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for EncryptionKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for EncryptionKey {}

impl Clone for EncryptionKey {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}

impl fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for EncryptionKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for EncryptionKey {}

/// Affine (one-time-use) RFC 7636 PKCE `code_verifier`.
///
/// Deliberately omits `Clone` and `Copy`: generated once when starting an
/// interactive OAuth flow, derives its S256 `code_challenge` inside
/// `kernel::secret` (so authorization URL builders never call `expose_secret`),
/// and is consumed by value via `into_secret()` for token exchange.
///
/// ```compile_fail
/// use oauth_broker_kernel::PkceVerifier;
/// let v = PkceVerifier::generate();
/// let _dup = v.clone();
/// ```
pub struct PkceVerifier(SecretString);

impl PkceVerifier {
    pub const MIN_LEN: usize = 43;
    pub const MAX_LEN: usize = 128;

    /// Generates a cryptographically random 256-bit RFC 7636 `code_verifier`
    /// encoded as 43 unpadded URL-safe base64 characters.
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(bytes.as_mut());
        let encoded = URL_SAFE_NO_PAD.encode(bytes.as_slice());
        Self(SecretString::new(encoded))
    }

    /// Validates and wraps a caller-supplied RFC 7636 §4.1 `code_verifier`.
    pub fn new(value: impl Into<SecretString>) -> Result<Self, InvalidPkceVerifier> {
        let secret = value.into();
        let raw = secret.expose_secret();
        if raw.len() < Self::MIN_LEN || raw.len() > Self::MAX_LEN {
            return Err(InvalidPkceVerifier {
                reason: format!(
                    "length must be between {} and {} bytes",
                    Self::MIN_LEN,
                    Self::MAX_LEN
                ),
            });
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
        {
            return Err(InvalidPkceVerifier {
                reason: "may only contain RFC 7636 unreserved ASCII characters [A-Za-z0-9-._~]"
                    .to_owned(),
            });
        }
        Ok(Self(secret))
    }

    /// Computes the RFC 7636 §4.2 `S256` `code_challenge`:
    /// `BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))` without padding.
    pub fn s256_challenge(&self) -> String {
        let digest = Sha256::digest(self.0.expose_secret().as_bytes());
        URL_SAFE_NO_PAD.encode(digest)
    }

    /// Consumes this affine verifier by value to supply `code_verifier` during
    /// OAuth 2.1 authorization code exchange.
    pub fn into_secret(self) -> SecretString {
        self.0
    }
}

impl ZeroizeOnDrop for PkceVerifier {}

impl fmt::Debug for PkceVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for PkceVerifier {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for PkceVerifier {}

/// Affine (one-time-use) pre-validated HTTP `Authorization` header value
/// (e.g. `Bearer <token>`).
///
/// Compile-time security witness (TCB):
/// - Deliberately omits `Clone`, `Copy`, `Display`, and `Serialize`.
/// - Redacts `Debug` as `"[REDACTED]"`.
/// - Constructible ONLY inside `oauth-broker-kernel` via
///   `StaticSpec::dispense_header` or `TokenSet::to_authorized_header`.
/// - Marked `sensitive` on the inner `http::HeaderValue`.
/// - Can ONLY be unwrapped by moving `self` into `into_header_value(self)`
///   (exclusively for outbound upstream HTTPS requests in `oauth-broker-proxy`).
///
/// ```compile_fail
/// use oauth_broker_kernel::{SecretString, StaticSpec};
/// let spec = StaticSpec::new("Bearer", SecretString::new("tok")).unwrap();
/// let h = spec.dispense_header();
/// let _dup = h.clone();
/// ```
///
/// ```compile_fail
/// use oauth_broker_kernel::{SecretString, StaticSpec};
/// let spec = StaticSpec::new("Bearer", SecretString::new("tok")).unwrap();
/// let h = spec.dispense_header();
/// let _first = h.into_header_value();
/// let _second = h.into_header_value();
/// ```
pub struct AuthorizedHeader(HeaderValue);

impl AuthorizedHeader {
    pub(crate) fn from_scheme_and_token(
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

    /// Consumes this affine header witness by value, returning the sensitive
    /// `http::HeaderValue` for attachment to a single outbound upstream request.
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
        bool::from(self.0.as_bytes().ct_eq(other.0.as_bytes()))
    }
}

impl Eq for AuthorizedHeader {}

/// Shared inbound bearer token protecting the reverse proxy gateway listener.
///
/// Zeroizes on drop, redacts `Debug`, omits `Display`/`Serialize`, and verifies
/// incoming HTTP requests in constant time while rejecting duplicate
/// `Authorization` headers.
#[derive(Clone, PartialEq, Eq)]
pub struct GatewayToken {
    expected_header: SecretString,
}

impl GatewayToken {
    /// Validates a non-empty gateway bearer token and constructs a `GatewayToken`.
    pub fn new(token: SecretString) -> Result<Self, InvalidAuthHeader> {
        let raw = token.expose_secret();
        if raw.is_empty() {
            return Err(InvalidAuthHeader {
                reason: "gateway bearer token must not be empty".to_owned(),
            });
        }
        if raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(InvalidAuthHeader {
                reason: "gateway bearer token must not contain whitespace or control characters"
                    .to_owned(),
            });
        }

        let mut formatted = Zeroizing::new(format!("Bearer {raw}"));
        if HeaderValue::from_str(&formatted).is_err() {
            return Err(InvalidAuthHeader {
                reason: "gateway bearer token contains invalid HTTP header bytes".to_owned(),
            });
        }
        let expected_header = SecretString::new(std::mem::take(&mut *formatted));
        Ok(Self { expected_header })
    }

    /// Verifies that `headers` contains **strictly one** `Authorization` header
    /// equal to `"Bearer <token>"` using constant-time byte comparison.
    pub fn verify_authorization_header(&self, headers: &HeaderMap) -> bool {
        let mut iter = headers.get_all(AUTHORIZATION).iter();
        let Some(first) = iter.next() else {
            return false;
        };
        if iter.next().is_some() {
            return false;
        }
        bool::from(
            first
                .as_bytes()
                .ct_eq(self.expected_header.expose_secret().as_bytes()),
        )
    }
}

impl ZeroizeOnDrop for GatewayToken {}

impl fmt::Debug for GatewayToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Normalizes an HTTP authorization scheme (`""` or case-insensitive `"bearer"`
/// becomes `"Bearer"`; other schemes are trimmed).
pub(crate) fn normalize_auth_scheme(scheme: &str) -> String {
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
