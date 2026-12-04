use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::Url;

use crate::error::ConfigError;

/// Validated credential identifier.
///
/// Allowed characters: ASCII lowercase letters (`a-z`), digits (`0-9`),
/// hyphens (`-`), and underscores (`_`), starting with an ASCII lowercase
/// letter or digit, length 1..=64. Safe for use as both a filename stem and
/// a URL path segment.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct CredentialId(String);

impl CredentialId {
    pub const MAX_LEN: usize = 64;

    pub fn new(value: impl Into<String>) -> Result<Self, ConfigError> {
        let value = value.into();
        Self::validate(&value)?;
        Ok(Self(value))
    }

    pub fn validate(value: &str) -> Result<(), ConfigError> {
        if value.is_empty() {
            return Err(ConfigError::InvalidCredentialId {
                value: value.to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        if value.len() > Self::MAX_LEN {
            return Err(ConfigError::InvalidCredentialId {
                value: value.to_owned(),
                reason: format!("exceeds maximum length of {} bytes", Self::MAX_LEN),
            });
        }
        let bytes = value.as_bytes();
        if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
            return Err(ConfigError::InvalidCredentialId {
                value: value.to_owned(),
                reason: "must start with a lowercase ASCII letter or digit".to_owned(),
            });
        }
        if !bytes
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        {
            return Err(ConfigError::InvalidCredentialId {
                value: value.to_owned(),
                reason: "may only contain lowercase ASCII letters, digits, '-', and '_'".to_owned(),
            });
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CredentialId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for CredentialId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for CredentialId {
    type Error = ConfigError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for CredentialId {
    type Error = ConfigError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl FromStr for CredentialId {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl<'de> Deserialize<'de> for CredentialId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        CredentialId::new(raw).map_err(serde::de::Error::custom)
    }
}

/// Wrapper around `secrecy::SecretString` whose `Debug` and `Display`
/// implementations always emit `[REDACTED]`.
///
/// Deliberately does NOT implement `serde::Serialize` directly so secrets
/// cannot be accidentally serialized into status views or HTTP logs;
/// persistence structs opt in explicitly via `serde_secret`.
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

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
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

/// 32-byte symmetric encryption key (ChaCha20-Poly1305) zeroized on drop and
/// always redacted in `Debug` / `Display`.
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

impl fmt::Display for EncryptionKey {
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

mod serde_secret {
    use super::*;

    pub fn serialize<S>(secret: &SecretString, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(secret.expose_secret())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<SecretString, D::Error>
    where
        D: Deserializer<'de>,
    {
        SecretString::deserialize(deserializer)
    }
}

mod serde_secret_opt {
    use super::*;

    pub fn serialize<S>(secret: &Option<SecretString>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match secret {
            Some(s) => serializer.serialize_some(s.expose_secret()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<SecretString>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<SecretString>::deserialize(deserializer)
    }
}

fn default_token_type() -> String {
    "Bearer".to_owned()
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::<T>::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSet {
    #[serde(with = "serde_secret")]
    pub access_token: SecretString,
    #[serde(default, with = "serde_secret_opt")]
    pub refresh_token: Option<SecretString>,
    #[serde(default = "default_token_type")]
    pub token_type: String,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub scopes: Vec<String>,
}

impl TokenSet {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|exp| now >= exp)
    }

    pub fn needs_refresh(&self, now: DateTime<Utc>, margin: Duration) -> bool {
        self.expires_at.is_some_and(|exp| now + margin >= exp)
    }

    /// Formats the HTTP `Authorization` header value (e.g. `Bearer <token>`).
    pub fn authorization_header_value(&self) -> SecretString {
        let trimmed = self.token_type.trim();
        let scheme = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("bearer") {
            "Bearer"
        } else {
            trimmed
        };
        SecretString::new(format!("{scheme} {}", self.access_token.expose_secret()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredClient {
    pub client_id: String,
    #[serde(default, with = "serde_secret_opt")]
    pub client_secret: Option<SecretString>,
    pub redirect_uri: String,
    pub registered_at: DateTime<Utc>,
}

/// RFC 8414 Authorization Server Metadata (also compatible with OIDC discovery
/// and manually configured OAuth endpoints).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthServerMetadata {
    #[serde(default)]
    pub issuer: Option<Url>,
    pub authorization_endpoint: Url,
    pub token_endpoint: Url,
    #[serde(default)]
    pub registration_endpoint: Option<Url>,
    #[serde(default)]
    pub revocation_endpoint: Option<Url>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub scopes_supported: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub code_challenge_methods_supported: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub token_endpoint_auth_methods_supported: Vec<String>,
}

/// RFC 9728 OAuth 2.0 Protected Resource Metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    pub resource: Url,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub authorization_servers: Vec<Url>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub scopes_supported: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub bearer_methods_supported: Vec<String>,
}

/// Persisted state for a single credential in `CredentialStore`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCredential {
    #[serde(default)]
    pub token: Option<TokenSet>,
    #[serde(default)]
    pub registered_client: Option<RegisteredClient>,
    #[serde(default)]
    pub auth_server_metadata: Option<AuthServerMetadata>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    Static,
    OAuthStatic,
    OAuthDcr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialHealth {
    Active,
    Expiring,
    Expired,
    NeedsAuth,
    Error,
}

/// Secret-free projection of credential status for the HTML UI and CLI `status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialStatusView {
    pub id: CredentialId,
    pub kind: CredentialKind,
    pub health: CredentialHealth,
    pub has_access_token: bool,
    pub has_refresh_token: bool,
    pub has_registered_client: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub scopes: Vec<String>,
    pub last_error: Option<String>,
    pub supports_oauth_flow: bool,
    pub supports_manual_paste: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_id_validation() {
        for valid in ["a", "0", "google-workspace", "slack_prod_1", "a-b_c-0"] {
            assert!(
                CredentialId::new(valid).is_ok(),
                "expected '{valid}' to be valid"
            );
        }

        let too_long = "a".repeat(CredentialId::MAX_LEN + 1);
        for invalid in [
            "",
            "-leading-dash",
            "_leading_underscore",
            "UpperCase",
            "has space",
            "../etc/passwd",
            "foo/bar",
            "foo.bar",
            too_long.as_str(),
        ] {
            assert!(
                CredentialId::new(invalid).is_err(),
                "expected '{invalid}' to be invalid"
            );
        }
    }

    #[test]
    fn secret_string_and_encryption_key_never_leak_in_debug_or_display() {
        let secret = SecretString::new("super-secret-token-xyz");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(secret.expose_secret(), "super-secret-token-xyz");

        let key = EncryptionKey::from_bytes([0xAB; 32]);
        assert_eq!(format!("{key:?}"), "[REDACTED]");
        assert_eq!(format!("{key}"), "[REDACTED]");
        assert_eq!(key.as_bytes(), &[0xAB; 32]);

        let token = TokenSet {
            access_token: SecretString::new("access-secret-123"),
            refresh_token: Some(SecretString::new("refresh-secret-456")),
            token_type: "bearer".to_owned(),
            expires_at: None,
            scopes: vec!["read".to_owned()],
        };
        let debug = format!("{token:?}");
        assert!(!debug.contains("access-secret-123"));
        assert!(!debug.contains("refresh-secret-456"));
        assert!(debug.contains("[REDACTED]"));

        let stored = StoredCredential {
            token: Some(token),
            registered_client: Some(RegisteredClient {
                client_id: "cid".to_owned(),
                client_secret: Some(SecretString::new("client-secret-789")),
                redirect_uri: "https://example.com/auth/callback".to_owned(),
                registered_at: Utc::now(),
            }),
            auth_server_metadata: None,
        };
        let stored_debug = format!("{stored:?}");
        assert!(!stored_debug.contains("client-secret-789"));
        assert!(!stored_debug.contains("access-secret-123"));
    }

    #[test]
    fn token_set_expiry_and_header_formatting() {
        let now = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let token = TokenSet {
            access_token: SecretString::new("tok_abc"),
            refresh_token: None,
            token_type: "bearer".to_owned(),
            expires_at: Some(now + Duration::seconds(200)),
            scopes: vec![],
        };

        assert!(!token.is_expired(now));
        assert!(token.needs_refresh(now, Duration::seconds(300)));
        assert!(!token.needs_refresh(now, Duration::seconds(100)));
        assert!(token.is_expired(now + Duration::seconds(200)));
        assert_eq!(
            token.authorization_header_value().expose_secret(),
            "Bearer tok_abc"
        );

        let custom_scheme = TokenSet {
            token_type: "Token".to_owned(),
            ..token
        };
        assert_eq!(
            custom_scheme.authorization_header_value().expose_secret(),
            "Token tok_abc"
        );
    }

    #[test]
    fn stored_credential_json_roundtrip() {
        let now = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let stored = StoredCredential {
            token: Some(TokenSet {
                access_token: SecretString::new("acc-1"),
                refresh_token: Some(SecretString::new("ref-1")),
                token_type: "Bearer".to_owned(),
                expires_at: Some(now),
                scopes: vec!["openid".to_owned(), "email".to_owned()],
            }),
            registered_client: Some(RegisteredClient {
                client_id: "client-1".to_owned(),
                client_secret: Some(SecretString::new("csec-1")),
                redirect_uri: "https://broker.example/auth/callback".to_owned(),
                registered_at: now,
            }),
            auth_server_metadata: Some(AuthServerMetadata {
                issuer: Some(Url::parse("https://auth.example").unwrap()),
                authorization_endpoint: Url::parse("https://auth.example/authorize").unwrap(),
                token_endpoint: Url::parse("https://auth.example/token").unwrap(),
                registration_endpoint: Some(Url::parse("https://auth.example/register").unwrap()),
                revocation_endpoint: None,
                scopes_supported: vec!["openid".to_owned()],
                code_challenge_methods_supported: vec!["S256".to_owned()],
                token_endpoint_auth_methods_supported: vec!["none".to_owned()],
            }),
        };

        let json = serde_json::to_string(&stored).unwrap();
        let decoded: StoredCredential = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, stored);
    }

    #[test]
    fn metadata_handles_null_arrays() {
        let json = r#"{
            "resource": "https://api.example.com",
            "authorization_servers": ["https://auth.example.com"],
            "scopes_supported": null,
            "bearer_methods_supported": null
        }"#;
        let meta: ProtectedResourceMetadata = serde_json::from_str(json).unwrap();
        assert!(meta.scopes_supported.is_empty());
        assert!(meta.bearer_methods_supported.is_empty());
        assert_eq!(meta.authorization_servers.len(), 1);
    }
}
