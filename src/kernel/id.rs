use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

/// Error returned when a raw string fails `CredentialId` syntax validation.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("invalid credential id '{value}': {reason}")]
pub struct InvalidCredentialId {
    pub value: String,
    pub reason: String,
}

/// Validated credential identifier (`^[a-z0-9][a-z0-9_-]{0,63}$`).
///
/// Safe by construction for use as both a storage filename stem (preventing path
/// traversal) and an HTTP URL path segment.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct CredentialId(String);

impl CredentialId {
    pub const MAX_LEN: usize = 64;

    pub fn new(value: impl Into<String>) -> Result<Self, InvalidCredentialId> {
        let value = value.into();
        Self::validate(&value)?;
        Ok(Self(value))
    }

    pub fn validate(value: &str) -> Result<(), InvalidCredentialId> {
        if value.is_empty() {
            return Err(InvalidCredentialId {
                value: value.to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        if value.len() > Self::MAX_LEN {
            return Err(InvalidCredentialId {
                value: value.to_owned(),
                reason: format!("exceeds maximum length of {} bytes", Self::MAX_LEN),
            });
        }
        let bytes = value.as_bytes();
        if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
            return Err(InvalidCredentialId {
                value: value.to_owned(),
                reason: "must start with a lowercase ASCII letter or digit".to_owned(),
            });
        }
        if !bytes
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        {
            return Err(InvalidCredentialId {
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
    type Error = InvalidCredentialId;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for CredentialId {
    type Error = InvalidCredentialId;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl FromStr for CredentialId {
    type Err = InvalidCredentialId;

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
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}
