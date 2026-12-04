use std::path::PathBuf;

use base64::Engine as _;
use zeroize::Zeroizing;

use oauth_broker_kernel::{ConfigError, EncryptionKey, SecretString};

/// Validated reference to a runtime secret (guaranteed non-empty env var name
/// or non-empty filesystem path).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SecretRef {
    Env(String),
    File(PathBuf),
}

impl SecretRef {
    /// Validates that exactly one of `{name}_env` or `{name}_file` is provided
    /// and non-empty.
    pub(crate) fn from_required(
        prefix: &str,
        name: &str,
        env_var: Option<String>,
        file_path: Option<PathBuf>,
    ) -> Result<Self, ConfigError> {
        match (env_var, file_path) {
            (Some(_), Some(_)) => Err(ConfigError::InvalidSecretSource {
                field: format!("{prefix}.{name}"),
                message: format!("specify only one of {name}_env or {name}_file, not both"),
            }),
            (None, None) => Err(ConfigError::InvalidSecretSource {
                field: format!("{prefix}.{name}"),
                message: format!("must specify either {name}_env or {name}_file"),
            }),
            (Some(var), None) => {
                if var.trim().is_empty() {
                    return Err(ConfigError::InvalidSecretSource {
                        field: format!("{prefix}.{name}_env"),
                        message: "environment variable name must not be empty".to_owned(),
                    });
                }
                Ok(Self::Env(var))
            }
            (None, Some(path)) => {
                if path.as_os_str().is_empty() {
                    return Err(ConfigError::InvalidSecretSource {
                        field: format!("{prefix}.{name}_file"),
                        message: "path must not be empty".to_owned(),
                    });
                }
                Ok(Self::File(path))
            }
        }
    }

    /// Validates that at most one of `{name}_env` or `{name}_file` is provided
    /// and non-empty when present.
    pub(crate) fn from_optional(
        prefix: &str,
        name: &str,
        env_var: Option<String>,
        file_path: Option<PathBuf>,
    ) -> Result<Option<Self>, ConfigError> {
        if env_var.is_none() && file_path.is_none() {
            return Ok(None);
        }
        Self::from_required(prefix, name, env_var, file_path).map(Some)
    }

    /// Reads a non-empty value from env or file, stripping trailing `\r`/`\n`
    /// and zeroizing the temporary buffer on drop.
    fn read_trimmed<F>(&self, field: &str, env_lookup: &F) -> Result<Zeroizing<String>, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw = match self {
            Self::Env(var) => {
                let val = env_lookup(var).ok_or_else(|| ConfigError::MissingEnvVar {
                    field: field.to_owned(),
                    var: var.clone(),
                })?;
                Zeroizing::new(val)
            }
            Self::File(path) => {
                let val = std::fs::read_to_string(path).map_err(|source| {
                    ConfigError::SecretFileRead {
                        field: field.to_owned(),
                        path: path.clone(),
                        source,
                    }
                })?;
                Zeroizing::new(val)
            }
        };

        let trimmed = trim_trailing_newlines(raw.as_str());
        if trimmed.is_empty() {
            return Err(ConfigError::EmptySecret {
                field: field.to_owned(),
            });
        }
        Ok(Zeroizing::new(trimmed.to_owned()))
    }

    /// Reads and validates a non-empty secret string (stripping trailing `\r`/`\n`).
    pub(crate) fn resolve_secret<F>(
        &self,
        field: &str,
        env_lookup: &F,
    ) -> Result<SecretString, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let val = self.read_trimmed(field, env_lookup)?;
        Ok(SecretString::new(val.as_str()))
    }

    /// Reads and decodes a 32-byte ChaCha20-Poly1305 encryption key.
    pub(crate) fn resolve_key<F>(&self, env_lookup: &F) -> Result<EncryptionKey, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        match self {
            Self::File(path) => {
                let bytes = Zeroizing::new(std::fs::read(path).map_err(|source| {
                    ConfigError::SecretFileRead {
                        field: "storage.key_file".to_owned(),
                        path: path.clone(),
                        source,
                    }
                })?);
                parse_encryption_key_bytes("storage.key_file", bytes.as_slice())
            }
            Self::Env(var) => {
                let val =
                    Zeroizing::new(env_lookup(var).ok_or_else(|| ConfigError::MissingEnvVar {
                        field: "storage.key_env".to_owned(),
                        var: var.clone(),
                    })?);
                parse_encryption_key_str("storage.key_env", val.as_str())
            }
        }
    }
}

/// Validated reference to an OAuth `client_id` (inline literal, env var, or file).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ClientIdRef {
    Inline(String),
    Secret(SecretRef),
}

impl ClientIdRef {
    pub(crate) fn parse(
        prefix: &str,
        inline: Option<String>,
        env_var: Option<String>,
        file_path: Option<PathBuf>,
    ) -> Result<Self, ConfigError> {
        let count = usize::from(inline.is_some())
            + usize::from(env_var.is_some())
            + usize::from(file_path.is_some());
        if count != 1 {
            return Err(ConfigError::InvalidSecretSource {
                field: format!("{prefix}.client_id"),
                message: "specify exactly one of client_id, client_id_env, or client_id_file"
                    .to_owned(),
            });
        }

        if let Some(raw) = inline {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ConfigError::EmptySecret {
                    field: format!("{prefix}.client_id"),
                });
            }
            return Ok(Self::Inline(trimmed.to_owned()));
        }

        SecretRef::from_required(prefix, "client_id", env_var, file_path).map(Self::Secret)
    }

    pub(crate) fn resolve<F>(&self, field: &str, env_lookup: &F) -> Result<String, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        match self {
            Self::Inline(id) => Ok(id.clone()),
            Self::Secret(secret_ref) => Ok(secret_ref
                .read_trimmed(field, env_lookup)?
                .as_str()
                .to_owned()),
        }
    }
}

/// Decodes a 32-byte ChaCha20-Poly1305 encryption key from either raw 32 bytes,
/// a 64-character hex string, or base64 (standard or URL-safe, padded or unpadded).
pub fn parse_encryption_key_bytes(field: &str, raw: &[u8]) -> Result<EncryptionKey, ConfigError> {
    if raw.len() == 32 {
        let mut buf = Zeroizing::new([0u8; 32]);
        buf.copy_from_slice(raw);
        return Ok(EncryptionKey::from_bytes(*buf));
    }
    let text = std::str::from_utf8(raw).map_err(|_| ConfigError::InvalidEncryptionKey {
        field: field.to_owned(),
        message: "key must be raw 32 bytes, 64-char hex, or 32-byte base64".to_owned(),
    })?;
    parse_encryption_key_str(field, text)
}

/// Decodes a 32-byte ChaCha20-Poly1305 encryption key from a 64-character hex
/// string or base64 (standard or URL-safe, padded or unpadded).
pub fn parse_encryption_key_str(field: &str, raw: &str) -> Result<EncryptionKey, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::EmptySecret {
            field: field.to_owned(),
        });
    }

    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut buf = Zeroizing::new([0u8; 32]);
        for (i, chunk) in trimmed.as_bytes().chunks_exact(2).enumerate() {
            let hi = hex_nibble(chunk[0]).expect("verified ascii hex digit");
            let lo = hex_nibble(chunk[1]).expect("verified ascii hex digit");
            buf[i] = (hi << 4) | lo;
        }
        return Ok(EncryptionKey::from_bytes(*buf));
    }

    for engine in [
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::STANDARD_NO_PAD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(decoded) = engine.decode(trimmed) {
            let decoded = Zeroizing::new(decoded);
            if decoded.len() == 32 {
                let mut buf = Zeroizing::new([0u8; 32]);
                buf.copy_from_slice(decoded.as_slice());
                return Ok(EncryptionKey::from_bytes(*buf));
            }
        }
    }

    Err(ConfigError::InvalidEncryptionKey {
        field: field.to_owned(),
        message: "key must decode to exactly 32 bytes (64-char hex or base64)".to_owned(),
    })
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn trim_trailing_newlines(s: &str) -> &str {
    s.trim_end_matches(['\r', '\n'])
}
