//! Crate-private nominal secret wrappers, secret file loading, CSPRNG,
//! RFC 2104 HMAC-SHA256, and length-hiding constant-time verification.
//!
//! Nothing in this module is ever re-exported publicly outside `broker-core`.

#![allow(dead_code)]

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::spec::SecretPath;

/// Upper bound on any single secret file (64 KiB).
pub(crate) const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
pub(crate) enum SecretError {
    #[error("failed to read secret file `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("secret file `{path}` is empty")]
    Empty { path: PathBuf },
    #[error("secret file `{path}` exceeds maximum size of {max_bytes} bytes")]
    TooLarge { path: PathBuf, max_bytes: usize },
    #[error("secret file `{path}` is not valid UTF-8")]
    InvalidUtf8 { path: PathBuf },
    #[error(
        "invalid vault key (expected 32 raw bytes, 64 hex chars, or 43/44 base64/base64url chars)"
    )]
    InvalidVaultKey,
    #[error("OS CSPRNG failure: {0}")]
    Entropy(String),
}

macro_rules! define_text_secret {
    ($name:ident, $doc:expr) => {
        #[doc = $doc]
        pub(crate) struct $name(Zeroizing<String>);

        impl $name {
            pub(crate) fn new(value: impl Into<String>) -> Self {
                Self(Zeroizing::new(value.into()))
            }

            pub(crate) fn from_zeroizing(value: Zeroizing<String>) -> Self {
                Self(value)
            }

            pub(crate) fn expose(&self) -> &str {
                self.0.as_str()
            }

            pub(crate) fn is_empty(&self) -> bool {
                self.0.is_empty()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("[redacted]")
            }
        }
    };
}

define_text_secret!(
    AccessSecret,
    "OAuth access token secret (shared across leases via `Arc<AccessSecret>`)."
);
define_text_secret!(
    RefreshSecret,
    "OAuth refresh token secret. Strictly `!Clone`: linear ownership enforces singleflight."
);
define_text_secret!(
    PkceSecret,
    "OAuth PKCE S256 code verifier. Strictly `!Clone`: consumed once during token exchange."
);
define_text_secret!(ClientSecret, "OAuth confidential client secret.");
define_text_secret!(StaticSecret, "Static upstream credential secret.");
define_text_secret!(OperatorSecret, "Operator auth UI bearer/login secret.");

/// Raw secret bytes loaded from disk prior to nominal conversion.
pub(crate) struct ResolvedSecret {
    path: PathBuf,
    bytes: Zeroizing<Vec<u8>>,
}

impl ResolvedSecret {
    pub(crate) fn load(path: &SecretPath, creds_dir: Option<&Path>) -> Result<Self, SecretError> {
        let resolved = path.resolve(creds_dir);
        let bytes = read_secret_file(path, creds_dir)?;
        Ok(Self {
            path: resolved,
            bytes,
        })
    }

    pub(crate) fn into_vault_key(self) -> Result<VaultKey, SecretError> {
        parse_vault_key(&self.bytes)
    }

    pub(crate) fn into_text(self) -> Result<Zeroizing<String>, SecretError> {
        bytes_to_trimmed_text(self.bytes, &self.path)
    }

    pub(crate) fn into_operator_secret(self) -> Result<OperatorSecret, SecretError> {
        Ok(OperatorSecret::from_zeroizing(self.into_text()?))
    }

    pub(crate) fn into_static_secret(self) -> Result<StaticSecret, SecretError> {
        Ok(StaticSecret::from_zeroizing(self.into_text()?))
    }

    pub(crate) fn into_client_secret(self) -> Result<ClientSecret, SecretError> {
        Ok(ClientSecret::from_zeroizing(self.into_text()?))
    }
}

impl fmt::Debug for ResolvedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// 256-bit AEAD key for `XChaCha20Poly1305` vault sealing. Strictly `!Clone`.
pub(crate) struct VaultKey(Zeroizing<[u8; 32]>);

impl VaultKey {
    pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Consumes the raw key material, initializes the AEAD cipher, and
    /// immediately zeroizes the stack key buffer.
    pub(crate) fn into_cipher(self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(Key::from_slice(&*self.0))
    }

    #[cfg(test)]
    pub(crate) fn expose_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Parses a 256-bit vault key from:
/// - 32 raw bytes,
/// - 64 ASCII hex characters (trimmed), or
/// - 43/44 base64 / base64url characters (trimmed).
pub(crate) fn parse_vault_key(raw: &[u8]) -> Result<VaultKey, SecretError> {
    if raw.len() == 32 {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(raw);
        return Ok(VaultKey(out));
    }

    let text = std::str::from_utf8(raw).map_err(|_| SecretError::InvalidVaultKey)?;
    let trimmed = text.trim();

    if trimmed.len() == 64 {
        let mut out = Zeroizing::new([0u8; 32]);
        let bytes = trimmed.as_bytes();
        for i in 0..32 {
            let hi = decode_hex_nibble(bytes[2 * i]).ok_or(SecretError::InvalidVaultKey)?;
            let lo = decode_hex_nibble(bytes[2 * i + 1]).ok_or(SecretError::InvalidVaultKey)?;
            out[i] = (hi << 4) | lo;
        }
        return Ok(VaultKey(out));
    }

    let decoded = match trimmed.len() {
        43 => STANDARD_NO_PAD
            .decode(trimmed)
            .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
            .map(Zeroizing::new)
            .map_err(|_| SecretError::InvalidVaultKey)?,
        44 => STANDARD
            .decode(trimmed)
            .or_else(|_| URL_SAFE.decode(trimmed))
            .map(Zeroizing::new)
            .map_err(|_| SecretError::InvalidVaultKey)?,
        _ => return Err(SecretError::InvalidVaultKey),
    };

    if decoded.len() != 32 {
        return Err(SecretError::InvalidVaultKey);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&decoded);
    Ok(VaultKey(out))
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Reads a secret file, resolving relative paths against `creds_dir`
/// (`$CREDENTIALS_DIRECTORY`), rejecting empty files, and capping reads at
/// [`MAX_SECRET_FILE_BYTES`] (64 KiB).
pub(crate) fn read_secret_file(
    path: &SecretPath,
    creds_dir: Option<&Path>,
) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    let resolved = path.resolve(creds_dir);
    let file = File::open(&resolved).map_err(|source| SecretError::Io {
        path: resolved.clone(),
        source,
    })?;

    let mut buf = Zeroizing::new(Vec::new());
    file.take((MAX_SECRET_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|source| SecretError::Io {
            path: resolved.clone(),
            source,
        })?;

    if buf.len() > MAX_SECRET_FILE_BYTES {
        return Err(SecretError::TooLarge {
            path: resolved,
            max_bytes: MAX_SECRET_FILE_BYTES,
        });
    }
    if buf.is_empty() {
        return Err(SecretError::Empty { path: resolved });
    }
    Ok(buf)
}

/// Reads a UTF-8 text secret file and strips trailing `\r` / `\n` characters.
pub(crate) fn read_text_secret(
    path: &SecretPath,
    creds_dir: Option<&Path>,
) -> Result<Zeroizing<String>, SecretError> {
    let resolved = path.resolve(creds_dir);
    let raw = read_secret_file(path, creds_dir)?;
    bytes_to_trimmed_text(raw, &resolved)
}

fn bytes_to_trimmed_text(
    mut raw: Zeroizing<Vec<u8>>,
    path: &Path,
) -> Result<Zeroizing<String>, SecretError> {
    let owned = std::mem::take(&mut *raw);
    let mut text = match String::from_utf8(owned) {
        Ok(s) => Zeroizing::new(s),
        Err(err) => {
            let _wipe = Zeroizing::new(err.into_bytes());
            return Err(SecretError::InvalidUtf8 {
                path: path.to_path_buf(),
            });
        }
    };
    while text.ends_with('\n') || text.ends_with('\r') {
        text.pop();
    }
    if text.is_empty() {
        return Err(SecretError::Empty {
            path: path.to_path_buf(),
        });
    }
    Ok(text)
}

/// Generates `N` cryptographically secure random bytes from the OS CSPRNG.
pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], SecretError> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|e| SecretError::Entropy(e.to_string()))?;
    Ok(buf)
}

/// Generates `n_bytes` of OS CSPRNG entropy encoded as unpadded base64url.
pub(crate) fn random_urlsafe(n_bytes: usize) -> Result<String, SecretError> {
    let mut buf = Zeroizing::new(vec![0u8; n_bytes]);
    getrandom::getrandom(&mut buf).map_err(|e| SecretError::Entropy(e.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(&*buf))
}

/// RFC 2104 HMAC-SHA256 over `sha2::Sha256`.
pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = Zeroizing::new([0u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad.as_slice());
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad.as_slice());
    outer.update(inner_digest);
    outer.finalize().into()
}

/// Boot-salted keyed SHA-256 verifier.
///
/// Never stores raw secrets; verifies a candidate in constant time across ALL
/// registered entries without early exit and without leaking length or content.
pub(crate) struct KeyedVerifier {
    salt: Zeroizing<[u8; 32]>,
    digests: Vec<[u8; 32]>,
}

impl KeyedVerifier {
    pub(crate) fn new<'a>(
        secrets: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self, SecretError> {
        let salt = Zeroizing::new(random_bytes::<32>()?);
        let digests = secrets
            .into_iter()
            .map(|secret| hmac_sha256(&*salt, secret))
            .collect();
        Ok(Self { salt, digests })
    }

    pub(crate) fn single(secret: &[u8]) -> Result<Self, SecretError> {
        Self::new(std::iter::once(secret))
    }

    /// Scans every registered digest without early exit and returns the index
    /// of the matching entry, if any.
    pub(crate) fn verify(&self, candidate: &[u8]) -> Option<usize> {
        let cand_digest = hmac_sha256(&*self.salt, candidate);
        let mut found = Choice::from(0u8);
        let mut matched_idx = 0u64;

        for (idx, expected) in self.digests.iter().enumerate() {
            let is_eq = cand_digest.ct_eq(expected);
            let take = is_eq & !found;
            matched_idx.conditional_assign(&(idx as u64), take);
            found |= is_eq;
        }

        if bool::from(found) {
            Some(matched_idx as usize)
        } else {
            None
        }
    }

    pub(crate) fn verify_single(&self, candidate: &[u8]) -> bool {
        self.verify(candidate).is_some()
    }
}

impl fmt::Debug for KeyedVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyedVerifier")
            .field("entries", &self.digests.len())
            .finish()
    }
}

/// Length-hiding constant-time byte-slice comparison using a process-random
/// HMAC-SHA256 domain key.
pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    static KEY: OnceLock<Zeroizing<[u8; 32]>> = OnceLock::new();
    let key = KEY.get_or_init(|| {
        let bytes = random_bytes::<32>().unwrap_or(*b"oauth-broker/ct-eq/fallback/v1\0\0");
        Zeroizing::new(bytes)
    });
    let da = hmac_sha256(&**key, a);
    let db = hmac_sha256(&**key, b);
    bool::from(da.ct_eq(&db))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn secret_debug_is_always_redacted() {
        assert_eq!(format!("{:?}", AccessSecret::new("tok")), "[redacted]");
        assert_eq!(format!("{:?}", RefreshSecret::new("ref")), "[redacted]");
        assert_eq!(format!("{:?}", ClientSecret::new("cli")), "[redacted]");
        assert_eq!(format!("{:?}", StaticSecret::new("sta")), "[redacted]");
        assert_eq!(format!("{:?}", OperatorSecret::new("op")), "[redacted]");
        assert_eq!(
            format!("{:?}", VaultKey::from_bytes([7u8; 32])),
            "[redacted]"
        );
    }

    #[test]
    fn parse_vault_key_accepts_raw_hex_and_base64_variants() {
        let raw = [0xABu8; 32];

        // 32 raw bytes (including binary / newline edge case).
        let mut raw_with_nl = [0x11u8; 32];
        raw_with_nl[31] = b'\n';
        assert_eq!(
            parse_vault_key(&raw_with_nl).unwrap().expose_bytes(),
            &raw_with_nl
        );

        // 64-char hex (lowercase + uppercase + trailing newline).
        let hex_lower = format!("{}\n", hex(&raw));
        assert_eq!(
            parse_vault_key(hex_lower.as_bytes())
                .unwrap()
                .expose_bytes(),
            &raw
        );
        let hex_upper = hex(&raw).to_ascii_uppercase();
        assert_eq!(
            parse_vault_key(hex_upper.as_bytes())
                .unwrap()
                .expose_bytes(),
            &raw
        );

        // 44-char standard base64 with padding.
        let b64_std = format!("{}\r\n", STANDARD.encode(raw));
        assert_eq!(b64_std.trim().len(), 44);
        assert_eq!(
            parse_vault_key(b64_std.as_bytes()).unwrap().expose_bytes(),
            &raw
        );

        // 43-char standard base64 without padding.
        let b64_std_nopad = STANDARD_NO_PAD.encode(raw);
        assert_eq!(b64_std_nopad.len(), 43);
        assert_eq!(
            parse_vault_key(b64_std_nopad.as_bytes())
                .unwrap()
                .expose_bytes(),
            &raw
        );

        // 43-char base64url without padding (choose bytes producing '-' and '_').
        let url_bytes: [u8; 32] = [
            0xFB, 0xFF, 0xFE, 0xEF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A,
            0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
            0x19, 0x1A, 0x1B, 0x1C,
        ];
        let b64_url = URL_SAFE_NO_PAD.encode(url_bytes);
        assert!(b64_url.contains('-') || b64_url.contains('_'));
        assert_eq!(
            parse_vault_key(b64_url.as_bytes()).unwrap().expose_bytes(),
            &url_bytes
        );

        // 44-char base64url with padding.
        let b64_url_pad = URL_SAFE.encode(url_bytes);
        assert_eq!(
            parse_vault_key(b64_url_pad.as_bytes())
                .unwrap()
                .expose_bytes(),
            &url_bytes
        );

        // Reject invalid lengths / encodings.
        assert!(parse_vault_key(b"").is_err());
        assert!(parse_vault_key(&[0u8; 31]).is_err());
        assert!(parse_vault_key(&[0u8; 33]).is_err());
        assert!(parse_vault_key(
            b"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
        )
        .is_err());
        // 44 base64 chars with no '=' decodes to 33 bytes -> must reject!
        assert!(parse_vault_key(&[b'A'; 44]).is_err());
    }

    #[test]
    fn read_secret_file_resolves_creds_dir_enforces_limits_and_trims() {
        let dir = TempDir::new().unwrap();
        let rel_path = dir.path().join("api.token");
        std::fs::write(&rel_path, "super-secret\r\n").unwrap();

        let sp = SecretPath::new("api.token").unwrap();
        let text = read_text_secret(&sp, Some(dir.path())).unwrap();
        assert_eq!(text.as_str(), "super-secret");

        // Empty file rejected.
        let empty = dir.path().join("empty");
        std::fs::write(&empty, b"").unwrap();
        assert!(matches!(
            read_secret_file(&SecretPath::new(&empty).unwrap(), None),
            Err(SecretError::Empty { .. })
        ));

        // Newline-only text file rejected.
        let nl_only = dir.path().join("nl");
        std::fs::write(&nl_only, "\r\n\n").unwrap();
        assert!(matches!(
            read_text_secret(&SecretPath::new(&nl_only).unwrap(), None),
            Err(SecretError::Empty { .. })
        ));

        // Over 64 KiB rejected.
        let big = dir.path().join("big");
        let mut f = File::create(&big).unwrap();
        f.write_all(&vec![b'a'; MAX_SECRET_FILE_BYTES + 1]).unwrap();
        assert!(matches!(
            read_secret_file(&SecretPath::new(&big).unwrap(), None),
            Err(SecretError::TooLarge { .. })
        ));

        // Exact 64 KiB accepted.
        let exact = dir.path().join("exact");
        std::fs::write(&exact, vec![b'b'; MAX_SECRET_FILE_BYTES]).unwrap();
        assert_eq!(
            read_secret_file(&SecretPath::new(&exact).unwrap(), None)
                .unwrap()
                .len(),
            MAX_SECRET_FILE_BYTES
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_vectors() {
        // RFC 4231 Test Case 1
        let k1 = [0x0bu8; 20];
        let d1 = b"Hi There";
        assert_eq!(
            hex(&hmac_sha256(&k1, d1)),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Test Case 2
        let k2 = b"Jefe";
        let d2 = b"what do ya want for nothing?";
        assert_eq!(
            hex(&hmac_sha256(k2, d2)),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Test Case 6 (key length 131 > block size 64)
        let k6 = [0xaau8; 131];
        let d6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            hex(&hmac_sha256(&k6, d6)),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn keyed_verifier_and_ct_eq_bytes_work() {
        let verifier = KeyedVerifier::new([
            b"alpha-token".as_slice(),
            b"beta-longer-token".as_slice(),
            b"gamma".as_slice(),
        ])
        .unwrap();

        assert_eq!(verifier.verify(b"alpha-token"), Some(0));
        assert_eq!(verifier.verify(b"beta-longer-token"), Some(1));
        assert_eq!(verifier.verify(b"gamma"), Some(2));
        assert_eq!(verifier.verify(b"wrong"), None);
        assert_eq!(verifier.verify(b""), None);
        assert_eq!(verifier.verify(b"alpha-token "), None);

        assert!(ct_eq_bytes(b"secret", b"secret"));
        assert!(!ct_eq_bytes(b"secret", b"secreT"));
        assert!(!ct_eq_bytes(b"secret", b"secret1"));
        assert!(ct_eq_bytes(b"", b""));
    }

    #[test]
    fn random_helpers_produce_distinct_outputs() {
        let a: [u8; 32] = random_bytes().unwrap();
        let b: [u8; 32] = random_bytes().unwrap();
        assert_ne!(a, b);

        let s1 = random_urlsafe(32).unwrap();
        let s2 = random_urlsafe(32).unwrap();
        assert_eq!(s1.len(), 43);
        assert_ne!(s1, s2);
    }
}
