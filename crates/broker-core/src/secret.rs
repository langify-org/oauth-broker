use std::collections::VecDeque;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::spec::SecretPath;

pub(crate) const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;
pub(crate) const AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(60);
pub(crate) const AUTH_MAX_FAILURES: usize = 10;
pub(crate) const SESSION_TTL_SECS: u64 = 30 * 86_400;

#[derive(Debug, thiserror::Error)]
pub(crate) enum SecretError {
    #[error("failed to read secret file '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("secret file '{0}' is empty")]
    Empty(PathBuf),
    #[error("secret file '{0}' exceeds 64 KiB")]
    TooLarge(PathBuf),
    #[error("secret file '{0}' is not valid UTF-8")]
    InvalidUtf8(PathBuf),
    #[error("invalid vault key (expected 32 raw bytes, 64 hex, or 43/44 base64 chars)")]
    InvalidVaultKey,
    #[error("CSPRNG failure: {0}")]
    Rng(String),
    #[error("duplicate secret token detected")]
    DuplicateToken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum AuthGateError {
    #[error("invalid operator token")]
    InvalidToken,
    #[error("too many failed authentication attempts")]
    RateLimited,
}

pub(crate) trait SecretKind {}
macro_rules! secret_kinds {
    ($($k:ident),*) => { $(pub(crate) struct $k; impl SecretKind for $k {})* };
}
secret_kinds!(Access, Refresh, Client, Static, Pkce, Operator);

/// Capability token gating every plaintext secret read for auditability.
pub(crate) struct ExposeWitness(());
impl ExposeWitness {
    pub(crate) fn for_wire() -> Self {
        Self(())
    }
    pub(crate) fn for_vault() -> Self {
        Self(())
    }
    pub(crate) fn for_pkce() -> Self {
        Self(())
    }
}

/// Phantom-indexed, non-Clone, zeroize-on-drop secret string.
pub(crate) struct Secret<K: SecretKind>(Zeroizing<String>, PhantomData<fn() -> K>);
impl<K: SecretKind> Secret<K> {
    pub(crate) fn new(val: impl Into<Zeroizing<String>>) -> Self {
        Self(val.into(), PhantomData)
    }
    pub(crate) fn expose(&self, _: ExposeWitness) -> &str {
        self.0.as_str()
    }
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}
impl<K: SecretKind> fmt::Debug for Secret<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// 32-byte XChaCha20-Poly1305 vault key (`!Clone`, zeroize-on-drop).
pub(crate) struct VaultKey(Zeroizing<[u8; 32]>);
impl VaultKey {
    pub(crate) fn expose(&self, _: ExposeWitness) -> &[u8; 32] {
        &self.0
    }
}
impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

pub(crate) fn parse_vault_key(raw: &[u8]) -> Result<VaultKey, SecretError> {
    if raw.len() == 32 {
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(raw);
        return Ok(VaultKey(key));
    }
    let trimmed = std::str::from_utf8(raw)
        .map_err(|_| SecretError::InvalidVaultKey)?
        .trim_end_matches(['\r', '\n']);
    if trimmed.len() == 64 {
        return Ok(VaultKey(Zeroizing::new(hex_decode_32(trimmed)?)));
    }
    if matches!(trimmed.len(), 43 | 44) {
        let decoded = URL_SAFE_NO_PAD
            .decode(trimmed)
            .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
            .or_else(|_| URL_SAFE.decode(trimmed))
            .or_else(|_| STANDARD.decode(trimmed))
            .map(Zeroizing::new)
            .map_err(|_| SecretError::InvalidVaultKey)?;
        if decoded.len() == 32 {
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&decoded);
            return Ok(VaultKey(key));
        }
    }
    Err(SecretError::InvalidVaultKey)
}

pub(crate) fn read_secret_file(
    path: &SecretPath,
    creds_dir: Option<&Path>,
) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    let resolved = path.resolve(creds_dir);
    let io_err = |source| SecretError::Io {
        path: resolved.clone(),
        source,
    };
    let mut buf = Zeroizing::new(Vec::new());
    File::open(&resolved)
        .map_err(io_err)?
        .take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(io_err)?;
    if buf.len() as u64 > MAX_SECRET_FILE_BYTES {
        return Err(SecretError::TooLarge(resolved));
    }
    if buf.is_empty() {
        return Err(SecretError::Empty(resolved));
    }
    Ok(buf)
}

pub(crate) fn read_secret_text(
    path: &SecretPath,
    creds_dir: Option<&Path>,
) -> Result<Zeroizing<String>, SecretError> {
    let resolved = path.resolve(creds_dir);
    let bytes = read_secret_file(path, creds_dir)?;
    let s = std::str::from_utf8(&bytes).map_err(|_| SecretError::InvalidUtf8(resolved.clone()))?;
    let text = Zeroizing::new(s.trim_end_matches(['\r', '\n']).to_owned());
    if text.is_empty() {
        return Err(SecretError::Empty(resolved));
    }
    Ok(text)
}

pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], SecretError> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|e| SecretError::Rng(e.to_string()))?;
    Ok(buf)
}

pub(crate) fn random_urlsafe(n_bytes: usize) -> Result<String, SecretError> {
    let mut buf = Zeroizing::new(vec![0u8; n_bytes]);
    getrandom::getrandom(&mut buf).map_err(|e| SecretError::Rng(e.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(&*buf))
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn hex_decode_32(s: &str) -> Result<[u8; 32], SecretError> {
    if s.len() != 64 {
        return Err(SecretError::InvalidVaultKey);
    }
    let nib = |b: u8| match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(SecretError::InvalidVaultKey),
    };
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(s.as_bytes().chunks_exact(2)) {
        *slot = (nib(pair[0])? << 4) | nib(pair[1])?;
    }
    Ok(out)
}

/// RFC 2104 HMAC-SHA256 over `sha2::Sha256`.
pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let (mut ipad, mut opad) = (Zeroizing::new([0x36u8; 64]), Zeroizing::new([0x5cu8; 64]));
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let inner = Sha256::new()
        .chain_update(ipad.as_slice())
        .chain_update(msg)
        .finalize();
    Sha256::new()
        .chain_update(opad.as_slice())
        .chain_update(inner)
        .finalize()
        .into()
}

pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Boot-salted, constant-time token verifier that rejects duplicate tokens at startup.
pub(crate) struct KeyedVerifier {
    salt: Zeroizing<[u8; 32]>,
    entries: Vec<(String, [u8; 32])>,
}

impl KeyedVerifier {
    pub(crate) fn new<'a>(
        items: impl IntoIterator<Item = (String, &'a [u8])>,
    ) -> Result<Self, SecretError> {
        let salt = Zeroizing::new(random_bytes::<32>()?);
        let mut entries: Vec<(String, [u8; 32])> = Vec::new();
        for (label, token) in items {
            let digest = hmac_sha256(&*salt, token);
            if entries.iter().any(|(_, d)| ct_eq_bytes(d, &digest)) {
                return Err(SecretError::DuplicateToken);
            }
            entries.push((label, digest));
        }
        Ok(Self { salt, entries })
    }
    pub(crate) fn single(token: &[u8]) -> Result<Self, SecretError> {
        Self::new([("operator".to_owned(), token)])
    }
    pub(crate) fn verify(&self, candidate: &[u8]) -> Option<&str> {
        let cand = hmac_sha256(&*self.salt, candidate);
        let mut matched = None;
        for (label, digest) in &self.entries {
            if ct_eq_bytes(digest, &cand) {
                matched = Some(label.as_str());
            }
        }
        matched
    }
}

/// Unified operator token rate-limiter and vault-backed revocable HMAC session gate.
pub(crate) struct AuthGate {
    verifier: Option<KeyedVerifier>,
    session_key: Zeroizing<[u8; 32]>,
    session_epoch: AtomicU64,
    failures: Mutex<VecDeque<Instant>>,
}

impl AuthGate {
    pub(crate) fn new(verifier: Option<KeyedVerifier>, session_key: [u8; 32], epoch: u64) -> Self {
        Self {
            verifier,
            session_key: Zeroizing::new(session_key),
            session_epoch: AtomicU64::new(epoch),
            failures: Mutex::new(VecDeque::with_capacity(AUTH_MAX_FAILURES)),
        }
    }
    pub(crate) fn is_unauthenticated(&self) -> bool {
        self.verifier.is_none()
    }
    /// Checks verifier constant-time FIRST so brute-force spam can never lock out the operator.
    pub(crate) fn verify_operator(
        &self,
        candidate: &str,
        now: Instant,
    ) -> Result<(), AuthGateError> {
        let Some(ref v) = self.verifier else {
            return Ok(());
        };
        if v.verify(candidate.as_bytes()).is_some() {
            return Ok(());
        }
        let mut q = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        while q
            .front()
            .is_some_and(|&t| now.saturating_duration_since(t) >= AUTH_FAILURE_WINDOW)
        {
            q.pop_front();
        }
        if q.len() >= AUTH_MAX_FAILURES {
            return Err(AuthGateError::RateLimited);
        }
        q.push_back(now);
        Err(AuthGateError::InvalidToken)
    }
    pub(crate) fn mint_session(&self, now_unix: u64) -> String {
        let epoch = self.session_epoch.load(Ordering::Acquire);
        let payload = format!("v1.{epoch}.{}", now_unix.saturating_add(SESSION_TTL_SECS));
        let sig = URL_SAFE_NO_PAD.encode(hmac_sha256(&*self.session_key, payload.as_bytes()));
        format!("{payload}.{sig}")
    }
    pub(crate) fn verify_session(&self, cookie: &str, now_unix: u64) -> bool {
        let mut p = cookie.split('.');
        let (Some("v1"), Some(ep), Some(exp), Some(sig_s), None) =
            (p.next(), p.next(), p.next(), p.next(), p.next())
        else {
            return false;
        };
        let (Ok(epoch), Ok(exp_unix)) = (ep.parse::<u64>(), exp.parse::<u64>()) else {
            return false;
        };
        if epoch != self.session_epoch.load(Ordering::Acquire) || now_unix >= exp_unix {
            return false;
        }
        let Ok(sig) = URL_SAFE_NO_PAD.decode(sig_s) else {
            return false;
        };
        sig.len() == 32
            && ct_eq_bytes(
                &sig,
                &hmac_sha256(&*self.session_key, format!("v1.{ep}.{exp}").as_bytes()),
            )
    }
    pub(crate) fn set_session_epoch(&self, epoch: u64) {
        self.session_epoch.fetch_max(epoch, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_redacts_debug_and_parses_all_vault_key_formats() {
        let s: Secret<Access> = Secret::new("top-secret".to_owned());
        assert_eq!(format!("{s:?}"), "[redacted]");
        assert_eq!(s.expose(ExposeWitness::for_wire()), "top-secret");

        let raw = [0x42u8; 32];
        assert_eq!(
            parse_vault_key(&raw)
                .unwrap()
                .expose(ExposeWitness::for_vault()),
            &raw
        );
        for encoded in [
            format!("{}\n", hex_encode(&raw)),
            format!("{}\r\n", URL_SAFE_NO_PAD.encode(raw)),
            STANDARD.encode(raw),
        ] {
            assert_eq!(
                parse_vault_key(encoded.as_bytes())
                    .unwrap()
                    .expose(ExposeWitness::for_vault()),
                &raw
            );
        }
        assert!(parse_vault_key(b"too-short").is_err());
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_test_vector_2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn keyed_verifier_rejects_duplicates_and_matches_distinct_tokens() {
        let dup = KeyedVerifier::new([
            (
                "a".to_owned(),
                b"same-token-value-1234567890123456".as_slice(),
            ),
            (
                "b".to_owned(),
                b"same-token-value-1234567890123456".as_slice(),
            ),
        ]);
        assert!(matches!(dup, Err(SecretError::DuplicateToken)));

        let v = KeyedVerifier::new([
            (
                "claude".to_owned(),
                b"token-alpha-00000000000000000000".as_slice(),
            ),
            (
                "codex".to_owned(),
                b"token-beta-000000000000000000000".as_slice(),
            ),
        ])
        .unwrap();
        assert_eq!(
            v.verify(b"token-alpha-00000000000000000000"),
            Some("claude")
        );
        assert_eq!(v.verify(b"token-beta-000000000000000000000"), Some("codex"));
        assert_eq!(v.verify(b"wrong"), None);
    }

    #[test]
    fn auth_gate_rate_limits_failures_without_locking_out_valid_operator() {
        let valid_tok = "operator-secret-token-32-bytes-minimum-ok";
        let gate = AuthGate::new(
            Some(KeyedVerifier::single(valid_tok.as_bytes()).unwrap()),
            [0x11u8; 32],
            1,
        );
        let t0 = Instant::now();
        for _ in 0..AUTH_MAX_FAILURES {
            assert_eq!(
                gate.verify_operator("wrong", t0),
                Err(AuthGateError::InvalidToken)
            );
        }
        assert_eq!(
            gate.verify_operator("wrong", t0),
            Err(AuthGateError::RateLimited)
        );
        assert_eq!(gate.verify_operator(valid_tok, t0), Ok(()));
        assert_eq!(
            gate.verify_operator("wrong", t0 + AUTH_FAILURE_WINDOW),
            Err(AuthGateError::InvalidToken)
        );
    }

    #[test]
    fn auth_gate_session_mint_verify_expiry_and_epoch_logout() {
        let gate = AuthGate::new(None, [0x22u8; 32], 3);
        let now = 1_750_000_000u64;
        let cookie = gate.mint_session(now);
        assert!(cookie.starts_with("v1.3."));
        assert!(gate.verify_session(&cookie, now));
        assert!(gate.verify_session(&cookie, now + SESSION_TTL_SECS - 1));
        assert!(!gate.verify_session(&cookie, now + SESSION_TTL_SECS));
        assert!(!gate.verify_session(&format!("{cookie}x"), now));

        let parts: Vec<&str> = cookie.split('.').collect();
        assert_eq!(parts.len(), 4);
        // L8: Non-canonical integer encodings (`+3`, `03`, `+exp`, `0exp`) MUST be rejected.
        for bad in [
            format!("v1.+{}.{}.{}", parts[1], parts[2], parts[3]),
            format!("v1.0{}.{}.{}", parts[1], parts[2], parts[3]),
            format!("v1.{}.+{}.{}", parts[1], parts[2], parts[3]),
            format!("v1.{}.0{}.{}", parts[1], parts[2], parts[3]),
        ] {
            assert!(
                !gate.verify_session(&bad, now),
                "non-canonical cookie should fail: {bad}"
            );
        }

        gate.set_session_epoch(4);
        // Monotonic fetch_max: a lower epoch must never downgrade session_epoch.
        gate.set_session_epoch(2);
        assert!(!gate.verify_session(&cookie, now));
        let next_cookie = gate.mint_session(now);
        assert!(next_cookie.starts_with("v1.4."));
        assert!(gate.verify_session(&next_cookie, now));
    }

    #[test]
    fn read_secret_file_enforces_size_cap_non_empty_and_utf8() {
        let tmp = tempfile::tempdir().unwrap();
        let empty = tmp.path().join("empty");
        std::fs::write(&empty, b"").unwrap();
        assert!(matches!(
            read_secret_file(&SecretPath::new(&empty), None),
            Err(SecretError::Empty(_))
        ));

        let big = tmp.path().join("big");
        std::fs::write(&big, vec![b'x'; MAX_SECRET_FILE_BYTES as usize + 1]).unwrap();
        assert!(matches!(
            read_secret_file(&SecretPath::new(&big), None),
            Err(SecretError::TooLarge(_))
        ));

        let bad_utf8 = tmp.path().join("bin");
        std::fs::write(&bad_utf8, [0xff, 0xfe]).unwrap();
        assert!(matches!(
            read_secret_text(&SecretPath::new(&bad_utf8), None),
            Err(SecretError::InvalidUtf8(_))
        ));

        let crlf = tmp.path().join("tok");
        std::fs::write(&crlf, "secret-value\r\n").unwrap();
        assert_eq!(
            read_secret_text(&SecretPath::new("tok"), Some(tmp.path()))
                .unwrap()
                .as_str(),
            "secret-value"
        );
    }
}
