use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::RngCore as _;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroize as _;

use crate::types::SecretString;

/// Generates a cryptographically random PKCE `code_verifier` (RFC 7636 §4.1).
///
/// Uses 32 bytes (256 bits) from the OS CSPRNG encoded as unpadded URL-safe
/// base64, producing a 43-character ASCII string within the RFC 7636 `[43, 128]`
/// length requirement.
pub fn generate_pkce_verifier() -> SecretString {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let verifier = URL_SAFE_NO_PAD.encode(bytes);
    bytes.zeroize();
    SecretString::new(verifier)
}

/// Computes the RFC 7636 §4.2 `S256` PKCE `code_challenge`:
/// `BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))` without padding.
pub fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Generates a cryptographically random OAuth 2.1 `state` CSRF token.
///
/// Uses 32 bytes (256 bits) from the OS CSPRNG encoded as unpadded URL-safe
/// base64 (43 characters).
pub fn generate_state() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let state = URL_SAFE_NO_PAD.encode(bytes);
    bytes.zeroize();
    state
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b_vector() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(pkce_s256_challenge(verifier), expected);
    }

    #[test]
    fn generated_verifier_satisfies_rfc7636_constraints() {
        let mut seen = HashSet::new();
        for _ in 0..16 {
            let verifier = generate_pkce_verifier();
            let raw = verifier.expose_secret();
            assert!((43..=128).contains(&raw.len()));
            assert!(raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')));
            assert!(seen.insert(raw.to_owned()));
        }
    }

    #[test]
    fn generated_state_is_url_safe_and_unique() {
        let mut seen = HashSet::new();
        for _ in 0..16 {
            let state = generate_state();
            assert_eq!(state.len(), 43);
            assert!(state
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')));
            assert!(seen.insert(state));
        }
    }
}
