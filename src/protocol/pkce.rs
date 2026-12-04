use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::RngCore as _;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::kernel::SecretString;

/// Generates a cryptographically random PKCE `code_verifier` (RFC 7636 §4.1).
///
/// Uses 32 bytes (256 bits) from the OS CSPRNG encoded as unpadded URL-safe
/// base64, producing a 43-character ASCII string within the RFC 7636 `[43, 128]`
/// length requirement.
pub fn generate_pkce_verifier() -> SecretString {
    SecretString::new(random_base64url_256())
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
    random_base64url_256()
}

fn random_base64url_256() -> String {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(bytes.as_mut());
    URL_SAFE_NO_PAD.encode(bytes.as_slice())
}
