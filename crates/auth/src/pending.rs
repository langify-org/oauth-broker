use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use oauth_broker_kernel::{
    AuthServerMetadata, CredentialId, DateTime, HandshakeError, PkceVerifier, RegisteredClient,
    SecretString, TokenExchangeRequest, Utc,
};
use url::Url;

use crate::resolve::ResolvedClient;

/// Unverified in-flight OAuth 2.1 authorization state stored in `PendingTable`.
///
/// Curry-Howard affine resource (S2): all fields are private to `pending.rs`
/// and the type deliberately omits `Clone` and `Copy` so a pending handshake
/// can only be constructed via `PendingAuth::new`, inserted once, and moved
/// out at most once as a `VerifiedHandshake`.
pub(crate) struct PendingAuth {
    credential_id: CredentialId,
    pkce_verifier: Option<PkceVerifier>,
    redirect_uri: Url,
    expires_at: DateTime<Utc>,
    metadata: AuthServerMetadata,
    client: ResolvedClient,
    resource: Option<Url>,
}

impl PendingAuth {
    pub(crate) fn new(
        credential_id: CredentialId,
        pkce_verifier: Option<PkceVerifier>,
        redirect_uri: Url,
        expires_at: DateTime<Utc>,
        metadata: AuthServerMetadata,
        client: ResolvedClient,
        resource: Option<Url>,
    ) -> Self {
        Self {
            credential_id,
            pkce_verifier,
            redirect_uri,
            expires_at,
            metadata,
            client,
            resource,
        }
    }
}

impl fmt::Debug for PendingAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingAuth")
            .field("credential_id", &self.credential_id)
            .field("pkce_verifier", &self.pkce_verifier)
            .field("redirect_uri", &self.redirect_uri)
            .field("expires_at", &self.expires_at)
            .field("metadata", &self.metadata)
            .field("client", &self.client)
            .field("resource", &self.resource)
            .finish()
    }
}

/// Non-secret metadata carried out of a consumed `VerifiedHandshake` to be
/// persisted to `CredentialStore` only after upstream code exchange succeeds.
pub(crate) struct HandshakeCommitMeta {
    pub(crate) credential_id: CredentialId,
    pub(crate) metadata: AuthServerMetadata,
    pub(crate) registered_client: Option<RegisteredClient>,
}

/// One-time proof witness that an OAuth callback `state` was atomically consumed
/// before its TTL expired and (when applicable) matched the expected credential.
///
/// Curry-Howard invariant (S2):
/// - All fields are private to `pending.rs`.
/// - Deliberately omits `Clone` and `Copy`.
/// - Can ONLY be constructed by `PendingTable::consume`.
/// - Must be consumed by value (move) in `into_exchange` to obtain the
///   `TokenExchangeRequest` for upstream code exchange.
#[derive(Debug)]
pub(crate) struct VerifiedHandshake {
    pending: PendingAuth,
}

impl VerifiedHandshake {
    /// Consumes this one-time witness by value, moving the affine `PkceVerifier`
    /// straight into `TokenExchangeRequest` without cloning or unwrapping the
    /// underlying secret, and returning commit metadata to persist only after
    /// the token endpoint approves the exchange.
    pub(crate) fn into_exchange(
        self,
        code: SecretString,
    ) -> (TokenExchangeRequest, HandshakeCommitMeta) {
        let PendingAuth {
            credential_id,
            pkce_verifier,
            redirect_uri,
            expires_at: _,
            metadata,
            client,
            resource,
        } = self.pending;

        let (client_id, client_secret, registered_client) = client.into_exchange_credentials();
        let exchange_req = TokenExchangeRequest {
            token_endpoint: metadata.token_endpoint.clone(),
            client_id,
            client_secret,
            code,
            redirect_uri,
            pkce_verifier: pkce_verifier.map(PkceVerifier::into_secret),
            resource,
        };
        let commit_meta = HandshakeCommitMeta {
            credential_id,
            metadata,
            registered_client,
        };

        (exchange_req, commit_meta)
    }
}

/// Thread-safe table of in-flight OAuth 2.1 authorization flows keyed by CSRF `state`.
///
/// Enforces one-time atomic state consumption, strict TTL expiry (`now < expires_at`),
/// credential-binding preservation on mismatch, and periodic pruning of expired entries.
#[derive(Default)]
pub(crate) struct PendingTable {
    entries: Mutex<HashMap<String, PendingAuth>>,
}

impl PendingTable {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, PendingAuth>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Prunes expired entries and inserts a new pending authorization flow.
    pub(crate) fn insert(&self, state: String, pending: PendingAuth, now: DateTime<Utc>) {
        let mut guard = self.lock();
        guard.retain(|_, entry| entry.expires_at > now);
        guard.insert(state, pending);
    }

    /// Atomically verifies and consumes `state`, minting a one-time `VerifiedHandshake`.
    ///
    /// Proves:
    /// 1. `state` existed and is atomically removed from the map (replay impossible),
    /// 2. `now < pending.expires_at` (strictly within TTL),
    /// 3. if `expected_cred` is `Some(expected)`, `pending.credential_id == *expected`;
    ///    on mismatch, the other credential's pending entry is preserved intact.
    pub(crate) fn consume(
        &self,
        state: &str,
        expected_cred: Option<&CredentialId>,
        now: DateTime<Utc>,
    ) -> Result<VerifiedHandshake, HandshakeError> {
        if state.trim().is_empty() {
            return Err(HandshakeError::InvalidAuthState(
                "missing state parameter".to_owned(),
            ));
        }

        let mut guard = self.lock();

        let status = guard.get(state).map(|entry| {
            let expired = now >= entry.expires_at;
            let matches_expected =
                expected_cred.is_none_or(|expected| entry.credential_id == *expected);
            (expired, matches_expected)
        });

        let outcome = match status {
            None => Err(HandshakeError::InvalidAuthState(
                "unknown or already-consumed state parameter".to_owned(),
            )),
            Some((true, _)) => {
                guard.remove(state);
                Err(HandshakeError::InvalidAuthState(
                    "authorization state has expired; please restart login".to_owned(),
                ))
            }
            Some((false, false)) => {
                let expected = expected_cred.expect("mismatch only occurs when expected is Some");
                Err(HandshakeError::InvalidAuthState(format!(
                    "callback state does not belong to credential '{expected}'"
                )))
            }
            Some((false, true)) => {
                let pending = guard
                    .remove(state)
                    .expect("state verified present under lock");
                Ok(VerifiedHandshake { pending })
            }
        };

        // Prune all expired entries while keeping valid entries (including any
        // mismatched credential's entry) intact.
        guard.retain(|_, entry| entry.expires_at > now);
        outcome
    }

    /// Removes all pending authorization flows belonging to `id` (used on `revoke`).
    pub(crate) fn clear_for_credential(&self, id: &CredentialId) {
        self.lock().retain(|_, entry| entry.credential_id != *id);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use oauth_broker_kernel::add_duration;

    use super::*;

    fn sample_pending(cred: &str, expires_at: DateTime<Utc>) -> (PendingAuth, String) {
        let verifier = PkceVerifier::generate();
        let challenge = verifier.s256_challenge();
        let pending = PendingAuth::new(
            CredentialId::new(cred).unwrap(),
            Some(verifier),
            Url::parse("https://broker.example.com/auth/callback").unwrap(),
            expires_at,
            AuthServerMetadata {
                issuer: None,
                authorization_endpoint: Url::parse("https://auth.example.com/authorize").unwrap(),
                token_endpoint: Url::parse("https://auth.example.com/token").unwrap(),
                registration_endpoint: None,
                revocation_endpoint: None,
                scopes_supported: vec![],
                code_challenge_methods_supported: vec![],
                token_endpoint_auth_methods_supported: vec![],
            },
            ResolvedClient::Static {
                client_id: "cid".to_owned(),
                client_secret: Some(SecretString::new("client-secret")),
            },
            None,
        );
        (pending, challenge)
    }

    #[test]
    fn consume_is_one_time_enforces_ttl_and_preserves_mismatch() {
        let now = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let table = PendingTable::new();
        let cred_a = CredentialId::new("cred-a").unwrap();
        let cred_b = CredentialId::new("cred-b").unwrap();

        let (pending_a, challenge_a) =
            sample_pending("cred-a", add_duration(now, Duration::from_secs(60)));
        let (pending_exp, _) = sample_pending("cred-b", add_duration(now, Duration::from_secs(10)));

        // Debug representation must never leak PKCE verifier or client secret.
        let debug_str = format!("{pending_a:?}");
        assert!(!debug_str.contains("client-secret"));
        assert!(debug_str.contains("[REDACTED]"));

        table.insert("state-a".to_owned(), pending_a, now);
        table.insert("state-expired".to_owned(), pending_exp, now);

        // Credential mismatch MUST reject without deleting cred-a's state.
        let mismatch = table.consume(
            "state-a",
            Some(&cred_b),
            add_duration(now, Duration::from_secs(5)),
        );
        assert!(matches!(mismatch, Err(HandshakeError::InvalidAuthState(_))));

        // Exact TTL boundary (now == expires_at) MUST be rejected and pruned.
        let expired = table.consume(
            "state-expired",
            Some(&cred_b),
            add_duration(now, Duration::from_secs(10)),
        );
        assert!(matches!(expired, Err(HandshakeError::InvalidAuthState(_))));

        // cred-a's state is still intact and consumable once.
        let verified = table
            .consume(
                "state-a",
                Some(&cred_a),
                add_duration(now, Duration::from_secs(59)),
            )
            .expect("cred-a state should remain consumable after mismatch");
        let (req, meta) = verified.into_exchange(SecretString::new("auth-code"));
        assert_eq!(meta.credential_id, cred_a);
        assert_eq!(req.client_id, "cid");
        assert!(req.code == SecretString::new("auth-code"));
        let moved_verifier = PkceVerifier::new(req.pkce_verifier.expect("pkce verifier moved"))
            .expect("valid RFC 7636 verifier");
        assert_eq!(moved_verifier.s256_challenge(), challenge_a);

        // Replay of the same state MUST fail.
        let replay = table.consume(
            "state-a",
            Some(&cred_a),
            add_duration(now, Duration::from_secs(59)),
        );
        assert!(matches!(replay, Err(HandshakeError::InvalidAuthState(_))));
    }
}
