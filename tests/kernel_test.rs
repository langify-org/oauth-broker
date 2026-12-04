use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use url::Url;

use oauth_broker::kernel::{
    Clock, CredentialHealth, CredentialId, CredentialKind, CredentialSpec, CredentialStatusView,
    DiscoveryMode, EncryptionKey, FakeClock, LastErrors, OAuthClientMode, OAuthSpec,
    ProtectedResourceMetadata, RefreshDecision, RegisteredClient, SecretString, StaticSpec,
    StoredRecord, TokenFreshness, TokenSet,
};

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
fn secrets_and_wrappers_never_leak_in_debug() {
    let secret = SecretString::new("super-secret-token-xyz");
    assert_eq!(secret.expose_secret(), "super-secret-token-xyz");
    assert!(!secret.is_empty());
    assert_eq!(secret.len(), "super-secret-token-xyz".len());

    let key = EncryptionKey::from_bytes([0xAB; 32]);
    assert_eq!(format!("{key:?}"), "[REDACTED]");
    assert_eq!(key.as_bytes(), &[0xAB; 32]);

    let static_spec = StaticSpec::new("bearer", SecretString::new("static-secret-999")).unwrap();
    assert_eq!(static_spec.scheme(), "Bearer");
    let header = static_spec.authorization_header();
    assert_eq!(format!("{header:?}"), "[REDACTED]");
    assert!(header.as_header_value().is_sensitive());
    assert_eq!(header.as_header_value(), "Bearer static-secret-999");

    let spec_debug = format!("{static_spec:?}");
    assert!(!spec_debug.contains("static-secret-999"));
    assert!(spec_debug.contains("[REDACTED]"));

    let token = TokenSet {
        access_token: SecretString::new("access-secret-123"),
        refresh_token: Some(SecretString::new("refresh-secret-456")),
        token_type: "bearer".to_owned(),
        expires_at: None,
        scopes: vec!["read".to_owned()],
    };
    let tok_header = token.to_authorized_header().unwrap();
    assert_eq!(format!("{tok_header:?}"), "[REDACTED]");
    assert_eq!(tok_header.as_header_value(), "Bearer access-secret-123");

    let token_debug = format!("{token:?}");
    assert!(!token_debug.contains("access-secret-123"));
    assert!(!token_debug.contains("refresh-secret-456"));
    assert!(token_debug.contains("[REDACTED]"));

    let stored = StoredRecord {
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
    assert!(!stored_debug.contains("refresh-secret-456"));

    let oauth_mode = OAuthClientMode::StaticClient {
        client_id: "cid".to_owned(),
        client_secret: Some(SecretString::new("oauth-client-secret-555")),
    };
    let mode_debug = format!("{oauth_mode:?}");
    assert!(!mode_debug.contains("oauth-client-secret-555"));
    assert!(mode_debug.contains("[REDACTED]"));
}

#[test]
fn static_spec_rejects_invalid_header_bytes_and_schemes() {
    assert!(StaticSpec::new("Bearer", SecretString::new("bad\nnewline")).is_err());
    assert!(StaticSpec::new("Bearer", SecretString::new("")).is_err());
    assert!(StaticSpec::new("", SecretString::new("tok")).is_err());
    assert!(StaticSpec::new("Bad Scheme", SecretString::new("tok")).is_err());
}

#[test]
fn token_freshness_refresh_decision_and_merge_invariants() {
    let now = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
    let margin = Duration::seconds(300);

    // 1. Fresh token outside refresh margin
    let fresh = TokenSet {
        access_token: SecretString::new("tok_1"),
        refresh_token: Some(SecretString::new("ref_1")),
        token_type: "bearer".to_owned(),
        expires_at: Some(now + Duration::seconds(600)),
        scopes: vec!["openid".to_owned()],
    };
    assert_eq!(fresh.evaluate(now, margin), TokenFreshness::Fresh);
    assert!(matches!(
        fresh.refresh_decision(now, margin),
        RefreshDecision::Serve
    ));
    assert_eq!(fresh.health(now, margin), CredentialHealth::Active);

    // 2. Expiring soon WITH refresh token -> NeedsRefresh (not yet expired)
    let expiring = TokenSet {
        expires_at: Some(now + Duration::seconds(120)),
        ..fresh.clone()
    };
    assert_eq!(expiring.evaluate(now, margin), TokenFreshness::NeedsRefresh);
    assert!(matches!(
        expiring.refresh_decision(now, margin),
        RefreshDecision::Refresh { expired: false, .. }
    ));
    assert_eq!(expiring.health(now, margin), CredentialHealth::Expiring);

    // 3. Expiring soon WITHOUT refresh token -> Fresh to serve, Expiring in health
    let expiring_no_refresh = TokenSet {
        refresh_token: None,
        ..expiring.clone()
    };
    assert_eq!(
        expiring_no_refresh.evaluate(now, margin),
        TokenFreshness::Fresh
    );
    assert_eq!(
        expiring_no_refresh.health(now, margin),
        CredentialHealth::Expiring
    );

    // 4. Expired WITH refresh token -> NeedsRefresh (expired: true)
    let expired_refreshable = TokenSet {
        expires_at: Some(now - Duration::seconds(1)),
        ..fresh.clone()
    };
    assert_eq!(
        expired_refreshable.evaluate(now, margin),
        TokenFreshness::NeedsRefresh
    );
    assert!(matches!(
        expired_refreshable.refresh_decision(now, margin),
        RefreshDecision::Refresh { expired: true, .. }
    ));
    assert_eq!(
        expired_refreshable.health(now, margin),
        CredentialHealth::Expired
    );

    // 5. Expired WITHOUT refresh token -> ExpiredUnrefreshable
    let expired_unrefreshable = TokenSet {
        refresh_token: None,
        ..expired_refreshable.clone()
    };
    assert_eq!(
        expired_unrefreshable.evaluate(now, margin),
        TokenFreshness::ExpiredUnrefreshable
    );
    assert!(matches!(
        expired_unrefreshable.refresh_decision(now, margin),
        RefreshDecision::ExpiredUnrefreshable
    ));

    // 6. merge_refreshed preserves unrotated refresh token & scopes and normalizes scheme
    let merged = fresh.merge_refreshed(TokenSet {
        access_token: SecretString::new("tok_2"),
        refresh_token: None,
        token_type: "bearer".to_owned(),
        expires_at: Some(now + Duration::seconds(3600)),
        scopes: vec![],
    });
    assert_eq!(merged.access_token.expose_secret(), "tok_2");
    assert_eq!(
        merged.refresh_token.as_ref().unwrap().expose_secret(),
        "ref_1"
    );
    assert_eq!(merged.scopes, vec!["openid"]);
    assert_eq!(merged.token_type, "Bearer");
}

#[test]
fn status_view_projection_and_last_errors() {
    let now = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
    let margin = Duration::seconds(300);
    let id = CredentialId::new("google").unwrap();

    let spec = OAuthSpec {
        client: OAuthClientMode::StaticClient {
            client_id: "cid".to_owned(),
            client_secret: None,
        },
        discovery: DiscoveryMode::Issuer {
            auth_server: Url::parse("https://accounts.google.com").unwrap(),
            resource: None,
        },
        scopes: vec!["email".to_owned()],
        redirect_uri: Url::parse("http://localhost:8080/cb").unwrap(),
        pkce: true,
        extra_auth_params: BTreeMap::new(),
    };
    assert!(spec.is_loopback_redirect());
    assert_eq!(
        CredentialSpec::oauth(spec.clone()).kind(),
        CredentialKind::OAuthStatic
    );

    let unauth = CredentialStatusView::for_oauth(id.clone(), &spec, None, None, now, margin);
    assert_eq!(unauth.health, CredentialHealth::NeedsAuth);
    assert!(!unauth.has_access_token);
    assert!(unauth.scopes.is_empty());

    let errors = LastErrors::new();
    errors.record(&id, "invalid_grant");
    assert_eq!(errors.get(&id).as_deref(), Some("invalid_grant"));

    let errored =
        CredentialStatusView::for_oauth(id.clone(), &spec, None, errors.get(&id), now, margin);
    assert_eq!(errored.health, CredentialHealth::Error);
    assert_eq!(errored.last_error.as_deref(), Some("invalid_grant"));

    errors.clear(&id);
    assert!(errors.get(&id).is_none());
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

#[test]
fn fake_clock_advances_and_shares_state_across_clones() {
    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());

    assert_eq!(shared.now().timestamp(), 1_700_000_000);

    clock.advance(Duration::seconds(120));
    assert_eq!(shared.now().timestamp(), 1_700_000_120);

    let target = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    clock.set(target);
    assert_eq!(shared.now(), target);
}
