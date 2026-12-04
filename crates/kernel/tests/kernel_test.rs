use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::DateTime;
use http::header::{self, HeaderName, HeaderValue};
use http::HeaderMap;
use url::Url;
use zeroize::ZeroizeOnDrop;

use oauth_broker_kernel::{
    add_duration, build_authorization_url, discover_metadata, generate_pkce_verifier,
    generate_state, is_forbidden_route_header, is_hop_by_hop_header, sub_duration,
    AuthServerMetadata, AuthorizationUrlParams, ClientRegistrationRequest, Clock, ConfigError,
    CredentialHealth, CredentialId, CredentialKind, CredentialLocks, CredentialSpec,
    CredentialStatusView, DiscoveryMode, EncryptionKey, FakeClock, GatewayAuthMode, GatewayToken,
    InvalidRoute, LastErrors, OAuthClient, OAuthClientMode, OAuthError, OAuthSpec, PkceVerifier,
    ProtectedResourceMetadata, ProxySettings, RefreshDecision, RegisteredClient, RoutePrefix,
    RouteSpec, RouteTable, SecretString, ServerSettings, StaticSpec, StoredRecord,
    TokenExchangeRequest, TokenFreshness, TokenRefreshRequest, TokenSet, UiSettings,
    DEFAULT_PROXY_CONNECT_TIMEOUT, DEFAULT_PROXY_LISTEN, DEFAULT_STRIP_WWW_AUTHENTICATE,
    DEFAULT_UI_LISTEN,
};

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn secret_types_implement_zeroize_on_drop() {
    assert_zeroize_on_drop::<SecretString>();
    assert_zeroize_on_drop::<EncryptionKey>();
    assert_zeroize_on_drop::<PkceVerifier>();
    assert_zeroize_on_drop::<GatewayToken>();
}

#[test]
fn credential_id_validation() {
    for valid in ["a", "0", "google-workspace", "slack_prod_1", "a-b_c-0"] {
        let parsed: CredentialId = valid.parse().expect("valid credential id");
        assert_eq!(parsed.as_str(), valid);
        assert_eq!(parsed.to_string(), valid);
    }

    let max_len = "a".repeat(CredentialId::MAX_LEN);
    assert!(CredentialId::new(max_len).is_ok());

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
    assert!(secret == SecretString::new("super-secret-token-xyz"));
    assert!(secret != SecretString::new("super-secret-token-xyZ"));

    let key = EncryptionKey::from_bytes([0xAB; 32]);
    assert_eq!(format!("{key:?}"), "[REDACTED]");
    assert_eq!(key.as_bytes(), &[0xAB; 32]);
    assert_eq!(key, EncryptionKey::from_bytes([0xAB; 32]));
    assert_ne!(key, EncryptionKey::from_bytes([0xAC; 32]));

    let static_spec = StaticSpec::new("bearer", SecretString::new("static-secret-999")).unwrap();
    assert_eq!(static_spec.scheme(), "Bearer");
    let header = static_spec.dispense_header();
    assert_eq!(format!("{header:?}"), "[REDACTED]");
    let hv = header.into_header_value();
    assert!(hv.is_sensitive());
    assert_eq!(hv, "Bearer static-secret-999");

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
    let tok_hv = tok_header.into_header_value();
    assert!(tok_hv.is_sensitive());
    assert_eq!(tok_hv, "Bearer access-secret-123");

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
            registered_at: DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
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

    let gw_token = GatewayToken::new(SecretString::new("gateway-secret-888")).unwrap();
    assert_eq!(format!("{gw_token:?}"), "[REDACTED]");
    let proxy_settings = ProxySettings::new(GatewayAuthMode::Bearer(gw_token));
    let proxy_debug = format!("{proxy_settings:?}");
    assert!(!proxy_debug.contains("gateway-secret-888"));
    assert!(proxy_debug.contains("[REDACTED]"));
}

#[test]
fn pkce_verifier_matches_rfc7636_test_vector_and_validates() {
    // RFC 7636 Appendix B test vector.
    let raw = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let verifier = PkceVerifier::new(raw).expect("RFC 7636 vector must be valid");
    assert_eq!(format!("{verifier:?}"), "[REDACTED]");
    assert_eq!(
        verifier.s256_challenge(),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    let secret = verifier.into_secret();
    assert_eq!(secret.expose_secret(), raw);

    // Generated verifier has 43 chars and valid S256 challenge.
    let gen1 = generate_pkce_verifier();
    let gen2 = generate_pkce_verifier();
    assert_ne!(gen1, gen2);
    assert_eq!(gen1.s256_challenge().len(), 43);
    assert_eq!(gen1.into_secret().len(), 43);

    // Validation rejections.
    assert!(PkceVerifier::new("a".repeat(42)).is_err());
    assert!(PkceVerifier::new("a".repeat(129)).is_err());
    assert!(PkceVerifier::new(format!("{}!", "a".repeat(43))).is_err());
    assert!(PkceVerifier::new(format!("{} ", "a".repeat(43))).is_err());
}

#[test]
fn gateway_token_verifies_strictly_one_exact_bearer_header() {
    assert!(GatewayToken::new(SecretString::new("")).is_err());
    assert!(GatewayToken::new(SecretString::new("has space")).is_err());
    assert!(GatewayToken::new(SecretString::new("bad\nline")).is_err());
    assert!(GatewayToken::new(SecretString::new("bad\x00nul")).is_err());

    let token = GatewayToken::new(SecretString::new("top-secret-gw-token")).unwrap();
    let auth_mode = GatewayAuthMode::Bearer(token.clone());
    assert!(auth_mode.is_authenticated());

    // Valid single header.
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer top-secret-gw-token"),
    );
    assert!(token.verify_authorization_header(&headers));
    assert!(auth_mode.verify_request_headers(&headers));

    // Missing header -> rejected.
    let empty = HeaderMap::new();
    assert!(!token.verify_authorization_header(&empty));
    assert!(!auth_mode.verify_request_headers(&empty));

    // Wrong token (same length) -> rejected.
    let mut wrong_same_len = HeaderMap::new();
    wrong_same_len.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer top-secret-gw-tokeX"),
    );
    assert!(!token.verify_authorization_header(&wrong_same_len));

    // Wrong scheme / lowercase bearer / trailing space -> rejected.
    for bad in [
        "bearer top-secret-gw-token",
        "Basic top-secret-gw-token",
        "Bearer  top-secret-gw-token",
        "Bearer top-secret-gw-token ",
        "top-secret-gw-token",
    ] {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, HeaderValue::from_str(bad).unwrap());
        assert!(
            !token.verify_authorization_header(&h),
            "expected '{bad}' to be rejected"
        );
    }

    // Duplicate Authorization headers -> rejected even if both match!
    let mut dup_both_valid = HeaderMap::new();
    dup_both_valid.append(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer top-secret-gw-token"),
    );
    dup_both_valid.append(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer top-secret-gw-token"),
    );
    assert!(!token.verify_authorization_header(&dup_both_valid));

    // Duplicate valid + invalid -> rejected.
    let mut dup_mixed = HeaderMap::new();
    dup_mixed.append(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer top-secret-gw-token"),
    );
    dup_mixed.append(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer attacker"),
    );
    assert!(!token.verify_authorization_header(&dup_mixed));

    // Non-UTF-8 bytes in Authorization header -> safely rejected.
    let mut non_utf8 = HeaderMap::new();
    non_utf8.insert(
        header::AUTHORIZATION,
        HeaderValue::from_bytes(b"Bearer \xff\xfe").unwrap(),
    );
    assert!(!token.verify_authorization_header(&non_utf8));

    // Explicit Unauthenticated mode allows requests without Authorization.
    let unauth = GatewayAuthMode::Unauthenticated;
    assert!(!unauth.is_authenticated());
    assert!(unauth.verify_request_headers(&empty));
}

#[test]
fn static_spec_rejects_invalid_header_bytes_and_schemes() {
    assert!(StaticSpec::new("Bearer", SecretString::new("bad\nnewline")).is_err());
    assert!(StaticSpec::new("Bearer", SecretString::new("")).is_err());
    assert!(StaticSpec::new("", SecretString::new("tok")).is_err());
    assert!(StaticSpec::new("Bad Scheme", SecretString::new("tok")).is_err());
}

#[test]
fn route_prefix_validation() {
    for valid in ["/", "/api", "/google/drive", "/v1/sub_route-2", "/a/v1.2"] {
        let p: RoutePrefix = valid.parse().expect("expected valid route prefix");
        assert_eq!(p.as_str(), valid);
        assert_eq!(p.is_root(), valid == "/");
    }

    for invalid in [
        "",
        "api",
        "google/drive",
        "/api/",
        "/google/drive/",
        "//",
        "/a//b",
        "/..",
        "/a/../b",
        "/a/..",
        "/a..b",
        "/.",
        "/a/./b",
        "/a/%2e%2e/b",
        "/a/%2E/b",
        "/api?foo=bar",
        "/api#frag",
        "/api/with space",
        "/api/with\ttab",
        "/api/with\nnewline",
        "/api\\back",
    ] {
        assert!(
            RoutePrefix::new(invalid).is_err(),
            "expected route prefix '{invalid}' to be invalid"
        );
    }
}

#[test]
fn route_spec_validates_upstream_and_extra_headers() {
    let prefix = RoutePrefix::new("/api").unwrap();
    let cred = CredentialId::new("svc").unwrap();

    // Valid route with custom extra header.
    let route = RouteSpec::new(
        prefix.clone(),
        cred.clone(),
        Url::parse("https://api.example.com/v1").unwrap(),
        vec![(
            HeaderName::from_static("x-goog-user-project"),
            HeaderValue::from_static("my-project"),
        )],
        true,
    )
    .expect("valid route spec");
    assert_eq!(route.prefix().as_str(), "/api");
    assert_eq!(route.credential().as_str(), "svc");
    assert_eq!(route.upstream().as_str(), "https://api.example.com/v1");
    assert_eq!(route.extra_headers().len(), 1);
    assert!(route.strip_www_authenticate());

    // Invalid upstream URLs.
    for bad_url in [
        "ftp://api.example.com/v1",
        "https://api.example.com/v1?a=1",
        "https://api.example.com/v1#section",
        "https://user:pass@api.example.com/v1",
        "https://user@api.example.com/v1",
    ] {
        let res = RouteSpec::new(
            prefix.clone(),
            cred.clone(),
            Url::parse(bad_url).unwrap(),
            vec![],
            true,
        );
        assert!(
            matches!(res, Err(InvalidRoute::InvalidUpstream { .. })),
            "expected '{bad_url}' to be rejected"
        );
    }

    // Forbidden extra headers.
    for forbidden in [
        "authorization",
        "host",
        "content-length",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        let name = HeaderName::from_bytes(forbidden.as_bytes()).unwrap();
        assert!(is_forbidden_route_header(&name));
        let res = RouteSpec::new(
            prefix.clone(),
            cred.clone(),
            Url::parse("https://api.example.com/v1").unwrap(),
            vec![(name, HeaderValue::from_static("val"))],
            true,
        );
        assert!(
            matches!(res, Err(InvalidRoute::ForbiddenHeader { .. })),
            "expected extra header '{forbidden}' to be rejected"
        );
    }

    assert!(is_hop_by_hop_header(&HeaderName::from_static("connection")));
    assert!(!is_hop_by_hop_header(&HeaderName::from_static(
        "x-custom-id"
    )));
    assert!(!is_forbidden_route_header(&HeaderName::from_static(
        "x-custom-id"
    )));
}

#[test]
fn route_table_longest_prefix_and_url_resolution_edge_cases() {
    let mk_route = |prefix: &str, cred: &str, upstream: &str| {
        RouteSpec::new(
            RoutePrefix::new(prefix).unwrap(),
            CredentialId::new(cred).unwrap(),
            Url::parse(upstream).unwrap(),
            vec![],
            true,
        )
        .unwrap()
    };

    // Reject duplicate prefixes.
    let dup = RouteTable::new(vec![
        mk_route("/api", "cred-a", "https://a.example.com"),
        mk_route("/api", "cred-b", "https://b.example.com"),
    ]);
    assert!(matches!(dup, Err(InvalidRoute::DuplicatePrefix { .. })));

    // Insert in unsorted order; verify longest-prefix-first sorting.
    let table = RouteTable::new(vec![
        mk_route("/google", "google-base", "https://base.googleapis.com/"),
        mk_route(
            "/google/drive",
            "google-drive",
            "https://drive.googleapis.com/api/v1",
        ),
        mk_route("/trailing", "trailing-cred", "https://api.example.com/v2/"),
        mk_route("/root-up", "root-up-cred", "https://root.example.com"),
    ])
    .unwrap();

    assert_eq!(table.len(), 4);
    assert_eq!(table.routes()[0].prefix().as_str(), "/google/drive");

    // 1. Exact match.
    let (route, url) = table.resolve("/google/drive", None).unwrap();
    assert_eq!(route.credential().as_str(), "google-drive");
    assert_eq!(url.as_str(), "https://drive.googleapis.com/api/v1");

    // 2. Subpath match.
    let (route, url) = table.resolve("/google/drive/files/42", None).unwrap();
    assert_eq!(route.credential().as_str(), "google-drive");
    assert_eq!(url.as_str(), "https://drive.googleapis.com/api/v1/files/42");

    // 3. Trailing slash on request.
    let (_, url) = table.resolve("/google/drive/", None).unwrap();
    assert_eq!(url.as_str(), "https://drive.googleapis.com/api/v1/");

    // 4. Sibling path `/google/driver` must NOT match `/google/drive`;
    //    it falls through to `/google` (matching on segment boundary).
    let (route, url) = table.resolve("/google/driver", None).unwrap();
    assert_eq!(route.credential().as_str(), "google-base");
    assert_eq!(url.as_str(), "https://base.googleapis.com/driver");

    // 5. Sibling non-match with no shorter parent returns None.
    let only_drive = RouteTable::new(vec![mk_route(
        "/google/drive",
        "google-drive",
        "https://drive.googleapis.com/api/v1",
    )])
    .unwrap();
    assert!(only_drive.resolve("/google/driver", None).is_none());
    assert!(only_drive.resolve("/google", None).is_none());

    // 6. Root upstream (`https://base.googleapis.com/` and `https://root.example.com`):
    //    no double slashes on exact, trailing slash, or subpath!
    let (_, url) = table.resolve("/google", None).unwrap();
    assert_eq!(url.as_str(), "https://base.googleapis.com/");
    let (_, url) = table.resolve("/google/", None).unwrap();
    assert_eq!(url.as_str(), "https://base.googleapis.com/");
    let (_, url) = table.resolve("/google/calendar/events", None).unwrap();
    assert_eq!(url.as_str(), "https://base.googleapis.com/calendar/events");

    let (_, url) = table.resolve("/root-up", None).unwrap();
    assert_eq!(url.as_str(), "https://root.example.com/");
    let (_, url) = table.resolve("/root-up/", None).unwrap();
    assert_eq!(url.as_str(), "https://root.example.com/");
    let (_, url) = table.resolve("/root-up/items", None).unwrap();
    assert_eq!(url.as_str(), "https://root.example.com/items");

    // 7. Trailing-slash non-root upstream (`https://api.example.com/v2/`): no double slashes!
    let (_, url) = table.resolve("/trailing", None).unwrap();
    assert_eq!(url.as_str(), "https://api.example.com/v2/");
    let (_, url) = table.resolve("/trailing/", None).unwrap();
    assert_eq!(url.as_str(), "https://api.example.com/v2/");
    let (_, url) = table.resolve("/trailing/sub/item", None).unwrap();
    assert_eq!(url.as_str(), "https://api.example.com/v2/sub/item");

    // 8. Query string preservation (and empty query omitted).
    let (_, url) = table
        .resolve("/google/drive/files", Some("a=1&b=2&q=hello%20world"))
        .unwrap();
    assert_eq!(
        url.as_str(),
        "https://drive.googleapis.com/api/v1/files?a=1&b=2&q=hello%20world"
    );
    let (_, url) = table.resolve("/google/drive", Some("")).unwrap();
    assert_eq!(url.as_str(), "https://drive.googleapis.com/api/v1");

    // 9. Percent-encoded path components & normal dotted filenames preserved.
    let (_, url) = table
        .resolve("/google/drive/projects/group%2Frepo/v1.2/report..pdf", None)
        .unwrap();
    assert_eq!(
        url.as_str(),
        "https://drive.googleapis.com/api/v1/projects/group%2Frepo/v1.2/report..pdf"
    );

    // 10. Path traversal & malformed request paths MUST return None.
    for bad_path in [
        "google/drive",
        "/google/drive/../secret",
        "/google/drive/a/../../secret",
        "/google/drive/..",
        "/google/drive/.",
        "/google/drive/./files",
        "/google/drive/%2e%2e/secret",
        "/google/drive/%2E%2E/secret",
        "/google/drive/.%2e/secret",
        "/google/drive/%2e/secret",
        "/google/drive/..%2fsecret",
        "/google/drive/%2e%2e%2fsecret",
        "/google/drive/foo\\bar",
        "/google/drive/foo?injected=1",
        "/google/drive/foo#frag",
        "/google/drive/foo\nbar",
    ] {
        assert!(
            table.resolve(bad_path, None).is_none(),
            "expected unsafe path '{bad_path}' to be rejected"
        );
    }
}

#[test]
fn route_table_root_catch_all_prefix() {
    let catch_all = RouteTable::new(vec![
        RouteSpec::new(
            RoutePrefix::new("/").unwrap(),
            CredentialId::new("default-svc").unwrap(),
            Url::parse("https://default.example.com/base").unwrap(),
            vec![],
            true,
        )
        .unwrap(),
        RouteSpec::new(
            RoutePrefix::new("/special").unwrap(),
            CredentialId::new("special-svc").unwrap(),
            Url::parse("https://special.example.com/").unwrap(),
            vec![],
            false,
        )
        .unwrap(),
    ])
    .unwrap();

    let (r, u) = catch_all.resolve("/", None).unwrap();
    assert_eq!(r.credential().as_str(), "default-svc");
    assert_eq!(u.as_str(), "https://default.example.com/base");

    let (r, u) = catch_all.resolve("/other/path", Some("x=1")).unwrap();
    assert_eq!(r.credential().as_str(), "default-svc");
    assert_eq!(
        u.as_str(),
        "https://default.example.com/base/other/path?x=1"
    );

    let (r, u) = catch_all.resolve("/special/ping", None).unwrap();
    assert_eq!(r.credential().as_str(), "special-svc");
    assert!(!r.strip_www_authenticate());
    assert_eq!(u.as_str(), "https://special.example.com/ping");
}

#[test]
fn server_proxy_and_ui_settings_defaults_and_validation() {
    let server = ServerSettings::default();
    assert_eq!(server.proxy_listen, DEFAULT_PROXY_LISTEN);
    assert_eq!(server.ui_listen, DEFAULT_UI_LISTEN);
    assert!(server.validate().is_ok());

    let same_addr: SocketAddr = "127.0.0.1:8090".parse().unwrap();
    let bad_server = ServerSettings {
        proxy_listen: same_addr,
        ui_listen: same_addr,
        ..ServerSettings::default()
    };
    assert!(matches!(
        bad_server.validate(),
        Err(ConfigError::InvalidValue { .. })
    ));

    let zero_ttl = ServerSettings {
        pending_auth_ttl: Duration::ZERO,
        ..ServerSettings::default()
    };
    assert!(matches!(
        zero_ttl.validate(),
        Err(ConfigError::InvalidValue { .. })
    ));

    let proxy = ProxySettings::new(GatewayAuthMode::Unauthenticated);
    assert_eq!(proxy.connect_timeout, DEFAULT_PROXY_CONNECT_TIMEOUT);
    assert_eq!(proxy.request_timeout, None);
    assert_eq!(proxy.strip_www_authenticate, DEFAULT_STRIP_WWW_AUTHENTICATE);
    assert!(proxy.validate().is_ok());

    let bad_proxy_connect = ProxySettings {
        connect_timeout: Duration::ZERO,
        ..proxy.clone()
    };
    assert!(bad_proxy_connect.validate().is_err());

    let bad_proxy_req = ProxySettings {
        request_timeout: Some(Duration::ZERO),
        ..proxy
    };
    assert!(bad_proxy_req.validate().is_err());

    let ui = UiSettings {
        public_base_url: Url::parse("https://auth.example.com/broker/").unwrap(),
        title: "Test".to_owned(),
    };
    assert_eq!(
        ui.callback_url().as_str(),
        "https://auth.example.com/broker/auth/callback"
    );
}

#[test]
fn token_freshness_refresh_decision_and_merge_invariants() {
    let now = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
    let margin = Duration::from_secs(300);

    // 1. Fresh token outside refresh margin.
    let fresh = TokenSet {
        access_token: SecretString::new("tok_1"),
        refresh_token: Some(SecretString::new("ref_1")),
        token_type: "bearer".to_owned(),
        expires_at: Some(add_duration(now, Duration::from_secs(600))),
        scopes: vec!["openid".to_owned()],
    };
    assert_eq!(fresh.evaluate(now, margin), TokenFreshness::Fresh);
    assert!(matches!(
        fresh.refresh_decision(now, margin),
        RefreshDecision::Serve
    ));
    assert_eq!(fresh.health(now, margin), CredentialHealth::Active);

    // 2. Expiring soon WITH refresh token -> NeedsRefresh (not yet expired).
    let expiring = TokenSet {
        expires_at: Some(add_duration(now, Duration::from_secs(120))),
        ..fresh.clone()
    };
    assert_eq!(expiring.evaluate(now, margin), TokenFreshness::NeedsRefresh);
    assert!(matches!(
        expiring.refresh_decision(now, margin),
        RefreshDecision::Refresh { expired: false, .. }
    ));
    assert_eq!(expiring.health(now, margin), CredentialHealth::Expiring);

    // 3. Expiring soon WITHOUT refresh token -> Fresh to serve, Expiring in health.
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

    // 4. Expired WITH refresh token -> NeedsRefresh (expired: true).
    let expired_refreshable = TokenSet {
        expires_at: Some(sub_duration(now, Duration::from_secs(1))),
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

    // 5. Expired WITHOUT refresh token -> ExpiredUnrefreshable.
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

    // 6. Extreme Duration::MAX never panics on overflow.
    assert!(fresh.needs_refresh(now, Duration::MAX));

    // 7. merge_refreshed preserves unrotated refresh token & scopes and normalizes scheme.
    let merged = fresh.merge_refreshed(TokenSet {
        access_token: SecretString::new("tok_2"),
        refresh_token: None,
        token_type: "bearer".to_owned(),
        expires_at: Some(add_duration(now, Duration::from_secs(3600))),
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
    let margin = Duration::from_secs(300);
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
    assert_eq!(CredentialKind::OAuthStatic.as_str(), "oauth_static");

    let unauth = CredentialStatusView::for_oauth(id.clone(), &spec, None, None, now, margin);
    assert_eq!(unauth.health, CredentialHealth::NeedsAuth);
    assert_eq!(unauth.health.as_str(), "needs_auth");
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

    let static_view = CredentialStatusView::for_static(CredentialId::new("api").unwrap());
    assert_eq!(static_view.kind, CredentialKind::Static);
    assert_eq!(static_view.health, CredentialHealth::Active);
    assert!(!static_view.supports_oauth_flow);
}

#[test]
fn build_authorization_url_pkce_and_guards() {
    let endpoint = Url::parse("https://auth.example.com/authorize?existing=1").unwrap();
    let redirect = Url::parse("https://broker.example.com/auth/callback").unwrap();
    let resource = Url::parse("https://api.example.com/v1").unwrap();
    let state = generate_state();
    assert_eq!(state.len(), 43);

    let mut extra = BTreeMap::new();
    extra.insert("access_type".to_owned(), "offline".to_owned());
    extra.insert("prompt".to_owned(), "consent".to_owned());
    extra.insert(
        "resource".to_owned(),
        "https://ignored.example.com".to_owned(),
    );

    let built = build_authorization_url(&AuthorizationUrlParams {
        authorization_endpoint: &endpoint,
        client_id: "client-123",
        redirect_uri: &redirect,
        scopes: &["openid".to_owned(), "email".to_owned()],
        state: &state,
        pkce: true,
        resource: Some(&resource),
        extra_auth_params: &extra,
    })
    .expect("valid authorization URL");

    let verifier = built.pkce_verifier.expect("PKCE verifier generated");
    let expected_challenge = verifier.s256_challenge();

    let params: BTreeMap<String, String> = built.url.query_pairs().into_owned().collect();
    assert_eq!(params.get("existing").map(String::as_str), Some("1"));
    assert_eq!(
        params.get("response_type").map(String::as_str),
        Some("code")
    );
    assert_eq!(
        params.get("client_id").map(String::as_str),
        Some("client-123")
    );
    assert_eq!(
        params.get("state").map(String::as_str),
        Some(state.as_str())
    );
    assert_eq!(
        params.get("code_challenge").map(String::as_str),
        Some(expected_challenge.as_str())
    );
    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(
        params.get("redirect_uri").map(String::as_str),
        Some(redirect.as_str())
    );
    assert_eq!(
        params.get("scope").map(String::as_str),
        Some("openid email")
    );
    assert_eq!(
        params.get("resource").map(String::as_str),
        Some(resource.as_str())
    );
    assert_eq!(
        params.get("access_type").map(String::as_str),
        Some("offline")
    );
    assert_eq!(params.get("prompt").map(String::as_str), Some("consent"));

    // Reject reserved OAuth parameters in extra_auth_params.
    let mut bad_extra = BTreeMap::new();
    bad_extra.insert("state".to_owned(), "override".to_owned());
    let err = build_authorization_url(&AuthorizationUrlParams {
        authorization_endpoint: &endpoint,
        client_id: "client-123",
        redirect_uri: &redirect,
        scopes: &[],
        state: &state,
        pkce: false,
        resource: None,
        extra_auth_params: &bad_extra,
    });
    assert!(matches!(err, Err(OAuthError::Configuration(_))));
}

struct MockOAuthClient {
    prm: Option<ProtectedResourceMetadata>,
    asm: AuthServerMetadata,
}

#[async_trait]
impl OAuthClient for MockOAuthClient {
    async fn discover_protected_resource(
        &self,
        _resource_url: &Url,
    ) -> Result<ProtectedResourceMetadata, OAuthError> {
        self.prm
            .clone()
            .ok_or_else(|| OAuthError::Discovery("no PRM configured".to_owned()))
    }

    async fn discover_auth_server(
        &self,
        _server_url: &Url,
    ) -> Result<AuthServerMetadata, OAuthError> {
        Ok(self.asm.clone())
    }

    async fn register_client(
        &self,
        _req: &ClientRegistrationRequest,
    ) -> Result<RegisteredClient, OAuthError> {
        Err(OAuthError::Registration("unused in test".to_owned()))
    }

    async fn exchange_code(&self, _req: &TokenExchangeRequest) -> Result<TokenSet, OAuthError> {
        Err(OAuthError::TokenExchange("unused in test".to_owned()))
    }

    async fn refresh_token(&self, _req: &TokenRefreshRequest) -> Result<TokenSet, OAuthError> {
        Err(OAuthError::TokenRefresh("unused in test".to_owned()))
    }
}

#[tokio::test]
async fn discover_metadata_covers_explicit_issuer_and_resource_modes() {
    let asm = AuthServerMetadata {
        issuer: Some(Url::parse("https://auth.example.com").unwrap()),
        authorization_endpoint: Url::parse("https://auth.example.com/authorize").unwrap(),
        token_endpoint: Url::parse("https://auth.example.com/token").unwrap(),
        registration_endpoint: Some(Url::parse("https://auth.example.com/register").unwrap()),
        revocation_endpoint: None,
        scopes_supported: vec!["read".to_owned()],
        code_challenge_methods_supported: vec!["S256".to_owned()],
        token_endpoint_auth_methods_supported: vec!["none".to_owned()],
    };
    let client = MockOAuthClient {
        prm: Some(ProtectedResourceMetadata {
            resource: Url::parse("https://api.example.com/v1").unwrap(),
            authorization_servers: vec![Url::parse("https://auth.example.com").unwrap()],
            scopes_supported: vec!["read".to_owned()],
            bearer_methods_supported: vec!["header".to_owned()],
        }),
        asm: asm.clone(),
    };

    // 1. Explicit mode returns configured endpoints without network discovery.
    let explicit = discover_metadata(
        &client,
        &DiscoveryMode::Explicit {
            authorization_endpoint: Url::parse("https://explicit.example.com/auth").unwrap(),
            token_endpoint: Url::parse("https://explicit.example.com/tok").unwrap(),
            resource: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        explicit.authorization_endpoint.as_str(),
        "https://explicit.example.com/auth"
    );
    assert_eq!(
        explicit.token_endpoint.as_str(),
        "https://explicit.example.com/tok"
    );

    // 2. Issuer mode fetches auth server metadata.
    let issuer = discover_metadata(
        &client,
        &DiscoveryMode::Issuer {
            auth_server: Url::parse("https://auth.example.com").unwrap(),
            resource: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(issuer, asm);

    // 3. Resource mode fetches PRM then ASM.
    let resource = discover_metadata(
        &client,
        &DiscoveryMode::Resource {
            resource: Url::parse("https://api.example.com/v1").unwrap(),
        },
    )
    .await
    .unwrap();
    assert_eq!(resource, asm);

    // 4. Empty authorization_servers in PRM fails with Discovery error.
    let empty_prm_client = MockOAuthClient {
        prm: Some(ProtectedResourceMetadata {
            resource: Url::parse("https://api.example.com/v1").unwrap(),
            authorization_servers: vec![],
            scopes_supported: vec![],
            bearer_methods_supported: vec![],
        }),
        asm,
    };
    let err = discover_metadata(
        &empty_prm_client,
        &DiscoveryMode::Resource {
            resource: Url::parse("https://api.example.com/v1").unwrap(),
        },
    )
    .await;
    assert!(matches!(err, Err(OAuthError::Discovery(_))));
}

#[tokio::test]
async fn credential_locks_and_fake_clock_behave_deterministically() {
    let id = CredentialId::new("svc").unwrap();
    let unknown = CredentialId::new("other").unwrap();
    let locks = CredentialLocks::for_ids([id.clone()]);

    let guard = locks.lock(&id).await;
    assert!(guard.is_some());
    drop(guard);
    assert!(locks.lock(&unknown).await.is_none());

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    assert_eq!(shared.now().timestamp(), 1_700_000_000);

    clock.advance(Duration::from_secs(120));
    assert_eq!(shared.now().timestamp(), 1_700_000_120);

    clock.rewind(Duration::from_secs(20));
    assert_eq!(shared.now().timestamp(), 1_700_000_100);

    let target = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    clock.set(target);
    assert_eq!(shared.now(), target);
}
