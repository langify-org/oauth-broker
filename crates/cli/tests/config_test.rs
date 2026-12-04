use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use tempfile::TempDir;

use oauth_broker::config::{
    parse_encryption_key_bytes, parse_encryption_key_str, RawConfig, ResolvedConfig,
    SyntaxCheckedConfig,
};
use oauth_broker_kernel::{
    ConfigError, CredentialId, CredentialKind, CredentialSpec, DiscoveryMode, GatewayAuthMode,
    HeaderMap, HeaderName, HeaderValue, InvalidRoute, OAuthClientMode, StorageSpec,
    DEFAULT_DCR_CLIENT_NAME, DEFAULT_PENDING_AUTH_TTL, DEFAULT_PROXY_CONNECT_TIMEOUT,
    DEFAULT_PROXY_LISTEN, DEFAULT_REFRESH_MARGIN, DEFAULT_STRIP_WWW_AUTHENTICATE,
    DEFAULT_UI_LISTEN, DEFAULT_UI_TITLE,
};

fn map_env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |key: &str| map.get(key).cloned()
}

#[test]
fn parses_and_resolves_full_config_with_proxy_routes_and_all_credential_types() {
    let dir = TempDir::new().unwrap();
    let token_file = dir.path().join("static_token");
    std::fs::write(&token_file, "file-secret-token\n").unwrap();
    let client_secret_file = dir.path().join("google_secret");
    std::fs::write(&client_secret_file, "google-client-secret\r\n").unwrap();
    let gw_token_file = dir.path().join("gateway_token");
    std::fs::write(&gw_token_file, "gateway-file-secret-123\n").unwrap();
    let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    let toml = format!(
        r#"
[server]
proxy_listen = "127.0.0.1:9090"
ui_listen = "127.0.0.1:9092"
refresh_margin_secs = 180
pending_auth_ttl_secs = 900

[proxy]
auth_token_file = "{gw_token_file}"
connect_timeout_secs = 15
request_timeout_secs = 120
strip_www_authenticate = true

[ui]
public_base_url = "https://homelab.example.ts.net"
title = "Homelab Auth"

[storage]
type = "encrypted_file"
dir = "/var/lib/oauth-broker"
key_env = "BROKER_KEY"

[credentials.api-key]
type = "static"
token_file = "{token_file}"
scheme = "Token"

[credentials.google-work]
type = "oauth_static"
auth_server = "https://accounts.google.com"
client_id_env = "GOOGLE_CLIENT_ID"
client_secret_file = "{client_secret_file}"
scopes = ["openid", "email", "https://www.googleapis.com/auth/drive.readonly"]
pkce = true

[credentials.google-work.extra_auth_params]
access_type = "offline"
prompt = "consent"

[credentials.notion-dcr]
type = "oauth_dcr"
resource = "https://api.notion.example/v1"
scopes = ["read"]
client_name = "Homelab Broker"

[routes."/google"]
credential = "google-work"
upstream = "https://www.googleapis.com/"

[routes."/google/drive"]
credential = "google-work"
upstream = "https://drive.googleapis.com/api/v1"
extra_headers = {{ "X-Goog-User-Project" = "my-gcp-project" }}

[routes."/static"]
credential = "api-key"
upstream = "https://static.example.com/v1"
strip_www_authenticate = false
"#,
        gw_token_file = gw_token_file.display(),
        token_file = token_file.display(),
        client_secret_file = client_secret_file.display()
    );

    let cfg = ResolvedConfig::from_toml_str_with_env(
        &toml,
        map_env(&[
            ("BROKER_KEY", key_hex),
            ("GOOGLE_CLIENT_ID", "google-cid-123"),
        ]),
    )
    .unwrap();

    // Verify ResolvedConfig Debug output never leaks any resolved secret.
    let debug = format!("{cfg:?}");
    assert!(!debug.contains("file-secret-token"));
    assert!(!debug.contains("google-client-secret"));
    assert!(!debug.contains("gateway-file-secret-123"));
    assert!(!debug.contains(key_hex));

    let (server, proxy, ui, storage, credentials, routes) = cfg.into_parts();

    assert_eq!(server.proxy_listen, "127.0.0.1:9090".parse().unwrap());
    assert_eq!(server.ui_listen, "127.0.0.1:9092".parse().unwrap());
    assert_eq!(server.refresh_margin, Duration::from_secs(180));
    assert_eq!(server.pending_auth_ttl, Duration::from_secs(900));

    assert_eq!(proxy.connect_timeout, Duration::from_secs(15));
    assert_eq!(proxy.request_timeout, Some(Duration::from_secs(120)));
    assert!(proxy.strip_www_authenticate);
    assert!(proxy.auth.is_authenticated());
    let mut valid_headers = HeaderMap::new();
    valid_headers.insert(
        HeaderName::from_static("authorization"),
        HeaderValue::from_static("Bearer gateway-file-secret-123"),
    );
    assert!(proxy.auth.verify_request_headers(&valid_headers));
    let mut bad_headers = HeaderMap::new();
    bad_headers.insert(
        HeaderName::from_static("authorization"),
        HeaderValue::from_static("Bearer wrong-token"),
    );
    assert!(!proxy.auth.verify_request_headers(&bad_headers));

    assert_eq!(ui.title, "Homelab Auth");
    assert_eq!(
        ui.callback_url().as_str(),
        "https://homelab.example.ts.net/auth/callback"
    );

    match &storage {
        StorageSpec::EncryptedFile { dir, key } => {
            assert_eq!(dir, Path::new("/var/lib/oauth-broker"));
            assert_eq!(key.as_bytes()[0], 0x01);
            assert_eq!(key.as_bytes()[31], 0xef);
        }
        other => panic!("unexpected storage: {other:?}"),
    }

    match credentials
        .get(&CredentialId::new("api-key").unwrap())
        .unwrap()
    {
        CredentialSpec::Static(s) => {
            assert_eq!(s.scheme(), "Token");
            assert_eq!(
                s.dispense_header().into_header_value(),
                "Token file-secret-token"
            );
        }
        other => panic!("unexpected cred: {other:?}"),
    }

    let google = credentials
        .get(&CredentialId::new("google-work").unwrap())
        .unwrap();
    assert_eq!(google.kind(), CredentialKind::OAuthStatic);
    match google {
        CredentialSpec::OAuth(o) => {
            match &o.client {
                OAuthClientMode::StaticClient {
                    client_id,
                    client_secret,
                } => {
                    assert_eq!(client_id, "google-cid-123");
                    assert_eq!(
                        client_secret.as_ref().unwrap().expose_secret(),
                        "google-client-secret"
                    );
                }
                other => panic!("unexpected client mode: {other:?}"),
            }
            assert!(matches!(
                &o.discovery,
                DiscoveryMode::Issuer {
                    auth_server,
                    resource: None,
                } if auth_server.as_str() == "https://accounts.google.com/"
            ));
            assert_eq!(
                o.redirect_uri.as_str(),
                "https://homelab.example.ts.net/auth/callback"
            );
            assert_eq!(
                o.extra_auth_params.get("access_type").map(String::as_str),
                Some("offline")
            );
        }
        other => panic!("unexpected cred: {other:?}"),
    }

    let dcr = credentials
        .get(&CredentialId::new("notion-dcr").unwrap())
        .unwrap();
    assert_eq!(dcr.kind(), CredentialKind::OAuthDcr);
    match dcr {
        CredentialSpec::OAuth(o) => {
            assert!(matches!(
                &o.client,
                OAuthClientMode::DynamicRegistration { client_name } if client_name == "Homelab Broker"
            ));
            assert!(matches!(
                &o.discovery,
                DiscoveryMode::Resource { resource } if resource.as_str() == "https://api.notion.example/v1"
            ));
            assert!(o.pkce);
        }
        other => panic!("unexpected cred: {other:?}"),
    }

    // Verify routes are sorted longest-prefix-first and preserve extra_headers / strip_www_authenticate.
    assert_eq!(routes.len(), 3);
    assert_eq!(routes.routes()[0].prefix().as_str(), "/google/drive");

    let (drive_route, drive_url) = routes
        .resolve("/google/drive/files", Some("pageSize=10"))
        .unwrap();
    assert_eq!(drive_route.credential().as_str(), "google-work");
    assert_eq!(
        drive_url.as_str(),
        "https://drive.googleapis.com/api/v1/files?pageSize=10"
    );
    assert!(drive_route.strip_www_authenticate());
    assert_eq!(
        drive_route.extra_headers(),
        &[(
            HeaderName::from_static("x-goog-user-project"),
            HeaderValue::from_static("my-gcp-project")
        )]
    );

    let (static_route, static_url) = routes.resolve("/static", None).unwrap();
    assert_eq!(static_route.credential().as_str(), "api-key");
    assert!(!static_route.strip_www_authenticate());
    assert_eq!(static_url.as_str(), "https://static.example.com/v1");
}

#[test]
fn defaults_are_applied_for_minimal_config() {
    let toml = r#"
[proxy]
allow_unauthenticated = true

[ui]
public_base_url = "https://auth.example.com/broker/"

[storage]
type = "memory"

[credentials.slack]
type = "oauth_static"
authorization_endpoint = "https://slack.com/oauth/v2/authorize"
token_endpoint = "https://slack.com/api/oauth.v2.access"
client_id = "slack-cid"

[routes."/"]
credential = "slack"
upstream = "https://slack.com/api"
"#;

    let cfg = ResolvedConfig::from_toml_str_with_env(toml, map_env(&[])).unwrap();
    assert_eq!(cfg.server().proxy_listen, DEFAULT_PROXY_LISTEN);
    assert_eq!(cfg.server().ui_listen, DEFAULT_UI_LISTEN);
    assert_eq!(cfg.server().refresh_margin, DEFAULT_REFRESH_MARGIN);
    assert_eq!(cfg.server().pending_auth_ttl, DEFAULT_PENDING_AUTH_TTL);

    assert_eq!(cfg.proxy().auth, GatewayAuthMode::Unauthenticated);
    assert_eq!(cfg.proxy().connect_timeout, DEFAULT_PROXY_CONNECT_TIMEOUT);
    assert_eq!(cfg.proxy().request_timeout, None);
    assert_eq!(
        cfg.proxy().strip_www_authenticate,
        DEFAULT_STRIP_WWW_AUTHENTICATE
    );

    assert_eq!(cfg.ui().title, DEFAULT_UI_TITLE);
    assert_eq!(
        cfg.ui().callback_url().as_str(),
        "https://auth.example.com/broker/auth/callback"
    );
    assert_eq!(cfg.storage(), &StorageSpec::Memory);
    assert_eq!(cfg.routes().len(), 1);
    let (root_route, root_url) = cfg.routes().resolve("/chat.postMessage", None).unwrap();
    assert_eq!(root_route.credential().as_str(), "slack");
    assert!(root_route.strip_www_authenticate());
    assert_eq!(root_url.as_str(), "https://slack.com/api/chat.postMessage");
}

#[test]
fn supports_base64_and_raw_encryption_keys() {
    let dir = TempDir::new().unwrap();
    let raw_bytes = [0x42u8; 32];
    let raw_path = dir.path().join("raw.key");
    std::fs::write(&raw_path, raw_bytes).unwrap();

    let b64 = base64::engine::general_purpose::STANDARD.encode(raw_bytes);
    let b64_path = dir.path().join("b64.key");
    std::fs::write(&b64_path, format!("{b64}\n")).unwrap();

    let from_raw =
        parse_encryption_key_bytes("storage.key_file", &std::fs::read(&raw_path).unwrap()).unwrap();
    let from_b64_file =
        parse_encryption_key_bytes("storage.key_file", &std::fs::read(&b64_path).unwrap()).unwrap();
    let from_b64_env = parse_encryption_key_str("storage.key_env", &b64).unwrap();

    assert_eq!(from_raw, from_b64_file);
    assert_eq!(from_raw, from_b64_env);
    assert_eq!(from_raw.as_bytes(), &raw_bytes);

    assert!(matches!(
        parse_encryption_key_str("storage.key_env", "too-short"),
        Err(ConfigError::InvalidEncryptionKey { .. })
    ));
}

#[test]
fn enforces_fail_closed_proxy_auth_and_timeout_invariants() {
    // 1. Missing [proxy] section completely -> Stage 1 Parse error.
    let missing_proxy = r#"
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
"#;
    assert!(matches!(
        RawConfig::parse(missing_proxy),
        Err(ConfigError::Parse(_))
    ));

    // 2. [proxy] with neither auth_token_env, auth_token_file, nor allow_unauthenticated = true.
    let empty_proxy = r#"
[proxy]
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(empty_proxy),
        Err(ConfigError::InvalidSecretSource { .. })
    ));

    // 3. allow_unauthenticated = true combined with auth_token_env.
    let unauth_plus_env = r#"
[proxy]
allow_unauthenticated = true
auth_token_env = "GW_TOKEN"
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(unauth_plus_env),
        Err(ConfigError::InvalidSecretSource { .. })
    ));

    // 4. allow_unauthenticated = true combined with auth_token_file.
    let unauth_plus_file = r#"
[proxy]
allow_unauthenticated = true
auth_token_file = "/run/secrets/gw"
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(unauth_plus_file),
        Err(ConfigError::InvalidSecretSource { .. })
    ));

    // 5. Both auth_token_env and auth_token_file.
    let both_auth_sources = r#"
[proxy]
auth_token_env = "GW_TOKEN"
auth_token_file = "/run/secrets/gw"
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(both_auth_sources),
        Err(ConfigError::InvalidSecretSource { .. })
    ));

    // 6. Zero connect_timeout_secs or request_timeout_secs rejected at Stage 2.
    let zero_connect = r#"
[proxy]
allow_unauthenticated = true
connect_timeout_secs = 0
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(zero_connect),
        Err(ConfigError::InvalidValue { .. })
    ));

    let zero_request = r#"
[proxy]
allow_unauthenticated = true
request_timeout_secs = 0
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(zero_request),
        Err(ConfigError::InvalidValue { .. })
    ));

    // 7. Missing gateway token env var succeeds at Stage 2 (--syntax-only) and fails at Stage 3.
    let env_proxy = r#"
[proxy]
auth_token_env = "MISSING_GW_TOKEN"
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
"#;
    let checked = SyntaxCheckedConfig::from_toml_str(env_proxy).unwrap();
    assert!(matches!(
        checked.clone().resolve_with(map_env(&[])),
        Err(ConfigError::MissingEnvVar { .. })
    ));

    // 8. Gateway token containing whitespace fails at Stage 3 with InvalidAuthHeader.
    assert!(matches!(
        checked.resolve_with(map_env(&[("MISSING_GW_TOKEN", "bad token")])),
        Err(ConfigError::InvalidAuthHeader { .. })
    ));
}

#[test]
fn validates_routes_referential_integrity_health_collisions_and_headers() {
    let base = r#"
[proxy]
allow_unauthenticated = true

[ui]
public_base_url = "https://example.com"

[storage]
type = "memory"

[credentials.svc]
type = "static"
token_env = "TOK"
"#;

    // 1. Unknown credential referenced by route -> Stage 2 UnknownRouteCredential.
    let unknown_cred = format!(
        r#"{base}
[routes."/api"]
credential = "does-not-exist"
upstream = "https://api.example.com/v1"
"#
    );
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(&unknown_cred),
        Err(ConfigError::UnknownRouteCredential { .. })
    ));

    // 2. Reserved health probe collisions rejected at Stage 2.
    for colliding in ["/_healthz", "/healthz", "/_healthz/ready", "/healthz/live"] {
        let cfg = format!(
            r#"{base}
[routes."{colliding}"]
credential = "svc"
upstream = "https://api.example.com/v1"
"#
        );
        assert!(
            matches!(
                SyntaxCheckedConfig::from_toml_str(&cfg),
                Err(ConfigError::InvalidValue { .. })
            ),
            "expected reserved health prefix '{colliding}' to be rejected"
        );
    }

    // 3. Invalid route prefix syntax rejected at Stage 2.
    for bad_prefix in ["no-leading-slash", "/trailing/", "/a//b", "/a/../b"] {
        let cfg = format!(
            r#"{base}
[routes."{bad_prefix}"]
credential = "svc"
upstream = "https://api.example.com/v1"
"#
        );
        assert!(
            matches!(
                SyntaxCheckedConfig::from_toml_str(&cfg),
                Err(ConfigError::InvalidRoutePrefix(_))
            ),
            "expected bad route prefix '{bad_prefix}' to be rejected"
        );
    }

    // 4. Upstream with query string, fragment, or non-http scheme rejected at Stage 2.
    for bad_upstream in [
        "https://api.example.com/v1?a=1",
        "https://api.example.com/v1#frag",
        "ftp://api.example.com/v1",
        "https://user:pass@api.example.com/v1",
    ] {
        let cfg = format!(
            r#"{base}
[routes."/api"]
credential = "svc"
upstream = "{bad_upstream}"
"#
        );
        assert!(
            matches!(
                SyntaxCheckedConfig::from_toml_str(&cfg),
                Err(ConfigError::InvalidRoute(
                    InvalidRoute::InvalidUpstream { .. }
                ))
            ),
            "expected bad upstream '{bad_upstream}' to be rejected"
        );
    }

    // 5. Forbidden extra_headers (Authorization, Host, hop-by-hop) rejected at Stage 2.
    for forbidden in [
        "Authorization",
        "authorization",
        "Host",
        "Connection",
        "Transfer-Encoding",
        "Content-Length",
        "Upgrade",
    ] {
        let cfg = format!(
            r#"{base}
[routes."/api"]
credential = "svc"
upstream = "https://api.example.com/v1"
[routes."/api".extra_headers]
"{forbidden}" = "forbidden-val"
"#
        );
        assert!(
            matches!(
                SyntaxCheckedConfig::from_toml_str(&cfg),
                Err(ConfigError::InvalidRoute(
                    InvalidRoute::ForbiddenHeader { .. }
                ))
            ),
            "expected forbidden extra header '{forbidden}' to be rejected"
        );
    }

    // 6. Header value containing newline rejected at Stage 2.
    let bad_header_val = format!(
        r#"{base}
[routes."/api"]
credential = "svc"
upstream = "https://api.example.com/v1"
[routes."/api".extra_headers]
"X-Test" = "line1\nline2"
"#
    );
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(&bad_header_val),
        Err(ConfigError::InvalidValue { .. })
    ));

    // 7. Unknown field inside route table rejected at Stage 1.
    let unknown_route_field = format!(
        r#"{base}
[routes."/api"]
credential = "svc"
upstream = "https://api.example.com/v1"
bogus = 1
"#
    );
    assert!(matches!(
        RawConfig::parse(&unknown_route_field),
        Err(ConfigError::Parse(_))
    ));
}

#[test]
fn rejects_invalid_configs_at_appropriate_pipeline_stage() {
    // 1. Unknown field rejected at Stage 1 (TOML parse).
    let unknown_field = r#"
[proxy]
allow_unauthenticated = true
[ui]
public_base_url = "https://example.com"
bogus = true
[storage]
type = "memory"
"#;
    assert!(matches!(
        RawConfig::parse(unknown_field),
        Err(ConfigError::Parse(_))
    ));

    // 2. Identical proxy_listen and ui_listen rejected at Stage 2.
    let same_listen = r#"
[server]
proxy_listen = "127.0.0.1:8090"
ui_listen = "127.0.0.1:8090"
[proxy]
allow_unauthenticated = true
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(same_listen),
        Err(ConfigError::InvalidValue { .. })
    ));

    // 3. Invalid credential id rejected at Stage 2.
    let bad_id = r#"
[proxy]
allow_unauthenticated = true
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials."Bad/Name"]
type = "static"
token_env = "TOK"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(bad_id),
        Err(ConfigError::InvalidCredentialId(_))
    ));

    // 4. Both token_env and token_file rejected at Stage 2.
    let both_tokens = r#"
[proxy]
allow_unauthenticated = true
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "static"
token_env = "TOK"
token_file = "/run/secrets/tok"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(both_tokens),
        Err(ConfigError::InvalidSecretSource { .. })
    ));

    // 5. oauth_static missing endpoints rejected at Stage 2.
    let missing_endpoints = r#"
[proxy]
allow_unauthenticated = true
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "oauth_static"
client_id = "cid"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(missing_endpoints),
        Err(ConfigError::InvalidEndpoint { .. })
    ));

    // 6. encrypted_file missing key_file and key_env rejected at Stage 2.
    let missing_key = r#"
[proxy]
allow_unauthenticated = true
[ui]
public_base_url = "https://example.com"
[storage]
type = "encrypted_file"
dir = "/tmp/broker"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(missing_key),
        Err(ConfigError::InvalidSecretSource { .. })
    ));

    // 7. Missing env var succeeds at Stage 2 (`check --syntax-only`) and fails at Stage 3 (`resolve`).
    let missing_env = r#"
[proxy]
allow_unauthenticated = true
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "static"
token_env = "MISSING_VAR"
"#;
    let checked = SyntaxCheckedConfig::from_toml_str(missing_env).unwrap();
    assert_eq!(checked.credential_count(), 1);
    assert_eq!(checked.route_count(), 0);
    assert!(matches!(
        checked.resolve_with(map_env(&[])),
        Err(ConfigError::MissingEnvVar { .. })
    ));

    // 8. Non-http/https public_base_url rejected at Stage 2.
    let bad_scheme = r#"
[proxy]
allow_unauthenticated = true
[ui]
public_base_url = "ftp://example.com"
[storage]
type = "memory"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(bad_scheme),
        Err(ConfigError::InvalidUrl { .. })
    ));

    // 9. Unknown field inside credential table rejected at Stage 1.
    let bad_cred_field = r#"
[proxy]
allow_unauthenticated = true
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "static"
token_env = "TOK"
unknown_key = 123
"#;
    assert!(matches!(
        RawConfig::parse(bad_cred_field),
        Err(ConfigError::Parse(_))
    ));

    // 10. Partial explicit endpoints rejected at Stage 2.
    let partial_endpoints = r#"
[proxy]
allow_unauthenticated = true
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "oauth_static"
authorization_endpoint = "https://auth.example/authorize"
client_id = "cid"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(partial_endpoints),
        Err(ConfigError::InvalidEndpoint { .. })
    ));

    // 11. Multiple client_id sources rejected at Stage 2.
    let dup_client_id = r#"
[proxy]
allow_unauthenticated = true
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "oauth_static"
auth_server = "https://auth.example"
client_id = "inline"
client_id_env = "CID_ENV"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(dup_client_id),
        Err(ConfigError::InvalidSecretSource { .. })
    ));

    // 12. Multiple client_secret sources rejected at Stage 2.
    let dup_client_secret = r#"
[proxy]
allow_unauthenticated = true
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "oauth_static"
auth_server = "https://auth.example"
client_id = "inline"
client_secret_env = "SEC_ENV"
client_secret_file = "/run/secrets/sec"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(dup_client_secret),
        Err(ConfigError::InvalidSecretSource { .. })
    ));

    // 13. Reserved OAuth parameter in extra_auth_params rejected at Stage 2.
    let reserved_param = r#"
[proxy]
allow_unauthenticated = true
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "oauth_static"
auth_server = "https://auth.example"
client_id = "inline"
[credentials.svc.extra_auth_params]
state = "override-attempt"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(reserved_param),
        Err(ConfigError::InvalidValue { .. })
    ));

    // 14. Leading/trailing whitespace in extra_auth_params keys rejected at Stage 2.
    let padded_param = r#"
[proxy]
allow_unauthenticated = true
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "oauth_static"
auth_server = "https://auth.example"
client_id = "inline"
[credentials.svc.extra_auth_params]
" state " = "sneaky-override"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(padded_param),
        Err(ConfigError::InvalidValue { .. })
    ));

    // 15. Static token containing embedded newline rejected at Stage 3.
    let invalid_header_token = r#"
[proxy]
allow_unauthenticated = true
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials.svc]
type = "static"
token_env = "BAD_TOK"
"#;
    assert!(matches!(
        ResolvedConfig::from_toml_str_with_env(
            invalid_header_token,
            map_env(&[("BAD_TOK", "line1\nline2")])
        ),
        Err(ConfigError::InvalidAuthHeader { .. })
    ));
}

#[test]
fn loads_config_from_file_with_file_storage_and_overrides() {
    let dir = TempDir::new().unwrap();
    let cid_file = dir.path().join("client_id");
    std::fs::write(&cid_file, "file-client-id\n").unwrap();
    let cfg_path = dir.path().join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"
[proxy]
auth_token_env = "GW_BEARER"

[ui]
public_base_url = "https://broker.example.net/sub"

[storage]
type = "file"
dir = "{state_dir}"

[credentials.static-env]
type = "static"
token_env = "STATIC_TOK"

[credentials.oauth-resource]
type = "oauth_static"
resource = "https://api.example.net/v1"
client_id_file = "{cid_file}"
redirect_uri = "https://custom.example.net/cb"
pkce = false

[credentials.dcr-custom]
type = "oauth_dcr"
resource = "https://service.example.net"
auth_server = "https://id.example.net"
redirect_uri = "https://custom.example.net/dcr-cb"

[routes."/svc"]
credential = "static-env"
upstream = "https://svc.example.net/api"
"#,
            state_dir = dir.path().display(),
            cid_file = cid_file.display()
        ),
    )
    .unwrap();

    let checked = SyntaxCheckedConfig::from_file(&cfg_path).unwrap();
    assert_eq!(checked.credential_count(), 3);
    assert_eq!(checked.route_count(), 1);

    let cfg = checked
        .resolve_with(map_env(&[
            ("GW_BEARER", "gw-secret-val"),
            ("STATIC_TOK", "env-token-val"),
        ]))
        .unwrap();
    assert_eq!(
        cfg.storage(),
        &StorageSpec::File {
            dir: dir.path().to_path_buf()
        }
    );
    assert_eq!(
        cfg.ui().callback_url().as_str(),
        "https://broker.example.net/sub/auth/callback"
    );

    match cfg
        .credential(&CredentialId::new("static-env").unwrap())
        .unwrap()
    {
        CredentialSpec::Static(s) => {
            assert_eq!(s.scheme(), "Bearer");
            assert_eq!(
                s.dispense_header().into_header_value(),
                "Bearer env-token-val"
            );
        }
        other => panic!("unexpected cred: {other:?}"),
    }

    match cfg
        .credential(&CredentialId::new("oauth-resource").unwrap())
        .unwrap()
    {
        CredentialSpec::OAuth(o) => {
            assert!(matches!(
                &o.client,
                OAuthClientMode::StaticClient { client_id, .. } if client_id == "file-client-id"
            ));
            assert!(matches!(
                &o.discovery,
                DiscoveryMode::Resource { resource } if resource.as_str() == "https://api.example.net/v1"
            ));
            assert!(!o.pkce);
            assert_eq!(o.redirect_uri.as_str(), "https://custom.example.net/cb");
        }
        other => panic!("unexpected cred: {other:?}"),
    }

    match cfg
        .credential(&CredentialId::new("dcr-custom").unwrap())
        .unwrap()
    {
        CredentialSpec::OAuth(o) => {
            assert!(matches!(
                &o.client,
                OAuthClientMode::DynamicRegistration { client_name } if client_name == DEFAULT_DCR_CLIENT_NAME
            ));
            assert!(matches!(
                &o.discovery,
                DiscoveryMode::Issuer {
                    auth_server,
                    resource: Some(resource),
                } if auth_server.as_str() == "https://id.example.net/"
                    && resource.as_str() == "https://service.example.net/"
            ));
            assert_eq!(o.redirect_uri.as_str(), "https://custom.example.net/dcr-cb");
        }
        other => panic!("unexpected cred: {other:?}"),
    }
}
