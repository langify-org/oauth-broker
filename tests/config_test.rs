use std::collections::HashMap;
use std::path::Path;

use base64::Engine as _;
use chrono::Duration;
use tempfile::TempDir;

use oauth_broker::config::{
    parse_encryption_key_bytes, parse_encryption_key_str, RawConfig, ResolvedConfig,
    SyntaxCheckedConfig,
};
use oauth_broker::kernel::{
    ConfigError, CredentialId, CredentialKind, CredentialSpec, DiscoveryMode, OAuthClientMode,
    StorageSpec, DEFAULT_DCR_CLIENT_NAME, DEFAULT_PENDING_AUTH_TTL_SECS,
    DEFAULT_REFRESH_MARGIN_SECS, DEFAULT_TOKEN_LISTEN, DEFAULT_UI_LISTEN, DEFAULT_UI_TITLE,
};

fn map_env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |key: &str| map.get(key).cloned()
}

#[test]
fn parses_and_resolves_full_config_with_all_credential_and_storage_types() {
    let dir = TempDir::new().unwrap();
    let token_file = dir.path().join("static_token");
    std::fs::write(&token_file, "file-secret-token\n").unwrap();
    let client_secret_file = dir.path().join("google_secret");
    std::fs::write(&client_secret_file, "google-client-secret\r\n").unwrap();
    let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    let toml = format!(
        r#"
[server]
token_listen = "127.0.0.1:9091"
ui_listen = "127.0.0.1:9092"
refresh_margin_secs = 180
pending_auth_ttl_secs = 900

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
"#,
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

    assert_eq!(cfg.server().token_listen, "127.0.0.1:9091".parse().unwrap());
    assert_eq!(cfg.server().ui_listen, "127.0.0.1:9092".parse().unwrap());
    assert_eq!(cfg.server().refresh_margin, Duration::seconds(180));
    assert_eq!(cfg.server().pending_auth_ttl, Duration::seconds(900));
    assert_eq!(cfg.ui().title, "Homelab Auth");
    assert_eq!(
        cfg.ui().callback_url().as_str(),
        "https://homelab.example.ts.net/auth/callback"
    );

    match cfg.storage() {
        StorageSpec::EncryptedFile { dir, key } => {
            assert_eq!(dir, Path::new("/var/lib/oauth-broker"));
            assert_eq!(key.as_bytes()[0], 0x01);
            assert_eq!(key.as_bytes()[31], 0xef);
        }
        other => panic!("unexpected storage: {other:?}"),
    }

    let static_cred = cfg
        .credential(&CredentialId::new("api-key").unwrap())
        .unwrap();
    match static_cred {
        CredentialSpec::Static(s) => {
            assert_eq!(s.token().expose_secret(), "file-secret-token");
            assert_eq!(s.scheme(), "Token");
            assert_eq!(
                s.authorization_header().as_header_value(),
                "Token file-secret-token"
            );
        }
        other => panic!("unexpected cred: {other:?}"),
    }

    let google = cfg
        .credential(&CredentialId::new("google-work").unwrap())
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

    let dcr = cfg
        .credential(&CredentialId::new("notion-dcr").unwrap())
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
            assert_eq!(
                o.redirect_uri.as_str(),
                "https://homelab.example.ts.net/auth/callback"
            );
        }
        other => panic!("unexpected cred: {other:?}"),
    }

    // Verify ResolvedConfig Debug output never leaks any resolved secret.
    let debug = format!("{cfg:?}");
    assert!(!debug.contains("file-secret-token"));
    assert!(!debug.contains("google-client-secret"));
    assert!(!debug.contains(key_hex));
}

#[test]
fn defaults_are_applied_for_minimal_config() {
    let toml = r#"
[ui]
public_base_url = "https://auth.example.com/broker/"

[storage]
type = "memory"

[credentials.slack]
type = "oauth_static"
authorization_endpoint = "https://slack.com/oauth/v2/authorize"
token_endpoint = "https://slack.com/api/oauth.v2.access"
client_id = "slack-cid"
"#;

    let cfg = ResolvedConfig::from_toml_str_with_env(toml, map_env(&[])).unwrap();
    assert_eq!(cfg.server().token_listen, DEFAULT_TOKEN_LISTEN);
    assert_eq!(cfg.server().ui_listen, DEFAULT_UI_LISTEN);
    assert_eq!(
        cfg.server().refresh_margin,
        Duration::seconds(DEFAULT_REFRESH_MARGIN_SECS as i64)
    );
    assert_eq!(
        cfg.server().pending_auth_ttl,
        Duration::seconds(DEFAULT_PENDING_AUTH_TTL_SECS as i64)
    );
    assert_eq!(cfg.ui().title, DEFAULT_UI_TITLE);
    assert_eq!(
        cfg.ui().callback_url().as_str(),
        "https://auth.example.com/broker/auth/callback"
    );
    assert_eq!(cfg.storage(), &StorageSpec::Memory);

    match cfg
        .credential(&CredentialId::new("slack").unwrap())
        .unwrap()
    {
        CredentialSpec::OAuth(o) => {
            assert!(o.pkce);
            assert!(matches!(
                &o.client,
                OAuthClientMode::StaticClient {
                    client_id,
                    client_secret: None,
                } if client_id == "slack-cid"
            ));
            assert!(matches!(
                &o.discovery,
                DiscoveryMode::Explicit {
                    authorization_endpoint,
                    token_endpoint,
                    resource: None,
                } if authorization_endpoint.as_str() == "https://slack.com/oauth/v2/authorize"
                    && token_endpoint.as_str() == "https://slack.com/api/oauth.v2.access"
            ));
            assert_eq!(
                o.redirect_uri.as_str(),
                "https://auth.example.com/broker/auth/callback"
            );
        }
        other => panic!("unexpected cred: {other:?}"),
    }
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
fn rejects_invalid_configs_at_appropriate_pipeline_stage() {
    // 1. Unknown field rejected at Stage 1 (TOML parse)
    let unknown_field = r#"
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

    // 2. Identical token_listen and ui_listen rejected at Stage 2
    let same_listen = r#"
[server]
token_listen = "127.0.0.1:8091"
ui_listen = "127.0.0.1:8091"
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(same_listen),
        Err(ConfigError::InvalidValue { .. })
    ));

    // 3. Invalid credential id rejected at Stage 1
    let bad_id = r#"
[ui]
public_base_url = "https://example.com"
[storage]
type = "memory"
[credentials."Bad/Name"]
type = "static"
token_env = "TOK"
"#;
    assert!(matches!(
        RawConfig::parse(bad_id),
        Err(ConfigError::Parse(_))
    ));

    // 4. Both token_env and token_file rejected at Stage 2
    let both_tokens = r#"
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

    // 5. oauth_static missing endpoints rejected at Stage 2
    let missing_endpoints = r#"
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

    // 6. encrypted_file missing key_file and key_env rejected at Stage 2
    let missing_key = r#"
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

    // 7. Missing env var succeeds at Stage 2 (`check --syntax-only`) and fails at Stage 3 (`resolve`)
    let missing_env = r#"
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
    assert!(matches!(
        checked.resolve_with(map_env(&[])),
        Err(ConfigError::MissingEnvVar { .. })
    ));

    // 8. Non-http/https public_base_url rejected at Stage 2
    let bad_scheme = r#"
[ui]
public_base_url = "ftp://example.com"
[storage]
type = "memory"
"#;
    assert!(matches!(
        SyntaxCheckedConfig::from_toml_str(bad_scheme),
        Err(ConfigError::InvalidUrl { .. })
    ));

    // 9. Unknown field inside credential table rejected at Stage 1
    let bad_cred_field = r#"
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

    // 10. Partial explicit endpoints rejected at Stage 2
    let partial_endpoints = r#"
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

    // 11. Multiple client_id sources rejected at Stage 2
    let dup_client_id = r#"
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

    // 12. Multiple client_secret sources rejected at Stage 2
    let dup_client_secret = r#"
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

    // 13. Reserved OAuth parameter in extra_auth_params rejected at Stage 2
    let reserved_param = r#"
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

    // 14. Leading/trailing whitespace in extra_auth_params keys rejected at Stage 2
    let padded_param = r#"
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

    // 15. Static token containing embedded newline rejected at Stage 3
    let invalid_header_token = r#"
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
"#,
            state_dir = dir.path().display(),
            cid_file = cid_file.display()
        ),
    )
    .unwrap();

    let checked = SyntaxCheckedConfig::from_file(&cfg_path).unwrap();
    assert_eq!(checked.credential_count(), 3);

    let cfg = checked
        .resolve_with(map_env(&[("STATIC_TOK", "env-token-val")]))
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
            assert_eq!(s.token().expose_secret(), "env-token-val");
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
