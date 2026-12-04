use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use url::Url;

use oauth_broker::kernel::{DiscoveryMode, OAuthError, SecretString, RESERVED_AUTH_PARAMS};
use oauth_broker::protocol::discovery::{
    auth_server_discovery_urls, protected_resource_discovery_urls,
};
use oauth_broker::protocol::{
    build_authorization_url, discover_metadata, generate_pkce_verifier, generate_state,
    pkce_s256_challenge, AuthorizationUrlParams, ClientRegistrationRequest, OAuthClient,
    ReqwestOAuthClient, TokenExchangeRequest, TokenRefreshRequest,
};

struct MockServer {
    base_url: Url,
    handle: JoinHandle<()>,
}

impl MockServer {
    async fn start(app: Router) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            base_url: Url::parse(&format!("http://{addr}")).unwrap(),
            handle,
        }
    }

    fn url(&self, path: &str) -> Url {
        self.base_url.join(path).unwrap()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn parse_form_body(body: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect()
}

// ---------------------------------------------------------------------------
// PKCE & CSPRNG tests (RFC 7636)
// ---------------------------------------------------------------------------

#[test]
fn pkce_s256_matches_rfc7636_appendix_b_vector() {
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

// ---------------------------------------------------------------------------
// Pure discovery URL construction tests (RFC 9728 §3.1, RFC 8414, OIDC 1.0)
// ---------------------------------------------------------------------------

#[test]
fn protected_resource_urls_path_scoped_and_root_fallback() {
    let resource = Url::parse("https://drive.googleapis.com/api/v1self?alt=json#frag").unwrap();
    let urls = protected_resource_discovery_urls(&resource).unwrap();
    assert_eq!(
        urls,
        vec![
            Url::parse(
                "https://drive.googleapis.com/.well-known/oauth-protected-resource/api/v1self?alt=json"
            )
            .unwrap(),
            Url::parse("https://drive.googleapis.com/.well-known/oauth-protected-resource")
                .unwrap(),
        ]
    );
}

#[test]
fn protected_resource_urls_root_only_when_no_path() {
    for raw in ["https://api.slack.com", "https://api.slack.com/"] {
        let resource = Url::parse(raw).unwrap();
        let urls = protected_resource_discovery_urls(&resource).unwrap();
        assert_eq!(
            urls,
            vec![Url::parse("https://api.slack.com/.well-known/oauth-protected-resource").unwrap()]
        );
    }
}

#[test]
fn auth_server_urls_normalize_trailing_slash_on_root_issuer() {
    for raw in [
        "https://accounts.google.com",
        "https://accounts.google.com/",
    ] {
        let issuer = Url::parse(raw).unwrap();
        let urls = auth_server_discovery_urls(&issuer).unwrap();
        assert_eq!(
            urls,
            vec![
                Url::parse("https://accounts.google.com/.well-known/oauth-authorization-server")
                    .unwrap(),
                Url::parse("https://accounts.google.com/.well-known/openid-configuration").unwrap(),
            ]
        );
    }
}

#[test]
fn auth_server_urls_include_rfc8414_and_oidc_fallbacks_for_path_issuer() {
    let issuer = Url::parse("https://auth.example.com/realms/main/").unwrap();
    let urls = auth_server_discovery_urls(&issuer).unwrap();
    assert_eq!(
        urls,
        vec![
            Url::parse(
                "https://auth.example.com/.well-known/oauth-authorization-server/realms/main"
            )
            .unwrap(),
            Url::parse("https://auth.example.com/.well-known/openid-configuration/realms/main")
                .unwrap(),
            Url::parse("https://auth.example.com/realms/main/.well-known/openid-configuration")
                .unwrap(),
            Url::parse(
                "https://auth.example.com/realms/main/.well-known/oauth-authorization-server"
            )
            .unwrap(),
        ]
    );
}

#[test]
fn discovery_url_builders_reject_non_http_schemes() {
    let ftp = Url::parse("ftp://files.example.com/resource").unwrap();
    assert!(matches!(
        protected_resource_discovery_urls(&ftp),
        Err(OAuthError::Configuration(_))
    ));
    assert!(matches!(
        auth_server_discovery_urls(&ftp),
        Err(OAuthError::Configuration(_))
    ));
}

// ---------------------------------------------------------------------------
// RFC 9728 Protected Resource Metadata HTTP discovery tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn discover_protected_resource_prefers_path_scoped_google_style() {
    let paths_hit: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let hit_clone = paths_hit.clone();

    let app = Router::new()
        .route(
            "/.well-known/oauth-protected-resource/api/v1self",
            get(
                |State(hits): State<Arc<Mutex<Vec<String>>>>, uri: Uri| async move {
                    hits.lock().unwrap().push(uri.path().to_owned());
                    Json(json!({
                        "resource": "https://drive.googleapis.com/api/v1self",
                        "authorization_servers": ["https://accounts.google.com/"],
                        "scopes_supported": ["https://www.googleapis.com/auth/drive.readonly"]
                    }))
                },
            ),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(
                |State(hits): State<Arc<Mutex<Vec<String>>>>, uri: Uri| async move {
                    hits.lock().unwrap().push(uri.path().to_owned());
                    Json(json!({
                        "resource": "https://drive.googleapis.com",
                        "authorization_servers": ["https://wrong.example.com"]
                    }))
                },
            ),
        )
        .with_state(hit_clone);

    let server = MockServer::start(app).await;
    let client = ReqwestOAuthClient::new().unwrap();

    let meta = client
        .discover_protected_resource(&server.url("/api/v1self"))
        .await
        .unwrap();

    assert_eq!(
        meta.resource.as_str(),
        "https://drive.googleapis.com/api/v1self"
    );
    assert_eq!(
        meta.authorization_servers,
        vec![Url::parse("https://accounts.google.com/").unwrap()]
    );
    assert_eq!(
        meta.scopes_supported,
        vec!["https://www.googleapis.com/auth/drive.readonly"]
    );
    assert_eq!(
        *paths_hit.lock().unwrap(),
        vec!["/.well-known/oauth-protected-resource/api/v1self"]
    );
}

#[tokio::test]
async fn discover_protected_resource_falls_back_to_root_slack_style() {
    let paths_hit: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let hit_clone = paths_hit.clone();

    let app = Router::new()
        .route(
            "/.well-known/oauth-protected-resource/api",
            get(
                |State(hits): State<Arc<Mutex<Vec<String>>>>, uri: Uri| async move {
                    hits.lock().unwrap().push(uri.path().to_owned());
                    StatusCode::NOT_FOUND
                },
            ),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(
                |State(hits): State<Arc<Mutex<Vec<String>>>>, uri: Uri| async move {
                    hits.lock().unwrap().push(uri.path().to_owned());
                    Json(json!({
                        "resource": "https://api.slack.com/api",
                        "authorization_servers": ["https://slack.com"],
                        "bearer_methods_supported": ["header"]
                    }))
                },
            ),
        )
        .with_state(hit_clone);

    let server = MockServer::start(app).await;
    let client = ReqwestOAuthClient::new().unwrap();

    let meta = client
        .discover_protected_resource(&server.url("/api"))
        .await
        .unwrap();

    assert_eq!(meta.resource.as_str(), "https://api.slack.com/api");
    assert_eq!(
        meta.authorization_servers,
        vec![Url::parse("https://slack.com").unwrap()]
    );
    assert_eq!(
        *paths_hit.lock().unwrap(),
        vec![
            "/.well-known/oauth-protected-resource/api",
            "/.well-known/oauth-protected-resource",
        ]
    );
}

#[tokio::test]
async fn discover_protected_resource_returns_discovery_error_when_all_404() {
    let app = Router::new().fallback(|| async { StatusCode::NOT_FOUND });
    let server = MockServer::start(app).await;
    let client = ReqwestOAuthClient::new().unwrap();

    let err = client
        .discover_protected_resource(&server.url("/api"))
        .await
        .unwrap_err();

    assert!(
        matches!(err, OAuthError::Discovery(_)),
        "unexpected error: {err:?}"
    );
}

// ---------------------------------------------------------------------------
// RFC 8414 & OIDC Authorization Server Metadata HTTP discovery tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn discover_auth_server_falls_back_to_oidc_and_normalizes_trailing_slash() {
    let paths_hit: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let hit_clone = paths_hit.clone();

    let app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(
                |State(hits): State<Arc<Mutex<Vec<String>>>>, uri: Uri| async move {
                    hits.lock().unwrap().push(uri.path().to_owned());
                    StatusCode::NOT_FOUND
                },
            ),
        )
        .route(
            "/.well-known/openid-configuration",
            get(
                |State(hits): State<Arc<Mutex<Vec<String>>>>, uri: Uri| async move {
                    hits.lock().unwrap().push(uri.path().to_owned());
                    Json(json!({
                        "issuer": "https://accounts.google.com",
                        "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
                        "token_endpoint": "https://oauth2.googleapis.com/token",
                        "code_challenge_methods_supported": ["plain", "S256"]
                    }))
                },
            ),
        )
        .with_state(hit_clone);

    let server = MockServer::start(app).await;
    let client = ReqwestOAuthClient::new().unwrap();

    let issuer_with_slash = Url::parse(&format!(
        "{}/",
        server.base_url.as_str().trim_end_matches('/')
    ))
    .unwrap();
    let meta = client
        .discover_auth_server(&issuer_with_slash)
        .await
        .unwrap();

    assert_eq!(
        meta.authorization_endpoint.as_str(),
        "https://accounts.google.com/o/oauth2/v2/auth"
    );
    assert_eq!(
        meta.token_endpoint.as_str(),
        "https://oauth2.googleapis.com/token"
    );
    assert_eq!(
        *paths_hit.lock().unwrap(),
        vec![
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
        ]
    );
}

#[tokio::test]
async fn discover_auth_server_path_issuer_tries_all_fallbacks_in_order() {
    let paths_hit: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let hit_clone = paths_hit.clone();

    let app = Router::new()
        .route(
            "/tenant1/.well-known/oauth-authorization-server",
            get(
                |State(hits): State<Arc<Mutex<Vec<String>>>>, uri: Uri| async move {
                    hits.lock().unwrap().push(uri.path().to_owned());
                    Json(json!({
                        "issuer": "https://auth.example.com/tenant1",
                        "authorization_endpoint": "https://auth.example.com/tenant1/authorize",
                        "token_endpoint": "https://auth.example.com/tenant1/token",
                        "registration_endpoint": "https://auth.example.com/tenant1/register"
                    }))
                },
            ),
        )
        .fallback(
            |State(hits): State<Arc<Mutex<Vec<String>>>>, uri: Uri| async move {
                hits.lock().unwrap().push(uri.path().to_owned());
                StatusCode::NOT_FOUND
            },
        )
        .with_state(hit_clone);

    let server = MockServer::start(app).await;
    let client = ReqwestOAuthClient::new().unwrap();

    let meta = client
        .discover_auth_server(&server.url("/tenant1/"))
        .await
        .unwrap();

    assert_eq!(
        meta.registration_endpoint.unwrap().as_str(),
        "https://auth.example.com/tenant1/register"
    );
    assert_eq!(
        *paths_hit.lock().unwrap(),
        vec![
            "/.well-known/oauth-authorization-server/tenant1",
            "/.well-known/openid-configuration/tenant1",
            "/tenant1/.well-known/openid-configuration",
            "/tenant1/.well-known/oauth-authorization-server",
        ]
    );
}

#[tokio::test]
async fn discover_auth_server_rejects_missing_or_empty_required_endpoints() {
    let app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server/empty-token",
            get(|| async {
                Json(json!({
                    "issuer": "https://auth.example.com",
                    "authorization_endpoint": "https://auth.example.com/authorize",
                    "token_endpoint": ""
                }))
            }),
        )
        .route(
            "/.well-known/oauth-authorization-server/bad-scheme",
            get(|| async {
                Json(json!({
                    "authorization_endpoint": "javascript:alert(1)",
                    "token_endpoint": "https://auth.example.com/token"
                }))
            }),
        );

    let server = MockServer::start(app).await;
    let client = ReqwestOAuthClient::new().unwrap();

    let err_empty = client
        .discover_auth_server(&server.url("/empty-token"))
        .await
        .unwrap_err();
    assert!(
        matches!(err_empty, OAuthError::InvalidResponse(_)),
        "expected InvalidResponse, got {err_empty:?}"
    );

    let err_scheme = client
        .discover_auth_server(&server.url("/bad-scheme"))
        .await
        .unwrap_err();
    assert!(
        matches!(err_scheme, OAuthError::InvalidResponse(_)),
        "expected InvalidResponse, got {err_scheme:?}"
    );
}

// ---------------------------------------------------------------------------
// Shared discover_metadata dispatch tests (Explicit / Issuer / Resource)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn discover_metadata_resolves_explicit_issuer_and_resource_modes() {
    // 1. Explicit mode needs no HTTP calls
    let client = ReqwestOAuthClient::new().unwrap();
    let explicit = discover_metadata(
        &client,
        &DiscoveryMode::Explicit {
            authorization_endpoint: Url::parse("https://auth.example.com/authorize").unwrap(),
            token_endpoint: Url::parse("https://auth.example.com/token").unwrap(),
            resource: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        explicit.authorization_endpoint.as_str(),
        "https://auth.example.com/authorize"
    );
    assert_eq!(
        explicit.token_endpoint.as_str(),
        "https://auth.example.com/token"
    );

    // 2. Resource mode chains RFC 9728 -> RFC 8414
    let auth_app = Router::new().route(
        "/.well-known/oauth-authorization-server",
        get(|| async {
            Json(json!({
                "issuer": "https://idp.example.com",
                "authorization_endpoint": "https://idp.example.com/authorize",
                "token_endpoint": "https://idp.example.com/token",
                "registration_endpoint": "https://idp.example.com/register"
            }))
        }),
    );
    let auth_server = MockServer::start(auth_app).await;
    let idp_url = auth_server.base_url.to_string();

    let resource_app = Router::new()
        .route(
            "/.well-known/oauth-protected-resource/v1",
            get(move || {
                let idp = idp_url.clone();
                async move {
                    Json(json!({
                        "resource": "https://api.example.com/v1",
                        "authorization_servers": [idp]
                    }))
                }
            }),
        )
        .route(
            "/.well-known/oauth-protected-resource/empty",
            get(|| async {
                Json(json!({
                    "resource": "https://api.example.com/empty",
                    "authorization_servers": []
                }))
            }),
        );
    let resource_server = MockServer::start(resource_app).await;

    let chained = discover_metadata(
        &client,
        &DiscoveryMode::Resource {
            resource: resource_server.url("/v1"),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        chained.authorization_endpoint.as_str(),
        "https://idp.example.com/authorize"
    );
    assert_eq!(
        chained.registration_endpoint.unwrap().as_str(),
        "https://idp.example.com/register"
    );

    // 3. Issuer mode queries auth server directly
    let from_issuer = discover_metadata(
        &client,
        &DiscoveryMode::Issuer {
            auth_server: auth_server.base_url.clone(),
            resource: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        from_issuer.token_endpoint.as_str(),
        "https://idp.example.com/token"
    );

    // 4. Resource mode errors when PRM has empty authorization_servers
    let err = discover_metadata(
        &client,
        &DiscoveryMode::Resource {
            resource: resource_server.url("/empty"),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, OAuthError::Discovery(_)),
        "expected Discovery error, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// RFC 7591 Dynamic Client Registration tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn register_client_handles_public_and_confidential_responses() {
    let received_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let bodies_clone = received_bodies.clone();

    let app = Router::new()
        .route(
            "/register/public",
            post(
                |State(bodies): State<Arc<Mutex<Vec<Value>>>>, Json(body): Json<Value>| async move {
                    bodies.lock().unwrap().push(body);
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "client_id": "dcr-public-id-123",
                            "token_endpoint_auth_method": "none"
                        })),
                    )
                },
            ),
        )
        .route(
            "/register/confidential",
            post(
                |State(bodies): State<Arc<Mutex<Vec<Value>>>>, Json(body): Json<Value>| async move {
                    bodies.lock().unwrap().push(body);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "client_id": "dcr-conf-id-456",
                            "client_secret": "dcr-secret-xyz"
                        })),
                    )
                },
            ),
        )
        .route(
            "/register/empty-secret",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "client_id": "dcr-empty-sec-789",
                        "client_secret": ""
                    })),
                )
            }),
        )
        .route(
            "/register/error",
            post(|| async {
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": "invalid_redirect_uri",
                        "error_description": "redirect_uri must use HTTPS"
                    })),
                )
            }),
        )
        .route(
            "/register/malformed-with-secret",
            post(|| async {
                (
                    StatusCode::CREATED,
                    [(header::CONTENT_TYPE, "application/json")],
                    r#"{"client_secret":"dcr-secret-must-not-leak"}"#,
                )
                    .into_response()
            }),
        )
        .with_state(bodies_clone);

    let server = MockServer::start(app).await;
    let client = ReqwestOAuthClient::new().unwrap();

    // 1. Public client response (201 Created, no client_secret)
    let public_req = ClientRegistrationRequest {
        registration_endpoint: server.url("/register/public"),
        redirect_uri: Url::parse("https://broker.example.ts.net/auth/callback").unwrap(),
        client_name: "oauth-broker".to_owned(),
        scopes: vec!["read".to_owned(), "write".to_owned()],
    };
    let registered_public = client.register_client(&public_req).await.unwrap();
    assert_eq!(registered_public.client_id, "dcr-public-id-123");
    assert!(registered_public.client_secret.is_none());
    assert_eq!(
        registered_public.redirect_uri,
        "https://broker.example.ts.net/auth/callback"
    );

    // 2. Confidential client response (200 OK, with client_secret)
    let conf_req = ClientRegistrationRequest {
        registration_endpoint: server.url("/register/confidential"),
        redirect_uri: Url::parse("https://broker.example.ts.net/auth/callback").unwrap(),
        client_name: "oauth-broker".to_owned(),
        scopes: vec![],
    };
    let registered_conf = client.register_client(&conf_req).await.unwrap();
    assert_eq!(registered_conf.client_id, "dcr-conf-id-456");
    assert_eq!(
        registered_conf
            .client_secret
            .as_ref()
            .unwrap()
            .expose_secret(),
        "dcr-secret-xyz"
    );

    // Verify exact RFC 7591 payloads sent by client
    {
        let recorded = received_bodies.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert_eq!(
            recorded[0],
            json!({
                "client_name": "oauth-broker",
                "redirect_uris": ["https://broker.example.ts.net/auth/callback"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
                "scope": "read write"
            })
        );
        assert!(recorded[1].get("scope").is_none());
    }

    // 3. Empty string client_secret treated as None
    let empty_sec_req = ClientRegistrationRequest {
        registration_endpoint: server.url("/register/empty-secret"),
        redirect_uri: Url::parse("https://broker.example.ts.net/auth/callback").unwrap(),
        client_name: "oauth-broker".to_owned(),
        scopes: vec![],
    };
    let registered_empty_sec = client.register_client(&empty_sec_req).await.unwrap();
    assert!(registered_empty_sec.client_secret.is_none());

    // 4. Error response maps to OAuthError::Registration
    let err_req = ClientRegistrationRequest {
        registration_endpoint: server.url("/register/error"),
        redirect_uri: Url::parse("http://insecure.example/callback").unwrap(),
        client_name: "oauth-broker".to_owned(),
        scopes: vec![],
    };
    let err = client.register_client(&err_req).await.unwrap_err();
    match err {
        OAuthError::Registration(msg) => {
            assert!(
                msg.contains("invalid_redirect_uri"),
                "unexpected msg: {msg}"
            );
        }
        other => panic!("expected OAuthError::Registration, got {other:?}"),
    }

    // 5. Parse failure on 201 never leaks client_secret in error message
    let err_parse = client
        .register_client(&ClientRegistrationRequest {
            registration_endpoint: server.url("/register/malformed-with-secret"),
            redirect_uri: Url::parse("https://broker.example.ts.net/auth/callback").unwrap(),
            client_name: "oauth-broker".to_owned(),
            scopes: vec![],
        })
        .await
        .unwrap_err();
    assert!(matches!(err_parse, OAuthError::InvalidResponse(_)));
    let rendered = format!("{err_parse} / {err_parse:?}");
    assert!(
        !rendered.contains("dcr-secret-must-not-leak"),
        "DCR parse error leaked client_secret: {rendered}"
    );
}

// ---------------------------------------------------------------------------
// build_authorization_url tests
// ---------------------------------------------------------------------------

#[test]
fn build_authorization_url_sets_pkce_s256_scopes_resource_and_extra_params() {
    let auth_endpoint = Url::parse("https://accounts.google.com/o/oauth2/v2/auth?hl=en").unwrap();
    let redirect_uri = Url::parse("https://broker.example.ts.net/auth/callback").unwrap();
    let resource = Url::parse("https://drive.googleapis.com/api/v1self").unwrap();
    let scopes = vec![
        "openid".to_owned(),
        "https://www.googleapis.com/auth/drive.readonly".to_owned(),
    ];
    let mut extra = BTreeMap::new();
    extra.insert("prompt".to_owned(), "consent".to_owned());
    extra.insert("access_type".to_owned(), "offline".to_owned());
    extra.insert(
        "resource".to_owned(),
        "https://ignored-duplicate.example".to_owned(),
    );

    let built = build_authorization_url(&AuthorizationUrlParams {
        authorization_endpoint: &auth_endpoint,
        client_id: "google-client-123",
        redirect_uri: &redirect_uri,
        scopes: &scopes,
        state: "csrf-state-xyz",
        pkce: true,
        resource: Some(&resource),
        extra_auth_params: &extra,
    })
    .unwrap();

    let verifier = built
        .pkce_verifier
        .as_ref()
        .expect("PKCE verifier must be returned when pkce=true");
    let expected_challenge = pkce_s256_challenge(verifier.expose_secret());

    let debug_str = format!("{built:?}");
    assert!(
        !debug_str.contains(verifier.expose_secret()),
        "BuiltAuthorizationUrl Debug must redact pkce_verifier"
    );

    let pairs: Vec<(String, String)> = built.url.query_pairs().into_owned().collect();
    // Existing query param preserved first; extra_auth_params in deterministic BTreeMap order
    assert_eq!(pairs[0], ("hl".to_owned(), "en".to_owned()));
    let access_type_pos = pairs.iter().position(|(k, _)| k == "access_type").unwrap();
    let prompt_pos = pairs.iter().position(|(k, _)| k == "prompt").unwrap();
    assert!(access_type_pos < prompt_pos);
    // Explicit resource is not duplicated by extra_auth_params["resource"]
    assert_eq!(pairs.iter().filter(|(k, _)| k == "resource").count(), 1);

    let params: HashMap<String, String> = pairs.into_iter().collect();
    assert_eq!(
        params.get("response_type").map(String::as_str),
        Some("code")
    );
    assert_eq!(
        params.get("client_id").map(String::as_str),
        Some("google-client-123")
    );
    assert_eq!(
        params.get("redirect_uri").map(String::as_str),
        Some("https://broker.example.ts.net/auth/callback")
    );
    assert_eq!(
        params.get("state").map(String::as_str),
        Some("csrf-state-xyz")
    );
    assert_eq!(
        params.get("scope").map(String::as_str),
        Some("openid https://www.googleapis.com/auth/drive.readonly")
    );
    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(
        params.get("code_challenge").map(String::as_str),
        Some(expected_challenge.as_str())
    );
    assert_eq!(
        params.get("resource").map(String::as_str),
        Some("https://drive.googleapis.com/api/v1self")
    );
    assert_eq!(
        params.get("access_type").map(String::as_str),
        Some("offline")
    );
    assert_eq!(params.get("prompt").map(String::as_str), Some("consent"));
}

#[test]
fn build_authorization_url_without_pkce_and_rejects_reserved_extra_params() {
    let auth_endpoint = Url::parse("https://auth.example.com/authorize").unwrap();
    let redirect_uri = Url::parse("https://broker.example.ts.net/auth/callback").unwrap();
    let empty_extra = BTreeMap::new();

    let built = build_authorization_url(&AuthorizationUrlParams {
        authorization_endpoint: &auth_endpoint,
        client_id: "cid-1",
        redirect_uri: &redirect_uri,
        scopes: &[],
        state: "state-1",
        pkce: false,
        resource: None,
        extra_auth_params: &empty_extra,
    })
    .unwrap();

    assert!(built.pkce_verifier.is_none());
    let params: HashMap<String, String> = built.url.query_pairs().into_owned().collect();
    assert!(!params.contains_key("code_challenge"));
    assert!(!params.contains_key("code_challenge_method"));
    assert!(!params.contains_key("scope"));
    assert!(!params.contains_key("resource"));

    for &reserved in RESERVED_AUTH_PARAMS {
        let mut bad_extra = BTreeMap::new();
        bad_extra.insert(reserved.to_owned(), "override".to_owned());
        let err = build_authorization_url(&AuthorizationUrlParams {
            authorization_endpoint: &auth_endpoint,
            client_id: "cid-1",
            redirect_uri: &redirect_uri,
            scopes: &[],
            state: "state-1",
            pkce: true,
            resource: None,
            extra_auth_params: &bad_extra,
        })
        .unwrap_err();
        assert!(
            matches!(err, OAuthError::Configuration(_)),
            "reserved param '{reserved}' should be rejected, got {err:?}"
        );
    }

    for whitespace_key in [
        "",
        "   ",
        " state ",
        " resource ",
        "prompt ",
        " access_type",
    ] {
        let mut bad_extra = BTreeMap::new();
        bad_extra.insert(whitespace_key.to_owned(), "val".to_owned());
        let err = build_authorization_url(&AuthorizationUrlParams {
            authorization_endpoint: &auth_endpoint,
            client_id: "cid-1",
            redirect_uri: &redirect_uri,
            scopes: &[],
            state: "state-1",
            pkce: true,
            resource: None,
            extra_auth_params: &bad_extra,
        })
        .unwrap_err();
        assert!(
            matches!(err, OAuthError::Configuration(_)),
            "non-canonical key '{whitespace_key}' should be rejected, got {err:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// exchange_code tests (public PKCE + confidential + redirect safety)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn exchange_code_public_pkce_sends_form_client_id_verifier_and_resource() {
    let app = Router::new().route(
        "/token",
        post(|headers: HeaderMap, body: String| async move {
            assert!(
                headers.get(header::AUTHORIZATION).is_none(),
                "public client must not send Authorization Basic header"
            );
            let form = parse_form_body(&body);
            assert_eq!(
                form.get("grant_type").map(String::as_str),
                Some("authorization_code")
            );
            assert_eq!(
                form.get("client_id").map(String::as_str),
                Some("public-pkce-client")
            );
            assert!(!form.contains_key("client_secret"));
            assert_eq!(form.get("code").map(String::as_str), Some("auth-code-123"));
            assert_eq!(
                form.get("redirect_uri").map(String::as_str),
                Some("https://broker.example.ts.net/auth/callback")
            );
            assert_eq!(
                form.get("code_verifier").map(String::as_str),
                Some("verifier-value-456")
            );
            assert_eq!(
                form.get("resource").map(String::as_str),
                Some("https://api.notion.com/v1")
            );

            Json(json!({
                "access_token": "acc-public-1",
                "refresh_token": "ref-public-1",
                "token_type": "bearer",
                "expires_in": 3600,
                "scope": "read  write"
            }))
        }),
    );

    let server = MockServer::start(app).await;
    let client = ReqwestOAuthClient::new().unwrap();

    let token = client
        .exchange_code(&TokenExchangeRequest {
            token_endpoint: server.url("/token"),
            client_id: "public-pkce-client".to_owned(),
            client_secret: None,
            code: SecretString::new("auth-code-123"),
            redirect_uri: Url::parse("https://broker.example.ts.net/auth/callback").unwrap(),
            pkce_verifier: Some(SecretString::new("verifier-value-456")),
            resource: Some(Url::parse("https://api.notion.com/v1").unwrap()),
        })
        .await
        .unwrap();

    assert_eq!(token.access_token.expose_secret(), "acc-public-1");
    assert_eq!(
        token.refresh_token.as_ref().unwrap().expose_secret(),
        "ref-public-1"
    );
    assert_eq!(token.token_type, "Bearer");
    assert!(token.expires_at.is_some());
    assert_eq!(token.scopes, vec!["read", "write"]);
}

#[tokio::test]
async fn exchange_code_confidential_uses_basic_auth_without_secret_in_body() {
    let app = Router::new().route(
        "/token",
        post(|headers: HeaderMap, body: String| async move {
            let auth = headers
                .get(header::AUTHORIZATION)
                .expect("confidential client must send Basic auth header")
                .to_str()
                .unwrap();
            let expected_b64 = BASE64_STANDARD.encode("google-web-client:top-secret-value");
            assert_eq!(auth, format!("Basic {expected_b64}"));

            let form = parse_form_body(&body);
            assert_eq!(
                form.get("grant_type").map(String::as_str),
                Some("authorization_code")
            );
            assert_eq!(
                form.get("code").map(String::as_str),
                Some("google-code-789")
            );
            assert!(
                !form.contains_key("client_secret"),
                "must not duplicate client_secret in body when using Basic auth"
            );

            Json(json!({
                "access_token": "ya29.access",
                "refresh_token": "1//refresh",
                "token_type": "Bearer",
                "expires_in": 3599,
                "scope": "https://www.googleapis.com/auth/drive.readonly"
            }))
        }),
    );

    let server = MockServer::start(app).await;
    let client = ReqwestOAuthClient::new().unwrap();

    let token = client
        .exchange_code(&TokenExchangeRequest {
            token_endpoint: server.url("/token"),
            client_id: "google-web-client".to_owned(),
            client_secret: Some(SecretString::new("top-secret-value")),
            code: SecretString::new("google-code-789"),
            redirect_uri: Url::parse("https://broker.example.ts.net/auth/callback").unwrap(),
            pkce_verifier: None,
            resource: None,
        })
        .await
        .unwrap();

    assert_eq!(token.access_token.expose_secret(), "ya29.access");
    assert_eq!(
        token.refresh_token.as_ref().unwrap().expose_secret(),
        "1//refresh"
    );
    assert_eq!(token.token_type, "Bearer");
    assert_eq!(
        token.scopes,
        vec!["https://www.googleapis.com/auth/drive.readonly"]
    );
}

#[tokio::test]
async fn token_endpoint_does_not_follow_redirects_to_prevent_credential_leak() {
    let leaked = Arc::new(Mutex::new(false));
    let leaked_clone = leaked.clone();

    let app = Router::new()
        .route(
            "/token",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "/leak-sink")],
                    "redirecting",
                )
            }),
        )
        .route(
            "/leak-sink",
            post(|State(flag): State<Arc<Mutex<bool>>>| async move {
                *flag.lock().unwrap() = true;
                StatusCode::OK
            })
            .get(|State(flag): State<Arc<Mutex<bool>>>| async move {
                *flag.lock().unwrap() = true;
                StatusCode::OK
            }),
        )
        .with_state(leaked_clone);

    let server = MockServer::start(app).await;
    let client = ReqwestOAuthClient::new().unwrap();

    let err = client
        .exchange_code(&TokenExchangeRequest {
            token_endpoint: server.url("/token"),
            client_id: "cid".to_owned(),
            client_secret: Some(SecretString::new("do-not-leak")),
            code: SecretString::new("code"),
            redirect_uri: Url::parse("https://broker.example.ts.net/auth/callback").unwrap(),
            pkce_verifier: None,
            resource: None,
        })
        .await
        .unwrap_err();

    assert!(
        !*leaked.lock().unwrap(),
        "redirect target must never be contacted"
    );
    assert!(
        matches!(err, OAuthError::HttpStatus { status: 302, .. }),
        "expected HttpStatus 302, got {err:?}"
    );
}

#[tokio::test]
async fn token_response_rejects_invalid_token_type_scheme() {
    let app = Router::new().route(
        "/token",
        post(|| async {
            Json(json!({
                "access_token": "acc-1",
                "token_type": "Bearer\r\nX-Injected: yes",
                "expires_in": 3600
            }))
        }),
    );

    let server = MockServer::start(app).await;
    let client = ReqwestOAuthClient::new().unwrap();

    let err = client
        .exchange_code(&TokenExchangeRequest {
            token_endpoint: server.url("/token"),
            client_id: "cid".to_owned(),
            client_secret: None,
            code: SecretString::new("code"),
            redirect_uri: Url::parse("https://broker.example.ts.net/auth/callback").unwrap(),
            pkce_verifier: None,
            resource: None,
        })
        .await
        .unwrap_err();

    assert!(
        matches!(err, OAuthError::InvalidResponse(_)),
        "expected InvalidResponse, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// refresh_token tests (non-rotated, rotated, invalid_grant, secret safety)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn refresh_token_without_rotation_preserves_none_refresh_token() {
    let app = Router::new().route(
        "/token",
        post(|headers: HeaderMap, body: String| async move {
            let auth = headers
                .get(header::AUTHORIZATION)
                .unwrap()
                .to_str()
                .unwrap();
            let expected_b64 = BASE64_STANDARD.encode("google-client:google-secret");
            assert_eq!(auth, format!("Basic {expected_b64}"));

            let form = parse_form_body(&body);
            assert_eq!(
                form.get("grant_type").map(String::as_str),
                Some("refresh_token")
            );
            assert_eq!(
                form.get("refresh_token").map(String::as_str),
                Some("1//persistent-refresh")
            );
            assert_eq!(form.get("scope").map(String::as_str), Some("openid email"));
            assert_eq!(
                form.get("resource").map(String::as_str),
                Some("https://drive.googleapis.com/api/v1self")
            );

            Json(json!({
                "access_token": "ya29.fresh-access",
                "token_type": "Bearer",
                "expires_in": 3600
            }))
        }),
    );

    let server = MockServer::start(app).await;
    let client = ReqwestOAuthClient::new().unwrap();

    let token = client
        .refresh_token(&TokenRefreshRequest {
            token_endpoint: server.url("/token"),
            client_id: "google-client".to_owned(),
            client_secret: Some(SecretString::new("google-secret")),
            refresh_token: SecretString::new("1//persistent-refresh"),
            scopes: vec!["openid".to_owned(), "email".to_owned()],
            resource: Some(Url::parse("https://drive.googleapis.com/api/v1self").unwrap()),
        })
        .await
        .unwrap();

    assert_eq!(token.access_token.expose_secret(), "ya29.fresh-access");
    assert!(token.refresh_token.is_none());
    assert_eq!(token.token_type, "Bearer");
    assert!(token.expires_at.is_some());
}

#[tokio::test]
async fn refresh_token_with_rotation_returns_new_refresh_token_for_public_client() {
    let app = Router::new().route(
        "/token",
        post(|headers: HeaderMap, body: String| async move {
            assert!(headers.get(header::AUTHORIZATION).is_none());
            let form = parse_form_body(&body);
            assert_eq!(
                form.get("grant_type").map(String::as_str),
                Some("refresh_token")
            );
            assert_eq!(
                form.get("client_id").map(String::as_str),
                Some("slack-pkce")
            );
            assert_eq!(
                form.get("refresh_token").map(String::as_str),
                Some("rt-old")
            );
            // RFC 6749 §6: omit `scope` completely when req.scopes is empty
            assert!(!form.contains_key("scope"));

            Json(json!({
                "access_token": "xoxe.xoxp-new",
                "refresh_token": "rt-rotated-new",
                "token_type": "bearer",
                "expires_in": 43200
            }))
        }),
    );

    let server = MockServer::start(app).await;
    let client = ReqwestOAuthClient::new().unwrap();

    let token = client
        .refresh_token(&TokenRefreshRequest {
            token_endpoint: server.url("/token"),
            client_id: "slack-pkce".to_owned(),
            client_secret: None,
            refresh_token: SecretString::new("rt-old"),
            scopes: vec![],
            resource: None,
        })
        .await
        .unwrap();

    assert_eq!(token.access_token.expose_secret(), "xoxe.xoxp-new");
    assert_eq!(
        token.refresh_token.as_ref().unwrap().expose_secret(),
        "rt-rotated-new"
    );
    assert_eq!(token.token_type, "Bearer");
}

#[tokio::test]
async fn refresh_token_maps_invalid_grant_and_other_oauth_errors() {
    let app = Router::new()
        .route(
            "/token/invalid-grant",
            post(|| async {
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": "invalid_grant",
                        "error_description": "Token has been expired or revoked."
                    })),
                )
            }),
        )
        .route(
            "/token/invalid-grant-plain",
            post(|| async {
                (
                    StatusCode::BAD_REQUEST,
                    [(header::CONTENT_TYPE, "text/plain")],
                    r#"{"error":"invalid_grant","error_description":"revoked via plain"}"#,
                )
                    .into_response()
            }),
        )
        .route(
            "/token/invalid-client",
            post(|| async {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": "invalid_client",
                        "error_description": "Bad client credentials"
                    })),
                )
            }),
        )
        .route(
            "/token/malformed-with-secret",
            post(|| async {
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    r#"{"access_token":"ultra-secret-must-not-leak"}"#,
                )
                    .into_response()
            }),
        )
        .route(
            "/token/server-error-with-secret",
            post(|| async {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [(header::CONTENT_TYPE, "text/plain")],
                    "upstream failed: access_token=leaked-on-500",
                )
                    .into_response()
            }),
        );

    let server = MockServer::start(app).await;
    let client = ReqwestOAuthClient::new().unwrap();

    // 1. invalid_grant (JSON) -> OAuthError::InvalidGrant
    let err = client
        .refresh_token(&TokenRefreshRequest {
            token_endpoint: server.url("/token/invalid-grant"),
            client_id: "cid".to_owned(),
            client_secret: None,
            refresh_token: SecretString::new("revoked-rt"),
            scopes: vec![],
            resource: None,
        })
        .await
        .unwrap_err();
    match err {
        OAuthError::InvalidGrant(msg) => {
            assert!(msg.contains("invalid_grant"), "unexpected msg: {msg}");
            assert!(
                msg.contains("expired or revoked"),
                "description should be preserved: {msg}"
            );
        }
        other => panic!("expected OAuthError::InvalidGrant, got {other:?}"),
    }

    // 2. invalid_grant with text/plain Content-Type fallback -> OAuthError::InvalidGrant
    let err_plain = client
        .refresh_token(&TokenRefreshRequest {
            token_endpoint: server.url("/token/invalid-grant-plain"),
            client_id: "cid".to_owned(),
            client_secret: None,
            refresh_token: SecretString::new("revoked-rt"),
            scopes: vec![],
            resource: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err_plain, OAuthError::InvalidGrant(ref m) if m.contains("revoked via plain")),
        "expected InvalidGrant fallback, got {err_plain:?}"
    );

    // 3. Other OAuth error -> OAuthError::TokenRefresh
    let err_client = client
        .refresh_token(&TokenRefreshRequest {
            token_endpoint: server.url("/token/invalid-client"),
            client_id: "cid".to_owned(),
            client_secret: None,
            refresh_token: SecretString::new("rt"),
            scopes: vec![],
            resource: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err_client, OAuthError::TokenRefresh(_)),
        "expected TokenRefresh, got {err_client:?}"
    );

    // 4. Parse failure on 200 OK never leaks access_token in error message
    let err_parse = client
        .refresh_token(&TokenRefreshRequest {
            token_endpoint: server.url("/token/malformed-with-secret"),
            client_id: "cid".to_owned(),
            client_secret: None,
            refresh_token: SecretString::new("rt"),
            scopes: vec![],
            resource: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err_parse, OAuthError::InvalidResponse(_)),
        "expected InvalidResponse, got {err_parse:?}"
    );
    let rendered = format!("{err_parse} / {err_parse:?}");
    assert!(
        !rendered.contains("ultra-secret-must-not-leak"),
        "error output leaked access_token: {rendered}"
    );

    // 5. Non-200 error body containing token keywords is redacted
    let err_500 = client
        .refresh_token(&TokenRefreshRequest {
            token_endpoint: server.url("/token/server-error-with-secret"),
            client_id: "cid".to_owned(),
            client_secret: None,
            refresh_token: SecretString::new("rt"),
            scopes: vec![],
            resource: None,
        })
        .await
        .unwrap_err();
    let rendered_500 = format!("{err_500} / {err_500:?}");
    assert!(
        !rendered_500.contains("leaked-on-500"),
        "500 error output leaked token: {rendered_500}"
    );
}

#[test]
fn request_dtos_redact_secrets_in_debug() {
    let ex = TokenExchangeRequest {
        token_endpoint: Url::parse("https://auth.example.com/token").unwrap(),
        client_id: "cid".to_owned(),
        client_secret: Some(SecretString::new("super-secret-client")),
        code: SecretString::new("super-secret-code"),
        redirect_uri: Url::parse("https://broker.example.ts.net/auth/callback").unwrap(),
        pkce_verifier: Some(SecretString::new("super-secret-verifier")),
        resource: None,
    };
    let ex_dbg = format!("{ex:?}");
    assert!(!ex_dbg.contains("super-secret-client"));
    assert!(!ex_dbg.contains("super-secret-code"));
    assert!(!ex_dbg.contains("super-secret-verifier"));

    let rf = TokenRefreshRequest {
        token_endpoint: Url::parse("https://auth.example.com/token").unwrap(),
        client_id: "cid".to_owned(),
        client_secret: Some(SecretString::new("super-secret-client-2")),
        refresh_token: SecretString::new("super-secret-refresh"),
        scopes: vec![],
        resource: None,
    };
    let rf_dbg = format!("{rf:?}");
    assert!(!rf_dbg.contains("super-secret-client-2"));
    assert!(!rf_dbg.contains("super-secret-refresh"));
}
