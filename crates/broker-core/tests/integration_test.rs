use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Form, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use broker_core::{
    empty_body, full_body, open, parse_endpoints_fingerprint_hex, BeginOutcome, ClientName,
    ClientRoutes, ClientSpec, CredentialId, CredentialSpec, CredentialStateKind, Dataplane,
    EndpointSource, InjectAs, LoginError, OAuthClientSpec, Operator, OutboundUrl, PublicBaseUrl,
    RedirectUrl, RoutePrefix, RouteSpec, SecretPath, ServerSpec, Spec, StorageSpec, UiAuthSpec,
    UiSpec,
};
use bytes::Bytes;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use url::Url;

// -----------------------------------------------------------------------------
// Mock Authorization Server + Mock Upstream
// -----------------------------------------------------------------------------

struct MockAsState {
    base_url: String,
    token_path: Mutex<String>,
    use_oidc_only: AtomicBool,
    dcr_count: AtomicUsize,
    refresh_count: AtomicUsize,
    issued_codes: Mutex<BTreeMap<String, String>>, // code -> expected code_challenge
    revoked_tokens: Mutex<Vec<(String, String)>>,  // (token, hint)
    next_token_seq: AtomicUsize,
    // Optional barrier to pause refresh HTTP response for revoke-race testing
    pause_next_refresh: AtomicBool,
    fail_next_refresh_invalid_grant: AtomicBool,
    refresh_entered: Arc<Notify>,
    refresh_release: Arc<Notify>,
}

impl MockAsState {
    fn new(base_url: String) -> Arc<Self> {
        Arc::new(Self {
            base_url,
            token_path: Mutex::new("/token".to_string()),
            use_oidc_only: AtomicBool::new(false),
            dcr_count: AtomicUsize::new(0),
            refresh_count: AtomicUsize::new(0),
            issued_codes: Mutex::new(BTreeMap::new()),
            revoked_tokens: Mutex::new(Vec::new()),
            next_token_seq: AtomicUsize::new(1),
            pause_next_refresh: AtomicBool::new(false),
            fail_next_refresh_invalid_grant: AtomicBool::new(false),
            refresh_entered: Arc::new(Notify::new()),
            refresh_release: Arc::new(Notify::new()),
        })
    }

    fn metadata_json(&self) -> Value {
        let token_path = self.token_path.lock().unwrap().clone();
        json!({
            "issuer": self.base_url,
            "authorization_endpoint": format!("{}/authorize", self.base_url),
            "token_endpoint": format!("{}{}", self.base_url, token_path),
            "revocation_endpoint": format!("{}/revoke", self.base_url),
            "registration_endpoint": format!("{}/register", self.base_url),
            "code_challenge_methods_supported": ["S256"],
            "authorization_response_iss_parameter_supported": true,
        })
    }

    fn register_code(&self, code: &str, challenge: &str) {
        self.issued_codes
            .lock()
            .unwrap()
            .insert(code.to_string(), challenge.to_string());
    }
}

async fn as_oauth_meta(State(st): State<Arc<MockAsState>>) -> Response {
    if st.use_oidc_only.load(Ordering::SeqCst) {
        return StatusCode::NOT_FOUND.into_response();
    }
    Json(st.metadata_json()).into_response()
}

async fn as_oidc_meta(State(st): State<Arc<MockAsState>>) -> Response {
    Json(st.metadata_json()).into_response()
}

async fn as_resource_meta(State(st): State<Arc<MockAsState>>) -> Response {
    Json(json!({
        "resource": format!("{}/mcp", st.base_url),
        "authorization_servers": [st.base_url],
    }))
    .into_response()
}

async fn as_register(State(st): State<Arc<MockAsState>>, Json(body): Json<Value>) -> Response {
    let n = st.dcr_count.fetch_add(1, Ordering::SeqCst) + 1;
    assert_eq!(body["token_endpoint_auth_method"], "none");
    (
        StatusCode::CREATED,
        Json(json!({
            "client_id": format!("dcr-client-{n}"),
        })),
    )
        .into_response()
}

async fn as_token(
    State(st): State<Arc<MockAsState>>,
    Form(form): Form<BTreeMap<String, String>>,
) -> Response {
    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let code = form.get("code").cloned().unwrap_or_default();
            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
            let expected_challenge = st.issued_codes.lock().unwrap().remove(&code);
            let actual_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            if expected_challenge.as_deref() != Some(actual_challenge.as_str()) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "invalid_grant", "error_description": "pkce mismatch"})),
                )
                    .into_response();
            }
            let seq = st.next_token_seq.fetch_add(1, Ordering::SeqCst);
            Json(json!({
                "access_token": format!("acc-{seq}"),
                "token_type": "bearer",
                "expires_in": 3600,
                "refresh_token": format!("ref-{seq}"),
            }))
            .into_response()
        }
        Some("refresh_token") => {
            st.refresh_count.fetch_add(1, Ordering::SeqCst);
            if st.pause_next_refresh.swap(false, Ordering::SeqCst) {
                st.refresh_entered.notify_one();
                st.refresh_release.notified().await;
            }
            if st
                .fail_next_refresh_invalid_grant
                .swap(false, Ordering::SeqCst)
            {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "invalid_grant", "error_description": "refresh revoked"})),
                )
                    .into_response();
            }
            let seq = st.next_token_seq.fetch_add(1, Ordering::SeqCst);
            Json(json!({
                "access_token": format!("acc-{seq}"),
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": format!("ref-{seq}"),
            }))
            .into_response()
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "unsupported_grant_type"})),
        )
            .into_response(),
    }
}

async fn as_revoke(
    State(st): State<Arc<MockAsState>>,
    Form(form): Form<BTreeMap<String, String>>,
) -> Response {
    let tok = form.get("token").cloned().unwrap_or_default();
    let hint = form.get("token_type_hint").cloned().unwrap_or_default();
    st.revoked_tokens.lock().unwrap().push((tok, hint));
    StatusCode::OK.into_response()
}

struct MockUpstreamState {
    expected_bearer: Mutex<Option<String>>,
    last_headers: Mutex<BTreeMap<String, String>>,
    request_count: AtomicUsize,
}

async fn upstream_echo(
    State(st): State<Arc<MockUpstreamState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    st.request_count.fetch_add(1, Ordering::SeqCst);
    {
        let mut map = st.last_headers.lock().unwrap();
        map.clear();
        for (k, v) in &headers {
            map.insert(k.as_str().to_string(), v.to_str().unwrap_or("").to_string());
        }
    }

    if let Some(expected) = st.expected_bearer.lock().unwrap().clone() {
        let got = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if got != format!("Bearer {expected}") {
            return (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Bearer realm=\"upstream\"")],
                "unauthorized",
            )
                .into_response();
        }
    }

    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::WWW_AUTHENTICATE, "Bearer realm=\"must-strip\"")
        .header(header::SET_COOKIE, "upstream_sid=secret; HttpOnly")
        .header("x-upstream-ok", "yes")
        .body(axum::body::Body::from(body))
        .unwrap();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp
}

async fn upstream_redirect() -> Response {
    (
        StatusCode::FOUND,
        [(header::LOCATION, "https://evil.example.com/steal")],
        "redirecting",
    )
        .into_response()
}

async fn spawn_mock_as() -> (String, Arc<MockAsState>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let state = MockAsState::new(base_url.clone());

    let app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(as_oauth_meta),
        )
        .route("/.well-known/openid-configuration", get(as_oidc_meta))
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(as_resource_meta),
        )
        .route("/register", post(as_register))
        .route("/token", post(as_token))
        .route("/token-v2", post(as_token))
        .route("/revoke", post(as_revoke))
        .with_state(Arc::clone(&state));

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (base_url, state)
}

async fn spawn_mock_upstream() -> (String, Arc<MockUpstreamState>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let state = Arc::new(MockUpstreamState {
        expected_bearer: Mutex::new(None),
        last_headers: Mutex::new(BTreeMap::new()),
        request_count: AtomicUsize::new(0),
    });

    let app = Router::new()
        .route("/echo", any(upstream_echo))
        .route("/redirect", any(upstream_redirect))
        .route("/static/echo", any(upstream_echo))
        .with_state(Arc::clone(&state));

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (base_url, state)
}

// -----------------------------------------------------------------------------
// Fixture builder
// -----------------------------------------------------------------------------

const ADMIN_TOKEN: &str = "admin-client-token-0123456789abcdef0123456789";
const RESTRICTED_TOKEN: &str = "restricted-client-token-0123456789abcdef0123";
const OPERATOR_TOKEN: &str = "operator-secret-token-1234567890";
const STATIC_API_KEY: &str = "real-upstream-static-key-999";

struct TestFixture {
    _tmp: TempDir,
    creds_dir: std::path::PathBuf,
    spec: Spec<SecretPath>,
    dataplane: Dataplane,
    operator: Operator,
    as_state: Arc<MockAsState>,
    up_state: Arc<MockUpstreamState>,
}

fn write_secret(dir: &Path, name: &str, value: &str) -> SecretPath {
    std::fs::write(dir.join(name), value).unwrap();
    SecretPath::new(name).unwrap()
}

async fn build_fixture(use_https_public_base: bool) -> TestFixture {
    let (as_url, as_state) = spawn_mock_as().await;
    let (up_url, up_state) = spawn_mock_upstream().await;

    let tmp = TempDir::new().unwrap();
    let creds_dir = tmp.path().join("creds");
    let vault_dir = tmp.path().join("vault");
    std::fs::create_dir(&creds_dir).unwrap();

    let key_path = write_secret(&creds_dir, "vault.key", &"ab".repeat(32));
    let op_path = write_secret(&creds_dir, "op.tok", OPERATOR_TOKEN);
    let admin_path = write_secret(&creds_dir, "admin.tok", ADMIN_TOKEN);
    let restricted_path = write_secret(&creds_dir, "restricted.tok", RESTRICTED_TOKEN);
    let static_path = write_secret(&creds_dir, "static.tok", STATIC_API_KEY);

    let mut clients = BTreeMap::new();
    clients.insert(
        ClientName::parse("admin").unwrap(),
        ClientSpec {
            token: admin_path,
            routes: ClientRoutes::All,
        },
    );
    clients.insert(
        ClientName::parse("restricted").unwrap(),
        ClientSpec {
            token: restricted_path,
            routes: ClientRoutes::AllowList(BTreeSet::from([
                RoutePrefix::parse("/static").unwrap()
            ])),
        },
    );

    let mut credentials = BTreeMap::new();
    credentials.insert(
        CredentialId::parse("static_api").unwrap(),
        CredentialSpec::Static {
            token: static_path,
            inject: InjectAs::new(HeaderName::from_static("x-api-key"), "Key ").unwrap(),
        },
    );
    credentials.insert(
        CredentialId::parse("dcr_svc").unwrap(),
        CredentialSpec::OAuth {
            endpoints: EndpointSource::AuthServer(OutboundUrl::parse(&as_url).unwrap()),
            client: OAuthClientSpec::Dcr {
                client_name: "test-broker".into(),
            },
            scopes: vec!["read".into(), "write".into()],
            redirect_uri: None,
            extra_auth_params: BTreeMap::from([("prompt".into(), "consent".into())]),
        },
    );
    credentials.insert(
        CredentialId::parse("manual_svc").unwrap(),
        CredentialSpec::OAuth {
            endpoints: EndpointSource::Resource(
                OutboundUrl::parse(&format!("{as_url}/mcp")).unwrap(),
            ),
            client: OAuthClientSpec::Static {
                client_id: "manual-pub-client".into(),
                client_secret: None,
            },
            scopes: vec!["mcp".into()],
            redirect_uri: Some(RedirectUrl::parse("http://localhost:3118/oauth/callback").unwrap()),
            extra_auth_params: BTreeMap::new(),
        },
    );

    let mut routes = BTreeMap::new();
    routes.insert(
        RoutePrefix::parse("/static").unwrap(),
        RouteSpec {
            credential: CredentialId::parse("static_api").unwrap(),
            upstream: OutboundUrl::parse(&format!("{up_url}/static")).unwrap(),
            extra_headers: BTreeMap::from([("X-Broker-Tag".into(), "v2".into())]),
        },
    );
    routes.insert(
        RoutePrefix::parse("/oauth").unwrap(),
        RouteSpec {
            credential: CredentialId::parse("dcr_svc").unwrap(),
            upstream: OutboundUrl::parse(&up_url).unwrap(),
            extra_headers: BTreeMap::new(),
        },
    );

    let public_base = if use_https_public_base {
        PublicBaseUrl::parse("https://auth.example.com").unwrap()
    } else {
        PublicBaseUrl::parse("http://127.0.0.1:8092").unwrap()
    };

    let spec = Spec {
        server: ServerSpec::default(),
        storage: StorageSpec {
            dir: vault_dir,
            key: key_path,
        },
        ui: UiSpec {
            public_base_url: public_base,
            title: "Test Broker".into(),
            auth: UiAuthSpec::OperatorToken(op_path),
        },
        clients,
        credentials,
        routes,
    };

    let (dataplane, operator) = open(spec.clone(), Some(&creds_dir)).unwrap();
    TestFixture {
        _tmp: tmp,
        creds_dir,
        spec,
        dataplane,
        operator,
        as_state,
        up_state,
    }
}

fn extract_auth_params(authorize_url: &str) -> (String, String) {
    let parsed = Url::parse(authorize_url).unwrap();
    let mut state = None;
    let mut challenge = None;
    for (k, v) in parsed.query_pairs() {
        if k == "state" {
            state = Some(v.into_owned());
        } else if k == "code_challenge" {
            challenge = Some(v.into_owned());
        }
    }
    (state.unwrap(), challenge.unwrap())
}

async fn complete_dcr_login(fx: &TestFixture, cred_id: &CredentialId) -> [u8; 32] {
    let (_raw, cookie_hash) = fx.operator.mint_flow_cookie().unwrap();
    let first = fx.operator.begin(cred_id, cookie_hash, None).await.unwrap();
    let fp = match first {
        BeginOutcome::Confirm {
            changed,
            fingerprint_hex,
            ..
        } => {
            assert!(!changed);
            parse_endpoints_fingerprint_hex(&fingerprint_hex).unwrap()
        }
        other => panic!("expected Confirm on first discovery, got {other:?}"),
    };
    let redir = fx
        .operator
        .begin(cred_id, cookie_hash, Some(fp))
        .await
        .unwrap();
    let authorize_url = match redir {
        BeginOutcome::Redirect {
            authorize_url,
            manual_paste_redirect_uri,
        } => {
            assert!(manual_paste_redirect_uri.is_none());
            authorize_url
        }
        other => panic!("expected Redirect after confirmation, got {other:?}"),
    };
    let (state, challenge) = extract_auth_params(&authorize_url);
    fx.as_state.register_code("code-dcr-1", &challenge);
    fx.operator
        .complete(
            cred_id,
            cookie_hash,
            "code-dcr-1",
            &state,
            Some(&fx.as_state.base_url),
        )
        .await
        .unwrap();
    cookie_hash
}

async fn read_body_bytes(resp: http::Response<broker_core::ProxyBody>) -> Bytes {
    resp.into_body().collect().await.unwrap().to_bytes()
}

// -----------------------------------------------------------------------------
// Integration tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn discovery_pinning_dcr_pkce_iss_flow_cookie_and_manual_paste() {
    let fx = build_fixture(false).await;
    let dcr_id = CredentialId::parse("dcr_svc").unwrap();
    let manual_id = CredentialId::parse("manual_svc").unwrap();

    // 1. First begin -> Confirm, confirmed begin -> DCR + Redirect.
    let (_raw1, cookie1) = fx.operator.mint_flow_cookie().unwrap();
    let fp1 = match fx.operator.begin(&dcr_id, cookie1, None).await.unwrap() {
        BeginOutcome::Confirm {
            changed,
            fingerprint_hex,
            ..
        } => {
            assert!(!changed);
            parse_endpoints_fingerprint_hex(&fingerprint_hex).unwrap()
        }
        other => panic!("expected Confirm, got {other:?}"),
    };
    let auth_url_1 = match fx
        .operator
        .begin(&dcr_id, cookie1, Some(fp1))
        .await
        .unwrap()
    {
        BeginOutcome::Redirect { authorize_url, .. } => authorize_url,
        other => panic!("expected Redirect, got {other:?}"),
    };
    assert_eq!(fx.as_state.dcr_count.load(Ordering::SeqCst), 1);

    // 2. Second begin (already pinned) -> 1-click Redirect without Confirm or extra DCR!
    let (_raw2, cookie2) = fx.operator.mint_flow_cookie().unwrap();
    let auth_url_2 = match fx.operator.begin(&dcr_id, cookie2, None).await.unwrap() {
        BeginOutcome::Redirect { authorize_url, .. } => authorize_url,
        other => panic!("expected 1-click Redirect when already pinned, got {other:?}"),
    };
    assert_eq!(fx.as_state.dcr_count.load(Ordering::SeqCst), 1);
    let (state2, challenge2) = extract_auth_params(&auth_url_2);
    let _ = auth_url_1;
    fx.as_state.register_code("code-ok", &challenge2);

    // 3. Wrong state & wrong flow cookie do NOT destroy the live pending entry.
    assert!(fx
        .operator
        .complete(
            &dcr_id,
            cookie2,
            "code-ok",
            "wrong-state",
            Some(&fx.as_state.base_url)
        )
        .await
        .is_err());
    assert!(fx
        .operator
        .complete(
            &dcr_id,
            cookie1,
            "code-ok",
            &state2,
            Some(&fx.as_state.base_url)
        )
        .await
        .is_err());

    // 4. Missing RFC 9207 iss rejected (but consumes entry only after matching state+cookie, so start fresh for iss test).
    let (state3, challenge3) = match fx.operator.begin(&dcr_id, cookie2, None).await.unwrap() {
        BeginOutcome::Redirect { authorize_url, .. } => extract_auth_params(&authorize_url),
        _ => unreachable!(),
    };
    fx.as_state.register_code("code-iss", &challenge3);
    assert!(fx
        .operator
        .complete(&dcr_id, cookie2, "code-iss", &state3, None)
        .await
        .is_err());

    // Original state2 is STILL intact after wrong-state & wrong-cookie probes!
    fx.operator
        .complete(
            &dcr_id,
            cookie2,
            "code-ok",
            &state2,
            Some(&fx.as_state.base_url),
        )
        .await
        .unwrap();

    // 5. Endpoint change on AS re-triggers Confirm with changed=true!
    *fx.as_state.token_path.lock().unwrap() = "/token-v2".to_string();
    match fx.operator.begin(&dcr_id, cookie2, None).await.unwrap() {
        BeginOutcome::Confirm { changed, .. } => assert!(changed),
        other => panic!("expected Confirm(changed=true) after AS endpoint change, got {other:?}"),
    }

    // 6. RFC 9728 Protected Resource + OIDC fallback + manual paste (`complete_from_url`).
    fx.as_state.use_oidc_only.store(true, Ordering::SeqCst);
    *fx.as_state.token_path.lock().unwrap() = "/token".to_string();
    let (_raw_m, cookie_m) = fx.operator.mint_flow_cookie().unwrap();
    let fp_m = match fx.operator.begin(&manual_id, cookie_m, None).await.unwrap() {
        BeginOutcome::Confirm {
            fingerprint_hex, ..
        } => parse_endpoints_fingerprint_hex(&fingerprint_hex).unwrap(),
        other => panic!("expected Confirm for resource discovery, got {other:?}"),
    };
    let (auth_url_m, manual_uri) = match fx
        .operator
        .begin(&manual_id, cookie_m, Some(fp_m))
        .await
        .unwrap()
    {
        BeginOutcome::Redirect {
            authorize_url,
            manual_paste_redirect_uri,
        } => (authorize_url, manual_paste_redirect_uri),
        other => panic!("expected Redirect for manual_svc, got {other:?}"),
    };
    assert_eq!(
        manual_uri.as_deref(),
        Some("http://localhost:3118/oauth/callback")
    );
    assert!(auth_url_m.contains("resource="));
    let (state_m, challenge_m) = extract_auth_params(&auth_url_m);
    fx.as_state.register_code("code-manual", &challenge_m);

    let pasted = format!(
        "http://localhost:3118/oauth/callback?code=code-manual&state={state_m}&iss={}",
        url::form_urlencoded::byte_serialize(fx.as_state.base_url.as_bytes()).collect::<String>()
    );
    fx.operator
        .complete_from_url(&manual_id, cookie_m, &pasted)
        .await
        .unwrap();

    let status = fx.operator.status();
    let manual_status = status
        .credentials
        .iter()
        .find(|c| c.id == manual_id)
        .unwrap();
    assert_eq!(manual_status.state, CredentialStateKind::Active);
    assert!(manual_status.manual_paste);
}

#[tokio::test]
async fn reactive_401_replay_dedup_cooldown_and_streaming_503() {
    // Concurrent 401 token_gen dedup: two concurrent buffered POSTs hitting 401 on acc-1
    // must trigger ONLY ONE refresh call at the AS and BOTH replay cleanly to 200 OK!
    let fx = build_fixture(false).await;
    let dcr_id = CredentialId::parse("dcr_svc").unwrap();
    complete_dcr_login(&fx, &dcr_id).await;

    *fx.up_state.expected_bearer.lock().unwrap() = Some("acc-2".to_string());
    fx.as_state.pause_next_refresh.store(true, Ordering::SeqCst);

    let dp_a = fx.dataplane.clone();
    let dp_b = fx.dataplane.clone();
    let task_a = tokio::spawn(async move {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/oauth/echo")
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
            .body(full_body(r#"{"msg":"replay-a"}"#))
            .unwrap();
        dp_a.handle(req).await
    });
    let task_b = tokio::spawn(async move {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/oauth/echo")
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
            .body(full_body(r#"{"msg":"replay-b"}"#))
            .unwrap();
        dp_b.handle(req).await
    });

    // Wait until the single refresh flight enters the AS, then release it.
    fx.as_state.refresh_entered.notified().await;
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    fx.as_state.refresh_release.notify_one();

    let (resp_a, resp_b) = tokio::join!(task_a, task_b);
    let (resp_a, resp_b) = (resp_a.unwrap(), resp_b.unwrap());
    assert_eq!(resp_a.status(), StatusCode::OK);
    assert_eq!(resp_b.status(), StatusCode::OK);
    assert_eq!(
        read_body_bytes(resp_a).await,
        Bytes::from_static(br#"{"msg":"replay-a"}"#)
    );
    assert_eq!(
        read_body_bytes(resp_b).await,
        Bytes::from_static(br#"{"msg":"replay-b"}"#)
    );
    assert_eq!(fx.as_state.refresh_count.load(Ordering::SeqCst), 1);

    // Cooldown test: upstream immediately rejects acc-2 with 401 within 60s -> 502 (NO second refresh, NEVER 401)!
    *fx.up_state.expected_bearer.lock().unwrap() = Some("acc-999".to_string());
    let req2 = Request::builder()
        .method(Method::POST)
        .uri("/oauth/echo")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
        .body(full_body("second-401"))
        .unwrap();
    let resp2 = fx.dataplane.handle(req2).await;
    assert_eq!(resp2.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(fx.as_state.refresh_count.load(Ordering::SeqCst), 1);

    // Streaming / > 64 KiB body on fresh credential (no cooldown yet): returns 503 Retry-After: 1 and kicks background refresh!
    let fx2 = build_fixture(false).await;
    complete_dcr_login(&fx2, &dcr_id).await;
    *fx2.up_state.expected_bearer.lock().unwrap() = Some("acc-2".to_string());

    let big_payload = vec![b'x'; 70_000];
    let req_big = Request::builder()
        .method(Method::POST)
        .uri("/oauth/echo")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
        .body(full_body(big_payload.clone()))
        .unwrap();
    let resp_big = fx2.dataplane.handle(req_big).await;
    assert_eq!(resp_big.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(resp_big.headers().get(header::RETRY_AFTER).unwrap(), "1");

    // Wait briefly for detached background refresh to finish, then retry succeeds with 200 OK!
    for _ in 0..50 {
        if fx2.as_state.refresh_count.load(Ordering::SeqCst) >= 1 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let req_big_retry = Request::builder()
        .method(Method::POST)
        .uri("/oauth/echo")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
        .body(full_body(big_payload.clone()))
        .unwrap();
    let resp_ok = fx2.dataplane.handle(req_big_retry).await;
    assert_eq!(resp_ok.status(), StatusCode::OK);
    assert_eq!(read_body_bytes(resp_ok).await.len(), 70_000);
}

#[tokio::test]
async fn proxy_security_headers_redirects_methods_and_client_scoping() {
    let fx = build_fixture(false).await;

    // Missing / invalid proxy client token -> 401 with WWW-Authenticate: Bearer.
    let unauth = Request::builder()
        .method(Method::GET)
        .uri("/static/echo")
        .body(empty_body())
        .unwrap();
    let r_unauth = fx.dataplane.handle(unauth).await;
    assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        r_unauth.headers().get(header::WWW_AUTHENTICATE).unwrap(),
        "Bearer"
    );

    // Restricted client forbidden on /oauth -> 403.
    let forbid = Request::builder()
        .method(Method::GET)
        .uri("/oauth/echo")
        .header(header::AUTHORIZATION, format!("Bearer {RESTRICTED_TOKEN}"))
        .body(empty_body())
        .unwrap();
    assert_eq!(
        fx.dataplane.handle(forbid).await.status(),
        StatusCode::FORBIDDEN
    );

    // Admin client on unlogged OAuth route -> 503 needs_login (NEVER 401!).
    let needs_login = Request::builder()
        .method(Method::GET)
        .uri("/oauth/echo")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
        .body(empty_body())
        .unwrap();
    let r_nl = fx.dataplane.handle(needs_login).await;
    assert_eq!(r_nl.status(), StatusCode::SERVICE_UNAVAILABLE);
    let nl_json: Value = serde_json::from_slice(&read_body_bytes(r_nl).await).unwrap();
    assert_eq!(nl_json["error"], "needs_login");

    // Segment boundary check: /static2 must NOT match /static -> 404.
    let bad_prefix = Request::builder()
        .method(Method::GET)
        .uri("/static2/echo")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
        .body(empty_body())
        .unwrap();
    assert_eq!(
        fx.dataplane.handle(bad_prefix).await.status(),
        StatusCode::NOT_FOUND
    );

    // TRACE & CONNECT -> 405 Method Not Allowed.
    for method in [Method::TRACE, Method::CONNECT] {
        let req = Request::builder()
            .method(method)
            .uri("/static/echo")
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
            .body(empty_body())
            .unwrap();
        assert_eq!(
            fx.dataplane.handle(req).await.status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    // Static route strips inbound Authorization + spoofed X-API-Key, injects real static secret + extra_headers,
    // and strips upstream WWW-Authenticate & Set-Cookie!
    let ok_req = Request::builder()
        .method(Method::POST)
        .uri("/static/echo")
        .header(header::AUTHORIZATION, format!("Bearer {RESTRICTED_TOKEN}"))
        .header("x-api-key", "spoofed-by-attacker")
        .header("x-pass-through", "keep")
        .body(full_body("hello"))
        .unwrap();
    let ok_resp = fx.dataplane.handle(ok_req).await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert!(!ok_resp.headers().contains_key(header::WWW_AUTHENTICATE));
    assert!(!ok_resp.headers().contains_key(header::SET_COOKIE));
    assert_eq!(ok_resp.headers().get("x-upstream-ok").unwrap(), "yes");

    let seen = fx.up_state.last_headers.lock().unwrap().clone();
    assert!(!seen.contains_key("authorization"));
    assert_eq!(
        seen.get("x-api-key").map(String::as_str),
        Some("Key real-upstream-static-key-999")
    );
    assert_eq!(seen.get("x-broker-tag").map(String::as_str), Some("v2"));
    assert_eq!(seen.get("x-pass-through").map(String::as_str), Some("keep"));

    // Upstream 3xx -> 502 upstream_redirect with NO Location header!
    let dcr_id = CredentialId::parse("dcr_svc").unwrap();
    complete_dcr_login(&fx, &dcr_id).await;
    let redir_req = Request::builder()
        .method(Method::GET)
        .uri("/oauth/redirect")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
        .body(empty_body())
        .unwrap();
    let r_3xx = fx.dataplane.handle(redir_req).await;
    assert_eq!(r_3xx.status(), StatusCode::BAD_GATEWAY);
    assert!(!r_3xx.headers().contains_key(header::LOCATION));
    let j3xx: Value = serde_json::from_slice(&read_body_bytes(r_3xx).await).unwrap();
    assert_eq!(j3xx["error"], "upstream_redirect");
}

#[tokio::test]
async fn revoke_preserves_dcr_and_fences_in_flight_refresh_with_orphan_revoke() {
    let fx = build_fixture(false).await;
    let dcr_id = CredentialId::parse("dcr_svc").unwrap();
    complete_dcr_login(&fx, &dcr_id).await;

    // Pause the next refresh HTTP call mid-flight so we can race revoke() against it!
    fx.as_state.pause_next_refresh.store(true, Ordering::SeqCst);
    *fx.up_state.expected_bearer.lock().unwrap() = Some("acc-2".to_string());

    // Trigger detached background refresh via >64KiB body hitting upstream 401.
    let big_req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/echo")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
        .body(full_body(vec![b'z'; 70_000]))
        .unwrap();
    let resp = fx.dataplane.handle(big_req).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Wait until mock AS is actively handling the in-flight refresh POST.
    fx.as_state.refresh_entered.notified().await;

    // Revoke WHILE refresh is in flight!
    fx.operator.revoke(&dcr_id).await.unwrap();

    // Release the paused refresh response (`acc-2`, `ref-2`) — must be treated as orphan!
    fx.as_state.refresh_release.notify_one();

    // Wait for orphan RFC 7009 revocation to reach mock AS.
    for _ in 0..50 {
        let revokes = fx.as_state.revoked_tokens.lock().unwrap().clone();
        if revokes.iter().any(|(t, _)| t == "acc-2") && revokes.iter().any(|(t, _)| t == "ref-2") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let revokes = fx.as_state.revoked_tokens.lock().unwrap().clone();
    assert!(
        revokes
            .iter()
            .any(|(t, h)| t == "acc-2" && h == "access_token"),
        "expected orphan access token revocation, got {revokes:?}"
    );
    assert!(
        revokes
            .iter()
            .any(|(t, h)| t == "ref-2" && h == "refresh_token"),
        "expected orphan refresh token revocation, got {revokes:?}"
    );

    // Grant MUST stay revoked (never resurrected), while Stage 1 + Stage 2 are preserved!
    let status = fx.operator.status();
    let dcr_st = status.credentials.iter().find(|c| c.id == dcr_id).unwrap();
    assert_eq!(dcr_st.state, CredentialStateKind::NeedsLogin);
    assert!(dcr_st.has_dcr_registration);
    assert!(dcr_st.pinned_endpoints.is_some());

    // Next begin() is 1-click Redirect without re-confirm or re-registering DCR!
    let (_raw, ck) = fx.operator.mint_flow_cookie().unwrap();
    assert!(matches!(
        fx.operator.begin(&dcr_id, ck, None).await.unwrap(),
        BeginOutcome::Redirect { .. }
    ));
    assert_eq!(fx.as_state.dcr_count.load(Ordering::SeqCst), 1);

    // Reopening from sealed Vault confirms disk persisted Stage 1+2 and cleared Stage 3!
    let spec = fx.spec.clone();
    let creds_dir = fx.creds_dir.clone();
    drop(fx.dataplane);
    drop(fx.operator);
    let (_dp2, op2) = open(spec, Some(&creds_dir)).unwrap();
    let st2 = op2.status();
    let dcr_st2 = st2.credentials.iter().find(|c| c.id == dcr_id).unwrap();
    assert_eq!(dcr_st2.state, CredentialStateKind::NeedsLogin);
    assert!(dcr_st2.has_dcr_registration);
    assert!(dcr_st2.pinned_endpoints.is_some());
}

#[tokio::test]
async fn operator_ui_config_login_session_hmac_and_rate_limiting() {
    let fx_http = build_fixture(false).await;
    assert!(!fx_http.operator.ui_config().is_https);
    assert_eq!(fx_http.operator.ui_config().flow_cookie_name, "ob_flow");
    assert_eq!(
        fx_http.operator.ui_config().session_cookie_name,
        "ob_session"
    );

    let fx_https = build_fixture(true).await;
    assert!(fx_https.operator.ui_config().is_https);
    assert_eq!(
        fx_https.operator.ui_config().flow_cookie_name,
        "__Host-ob_flow"
    );
    assert_eq!(
        fx_https.operator.ui_config().session_cookie_name,
        "__Host-ob_session"
    );

    assert!(fx_http.operator.check_operator_bearer(OPERATOR_TOKEN));
    assert!(!fx_http.operator.check_operator_bearer("wrong-token"));

    let cookie = fx_http.operator.login(OPERATOR_TOKEN).unwrap();
    assert!(cookie.starts_with("v1."));
    assert!(fx_http.operator.check_session(&cookie));
    assert!(!fx_http.operator.check_session(&format!("{cookie}x")));
    assert!(!fx_http.operator.check_session("v1.0.AAAA"));
    assert!(!fx_http.operator.check_session("garbage"));

    // 10 failed login attempts trigger RateLimited on the 11th (even with valid token).
    for _ in 0..10 {
        assert_eq!(
            fx_http.operator.login("wrong-operator-token").unwrap_err(),
            LoginError::InvalidToken
        );
    }
    assert_eq!(
        fx_http.operator.login(OPERATOR_TOKEN).unwrap_err(),
        LoginError::RateLimited
    );
}

#[tokio::test]
async fn invalid_grant_on_refresh_clears_stage3_but_preserves_stage12() {
    let fx = build_fixture(false).await;
    let dcr_id = CredentialId::parse("dcr_svc").unwrap();
    complete_dcr_login(&fx, &dcr_id).await;

    *fx.up_state.expected_bearer.lock().unwrap() = Some("acc-never".to_string());
    fx.as_state
        .fail_next_refresh_invalid_grant
        .store(true, Ordering::SeqCst);

    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/echo")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
        .body(full_body("hi"))
        .unwrap();
    let resp = fx.dataplane.handle(req).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = serde_json::from_slice(&read_body_bytes(resp).await).unwrap();
    assert_eq!(body["error"], "needs_login");

    let status = fx.operator.status();
    let dcr_st = status.credentials.iter().find(|c| c.id == dcr_id).unwrap();
    assert_eq!(dcr_st.state, CredentialStateKind::NeedsLogin);
    assert!(dcr_st.has_dcr_registration);
    assert!(dcr_st.pinned_endpoints.is_some());
    assert!(dcr_st
        .last_error
        .as_deref()
        .is_some_and(|e| e.contains("invalid_grant")));
}
