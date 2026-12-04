use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Form, State};
use axum::http::{header, HeaderMap, Method, Request, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use broker_core::{open, Spec};
use bytes::Bytes;
use http_body_util::BodyExt;
use oauth_broker::{config, proxy, ui};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

const ADMIN_TOKEN: &str = "admin-client-token-0123456789abcdef0123456789";
const OPERATOR_TOKEN: &str = "operator-secret-token-1234567890";
const STATIC_API_KEY: &str = "real-upstream-static-key-999";
const VAULT_KEY_HEX: &str = "abababababababababababababababababababababababababababababababab";

// -----------------------------------------------------------------------------
// Zero-dependency temp dir helper
// -----------------------------------------------------------------------------

static TMP_SEQ: AtomicUsize = AtomicUsize::new(1);

struct TestDir(PathBuf);

impl TestDir {
    fn new(prefix: &str) -> Self {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "oauth-broker-test-{prefix}-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
}

// -----------------------------------------------------------------------------
// Minimal HTTP/1.1 client over raw tokio::net::TcpStream (proves real Hyper wire)
// -----------------------------------------------------------------------------

struct RawHttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RawHttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn set_cookie_value(&self, cookie_name: &str) -> Option<String> {
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("set-cookie") {
                if let Some(pair) = v.split(';').next() {
                    if let Some((name, val)) = pair.split_once('=') {
                        if name.trim() == cookie_name {
                            return Some(val.trim().to_string());
                        }
                    }
                }
            }
        }
        None
    }

    fn body_str(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap()
    }
}

async fn send_http1(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> RawHttpResp {
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut raw = format!("{method} {path} HTTP/1.1\r\n");
    let has_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    if !has_host {
        raw.push_str(&format!("Host: {addr}\r\n"));
    }
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw.push_str("Connection: close\r\n\r\n");
    let mut req_bytes = raw.into_bytes();
    req_bytes.extend_from_slice(body);

    let mut written = 0;
    while written < req_bytes.len() {
        stream.writable().await.unwrap();
        match stream.try_write(&req_bytes[written..]) {
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => panic!("tcp write failed: {e}"),
        }
    }

    let mut resp_bytes = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        stream.readable().await.unwrap();
        match stream.try_read(&mut buf) {
            Ok(0) => break,
            Ok(n) => resp_bytes.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => panic!("tcp read failed: {e}"),
        }
    }

    let split = resp_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response missing header terminator");
    let head = std::str::from_utf8(&resp_bytes[..split]).unwrap();
    let raw_body = &resp_bytes[split + 4..];

    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();

    let mut parsed_headers = Vec::new();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_string();
            let v = v.trim().to_string();
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            parsed_headers.push((k, v));
        }
    }

    let decoded_body = if is_chunked {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };

    RawHttpResp {
        status,
        headers: parsed_headers,
        body: decoded_body,
    }
}

fn decode_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = input.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&input[..pos])
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .trim();
        let size = usize::from_str_radix(size_str, 16).unwrap();
        input = &input[pos + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    out
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn extract_query_param(url: &str, key: &str) -> Option<String> {
    let (_, query) = url.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(pct_decode(v));
            }
        }
    }
    None
}

fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap()
}

fn extract_hidden_input(html: &str, name: &str) -> Option<String> {
    let needle = format!("name=\"{name}\"");
    let pos = html.find(&needle)?;
    let rest = &html[pos..];
    let vpos = rest.find("value=\"")? + 7;
    let vrest = &rest[vpos..];
    let vend = vrest.find('"')?;
    Some(vrest[..vend].to_string())
}

fn extract_href_containing(html: &str, needle: &str) -> Option<String> {
    let mut rest = html;
    while let Some(pos) = rest.find("href=\"") {
        let after = &rest[pos + 6..];
        let end = after.find('"')?;
        let href = &after[..end];
        if href.contains(needle) {
            return Some(href.replace("&amp;", "&"));
        }
        rest = &after[end + 1..];
    }
    None
}

// -----------------------------------------------------------------------------
// Mock OAuth Authorization Server & Mock Upstream
// -----------------------------------------------------------------------------

struct MockAsState {
    base_url: String,
    dcr_count: AtomicUsize,
    refresh_count: AtomicUsize,
    next_seq: AtomicUsize,
    issued_codes: Mutex<Vec<String>>,
    revoked_tokens: Mutex<Vec<String>>,
}

async fn spawn_mock_as() -> (String, Arc<MockAsState>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let state = Arc::new(MockAsState {
        base_url: base_url.clone(),
        dcr_count: AtomicUsize::new(0),
        refresh_count: AtomicUsize::new(0),
        next_seq: AtomicUsize::new(1),
        issued_codes: Mutex::new(Vec::new()),
        revoked_tokens: Mutex::new(Vec::new()),
    });

    let app =
        Router::new()
            .route(
                "/.well-known/oauth-authorization-server",
                get(|State(st): State<Arc<MockAsState>>| async move {
                    Json(json!({
                        "issuer": st.base_url,
                        "authorization_endpoint": format!("{}/authorize", st.base_url),
                        "token_endpoint": format!("{}/token", st.base_url),
                        "revocation_endpoint": format!("{}/revoke", st.base_url),
                        "registration_endpoint": format!("{}/register", st.base_url),
                        "code_challenge_methods_supported": ["S256"],
                        "authorization_response_iss_parameter_supported": true,
                    }))
                }),
            )
            .route(
                "/.well-known/oauth-protected-resource/mcp",
                get(|State(st): State<Arc<MockAsState>>| async move {
                    Json(json!({
                        "resource": format!("{}/mcp", st.base_url),
                        "authorization_servers": [st.base_url],
                    }))
                }),
            )
            .route(
                "/register",
                post(|State(st): State<Arc<MockAsState>>| async move {
                    let n = st.dcr_count.fetch_add(1, Ordering::SeqCst) + 1;
                    (
                        StatusCode::CREATED,
                        Json(json!({ "client_id": format!("dcr-client-{n}") })),
                    )
                }),
            )
            .route(
                "/token",
                post(
                    |State(st): State<Arc<MockAsState>>,
                     Form(form): Form<BTreeMap<String, String>>| async move {
                        match form.get("grant_type").map(String::as_str) {
                            Some("authorization_code") => {
                                let code = form.get("code").cloned().unwrap_or_default();
                                let verifier =
                                    form.get("code_verifier").cloned().unwrap_or_default();
                                let mut codes = st.issued_codes.lock().unwrap();
                                let idx = codes.iter().position(|c| c == &code);
                                if idx.is_none() || verifier.len() < 43 {
                                    return (
                                        StatusCode::BAD_REQUEST,
                                        Json(json!({ "error": "invalid_grant" })),
                                    )
                                        .into_response();
                                }
                                codes.remove(idx.unwrap());
                                let seq = st.next_seq.fetch_add(1, Ordering::SeqCst);
                                Json(json!({
                                    "access_token": format!("acc-{seq}"),
                                    "token_type": "Bearer",
                                    "expires_in": 3600,
                                    "refresh_token": format!("ref-{seq}"),
                                }))
                                .into_response()
                            }
                            Some("refresh_token") => {
                                st.refresh_count.fetch_add(1, Ordering::SeqCst);
                                let seq = st.next_seq.fetch_add(1, Ordering::SeqCst);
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
                                Json(json!({ "error": "unsupported_grant_type" })),
                            )
                                .into_response(),
                        }
                    },
                ),
            )
            .route(
                "/revoke",
                post(
                    |State(st): State<Arc<MockAsState>>,
                     Form(form): Form<BTreeMap<String, String>>| async move {
                        if let Some(tok) = form.get("token") {
                            st.revoked_tokens.lock().unwrap().push(tok.clone());
                        }
                        StatusCode::OK
                    },
                ),
            )
            .with_state(Arc::clone(&state));

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (base_url, state)
}

struct MockUpstreamState {
    expected_bearer: Mutex<Option<String>>,
    last_query: Mutex<Option<String>>,
    last_api_key: Mutex<Option<String>>,
    last_broker_tag: Mutex<Option<String>>,
}

async fn spawn_mock_upstream() -> (String, Arc<MockUpstreamState>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let state = Arc::new(MockUpstreamState {
        expected_bearer: Mutex::new(None),
        last_query: Mutex::new(None),
        last_api_key: Mutex::new(None),
        last_broker_tag: Mutex::new(None),
    });

    let handler = |State(st): State<Arc<MockUpstreamState>>,
                   uri: Uri,
                   headers: HeaderMap,
                   body: Bytes| async move {
        *st.last_query.lock().unwrap() = uri.query().map(str::to_string);
        *st.last_api_key.lock().unwrap() = headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        *st.last_broker_tag.lock().unwrap() = headers
            .get("x-broker-tag")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        if let Some(expected) = st.expected_bearer.lock().unwrap().clone() {
            let got = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if got != format!("Bearer {expected}") {
                return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
            }
        }
        (StatusCode::OK, body).into_response()
    };

    let app = Router::new()
        .route("/echo", any(handler))
        .route("/static/echo", any(handler))
        .with_state(Arc::clone(&state));

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (base_url, state)
}

// -----------------------------------------------------------------------------
// Config builder helper
// -----------------------------------------------------------------------------

fn build_toml_config(
    vault_dir: &Path,
    public_base_url: &str,
    as_url: &str,
    upstream_url: &str,
    allow_unauthenticated: bool,
) -> String {
    let ui_auth = if allow_unauthenticated {
        "allow_unauthenticated = true".to_string()
    } else {
        "operator_token_file = \"operator.token\"".to_string()
    };
    format!(
        r#"
[server]
proxy_listen = "127.0.0.1:8090"
ui_listen = "127.0.0.1:8092"
refresh_margin_secs = 300
pending_auth_ttl_secs = 600
connect_timeout_secs = 10
max_concurrent_proxy_requests = 64

[storage]
dir = "{vault}"
key_file = "storage.key"

[ui]
public_base_url = "{public_base_url}"
title = "Test Broker UI"
{ui_auth}

[clients.admin]
token_file = "admin.token"
routes = ["*"]

[clients.scoped]
token_file = "admin.token"
routes = ["/static"]

[credentials.static-api]
type = "static"
token_file = "static.token"
header = "X-API-Key"
prefix = "Key "

[credentials.dcr_svc]
type = "oauth_dcr"
auth_server = "{as_url}"
client_name = "test-broker"
scopes = ["read", "write"]

[credentials.manual_svc]
type = "oauth_static"
resource = "{as_url}/mcp"
client_id = "manual-public-client"
scopes = ["mcp"]
redirect_uri = "http://localhost:3118/oauth/callback"

[routes."/static"]
credential = "static-api"
upstream = "{upstream_url}/static"
extra_headers = {{ "X-Broker-Tag" = "v2" }}

[routes."/oauth"]
credential = "dcr_svc"
upstream = "{upstream_url}"

[routes."/manual"]
credential = "manual_svc"
upstream = "{upstream_url}"
"#,
        vault = vault_dir.display(),
    )
}

fn populate_creds(creds_dir: &Path) {
    write_file(&creds_dir.join("storage.key"), VAULT_KEY_HEX);
    write_file(&creds_dir.join("operator.token"), OPERATOR_TOKEN);
    write_file(&creds_dir.join("admin.token"), ADMIN_TOKEN);
    write_file(&creds_dir.join("static.token"), STATIC_API_KEY);
}

fn assert_security_headers(headers: &HeaderMap) {
    assert_eq!(
        headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers
            .get(header::X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers
            .get(header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        headers
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
    );
}

async fn body_string(resp: Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

// -----------------------------------------------------------------------------
// Test 1: CLI `check --offline` and online `check` on valid & invalid configs
// -----------------------------------------------------------------------------

#[test]
fn cli_check_offline_and_online_validation() {
    let bin = env!("CARGO_BIN_EXE_oauth-broker");
    let dir = TestDir::new("cli-check");
    let vault_dir = dir.path().join("vault");
    let creds_dir = dir.path().join("creds");
    let valid_toml = build_toml_config(
        &vault_dir,
        "https://auth.example.com",
        "https://accounts.example.com",
        "https://api.example.com",
        false,
    );
    let valid_path = dir.path().join("valid.toml");
    write_file(&valid_path, &valid_toml);

    // 1. --offline succeeds WITHOUT secret files or vault_dir existing on disk!
    let out = Command::new(bin)
        .args(["check", "--config"])
        .arg(&valid_path)
        .arg("--offline")
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "expected offline check to pass: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("ok (offline):"), "stdout was: {stdout}");
    assert!(!vault_dir.exists(), "--offline must not touch storage.dir");

    // 2. OAUTH_BROKER_CONFIG env fallback works too.
    let out_env = Command::new(bin)
        .args(["check", "--offline"])
        .env("OAUTH_BROKER_CONFIG", &valid_path)
        .output()
        .unwrap();
    assert!(out_env.status.success());

    // 3. Online check (without --offline) fails when secret files don't exist.
    let out_missing = Command::new(bin)
        .args(["check", "--config"])
        .arg(&valid_path)
        .env("CREDENTIALS_DIRECTORY", &creds_dir)
        .output()
        .unwrap();
    assert!(!out_missing.status.success());

    // 4. Online check succeeds once secret files exist in $CREDENTIALS_DIRECTORY (without touching vault_dir!).
    populate_creds(&creds_dir);
    let out_online = Command::new(bin)
        .args(["check", "--config"])
        .arg(&valid_path)
        .env("CREDENTIALS_DIRECTORY", &creds_dir)
        .output()
        .unwrap();
    assert!(
        out_online.status.success(),
        "expected online check to pass: stderr={}",
        String::from_utf8_lossy(&out_online.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_online.stdout).contains("ok (online):"),
        "expected online summary"
    );
    assert!(
        !vault_dir.exists(),
        "online check must not create/lock storage.dir"
    );

    // 5. Invalid configs rejected by --offline:
    let cases = [
        (
            "unauth-non-loopback",
            valid_toml
                .replace(
                    "ui_listen = \"127.0.0.1:8092\"",
                    "ui_listen = \"0.0.0.0:8092\"",
                )
                .replace(
                    "operator_token_file = \"operator.token\"",
                    "allow_unauthenticated = true",
                ),
        ),
        (
            "key-inside-storage",
            valid_toml.replace(
                "key_file = \"storage.key\"",
                &format!("key_file = \"{}/storage.key\"", vault_dir.display()),
            ),
        ),
        (
            "unknown-client-route",
            valid_toml.replace("routes = [\"/static\"]", "routes = [\"/does-not-exist\"]"),
        ),
        (
            "unknown-legacy-field",
            valid_toml.replace("scopes = [\"mcp\"]", "scopes = [\"mcp\"]\npkce = true"),
        ),
        (
            "ui-xor-both",
            valid_toml.replace(
                "operator_token_file = \"operator.token\"",
                "operator_token_file = \"operator.token\"\nallow_unauthenticated = true",
            ),
        ),
        (
            "ui-xor-neither",
            valid_toml.replace("operator_token_file = \"operator.token\"", ""),
        ),
        (
            "healthz-route-collision",
            valid_toml.replace("[routes.\"/static\"]", "[routes.\"/healthz\"]"),
        ),
    ];

    for (label, bad_toml) in cases {
        let p = dir.path().join(format!("{label}.toml"));
        write_file(&p, &bad_toml);
        let res = Command::new(bin)
            .args(["check", "--config"])
            .arg(&p)
            .arg("--offline")
            .output()
            .unwrap();
        assert!(
            !res.status.success(),
            "expected invalid config `{label}` to fail"
        );
    }
}

// -----------------------------------------------------------------------------
// Test 2: UI Host check, fail-closed CSRF, login, HMAC cookie, /api/status,
//         logout, rate limiting, and zero-reflection sanitization
// -----------------------------------------------------------------------------

#[tokio::test]
async fn ui_host_csrf_session_bearer_logout_and_rate_limit() {
    let dir = TestDir::new("ui-security");
    let creds_dir = dir.path().join("creds");
    let vault_dir = dir.path().join("vault");
    populate_creds(&creds_dir);

    let toml_str = build_toml_config(
        &vault_dir,
        "https://auth.example.com",
        "https://accounts.example.com",
        "https://api.example.com",
        false,
    );
    let spec: Spec = config::parse_spec_str(&toml_str).unwrap();
    let (_dataplane, operator) = open(spec, Some(&creds_dir)).unwrap();
    let app = ui::router(operator);

    // 1. /healthz skips Host check and includes all 5 security headers.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .header(header::HOST, "127.0.0.1:8092")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_security_headers(resp.headers());
    assert_eq!(
        serde_json::from_str::<Value>(&body_string(resp).await).unwrap()["status"],
        "ok"
    );

    // 2. Bad / missing / duplicate Host -> 400 Bad Request (with security headers!).
    for req in [
        Request::builder()
            .uri("/login")
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .uri("/login")
            .header(header::HOST, "evil.example.com")
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .uri("/login")
            .header(header::HOST, "auth.example.com:8443")
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .uri("/login")
            .header(header::HOST, "auth.example.com")
            .header(header::HOST, "auth.example.com")
            .body(Body::empty())
            .unwrap(),
    ] {
        let r = app.clone().oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert_security_headers(r.headers());
    }

    // Case-insensitive Host and explicit default :443 accepted.
    for host in ["AUTH.EXAMPLE.COM", "auth.example.com:443"] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/login")
                    .header(header::HOST, host)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let html = body_string(r).await;
        assert!(!html.contains("<script"), "UI must contain zero JS");
    }

    // 3. Fail-closed CSRF on POST: missing Origin, wrong Origin, cross-site / same-site / none Sec-Fetch-Site -> 403!
    let csrf_cases: Vec<(Option<&str>, Option<&str>)> = vec![
        (None, None),
        (Some("https://evil.example.com"), None),
        (Some("http://auth.example.com"), None),
        (Some("https://auth.example.com"), Some("cross-site")),
        (Some("https://auth.example.com"), Some("same-site")),
        (Some("https://auth.example.com"), Some("none")),
    ];
    for (origin, sfs) in csrf_cases {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri("/login")
            .header(header::HOST, "auth.example.com")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(o) = origin {
            b = b.header(header::ORIGIN, o);
        }
        if let Some(s) = sfs {
            b = b.header("sec-fetch-site", s);
        }
        let r = app
            .clone()
            .oneshot(
                b.body(Body::from(format!("token={OPERATOR_TOKEN}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for origin={origin:?} sfs={sfs:?}"
        );
        assert_security_headers(r.headers());
    }

    // 4. Unauthenticated GET / -> 303 /login; GET /api/status -> 401 WWW-Authenticate: Bearer.
    let r_dash = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "auth.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_dash.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_dash.headers().get(header::LOCATION).unwrap(), "/login");

    let r_api_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/status")
                .header(header::HOST, "auth.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_api_unauth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        r_api_unauth
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap(),
        "Bearer"
    );

    // 5. POST /login succeeds -> sets __Host-ob_session with Secure + HttpOnly + SameSite=Lax.
    let r_login = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/login")
                .header(header::HOST, "auth.example.com")
                .header(header::ORIGIN, "https://auth.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("token={OPERATOR_TOKEN}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_login.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_login.headers().get(header::LOCATION).unwrap(), "/");
    let set_cookie = r_login
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.starts_with("__Host-ob_session="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains("Path=/"));
    assert!(set_cookie.contains("Max-Age=2592000"));
    assert!(set_cookie.contains("Secure"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

    // 6. GET / with session cookie renders dashboard and ignores untrusted ?notice= spoof!
    let r_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/?notice=SPOOFED_PHISHING_BANNER")
                .header(header::HOST, "auth.example.com")
                .header(header::COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);
    assert_security_headers(r_ok.headers());
    let html = body_string(r_ok).await;
    assert!(html.contains("Test Broker UI"));
    assert!(html.contains("dcr_svc"));
    assert!(html.contains("manual_svc"));
    assert!(html.contains("static-api"));
    assert!(!html.contains("SPOOFED_PHISHING_BANNER"));
    assert!(!html.contains("<script"));

    // 7. GET /api/status succeeds with BOTH session cookie AND Bearer operator token!
    let r_api_cookie = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/status")
                .header(header::HOST, "auth.example.com")
                .header(header::COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_api_cookie.status(), StatusCode::OK);
    let st_cookie: Value = serde_json::from_str(&body_string(r_api_cookie).await).unwrap();
    assert_eq!(st_cookie["credentials"].as_array().unwrap().len(), 3);

    let r_api_bearer = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/status")
                .header(header::HOST, "auth.example.com")
                .header(header::AUTHORIZATION, format!("Bearer {OPERATOR_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_api_bearer.status(), StatusCode::OK);
    let st_bearer: Value = serde_json::from_str(&body_string(r_api_bearer).await).unwrap();
    assert_eq!(st_cookie, st_bearer);

    // Duplicate Authorization header rejected -> 401.
    let r_api_dup = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/status")
                .header(header::HOST, "auth.example.com")
                .header(header::AUTHORIZATION, format!("Bearer {OPERATOR_TOKEN}"))
                .header(header::AUTHORIZATION, format!("Bearer {OPERATOR_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_api_dup.status(), StatusCode::UNAUTHORIZED);

    // 8. POST /logout clears session cookie and redirects to /login.
    let r_logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/logout")
                .header(header::HOST, "auth.example.com")
                .header(header::ORIGIN, "https://auth.example.com")
                .header(header::COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_logout.headers().get(header::LOCATION).unwrap(), "/login");
    let clear_cookie = r_logout
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(clear_cookie.contains("__Host-ob_session=;"));
    assert!(clear_cookie.contains("Max-Age=0"));

    // 9. POST /login rate limit: 10 invalid attempts -> 401; 11th -> 429 Too Many Requests!
    for i in 0..11 {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/login")
                    .header(header::HOST, "auth.example.com")
                    .header(header::ORIGIN, "https://auth.example.com")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("token=wrong-token-attempt"))
                    .unwrap(),
            )
            .await
            .unwrap();
        let expected = if i < 10 {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::TOO_MANY_REQUESTS
        };
        assert_eq!(r.status(), expected, "attempt {i}");
    }
}

// -----------------------------------------------------------------------------
// Test 3: Loopback allow_unauthenticated mode banner & open /api/status
// -----------------------------------------------------------------------------

#[tokio::test]
async fn ui_unauthenticated_mode_shows_warning_and_allows_status() {
    let dir = TestDir::new("ui-unauth");
    let creds_dir = dir.path().join("creds");
    let vault_dir = dir.path().join("vault");
    populate_creds(&creds_dir);

    let toml_str = build_toml_config(
        &vault_dir,
        "http://127.0.0.1:8092",
        "https://accounts.example.com",
        "https://api.example.com",
        true,
    );
    let spec: Spec = config::parse_spec_str(&toml_str).unwrap();
    let (_dp, op) = open(spec, Some(&creds_dir)).unwrap();
    let app = ui::router(op);

    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "127.0.0.1:8092")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let html = body_string(r).await;
    assert!(html.contains("Unauthenticated UI mode is enabled"));
    assert!(!html.contains("/logout"));

    let r_api = app
        .oneshot(
            Request::builder()
                .uri("/api/status")
                .header(header::HOST, "127.0.0.1:8092")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_api.status(), StatusCode::OK);
}

// -----------------------------------------------------------------------------
// Test 4: Full E2E over REAL TCP listeners (proxy::router + ui::router +
//         mock OAuth AS + mock Upstream) including real-wire reactive 401 POST
//         replay proving Axum preserves exact size_hint()!
// -----------------------------------------------------------------------------

#[tokio::test]
async fn e2e_proxy_and_ui_oauth_manual_paste_revoke_and_tcp_401_replay() {
    let (as_url, as_state) = spawn_mock_as().await;
    let (up_url, up_state) = spawn_mock_upstream().await;

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let ui_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();
    let ui_origin = format!("http://{ui_addr}");
    let ui_host = ui_addr.to_string();

    let dir = TestDir::new("e2e-full");
    let creds_dir = dir.path().join("creds");
    let vault_dir = dir.path().join("vault");
    populate_creds(&creds_dir);

    let toml_str = build_toml_config(&vault_dir, &ui_origin, &as_url, &up_url, false);
    let spec: Spec = config::parse_spec_str(&toml_str).unwrap();
    let max_concurrent = spec.server.max_concurrent_proxy_requests;
    let (dataplane, operator) = open(spec, Some(&creds_dir)).unwrap();

    tokio::spawn(async move {
        axum::serve(proxy_listener, proxy::router(dataplane, max_concurrent))
            .await
            .unwrap();
    });
    tokio::spawn(async move {
        axum::serve(ui_listener, ui::router(operator))
            .await
            .unwrap();
    });

    // 1. Proxy /healthz -> 200 OK
    let h = send_http1(proxy_addr, "GET", "/healthz", &[], b"").await;
    assert_eq!(h.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&h.body).unwrap()["status"],
        "ok"
    );

    // 2. Unauthenticated proxy request -> 401 Unauthorized
    let r_unauth = send_http1(proxy_addr, "GET", "/oauth/echo", &[], b"").await;
    assert_eq!(r_unauth.status, 401);
    assert_eq!(r_unauth.header("www-authenticate"), Some("Bearer"));

    // 3. Authenticated proxy request before login -> 503 needs_login
    let admin_auth = format!("Bearer {ADMIN_TOKEN}");
    let r_nl = send_http1(
        proxy_addr,
        "GET",
        "/oauth/echo",
        &[("Authorization", &admin_auth)],
        b"",
    )
    .await;
    assert_eq!(r_nl.status, 503);
    assert_eq!(
        serde_json::from_slice::<Value>(&r_nl.body).unwrap()["error"],
        "needs_login"
    );

    // 4. Static credential route forwards custom header + extra_headers + query string.
    let r_static = send_http1(
        proxy_addr,
        "POST",
        "/static/echo?foo=bar",
        &[("Authorization", &admin_auth)],
        b"static-body",
    )
    .await;
    assert_eq!(r_static.status, 200);
    assert_eq!(r_static.body, b"static-body");
    assert_eq!(
        up_state.last_query.lock().unwrap().as_deref(),
        Some("foo=bar")
    );
    assert_eq!(
        up_state.last_api_key.lock().unwrap().as_deref(),
        Some(format!("Key {STATIC_API_KEY}").as_str())
    );
    assert_eq!(
        up_state.last_broker_tag.lock().unwrap().as_deref(),
        Some("v2")
    );

    // 5. Operator UI login over real TCP.
    let login_body = format!("token={OPERATOR_TOKEN}");
    let r_login = send_http1(
        ui_addr,
        "POST",
        "/login",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        login_body.as_bytes(),
    )
    .await;
    assert_eq!(r_login.status, 303);
    let session_val = r_login
        .set_cookie_value("ob_session")
        .expect("ob_session cookie set");
    let session_cookie = format!("ob_session={session_val}");

    // 6. Start DCR OAuth flow -> Confirm screen + minted ob_flow cookie.
    let r_start1 = send_http1(
        ui_addr,
        "POST",
        "/auth/start/dcr_svc",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Cookie", &session_cookie),
        ],
        b"",
    )
    .await;
    assert_eq!(r_start1.status, 200);
    let flow_val = r_start1
        .set_cookie_value("ob_flow")
        .expect("ob_flow cookie minted");
    let both_cookies = format!("{session_cookie}; ob_flow={flow_val}");
    let fp = extract_hidden_input(r_start1.body_str(), "confirm_fingerprint")
        .expect("confirm_fingerprint hidden input");

    // 7. Confirm endpoints -> 303 Redirect to mock AS /authorize.
    let confirm_body = format!("confirm_fingerprint={fp}");
    let r_start2 = send_http1(
        ui_addr,
        "POST",
        "/auth/start/dcr_svc",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Cookie", &both_cookies),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        confirm_body.as_bytes(),
    )
    .await;
    assert_eq!(r_start2.status, 303);
    let authorize_url = r_start2.header("location").unwrap().to_string();
    assert_eq!(
        extract_query_param(&authorize_url, "code_challenge_method").as_deref(),
        Some("S256")
    );
    let oauth_state = extract_query_param(&authorize_url, "state").unwrap();
    assert_eq!(as_state.dcr_count.load(Ordering::SeqCst), 1);

    // 8. Callback ?error= must NEVER reflect untrusted error string!
    let r_cb_err = send_http1(
        ui_addr,
        "GET",
        "/auth/callback/dcr_svc?error=UNTRUSTED_PHISHING_TEXT&error_description=DO_NOT_REFLECT",
        &[("Host", &ui_host), ("Cookie", &both_cookies)],
        b"",
    )
    .await;
    assert_eq!(r_cb_err.status, 400);
    assert!(!r_cb_err.body_str().contains("UNTRUSTED_PHISHING_TEXT"));
    assert!(!r_cb_err.body_str().contains("DO_NOT_REFLECT"));

    // 9. Complete callback -> 303 /?notice=connected.
    as_state
        .issued_codes
        .lock()
        .unwrap()
        .push("code-e2e-1".to_string());
    let cb_path = format!(
        "/auth/callback/dcr_svc?code=code-e2e-1&state={}&iss={}",
        pct_encode(&oauth_state),
        pct_encode(&as_url)
    );
    let r_cb = send_http1(
        ui_addr,
        "GET",
        &cb_path,
        &[("Host", &ui_host), ("Cookie", &both_cookies)],
        b"",
    )
    .await;
    assert_eq!(r_cb.status, 303);
    assert_eq!(r_cb.header("location"), Some("/?notice=connected"));

    // 10. Proxy request now succeeds with injected acc-1!
    *up_state.expected_bearer.lock().unwrap() = Some("acc-1".to_string());
    let r_ok = send_http1(
        proxy_addr,
        "GET",
        "/oauth/echo",
        &[("Authorization", &admin_auth)],
        b"",
    )
    .await;
    assert_eq!(r_ok.status, 200);

    // 11. CRITICAL: Reactive 401 replay on fixed-length POST <= 64 KiB through REAL Hyper/Axum TCP!
    // Upstream rejects acc-1 with 401 and requires acc-2; broker must refresh once and replay exact body -> 200 OK!
    *up_state.expected_bearer.lock().unwrap() = Some("acc-2".to_string());
    let replay_payload = br#"{"hello":"axum-replay"}"#;
    let r_replay = send_http1(
        proxy_addr,
        "POST",
        "/oauth/echo",
        &[
            ("Authorization", &admin_auth),
            ("Content-Type", "application/json"),
        ],
        replay_payload,
    )
    .await;
    assert_eq!(
        r_replay.status,
        200,
        "reactive 401 replay over Axum TCP must succeed with 200 OK (body={})",
        r_replay.body_str()
    );
    assert_eq!(r_replay.body, replay_payload);
    assert_eq!(as_state.refresh_count.load(Ordering::SeqCst), 1);

    // 12. Manual paste flow through UI (Confirm -> Manual Paste page -> wrong paste retry -> valid paste).
    let r_m1 = send_http1(
        ui_addr,
        "POST",
        "/auth/start/manual_svc",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Cookie", &both_cookies),
        ],
        b"",
    )
    .await;
    assert_eq!(r_m1.status, 200);
    let m_fp = extract_hidden_input(r_m1.body_str(), "confirm_fingerprint").unwrap();

    let r_m2 = send_http1(
        ui_addr,
        "POST",
        "/auth/start/manual_svc",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Cookie", &both_cookies),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        format!("confirm_fingerprint={m_fp}").as_bytes(),
    )
    .await;
    assert_eq!(r_m2.status, 200);
    assert!(r_m2.body_str().contains("/auth/paste/manual_svc"));
    let m_auth_url = extract_href_containing(r_m2.body_str(), "/authorize").unwrap();
    let m_state = extract_query_param(&m_auth_url, "state").unwrap();

    // Wrong paste fails with 400 and keeps pending state alive.
    let bad_paste = format!(
        "callback_url={}",
        pct_encode("http://localhost:3118/oauth/callback?code=bad&state=wrong")
    );
    let r_bad_paste = send_http1(
        ui_addr,
        "POST",
        "/auth/paste/manual_svc",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Cookie", &both_cookies),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        bad_paste.as_bytes(),
    )
    .await;
    assert_eq!(r_bad_paste.status, 400);
    assert!(r_bad_paste.body_str().contains("/auth/paste/manual_svc"));

    // Valid paste immediately succeeds using the preserved pending entry!
    as_state
        .issued_codes
        .lock()
        .unwrap()
        .push("code-manual-1".to_string());
    let good_cb = format!(
        "http://localhost:3118/oauth/callback?code=code-manual-1&state={}&iss={}",
        pct_encode(&m_state),
        pct_encode(&as_url)
    );
    let good_paste = format!("callback_url={}", pct_encode(&good_cb));
    let r_good_paste = send_http1(
        ui_addr,
        "POST",
        "/auth/paste/manual_svc",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Cookie", &both_cookies),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        good_paste.as_bytes(),
    )
    .await;
    assert_eq!(r_good_paste.status, 303);
    assert_eq!(r_good_paste.header("location"), Some("/?notice=connected"));

    // 13. Revoke dcr_svc via UI -> 303 /?notice=revoked -> proxy returns 503 needs_login again!
    let r_rev = send_http1(
        ui_addr,
        "POST",
        "/auth/revoke/dcr_svc",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Cookie", &both_cookies),
        ],
        b"",
    )
    .await;
    assert_eq!(r_rev.status, 303);
    assert_eq!(r_rev.header("location"), Some("/?notice=revoked"));
    assert!(!as_state.revoked_tokens.lock().unwrap().is_empty());

    let r_after_rev = send_http1(
        proxy_addr,
        "GET",
        "/oauth/echo",
        &[("Authorization", &admin_auth)],
        b"",
    )
    .await;
    assert_eq!(r_after_rev.status, 503);
    assert_eq!(
        serde_json::from_slice::<Value>(&r_after_rev.body).unwrap()["error"],
        "needs_login"
    );
}

// -----------------------------------------------------------------------------
// Test 5: Config parser edge cases (explicit endpoints, defaults, rejections)
// -----------------------------------------------------------------------------

#[test]
fn config_parser_handles_explicit_endpoints_defaults_and_rejections() {
    let valid_explicit = r#"
[storage]
dir = "/var/lib/oauth-broker/vault"
key_file = "storage.key"

[ui]
public_base_url = "https://auth.example.com"
operator_token_file = "op.tok"

[clients.demo]
token_file = "demo.tok"
routes = ["*"]

[credentials.static_default]
type = "static"
token_file = "s1.tok"

[credentials.static_custom_hdr]
type = "static"
token_file = "s2.tok"
header = "X-Custom-Key"

[credentials.explicit_oauth]
type = "oauth_static"
auth_url = "https://idp.example.com/authorize"
token_url = "https://idp.example.com/token"
revocation_url = "https://idp.example.com/revoke"
client_id = "cid-explicit"
client_secret_file = "csec.tok"
scopes = ["openid", "profile"]

[credentials.explicit_dcr]
type = "oauth_dcr"
authorization_endpoint = "https://idp.example.com/authorize"
token_endpoint = "https://idp.example.com/token"
registration_endpoint = "https://idp.example.com/register"

[routes."/s1"]
credential = "static_default"
upstream = "https://api.example.com/s1"

[routes."/s2"]
credential = "static_custom_hdr"
upstream = "https://api.example.com/s2"

[routes."/o1"]
credential = "explicit_oauth"
upstream = "https://api.example.com/o1"

[routes."/d1"]
credential = "explicit_dcr"
upstream = "https://api.example.com/d1"
"#;

    let spec = config::parse_spec_str(valid_explicit).unwrap();
    broker_core::validate_spec(&spec, None).unwrap();
    assert_eq!(spec.ui.title, "OAuth Broker");
    assert_eq!(
        spec.server.max_concurrent_proxy_requests,
        broker_core::DEFAULT_MAX_CONCURRENT_PROXY_REQUESTS
    );
    match &spec.credentials[&broker_core::CredentialId::parse("static_default").unwrap()] {
        broker_core::CredentialSpec::Static { inject, .. } => {
            assert_eq!(inject.header().as_str(), "authorization");
            assert_eq!(inject.prefix(), "Bearer ");
        }
        _ => panic!("expected static"),
    }
    match &spec.credentials[&broker_core::CredentialId::parse("static_custom_hdr").unwrap()] {
        broker_core::CredentialSpec::Static { inject, .. } => {
            assert_eq!(inject.header().as_str(), "x-custom-key");
            assert_eq!(inject.prefix(), "");
        }
        _ => panic!("expected static"),
    }

    // Mixing auth_server and resource must fail.
    let mixed = valid_explicit.replace(
        "auth_url = \"https://idp.example.com/authorize\"",
        "auth_server = \"https://idp.example.com\"\nresource = \"https://api.example.com\"",
    );
    assert!(config::parse_spec_str(&mixed).is_err());

    // Explicit auth_url without token_url must fail.
    let partial = valid_explicit.replace("token_url = \"https://idp.example.com/token\"\n", "");
    assert!(config::parse_spec_str(&partial).is_err());

    // Mixing "*" with explicit route in client allowlist must fail.
    let bad_routes = valid_explicit.replace("routes = [\"*\"]", "routes = [\"*\", \"/s1\"]");
    assert!(config::parse_spec_str(&bad_routes).is_err());
}

// -----------------------------------------------------------------------------
// Test 6: Axum Body exact size_hint() preservation + chunked TCP 401 -> 503
// -----------------------------------------------------------------------------

#[tokio::test]
async fn proxy_body_size_hint_and_chunked_streaming_401() {
    use axum::body::HttpBody;

    // Direct check: Axum Body::from(fixed) -> ProxyBody preserves exact size_hint().
    let fixed_body = Body::from(Bytes::from_static(b"hello-world"));
    let proxy_body: broker_core::ProxyBody =
        fixed_body.map_err(std::io::Error::other).boxed_unsync();
    assert_eq!(proxy_body.size_hint().exact(), Some(11));

    // Real TCP chunked POST hitting upstream 401 -> returns 503 Retry-After: 1 (cannot buffer unknown length).
    let (as_url, as_state) = spawn_mock_as().await;
    let (up_url, up_state) = spawn_mock_upstream().await;
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();

    let dir = TestDir::new("chunked-401");
    let creds_dir = dir.path().join("creds");
    let vault_dir = dir.path().join("vault");
    populate_creds(&creds_dir);

    let toml_str = build_toml_config(&vault_dir, "http://127.0.0.1:8092", &as_url, &up_url, false);
    let spec = config::parse_spec_str(&toml_str).unwrap();
    let (dataplane, operator) = open(spec, Some(&creds_dir)).unwrap();
    tokio::spawn(async move {
        axum::serve(proxy_listener, proxy::router(dataplane, 16))
            .await
            .unwrap();
    });

    // Authorize dcr_svc directly via operator.
    let cred_id = broker_core::CredentialId::parse("dcr_svc").unwrap();
    let (_, flow_hash) = operator.mint_flow_cookie().unwrap();
    let fp = match operator.begin(&cred_id, flow_hash, None).await.unwrap() {
        broker_core::BeginOutcome::Confirm {
            fingerprint_hex, ..
        } => broker_core::parse_endpoints_fingerprint_hex(&fingerprint_hex).unwrap(),
        other => panic!("expected Confirm, got {other:?}"),
    };
    let auth_url = match operator.begin(&cred_id, flow_hash, Some(fp)).await.unwrap() {
        broker_core::BeginOutcome::Redirect { authorize_url, .. } => authorize_url,
        other => panic!("expected Redirect, got {other:?}"),
    };
    let state = extract_query_param(&auth_url, "state").unwrap();
    as_state
        .issued_codes
        .lock()
        .unwrap()
        .push("code-chunked".to_string());
    operator
        .complete(&cred_id, flow_hash, "code-chunked", &state, Some(&as_url))
        .await
        .unwrap();

    // Force upstream 401 on acc-1 and send chunked POST (no Content-Length).
    *up_state.expected_bearer.lock().unwrap() = Some("acc-2".to_string());
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let raw_req = format!(
        "POST /oauth/echo HTTP/1.1\r\nHost: {proxy_addr}\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    );
    let mut written = 0;
    let bytes = raw_req.as_bytes();
    while written < bytes.len() {
        stream.writable().await.unwrap();
        match stream.try_write(&bytes[written..]) {
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => panic!("write failed: {e}"),
        }
    }
    let mut resp_bytes = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        stream.readable().await.unwrap();
        match stream.try_read(&mut buf) {
            Ok(0) => break,
            Ok(n) => resp_bytes.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => panic!("read failed: {e}"),
        }
    }
    let resp_text = String::from_utf8(resp_bytes).unwrap();
    assert!(
        resp_text.starts_with("HTTP/1.1 503 "),
        "chunked POST 401 must return 503, got: {resp_text}"
    );
    assert!(
        resp_text.to_ascii_lowercase().contains("retry-after: 1"),
        "expected Retry-After: 1, got: {resp_text}"
    );
}
