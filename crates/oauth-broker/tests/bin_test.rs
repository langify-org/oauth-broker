use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Form, Query, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::{any, get, post};
use axum::{Json, Router};
use broker_core::{open, CredentialId};
use bytes::Bytes;
use http_body_util::BodyExt;
use oauth_broker::{config, proxy, serve, ui};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

const ADMIN_TOKEN: &str = "admin-client-token-0123456789abcdef0123456789";
const OPERATOR_TOKEN: &str = "operator-secret-token-0123456789abcd";
const STATIC_API_KEY: &str = "real-upstream-static-key-999";
const VAULT_KEY_HEX: &str = "abababababababababababababababababababababababababababababababab";

// -----------------------------------------------------------------------------
// Zero-dependency temp dir + file helpers
// -----------------------------------------------------------------------------

static TMP_SEQ: AtomicUsize = AtomicUsize::new(1);

struct TestDir(PathBuf);

impl TestDir {
    fn new(prefix: &str) -> Self {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "oauth-broker-v3-bin-{prefix}-{}-{n}",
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

fn populate_creds(dir: &Path) {
    write_file(&dir.join("vault.key"), VAULT_KEY_HEX);
    write_file(&dir.join("operator.tok"), OPERATOR_TOKEN);
    write_file(&dir.join("admin.tok"), ADMIN_TOKEN);
    write_file(&dir.join("static.key"), STATIC_API_KEY);
}

fn build_toml(
    vault_dir: &Path,
    public_base_url: &str,
    as_url: &str,
    up_url: &str,
    sse_url: Option<&str>,
    max_concurrent: usize,
    unauthed: bool,
) -> String {
    let ui_auth = if unauthed {
        "allow_unauthenticated = true"
    } else {
        r#"operator_token_file = "operator.tok""#
    };
    let sse_route = match sse_url {
        Some(u) => format!(
            r#"
[routes."/sse"]
credential = "dcr_svc"
upstream = "{u}"
"#
        ),
        None => String::new(),
    };
    format!(
        r#"
[server]
proxy_listen = "127.0.0.1:18090"
ui_listen = "127.0.0.1:18092"
max_concurrent_proxy_requests = {max_concurrent}

[storage]
dir = "{vault}"
key_file = "vault.key"

[ui]
public_base_url = "{public_base_url}"
title = "Test Broker"
{ui_auth}

[clients.admin]
token_file = "admin.tok"
routes = ["*"]

[credentials.static_api]
type = "static"
token_file = "static.key"
header = "x-api-key"

[credentials.dcr_svc]
type = "oauth_dcr"
auth_server = "{as_url}"
scopes = ["read", "write"]

[credentials.manual_svc]
type = "oauth_static"
auth_url = "{as_url}/authorize"
token_url = "{as_url}/token"
revocation_url = "{as_url}/revoke"
client_id = "manual-cid"
redirect_uri = "http://localhost:3118/oauth/callback"

[routes."/static"]
credential = "static_api"
upstream = "{up_url}/s"

[routes."/oauth"]
credential = "dcr_svc"
upstream = "{up_url}/api"

[routes."/manual"]
credential = "manual_svc"
upstream = "{up_url}/m"
{sse_route}
"#,
        vault = vault_dir.display(),
    )
}

// -----------------------------------------------------------------------------
// Minimal HTTP/1.1 client over raw tokio::net::TcpStream (proves real wire)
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

    fn all_headers(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    fn set_cookie_header(&self, cookie_name: &str) -> Option<&str> {
        self.all_headers("set-cookie").into_iter().find(|v| {
            v.split(';')
                .next()
                .and_then(|p| p.split_once('='))
                .is_some_and(|(n, _)| n.trim() == cookie_name)
        })
    }

    fn set_cookie_value(&self, cookie_name: &str) -> Option<String> {
        let hdr = self.set_cookie_header(cookie_name)?;
        let (_, val) = hdr.split(';').next()?.split_once('=')?;
        Some(val.trim().to_owned())
    }

    fn body_str(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

async fn write_all_tcp(stream: &TcpStream, data: &[u8]) {
    let mut written = 0;
    while written < data.len() {
        stream.writable().await.unwrap();
        match stream.try_write(&data[written..]) {
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => panic!("tcp write failed: {e}"),
        }
    }
}

fn decode_chunked(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&raw[..pos]).unwrap().trim();
        let size = usize::from_str_radix(size_str.split(';').next().unwrap(), 16).unwrap();
        raw = &raw[pos + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&raw[..size]);
        raw = &raw[size + 2..];
    }
    out
}

fn parse_http_head(head: &[u8]) -> (u16, Vec<(String, String)>) {
    let text = std::str::from_utf8(head).unwrap();
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    (status, headers)
}

/// Reads until the peer closes the connection (a reset counts as closed).
async fn read_until_closed(stream: &TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        stream.readable().await.unwrap();
        match stream.try_read(&mut buf) {
            Ok(0) => break,
            Ok(n) => bytes.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break,
            Err(e) => panic!("tcp read failed: {e}"),
        }
    }
    bytes
}

async fn send_raw_http1(addr: SocketAddr, raw_req: &[u8]) -> RawHttpResp {
    let stream = TcpStream::connect(addr).await.unwrap();
    write_all_tcp(&stream, raw_req).await;

    let resp_bytes = read_until_closed(&stream).await;
    let split = resp_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let (status, headers) = parse_http_head(&resp_bytes[..split]);
    let raw_body = &resp_bytes[split + 4..];
    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let body = if is_chunked {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };
    RawHttpResp {
        status,
        headers,
        body,
    }
}

async fn send_http1(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> RawHttpResp {
    let mut raw = format!("{method} {path} HTTP/1.1\r\n");
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        raw.push_str(&format!("Host: {addr}\r\n"));
    }
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw.push_str("Connection: close\r\n\r\n");
    let mut bytes = raw.into_bytes();
    bytes.extend_from_slice(body);
    send_raw_http1(addr, &bytes).await
}

fn assert_security_headers(resp: &RawHttpResp, is_https: bool) {
    assert_eq!(resp.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(resp.header("x-frame-options"), Some("DENY"));
    assert_eq!(resp.header("referrer-policy"), Some("same-origin"));
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    let csp = resp.header("content-security-policy").expect("CSP header");
    assert!(csp.contains("default-src 'none'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    if is_https {
        assert!(
            csp.contains("form-action 'self' https:;"),
            "expected HTTPS form-action CSP, got: {csp}"
        );
        assert!(
            !csp.contains("http:"),
            "HTTPS CSP must not allow http: form-action: {csp}"
        );
    } else {
        assert!(
            csp.contains("form-action 'self' https: http:;"),
            "expected loopback HTTP form-action CSP, got: {csp}"
        );
    }
}

fn extract_query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1.split('#').next().unwrap_or("");
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_owned());
            }
        }
    }
    None
}

fn extract_attr(html: &str, prefix: &str) -> Option<String> {
    let rest = html.split_once(prefix)?.1;
    let end = rest.find('"')?;
    Some(rest[..end].replace("&amp;", "&"))
}

fn encode_form_value(s: &str) -> String {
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

// -----------------------------------------------------------------------------
// Mock Authorization Server + Mock Upstream + Raw SSE Upstream
// -----------------------------------------------------------------------------

#[derive(Clone)]
struct MockAsState {
    base_url: String,
    issued_codes: Arc<Mutex<Vec<String>>>,
    revoked_tokens: Arc<Mutex<Vec<String>>>,
    next_tok: Arc<AtomicUsize>,
    dcr_hits: Arc<AtomicUsize>,
    reject_exchange: Arc<AtomicBool>,
    fail_revoke: Arc<AtomicBool>,
}

impl MockAsState {
    fn new(base_url: String) -> Self {
        Self {
            base_url,
            issued_codes: Arc::new(Mutex::new(Vec::new())),
            revoked_tokens: Arc::new(Mutex::new(Vec::new())),
            next_tok: Arc::new(AtomicUsize::new(1)),
            dcr_hits: Arc::new(AtomicUsize::new(0)),
            reject_exchange: Arc::new(AtomicBool::new(false)),
            fail_revoke: Arc::new(AtomicBool::new(false)),
        }
    }
}

async fn spawn_mock_as() -> (String, MockAsState) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let st = MockAsState::new(base_url.clone());

    let app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(|State(st): State<MockAsState>| async move {
                Json(json!({
                    "issuer": st.base_url,
                    "authorization_endpoint": format!("{}/authorize", st.base_url),
                    "token_endpoint": format!("{}/token", st.base_url),
                    "revocation_endpoint": format!("{}/revoke", st.base_url),
                    "registration_endpoint": format!("{}/register", st.base_url),
                    "code_challenge_methods_supported": ["S256"],
                    "authorization_response_iss_parameter_supported": true
                }))
            }),
        )
        .route(
            "/register",
            post(|State(st): State<MockAsState>, Json(_): Json<Value>| async move {
                let n = st.dcr_hits.fetch_add(1, Ordering::SeqCst) + 1;
                (
                    StatusCode::CREATED,
                    Json(json!({ "client_id": format!("dcr-client-{n}") })),
                )
            }),
        )
        .route(
            "/token",
            post(
                |State(st): State<MockAsState>, Form(form): Form<BTreeMap<String, String>>| async move {
                    if st.reject_exchange.load(Ordering::SeqCst) {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "error": "invalid_grant", "error_description": "code expired" })),
                        )
                            .into_response();
                    }
                    let gt = form.get("grant_type").map(String::as_str).unwrap_or("");
                    match gt {
                        "authorization_code" => {
                            let code = form.get("code").cloned().unwrap_or_default();
                            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                            let mut codes = st.issued_codes.lock().unwrap();
                            let pos = codes.iter().position(|c| c == &code);
                            if pos.is_none() || verifier.is_empty() {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({ "error": "invalid_grant" })),
                                )
                                    .into_response();
                            }
                            codes.remove(pos.unwrap());
                            let n = st.next_tok.fetch_add(1, Ordering::SeqCst);
                            Json(json!({
                                "access_token": format!("acc-{n}"),
                                "token_type": "Bearer",
                                "expires_in": 3600,
                                "refresh_token": format!("ref-{n}")
                            }))
                            .into_response()
                        }
                        "refresh_token" => {
                            let n = st.next_tok.fetch_add(1, Ordering::SeqCst);
                            Json(json!({
                                "access_token": format!("acc-{n}"),
                                "token_type": "Bearer",
                                "expires_in": 3600,
                                "refresh_token": format!("ref-{n}")
                            }))
                            .into_response()
                        }
                        _ => StatusCode::BAD_REQUEST.into_response(),
                    }
                },
            ),
        )
        .route(
            "/revoke",
            post(
                |State(st): State<MockAsState>, Form(form): Form<BTreeMap<String, String>>| async move {
                    if st.fail_revoke.load(Ordering::SeqCst) {
                        return StatusCode::SERVICE_UNAVAILABLE;
                    }
                    if let Some(tok) = form.get("token") {
                        st.revoked_tokens.lock().unwrap().push(tok.clone());
                    }
                    StatusCode::OK
                },
            ),
        )
        .with_state(st.clone());

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (base_url, st)
}

#[derive(Clone, Default)]
struct MockUpstreamState {
    hits: Arc<AtomicUsize>,
    expected_bearer: Arc<Mutex<Option<String>>>,
}

#[derive(Deserialize, Default)]
struct UpQuery {
    mode: Option<String>,
}

async fn spawn_mock_upstream() -> (String, MockUpstreamState) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = MockUpstreamState::default();
    let handler = |State(st): State<MockUpstreamState>,
                   headers: HeaderMap,
                   uri: Uri,
                   Query(q): Query<UpQuery>,
                   body: Bytes| async move {
        st.hits.fetch_add(1, Ordering::SeqCst);
        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let api_key = headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        if let Some(expected) = st.expected_bearer.lock().unwrap().clone() {
            if auth.as_deref() != Some(format!("Bearer {expected}").as_str()) {
                return (
                    StatusCode::UNAUTHORIZED,
                    [(header::WWW_AUTHENTICATE, "Bearer realm=\"up\"")],
                    "expired",
                )
                    .into_response();
            }
        }
        match q.mode.as_deref() {
            Some("304") => StatusCode::NOT_MODIFIED.into_response(),
            Some("302") => (
                StatusCode::FOUND,
                [(header::LOCATION, "https://evil.example.com/")],
            )
                .into_response(),
            _ => (
                StatusCode::OK,
                [(header::SET_COOKIE, "up_sess=must_be_stripped")],
                Json(json!({
                    "path": uri.path(),
                    "auth": auth,
                    "api_key": api_key,
                    "body": String::from_utf8_lossy(&body),
                })),
            )
                .into_response(),
        }
    };
    let app = Router::new()
        .route("/", any(handler))
        .route("/{*rest}", any(handler))
        .with_state(st.clone());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), st)
}

async fn spawn_mock_sse_upstream() -> (String, Arc<Notify>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let release = Arc::new(Notify::new());
    let rel_bg = Arc::clone(&release);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let rel = Arc::clone(&rel_bg);
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 1024];
                while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    stream.readable().await.unwrap();
                    match stream.try_read(&mut tmp) {
                        Ok(0) => return,
                        Ok(n) => req_buf.extend_from_slice(&tmp[..n]),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(_) => return,
                    }
                }
                let head = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Type: text/event-stream\r\n",
                    "Set-Cookie: sse_leak=strip\r\n",
                    "Transfer-Encoding: chunked\r\n\r\n",
                    "d\r\ndata: hello\n\n\r\n",
                );
                write_all_tcp(&stream, head.as_bytes()).await;
                rel.notified().await;
                write_all_tcp(&stream, b"b\r\ndata: bye\n\n\r\n0\r\n\r\n").await;
            });
        }
    });
    (format!("http://{addr}"), release)
}

// -----------------------------------------------------------------------------
// Test 1: CLI `oauth-broker check --offline` & online `check`
// -----------------------------------------------------------------------------

#[test]
fn cli_check_offline_and_online_validation() {
    let bin = env!("CARGO_BIN_EXE_oauth-broker");
    let dir = TestDir::new("cli-check");
    let creds = dir.path().join("creds");
    let vault = dir.path().join("vault");
    let cfg_path = dir.path().join("broker.toml");

    let valid_toml = build_toml(
        &vault,
        "https://auth.example.com",
        "https://idp.example.com",
        "https://api.example.com",
        None,
        64,
        false,
    );
    write_file(&cfg_path, &valid_toml);

    // 1. Offline check succeeds even when secret files do NOT exist yet.
    let out = Command::new(bin)
        .args(["check", "--config"])
        .arg(&cfg_path)
        .arg("--offline")
        .env("CREDENTIALS_DIRECTORY", &creds)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "offline check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok (offline):"));

    // 2. Online check FAILS before secret files exist.
    let out = Command::new(bin)
        .args(["check", "--config"])
        .arg(&cfg_path)
        .env("CREDENTIALS_DIRECTORY", &creds)
        .output()
        .unwrap();
    assert!(!out.status.success());

    // 3. Populate valid secret files -> online check SUCCEEDS!
    populate_creds(&creds);
    let out = Command::new(bin)
        .args(["check", "--config"])
        .arg(&cfg_path)
        .env("CREDENTIALS_DIRECTORY", &creds)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "online check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok (online):"));

    // 4. Operator token < 32 bytes MUST fail online check!
    write_file(&creds.join("operator.tok"), &"x".repeat(31));
    let out = Command::new(bin)
        .args(["check", "--config"])
        .arg(&cfg_path)
        .env("CREDENTIALS_DIRECTORY", &creds)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("32"));
    write_file(&creds.join("operator.tok"), OPERATOR_TOKEN);

    // 5. Unknown TOML field MUST fail (`deny_unknown_fields`).
    let bad_unknown = dir.path().join("unknown.toml");
    write_file(&bad_unknown, &format!("{valid_toml}\n[bogus]\nx = 1\n"));
    let out = Command::new(bin)
        .args(["check", "--config"])
        .arg(&bad_unknown)
        .arg("--offline")
        .output()
        .unwrap();
    assert!(!out.status.success());

    // 6. `storage.key_file` inside `storage.dir` MUST fail even offline!
    let key_inside = dir.path().join("inside.toml");
    let inside_cfg = valid_toml.replace(
        r#"key_file = "vault.key""#,
        &format!(r#"key_file = "{}""#, vault.join("vault.key").display()),
    );
    write_file(&key_inside, &inside_cfg);
    let out = Command::new(bin)
        .args(["check", "--config"])
        .arg(&key_inside)
        .arg("--offline")
        .output()
        .unwrap();
    assert!(!out.status.success());

    // 7. `allow_unauthenticated = true` with non-loopback `ui_listen` MUST fail!
    let non_lb = dir.path().join("nonlb.toml");
    let non_lb_cfg = build_toml(
        &vault,
        "http://127.0.0.1:18092",
        "https://idp.example.com",
        "https://api.example.com",
        None,
        64,
        true,
    )
    .replace(
        r#"ui_listen = "127.0.0.1:18092""#,
        r#"ui_listen = "0.0.0.0:18092""#,
    );
    write_file(&non_lb, &non_lb_cfg);
    let out = Command::new(bin)
        .args(["check", "--config"])
        .arg(&non_lb)
        .arg("--offline")
        .output()
        .unwrap();
    assert!(!out.status.success());

    // 8. M1: `allow_unauthenticated = true` with non-loopback `public_base_url` MUST fail!
    let non_lb_url = dir.path().join("nonlb-url.toml");
    let non_lb_url_cfg = build_toml(
        &vault,
        "https://example.ts.net",
        "https://idp.example.com",
        "https://api.example.com",
        None,
        64,
        true,
    );
    write_file(&non_lb_url, &non_lb_url_cfg);
    let out = Command::new(bin)
        .args(["check", "--config"])
        .arg(&non_lb_url)
        .arg("--offline")
        .output()
        .unwrap();
    assert!(!out.status.success());
}

// -----------------------------------------------------------------------------
// Test 2: UI Host guard, request provenance (Sec-Fetch-Site / Origin), no failure
//         limiter, cookie scope + 12 h lifetime, multi-cookie shadowing, POST /logout M3
// -----------------------------------------------------------------------------

#[tokio::test]
async fn ui_security_guards_cookie_shadowing_and_logout_revocation() {
    let dir = TestDir::new("ui-sec");
    let creds = dir.path().join("creds");
    let vault = dir.path().join("vault");
    populate_creds(&creds);

    let toml_str = build_toml(
        &vault,
        "https://auth.example.com",
        "https://idp.example.com",
        "https://api.example.com",
        None,
        16,
        false,
    );
    let spec = config::parse_spec_str(&toml_str).unwrap();
    let (_, operator, _) = open(spec, Some(&creds)).unwrap();
    let cookie_name = operator.ui_config().session_cookie_name;
    assert_eq!(cookie_name, "__Host-broker_session");

    let ui_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(ui_listener, ui::router(operator))
            .await
            .unwrap();
    });

    // 1. /healthz works even with foreign Host and carries all security headers.
    let r = send_http1(ui_addr, "GET", "/healthz", &[("Host", "other.local")], b"").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["status"], "ok");
    assert_security_headers(&r, true);

    // 2. Host check rejects mismatched Host (400) and accepts default port :443.
    let r_bad_host = send_http1(
        ui_addr,
        "GET",
        "/login",
        &[("Host", "evil.example.com")],
        b"",
    )
    .await;
    assert_eq!(r_bad_host.status, 400);
    assert_security_headers(&r_bad_host, true);

    let r_443 = send_http1(
        ui_addr,
        "GET",
        "/login",
        &[("Host", "auth.example.com:443")],
        b"",
    )
    .await;
    assert_eq!(r_443.status, 200);
    assert_security_headers(&r_443, true);

    // 3. Provenance of state-changing requests. `Sec-Fetch-Site` decides when the browser
    //    sends it; `Origin` is only the fallback. A wrong token makes "passed the guard"
    //    observable as 401 (not 403) without minting sessions.
    const OURS: &str = "https://auth.example.com";
    const FOREIGN: &str = "https://evil.example.com";
    type Headers = &'static [(&'static str, &'static str)];
    let csrf_cases: [(&str, Headers, bool); 14] = [
        (
            "browser, same-origin form post",
            &[("Origin", OURS), ("Sec-Fetch-Site", "same-origin")],
            true,
        ),
        (
            // What Chromium really sends when the page's referrer policy is `no-referrer`:
            // the exact request the old Origin-must-match rule turned away.
            "browser, same-origin form post with Origin serialised as null",
            &[("Origin", "null"), ("Sec-Fetch-Site", "same-origin")],
            true,
        ),
        (
            "browser, same-origin without Origin",
            &[("Sec-Fetch-Site", "same-origin")],
            true,
        ),
        (
            "no Fetch Metadata, matching Origin",
            &[("Origin", OURS)],
            true,
        ),
        ("neither header", &[], false),
        (
            "no Fetch Metadata, Origin null",
            &[("Origin", "null")],
            false,
        ),
        (
            "no Fetch Metadata, foreign Origin",
            &[("Origin", FOREIGN)],
            false,
        ),
        (
            "cross-site",
            &[("Origin", OURS), ("Sec-Fetch-Site", "cross-site")],
            false,
        ),
        (
            "same-site sibling",
            &[("Origin", OURS), ("Sec-Fetch-Site", "same-site")],
            false,
        ),
        (
            "user-initiated",
            &[("Origin", OURS), ("Sec-Fetch-Site", "none")],
            false,
        ),
        (
            "cross-site with Origin null",
            &[("Origin", "null"), ("Sec-Fetch-Site", "cross-site")],
            false,
        ),
        (
            "contradictory: same-origin but foreign Origin",
            &[("Origin", FOREIGN), ("Sec-Fetch-Site", "same-origin")],
            false,
        ),
        (
            "repeated Sec-Fetch-Site",
            &[
                ("Origin", OURS),
                ("Sec-Fetch-Site", "same-origin"),
                ("Sec-Fetch-Site", "same-origin"),
            ],
            false,
        ),
        (
            "repeated Origin",
            &[
                ("Origin", OURS),
                ("Origin", OURS),
                ("Sec-Fetch-Site", "same-origin"),
            ],
            false,
        ),
    ];
    for (label, provenance, accepted) in csrf_cases {
        let mut hdrs = vec![
            ("Host", "auth.example.com"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ];
        hdrs.extend_from_slice(provenance);
        let r = send_http1(ui_addr, "POST", "/login", &hdrs, b"token=not-the-token").await;
        let want = if accepted { 401 } else { 403 };
        assert_eq!(r.status, want, "CSRF verdict for: {label}");
        assert_security_headers(&r, true);
    }

    // 4. No failure limiter: wrong tokens are always 401 (never 429), and the real token
    //    keeps working no matter how many guesses an anonymous peer has sent.
    for i in 0..30 {
        let r = send_http1(
            ui_addr,
            "GET",
            "/api/status",
            &[
                ("Host", "auth.example.com"),
                ("Authorization", "Bearer wrong-operator-token"),
            ],
            b"",
        )
        .await;
        assert_eq!(r.status, 401, "attempt {i} should be 401");
        assert_eq!(r.header("www-authenticate"), Some("Bearer"));
        assert!(r.header("retry-after").is_none());
    }
    let valid_bearer = format!("Bearer {OPERATOR_TOKEN}");
    let r_ok = send_http1(
        ui_addr,
        "GET",
        "/api/status",
        &[
            ("Host", "auth.example.com"),
            ("Authorization", &valid_bearer),
        ],
        b"",
    )
    .await;
    assert_eq!(r_ok.status, 200);
    assert_eq!(r_ok.json()["credentials"].as_array().unwrap().len(), 3);

    // 5. Valid POST /login succeeds; the cookie is host-wide only because this UI owns the
    //    whole origin, and it lives for SESSION_TTL_SECS (12 h), not for a month.
    let form = format!("token={OPERATOR_TOKEN}");
    let r_login = send_http1(
        ui_addr,
        "POST",
        "/login",
        &[
            ("Host", "auth.example.com"),
            ("Origin", "https://auth.example.com"),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        form.as_bytes(),
    )
    .await;
    assert_eq!(r_login.status, 303);
    assert_eq!(r_login.header("location"), Some("/"));
    let set_ck = r_login
        .set_cookie_header(cookie_name)
        .expect("session cookie");
    assert!(set_ck.contains("HttpOnly"));
    assert!(set_ck.contains("SameSite=Lax"));
    assert!(set_ck.contains("Path=/;"));
    assert_eq!(broker_core::SESSION_TTL_SECS, 12 * 3600);
    assert!(set_ck.contains("Max-Age=43200"));
    assert!(set_ck.contains("Secure"));
    let valid_val = r_login.set_cookie_value(cookie_name).unwrap();

    // 6. LOW-2 Multi-cookie shadowing resistance: garbage cookie BEFORE valid cookie SUCCEEDS!
    let shadowed = format!("{cookie_name}=garbage-shadow; {cookie_name}={valid_val}");
    let r_dash = send_http1(
        ui_addr,
        "GET",
        "/?notice=spoofed-xss",
        &[("Host", "auth.example.com"), ("Cookie", &shadowed)],
        b"",
    )
    .await;
    assert_eq!(r_dash.status, 200);
    assert!(r_dash.body_str().contains("Test Broker"));
    assert!(!r_dash.body_str().contains("spoofed-xss"));

    let r_api_shadow = send_http1(
        ui_addr,
        "GET",
        "/api/status",
        &[("Host", "auth.example.com"), ("Cookie", &shadowed)],
        b"",
    )
    .await;
    assert_eq!(r_api_shadow.status, 200);

    // 7a. M3: If vault persistence fails during POST /logout, UI STILL clears the browser cookie
    //         (Set-Cookie Max-Age=0) AND does not silently advance AuthGate epoch!
    let decoy = dir.path().join("logout-decoy");
    write_file(&decoy, "x");
    let tmp_vault_file = vault.join("state.sealed.tmp");
    std::os::unix::fs::symlink(&decoy, &tmp_vault_file).unwrap();
    let r_logout_fail = send_http1(
        ui_addr,
        "POST",
        "/logout",
        &[
            ("Host", "auth.example.com"),
            ("Origin", "https://auth.example.com"),
            ("Sec-Fetch-Site", "same-origin"),
            ("Cookie", &shadowed),
        ],
        b"",
    )
    .await;
    assert_eq!(r_logout_fail.status, 500);
    let fail_clear_ck = r_logout_fail
        .set_cookie_header(cookie_name)
        .expect("POST /logout MUST still clear cookie on vault error");
    assert!(fail_clear_ck.contains("Max-Age=0"));
    std::fs::remove_file(&tmp_vault_file).unwrap();

    // 7b. M3 POST /logout persists session_epoch BEFORE updating AuthGate AND invalidates old cookie!
    let r_logout = send_http1(
        ui_addr,
        "POST",
        "/logout",
        &[
            ("Host", "auth.example.com"),
            ("Origin", "https://auth.example.com"),
            ("Sec-Fetch-Site", "same-origin"),
            ("Cookie", &shadowed),
        ],
        b"",
    )
    .await;
    assert_eq!(r_logout.status, 303);
    assert_eq!(r_logout.header("location"), Some("/login"));
    let clear_ck = r_logout.set_cookie_header(cookie_name).unwrap();
    assert!(clear_ck.contains("Max-Age=0") && clear_ck.contains("Path=/;"));

    // Replaying the old session cookie MUST now be rejected immediately!
    let old_ck = format!("{cookie_name}={valid_val}");
    let r_after_dash = send_http1(
        ui_addr,
        "GET",
        "/",
        &[("Host", "auth.example.com"), ("Cookie", &old_ck)],
        b"",
    )
    .await;
    assert_eq!(r_after_dash.status, 303);
    assert_eq!(r_after_dash.header("location"), Some("/login"));

    let r_after_api = send_http1(
        ui_addr,
        "GET",
        "/api/status",
        &[("Host", "auth.example.com"), ("Cookie", &old_ck)],
        b"",
    )
    .await;
    assert_eq!(r_after_api.status, 401);
}

// -----------------------------------------------------------------------------
// Test 3: Subpath `public_base_url` (`/broker`) routing without 404 (LOW-4)
//         + Unauthenticated UI warning banner check
// -----------------------------------------------------------------------------

#[tokio::test]
async fn ui_subpath_public_base_url_and_unauthenticated_mode() {
    let dir = TestDir::new("ui-subpath");
    let creds = dir.path().join("creds");
    let vault = dir.path().join("vault");
    populate_creds(&creds);

    let toml_str = build_toml(
        &vault,
        "https://auth.example.com/broker",
        "https://idp.example.com",
        "https://api.example.com",
        None,
        16,
        false,
    );
    let spec = config::parse_spec_str(&toml_str).unwrap();
    let (_, operator, _) = open(spec, Some(&creds)).unwrap();
    // Under a subpath the cookies are path-scoped, which `__Host-` forbids: `__Secure-`.
    let cookie_name = operator.ui_config().session_cookie_name;
    assert_eq!(cookie_name, "__Secure-broker_session");
    assert_eq!(
        operator.ui_config().flow_cookie_name,
        "__Secure-broker_flow"
    );
    assert_eq!(operator.ui_config().cookie_path, "/broker");

    let ui_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(ui_listener, ui::router(operator))
            .await
            .unwrap();
    });

    // Both root `/healthz` AND `/broker/healthz` succeed without Host check!
    for p in ["/healthz", "/broker/healthz"] {
        let r = send_http1(ui_addr, "GET", p, &[("Host", "127.0.0.1:8092")], b"").await;
        assert_eq!(r.status, 200, "healthz at {p} failed");
        assert_eq!(r.json()["status"], "ok");
    }

    // Both `/broker` and `/broker/` redirect to `/broker/login` (never 404!).
    for p in ["/broker", "/broker/"] {
        let r = send_http1(ui_addr, "GET", p, &[("Host", "auth.example.com")], b"").await;
        assert_eq!(r.status, 303, "path {p} returned {}", r.status);
        assert_eq!(r.header("location"), Some("/broker/login"));
    }

    // GET /broker/login renders form targeting `/broker/login`.
    let r_get = send_http1(
        ui_addr,
        "GET",
        "/broker/login",
        &[("Host", "auth.example.com")],
        b"",
    )
    .await;
    assert_eq!(r_get.status, 200);
    assert!(r_get.body_str().contains(r#"action="/broker/login""#));

    // POST /broker/login -> 303 `/broker/` + session cookie.
    let form = format!("token={OPERATOR_TOKEN}");
    let r_post = send_http1(
        ui_addr,
        "POST",
        "/broker/login",
        &[
            ("Host", "auth.example.com"),
            ("Origin", "https://auth.example.com"),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        form.as_bytes(),
    )
    .await;
    assert_eq!(r_post.status, 303);
    assert_eq!(r_post.header("location"), Some("/broker/"));
    let set_ck = r_post.set_cookie_header(cookie_name).unwrap();
    assert!(
        set_ck.contains("Path=/broker;") && set_ck.contains("Secure"),
        "session cookie must not be sent to sibling apps on the origin: {set_ck}"
    );
    let ck = format!(
        "{cookie_name}={}",
        r_post.set_cookie_value(cookie_name).unwrap()
    );

    // GET /broker/ renders dashboard with `/broker/auth/...` and `/broker/logout` links.
    let r_dash = send_http1(
        ui_addr,
        "GET",
        "/broker/",
        &[("Host", "auth.example.com"), ("Cookie", &ck)],
        b"",
    )
    .await;
    assert_eq!(r_dash.status, 200);
    assert!(r_dash.body_str().contains(r#"action="/broker/logout""#));
    assert!(r_dash
        .body_str()
        .contains(r#"action="/broker/auth/start/dcr_svc""#));

    // GET /broker/api/status succeeds with session cookie.
    let r_api = send_http1(
        ui_addr,
        "GET",
        "/broker/api/status",
        &[("Host", "auth.example.com"), ("Cookie", &ck)],
        b"",
    )
    .await;
    assert_eq!(r_api.status, 200);
    assert_eq!(r_api.json()["credentials"].as_array().unwrap().len(), 3);

    // POST /broker/logout revokes session and redirects to /broker/login.
    let r_lo = send_http1(
        ui_addr,
        "POST",
        "/broker/logout",
        &[
            ("Host", "auth.example.com"),
            ("Origin", "https://auth.example.com"),
            ("Sec-Fetch-Site", "same-origin"),
            ("Cookie", &ck),
        ],
        b"",
    )
    .await;
    assert_eq!(r_lo.status, 303);
    assert_eq!(r_lo.header("location"), Some("/broker/login"));
    let clear_ck = r_lo.set_cookie_header(cookie_name).unwrap();
    assert!(clear_ck.contains("Max-Age=0") && clear_ck.contains("Path=/broker;"));
    let r_revoked = send_http1(
        ui_addr,
        "GET",
        "/broker/api/status",
        &[("Host", "auth.example.com"), ("Cookie", &ck)],
        b"",
    )
    .await;
    assert_eq!(r_revoked.status, 401);

    // Unauthenticated loopback UI mode renders warning banner and allows /api/status.
    let dir2 = TestDir::new("ui-unauth");
    let creds2 = dir2.path().join("creds");
    let vault2 = dir2.path().join("vault");
    populate_creds(&creds2);
    let u_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let u_addr = u_listener.local_addr().unwrap();
    let toml_unauth = build_toml(
        &vault2,
        &format!("http://{u_addr}"),
        "https://idp.example.com",
        "https://api.example.com",
        None,
        16,
        true,
    );
    let (_, op_unauth, _) =
        open(config::parse_spec_str(&toml_unauth).unwrap(), Some(&creds2)).unwrap();
    tokio::spawn(async move {
        axum::serve(u_listener, ui::router(op_unauth))
            .await
            .unwrap();
    });

    let r_u_dash = send_http1(u_addr, "GET", "/", &[], b"").await;
    assert_eq!(r_u_dash.status, 200);
    assert_security_headers(&r_u_dash, false);
    assert!(r_u_dash
        .body_str()
        .contains("Unauthenticated UI mode is enabled"));
    let r_u_api = send_http1(u_addr, "GET", "/api/status", &[], b"").await;
    assert_eq!(r_u_api.status, 200);
}

// -----------------------------------------------------------------------------
// Test 3b: A peer that has authenticated nothing cannot hold a connection open
// -----------------------------------------------------------------------------

/// The production accept loop (`serve::serve`, not `axum::serve`) drops connections that
/// do not deliver a complete request head in time — silent ones and trickling ones alike —
/// while serving ordinary and keep-alive requests, and it drains on shutdown.
#[tokio::test]
async fn serve_bounds_how_long_a_connection_may_withhold_its_request_head() {
    const HEAD_TIMEOUT: Duration = Duration::from_millis(300);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let app = Router::new().route("/healthz", get(|| async { "ok" }));
    let server = tokio::spawn(serve::serve(listener, app, stopped, HEAD_TIMEOUT));

    let r = send_http1(addr, "GET", "/healthz", &[], b"").await;
    assert_eq!((r.status, r.body_str()), (200, "ok"));

    // Two requests on one connection: the deadline is per request head, not per connection.
    let keep_alive = TcpStream::connect(addr).await.unwrap();
    write_all_tcp(&keep_alive, b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n").await;
    tokio::time::sleep(HEAD_TIMEOUT / 2).await;
    write_all_tcp(
        &keep_alive,
        b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .await;
    let both = String::from_utf8(read_until_closed(&keep_alive).await).unwrap();
    assert_eq!(both.matches("HTTP/1.1 200 OK").count(), 2, "{both}");

    for (label, partial) in [
        ("silent", &b""[..]),
        (
            "unfinished head",
            b"GET /healthz HTTP/1.1\r\nHost: x\r\nX-Slow: ",
        ),
    ] {
        let stalled = TcpStream::connect(addr).await.unwrap();
        write_all_tcp(&stalled, partial).await;
        let started = Instant::now();
        let reply = tokio::time::timeout(Duration::from_secs(10), read_until_closed(&stalled))
            .await
            .unwrap_or_else(|_| panic!("{label} connection was never closed"));
        assert!(
            started.elapsed() >= HEAD_TIMEOUT / 2,
            "{label}: closed before the deadline"
        );
        assert!(
            !String::from_utf8_lossy(&reply).contains("200 OK"),
            "{label}: must not be served"
        );
    }

    // Shutdown stops accepting and returns once in-flight connections are done.
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("serve must return after shutdown")
        .unwrap()
        .unwrap();
    assert!(TcpStream::connect(addr).await.is_err());
}

/// UI form bodies are read up front under a deadline, so a request that passed the Host and
/// CSRF guards but never finishes its body is answered 408 instead of waiting forever.
#[tokio::test(start_paused = true)]
async fn ui_does_not_wait_forever_for_a_form_body() {
    let dir = TestDir::new("ui-slow-body");
    let creds = dir.path().join("creds");
    populate_creds(&creds);
    let ui_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();
    let toml_str = build_toml(
        &dir.path().join("vault"),
        &format!("http://{ui_addr}"),
        "https://idp.example.com",
        "https://api.example.com",
        None,
        16,
        false,
    );
    let (_, operator, _) = open(config::parse_spec_str(&toml_str).unwrap(), Some(&creds)).unwrap();
    tokio::spawn(async move {
        axum::serve(ui_listener, ui::router(operator))
            .await
            .unwrap();
    });

    let head = format!(
        "POST /login HTTP/1.1\r\nHost: {ui_addr}\r\nOrigin: http://{ui_addr}\r\n\
         Sec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: 4096\r\nConnection: close\r\n\r\ntoken="
    );
    // The clock is paused: it only reaches the deadline because the server armed one.
    let r = send_raw_http1(ui_addr, head.as_bytes()).await;
    assert_eq!(r.status, 408);
    assert_security_headers(&r, false);

    // Oversized bodies are refused outright rather than buffered.
    let big = vec![b'a'; 300 * 1024];
    let r_big = send_http1(
        ui_addr,
        "POST",
        "/login",
        &[
            ("Origin", &format!("http://{ui_addr}")),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        &big,
    )
    .await;
    assert_eq!(r_big.status, 413);
}

// -----------------------------------------------------------------------------
// Test 4: Full Real-TCP E2E (proxy::router + ui::router + Mock AS + Mock Upstream)
// -----------------------------------------------------------------------------

#[tokio::test]
async fn real_tcp_e2e_proxy_and_ui_flows() {
    use axum::body::HttpBody;

    // Verify Axum fixed Body -> ProxyBody preserves exact size_hint().
    let fixed_pb: broker_core::ProxyBody = Body::from(Bytes::from_static(b"hello-world"))
        .map_err(std::io::Error::other)
        .boxed_unsync();
    assert_eq!(fixed_pb.size_hint().exact(), Some(11));

    let (as_url, as_st) = spawn_mock_as().await;
    let (up_url, up_st) = spawn_mock_upstream().await;
    let (sse_url, sse_release) = spawn_mock_sse_upstream().await;

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let ui_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();
    let ui_origin = format!("http://{ui_addr}");
    let ui_host = ui_addr.to_string();

    let dir = TestDir::new("e2e");
    let creds = dir.path().join("creds");
    let vault = dir.path().join("vault");
    populate_creds(&creds);

    // max_concurrent_proxy_requests = 1 to verify SSE permit enforcement (M5)!
    let toml_str = build_toml(
        &vault,
        &ui_origin,
        &as_url,
        &up_url,
        Some(&sse_url),
        1,
        false,
    );
    let (dataplane, operator, _shutdown) =
        open(config::parse_spec_str(&toml_str).unwrap(), Some(&creds)).unwrap();
    let sess_name = operator.ui_config().session_cookie_name;
    let flow_name = operator.ui_config().flow_cookie_name;

    tokio::spawn(async move {
        axum::serve(proxy_listener, proxy::router(dataplane))
            .await
            .unwrap();
    });
    tokio::spawn(async move {
        axum::serve(ui_listener, ui::router(operator))
            .await
            .unwrap();
    });

    let auth_hdr = format!("Bearer {ADMIN_TOKEN}");

    // 1. Proxy /healthz returns 200 OK.
    let r_hz = send_http1(proxy_addr, "GET", "/healthz", &[], b"").await;
    assert_eq!(r_hz.status, 200);
    assert_eq!(r_hz.json()["status"], "ok");

    // 2. Auth-before-route: unauthenticated request to unknown path returns 401 (NOT 404).
    let r_unauth = send_http1(proxy_addr, "GET", "/nonexistent", &[], b"").await;
    assert_eq!(r_unauth.status, 401);
    assert_eq!(r_unauth.header("www-authenticate"), Some("Bearer"));

    // 3. Path traversal (`%2e%2e`) rejected 400 and NEVER reaches upstream.
    let r_trav = send_http1(
        proxy_addr,
        "GET",
        "/static/%2e%2e/secret",
        &[("Authorization", &auth_hdr)],
        b"",
    )
    .await;
    assert_eq!(r_trav.status, 400);
    assert_eq!(up_st.hits.load(Ordering::SeqCst), 0);

    // 4. Static credential forwarding + 304 passthrough + 302 -> 502 + Set-Cookie stripping.
    let r_st = send_http1(
        proxy_addr,
        "GET",
        "/static/hello",
        &[("Authorization", &auth_hdr)],
        b"",
    )
    .await;
    assert_eq!(r_st.status, 200);
    assert!(r_st.header("set-cookie").is_none());
    assert_eq!(r_st.json()["path"], "/s/hello");
    assert_eq!(r_st.json()["api_key"], STATIC_API_KEY);

    let r_304 = send_http1(
        proxy_addr,
        "GET",
        "/static/doc?mode=304",
        &[("Authorization", &auth_hdr)],
        b"",
    )
    .await;
    assert_eq!(r_304.status, 304);

    let r_302 = send_http1(
        proxy_addr,
        "GET",
        "/static/doc?mode=302",
        &[("Authorization", &auth_hdr)],
        b"",
    )
    .await;
    assert_eq!(r_302.status, 502);
    assert_eq!(r_302.json()["error"], "upstream_redirect");

    // 5. Log into UI over real TCP.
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
        format!("token={OPERATOR_TOKEN}").as_bytes(),
    )
    .await;
    assert_eq!(r_login.status, 303);
    let sess_val = r_login.set_cookie_value(sess_name).unwrap();
    let sess_ck = format!("{sess_name}={sess_val}");

    // 6. Start DCR OAuth flow -> Confirm screen + minted flow cookie (Max-Age=900).
    let r_start1 = send_http1(
        ui_addr,
        "POST",
        "/auth/start/dcr_svc",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Cookie", &sess_ck),
        ],
        b"",
    )
    .await;
    assert_eq!(r_start1.status, 200);
    assert!(r_start1.body_str().contains("Confirm Discovered Endpoints"));
    let flow_val = r_start1.set_cookie_value(flow_name).unwrap();
    assert!(r_start1
        .set_cookie_header(flow_name)
        .unwrap()
        .contains("Max-Age=900"));
    let fp_hex =
        extract_attr(r_start1.body_str(), r#"name="confirm_fingerprint" value=""#).unwrap();

    // 7. Confirm endpoints -> L5 verifies flow cookie TTL is STILL refreshed (`Max-Age=900`)!
    //    Also test shadowed garbage flow cookie before real flow cookie!
    let shadowed_cookies = format!("{sess_ck}; {flow_name}=garbage; {flow_name}={flow_val}");
    let r_start2 = send_http1(
        ui_addr,
        "POST",
        "/auth/start/dcr_svc",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Cookie", &shadowed_cookies),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        format!("confirm_fingerprint={fp_hex}").as_bytes(),
    )
    .await;
    assert_eq!(r_start2.status, 303);
    // L5: reusing existing flow cookie MUST still re-emit Set-Cookie with fresh Max-Age=900!
    assert_eq!(r_start2.set_cookie_value(flow_name), Some(flow_val.clone()));
    assert!(r_start2
        .set_cookie_header(flow_name)
        .unwrap()
        .contains("Max-Age=900"));

    let authorize_url = r_start2.header("location").unwrap();
    assert_eq!(
        extract_query_param(authorize_url, "code_challenge_method").as_deref(),
        Some("S256")
    );
    let oauth_state = extract_query_param(authorize_url, "state").unwrap();
    as_st
        .issued_codes
        .lock()
        .unwrap()
        .push("code-dcr-1".to_owned());

    // 8. Complete callback WITH shadowed garbage flow cookie BEFORE real flow cookie (LOW-2)!
    let cb_path = format!(
        "/auth/callback/dcr_svc?code=code-dcr-1&state={oauth_state}&iss={}",
        encode_form_value(&as_url)
    );
    let r_cb = send_http1(
        ui_addr,
        "GET",
        &cb_path,
        &[("Host", &ui_host), ("Cookie", &shadowed_cookies)],
        b"",
    )
    .await;
    assert_eq!(r_cb.status, 303);
    assert_eq!(r_cb.header("location"), Some("/?notice=connected"));

    // 9. Reactive 401 replay on fixed-length POST <= 64 KiB (`size_hint().exact()` preserved!).
    *up_st.expected_bearer.lock().unwrap() = Some("acc-2".to_owned());
    let r_replay = send_http1(
        proxy_addr,
        "POST",
        "/oauth/echo",
        &[("Authorization", &auth_hdr)],
        b"exact-body-payload",
    )
    .await;
    assert_eq!(r_replay.status, 200);
    assert_eq!(r_replay.json()["auth"], "Bearer acc-2");
    assert_eq!(r_replay.json()["body"], "exact-body-payload");

    // 10. SSE concurrency permit enforcement (M5): while SSE holds the 1 permit, 2nd req -> 503!
    let sse_stream = TcpStream::connect(proxy_addr).await.unwrap();
    let sse_req = format!(
        "GET /sse/events HTTP/1.1\r\nHost: {proxy_addr}\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n"
    );
    write_all_tcp(&sse_stream, sse_req.as_bytes()).await;

    let mut sse_buf = Vec::new();
    let mut tmp = [0u8; 1024];
    while !String::from_utf8_lossy(&sse_buf).contains("data: hello") {
        sse_stream.readable().await.unwrap();
        match sse_stream.try_read(&mut tmp) {
            Ok(0) => panic!("SSE closed prematurely"),
            Ok(n) => sse_buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => panic!("SSE read error: {e}"),
        }
    }
    let sse_head = String::from_utf8_lossy(&sse_buf).to_ascii_lowercase();
    assert!(sse_head.starts_with("http/1.1 200 "));
    assert!(!sse_head.contains("set-cookie:"));

    // While SSE is open, another proxy request MUST get 503 too_many_requests!
    let r_busy = send_http1(
        proxy_addr,
        "GET",
        "/static/while-sse",
        &[("Authorization", &auth_hdr)],
        b"",
    )
    .await;
    assert_eq!(r_busy.status, 503);
    assert_eq!(r_busy.json()["error"], "too_many_requests");

    // Release SSE stream and read to EOF -> permit released -> next request returns 200!
    sse_release.notify_waiters();
    loop {
        sse_stream.readable().await.unwrap();
        match sse_stream.try_read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => sse_buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => panic!("SSE drain error: {e}"),
        }
    }
    assert!(String::from_utf8_lossy(&sse_buf).contains("data: bye"));

    let r_after_sse = send_http1(
        proxy_addr,
        "GET",
        "/oauth/after-sse",
        &[("Authorization", &auth_hdr)],
        b"",
    )
    .await;
    assert_eq!(r_after_sse.status, 200);
    assert_eq!(r_after_sse.json()["auth"], "Bearer acc-2");

    // 11. Chunked streaming POST hitting upstream 401 -> 503 + Retry-After: 1!
    // Re-login dcr_svc first so forced-refresh cooldown resets cleanly.
    let r_relog = send_http1(
        ui_addr,
        "POST",
        "/auth/start/dcr_svc",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Cookie", &shadowed_cookies),
        ],
        b"",
    )
    .await;
    assert_eq!(r_relog.status, 303); // 1-click redirect (pinned endpoints + DCR reused!)
    assert_eq!(as_st.dcr_hits.load(Ordering::SeqCst), 1);
    let st_relog = extract_query_param(r_relog.header("location").unwrap(), "state").unwrap();
    as_st
        .issued_codes
        .lock()
        .unwrap()
        .push("code-dcr-2".to_owned());
    let cb2 = format!(
        "/auth/callback/dcr_svc?code=code-dcr-2&state={st_relog}&iss={}",
        encode_form_value(&as_url)
    );
    let r_cb2 = send_http1(
        ui_addr,
        "GET",
        &cb2,
        &[("Host", &ui_host), ("Cookie", &shadowed_cookies)],
        b"",
    )
    .await;
    assert_eq!(r_cb2.status, 303);

    // Force upstream 401 on current token (acc-3) and send chunked POST (no Content-Length).
    *up_st.expected_bearer.lock().unwrap() = Some("acc-999".to_owned());
    let chunked_req = format!(
        "POST /oauth/chunked HTTP/1.1\r\nHost: {proxy_addr}\r\nAuthorization: {auth_hdr}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    );
    let r_chunked = send_raw_http1(proxy_addr, chunked_req.as_bytes()).await;
    assert_eq!(r_chunked.status, 503);
    assert_eq!(r_chunked.header("retry-after"), Some("1"));
    assert_eq!(r_chunked.json()["error"], "upstream_token_refreshing");

    // 12. Manual paste flow: syntax error keeps paste form; token-exchange failure shows Action Failed (Mythos §1.3(6)); valid paste succeeds!
    let r_man_start = send_http1(
        ui_addr,
        "POST",
        "/auth/start/manual_svc",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Cookie", &shadowed_cookies),
        ],
        b"",
    )
    .await;
    assert_eq!(r_man_start.status, 200);
    assert!(r_man_start
        .body_str()
        .contains("Manual Callback Authorization"));
    let man_auth_url =
        extract_attr(r_man_start.body_str(), r#"class="btn primary" href=""#).unwrap();
    let man_state = extract_query_param(&man_auth_url, "state").unwrap();

    // 12a. Malformed paste -> 400 stays on paste form (pending flow untouched).
    let r_bad_paste = send_http1(
        ui_addr,
        "POST",
        "/auth/paste/manual_svc",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Cookie", &shadowed_cookies),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        b"callback_url=not-a-valid-url",
    )
    .await;
    assert_eq!(r_bad_paste.status, 400);
    assert!(r_bad_paste
        .body_str()
        .contains("Manual Callback Authorization"));

    // 12b. Token exchange failure (AS rejects code) -> 502 Action Failed (does NOT falsely claim flow is still active!).
    as_st.reject_exchange.store(true, Ordering::SeqCst);
    let pasted_fail =
        format!("http://localhost:3118/oauth/callback?code=bad-code&state={man_state}");
    let r_ex_fail = send_http1(
        ui_addr,
        "POST",
        "/auth/paste/manual_svc",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Cookie", &shadowed_cookies),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        format!("callback_url={}", encode_form_value(&pasted_fail)).as_bytes(),
    )
    .await;
    assert_eq!(r_ex_fail.status, 502);
    assert!(r_ex_fail.body_str().contains("Action Failed"));
    assert!(!r_ex_fail.body_str().contains("still active"));
    as_st.reject_exchange.store(false, Ordering::SeqCst);

    // 12c. Start fresh manual flow & complete via paste -> 303 /?notice=connected!
    let r_man2 = send_http1(
        ui_addr,
        "POST",
        "/auth/start/manual_svc",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Cookie", &shadowed_cookies),
        ],
        b"",
    )
    .await;
    let man_auth2 = extract_attr(r_man2.body_str(), r#"class="btn primary" href=""#).unwrap();
    let man_state2 = extract_query_param(&man_auth2, "state").unwrap();
    as_st
        .issued_codes
        .lock()
        .unwrap()
        .push("code-man-ok".to_owned());
    let pasted_ok =
        format!("http://localhost:3118/oauth/callback?code=code-man-ok&state={man_state2}");
    let r_paste_ok = send_http1(
        ui_addr,
        "POST",
        "/auth/paste/manual_svc",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Cookie", &shadowed_cookies),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        format!("callback_url={}", encode_form_value(&pasted_ok)).as_bytes(),
    )
    .await;
    assert_eq!(r_paste_ok.status, 303);
    assert_eq!(r_paste_ok.header("location"), Some("/?notice=connected"));

    // Verify manual credential proxies 200 OK!
    *up_st.expected_bearer.lock().unwrap() = None;
    let r_man_proxy = send_http1(
        proxy_addr,
        "GET",
        "/manual/ping",
        &[("Authorization", &auth_hdr)],
        b"",
    )
    .await;
    assert_eq!(r_man_proxy.status, 200);
    assert_eq!(r_man_proxy.json()["path"], "/m/ping");

    // 13. Revoke manual_svc via UI -> 303 /?notice=revoked, remote revocation hit, proxy returns 503 needs_login!
    as_st.revoked_tokens.lock().unwrap().clear();
    let r_rev = send_http1(
        ui_addr,
        "POST",
        "/auth/revoke/manual_svc",
        &[
            ("Host", &ui_host),
            ("Origin", &ui_origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Cookie", &shadowed_cookies),
        ],
        b"",
    )
    .await;
    assert_eq!(r_rev.status, 303);
    assert_eq!(r_rev.header("location"), Some("/?notice=revoked"));
    assert!(!as_st.revoked_tokens.lock().unwrap().is_empty());

    let r_after_rev = send_http1(
        proxy_addr,
        "GET",
        "/manual/ping",
        &[("Authorization", &auth_hdr)],
        b"",
    )
    .await;
    assert_eq!(r_after_rev.status, 503);
    assert_eq!(r_after_rev.json()["error"], "needs_login");

    // 14. The UI says "revoked" only when the provider confirmed it. Each other outcome has
    //     its own redirect code and its own wording, as a warning rather than a success.
    let dashboard = |notice: &'static str| {
        let (path, cookies) = (format!("/?notice={notice}"), sess_ck.clone());
        let host = ui_host.clone();
        async move {
            let r = send_http1(
                ui_addr,
                "GET",
                &path,
                &[("Host", &host), ("Cookie", &cookies)],
                b"",
            )
            .await;
            assert_eq!(r.status, 200);
            r.body_str().to_owned()
        }
    };
    let revoke = |cred: &'static str| {
        let (path, cookies) = (format!("/auth/revoke/{cred}"), sess_ck.clone());
        let (host, origin) = (ui_host.clone(), ui_origin.clone());
        async move {
            let hdrs = [
                ("Host", host.as_str()),
                ("Origin", origin.as_str()),
                ("Sec-Fetch-Site", "same-origin"),
                ("Cookie", cookies.as_str()),
            ];
            let r = send_http1(ui_addr, "POST", &path, &hdrs, b"").await;
            assert_eq!(r.status, 303);
            r.header("location").unwrap().to_owned()
        }
    };
    let confirmed = dashboard("revoked").await;
    assert!(confirmed.contains(r#"class="banner ok""#));
    assert!(confirmed.contains("the provider confirmed the revocation"));

    // Provider's revocation endpoint is down: the grant is still dropped locally, but the
    // operator is told the tokens may live on. (dcr_svc has been connected since step 8.)
    as_st.fail_revoke.store(true, Ordering::SeqCst);
    as_st.revoked_tokens.lock().unwrap().clear();
    assert_eq!(revoke("dcr_svc").await, "/?notice=revoke-unconfirmed");
    assert!(as_st.revoked_tokens.lock().unwrap().is_empty());
    let unconfirmed = dashboard("revoke-unconfirmed").await;
    assert!(unconfirmed.contains(r#"class="banner warn""#));
    assert!(unconfirmed.contains("did not confirm the revocation"));
    assert!(!unconfirmed.contains("Credential revoked"));
    let r_dcr_after = send_http1(
        proxy_addr,
        "GET",
        "/oauth/ping",
        &[("Authorization", &auth_hdr)],
        b"",
    )
    .await;
    assert_eq!(r_dcr_after.status, 503);
    assert_eq!(r_dcr_after.json()["error"], "needs_login");

    // Nothing left to revoke: say so instead of claiming a revocation.
    as_st.fail_revoke.store(false, Ordering::SeqCst);
    assert_eq!(revoke("dcr_svc").await, "/?notice=cleared");
    assert!(dashboard("cleared").await.contains("nothing to revoke"));
    let local_only = dashboard("revoked-locally").await;
    assert!(local_only.contains(r#"class="banner warn""#));
    assert!(local_only.contains("advertises no revocation endpoint"));

    // Sanity check CredentialId::from_str is used properly.
    assert!(CredentialId::from_str("manual_svc").is_ok());
}
