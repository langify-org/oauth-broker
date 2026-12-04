//! Zero-JS Maud operator Web UI, fail-closed Host + Origin/Sec-Fetch-Site CSRF
//! enforcement, stateless HMAC session cookies, flow-cookie-bound OAuth flows,
//! and `/api/status`.

use axum::extract::{Form, Path, Query, Request, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use broker_core::{
    parse_endpoints_fingerprint_hex, BeginOutcome, CredentialId, CredentialStateKind,
    CredentialStatus, EndpointsSummary, LoginError, Operator, OperatorError, UiPublicInfo,
};
use bytes::Bytes;
use maud::{html, Markup, DOCTYPE};
use serde::Deserialize;
use serde_json::json;

const CSP_HEADER: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const SESSION_MAX_AGE_SECS: u64 = 2_592_000;
const FLOW_MAX_AGE_SECS: u64 = 900;

#[derive(Clone)]
struct UiState {
    operator: Operator,
    expected_host: String,
    expected_origin: String,
    base_path: String,
}

impl UiState {
    fn new(operator: Operator) -> Self {
        let info = operator.ui_config();
        let expected_host = info.public_base_url.authority();
        let expected_origin = info.public_base_url.origin();
        let base_path = info
            .public_base_url
            .as_str()
            .strip_prefix(&expected_origin)
            .unwrap_or("")
            .to_string();
        Self {
            operator,
            expected_host,
            expected_origin,
            base_path,
        }
    }

    fn path(&self, suffix: &str) -> String {
        if self.base_path.is_empty() {
            suffix.into()
        } else {
            format!("{}{suffix}", self.base_path)
        }
    }

    fn cfg(&self) -> &UiPublicInfo {
        self.operator.ui_config()
    }

    fn err_page(&self, status: StatusCode, msg: &str) -> Response {
        html_resp(
            status,
            page(
                &self.cfg().title,
                html! {
                    div class="card" {
                        h2 { "Action Failed" }
                        p class="banner err" { (msg) }
                        p { a class="btn" href=(self.path("/")) { "Back to Dashboard" } }
                    }
                },
            ),
        )
    }

    fn op_err(&self, err: OperatorError) -> Response {
        self.err_page(op_err_status(&err), &err.to_string())
    }
}

/// Builds the operator UI + `/api/status` router bound to `server.ui_listen`.
pub fn router(operator: Operator) -> Router {
    let state = UiState::new(operator);
    Router::new()
        .route(
            "/healthz",
            get(|| async { Json(json!({ "status": "ok" })) }),
        )
        .route("/api/status", get(api_status))
        .route("/login", get(login_get).post(login_post))
        .route("/logout", post(logout_post))
        .route("/", get(dashboard))
        .route("/auth/start/{id}", post(auth_start))
        .route("/auth/callback/{id}", get(auth_callback))
        .route("/auth/paste/{id}", post(auth_paste))
        .route("/auth/revoke/{id}", post(auth_revoke))
        .with_state(state.clone())
        .layer(middleware::from_fn_with_state(state, host_and_csrf_guard))
        .layer(middleware::from_fn(security_headers))
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_HEADER),
    );
    resp
}

async fn host_and_csrf_guard(State(state): State<UiState>, req: Request, next: Next) -> Response {
    let is_healthz =
        req.uri().path() == "/healthz" && matches!(*req.method(), Method::GET | Method::HEAD);
    if !is_healthz && !valid_host(req.headers(), &state.expected_host, state.cfg().is_https) {
        return plain_err(StatusCode::BAD_REQUEST, "invalid or missing Host header");
    }
    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS)
        && !valid_post_csrf(req.headers(), &state.expected_origin)
    {
        return plain_err(
            StatusCode::FORBIDDEN,
            "CSRF check failed: invalid or missing Origin / Sec-Fetch-Site",
        );
    }
    next.run(req).await
}

fn valid_host(headers: &HeaderMap, expected: &str, is_https: bool) -> bool {
    let Some(raw) = single_header_str(headers, &header::HOST) else {
        return false;
    };
    if raw.eq_ignore_ascii_case(expected) {
        return true;
    }
    let has_port = expected.strip_prefix('[').map_or_else(
        || expected.contains(':'),
        |r| r.split_once(']').is_some_and(|(_, a)| a.starts_with(':')),
    );
    if !has_port {
        let default_port = if is_https { ":443" } else { ":80" };
        if let Some(stripped) = raw.strip_suffix(default_port) {
            return stripped.eq_ignore_ascii_case(expected);
        }
    }
    false
}

fn valid_post_csrf(headers: &HeaderMap, expected_origin: &str) -> bool {
    let Some(origin) = single_header_str(headers, &header::ORIGIN) else {
        return false;
    };
    if !origin.eq_ignore_ascii_case(expected_origin) {
        return false;
    }
    let sfs = HeaderName::from_static("sec-fetch-site");
    let mut it = headers.get_all(&sfs).iter();
    if let Some(first) = it.next() {
        if it.next().is_some() {
            return false;
        }
        return first
            .to_str()
            .is_ok_and(|v| v.eq_ignore_ascii_case("same-origin"));
    }
    true
}

fn single_header_str<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut it = headers.get_all(name).iter();
    let first = it.next()?;
    if it.next().is_some() {
        return None;
    }
    first.to_str().ok().filter(|s| !s.is_empty())
}

fn get_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else { continue };
        for pair in raw.split(';') {
            if let Some((k, v)) = pair.split_once('=') {
                if k.trim() == name {
                    let v = v.trim();
                    if !v.is_empty() {
                        return Some(v.to_string());
                    }
                }
            }
        }
    }
    None
}

fn build_cookie(name: &str, value: &str, max_age: u64, is_https: bool) -> HeaderValue {
    let secure = if is_https { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{name}={value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}{secure}"
    ))
    .expect("valid cookie header")
}

fn is_browser_authed(op: &Operator, headers: &HeaderMap) -> bool {
    let cfg = op.ui_config();
    cfg.is_unauthenticated
        || get_cookie(headers, cfg.session_cookie_name).is_some_and(|v| op.check_session(&v))
}

fn require_authed_cred(
    state: &UiState,
    headers: &HeaderMap,
    raw_id: &str,
) -> Result<CredentialId, Response> {
    if !is_browser_authed(&state.operator, headers) {
        return Err(see_other(&state.path("/login")));
    }
    CredentialId::parse(raw_id)
        .map_err(|_| state.err_page(StatusCode::BAD_REQUEST, "Invalid credential ID."))
}

fn require_flow_hash(state: &UiState, headers: &HeaderMap) -> Result<[u8; 32], Response> {
    let Some(raw) = get_cookie(headers, state.cfg().flow_cookie_name) else {
        return Err(state.err_page(
            StatusCode::BAD_REQUEST,
            "Missing authorization flow cookie. Please start login again from the dashboard.",
        ));
    };
    Ok(state.operator.hash_flow_cookie(&raw))
}

// -----------------------------------------------------------------------------
// Route Handlers
// -----------------------------------------------------------------------------

async fn api_status(State(state): State<UiState>, headers: HeaderMap) -> Response {
    let bearer_ok = single_header_str(&headers, &header::AUTHORIZATION)
        .and_then(|s| s.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, tok)| tok.trim())
        .filter(|tok| !tok.is_empty())
        .is_some_and(|tok| state.operator.check_operator_bearer(tok));

    if !is_browser_authed(&state.operator, &headers) && !bearer_ok {
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
        resp.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return resp;
    }
    Json(state.operator.status()).into_response()
}

async fn login_get(State(state): State<UiState>, headers: HeaderMap) -> Response {
    if is_browser_authed(&state.operator, &headers) {
        return see_other(&state.path("/"));
    }
    html_resp(StatusCode::OK, render_login(&state, None))
}

#[derive(Deserialize)]
struct LoginForm {
    token: String,
}

async fn login_post(State(state): State<UiState>, Form(form): Form<LoginForm>) -> Response {
    let cfg = state.cfg();
    if cfg.is_unauthenticated {
        return see_other(&state.path("/"));
    }
    match state.operator.login(&form.token) {
        Ok(cookie_val) => {
            let mut resp = see_other(&state.path("/"));
            resp.headers_mut().append(
                header::SET_COOKIE,
                build_cookie(
                    cfg.session_cookie_name,
                    &cookie_val,
                    SESSION_MAX_AGE_SECS,
                    cfg.is_https,
                ),
            );
            resp
        }
        Err(LoginError::RateLimited) => html_resp(
            StatusCode::TOO_MANY_REQUESTS,
            render_login(
                &state,
                Some("Too many failed login attempts. Please wait a minute and try again."),
            ),
        ),
        Err(LoginError::InvalidToken) => html_resp(
            StatusCode::UNAUTHORIZED,
            render_login(&state, Some("Invalid operator token.")),
        ),
        Err(LoginError::UnauthenticatedMode) => see_other(&state.path("/")),
    }
}

async fn logout_post(State(state): State<UiState>) -> Response {
    let cfg = state.cfg();
    let mut resp = see_other(&state.path(if cfg.is_unauthenticated {
        "/"
    } else {
        "/login"
    }));
    resp.headers_mut().append(
        header::SET_COOKIE,
        build_cookie(cfg.session_cookie_name, "", 0, cfg.is_https),
    );
    resp
}

#[derive(Deserialize, Default)]
struct DashboardQuery {
    #[serde(default)]
    notice: Option<String>,
}

async fn dashboard(
    State(state): State<UiState>,
    headers: HeaderMap,
    Query(query): Query<DashboardQuery>,
) -> Response {
    if !is_browser_authed(&state.operator, &headers) {
        return see_other(&state.path("/login"));
    }
    let notice = match query.notice.as_deref() {
        Some("connected") => Some("Credential connected successfully."),
        Some("revoked") => Some("Credential revoked."),
        _ => None,
    };
    let report = state.operator.status();
    html_resp(
        StatusCode::OK,
        render_dashboard(&state, &report.credentials, notice),
    )
}

fn extract_confirm_fingerprint(body: &[u8]) -> Result<Option<[u8; 32]>, &'static str> {
    if body.is_empty() {
        return Ok(None);
    }
    let s = std::str::from_utf8(body).map_err(|_| "Invalid form encoding.")?;
    for (k, v) in s.split('&').filter_map(|p| p.split_once('=')) {
        if k == "confirm_fingerprint" && !v.is_empty() {
            return parse_endpoints_fingerprint_hex(v)
                .map(Some)
                .ok_or("Invalid endpoint confirmation fingerprint.");
        }
    }
    Ok(None)
}

async fn auth_start(
    State(state): State<UiState>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let cred_id = match require_authed_cred(&state, &headers, &raw_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let confirmed_fp = match extract_confirm_fingerprint(&body) {
        Ok(fp) => fp,
        Err(msg) => return state.err_page(StatusCode::BAD_REQUEST, msg),
    };
    let cfg = state.cfg();
    let (flow_hash, new_cookie) = match get_cookie(&headers, cfg.flow_cookie_name) {
        Some(raw) => (state.operator.hash_flow_cookie(&raw), None),
        None => match state.operator.mint_flow_cookie() {
            Ok((raw, hash)) => (
                hash,
                Some(build_cookie(
                    cfg.flow_cookie_name,
                    &raw,
                    FLOW_MAX_AGE_SECS,
                    cfg.is_https,
                )),
            ),
            Err(err) => return state.op_err(err),
        },
    };
    let mut resp = match state
        .operator
        .begin(&cred_id, flow_hash, confirmed_fp)
        .await
    {
        Ok(BeginOutcome::Confirm {
            endpoints,
            changed,
            fingerprint_hex,
        }) => html_resp(
            StatusCode::OK,
            render_confirm(&state, &cred_id, &endpoints, changed, &fingerprint_hex),
        ),
        Ok(BeginOutcome::Redirect {
            authorize_url,
            manual_paste_redirect_uri: None,
        }) => see_other(&authorize_url),
        Ok(BeginOutcome::Redirect {
            authorize_url,
            manual_paste_redirect_uri: Some(redir),
        }) => html_resp(
            StatusCode::OK,
            render_manual_paste(&state, &cred_id, Some((&authorize_url, &redir)), None),
        ),
        Err(err) => state.op_err(err),
    };
    if let Some(cookie) = new_cookie {
        resp.headers_mut().append(header::SET_COOKIE, cookie);
    }
    resp
}

#[derive(Deserialize, Default)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

async fn auth_callback(
    State(state): State<UiState>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let cred_id = match require_authed_cred(&state, &headers, &raw_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    if q.error.is_some() {
        return state.err_page(
            StatusCode::BAD_REQUEST,
            "The authorization server returned an error. Return to the dashboard to retry.",
        );
    }
    let flow_hash = match require_flow_hash(&state, &headers) {
        Ok(h) => h,
        Err(resp) => return resp,
    };
    let (Some(code), Some(oauth_state)) = (
        q.code.filter(|s| !s.is_empty()),
        q.state.filter(|s| !s.is_empty()),
    ) else {
        return state.err_page(
            StatusCode::BAD_REQUEST,
            "Missing required `code` or `state` callback parameters.",
        );
    };
    match state
        .operator
        .complete(&cred_id, flow_hash, &code, &oauth_state, q.iss.as_deref())
        .await
    {
        Ok(()) => see_other(&state.path("/?notice=connected")),
        Err(err) => state.op_err(err),
    }
}

#[derive(Deserialize)]
struct PasteForm {
    callback_url: String,
}

async fn auth_paste(
    State(state): State<UiState>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<PasteForm>,
) -> Response {
    let cred_id = match require_authed_cred(&state, &headers, &raw_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let flow_hash = match require_flow_hash(&state, &headers) {
        Ok(h) => h,
        Err(resp) => return resp,
    };
    match state
        .operator
        .complete_from_url(&cred_id, flow_hash, &form.callback_url)
        .await
    {
        Ok(()) => see_other(&state.path("/?notice=connected")),
        Err(err) => html_resp(
            op_err_status(&err),
            render_manual_paste(&state, &cred_id, None, Some(&err.to_string())),
        ),
    }
}

async fn auth_revoke(
    State(state): State<UiState>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let cred_id = match require_authed_cred(&state, &headers, &raw_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    match state.operator.revoke(&cred_id).await {
        Ok(()) => see_other(&state.path("/?notice=revoked")),
        Err(err) => state.op_err(err),
    }
}

fn html_resp(status: StatusCode, markup: Markup) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        markup.into_string(),
    )
        .into_response()
}

fn plain_err(status: StatusCode, msg: &'static str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        msg,
    )
        .into_response()
}

fn see_other(location: &str) -> Response {
    match HeaderValue::from_str(location) {
        Ok(loc) => (StatusCode::SEE_OTHER, [(header::LOCATION, loc)]).into_response(),
        Err(_) => plain_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid redirect location",
        ),
    }
}

fn op_err_status(err: &OperatorError) -> StatusCode {
    match err {
        OperatorError::UnknownCredential(_) => StatusCode::NOT_FOUND,
        OperatorError::NotOAuthCredential(_)
        | OperatorError::Pending(_)
        | OperatorError::StaleFlow => StatusCode::BAD_REQUEST,
        OperatorError::MissingRegistrationEndpoint | OperatorError::OAuth(_) => {
            StatusCode::BAD_GATEWAY
        }
        OperatorError::Vault(_) | OperatorError::Entropy(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

// -----------------------------------------------------------------------------
// Zero-JS Maud Templates (Inline CSS only, zero external assets)
// -----------------------------------------------------------------------------

const STYLE: &str = r#"
:root{color-scheme:light dark;--bg:#f8fafc;--card:#fff;--fg:#0f172a;--muted:#64748b;--bd:#e2e8f0;--accent:#2563eb;--ok:#15803d;--ok-bg:#dcfce7;--warn:#a16207;--warn-bg:#fef9c3;--err:#b91c1c;--err-bg:#fee2e2}
@media(prefers-color-scheme:dark){:root{--bg:#0b1120;--card:#111827;--fg:#f1f5f9;--muted:#94a3b8;--bd:#1f2937;--accent:#3b82f6;--ok:#86efac;--ok-bg:#14532d;--warn:#fde047;--warn-bg:#422006;--err:#fca5a5;--err-bg:#7f1d1d}}
*{box-sizing:border-box}
body{margin:0;padding:1.25rem;font:15px/1.5 system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:56rem;margin:0 auto}
header{display:flex;justify-content:space-between;align-items:center;gap:1rem;margin-bottom:1rem;flex-wrap:wrap}
h1{font-size:1.35rem;margin:0}h2{font-size:1.1rem;margin:0 0 .75rem}
.card{background:var(--card);border:1px solid var(--bd);border-radius:.6rem;padding:1rem;margin-bottom:.9rem}
.row{display:flex;justify-content:space-between;align-items:center;gap:.75rem;flex-wrap:wrap}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(12rem,1fr));gap:.4rem 1rem;margin:.65rem 0;font-size:.9rem}
.k{color:var(--muted);font-size:.8rem;display:block}
.badge{display:inline-block;padding:.15rem .5rem;border-radius:999px;font-size:.78rem;font-weight:600;border:1px solid var(--bd)}
.b-ok{background:var(--ok-bg);color:var(--ok);border-color:transparent}
.b-warn{background:var(--warn-bg);color:var(--warn);border-color:transparent}
.banner{padding:.7rem .9rem;border-radius:.5rem;margin-bottom:1rem;font-size:.92rem}
.banner.ok{background:var(--ok-bg);color:var(--ok)}.banner.warn{background:var(--warn-bg);color:var(--warn)}.banner.err{background:var(--err-bg);color:var(--err)}
.actions{display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.65rem}.actions form{margin:0}
button,.btn{display:inline-block;padding:.45rem .85rem;border-radius:.4rem;border:1px solid var(--bd);background:var(--card);color:var(--fg);font:inherit;cursor:pointer;text-decoration:none}
button.primary,.btn.primary{background:var(--accent);color:#fff;border-color:var(--accent)}
button.danger{color:var(--err);border-color:var(--err)}
input[type=password],input[type=text]{width:100%;padding:.55rem .7rem;border:1px solid var(--bd);border-radius:.4rem;background:var(--bg);color:var(--fg);font:inherit;margin:.4rem 0 .75rem}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.86rem;word-break:break-all}
dl{margin:.5rem 0}dt{color:var(--muted);font-size:.8rem;margin-top:.5rem}dd{margin:.1rem 0 0}
"#;

fn page(title: &str, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) }
                style { (maud::PreEscaped(STYLE)) }
            }
            body { main { (body) } }
        }
    }
}

fn render_login(state: &UiState, error: Option<&str>) -> Markup {
    let title = &state.cfg().title;
    page(
        title,
        html! {
            header { h1 { (title) } }
            div class="card" {
                h2 { "Operator Login" }
                @if let Some(err) = error { p class="banner err" { (err) } }
                form method="post" action=(state.path("/login")) {
                    label for="token" { "Operator Token" }
                    input id="token" name="token" type="password" autocomplete="current-password" required autofocus;
                    button class="primary" type="submit" { "Sign In" }
                }
            }
        },
    )
}

fn render_dashboard(state: &UiState, creds: &[CredentialStatus], notice: Option<&str>) -> Markup {
    let cfg = state.cfg();
    page(
        &cfg.title,
        html! {
            header {
                h1 { (&cfg.title) }
                @if !cfg.is_unauthenticated {
                    form method="post" action=(state.path("/logout")) { button type="submit" { "Logout" } }
                }
            }
            @if cfg.is_unauthenticated {
                div class="banner warn" {
                    strong { "Warning: " }
                    "Unauthenticated UI mode is enabled (loopback only). Anyone with local access can manage OAuth credentials."
                }
            }
            @if let Some(msg) = notice { div class="banner ok" { (msg) } }
            @for cred in creds { (render_credential_card(state, cred)) }
        },
    )
}

fn render_credential_card(state: &UiState, cred: &CredentialStatus) -> Markup {
    let (badge_cls, badge_lbl) = match cred.state {
        CredentialStateKind::Active => ("badge b-ok", "Active"),
        CredentialStateKind::NeedsLogin => ("badge b-warn", "Needs Login"),
        CredentialStateKind::Refreshing => ("badge b-warn", "Refreshing"),
        CredentialStateKind::Static => ("badge", "Static"),
    };
    let is_oauth = cred.state != CredentialStateKind::Static;
    let start_lbl = if matches!(
        cred.state,
        CredentialStateKind::Active | CredentialStateKind::Refreshing
    ) {
        "Re-login"
    } else {
        "Login"
    };
    html! {
        section class="card" {
            div class="row" {
                div {
                    strong { (cred.id.as_str()) } " " span class="badge" { (cred.kind) }
                    @if cred.manual_paste { " " span class="badge" { "Manual Paste" } }
                }
                span class=(badge_cls) { (badge_lbl) }
            }
            div class="meta" {
                div {
                    span class="k" { "Routes" }
                    @if cred.routes.is_empty() { "—" } @else {
                        @for (i, r) in cred.routes.iter().enumerate() {
                            @if i > 0 { ", " }
                            code { (r.as_str()) }
                        }
                    }
                }
                @if is_oauth {
                    div {
                        span class="k" { "Expires (UTC)" }
                        @if let Some(exp) = &cred.expires_at { code { (exp) } } @else { "—" }
                    }
                    div {
                        span class="k" { "Refresh Token" }
                        @if cred.has_refresh_token { "Present" } @else { "None" }
                    }
                    @if cred.kind == "oauth_dcr" {
                        div {
                            span class="k" { "DCR Client" }
                            @if cred.has_dcr_registration { "Registered" } @else { "Not registered" }
                        }
                    }
                }
            }
            @if cred.backoff_active {
                p class="banner warn" { "Refresh backoff active — retrying automatically after cooldown." }
            }
            @if let Some(err) = &cred.last_error { p class="banner err" { "Last error: " (err) } }
            @if is_oauth {
                div class="actions" {
                    form method="post" action=(state.path(&format!("/auth/start/{}", cred.id))) {
                        button class="primary" type="submit" { (start_lbl) }
                    }
                    form method="post" action=(state.path(&format!("/auth/revoke/{}", cred.id))) {
                        button class="danger" type="submit" { "Revoke" }
                    }
                }
            }
        }
    }
}

fn render_confirm(
    state: &UiState,
    cred_id: &CredentialId,
    ep: &EndpointsSummary,
    changed: bool,
    fingerprint_hex: &str,
) -> Markup {
    page(
        &state.cfg().title,
        html! {
            header { h1 { "Confirm Discovered Endpoints" } }
            div class="card" {
                h2 { "Credential: " code { (cred_id.as_str()) } }
                @if changed {
                    p class="banner err" {
                        strong { "Warning: " }
                        "Discovered OAuth endpoints have CHANGED since they were previously pinned. Verify every URL carefully before continuing."
                    }
                } @else {
                    p class="banner warn" {
                        "First-time endpoint discovery. Verify the endpoints below before authorizing; once confirmed they will be pinned in the vault."
                    }
                }
                dl {
                    @if let Some(iss) = &ep.issuer { dt { "Issuer" } dd { code { (iss) } } }
                    dt { "Authorization Endpoint" } dd { code { (&ep.auth_url) } }
                    dt { "Token Endpoint" } dd { code { (&ep.token_url) } }
                    @if let Some(reg) = &ep.registration_url { dt { "Registration Endpoint (DCR)" } dd { code { (reg) } } }
                    @if let Some(rev) = &ep.revocation_url { dt { "Revocation Endpoint" } dd { code { (rev) } } }
                }
                div class="actions" {
                    form method="post" action=(state.path(&format!("/auth/start/{cred_id}"))) {
                        input type="hidden" name="confirm_fingerprint" value=(fingerprint_hex);
                        button class="primary" type="submit" { "Confirm & Continue" }
                    }
                    a class="btn" href=(state.path("/")) { "Cancel" }
                }
            }
        },
    )
}

fn render_manual_paste(
    state: &UiState,
    cred_id: &CredentialId,
    authorize_link: Option<(&str, &str)>,
    error_msg: Option<&str>,
) -> Markup {
    page(
        &state.cfg().title,
        html! {
            header { h1 { "Manual Callback Authorization" } }
            div class="card" {
                h2 { "Credential: " code { (cred_id.as_str()) } }
                @if let Some(err) = error_msg {
                    p class="banner err" { (err) }
                    p { "If you pasted the wrong URL, your pending authorization is still active — paste the correct redirected URL below:" }
                }
                @if let Some((auth_url, redirect_uri)) = authorize_link {
                    p {
                        "1. Open the authorization link below in a new tab and approve access. "
                        "Your browser will redirect to " code { (redirect_uri) } " (an unreachable page error is expected)."
                    }
                    p { a class="btn primary" href=(auth_url) target="_blank" rel="noopener noreferrer" { "Open Authorization Page" } }
                    p { "2. Copy the complete redirected URL from your browser address bar and paste it below:" }
                }
                form method="post" action=(state.path(&format!("/auth/paste/{cred_id}"))) {
                    label for="callback_url" { "Redirected Callback URL" }
                    input id="callback_url" name="callback_url" type="text" required autocomplete="off" placeholder="http://localhost:.../callback?code=...&state=...";
                    div class="actions" {
                        button class="primary" type="submit" { "Complete Login" }
                        a class="btn" href=(state.path("/")) { "Cancel" }
                    }
                }
            }
        },
    )
}
