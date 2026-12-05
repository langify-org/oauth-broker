//! Zero-JS Maud operator Web UI and `/api/status`.
//!
//! Every guard here leans on a browser behaviour, so each is written against the behaviour
//! browsers actually have rather than the one that would be convenient:
//!
//! - **Host** is checked first, fail-closed. It is what defeats DNS rebinding, where the
//!   attacker's page *is* same-origin as far as the browser can tell.
//! - **Provenance of state-changing requests** is taken from `Sec-Fetch-Site`, which the
//!   browser sets and page script cannot. `Origin` is only the fallback for clients that
//!   send no Fetch Metadata: browsers legitimately serialise it as `null` on same-origin
//!   requests (e.g. under `Referrer-Policy: no-referrer`), so demanding an exact match
//!   locks out real operators. The verdict table is on `valid_post_csrf`.
//! - **Cookies** are scoped by host — never by port — so the UI assumes a hostname of its
//!   own. Names, prefixes and `Path` come from `UiPublicInfo`; the lifetime is
//!   [`SESSION_TTL_SECS`], which the core also enforces when verifying.
//! - **Revocation** reports what the provider confirmed, not what was attempted.

use std::future::Future;
use std::str::FromStr;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::{Form, Path, Query, Request, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use broker_core::{
    parse_endpoints_fingerprint_hex, BeginOutcome, CredentialId, CredentialStateKind,
    CredentialStatus, EndpointsSummary, FlowBinding, LoginError, Operator, OperatorError,
    RemoteRevocation, SessionProof, UiPublicInfo, SESSION_TTL_SECS,
};
use bytes::Bytes;
use maud::{html, Markup, DOCTYPE};
use serde::Deserialize;
use serde_json::json;

const CSP_HTTPS: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'";
const CSP_HTTP: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http:; frame-ancestors 'none'; base-uri 'none'";
const FLOW_MAX_AGE_SECS: u64 = 900;
/// Every UI request body is a small form. Reading it up front, bounded in size and time,
/// keeps a peer that has passed no check yet from parking a request behind a slow body.
const MAX_FORM_BYTES: usize = 256 * 1024;
const FORM_READ_TIMEOUT: Duration = Duration::from_secs(10);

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
        Self {
            expected_host: info.public_base_url.authority(),
            expected_origin: info.public_base_url.origin(),
            base_path: info.public_base_url.base_path().to_owned(),
            operator,
        }
    }
    fn path(&self, suffix: &str) -> String {
        if self.base_path.is_empty() {
            suffix.to_owned()
        } else {
            format!("{}{suffix}", self.base_path)
        }
    }
    fn cfg(&self) -> &UiPublicInfo {
        self.operator.ui_config()
    }
    /// Appends a `Set-Cookie` scoped the way `UiPublicInfo` prescribes (`Max-Age=0` clears).
    fn with_cookie(&self, mut resp: Response, name: &str, val: &str, max_age: u64) -> Response {
        let cfg = self.cfg();
        let secure = if cfg.is_https { "; Secure" } else { "" };
        let hdr = HeaderValue::from_str(&format!(
            "{name}={val}; HttpOnly; SameSite=Lax; Path={}; Max-Age={max_age}{secure}",
            cfg.cookie_path
        ))
        .expect("valid cookie header");
        resp.headers_mut().append(header::SET_COOKIE, hdr);
        resp
    }
    fn session_cookie_proof(&self, headers: &HeaderMap) -> Option<SessionProof> {
        matching_cookies(headers, self.cfg().session_cookie_name)
            .find_map(|v| self.operator.check_session(v))
    }
    fn browser_session(&self, headers: &HeaderMap) -> Option<SessionProof> {
        self.operator
            .unauthenticated_proof()
            .or_else(|| self.session_cookie_proof(headers))
    }
    fn notice(&self, notice: Notice) -> Response {
        see_other(&self.path(&format!("/?notice={}", notice.code())))
    }
    fn err_page(&self, status: StatusCode, msg: &str) -> Response {
        let body = html! {
            div class="card" {
                h2 { "Action Failed" } p class="banner err" { (msg) }
                p { a class="btn" href=(self.path("/")) { "Back to Dashboard" } }
            }
        };
        html_resp(status, page(&self.cfg().title, body))
    }
    fn op_err(&self, err: OperatorError) -> Response {
        self.err_page(op_err_status(&err), &err.to_string())
    }
    fn require_cred(
        &self,
        headers: &HeaderMap,
        raw_id: &str,
    ) -> Result<(SessionProof, CredentialId), Response> {
        let Some(session) = self.browser_session(headers) else {
            return Err(see_other(&self.path("/login")));
        };
        let id = CredentialId::from_str(raw_id)
            .map_err(|_| self.err_page(StatusCode::BAD_REQUEST, "Invalid credential ID."))?;
        Ok((session, id))
    }
}

/// Builds the operator UI + `/api/status` router bound to `server.ui_listen`.
///
/// Mounts under `public_base_url.base_path()` when non-empty while keeping
/// `/healthz` reachable at BOTH `/healthz` and `{base_path}/healthz`.
pub fn router(operator: Operator) -> Router {
    let state = UiState::new(operator);
    let mut app = Router::new()
        .route(&state.path("/healthz"), get(healthz))
        .route(&state.path("/api/status"), get(api_status))
        .route(&state.path("/login"), get(login_get).post(login_post))
        .route(&state.path("/logout"), post(logout_post))
        .route(&state.path("/"), get(dashboard))
        .route(&state.path("/auth/start/{id}"), post(auth_start))
        .route(&state.path("/auth/callback/{id}"), get(auth_callback))
        .route(&state.path("/auth/paste/{id}"), post(auth_paste))
        .route(&state.path("/auth/revoke/{id}"), post(auth_revoke));

    if !state.base_path.is_empty() {
        app = app
            .route("/healthz", get(healthz))
            .route(&state.base_path, get(dashboard));
    }

    let is_https = state.cfg().is_https;
    app.with_state(state.clone())
        .layer(middleware::from_fn_with_state(state, host_and_csrf_guard))
        .layer(middleware::from_fn_with_state(is_https, security_headers))
}

async fn healthz() -> impl IntoResponse {
    Json(json!({ "status": "ok" }))
}

async fn security_headers(State(is_https): State<bool>, req: Request, next: Next) -> Response {
    let csp = if is_https { CSP_HTTPS } else { CSP_HTTP };
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    for (k, v) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        // Not `no-referrer`: that policy makes browsers send `Origin: null` on same-origin
        // POSTs. `same-origin` keeps the referrer away from every other site just the same.
        (header::REFERRER_POLICY, "same-origin"),
        (header::CACHE_CONTROL, "no-store"),
        (header::CONTENT_SECURITY_POLICY, csp),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    resp
}

async fn host_and_csrf_guard(State(state): State<UiState>, req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let is_healthz = matches!(*req.method(), Method::GET | Method::HEAD)
        && (path == "/healthz" || (!state.base_path.is_empty() && path == state.path("/healthz")));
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
    let (parts, body) = req.into_parts();
    let body = match tokio::time::timeout(FORM_READ_TIMEOUT, to_bytes(body, MAX_FORM_BYTES)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => return plain_err(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
        Err(_) => return plain_err(StatusCode::REQUEST_TIMEOUT, "request body not received"),
    };
    next.run(Request::from_parts(parts, Body::from(body))).await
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
    let port = if is_https { ":443" } else { ":80" };
    !has_port
        && raw
            .strip_suffix(port)
            .is_some_and(|s| s.eq_ignore_ascii_case(expected))
}

/// Decides whether a state-changing request was issued by the operator UI itself.
///
/// | `Sec-Fetch-Site` | `Origin`                    | verdict |
/// |------------------|-----------------------------|---------|
/// | `same-origin`    | ours, `null`, or absent     | accept  |
/// | `same-origin`    | any other origin            | reject (contradictory) |
/// | any other value  | —                           | reject  |
/// | absent           | ours                        | accept (pre-Fetch-Metadata browser, CLI) |
/// | absent           | `null`, absent, or foreign  | reject  |
///
/// Repeated or non-text values of either header reject. `Origin: null` is never sufficient
/// on its own — sandboxed frames and cross-origin redirects produce it too — but it is
/// compatible with a same-origin verdict from Fetch Metadata.
fn valid_post_csrf(headers: &HeaderMap, expected_origin: &str) -> bool {
    let Ok(origin) = at_most_one(headers, &header::ORIGIN) else {
        return false;
    };
    let ours = origin.is_some_and(|o| o.eq_ignore_ascii_case(expected_origin));
    match at_most_one(headers, &HeaderName::from_static("sec-fetch-site")) {
        Ok(Some(site)) => {
            site.eq_ignore_ascii_case("same-origin")
                && (ours || matches!(origin, None | Some("null")))
        }
        Ok(None) => ours,
        Err(()) => false,
    }
}

/// The header's value if it occurs once, `None` if it is absent, `Err` if it is repeated or
/// not visible ASCII (ambiguous input never passes a guard).
fn at_most_one<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Result<Option<&'a str>, ()> {
    let mut it = headers.get_all(name).iter();
    match (it.next(), it.next()) {
        (None, _) => Ok(None),
        (Some(v), None) => v.to_str().map(Some).map_err(drop),
        (Some(_), Some(_)) => Err(()),
    }
}

fn single_header_str<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut it = headers.get_all(name).iter();
    match (it.next(), it.next()) {
        (Some(v), None) => v.to_str().ok().filter(|s| !s.is_empty()),
        _ => None,
    }
}

/// Yields EVERY non-empty value for `name` across all `Cookie` headers so a
/// shadowed garbage cookie on a more specific path cannot DoS a valid cookie.
fn matching_cookies<'a>(headers: &'a HeaderMap, name: &'a str) -> impl Iterator<Item = &'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|raw| raw.split(';'))
        .filter_map(move |pair| {
            let (k, v) = pair.split_once('=')?;
            (k.trim() == name)
                .then_some(v.trim())
                .filter(|v| !v.is_empty())
        })
}

fn looks_like_flow_token(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

async fn try_flow_cookies<F, Fut>(
    state: &UiState,
    headers: &HeaderMap,
    mut attempt: F,
) -> Result<Result<(), OperatorError>, Response>
where
    F: FnMut(FlowBinding) -> Fut,
    Fut: Future<Output = Result<(), OperatorError>>,
{
    let cookies: Vec<&str> = matching_cookies(headers, state.cfg().flow_cookie_name).collect();
    if cookies.is_empty() {
        return Err(state.err_page(
            StatusCode::BAD_REQUEST,
            "Missing authorization flow cookie. Please start login again from the dashboard.",
        ));
    }
    let mut last_err = None;
    for raw in cookies {
        match attempt(state.operator.parse_flow_cookie(raw)).await {
            Ok(()) => return Ok(Ok(())),
            Err(err @ OperatorError::Pending("flow cookie mismatch")) => last_err = Some(err),
            Err(err) => return Ok(Err(err)),
        }
    }
    Ok(Err(last_err.expect("non-empty flow cookies")))
}

// -----------------------------------------------------------------------------
// Route Handlers
// -----------------------------------------------------------------------------

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let (scheme, tok) = single_header_str(headers, &header::AUTHORIZATION)?.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then_some(tok.trim())
        .filter(|t| !t.is_empty())
}

fn json_resp(status: StatusCode, hdr: (HeaderName, &'static str), code: &str) -> Response {
    (
        status,
        [(hdr.0, HeaderValue::from_static(hdr.1))],
        Json(json!({ "error": code })),
    )
        .into_response()
}

async fn api_status(State(state): State<UiState>, headers: HeaderMap) -> Response {
    if let Some(session) = state.browser_session(&headers) {
        return Json(state.operator.status(&session)).into_response();
    }
    if let Some(tok) = bearer_token(&headers) {
        if let Ok(session) = state.operator.check_operator_bearer(tok) {
            return Json(state.operator.status(&session)).into_response();
        }
    }
    json_resp(
        StatusCode::UNAUTHORIZED,
        (header::WWW_AUTHENTICATE, "Bearer"),
        "unauthorized",
    )
}

async fn login_get(State(state): State<UiState>, headers: HeaderMap) -> Response {
    if state.browser_session(&headers).is_some() {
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
        Ok((val, _)) => state.with_cookie(
            see_other(&state.path("/")),
            cfg.session_cookie_name,
            &val,
            SESSION_TTL_SECS,
        ),
        Err(LoginError::InvalidToken) => html_resp(
            StatusCode::UNAUTHORIZED,
            render_login(&state, Some("Invalid operator token.")),
        ),
        Err(LoginError::UnauthenticatedMode) => see_other(&state.path("/")),
    }
}

async fn logout_post(State(state): State<UiState>, headers: HeaderMap) -> Response {
    let cfg = state.cfg();
    let resp = if !cfg.is_unauthenticated {
        if let Some(session) = state.session_cookie_proof(&headers) {
            if let Err(err) = state.operator.logout(&session).await {
                tracing::warn!(error = %err, "failed to persist logout session epoch");
                return state.with_cookie(state.op_err(err), cfg.session_cookie_name, "", 0);
            }
        }
        see_other(&state.path("/login"))
    } else {
        see_other(&state.path("/"))
    };
    state.with_cookie(resp, cfg.session_cookie_name, "", 0)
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
    let Some(session) = state.browser_session(&headers) else {
        return see_other(&state.path("/login"));
    };
    let notice = query.notice.as_deref().and_then(Notice::from_code);
    let report = state.operator.status(&session);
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
) -> Result<Response, Response> {
    let (session, cred_id) = state.require_cred(&headers, &raw_id)?;
    let confirmed_fp = extract_confirm_fingerprint(&body)
        .map_err(|msg| state.err_page(StatusCode::BAD_REQUEST, msg))?;
    let cfg = state.cfg();
    let (flow_raw, flow_binding) = match matching_cookies(&headers, cfg.flow_cookie_name)
        .filter(|v| looks_like_flow_token(v))
        .last()
    {
        Some(raw) => (raw.to_owned(), state.operator.parse_flow_cookie(raw)),
        None => state
            .operator
            .mint_flow_cookie()
            .map_err(|e| state.op_err(e))?,
    };
    let resp = match state
        .operator
        .begin(&session, &cred_id, &flow_binding, confirmed_fp)
        .await
        .map_err(|e| state.op_err(e))?
    {
        BeginOutcome::Confirm {
            endpoints,
            changed,
            fingerprint_hex,
        } => html_resp(
            StatusCode::OK,
            render_confirm(&state, &cred_id, &endpoints, changed, &fingerprint_hex),
        ),
        BeginOutcome::Redirect {
            authorize_url,
            manual_paste_redirect_uri: None,
        } => see_other(&authorize_url),
        BeginOutcome::Redirect {
            authorize_url,
            manual_paste_redirect_uri: Some(redir),
        } => html_resp(
            StatusCode::OK,
            render_manual_paste(&state, &cred_id, Some((&authorize_url, &redir)), None),
        ),
    };
    // Always re-emit Set-Cookie with fresh Max-Age=900 (refreshes aging flow cookies).
    Ok(state.with_cookie(resp, cfg.flow_cookie_name, &flow_raw, FLOW_MAX_AGE_SECS))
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
) -> Result<Response, Response> {
    let (session, cred_id) = state.require_cred(&headers, &raw_id)?;
    if q.error.is_some() {
        return Err(state.err_page(
            StatusCode::BAD_REQUEST,
            "The authorization server returned an error. Return to the dashboard to retry.",
        ));
    }
    let (Some(code), Some(oauth_state)) = (
        q.code.filter(|s| !s.is_empty()),
        q.state.filter(|s| !s.is_empty()),
    ) else {
        return Err(state.err_page(
            StatusCode::BAD_REQUEST,
            "Missing required `code` or `state` callback parameters.",
        ));
    };
    let iss = q.iss.as_deref();
    try_flow_cookies(&state, &headers, |binding| {
        let (op, s, id, c, st) = (&state.operator, &session, &cred_id, &code, &oauth_state);
        async move { op.complete(s, id, &binding, c, st, iss).await }
    })
    .await?
    .map_err(|e| state.op_err(e))?;
    Ok(state.notice(Notice::Connected))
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
) -> Result<Response, Response> {
    let (session, cred_id) = state.require_cred(&headers, &raw_id)?;
    let res = try_flow_cookies(&state, &headers, |binding| {
        let (op, s, id, url) = (&state.operator, &session, &cred_id, &form.callback_url);
        async move { op.complete_from_url(s, id, &binding, url).await }
    })
    .await?;
    match res {
        Ok(()) => Ok(state.notice(Notice::Connected)),
        Err(err) if is_retryable_paste_error(&err) => Ok(html_resp(
            StatusCode::BAD_REQUEST,
            render_manual_paste(&state, &cred_id, None, Some(&err.to_string())),
        )),
        Err(err) => Err(state.op_err(err)),
    }
}

fn is_retryable_paste_error(err: &OperatorError) -> bool {
    match err {
        OperatorError::Pending("unknown state" | "flow cookie mismatch") => true,
        OperatorError::OAuth(m) => {
            m.starts_with("invalid pasted callback") || m.starts_with("callback missing required")
        }
        _ => false,
    }
}

async fn auth_revoke(
    State(state): State<UiState>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let (session, cred_id) = state.require_cred(&headers, &raw_id)?;
    let remote = state
        .operator
        .revoke(&session, &cred_id)
        .await
        .map_err(|e| state.op_err(e))?;
    Ok(state.notice(Notice::Revoke(remote)))
}

/// Outcome banners for the dashboard, carried across the post/redirect/get hop as a code.
///
/// A revoke always forgets the grant locally; what differs is what the provider confirmed.
/// Each [`RemoteRevocation`] gets its own wording so the UI never claims more than happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Notice {
    Connected,
    Revoke(RemoteRevocation),
}

impl Notice {
    const ALL: [Self; 5] = [
        Self::Connected,
        Self::Revoke(RemoteRevocation::Confirmed),
        Self::Revoke(RemoteRevocation::NothingToRevoke),
        Self::Revoke(RemoteRevocation::NoEndpoint),
        Self::Revoke(RemoteRevocation::Unconfirmed),
    ];
    fn code(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Revoke(RemoteRevocation::Confirmed) => "revoked",
            Self::Revoke(RemoteRevocation::NothingToRevoke) => "cleared",
            Self::Revoke(RemoteRevocation::NoEndpoint) => "revoked-locally",
            Self::Revoke(RemoteRevocation::Unconfirmed) => "revoke-unconfirmed",
        }
    }
    fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|n| n.code() == code)
    }
    /// `(banner class, text)`. Anything short of a provider-confirmed revocation is a warning.
    fn banner(self) -> (&'static str, &'static str) {
        match self {
            Self::Connected => ("banner ok", "Credential connected successfully."),
            Self::Revoke(RemoteRevocation::Confirmed) => (
                "banner ok",
                "Credential revoked: the provider confirmed the revocation and the broker deleted its copy.",
            ),
            Self::Revoke(RemoteRevocation::NothingToRevoke) => (
                "banner ok",
                "Credential cleared. The broker held no tokens for it, so there was nothing to revoke.",
            ),
            Self::Revoke(RemoteRevocation::NoEndpoint) => (
                "banner warn",
                "Removed from this broker only. The provider advertises no revocation endpoint, so the tokens may stay valid there until they expire. Revoke the grant in the provider's own settings to be sure.",
            ),
            Self::Revoke(RemoteRevocation::Unconfirmed) => (
                "banner warn",
                "Removed from this broker, but the provider did not confirm the revocation (details are in the broker log). The tokens may still be valid there. Revoke the grant in the provider's own settings.",
            ),
        }
    }
}

fn html_resp(status: StatusCode, markup: Markup) -> Response {
    let ct = [(header::CONTENT_TYPE, "text/html; charset=utf-8")];
    (status, ct, markup.into_string()).into_response()
}

fn plain_err(status: StatusCode, msg: &'static str) -> Response {
    let ct = [(header::CONTENT_TYPE, "text/plain; charset=utf-8")];
    (status, ct, msg).into_response()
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
        OperatorError::OAuth(m)
            if m.starts_with("invalid pasted callback")
                || m.starts_with("callback missing required")
                || m.starts_with("authorization denied:") =>
        {
            StatusCode::BAD_REQUEST
        }
        OperatorError::MissingRegistrationEndpoint | OperatorError::OAuth(_) => {
            StatusCode::BAD_GATEWAY
        }
        OperatorError::Vault(_) | OperatorError::Entropy(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

// -----------------------------------------------------------------------------
// Zero-JS Maud Templates (Inline CSS only, zero external assets)
// -----------------------------------------------------------------------------

const STYLE: &str = "\
:root{color-scheme:light dark;--bg:#f8fafc;--card:#fff;--fg:#0f172a;--muted:#64748b;--bd:#e2e8f0;--accent:#2563eb;--ok:#15803d;--ok-bg:#dcfce7;--warn:#a16207;--warn-bg:#fef9c3;--err:#b91c1c;--err-bg:#fee2e2}\
@media(prefers-color-scheme:dark){:root{--bg:#0b1120;--card:#111827;--fg:#f1f5f9;--muted:#94a3b8;--bd:#1f2937;--accent:#3b82f6;--ok:#86efac;--ok-bg:#14532d;--warn:#fde047;--warn-bg:#422006;--err:#fca5a5;--err-bg:#7f1d1d}}\
*{box-sizing:border-box}body{margin:0;padding:1.25rem;font:15px/1.5 system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg)}\
main{max-width:56rem;margin:0 auto}header{display:flex;justify-content:space-between;align-items:center;gap:1rem;margin-bottom:1rem;flex-wrap:wrap}\
h1{font-size:1.35rem;margin:0}h2{font-size:1.1rem;margin:0 0 .75rem}.card{background:var(--card);border:1px solid var(--bd);border-radius:.6rem;padding:1rem;margin-bottom:.9rem}\
.row{display:flex;justify-content:space-between;align-items:center;gap:.75rem;flex-wrap:wrap}.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(12rem,1fr));gap:.4rem 1rem;margin:.65rem 0;font-size:.9rem}\
.k{color:var(--muted);font-size:.8rem;display:block}.badge{display:inline-block;padding:.15rem .5rem;border-radius:999px;font-size:.78rem;font-weight:600;border:1px solid var(--bd)}\
.b-ok{background:var(--ok-bg);color:var(--ok);border-color:transparent}.b-warn{background:var(--warn-bg);color:var(--warn);border-color:transparent}.b-err{background:var(--err-bg);color:var(--err);border-color:transparent}\
.banner{padding:.7rem .9rem;border-radius:.5rem;margin-bottom:1rem;font-size:.92rem}.banner.ok{background:var(--ok-bg);color:var(--ok)}.banner.warn{background:var(--warn-bg);color:var(--warn)}.banner.err{background:var(--err-bg);color:var(--err)}\
.actions{display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.65rem}.actions form{margin:0}button,.btn{display:inline-block;padding:.45rem .85rem;border-radius:.4rem;border:1px solid var(--bd);background:var(--card);color:var(--fg);font:inherit;cursor:pointer;text-decoration:none}\
button.primary,.btn.primary{background:var(--accent);color:#fff;border-color:var(--accent)}button.danger{color:var(--err);border-color:var(--err)}\
input[type=password],input[type=text]{width:100%;padding:.55rem .7rem;border:1px solid var(--bd);border-radius:.4rem;background:var(--bg);color:var(--fg);font:inherit;margin:.4rem 0 .75rem}\
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.86rem;word-break:break-all}dl{margin:.5rem 0}dt{color:var(--muted);font-size:.8rem;margin-top:.5rem}dd{margin:.1rem 0 0}";

fn page(title: &str, body: Markup) -> Markup {
    html! {
        (DOCTYPE) html lang="en" {
            head { meta charset="utf-8"; meta name="viewport" content="width=device-width, initial-scale=1"; title { (title) } style { (maud::PreEscaped(STYLE)) } }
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

fn render_dashboard(state: &UiState, creds: &[CredentialStatus], notice: Option<Notice>) -> Markup {
    let cfg = state.cfg();
    page(
        &cfg.title,
        html! {
            header {
                h1 { (&cfg.title) }
                @if !cfg.is_unauthenticated { form method="post" action=(state.path("/logout")) { button type="submit" { "Logout" } } }
            }
            @if cfg.is_unauthenticated {
                div class="banner warn" { strong { "Warning: " } "Unauthenticated UI mode is enabled (loopback only). Anyone with local access can manage OAuth credentials." }
            }
            @if let Some((class, msg)) = notice.map(Notice::banner) { div class=(class) { (msg) } }
            @for cred in creds { (render_credential_card(state, cred)) }
        },
    )
}

fn render_credential_card(state: &UiState, cred: &CredentialStatus) -> Markup {
    let (badge_cls, badge_lbl) = match cred.state {
        CredentialStateKind::Active => ("badge b-ok", "Active"),
        CredentialStateKind::NeedsLogin => ("badge b-warn", "Needs Login"),
        CredentialStateKind::Refreshing => ("badge b-warn", "Refreshing"),
        CredentialStateKind::Backoff => ("badge b-err", "Backoff"),
        CredentialStateKind::Static => ("badge", "Static"),
    };
    let is_oauth = cred.state != CredentialStateKind::Static;
    let start_lbl = if matches!(cred.state, CredentialStateKind::NeedsLogin) {
        "Login"
    } else {
        "Re-login"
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
                        @for (i, r) in cred.routes.iter().enumerate() { @if i > 0 { ", " } code { (r) } }
                    }
                }
                @if is_oauth {
                    div { span class="k" { "Expires (UTC)" } @if let Some(e) = &cred.expires_at { code { (e) } } @else { "—" } }
                    div { span class="k" { "Refresh Token" } @if cred.has_refresh_token { "Present" } @else { "None" } }
                    @if cred.kind == "oauth_dcr" { div { span class="k" { "DCR Client" } @if cred.has_dcr_registration { "Registered" } @else { "Not registered" } } }
                }
            }
            @if cred.backoff_active { p class="banner warn" { "Refresh backoff active — retrying automatically after cooldown." } }
            @if let Some(err) = &cred.last_error { p class="banner err" { "Last error: " (err) } }
            @if is_oauth {
                div class="actions" {
                    form method="post" action=(state.path(&format!("/auth/start/{}", cred.id))) { button class="primary" type="submit" { (start_lbl) } }
                    form method="post" action=(state.path(&format!("/auth/revoke/{}", cred.id))) { button class="danger" type="submit" { "Revoke" } }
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
                    p class="banner err" { strong { "Warning: " } "Discovered OAuth endpoints have CHANGED since they were previously pinned. Verify every URL carefully before continuing." }
                } @else {
                    p class="banner warn" { "First-time endpoint discovery. Verify the endpoints below before authorizing; once confirmed they will be pinned in the vault." }
                }
                dl {
                    @if let Some(iss) = &ep.issuer { dt { "Issuer" } dd { code { (iss) } } }
                    dt { "Authorization Endpoint" } dd { code { (&ep.authorization_endpoint) } }
                    dt { "Token Endpoint" } dd { code { (&ep.token_endpoint) } }
                    @if let Some(reg) = &ep.registration_endpoint { dt { "Registration Endpoint (DCR)" } dd { code { (reg) } } }
                    @if let Some(rev) = &ep.revocation_endpoint { dt { "Revocation Endpoint" } dd { code { (rev) } } }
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
                    p { "If you pasted the wrong URL, paste the correct redirected URL below, or cancel to start a new login from the dashboard:" }
                }
                @if let Some((auth_url, redirect_uri)) = authorize_link {
                    p { "1. Open the authorization link below in a new tab and approve access. Your browser will redirect to " code { (redirect_uri) } " (an unreachable page error is expected)." }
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
