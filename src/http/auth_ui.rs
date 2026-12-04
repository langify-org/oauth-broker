use std::sync::Arc;

use axum::extract::{Form, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use maud::{html, Markup, DOCTYPE};
use serde::Deserialize;
use tracing::warn;

use crate::config::UiConfig;
use crate::error::BrokerError;
use crate::manager::TokenManager;
use crate::types::{CredentialHealth, CredentialId, CredentialKind, CredentialStatusView};

#[derive(Clone)]
struct UiState {
    manager: Arc<TokenManager>,
    ui_config: UiConfig,
}

#[derive(Debug, Deserialize)]
struct IndexQuery {
    msg: Option<String>,
    err: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

// Deliberately omits `Debug` so OAuth authorization codes inside pasted callback
// URLs cannot be accidentally logged.
#[derive(Deserialize)]
struct PasteCallbackForm {
    callback_url: String,
}

/// Builds the zero-JS HTML auth UI router serving `/`, `/auth/start/{cred}`,
/// `/auth/callback`, `/auth/paste/{cred}`, `/auth/revoke/{cred}`, and health
/// endpoints (`/_healthz`, `/healthz`).
///
/// The internal `/token/*` route is deliberately never mounted here.
pub fn ui_router(manager: Arc<TokenManager>, ui_config: UiConfig) -> Router {
    let state = UiState { manager, ui_config };
    Router::new()
        .route("/", get(index))
        .route("/auth/start/{cred}", post(start_auth))
        .route("/auth/callback", get(auth_callback))
        .route("/auth/paste/{cred}", post(paste_callback))
        .route("/auth/revoke/{cred}", post(revoke_credential))
        .route("/_healthz", get(healthz))
        .route("/healthz", get(healthz))
        .with_state(state)
}

async fn healthz() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        "ok\n",
    )
        .into_response()
}

async fn index(State(state): State<UiState>, Query(query): Query<IndexQuery>) -> Response {
    let statuses = match state.manager.status_all().await {
        Ok(list) => list,
        Err(err) => {
            warn!(error = %err, "failed to load credential statuses for UI");
            return render_error_page(
                &state.ui_config,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to load credential status",
                &err.to_string(),
            );
        }
    };

    let callback_url = state.ui_config.callback_url();
    let markup = page_shell(
        &state.ui_config.title,
        html! {
            header class="page-header" {
                h1 { (state.ui_config.title) }
                p class="subtitle" {
                    "Callback URL: "
                    code { (callback_url.as_str()) }
                }
            }

            @if let Some(msg) = query.msg.as_deref().filter(|s| !s.trim().is_empty()) {
                div class="banner banner-ok" role="status" { (msg) }
            }
            @if let Some(err) = query.err.as_deref().filter(|s| !s.trim().is_empty()) {
                div class="banner banner-err" role="alert" { (err) }
            }

            @if statuses.is_empty() {
                p class="empty" { "No credentials configured." }
            } @else {
                table {
                    thead {
                        tr {
                            th { "Credential" }
                            th { "Kind" }
                            th { "Status" }
                            th { "Expires (UTC)" }
                            th { "Refreshable" }
                            th { "Actions" }
                        }
                    }
                    tbody {
                        @for cred in &statuses {
                            (render_credential_row(&state.manager, cred))
                        }
                    }
                }
            }
        },
    );

    html_response(StatusCode::OK, markup)
}

fn render_credential_row(manager: &TokenManager, cred: &CredentialStatusView) -> Markup {
    let kind_label = match cred.kind {
        CredentialKind::Static => "Static",
        CredentialKind::OAuthStatic => "OAuth Static",
        CredentialKind::OAuthDcr => "OAuth DCR",
    };

    let (status_label, status_class) = if cred.kind == CredentialKind::Static {
        ("Static", "badge badge-static")
    } else {
        match cred.health {
            CredentialHealth::Active => ("OK", "badge badge-ok"),
            CredentialHealth::Expiring => ("Expiring", "badge badge-warn"),
            CredentialHealth::Expired => ("Expired", "badge badge-err"),
            CredentialHealth::NeedsAuth => ("Not authorized", "badge badge-muted"),
            CredentialHealth::Error => ("Error", "badge badge-err"),
        }
    };

    let expires_text = cred
        .expires_at
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| "—".to_owned());

    let refresh_text = if cred.kind == CredentialKind::Static {
        "—"
    } else if cred.has_refresh_token {
        "Yes"
    } else {
        "No"
    };

    let is_loopback = manager.is_loopback_redirect(&cred.id);
    let start_action = format!("/auth/start/{}", cred.id);
    let revoke_action = format!("/auth/revoke/{}", cred.id);
    let paste_action = format!("/auth/paste/{}", cred.id);

    html! {
        tr {
            td {
                code class="cred-id" { (cred.id.as_str()) }
                @if is_loopback {
                    div class="meta-note" { "localhost redirect" }
                }
            }
            td { (kind_label) }
            td {
                span class=(status_class) { (status_label) }
                @if let Some(err) = &cred.last_error {
                    div class="error-note" { (err) }
                }
            }
            td class="mono" { (expires_text) }
            td { (refresh_text) }
            td class="actions-cell" {
                @if cred.supports_oauth_flow {
                    div class="action-buttons" {
                        form method="post" action=(start_action) class="inline-form" {
                            button type="submit" class="btn-primary" {
                                @if cred.has_access_token { "Re-auth" } @else { "Login" }
                            }
                        }
                        @if cred.has_access_token || cred.last_error.is_some() {
                            form method="post" action=(revoke_action) class="inline-form" {
                                button type="submit" class="btn-danger" { "Revoke" }
                            }
                        }
                    }
                    @if cred.supports_manual_paste {
                        details class="paste-details" {
                            summary {
                                @if is_loopback {
                                    "Paste localhost redirect URL"
                                } @else {
                                    "Paste redirect URL"
                                }
                            }
                            form method="post" action=(paste_action) class="paste-form" {
                                input
                                    type="url"
                                    name="callback_url"
                                    placeholder="http://localhost:8080/callback?code=...&state=..."
                                    required;
                                button type="submit" class="btn-secondary" { "Submit" }
                            }
                        }
                    }
                } @else {
                    span class="muted" { "—" }
                }
            }
        }
    }
}

async fn start_auth(
    State(state): State<UiState>,
    headers: HeaderMap,
    Path(raw_cred): Path<String>,
) -> Response {
    if let Err(resp) = verify_same_origin_post(&headers, &state.ui_config) {
        return resp;
    }

    let Ok(cred_id) = CredentialId::new(raw_cred) else {
        return render_error_page(
            &state.ui_config,
            StatusCode::NOT_FOUND,
            "Unknown credential",
            "The requested credential identifier is invalid.",
        );
    };

    match state.manager.start_auth(&cred_id).await {
        Ok(auth_url) => redirect_see_other(auth_url.as_str()),
        Err(err) => {
            warn!(credential = %cred_id, error = %err, "failed to start OAuth authorization flow");
            broker_error_page(&state.ui_config, "Failed to start authorization", &err)
        }
    }
}

async fn auth_callback(
    State(state): State<UiState>,
    Query(query): Query<CallbackQuery>,
) -> Response {
    if let Some(provider_err) = query.error.as_deref().filter(|s| !s.is_empty()) {
        let detail = match query.error_description.as_deref().filter(|s| !s.is_empty()) {
            Some(desc) => format!("Provider returned error '{provider_err}': {desc}"),
            None => format!("Provider returned error '{provider_err}'."),
        };
        return render_error_page(
            &state.ui_config,
            StatusCode::BAD_REQUEST,
            "Authorization denied by provider",
            &detail,
        );
    }

    let Some(oauth_state) = query.state.as_deref().filter(|s| !s.is_empty()) else {
        return render_error_page(
            &state.ui_config,
            StatusCode::BAD_REQUEST,
            "Invalid OAuth callback",
            "Missing required 'state' query parameter.",
        );
    };

    let Some(code) = query.code.as_deref().filter(|s| !s.is_empty()) else {
        return render_error_page(
            &state.ui_config,
            StatusCode::BAD_REQUEST,
            "Invalid OAuth callback",
            "Missing required 'code' query parameter.",
        );
    };

    match state.manager.handle_callback(oauth_state, code).await {
        Ok(cred_id) => redirect_with_message(&format!("Authorized credential '{cred_id}'.")),
        Err(err) => {
            warn!(error = %err, "OAuth callback failed");
            broker_error_page(&state.ui_config, "Authorization callback failed", &err)
        }
    }
}

async fn paste_callback(
    State(state): State<UiState>,
    headers: HeaderMap,
    Path(raw_cred): Path<String>,
    Form(form): Form<PasteCallbackForm>,
) -> Response {
    if let Err(resp) = verify_same_origin_post(&headers, &state.ui_config) {
        return resp;
    }

    let Ok(cred_id) = CredentialId::new(raw_cred) else {
        return render_error_page(
            &state.ui_config,
            StatusCode::NOT_FOUND,
            "Unknown credential",
            "The requested credential identifier is invalid.",
        );
    };

    match state
        .manager
        .handle_callback_url(&cred_id, &form.callback_url)
        .await
    {
        Ok(authed_id) => redirect_with_message(&format!("Authorized credential '{authed_id}'.")),
        Err(err) => {
            warn!(credential = %cred_id, error = %err, "manual redirect URL callback failed");
            broker_error_page(&state.ui_config, "Failed to complete pasted callback", &err)
        }
    }
}

async fn revoke_credential(
    State(state): State<UiState>,
    headers: HeaderMap,
    Path(raw_cred): Path<String>,
) -> Response {
    if let Err(resp) = verify_same_origin_post(&headers, &state.ui_config) {
        return resp;
    }

    let Ok(cred_id) = CredentialId::new(raw_cred) else {
        return render_error_page(
            &state.ui_config,
            StatusCode::NOT_FOUND,
            "Unknown credential",
            "The requested credential identifier is invalid.",
        );
    };

    match state.manager.revoke(&cred_id).await {
        Ok(()) => redirect_with_message(&format!("Revoked credential '{cred_id}'.")),
        Err(err) => {
            warn!(credential = %cred_id, error = %err, "failed to revoke credential");
            broker_error_page(&state.ui_config, "Failed to revoke credential", &err)
        }
    }
}

/// Fetch Metadata CSRF guard for state-changing POST UI routes.
///
/// Modern browsers attach `Sec-Fetch-Site` on form submissions. Reject any
/// request carrying a `Sec-Fetch-Site` value other than `same-origin` or
/// `none` (e.g. `cross-site`, `same-site`), while still allowing non-browser
/// CLI clients that omit the header.
fn verify_same_origin_post(headers: &HeaderMap, ui_config: &UiConfig) -> Result<(), Response> {
    for raw in headers.get_all("sec-fetch-site") {
        let allowed = raw.to_str().ok().map(str::trim).is_some_and(|v| {
            v.eq_ignore_ascii_case("same-origin") || v.eq_ignore_ascii_case("none")
        });
        if !allowed {
            warn!("blocked cross-site POST to auth UI endpoint");
            return Err(render_error_page(
                ui_config,
                StatusCode::FORBIDDEN,
                "Cross-site request blocked",
                "Cross-site POST requests are not permitted.",
            ));
        }
    }
    Ok(())
}

fn broker_error_page(ui_config: &UiConfig, heading: &str, err: &BrokerError) -> Response {
    let status = match err {
        BrokerError::UnknownCredential(_) => StatusCode::NOT_FOUND,
        BrokerError::InvalidInput(_)
        | BrokerError::InvalidAuthState(_)
        | BrokerError::UnsupportedOperation { .. } => StatusCode::BAD_REQUEST,
        BrokerError::OAuth(_) => StatusCode::BAD_GATEWAY,
        BrokerError::NotAuthorized { .. } | BrokerError::RefreshUnavailable { .. } => {
            StatusCode::UNAUTHORIZED
        }
        BrokerError::Store(_) | BrokerError::Config(_) | BrokerError::Internal(_) => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    render_error_page(ui_config, status, heading, &err.to_string())
}

fn render_error_page(
    ui_config: &UiConfig,
    status: StatusCode,
    heading: &str,
    detail: &str,
) -> Response {
    let markup = page_shell(
        &format!("{heading} — {}", ui_config.title),
        html! {
            header class="page-header" {
                h1 { (ui_config.title) }
            }
            section class="error-box" role="alert" {
                h2 { (heading) }
                p { (detail) }
                p class="back-link" {
                    a href="/" { "Back to credential status" }
                }
            }
        },
    );
    html_response(status, markup)
}

fn page_shell(title: &str, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) }
                style { (STYLESHEET) }
            }
            body {
                main class="container" {
                    (body)
                }
            }
        }
    }
}

fn html_response(status: StatusCode, markup: Markup) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::REFERRER_POLICY, "no-referrer"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
            ),
        ],
        markup.into_string(),
    )
        .into_response()
}

fn redirect_see_other(location: &str) -> Response {
    let Ok(header_val) = HeaderValue::from_str(location) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            [(header::CACHE_CONTROL, "no-store")],
            "invalid redirect location",
        )
            .into_response();
    };
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, header_val),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
    )
        .into_response()
}

fn redirect_with_message(msg: &str) -> Response {
    let encoded: String = url::form_urlencoded::byte_serialize(msg.as_bytes()).collect();
    redirect_see_other(&format!("/?msg={encoded}"))
}

const STYLESHEET: &str = r#"
:root {
  color-scheme: light dark;
  --bg: #ffffff;
  --fg: #111827;
  --muted: #6b7280;
  --border: #d1d5db;
  --surface: #f9fafb;
  --ok-bg: #ecfdf5;
  --ok-fg: #065f46;
  --warn-bg: #fffbeb;
  --warn-fg: #92400e;
  --err-bg: #fef2f2;
  --err-fg: #991b1b;
  --muted-bg: #f3f4f6;
  --muted-fg: #374151;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f1115;
    --fg: #e5e7eb;
    --muted: #9ca3af;
    --border: #2d333b;
    --surface: #161b22;
    --ok-bg: #06281e;
    --ok-fg: #6ee7b7;
    --warn-bg: #2e2008;
    --warn-fg: #fcd34d;
    --err-bg: #2d0f12;
    --err-fg: #fca5a5;
    --muted-bg: #1f242c;
    --muted-fg: #d1d5db;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 1.5rem 1rem;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  font-size: 14px;
  line-height: 1.5;
  background: var(--bg);
  color: var(--fg);
}
.container { max-width: 1040px; margin: 0 auto; }
.page-header { margin-bottom: 1.25rem; border-bottom: 1px solid var(--border); padding-bottom: 0.75rem; }
.page-header h1 { margin: 0 0 0.25rem 0; font-size: 1.35rem; font-weight: 600; }
.subtitle { margin: 0; color: var(--muted); font-size: 0.875rem; }
code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.875em; }
.cred-id { font-weight: 600; }
.meta-note { color: var(--muted); font-size: 0.78rem; margin-top: 0.15rem; }
.error-note { color: var(--err-fg); font-size: 0.78rem; margin-top: 0.25rem; max-width: 24rem; word-break: break-word; }
.banner { padding: 0.6rem 0.85rem; margin-bottom: 1rem; border: 1px solid var(--border); border-radius: 4px; }
.banner-ok { background: var(--ok-bg); color: var(--ok-fg); border-color: var(--ok-fg); }
.banner-err { background: var(--err-bg); color: var(--err-fg); border-color: var(--err-fg); }
table { width: 100%; border-collapse: collapse; background: var(--bg); border: 1px solid var(--border); }
th, td { text-align: left; padding: 0.6rem 0.75rem; border-bottom: 1px solid var(--border); vertical-align: top; }
thead th { background: var(--surface); font-weight: 600; font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.03em; color: var(--muted); }
tbody tr:last-child td { border-bottom: none; }
.badge { display: inline-block; padding: 0.1rem 0.45rem; border-radius: 3px; font-size: 0.8rem; font-weight: 600; border: 1px solid transparent; }
.badge-ok { background: var(--ok-bg); color: var(--ok-fg); }
.badge-warn { background: var(--warn-bg); color: var(--warn-fg); }
.badge-err { background: var(--err-bg); color: var(--err-fg); }
.badge-muted, .badge-static { background: var(--muted-bg); color: var(--muted-fg); }
.action-buttons { display: flex; flex-wrap: wrap; gap: 0.4rem; align-items: center; }
.inline-form { display: inline; margin: 0; }
button {
  font: inherit;
  font-size: 0.85rem;
  padding: 0.3rem 0.65rem;
  border-radius: 4px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--fg);
  cursor: pointer;
}
button:hover { border-color: var(--fg); }
.btn-primary { font-weight: 600; }
.btn-danger { color: var(--err-fg); border-color: var(--err-fg); }
.paste-details { margin-top: 0.45rem; font-size: 0.82rem; }
.paste-details summary { cursor: pointer; color: var(--muted); }
.paste-form { display: flex; gap: 0.4rem; margin-top: 0.4rem; align-items: center; }
.paste-form input[type="url"] {
  flex: 1 1 14rem;
  min-width: 12rem;
  padding: 0.3rem 0.45rem;
  font: inherit;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.8rem;
  border: 1px solid var(--border);
  border-radius: 4px;
  background: var(--bg);
  color: var(--fg);
}
.error-box { border: 1px solid var(--err-fg); background: var(--err-bg); color: var(--err-fg); padding: 1rem; border-radius: 4px; }
.error-box h2 { margin: 0 0 0.5rem 0; font-size: 1.05rem; }
.error-box p { margin: 0.35rem 0; }
.back-link a { color: inherit; font-weight: 600; }
.muted, .empty { color: var(--muted); }
"#;
