pub mod auth_ui;
pub mod token;

use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::info;

use crate::config::Config;
use crate::error::BrokerError;
use crate::manager::TokenManager;

pub use auth_ui::ui_router;
pub use token::token_router;

/// Runs both the localhost token listener (`server.token_listen`) and the auth UI
/// listener (`server.ui_listen`) concurrently with strict route separation and
/// graceful shutdown on `SIGINT` / `SIGTERM`.
pub async fn serve(config: Arc<Config>, manager: Arc<TokenManager>) -> Result<(), BrokerError> {
    let token_listener = TcpListener::bind(config.server.token_listen)
        .await
        .map_err(|e| {
            BrokerError::Internal(format!(
                "failed to bind token listener on {}: {e}",
                config.server.token_listen
            ))
        })?;
    let ui_listener = TcpListener::bind(config.server.ui_listen)
        .await
        .map_err(|e| {
            BrokerError::Internal(format!(
                "failed to bind UI listener on {}: {e}",
                config.server.ui_listen
            ))
        })?;

    let token_addr = token_listener
        .local_addr()
        .unwrap_or(config.server.token_listen);
    let ui_addr = ui_listener.local_addr().unwrap_or(config.server.ui_listen);

    info!(%token_addr, "token forward_auth listener started");
    info!(%ui_addr, "auth UI listener started");

    let token_app = token_router(Arc::clone(&manager));
    let ui_app = ui_router(Arc::clone(&manager), config.ui.clone());

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_task = tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    let mut token_shutdown_rx = shutdown_rx.clone();
    let mut ui_shutdown_rx = shutdown_rx;

    let token_server = axum::serve(token_listener, token_app).with_graceful_shutdown(async move {
        let _ = token_shutdown_rx.wait_for(|&v| v).await;
    });

    let ui_server = axum::serve(ui_listener, ui_app).with_graceful_shutdown(async move {
        let _ = ui_shutdown_rx.wait_for(|&v| v).await;
    });

    let res = tokio::try_join!(token_server, ui_server);
    signal_task.abort();

    res.map(|_| ())
        .map_err(|e| BrokerError::Internal(format!("HTTP server error: {e}")))
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %err, "failed to install Ctrl+C handler");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => info!("received SIGINT; shutting down HTTP listeners"),
        _ = terminate => info!("received SIGTERM; shutting down HTTP listeners"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;

    use axum::body::Body;
    use axum::http::{header, Method, Request, StatusCode};
    use chrono::Duration;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;
    use url::Url;

    use crate::config::{CredentialConfig, OAuthStaticConfig, StaticCredentialConfig};
    use crate::error::OAuthError;
    use crate::manager::tests::{base_config, sample_auth_meta, MockOAuthClient, TestStore};
    use crate::traits::{CredentialStore as _, FakeClock};
    use crate::types::{CredentialId, SecretString, StoredCredential, TokenSet};

    async fn read_body_string(resp: axum::response::Response) -> String {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    fn test_oauth_static(redirect_uri: &str) -> CredentialConfig {
        CredentialConfig::OAuthStatic(OAuthStaticConfig {
            auth_server: None,
            resource: None,
            authorization_endpoint: Some(Url::parse("https://auth.example.com/authorize").unwrap()),
            token_endpoint: Some(Url::parse("https://auth.example.com/token").unwrap()),
            client_id: "ui-test-client".to_owned(),
            client_secret: Some(SecretString::new("SUPER-SECRET-CLIENT-KEY")),
            scopes: vec!["read".to_owned()],
            redirect_uri: Url::parse(redirect_uri).unwrap(),
            pkce: true,
            extra_auth_params: BTreeMap::new(),
        })
    }

    fn build_fixture() -> (
        Arc<Config>,
        Arc<TestStore>,
        Arc<MockOAuthClient>,
        FakeClock,
        Arc<TokenManager>,
    ) {
        let mut creds = BTreeMap::new();
        creds.insert(
            CredentialId::new("static-api").unwrap(),
            CredentialConfig::Static(StaticCredentialConfig {
                token: SecretString::new("SUPER-SECRET-STATIC-TOKEN"),
                scheme: "Bearer".to_owned(),
            }),
        );
        creds.insert(
            CredentialId::new("google").unwrap(),
            test_oauth_static("https://broker.example.com/auth/callback"),
        );
        creds.insert(
            CredentialId::new("desktop-app").unwrap(),
            test_oauth_static("http://localhost:9999/cb"),
        );

        let config = Arc::new(base_config(creds));
        let store = Arc::new(TestStore::new());
        let oauth = Arc::new(MockOAuthClient::new());
        let clock = FakeClock::from_timestamp_secs(1_700_000_000);
        let manager = Arc::new(TokenManager::new(
            Arc::clone(&config),
            store.clone(),
            oauth.clone(),
            Arc::new(clock.clone()),
        ));

        (config, store, oauth, clock, manager)
    }

    #[tokio::test]
    async fn token_router_serves_tokens_omits_www_authenticate_and_blocks_ui_routes() {
        let (_config, store, oauth, clock, manager) = build_fixture();
        let app = token_router(Arc::clone(&manager));

        // 1. Health endpoint works.
        let health = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/_healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        // 2. Static credential returns Authorization + Cache-Control: no-store and empty body.
        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/token/static-api")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        assert_eq!(
            ok_resp.headers().get(header::AUTHORIZATION).unwrap(),
            "Bearer SUPER-SECRET-STATIC-TOKEN"
        );
        assert_eq!(
            ok_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert!(read_body_string(ok_resp).await.is_empty());

        // 3. Unknown credential -> 404, no WWW-Authenticate.
        let not_found = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/token/does-not-exist")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
        assert!(not_found.headers().get(header::WWW_AUTHENTICATE).is_none());

        // 4. Unauthenticated OAuth credential -> 401, NO WWW-Authenticate header!
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/token/google")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert!(
            unauth.headers().get(header::WWW_AUTHENTICATE).is_none(),
            "token endpoint must NEVER emit WWW-Authenticate"
        );

        // 5. Expired credential with upstream transport failure -> 503, NO WWW-Authenticate!
        let google_id = CredentialId::new("google").unwrap();
        store
            .seed(
                &google_id,
                StoredCredential {
                    token: Some(TokenSet {
                        access_token: SecretString::new("expired-tok"),
                        refresh_token: Some(SecretString::new("ref-tok")),
                        token_type: "Bearer".to_owned(),
                        expires_at: Some(clock.now() - Duration::seconds(10)),
                        scopes: vec![],
                    }),
                    registered_client: None,
                    auth_server_metadata: Some(sample_auth_meta()),
                },
            )
            .await;
        oauth.push_refresh(Err(OAuthError::Transport {
            context: "refresh".to_owned(),
            message: "connection reset".to_owned(),
        }));
        let unavailable = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/token/google")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(unavailable
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .is_none());

        // 6. Auth UI routes MUST be 404 on token_router!
        for (method, path) in [
            (Method::GET, "/"),
            (Method::POST, "/auth/start/google"),
            (Method::GET, "/auth/callback?code=a&state=b"),
            (Method::POST, "/auth/revoke/google"),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "token_router must not expose {path}"
            );
        }
    }

    #[tokio::test]
    async fn ui_router_hides_token_route_leaks_zero_secrets_and_completes_oauth_flow() {
        let (config, store, oauth, clock, manager) = build_fixture();
        let ui_app = ui_router(Arc::clone(&manager), config.ui.clone());
        let tok_app = token_router(Arc::clone(&manager));

        // 1. `/token/*` MUST be 404 on ui_router!
        let token_on_ui = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/token/static-api")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(token_on_ui.status(), StatusCode::NOT_FOUND);

        // 2. `/_healthz` works on ui_router.
        let health = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/_healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        // 3. `POST /auth/start/google` -> 303 See Other to authorization endpoint.
        let start_resp = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/start/google")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start_resp.status(), StatusCode::SEE_OTHER);
        let location = start_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let auth_url = Url::parse(location).unwrap();
        assert_eq!(
            auth_url.origin().ascii_serialization(),
            "https://auth.example.com"
        );
        let state = auth_url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned())
            .expect("state in redirect Location");

        // 4. `GET /auth/callback?code=...&state=...` -> exchanges code and redirects 303 to `/?msg=...`.
        oauth.push_exchange(Ok(TokenSet {
            access_token: SecretString::new("SUPER-SECRET-ACCESS-TOKEN"),
            refresh_token: Some(SecretString::new("SUPER-SECRET-REFRESH-TOKEN")),
            token_type: "Bearer".to_owned(),
            expires_at: Some(clock.now() + Duration::seconds(3600)),
            scopes: vec!["read".to_owned()],
        }));

        let cb_resp = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/auth/callback?code=oauth-code-123&state={state}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cb_resp.status(), StatusCode::SEE_OTHER);
        let cb_loc = cb_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            cb_loc.starts_with("/?msg="),
            "expected flash redirect, got {cb_loc}"
        );

        // 5. `GET /` renders semantic zero-JS HTML status table with ZERO leaked secrets!
        let index_resp = ui_app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(index_resp.status(), StatusCode::OK);
        let html_body = read_body_string(index_resp).await;
        assert!(html_body.contains("static-api"));
        assert!(html_body.contains("google"));
        assert!(html_body.contains("desktop-app"));
        assert!(html_body.contains("OK"));
        assert!(html_body.contains("Not authorized"));
        assert!(html_body.contains("/auth/paste/desktop-app"));
        assert!(
            !html_body.contains("<script"),
            "UI must be strictly zero-JS"
        );
        for secret in [
            "SUPER-SECRET-STATIC-TOKEN",
            "SUPER-SECRET-CLIENT-KEY",
            "SUPER-SECRET-ACCESS-TOKEN",
            "SUPER-SECRET-REFRESH-TOKEN",
        ] {
            assert!(
                !html_body.contains(secret),
                "HTML UI must never leak secret '{secret}'"
            );
        }

        // 6. Token router now serves the newly authorized token!
        let tok_resp = tok_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/token/google")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_resp.status(), StatusCode::OK);
        assert_eq!(
            tok_resp.headers().get(header::AUTHORIZATION).unwrap(),
            "Bearer SUPER-SECRET-ACCESS-TOKEN"
        );

        // 7. Manual redirect URL paste flow for desktop-app works end-to-end.
        let desktop_start = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/start/desktop-app")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(desktop_start.status(), StatusCode::SEE_OTHER);
        let desktop_auth_url = Url::parse(
            desktop_start
                .headers()
                .get(header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
        )
        .unwrap();
        let desktop_state = desktop_auth_url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned())
            .unwrap();

        oauth.push_exchange(Ok(TokenSet {
            access_token: SecretString::new("DESKTOP-ACCESS-TOKEN"),
            refresh_token: Some(SecretString::new("DESKTOP-REFRESH-TOKEN")),
            token_type: "Bearer".to_owned(),
            expires_at: Some(clock.now() + Duration::seconds(3600)),
            scopes: vec!["read".to_owned()],
        }));

        let pasted = format!("http://localhost:9999/cb?code=desktop-code&state={desktop_state}");
        let form_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("callback_url", &pasted)
            .finish();
        let paste_resp = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/paste/desktop-app")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(paste_resp.status(), StatusCode::SEE_OTHER);
        let desktop_id = CredentialId::new("desktop-app").unwrap();
        assert!(store
            .load(&desktop_id)
            .await
            .unwrap()
            .unwrap()
            .token
            .is_some());

        // 8. `POST /auth/revoke/google` clears token and redirects 303.
        let revoke_resp = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/revoke/google")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoke_resp.status(), StatusCode::SEE_OTHER);

        let after_revoke_tok = tok_app
            .oneshot(
                Request::builder()
                    .uri("/token/google")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after_revoke_tok.status(), StatusCode::UNAUTHORIZED);

        // 9. Provider error on callback renders escaped HTML error page (no XSS!).
        let err_cb = ui_app
            .oneshot(
                Request::builder()
                    .uri("/auth/callback?error=access_denied&error_description=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(err_cb.status(), StatusCode::BAD_REQUEST);
        let err_html = read_body_string(err_cb).await;
        assert!(err_html.contains("access_denied"));
        assert!(!err_html.contains("<script>alert(1)</script>"));
        assert!(err_html.contains("&lt;script&gt;"));
    }

    #[tokio::test]
    async fn ui_router_blocks_cross_site_posts_and_allows_same_origin() {
        let (config, store, _oauth, clock, manager) = build_fixture();
        let ui_app = ui_router(Arc::clone(&manager), config.ui.clone());

        let google_id = CredentialId::new("google").unwrap();
        store
            .seed(
                &google_id,
                StoredCredential {
                    token: Some(TokenSet {
                        access_token: SecretString::new("keep-me-safe"),
                        refresh_token: None,
                        token_type: "Bearer".to_owned(),
                        expires_at: Some(clock.now() + Duration::seconds(3600)),
                        scopes: vec![],
                    }),
                    registered_client: None,
                    auth_server_metadata: Some(sample_auth_meta()),
                },
            )
            .await;

        // Cross-site POSTs to start, paste, and revoke MUST be rejected with 403 Forbidden.
        let cross_start = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/start/google")
                    .header("Sec-Fetch-Site", "cross-site")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_start.status(), StatusCode::FORBIDDEN);

        let cross_paste = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/paste/google")
                    .header("Sec-Fetch-Site", "cross-site")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "callback_url=http%3A%2F%2Flocalhost%2Fcb%3Fcode%3Da%26state%3Db",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_paste.status(), StatusCode::FORBIDDEN);

        let cross_revoke = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/revoke/google")
                    .header("Sec-Fetch-Site", "cross-site")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_revoke.status(), StatusCode::FORBIDDEN);

        // Stored credential must remain intact after the blocked cross-site revoke!
        assert!(store
            .load(&google_id)
            .await
            .unwrap()
            .unwrap()
            .token
            .is_some());

        // Same-origin POST succeeds as expected.
        let same_origin_start = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/start/google")
                    .header("Sec-Fetch-Site", "same-origin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(same_origin_start.status(), StatusCode::SEE_OTHER);

        let same_origin_revoke = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/revoke/google")
                    .header("Sec-Fetch-Site", "same-origin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(same_origin_revoke.status(), StatusCode::SEE_OTHER);
        assert!(store.load(&google_id).await.unwrap().is_none());

        // Verify hardened CSP on HTML response.
        let index_resp = ui_app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let csp = index_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("base-uri 'none'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(!csp.contains("form-action"));
    }
}
