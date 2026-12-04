use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, HeaderValue, Method, Request, StatusCode};
use chrono::Duration;
use http_body_util::BodyExt as _;
use tokio::net::TcpListener;
use tower::ServiceExt as _;
use url::Url;

use oauth_broker::boundary::{self, auth, token};
use oauth_broker::dispenser::TokenDispenser;
use oauth_broker::handshake::AuthController;
use oauth_broker::kernel::{
    AuthServerMetadata, BrokerError, CredentialId, CredentialLocks, CredentialSpec, DiscoveryMode,
    FakeClock, LastErrors, OAuthClientMode, OAuthError, OAuthSpec, ProtectedResourceMetadata,
    RegisteredClient, SecretString, ServerSettings, StaticSpec, StoreError, StoredRecord, TokenSet,
    UiSettings,
};
use oauth_broker::protocol::{
    ClientRegistrationRequest, OAuthClient, TokenExchangeRequest, TokenRefreshRequest,
};
use oauth_broker::vault::{CredentialStore, MemoryStore};

const EXPECTED_CSP: &str =
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'";

#[derive(Default)]
struct MockOAuthClient {
    exchange_responses: Mutex<VecDeque<Result<TokenSet, OAuthError>>>,
    refresh_responses: Mutex<VecDeque<Result<TokenSet, OAuthError>>>,
}

impl MockOAuthClient {
    fn new() -> Self {
        Self::default()
    }

    fn push_exchange(&self, resp: Result<TokenSet, OAuthError>) {
        self.exchange_responses.lock().unwrap().push_back(resp);
    }

    fn push_refresh(&self, resp: Result<TokenSet, OAuthError>) {
        self.refresh_responses.lock().unwrap().push_back(resp);
    }
}

#[async_trait]
impl OAuthClient for MockOAuthClient {
    async fn discover_protected_resource(
        &self,
        _resource_url: &Url,
    ) -> Result<ProtectedResourceMetadata, OAuthError> {
        Err(OAuthError::Discovery(
            "unexpected discover_protected_resource call in boundary test".to_owned(),
        ))
    }

    async fn discover_auth_server(
        &self,
        _server_url: &Url,
    ) -> Result<AuthServerMetadata, OAuthError> {
        Err(OAuthError::Discovery(
            "unexpected discover_auth_server call in boundary test".to_owned(),
        ))
    }

    async fn register_client(
        &self,
        _req: &ClientRegistrationRequest,
    ) -> Result<RegisteredClient, OAuthError> {
        Err(OAuthError::Registration(
            "unexpected register_client call in boundary test".to_owned(),
        ))
    }

    async fn exchange_code(&self, _req: &TokenExchangeRequest) -> Result<TokenSet, OAuthError> {
        self.exchange_responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("queued mock exchange_code response")
    }

    async fn refresh_token(&self, _req: &TokenRefreshRequest) -> Result<TokenSet, OAuthError> {
        self.refresh_responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("queued mock refresh_token response")
    }
}

struct FailingStore;

#[async_trait]
impl CredentialStore for FailingStore {
    async fn load(&self, _id: &CredentialId) -> Result<Option<StoredRecord>, StoreError> {
        Err(StoreError::Backend(
            "INTERNAL-SECRET-PATH-DO-NOT-LEAK".to_owned(),
        ))
    }

    async fn save(&self, _id: &CredentialId, _record: &StoredRecord) -> Result<(), StoreError> {
        Err(StoreError::Backend("disk full".to_owned()))
    }

    async fn delete(&self, _id: &CredentialId) -> Result<(), StoreError> {
        Err(StoreError::Backend("disk full".to_owned()))
    }

    async fn list(&self) -> Result<Vec<CredentialId>, StoreError> {
        Err(StoreError::Backend("disk full".to_owned()))
    }
}

struct Fixture {
    ui: UiSettings,
    store: Arc<MemoryStore>,
    oauth: Arc<MockOAuthClient>,
    clock: FakeClock,
    dispenser: Arc<TokenDispenser>,
    controller: Arc<AuthController>,
}

fn sample_auth_meta() -> AuthServerMetadata {
    AuthServerMetadata {
        issuer: Some(Url::parse("https://auth.example.com").unwrap()),
        authorization_endpoint: Url::parse("https://auth.example.com/authorize").unwrap(),
        token_endpoint: Url::parse("https://auth.example.com/token").unwrap(),
        registration_endpoint: None,
        revocation_endpoint: None,
        scopes_supported: vec!["read".to_owned()],
        code_challenge_methods_supported: vec!["S256".to_owned()],
        token_endpoint_auth_methods_supported: vec!["client_secret_basic".to_owned()],
    }
}

fn test_oauth_static(redirect_uri: &str) -> CredentialSpec {
    CredentialSpec::oauth(OAuthSpec {
        client: OAuthClientMode::StaticClient {
            client_id: "ui-test-client".to_owned(),
            client_secret: Some(SecretString::new("SUPER-SECRET-CLIENT-KEY")),
        },
        discovery: DiscoveryMode::Explicit {
            authorization_endpoint: Url::parse("https://auth.example.com/authorize").unwrap(),
            token_endpoint: Url::parse("https://auth.example.com/token").unwrap(),
            resource: None,
        },
        scopes: vec!["read".to_owned()],
        redirect_uri: Url::parse(redirect_uri).unwrap(),
        pkce: true,
        extra_auth_params: BTreeMap::new(),
    })
}

fn test_credentials() -> Arc<BTreeMap<CredentialId, CredentialSpec>> {
    let mut creds = BTreeMap::new();
    creds.insert(
        CredentialId::new("static-api").unwrap(),
        CredentialSpec::Static(
            StaticSpec::new("Bearer", SecretString::new("SUPER-SECRET-STATIC-TOKEN")).unwrap(),
        ),
    );
    creds.insert(
        CredentialId::new("google").unwrap(),
        test_oauth_static("https://broker.example.com/auth/callback"),
    );
    creds.insert(
        CredentialId::new("desktop-app").unwrap(),
        test_oauth_static("http://localhost:9999/cb"),
    );
    Arc::new(creds)
}

fn build_fixture() -> Fixture {
    let creds = test_credentials();
    let store = Arc::new(MemoryStore::new());
    let oauth = Arc::new(MockOAuthClient::new());
    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let locks = CredentialLocks::for_ids(creds.keys().cloned());
    let last_errors = LastErrors::new();
    let refresh_margin = Duration::seconds(300);
    let pending_auth_ttl = Duration::seconds(600);

    let dispenser = Arc::new(TokenDispenser::new(
        Arc::clone(&creds),
        refresh_margin,
        store.clone(),
        oauth.clone(),
        Arc::new(clock.clone()),
        locks.clone(),
        last_errors.clone(),
    ));
    let controller = Arc::new(AuthController::new(
        creds,
        refresh_margin,
        pending_auth_ttl,
        store.clone(),
        oauth.clone(),
        Arc::new(clock.clone()),
        locks,
        last_errors,
    ));
    let ui = UiSettings {
        public_base_url: Url::parse("https://broker.example.com").unwrap(),
        title: "OAuth Broker".to_owned(),
    };

    Fixture {
        ui,
        store,
        oauth,
        clock,
        dispenser,
        controller,
    }
}

async fn read_body_string(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn assert_html_security_headers(resp: &axum::response::Response) {
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/html; charset=utf-8"
    );
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(
        resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(resp.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(
        resp.headers().get(header::REFERRER_POLICY).unwrap(),
        "no-referrer"
    );
    let csp = resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(csp, EXPECTED_CSP);
    assert!(
        !csp.contains("form-action"),
        "CSP must leave form-action unset for external IdP redirects"
    );
}

#[tokio::test]
async fn token_router_serves_tokens_omits_www_authenticate_and_blocks_ui_routes() {
    let fx = build_fixture();
    let app = token::router(Arc::clone(&fx.dispenser));

    // 1. Both health endpoints work.
    for path in ["/_healthz", "/healthz"] {
        let health = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert_eq!(
            health.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(read_body_string(health).await, "ok\n");
    }

    // 2. Static credential returns Authorization (marked sensitive) + Cache-Control: no-store.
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
    let auth_hv = ok_resp.headers().get(header::AUTHORIZATION).unwrap();
    assert_eq!(auth_hv, "Bearer SUPER-SECRET-STATIC-TOKEN");
    assert!(auth_hv.is_sensitive());
    assert_eq!(
        ok_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert!(ok_resp.headers().get(header::WWW_AUTHENTICATE).is_none());
    assert!(read_body_string(ok_resp).await.is_empty());

    // 3. Unknown and syntactically invalid credential IDs -> 404, strictly no WWW-Authenticate.
    for path in ["/token/does-not-exist", "/token/INVALID_ID!"] {
        let not_found = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            not_found.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert!(not_found.headers().get(header::WWW_AUTHENTICATE).is_none());
    }

    // 4. Unauthenticated OAuth credential -> 401, strictly NO WWW-Authenticate header!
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
    assert_eq!(
        unauth.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert!(
        unauth.headers().get(header::WWW_AUTHENTICATE).is_none(),
        "token endpoint must NEVER emit WWW-Authenticate"
    );

    // 5. Expired credential with upstream transport failure -> 503, NO WWW-Authenticate, secret-free body.
    let google_id = CredentialId::new("google").unwrap();
    fx.store
        .save(
            &google_id,
            &StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("expired-secret-tok"),
                    refresh_token: Some(SecretString::new("refresh-secret-tok")),
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(fx.clock.now() - Duration::seconds(10)),
                    scopes: vec![],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await
        .unwrap();
    fx.oauth.push_refresh(Err(OAuthError::Transport {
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
    assert_eq!(
        unavailable.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert!(unavailable
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .is_none());
    let unavailable_body = read_body_string(unavailable).await;
    assert!(!unavailable_body.contains("expired-secret-tok"));
    assert!(!unavailable_body.contains("refresh-secret-tok"));

    // 5b. Expired credential with upstream invalid_grant -> 401, strictly NO WWW-Authenticate.
    fx.oauth
        .push_refresh(Err(OAuthError::InvalidGrant("revoked".to_owned())));
    let invalid_grant = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/token/google")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_grant.status(), StatusCode::UNAUTHORIZED);
    assert!(invalid_grant
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .is_none());

    // 5c. Stored token containing illegal HTTP header bytes -> 500, no WWW-Authenticate, no leak.
    fx.store
        .save(
            &google_id,
            &StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("BAD\r\nSECRET-TOKEN"),
                    refresh_token: None,
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(fx.clock.now() + Duration::seconds(3600)),
                    scopes: vec![],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await
        .unwrap();
    let bad_hdr = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/token/google")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_hdr.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(bad_hdr.headers().get(header::WWW_AUTHENTICATE).is_none());
    let bad_hdr_body = read_body_string(bad_hdr).await;
    assert!(!bad_hdr_body.contains("SECRET-TOKEN"));

    // 6. Store failure -> 503, NO WWW-Authenticate, internal error details NOT leaked in body.
    let creds = test_credentials();
    let failing_dispenser = Arc::new(TokenDispenser::new(
        Arc::clone(&creds),
        Duration::seconds(300),
        Arc::new(FailingStore),
        Arc::new(MockOAuthClient::new()),
        Arc::new(fx.clock.clone()),
        CredentialLocks::for_ids(creds.keys().cloned()),
        LastErrors::new(),
    ));
    let failing_app = token::router(failing_dispenser);
    let store_err = failing_app
        .oneshot(
            Request::builder()
                .uri("/token/google")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(store_err.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(store_err.headers().get(header::WWW_AUTHENTICATE).is_none());
    let store_err_body = read_body_string(store_err).await;
    assert!(!store_err_body.contains("INTERNAL-SECRET-PATH-DO-NOT-LEAK"));

    // 7. Auth UI routes MUST return 404 on token::router (S2 authority separation).
    for (method, path) in [
        (Method::GET, "/"),
        (Method::POST, "/auth/start/google"),
        (Method::GET, "/auth/callback?code=a&state=b"),
        (Method::POST, "/auth/paste/google"),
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
            "token::router must not expose {path}"
        );
    }
}

#[tokio::test]
async fn auth_router_hides_token_route_leaks_zero_secrets_and_completes_oauth_flow() {
    let fx = build_fixture();
    let ui_app = auth::router(Arc::clone(&fx.controller), fx.ui.clone());
    let tok_app = token::router(Arc::clone(&fx.dispenser));

    // 1. `/token/*` MUST return 404 on auth::router (S2 authority separation).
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

    // 2. Both health endpoints work on auth::router.
    for path in ["/_healthz", "/healthz"] {
        let health = ui_app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert_eq!(
            health.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
    }

    // 3. `POST /auth/start/google` -> 303 See Other to upstream authorization endpoint.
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
    assert_eq!(
        start_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(
        start_resp.headers().get(header::REFERRER_POLICY).unwrap(),
        "no-referrer"
    );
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
    fx.oauth.push_exchange(Ok(TokenSet {
        access_token: SecretString::new("SUPER-SECRET-ACCESS-TOKEN"),
        refresh_token: Some(SecretString::new("SUPER-SECRET-REFRESH-TOKEN")),
        token_type: "Bearer".to_owned(),
        expires_at: Some(fx.clock.now() + Duration::seconds(3600)),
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

    // 5. `GET /` renders semantic zero-JS HTML status table with strict CSP and ZERO leaked secrets.
    let index_resp = ui_app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(index_resp.status(), StatusCode::OK);
    assert_html_security_headers(&index_resp);
    let html_body = read_body_string(index_resp).await;
    assert!(html_body.contains("static-api"));
    assert!(html_body.contains("google"));
    assert!(html_body.contains("desktop-app"));
    assert!(html_body.contains("OK"));
    assert!(html_body.contains("Not authorized"));
    assert!(html_body.contains("localhost redirect"));
    assert!(html_body.contains("Paste localhost redirect URL"));
    assert!(html_body.contains("/auth/paste/desktop-app"));
    assert!(
        html_body.contains(r#"input[type="url"]"#),
        "inline CSS selector quotes must remain unescaped inside <style>"
    );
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

    // 6. Token router serves the newly authorized token.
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

    // 7. Manual loopback redirect URL paste flow works end-to-end.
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

    fx.oauth.push_exchange(Ok(TokenSet {
        access_token: SecretString::new("DESKTOP-ACCESS-TOKEN"),
        refresh_token: Some(SecretString::new("DESKTOP-REFRESH-TOKEN")),
        token_type: "Bearer".to_owned(),
        expires_at: Some(fx.clock.now() + Duration::seconds(3600)),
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

    let desktop_tok = tok_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/token/desktop-app")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(desktop_tok.status(), StatusCode::OK);
    assert_eq!(
        desktop_tok.headers().get(header::AUTHORIZATION).unwrap(),
        "Bearer DESKTOP-ACCESS-TOKEN"
    );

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

    let after_revoke = tok_app
        .oneshot(
            Request::builder()
                .uri("/token/google")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_revoke.status(), StatusCode::UNAUTHORIZED);

    // 9. Provider error & flash messages render XSS-escaped HTML with strict CSP.
    let err_cb = ui_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/callback?error=access_denied&error_description=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(err_cb.status(), StatusCode::BAD_REQUEST);
    assert_html_security_headers(&err_cb);
    let err_html = read_body_string(err_cb).await;
    assert!(err_html.contains("access_denied"));
    assert!(!err_html.contains("<script>alert(1)</script>"));
    assert!(err_html.contains("&lt;script&gt;"));

    let missing_state = ui_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/callback?code=abc")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_state.status(), StatusCode::BAD_REQUEST);
    assert_html_security_headers(&missing_state);

    let xss_index = ui_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/?msg=%3Cscript%3Ealert(2)%3C%2Fscript%3E&err=%3Cimg%20onerror%3D1%3E")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(xss_index.status(), StatusCode::OK);
    let xss_body = read_body_string(xss_index).await;
    assert!(!xss_body.contains("<script>"));
    assert!(xss_body.contains("&lt;script&gt;"));
    assert!(xss_body.contains("&lt;img"));

    // 10. Unsupported operation on static credential -> 400; unknown/invalid IDs -> 404.
    let static_start = ui_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/start/static-api")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(static_start.status(), StatusCode::BAD_REQUEST);
    assert_html_security_headers(&static_start);

    for path in ["/auth/start/unknown-cred", "/auth/revoke/INVALID!"] {
        let not_found = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
        assert_html_security_headers(&not_found);
    }

    // 11. Empty credential table renders cleanly with strict CSP and zero scripts.
    let empty_creds = Arc::new(BTreeMap::new());
    let empty_controller = Arc::new(AuthController::new(
        empty_creds,
        Duration::seconds(300),
        Duration::seconds(600),
        Arc::new(MemoryStore::new()),
        Arc::new(MockOAuthClient::new()),
        Arc::new(fx.clock.clone()),
        CredentialLocks::for_ids(std::iter::empty()),
        LastErrors::new(),
    ));
    let empty_app = auth::router(empty_controller, fx.ui.clone());
    let empty_resp = empty_app
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(empty_resp.status(), StatusCode::OK);
    assert_html_security_headers(&empty_resp);
    let empty_body = read_body_string(empty_resp).await;
    assert!(empty_body.contains("No credentials configured."));
    assert!(!empty_body.contains("<script"));
}

#[tokio::test]
async fn csrf_same_origin_post_guards_all_post_routes() {
    let fx = build_fixture();
    let ui_app = auth::router(Arc::clone(&fx.controller), fx.ui.clone());

    let google_id = CredentialId::new("google").unwrap();
    fx.store
        .save(
            &google_id,
            &StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("keep-me-safe"),
                    refresh_token: None,
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(fx.clock.now() + Duration::seconds(3600)),
                    scopes: vec![],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await
        .unwrap();

    // Disallowed Sec-Fetch-Site values MUST be rejected with 403 Forbidden on ALL 3 POST routes.
    for bad_value in ["cross-site", "same-site", "", "same-origin, cross-site"] {
        let cross_start = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/start/google")
                    .header("Sec-Fetch-Site", bad_value)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            cross_start.status(),
            StatusCode::FORBIDDEN,
            "start must reject Sec-Fetch-Site={bad_value:?}"
        );
        assert_html_security_headers(&cross_start);

        let cross_paste = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/paste/google")
                    .header("Sec-Fetch-Site", bad_value)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "callback_url=http%3A%2F%2Flocalhost%2Fcb%3Fcode%3Da%26state%3Db",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            cross_paste.status(),
            StatusCode::FORBIDDEN,
            "paste must reject Sec-Fetch-Site={bad_value:?}"
        );

        let cross_revoke = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/revoke/google")
                    .header("Sec-Fetch-Site", bad_value)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            cross_revoke.status(),
            StatusCode::FORBIDDEN,
            "revoke must reject Sec-Fetch-Site={bad_value:?}"
        );
    }

    // Duplicate Sec-Fetch-Site headers mixing valid + cross-site MUST be rejected (fail-closed).
    let dup_hdr = ui_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/revoke/google")
                .header("Sec-Fetch-Site", "same-origin")
                .header("Sec-Fetch-Site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_hdr.status(), StatusCode::FORBIDDEN);

    // Non-UTF8 Sec-Fetch-Site header MUST also fail closed with 403 Forbidden.
    let non_utf8 = ui_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/revoke/google")
                .header("Sec-Fetch-Site", HeaderValue::from_bytes(b"\xff").unwrap())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(non_utf8.status(), StatusCode::FORBIDDEN);

    // Stored credential must remain intact after all blocked cross-site POSTs.
    assert!(fx
        .store
        .load(&google_id)
        .await
        .unwrap()
        .unwrap()
        .token
        .is_some());

    // Allowed Sec-Fetch-Site values (case-insensitive trimmed same-origin, none, or omitted) succeed.
    for allowed in [
        Some("same-origin"),
        Some("  SAME-ORIGIN "),
        Some("none"),
        Some("None"),
        None,
    ] {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/auth/start/google");
        if let Some(val) = allowed {
            req = req.header("Sec-Fetch-Site", val);
        }
        let resp = ui_app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::SEE_OTHER,
            "expected allowed Sec-Fetch-Site={allowed:?}"
        );
    }

    let same_origin_revoke = ui_app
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
    assert!(fx.store.load(&google_id).await.unwrap().is_none());
}

#[tokio::test]
async fn serve_reports_listener_bind_failure_cleanly() {
    let fx = build_fixture();
    let occupied = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let occupied_addr = occupied.local_addr().unwrap();

    let server = ServerSettings {
        token_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        ui_listen: occupied_addr,
        ..ServerSettings::default()
    };

    let err = boundary::serve(server, fx.ui, fx.dispenser, fx.controller)
        .await
        .unwrap_err();
    assert!(
        matches!(err, BrokerError::Serve(ref msg) if msg.contains("UI listener")),
        "expected BrokerError::Serve for UI listener bind conflict, got {err:?}"
    );
}
