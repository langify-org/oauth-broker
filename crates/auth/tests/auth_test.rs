use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, HeaderValue, Method, Request, StatusCode};
use http_body_util::BodyExt as _;
use oauth_broker_auth::{router, serve, AuthController};
use oauth_broker_kernel::oauth::{
    ClientRegistrationRequest, OAuthClient, TokenExchangeRequest, TokenRefreshRequest,
};
use oauth_broker_kernel::{
    add_duration, AuthServerMetadata, CredentialHealth, CredentialId, CredentialKind,
    CredentialLocks, CredentialSpec, CredentialStore, DateTime, DiscoveryMode, FakeClock,
    HandshakeError, LastErrors, OAuthClientMode, OAuthError, OAuthSpec, PkceVerifier,
    ProtectedResourceMetadata, RegisteredClient, SecretString, StaticSpec, StoreError,
    StoredRecord, TokenSet, UiSettings, Utc,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, RwLock};
use tower::ServiceExt as _;
use url::Url;

const EXPECTED_CSP: &str =
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'";

#[derive(Default)]
struct MockStore {
    inner: RwLock<BTreeMap<CredentialId, StoredRecord>>,
    delete_calls: AtomicUsize,
}

impl MockStore {
    fn new() -> Self {
        Self::default()
    }

    async fn seed(&self, id: &CredentialId, record: StoredRecord) {
        self.inner.write().await.insert(id.clone(), record);
    }
}

#[async_trait]
impl CredentialStore for MockStore {
    async fn load(&self, id: &CredentialId) -> Result<Option<StoredRecord>, StoreError> {
        Ok(self.inner.read().await.get(id).cloned())
    }

    async fn save(&self, id: &CredentialId, record: &StoredRecord) -> Result<(), StoreError> {
        self.inner.write().await.insert(id.clone(), record.clone());
        Ok(())
    }

    async fn delete(&self, id: &CredentialId) -> Result<(), StoreError> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.write().await.remove(id);
        Ok(())
    }

    async fn list(&self) -> Result<Vec<CredentialId>, StoreError> {
        Ok(self.inner.read().await.keys().cloned().collect())
    }
}

struct FailingStore;

#[async_trait]
impl CredentialStore for FailingStore {
    async fn load(&self, _id: &CredentialId) -> Result<Option<StoredRecord>, StoreError> {
        Err(StoreError::Backend("storage backend offline".to_owned()))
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

struct MockOAuth {
    prm: Mutex<Option<ProtectedResourceMetadata>>,
    auth_meta: Mutex<Option<AuthServerMetadata>>,
    exchange_results: Mutex<VecDeque<Result<TokenSet, OAuthError>>>,
    last_exchange: Mutex<Option<TokenExchangeRequest>>,
    last_registration: Mutex<Option<ClientRegistrationRequest>>,
    discover_prm_calls: AtomicUsize,
    discover_as_calls: AtomicUsize,
    register_calls: AtomicUsize,
    exchange_calls: AtomicUsize,
    clock: FakeClock,
}

impl MockOAuth {
    fn new(clock: FakeClock) -> Self {
        Self {
            prm: Mutex::new(None),
            auth_meta: Mutex::new(Some(default_auth_meta())),
            exchange_results: Mutex::new(VecDeque::new()),
            last_exchange: Mutex::new(None),
            last_registration: Mutex::new(None),
            discover_prm_calls: AtomicUsize::new(0),
            discover_as_calls: AtomicUsize::new(0),
            register_calls: AtomicUsize::new(0),
            exchange_calls: AtomicUsize::new(0),
            clock,
        }
    }

    fn push_exchange(&self, res: Result<TokenSet, OAuthError>) {
        self.exchange_results.lock().unwrap().push_back(res);
    }

    fn set_auth_meta(&self, meta: AuthServerMetadata) {
        *self.auth_meta.lock().unwrap() = Some(meta);
    }

    fn set_prm(&self, prm: ProtectedResourceMetadata) {
        *self.prm.lock().unwrap() = Some(prm);
    }
}

#[async_trait]
impl OAuthClient for MockOAuth {
    async fn discover_protected_resource(
        &self,
        _resource_url: &Url,
    ) -> Result<ProtectedResourceMetadata, OAuthError> {
        self.discover_prm_calls.fetch_add(1, Ordering::SeqCst);
        self.prm
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| OAuthError::Discovery("no mock protected resource metadata".to_owned()))
    }

    async fn discover_auth_server(
        &self,
        _server_url: &Url,
    ) -> Result<AuthServerMetadata, OAuthError> {
        self.discover_as_calls.fetch_add(1, Ordering::SeqCst);
        self.auth_meta
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| OAuthError::Discovery("no mock auth server metadata".to_owned()))
    }

    async fn register_client(
        &self,
        req: &ClientRegistrationRequest,
    ) -> Result<RegisteredClient, OAuthError> {
        let count = self.register_calls.fetch_add(1, Ordering::SeqCst) + 1;
        *self.last_registration.lock().unwrap() = Some(req.clone());
        Ok(RegisteredClient {
            client_id: format!("dcr-client-{count}"),
            client_secret: Some(SecretString::new(format!("dcr-secret-{count}"))),
            redirect_uri: req.redirect_uri.to_string(),
            registered_at: self.clock.now(),
        })
    }

    async fn exchange_code(&self, req: &TokenExchangeRequest) -> Result<TokenSet, OAuthError> {
        self.exchange_calls.fetch_add(1, Ordering::SeqCst);
        *self.last_exchange.lock().unwrap() = Some(req.clone());
        self.exchange_results
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| {
                Err(OAuthError::TokenExchange(
                    "no mock exchange queued".to_owned(),
                ))
            })
    }

    async fn refresh_token(&self, _req: &TokenRefreshRequest) -> Result<TokenSet, OAuthError> {
        Err(OAuthError::TokenRefresh(
            "handshake must never call refresh_token".to_owned(),
        ))
    }
}

fn default_auth_meta() -> AuthServerMetadata {
    AuthServerMetadata {
        issuer: Some(Url::parse("https://auth.example.com").unwrap()),
        authorization_endpoint: Url::parse("https://auth.example.com/authorize").unwrap(),
        token_endpoint: Url::parse("https://auth.example.com/token").unwrap(),
        registration_endpoint: Some(Url::parse("https://auth.example.com/register").unwrap()),
        revocation_endpoint: None,
        scopes_supported: vec!["read".to_owned(), "write".to_owned()],
        code_challenge_methods_supported: vec!["S256".to_owned()],
        token_endpoint_auth_methods_supported: vec!["client_secret_basic".to_owned()],
    }
}

fn static_client_spec(redirect_uri: &str) -> CredentialSpec {
    let mut extra_auth_params = BTreeMap::new();
    extra_auth_params.insert("access_type".to_owned(), "offline".to_owned());
    CredentialSpec::oauth(OAuthSpec {
        client: OAuthClientMode::StaticClient {
            client_id: "static-client-id".to_owned(),
            client_secret: Some(SecretString::new("super-secret-client-secret")),
        },
        discovery: DiscoveryMode::Explicit {
            authorization_endpoint: Url::parse("https://auth.example.com/authorize").unwrap(),
            token_endpoint: Url::parse("https://auth.example.com/token").unwrap(),
            resource: Some(Url::parse("https://api.example.com/v1").unwrap()),
        },
        scopes: vec!["openid".to_owned(), "email".to_owned()],
        redirect_uri: Url::parse(redirect_uri).unwrap(),
        pkce: true,
        extra_auth_params,
    })
}

fn dcr_spec(redirect_uri: &str) -> CredentialSpec {
    CredentialSpec::oauth(OAuthSpec {
        client: OAuthClientMode::DynamicRegistration {
            client_name: "oauth-broker-test".to_owned(),
        },
        discovery: DiscoveryMode::Resource {
            resource: Url::parse("https://resource.example.com/api").unwrap(),
        },
        scopes: vec!["read".to_owned()],
        redirect_uri: Url::parse(redirect_uri).unwrap(),
        pkce: true,
        extra_auth_params: BTreeMap::new(),
    })
}

fn static_token_spec() -> CredentialSpec {
    CredentialSpec::Static(
        StaticSpec::new("Bearer", SecretString::new("super-secret-static-api-key")).unwrap(),
    )
}

fn query_param(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

fn sample_token(access: &str, refresh: Option<&str>, expires_at: DateTime<Utc>) -> TokenSet {
    TokenSet {
        access_token: SecretString::new(access),
        refresh_token: refresh.map(SecretString::new),
        token_type: "bearer".to_owned(),
        expires_at: Some(expires_at),
        scopes: vec!["openid".to_owned()],
    }
}

fn build_controller(
    creds: BTreeMap<CredentialId, CredentialSpec>,
    clock: &FakeClock,
) -> (
    AuthController,
    Arc<MockStore>,
    Arc<MockOAuth>,
    CredentialLocks,
    LastErrors,
) {
    let store = Arc::new(MockStore::new());
    let oauth = Arc::new(MockOAuth::new(clock.clone()));
    let locks = CredentialLocks::for_ids(creds.keys().cloned());
    let last_errors = LastErrors::new();
    let controller = AuthController::new(
        Arc::new(creds),
        Duration::from_secs(300),
        Duration::from_secs(600),
        store.clone(),
        oauth.clone(),
        Arc::new(clock.clone()),
        locks.clone(),
        last_errors.clone(),
    );
    (controller, store, oauth, locks, last_errors)
}

struct UiFixture {
    ui: UiSettings,
    store: Arc<MockStore>,
    oauth: Arc<MockOAuth>,
    clock: FakeClock,
    last_errors: LastErrors,
    controller: Arc<AuthController>,
}

fn build_ui_fixture() -> UiFixture {
    let mut creds = BTreeMap::new();
    creds.insert(
        CredentialId::new("static-api").unwrap(),
        CredentialSpec::Static(
            StaticSpec::new("Bearer", SecretString::new("SUPER-SECRET-STATIC-TOKEN")).unwrap(),
        ),
    );
    creds.insert(
        CredentialId::new("google").unwrap(),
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
            redirect_uri: Url::parse("https://broker.example.com/auth/callback").unwrap(),
            pkce: true,
            extra_auth_params: BTreeMap::new(),
        }),
    );
    creds.insert(
        CredentialId::new("desktop-app").unwrap(),
        CredentialSpec::oauth(OAuthSpec {
            client: OAuthClientMode::StaticClient {
                client_id: "ui-desktop-client".to_owned(),
                client_secret: Some(SecretString::new("SUPER-SECRET-CLIENT-KEY")),
            },
            discovery: DiscoveryMode::Explicit {
                authorization_endpoint: Url::parse("https://auth.example.com/authorize").unwrap(),
                token_endpoint: Url::parse("https://auth.example.com/token").unwrap(),
                resource: None,
            },
            scopes: vec!["read".to_owned()],
            redirect_uri: Url::parse("http://localhost:9999/cb").unwrap(),
            pkce: true,
            extra_auth_params: BTreeMap::new(),
        }),
    );

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let (controller, store, oauth, _locks, last_errors) = build_controller(creds, &clock);
    let ui = UiSettings {
        public_base_url: Url::parse("https://broker.example.com").unwrap(),
        title: "OAuth Broker".to_owned(),
    };

    UiFixture {
        ui,
        store,
        oauth,
        clock,
        last_errors,
        controller: Arc::new(controller),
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
async fn start_complete_pkce_state_replay_and_clears_last_errors() {
    let id = CredentialId::new("google").unwrap();
    let loopback_v4 = CredentialId::new("desktop-v4").unwrap();
    let loopback_v6 = CredentialId::new("desktop-v6").unwrap();
    let static_id = CredentialId::new("api-key").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(
        id.clone(),
        static_client_spec("https://broker.example.com/auth/callback"),
    );
    creds.insert(
        loopback_v4.clone(),
        static_client_spec("http://127.0.0.1:8765/cb"),
    );
    creds.insert(
        loopback_v6.clone(),
        static_client_spec("http://[::1]:8765/cb"),
    );
    creds.insert(static_id.clone(), static_token_spec());

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let (controller, store, oauth, _locks, last_errors) = build_controller(creds, &clock);

    assert!(!controller.is_loopback_redirect(&id));
    assert!(controller.is_loopback_redirect(&loopback_v4));
    assert!(controller.is_loopback_redirect(&loopback_v6));
    assert!(!controller.is_loopback_redirect(&static_id));
    assert!(!controller.is_loopback_redirect(&CredentialId::new("missing").unwrap()));

    last_errors.record(&id, "prior transient error");

    let auth_url = controller.start(&id).await.unwrap();
    assert_eq!(
        auth_url.origin().ascii_serialization(),
        "https://auth.example.com"
    );
    assert_eq!(auth_url.path(), "/authorize");
    assert_eq!(
        query_param(&auth_url, "client_id").as_deref(),
        Some("static-client-id")
    );
    assert_eq!(
        query_param(&auth_url, "code_challenge_method").as_deref(),
        Some("S256")
    );
    assert_eq!(
        query_param(&auth_url, "access_type").as_deref(),
        Some("offline")
    );
    assert_eq!(
        query_param(&auth_url, "resource").as_deref(),
        Some("https://api.example.com/v1")
    );
    let challenge = query_param(&auth_url, "code_challenge").expect("PKCE code_challenge");
    let state = query_param(&auth_url, "state").expect("CSRF state");
    assert!(state.len() >= 32);

    // Empty code must fail with InvalidInput WITHOUT burning the valid pending state.
    assert!(matches!(
        controller.complete(&state, "   ").await,
        Err(HandshakeError::InvalidInput(_))
    ));
    // Empty state must fail with InvalidAuthState.
    assert!(matches!(
        controller.complete("", "auth-code-1").await,
        Err(HandshakeError::InvalidAuthState(_))
    ));

    oauth.push_exchange(Ok(sample_token(
        "access-tok-1",
        Some("refresh-tok-1"),
        add_duration(clock.now(), Duration::from_secs(3600)),
    )));

    let completed_id = controller.complete(&state, "auth-code-1").await.unwrap();
    assert_eq!(completed_id, id);
    assert_eq!(oauth.exchange_calls.load(Ordering::SeqCst), 1);

    // Verify PKCE verifier sent to exchange_code matches the S256 challenge in auth_url
    // without unwrapping the underlying secret.
    let sent = oauth.last_exchange.lock().unwrap().clone().unwrap();
    assert!(sent.code == SecretString::new("auth-code-1"));
    let verifier = sent
        .pkce_verifier
        .expect("PKCE verifier sent to token endpoint");
    let reparsed = PkceVerifier::new(verifier).expect("valid RFC 7636 PKCE verifier");
    assert_eq!(reparsed.s256_challenge(), challenge);
    assert_eq!(
        sent.resource.as_ref().map(Url::as_str),
        Some("https://api.example.com/v1")
    );

    // Stored record has normalized token_type and cached metadata; last_error cleared.
    let saved = store.load(&id).await.unwrap().expect("record saved");
    let tok = saved.token.expect("token persisted");
    assert!(tok.access_token == SecretString::new("access-tok-1"));
    assert_eq!(tok.token_type, "Bearer");
    assert!(saved.auth_server_metadata.is_some());
    assert!(saved.registered_client.is_none());
    assert!(last_errors.get(&id).is_none());

    // State replay MUST be rejected without calling exchange_code again.
    let replay = controller.complete(&state, "auth-code-2").await;
    assert!(matches!(replay, Err(HandshakeError::InvalidAuthState(_))));
    assert_eq!(oauth.exchange_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn pending_state_ttl_expiry_rejected_at_boundary() {
    let id = CredentialId::new("google").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(
        id.clone(),
        static_client_spec("https://broker.example.com/auth/callback"),
    );

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let (controller, _store, oauth, _locks, _last_errors) = build_controller(creds, &clock);

    let url_1 = controller.start(&id).await.unwrap();
    let state_1 = query_param(&url_1, "state").unwrap();

    // Advance exactly to expires_at (pending_auth_ttl == 600s) -> must fail.
    clock.advance(Duration::from_secs(600));
    let expired = controller.complete(&state_1, "late-code").await;
    assert!(matches!(expired, Err(HandshakeError::InvalidAuthState(_))));
    assert_eq!(oauth.exchange_calls.load(Ordering::SeqCst), 0);

    // Start a fresh flow and complete 1 second before TTL -> succeeds.
    let url_2 = controller.start(&id).await.unwrap();
    let state_2 = query_param(&url_2, "state").unwrap();
    clock.advance(Duration::from_secs(599));
    oauth.push_exchange(Ok(sample_token(
        "timely-access",
        None,
        add_duration(clock.now(), Duration::from_secs(1800)),
    )));
    assert_eq!(
        controller.complete(&state_2, "timely-code").await.unwrap(),
        id
    );
}

#[tokio::test]
async fn complete_from_url_success_provider_error_and_mismatch_preservation() {
    let cred_a = CredentialId::new("desktop-a").unwrap();
    let cred_b = CredentialId::new("desktop-b").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(
        cred_a.clone(),
        static_client_spec("http://localhost:8080/cb"),
    );
    creds.insert(
        cred_b.clone(),
        static_client_spec("http://localhost:8081/cb"),
    );

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let (controller, store, oauth, _locks, _last_errors) = build_controller(creds, &clock);

    let url_a = controller.start(&cred_a).await.unwrap();
    let url_b = controller.start(&cred_b).await.unwrap();
    let state_a = query_param(&url_a, "state").unwrap();
    let state_b = query_param(&url_b, "state").unwrap();

    // Malformed / non-HTTP / missing-param URLs return InvalidInput.
    assert!(matches!(
        controller.complete_from_url(&cred_a, "   ").await,
        Err(HandshakeError::InvalidInput(_))
    ));
    assert!(matches!(
        controller.complete_from_url(&cred_a, "not-a-url").await,
        Err(HandshakeError::InvalidInput(_))
    ));
    assert!(matches!(
        controller
            .complete_from_url(&cred_a, "javascript:alert(1)?code=x&state=y")
            .await,
        Err(HandshakeError::InvalidInput(_))
    ));
    assert!(matches!(
        controller
            .complete_from_url(&cred_a, "http://localhost:8080/cb?code=only")
            .await,
        Err(HandshakeError::InvalidInput(_))
    ));
    assert!(matches!(
        controller
            .complete_from_url(
                &cred_a,
                &format!("http://localhost:8080/cb?state={state_a}")
            )
            .await,
        Err(HandshakeError::InvalidInput(_))
    ));

    // Provider error & error_description surfaced cleanly (with and without description).
    let provider_err = controller
        .complete_from_url(
            &cred_a,
            "http://localhost:8080/cb?error=access_denied&error_description=User+cancelled+consent",
        )
        .await;
    match provider_err {
        Err(HandshakeError::OAuth(OAuthError::TokenExchange(msg))) => {
            assert!(msg.contains("access_denied"));
            assert!(msg.contains("User cancelled consent"));
        }
        other => panic!("expected OAuth TokenExchange provider error, got {other:?}"),
    }
    let bare_err = controller
        .complete_from_url(&cred_a, "http://localhost:8080/cb?error=server_error")
        .await;
    match bare_err {
        Err(HandshakeError::OAuth(OAuthError::TokenExchange(msg))) => {
            assert!(msg.contains("server_error"));
        }
        other => panic!("expected bare provider error, got {other:?}"),
    }

    // Paste cred_a's callback URL into cred_b -> MUST fail AND preserve cred_a's state!
    let pasted_a = format!("  http://localhost:8080/cb?code=code-a&state={state_a}  ");
    let mismatch = controller.complete_from_url(&cred_b, &pasted_a).await;
    assert!(matches!(mismatch, Err(HandshakeError::InvalidAuthState(_))));
    assert_eq!(oauth.exchange_calls.load(Ordering::SeqCst), 0);

    // cred_a's callback URL must STILL succeed after the mismatched attempt against cred_b!
    oauth.push_exchange(Ok(sample_token(
        "tok-a",
        Some("ref-a"),
        add_duration(clock.now(), Duration::from_secs(3600)),
    )));
    assert_eq!(
        controller
            .complete_from_url(&cred_a, &pasted_a)
            .await
            .unwrap(),
        cred_a
    );
    assert!(
        store
            .load(&cred_a)
            .await
            .unwrap()
            .unwrap()
            .token
            .unwrap()
            .access_token
            == SecretString::new("tok-a")
    );

    // cred_b's own flow also still succeeds.
    oauth.push_exchange(Ok(sample_token(
        "tok-b",
        None,
        add_duration(clock.now(), Duration::from_secs(3600)),
    )));
    let pasted_b = format!("http://localhost:8081/cb?code=code-b&state={state_b}");
    assert_eq!(
        controller
            .complete_from_url(&cred_b, &pasted_b)
            .await
            .unwrap(),
        cred_b
    );

    // Replaying cred_a's pasted URL is rejected.
    assert!(matches!(
        controller.complete_from_url(&cred_a, &pasted_a).await,
        Err(HandshakeError::InvalidAuthState(_))
    ));
}

#[tokio::test]
async fn dcr_registers_reuses_reregisters_on_redirect_change_and_defers_persistence() {
    let id = CredentialId::new("slack-dcr").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(
        id.clone(),
        dcr_spec("https://broker.example.com/auth/callback"),
    );

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let (controller, store, oauth, _locks, _last_errors) = build_controller(creds, &clock);
    oauth.set_prm(ProtectedResourceMetadata {
        resource: Url::parse("https://resource.example.com/api").unwrap(),
        authorization_servers: vec![Url::parse("https://auth.example.com").unwrap()],
        scopes_supported: vec![],
        bearer_methods_supported: vec![],
    });

    // 1. Initial start performs proactive RFC 9728 + RFC 8414 discovery and DCR.
    let url_1 = controller.start(&id).await.unwrap();
    assert_eq!(oauth.discover_prm_calls.load(Ordering::SeqCst), 1);
    assert_eq!(oauth.discover_as_calls.load(Ordering::SeqCst), 1);
    assert_eq!(oauth.register_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        query_param(&url_1, "client_id").as_deref(),
        Some("dcr-client-1")
    );

    // DCR client MUST NOT be persisted before callback approval!
    assert!(store.load(&id).await.unwrap().is_none());

    // If upstream exchange fails, DCR client STILL MUST NOT be persisted!
    let state_1 = query_param(&url_1, "state").unwrap();
    oauth.push_exchange(Err(OAuthError::TokenExchange("invalid_grant".to_owned())));
    assert!(matches!(
        controller.complete(&state_1, "bad-code").await,
        Err(HandshakeError::OAuth(OAuthError::TokenExchange(_)))
    ));
    assert!(store.load(&id).await.unwrap().is_none());

    // 2. Retry and approve callback -> persists token, registered_client, and metadata.
    let url_2 = controller.start(&id).await.unwrap();
    assert_eq!(oauth.register_calls.load(Ordering::SeqCst), 2);
    let state_2 = query_param(&url_2, "state").unwrap();
    oauth.push_exchange(Ok(sample_token(
        "dcr-access-1",
        Some("dcr-refresh-1"),
        add_duration(clock.now(), Duration::from_secs(3600)),
    )));
    controller.complete(&state_2, "good-code").await.unwrap();

    let saved = store
        .load(&id)
        .await
        .unwrap()
        .expect("record saved after approval");
    let client = saved
        .registered_client
        .expect("registered_client persisted");
    assert_eq!(client.client_id, "dcr-client-2");
    assert_eq!(
        client.redirect_uri,
        "https://broker.example.com/auth/callback"
    );
    assert!(saved.auth_server_metadata.is_some());

    // 3. Starting again with matching redirect_uri MUST reuse stored DCR client.
    let url_3 = controller.start(&id).await.unwrap();
    assert_eq!(oauth.register_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        query_param(&url_3, "client_id").as_deref(),
        Some("dcr-client-2")
    );

    // 4. Seed a stale DCR client with a different redirect_uri -> MUST re-register,
    //    NOT overwrite store before approval, and persist new client after approval.
    store
        .seed(
            &id,
            StoredRecord {
                token: None,
                registered_client: Some(RegisteredClient {
                    client_id: "stale-dcr-client".to_owned(),
                    client_secret: None,
                    redirect_uri: "https://old-host.example.com/auth/callback".to_owned(),
                    registered_at: Utc::now(),
                }),
                auth_server_metadata: None,
            },
        )
        .await;

    let url_4 = controller.start(&id).await.unwrap();
    assert_eq!(oauth.register_calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        query_param(&url_4, "client_id").as_deref(),
        Some("dcr-client-3")
    );
    // Before approval, store still holds the previous stale client unchanged!
    assert_eq!(
        store
            .load(&id)
            .await
            .unwrap()
            .unwrap()
            .registered_client
            .unwrap()
            .client_id,
        "stale-dcr-client"
    );

    let state_4 = query_param(&url_4, "state").unwrap();
    oauth.push_exchange(Ok(sample_token(
        "dcr-access-2",
        None,
        add_duration(clock.now(), Duration::from_secs(3600)),
    )));
    controller.complete(&state_4, "re-reg-code").await.unwrap();

    let updated = store.load(&id).await.unwrap().unwrap();
    let updated_client = updated.registered_client.unwrap();
    assert_eq!(updated_client.client_id, "dcr-client-3");
    assert_eq!(
        updated_client.redirect_uri,
        "https://broker.example.com/auth/callback"
    );
}

#[tokio::test]
async fn dcr_without_registration_endpoint_fails_cleanly() {
    let id = CredentialId::new("no-dcr").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(
        id.clone(),
        dcr_spec("https://broker.example.com/auth/callback"),
    );

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let (controller, _store, oauth, _locks, _last_errors) = build_controller(creds, &clock);
    oauth.set_prm(ProtectedResourceMetadata {
        resource: Url::parse("https://resource.example.com/api").unwrap(),
        authorization_servers: vec![Url::parse("https://auth.example.com").unwrap()],
        scopes_supported: vec![],
        bearer_methods_supported: vec![],
    });
    let mut meta = default_auth_meta();
    meta.registration_endpoint = None;
    oauth.set_auth_meta(meta);

    let err = controller.start(&id).await;
    assert!(matches!(
        err,
        Err(HandshakeError::OAuth(OAuthError::MissingEndpoint(
            "registration_endpoint"
        )))
    ));
}

#[tokio::test]
async fn revoke_preserves_dcr_client_deletes_static_client_and_guards_static() {
    let static_id = CredentialId::new("static-key").unwrap();
    let oauth_static_id = CredentialId::new("google").unwrap();
    let dcr_id = CredentialId::new("slack-dcr").unwrap();
    let unknown_id = CredentialId::new("unknown").unwrap();

    let mut creds = BTreeMap::new();
    creds.insert(static_id.clone(), static_token_spec());
    creds.insert(
        oauth_static_id.clone(),
        static_client_spec("https://broker.example.com/auth/callback"),
    );
    creds.insert(
        dcr_id.clone(),
        dcr_spec("https://broker.example.com/auth/callback"),
    );

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let (controller, store, oauth, _locks, last_errors) = build_controller(creds, &clock);
    oauth.set_prm(ProtectedResourceMetadata {
        resource: Url::parse("https://resource.example.com/api").unwrap(),
        authorization_servers: vec![Url::parse("https://auth.example.com").unwrap()],
        scopes_supported: vec![],
        bearer_methods_supported: vec![],
    });

    // Static credential rejects start, complete_from_url, and revoke.
    assert!(matches!(
        controller.start(&static_id).await,
        Err(HandshakeError::UnsupportedOperation { .. })
    ));
    assert!(matches!(
        controller
            .complete_from_url(&static_id, "http://localhost:8080/cb?code=a&state=b")
            .await,
        Err(HandshakeError::UnsupportedOperation { .. })
    ));
    assert!(matches!(
        controller.revoke(&static_id).await,
        Err(HandshakeError::UnsupportedOperation { .. })
    ));

    // Unknown credential rejects all operations with UnknownCredential.
    assert!(matches!(
        controller.start(&unknown_id).await,
        Err(HandshakeError::UnknownCredential(_))
    ));
    assert!(matches!(
        controller
            .complete_from_url(&unknown_id, "http://localhost:8080/cb?code=a&state=b")
            .await,
        Err(HandshakeError::UnknownCredential(_))
    ));
    assert!(matches!(
        controller.revoke(&unknown_id).await,
        Err(HandshakeError::UnknownCredential(_))
    ));
    assert!(matches!(
        controller.status(&unknown_id).await,
        Err(HandshakeError::UnknownCredential(_))
    ));

    // Seed both OAuth credentials with tokens, metadata, errors, and in-flight pending auth.
    store
        .seed(
            &oauth_static_id,
            StoredRecord {
                token: Some(sample_token(
                    "google-tok",
                    Some("google-ref"),
                    add_duration(clock.now(), Duration::from_secs(3600)),
                )),
                registered_client: None,
                auth_server_metadata: Some(default_auth_meta()),
            },
        )
        .await;
    store
        .seed(
            &dcr_id,
            StoredRecord {
                token: Some(sample_token(
                    "dcr-tok",
                    Some("dcr-ref"),
                    add_duration(clock.now(), Duration::from_secs(3600)),
                )),
                registered_client: Some(RegisteredClient {
                    client_id: "dcr-preserved-id".to_owned(),
                    client_secret: Some(SecretString::new("dcr-preserved-secret")),
                    redirect_uri: "https://broker.example.com/auth/callback".to_owned(),
                    registered_at: clock.now(),
                }),
                auth_server_metadata: Some(default_auth_meta()),
            },
        )
        .await;
    last_errors.record(&oauth_static_id, "google error");
    last_errors.record(&dcr_id, "dcr error");

    let pending_dcr_url = controller.start(&dcr_id).await.unwrap();
    let pending_dcr_state = query_param(&pending_dcr_url, "state").unwrap();
    let pending_google_url = controller.start(&oauth_static_id).await.unwrap();
    let pending_google_state = query_param(&pending_google_url, "state").unwrap();

    // Revoke DCR: clears token, preserves registered_client & auth_server_metadata,
    // clears LastErrors and DCR's pending state (without clearing google's pending state).
    controller.revoke(&dcr_id).await.unwrap();
    let after_dcr_revoke = store
        .load(&dcr_id)
        .await
        .unwrap()
        .expect("DCR record preserved");
    assert!(after_dcr_revoke.token.is_none());
    assert_eq!(
        after_dcr_revoke
            .registered_client
            .as_ref()
            .unwrap()
            .client_id,
        "dcr-preserved-id"
    );
    assert!(after_dcr_revoke.auth_server_metadata.is_some());
    assert!(last_errors.get(&dcr_id).is_none());
    assert!(matches!(
        controller.complete(&pending_dcr_state, "code").await,
        Err(HandshakeError::InvalidAuthState(_))
    ));

    // Google's pending state survived DCR revoke; now revoke static-client OAuth.
    controller.revoke(&oauth_static_id).await.unwrap();
    assert!(store.load(&oauth_static_id).await.unwrap().is_none());
    assert_eq!(store.delete_calls.load(Ordering::SeqCst), 1);
    assert!(last_errors.get(&oauth_static_id).is_none());
    assert!(matches!(
        controller.complete(&pending_google_state, "code").await,
        Err(HandshakeError::InvalidAuthState(_))
    ));
}

#[tokio::test]
async fn status_all_reflects_health_and_last_errors_without_leaking_secrets() {
    let static_id = CredentialId::new("alpha-static").unwrap();
    let google_id = CredentialId::new("beta-google").unwrap();
    let dcr_id = CredentialId::new("gamma-dcr").unwrap();

    let mut creds = BTreeMap::new();
    creds.insert(
        dcr_id.clone(),
        dcr_spec("https://broker.example.com/auth/callback"),
    );
    creds.insert(static_id.clone(), static_token_spec());
    creds.insert(
        google_id.clone(),
        static_client_spec("https://broker.example.com/auth/callback"),
    );

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let (controller, store, _oauth, _locks, last_errors) = build_controller(creds, &clock);

    store
        .seed(
            &google_id,
            StoredRecord {
                token: Some(sample_token(
                    "secret-google-access-token",
                    Some("secret-google-refresh-token"),
                    add_duration(clock.now(), Duration::from_secs(600)),
                )),
                registered_client: None,
                auth_server_metadata: None,
            },
        )
        .await;
    store
        .seed(
            &dcr_id,
            StoredRecord {
                token: None,
                registered_client: Some(RegisteredClient {
                    client_id: "dcr-id".to_owned(),
                    client_secret: Some(SecretString::new("secret-dcr-client-secret")),
                    redirect_uri: "https://broker.example.com/auth/callback".to_owned(),
                    registered_at: clock.now(),
                }),
                auth_server_metadata: None,
            },
        )
        .await;
    last_errors.record(&dcr_id, "refresh token rejected (invalid_grant)");

    let views = controller.status_all().await.unwrap();
    assert_eq!(views.len(), 3);
    assert_eq!(views[0].id, static_id);
    assert_eq!(views[0].kind, CredentialKind::Static);
    assert_eq!(views[0].health, CredentialHealth::Active);
    assert!(!views[0].supports_oauth_flow);

    assert_eq!(views[1].id, google_id);
    assert_eq!(views[1].kind, CredentialKind::OAuthStatic);
    assert_eq!(views[1].health, CredentialHealth::Active);
    assert!(views[1].has_access_token);
    assert!(views[1].has_refresh_token);
    assert!(views[1].last_error.is_none());

    assert_eq!(views[2].id, dcr_id);
    assert_eq!(views[2].kind, CredentialKind::OAuthDcr);
    assert_eq!(views[2].health, CredentialHealth::Error);
    assert!(views[2].has_registered_client);
    assert_eq!(
        views[2].last_error.as_deref(),
        Some("refresh token rejected (invalid_grant)")
    );

    // Advance FakeClock into refresh margin (300s) -> Expiring; past expiry -> Expired.
    clock.advance(Duration::from_secs(350));
    assert_eq!(
        controller.status(&google_id).await.unwrap().health,
        CredentialHealth::Expiring
    );
    clock.advance(Duration::from_secs(300));
    assert_eq!(
        controller.status(&google_id).await.unwrap().health,
        CredentialHealth::Expired
    );

    // Verify ZERO secrets appear in Debug representations of status views.
    let rendered = format!("{views:?}");
    for secret in [
        "super-secret-static-api-key",
        "super-secret-client-secret",
        "secret-google-access-token",
        "secret-google-refresh-token",
        "secret-dcr-client-secret",
    ] {
        assert!(
            !rendered.contains(secret),
            "status output leaked secret '{secret}'"
        );
    }
}

#[tokio::test]
async fn revoke_and_complete_respect_per_credential_lock() {
    let id = CredentialId::new("locked-cred").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(
        id.clone(),
        static_client_spec("https://broker.example.com/auth/callback"),
    );

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let (controller, store, oauth, locks, _last_errors) = build_controller(creds, &clock);
    store
        .seed(
            &id,
            StoredRecord {
                token: Some(sample_token(
                    "locked-tok",
                    None,
                    add_duration(clock.now(), Duration::from_secs(3600)),
                )),
                registered_client: None,
                auth_server_metadata: None,
            },
        )
        .await;

    let controller = Arc::new(controller);
    let external_guard = locks.lock(&id).await.expect("lock configured");

    let ctrl_clone = Arc::clone(&controller);
    let id_clone = id.clone();
    let revoke_task = tokio::spawn(async move { ctrl_clone.revoke(&id_clone).await });

    // Yield while lock is held: revoke must NOT have deleted the record yet.
    tokio::task::yield_now().await;
    assert!(store.load(&id).await.unwrap().is_some());

    drop(external_guard);
    revoke_task.await.unwrap().unwrap();
    assert!(store.load(&id).await.unwrap().is_none());

    // Now verify complete() also serializes its store write behind the per-credential lock.
    let auth_url = controller.start(&id).await.unwrap();
    let state = query_param(&auth_url, "state").unwrap();
    oauth.push_exchange(Ok(sample_token(
        "new-locked-tok",
        None,
        add_duration(clock.now(), Duration::from_secs(3600)),
    )));

    let external_guard = locks.lock(&id).await.expect("lock configured");
    let ctrl_clone = Arc::clone(&controller);
    let complete_task = tokio::spawn(async move { ctrl_clone.complete(&state, "code-lock").await });

    tokio::task::yield_now().await;
    assert!(store.load(&id).await.unwrap().is_none());

    drop(external_guard);
    assert_eq!(complete_task.await.unwrap().unwrap(), id);
    assert!(
        store
            .load(&id)
            .await
            .unwrap()
            .unwrap()
            .token
            .unwrap()
            .access_token
            == SecretString::new("new-locked-tok")
    );
}

#[tokio::test]
async fn start_runs_proactive_issuer_discovery() {
    let id = CredentialId::new("oidc-issuer").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(
        id.clone(),
        CredentialSpec::oauth(OAuthSpec {
            client: OAuthClientMode::StaticClient {
                client_id: "issuer-client".to_owned(),
                client_secret: None,
            },
            discovery: DiscoveryMode::Issuer {
                auth_server: Url::parse("https://auth.example.com").unwrap(),
                resource: None,
            },
            scopes: vec!["openid".to_owned()],
            redirect_uri: Url::parse("https://broker.example.com/auth/callback").unwrap(),
            pkce: false,
            extra_auth_params: BTreeMap::new(),
        }),
    );

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let (controller, store, oauth, _locks, _last_errors) = build_controller(creds, &clock);

    let url = controller.start(&id).await.unwrap();
    assert_eq!(oauth.discover_prm_calls.load(Ordering::SeqCst), 0);
    assert_eq!(oauth.discover_as_calls.load(Ordering::SeqCst), 1);
    assert!(query_param(&url, "code_challenge").is_none());

    let state = query_param(&url, "state").unwrap();
    oauth.push_exchange(Ok(sample_token(
        "issuer-tok",
        None,
        add_duration(clock.now(), Duration::from_secs(3600)),
    )));
    controller.complete(&state, "issuer-code").await.unwrap();

    let sent = oauth.last_exchange.lock().unwrap().clone().unwrap();
    assert!(sent.pkce_verifier.is_none());
    assert!(store
        .load(&id)
        .await
        .unwrap()
        .unwrap()
        .auth_server_metadata
        .is_some());
}

#[tokio::test]
async fn auth_router_hides_token_route_leaks_zero_secrets_and_completes_oauth_flow() {
    let fx = build_ui_fixture();
    let ui_app = router(Arc::clone(&fx.controller), fx.ui.clone());

    // 1. `/token/*` MUST return 404 on auth router (S2 authority separation).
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

    // 2. Both health endpoints work on auth router.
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
        assert_eq!(read_body_string(health).await, "ok\n");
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
    let state = query_param(&auth_url, "state").expect("state in redirect Location");

    // 4. `GET /auth/callback?code=...&state=...` -> exchanges code and redirects 303 to `/?msg=...`.
    fx.oauth.push_exchange(Ok(TokenSet {
        access_token: SecretString::new("SUPER-SECRET-ACCESS-TOKEN"),
        refresh_token: Some(SecretString::new("SUPER-SECRET-REFRESH-TOKEN")),
        token_type: "Bearer".to_owned(),
        expires_at: Some(add_duration(fx.clock.now(), Duration::from_secs(3600))),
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

    let google_id = CredentialId::new("google").unwrap();
    assert!(
        fx.store
            .load(&google_id)
            .await
            .unwrap()
            .unwrap()
            .token
            .unwrap()
            .access_token
            == SecretString::new("SUPER-SECRET-ACCESS-TOKEN")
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

    // 6. Manual loopback redirect URL paste flow works end-to-end.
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
    let desktop_state = query_param(&desktop_auth_url, "state").unwrap();

    fx.oauth.push_exchange(Ok(TokenSet {
        access_token: SecretString::new("DESKTOP-ACCESS-TOKEN"),
        refresh_token: Some(SecretString::new("DESKTOP-REFRESH-TOKEN")),
        token_type: "Bearer".to_owned(),
        expires_at: Some(add_duration(fx.clock.now(), Duration::from_secs(3600))),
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
    assert!(
        fx.store
            .load(&desktop_id)
            .await
            .unwrap()
            .unwrap()
            .token
            .unwrap()
            .access_token
            == SecretString::new("DESKTOP-ACCESS-TOKEN")
    );

    // 7. `POST /auth/revoke/google` clears token and redirects 303.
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
    assert!(fx.store.load(&google_id).await.unwrap().is_none());

    // 8. Provider error & flash messages render XSS-escaped HTML with strict CSP.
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

    for bad_cb in ["/auth/callback?code=abc", "/auth/callback?state=xyz"] {
        let missing_param = ui_app
            .clone()
            .oneshot(Request::builder().uri(bad_cb).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(missing_param.status(), StatusCode::BAD_REQUEST);
        assert_html_security_headers(&missing_param);
    }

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
    assert_html_security_headers(&xss_index);
    let xss_body = read_body_string(xss_index).await;
    assert!(!xss_body.contains("<script>"));
    assert!(xss_body.contains("&lt;script&gt;"));
    assert!(xss_body.contains("&lt;img"));

    // 8b. Recorded `last_error` containing HTML/script is XSS-escaped on `GET /`,
    //     and GET requests to state-changing POST endpoints are rejected with 405.
    fx.last_errors
        .record(&google_id, "upstream failed: <script>alert(3)</script>");
    let err_index = ui_app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(err_index.status(), StatusCode::OK);
    assert_html_security_headers(&err_index);
    let err_index_body = read_body_string(err_index).await;
    assert!(!err_index_body.contains("<script>"));
    assert!(err_index_body.contains("&lt;script&gt;alert(3)&lt;/script&gt;"));

    for get_only_rejected in [
        "/auth/start/google",
        "/auth/revoke/google",
        "/auth/paste/google",
    ] {
        let mna = ui_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(get_only_rejected)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            mna.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "GET must not be allowed on {get_only_rejected}"
        );
    }

    // 9. Unsupported operation on static credential -> 400; unknown/invalid IDs -> 404.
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

    // 10. Empty credential table renders cleanly with strict CSP and zero scripts.
    let empty_creds = Arc::new(BTreeMap::new());
    let empty_controller = Arc::new(AuthController::new(
        empty_creds,
        Duration::from_secs(300),
        Duration::from_secs(600),
        Arc::new(MockStore::new()),
        Arc::new(MockOAuth::new(fx.clock.clone())),
        Arc::new(fx.clock.clone()),
        CredentialLocks::for_ids(std::iter::empty()),
        LastErrors::new(),
    ));
    let empty_app = router(empty_controller, fx.ui.clone());
    let empty_resp = empty_app
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(empty_resp.status(), StatusCode::OK);
    assert_html_security_headers(&empty_resp);
    let empty_body = read_body_string(empty_resp).await;
    assert!(empty_body.contains("No credentials configured."));
    assert!(!empty_body.contains("<script"));

    // 11. Failing store on `GET /` returns 500 error page with full HTML security headers.
    let mut failing_creds = BTreeMap::new();
    failing_creds.insert(
        CredentialId::new("google").unwrap(),
        static_client_spec("https://broker.example.com/auth/callback"),
    );
    let failing_controller = Arc::new(AuthController::new(
        Arc::new(failing_creds),
        Duration::from_secs(300),
        Duration::from_secs(600),
        Arc::new(FailingStore),
        Arc::new(MockOAuth::new(fx.clock.clone())),
        Arc::new(fx.clock.clone()),
        CredentialLocks::for_ids([CredentialId::new("google").unwrap()]),
        LastErrors::new(),
    ));
    let failing_app = router(failing_controller, fx.ui.clone());
    let fail_resp = failing_app
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(fail_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_html_security_headers(&fail_resp);
}

#[tokio::test]
async fn csrf_same_origin_post_guards_all_post_routes() {
    let fx = build_ui_fixture();
    let ui_app = router(Arc::clone(&fx.controller), fx.ui.clone());

    let google_id = CredentialId::new("google").unwrap();
    fx.store
        .seed(
            &google_id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("keep-me-safe"),
                    refresh_token: None,
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(add_duration(fx.clock.now(), Duration::from_secs(3600))),
                    scopes: vec![],
                }),
                registered_client: None,
                auth_server_metadata: Some(default_auth_meta()),
            },
        )
        .await;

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
        assert_html_security_headers(&cross_paste);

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
        assert_html_security_headers(&cross_revoke);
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
    assert_html_security_headers(&dup_hdr);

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
    assert_html_security_headers(&non_utf8);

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
async fn serve_handles_live_http_and_graceful_shutdown() {
    let fx = build_ui_fixture();
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(serve(
        listener,
        Arc::clone(&fx.controller),
        fx.ui.clone(),
        shutdown_rx,
    ));

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /_healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    assert!(raw.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(raw.ends_with("\r\n\r\nok\n"));

    shutdown_tx.send(true).unwrap();
    server_task.await.unwrap().unwrap();
}
