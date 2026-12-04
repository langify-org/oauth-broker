use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use axum::routing::{any, get, post};
use axum::Router;
use bytes::Bytes;
use futures_util::StreamExt as _;
use http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_LENGTH, LOCATION, TRANSFER_ENCODING, WWW_AUTHENTICATE,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use http_body_util::BodyExt as _;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Notify, RwLock};
use tower::ServiceExt as _;
use url::Url;

use oauth_broker_kernel::{
    add_duration, AuthServerMetadata, ClientRegistrationRequest, CredentialId, CredentialLocks,
    CredentialSpec, CredentialStore, DateTime, DiscoveryMode, DispenseError, FakeClock,
    GatewayAuthMode, GatewayToken, LastErrors, OAuthClient, OAuthClientMode, OAuthError, OAuthSpec,
    ProtectedResourceMetadata, ProxySettings, RegisteredClient, RoutePrefix, RouteSpec, RouteTable,
    SecretString, StaticSpec, StoreError, StoredRecord, TokenExchangeRequest, TokenRefreshRequest,
    TokenSet,
};
use oauth_broker_proxy::{
    build_router, build_router_with_client, build_upstream_client, serve, TokenDispenser,
};

// ============================================================================
// Shared test doubles (strictly secret-free assertions via constant-time Eq)
// ============================================================================

#[derive(Default)]
struct MockStore {
    inner: RwLock<BTreeMap<CredentialId, StoredRecord>>,
    load_calls: AtomicUsize,
    fail_loads: Mutex<Option<String>>,
}

impl MockStore {
    fn new() -> Self {
        Self::default()
    }

    async fn seed(&self, id: &CredentialId, record: StoredRecord) {
        self.inner.write().await.insert(id.clone(), record);
    }

    fn set_fail_loads(&self, err: Option<&str>) {
        *self.fail_loads.lock().unwrap() = err.map(str::to_owned);
    }
}

#[async_trait]
impl CredentialStore for MockStore {
    async fn load(&self, id: &CredentialId) -> Result<Option<StoredRecord>, StoreError> {
        self.load_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(msg) = self.fail_loads.lock().unwrap().clone() {
            return Err(StoreError::Backend(msg));
        }
        Ok(self.inner.read().await.get(id).cloned())
    }

    async fn save(&self, id: &CredentialId, record: &StoredRecord) -> Result<(), StoreError> {
        self.inner.write().await.insert(id.clone(), record.clone());
        Ok(())
    }

    async fn delete(&self, id: &CredentialId) -> Result<(), StoreError> {
        self.inner.write().await.remove(id);
        Ok(())
    }

    async fn list(&self) -> Result<Vec<CredentialId>, StoreError> {
        Ok(self.inner.read().await.keys().cloned().collect())
    }
}

struct MockOAuthClient {
    prm: Mutex<Option<Result<ProtectedResourceMetadata, OAuthError>>>,
    auth_meta: Mutex<Option<Result<AuthServerMetadata, OAuthError>>>,
    refresh_results: Mutex<VecDeque<Result<TokenSet, OAuthError>>>,
    discover_prm_calls: AtomicUsize,
    discover_as_calls: AtomicUsize,
    refresh_calls: AtomicUsize,
    last_refresh_req: Mutex<Option<TokenRefreshRequest>>,
    refresh_started: Option<Arc<Notify>>,
    refresh_release: Option<Arc<Notify>>,
}

impl MockOAuthClient {
    fn new() -> Self {
        Self {
            prm: Mutex::new(None),
            auth_meta: Mutex::new(Some(Ok(sample_auth_meta()))),
            refresh_results: Mutex::new(VecDeque::new()),
            discover_prm_calls: AtomicUsize::new(0),
            discover_as_calls: AtomicUsize::new(0),
            refresh_calls: AtomicUsize::new(0),
            last_refresh_req: Mutex::new(None),
            refresh_started: None,
            refresh_release: None,
        }
    }

    fn push_refresh(&self, res: Result<TokenSet, OAuthError>) {
        self.refresh_results.lock().unwrap().push_back(res);
    }

    fn last_refresh_req(&self) -> Option<TokenRefreshRequest> {
        self.last_refresh_req.lock().unwrap().clone()
    }
}

#[async_trait]
impl OAuthClient for MockOAuthClient {
    async fn discover_protected_resource(
        &self,
        _resource_url: &Url,
    ) -> Result<ProtectedResourceMetadata, OAuthError> {
        self.discover_prm_calls.fetch_add(1, Ordering::SeqCst);
        self.prm
            .lock()
            .unwrap()
            .as_ref()
            .map(|r| match r {
                Ok(v) => Ok(v.clone()),
                Err(e) => Err(OAuthError::Discovery(e.to_string())),
            })
            .unwrap_or_else(|| Err(OAuthError::Discovery("mock prm not configured".to_owned())))
    }

    async fn discover_auth_server(
        &self,
        _server_url: &Url,
    ) -> Result<AuthServerMetadata, OAuthError> {
        self.discover_as_calls.fetch_add(1, Ordering::SeqCst);
        self.auth_meta
            .lock()
            .unwrap()
            .as_ref()
            .map(|r| match r {
                Ok(v) => Ok(v.clone()),
                Err(e) => Err(OAuthError::Discovery(e.to_string())),
            })
            .unwrap_or_else(|| {
                Err(OAuthError::Discovery(
                    "mock auth_meta not configured".to_owned(),
                ))
            })
    }

    async fn register_client(
        &self,
        _req: &ClientRegistrationRequest,
    ) -> Result<RegisteredClient, OAuthError> {
        Err(OAuthError::Registration(
            "register_client must not be called by TokenDispenser".to_owned(),
        ))
    }

    async fn exchange_code(&self, _req: &TokenExchangeRequest) -> Result<TokenSet, OAuthError> {
        Err(OAuthError::TokenExchange(
            "exchange_code must not be called by TokenDispenser".to_owned(),
        ))
    }

    async fn refresh_token(&self, req: &TokenRefreshRequest) -> Result<TokenSet, OAuthError> {
        self.refresh_calls.fetch_add(1, Ordering::SeqCst);
        *self.last_refresh_req.lock().unwrap() = Some(req.clone());
        if let Some(started) = &self.refresh_started {
            started.notify_waiters();
        }
        if let Some(release) = &self.refresh_release {
            release.notified().await;
        }
        self.refresh_results
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| {
                Err(OAuthError::TokenRefresh(
                    "no mock refresh response".to_owned(),
                ))
            })
    }
}

fn sample_auth_meta() -> AuthServerMetadata {
    AuthServerMetadata {
        issuer: Some(Url::parse("https://auth.example.com").unwrap()),
        authorization_endpoint: Url::parse("https://auth.example.com/authorize").unwrap(),
        token_endpoint: Url::parse("https://auth.example.com/token").unwrap(),
        registration_endpoint: Some(Url::parse("https://auth.example.com/register").unwrap()),
        revocation_endpoint: None,
        scopes_supported: vec!["openid".to_owned(), "email".to_owned()],
        code_challenge_methods_supported: vec!["S256".to_owned()],
        token_endpoint_auth_methods_supported: vec!["client_secret_basic".to_owned()],
    }
}

fn oauth_static_spec() -> CredentialSpec {
    CredentialSpec::oauth(OAuthSpec {
        client: OAuthClientMode::StaticClient {
            client_id: "static-client-id".to_owned(),
            client_secret: Some(SecretString::new("static-client-secret")),
        },
        discovery: DiscoveryMode::Explicit {
            authorization_endpoint: Url::parse("https://auth.example.com/authorize").unwrap(),
            token_endpoint: Url::parse("https://auth.example.com/token").unwrap(),
            resource: Some(Url::parse("https://api.example.com/v1").unwrap()),
        },
        scopes: vec!["openid".to_owned(), "email".to_owned()],
        redirect_uri: Url::parse("https://broker.example.com/auth/callback").unwrap(),
        pkce: true,
        extra_auth_params: BTreeMap::new(),
    })
}

fn oauth_dcr_spec() -> CredentialSpec {
    CredentialSpec::oauth(OAuthSpec {
        client: OAuthClientMode::DynamicRegistration {
            client_name: "oauth-broker".to_owned(),
        },
        discovery: DiscoveryMode::Resource {
            resource: Url::parse("https://resource.example.com/api").unwrap(),
        },
        scopes: vec!["read".to_owned()],
        redirect_uri: Url::parse("https://broker.example.com/auth/callback").unwrap(),
        pkce: true,
        extra_auth_params: BTreeMap::new(),
    })
}

fn build_dispenser(
    creds: BTreeMap<CredentialId, CredentialSpec>,
    store: Arc<MockStore>,
    oauth: Arc<MockOAuthClient>,
    clock: FakeClock,
) -> (TokenDispenser, CredentialLocks, LastErrors) {
    let locks = CredentialLocks::for_ids(creds.keys().cloned());
    let last_errors = LastErrors::new();
    let dispenser = TokenDispenser::new(
        Arc::new(creds),
        Duration::from_secs(300),
        store,
        oauth,
        Arc::new(clock),
        locks.clone(),
        last_errors.clone(),
    );
    (dispenser, locks, last_errors)
}

async fn spawn_router(app: Router) -> (Url, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let url = Url::parse(&format!("http://{addr}")).unwrap();
    (url, handle)
}

fn test_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap()
}

fn gateway_bearer_settings(secret: &str) -> ProxySettings {
    let token = GatewayToken::new(SecretString::new(secret)).unwrap();
    ProxySettings::new(GatewayAuthMode::Bearer(token))
}

// ============================================================================
// Part 1: TokenDispenser & SingleflightRefresher tests (L1 & L3)
// ============================================================================

#[tokio::test]
async fn static_credential_dispense_is_infallible_and_skips_store_and_oauth() {
    let bearer_id = CredentialId::new("static-bearer").unwrap();
    let custom_id = CredentialId::new("static-custom").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(
        bearer_id.clone(),
        CredentialSpec::Static(
            StaticSpec::new("bearer", SecretString::new("tok-static-123")).unwrap(),
        ),
    );
    creds.insert(
        custom_id.clone(),
        CredentialSpec::Static(
            StaticSpec::new("Token", SecretString::new("tok-custom-456")).unwrap(),
        ),
    );

    let store = Arc::new(MockStore::new());
    let oauth = Arc::new(MockOAuthClient::new());
    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let (dispenser, _, _) = build_dispenser(creds, store.clone(), oauth.clone(), clock);

    let h1 = dispenser.dispense(&bearer_id).await.unwrap();
    assert_eq!(format!("{h1:?}"), "[REDACTED]");
    let hv1 = h1.into_header_value();
    assert_eq!(hv1, "Bearer tok-static-123");
    assert!(hv1.is_sensitive());

    let h2 = dispenser.dispense(&custom_id).await.unwrap();
    assert_eq!(h2.into_header_value(), "Token tok-custom-456");

    assert_eq!(store.load_calls.load(Ordering::SeqCst), 0);
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 0);

    let missing = CredentialId::new("missing").unwrap();
    assert!(matches!(
        dispenser.dispense(&missing).await,
        Err(DispenseError::UnknownCredential(id)) if id == missing
    ));
}

#[tokio::test]
async fn fast_path_serves_fresh_and_unexpired_unrefreshable_tokens_without_locking() {
    let id = CredentialId::new("google").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(id.clone(), oauth_static_spec());

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let store = Arc::new(MockStore::new());
    let oauth = Arc::new(MockOAuthClient::new());
    let (dispenser, locks, last_errors) =
        build_dispenser(creds, store.clone(), oauth.clone(), clock.clone());

    assert!(matches!(
        dispenser.dispense(&id).await,
        Err(DispenseError::NotAuthorized { credential, .. }) if credential == id
    ));

    store
        .seed(
            &id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("fresh-tok"),
                    refresh_token: Some(SecretString::new("ref-tok")),
                    token_type: "bearer".to_owned(),
                    expires_at: Some(add_duration(clock.now(), Duration::from_secs(600))),
                    scopes: vec!["openid".to_owned()],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await;

    // Fast path must NOT block on the per-credential lock.
    let held_guard = locks.lock(&id).await.expect("lock exists");
    let header = dispenser.dispense(&id).await.unwrap();
    assert_eq!(header.into_header_value(), "Bearer fresh-tok");
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 0);
    drop(held_guard);

    // Expiring token WITHOUT refresh token is served until actual expiry.
    store
        .seed(
            &id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("pasted-tok"),
                    refresh_token: None,
                    token_type: String::new(),
                    expires_at: Some(add_duration(clock.now(), Duration::from_secs(100))),
                    scopes: vec![],
                }),
                registered_client: None,
                auth_server_metadata: None,
            },
        )
        .await;

    let hdr = dispenser.dispense(&id).await.unwrap();
    assert_eq!(hdr.into_header_value(), "Bearer pasted-tok");
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 0);

    // Advance to exact expiry -> ExpiredUnrefreshable -> RefreshUnavailable, zero LastErrors noise.
    clock.advance(Duration::from_secs(100));
    assert!(matches!(
        dispenser.dispense(&id).await,
        Err(DispenseError::RefreshUnavailable { credential, .. }) if credential == id
    ));
    assert!(last_errors.get(&id).is_none());
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn fake_clock_refresh_margin_triggers_and_adopts_rotated_refresh_token() {
    let id = CredentialId::new("slack").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(id.clone(), oauth_static_spec());

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let store = Arc::new(MockStore::new());
    store
        .seed(
            &id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("tok-v1"),
                    refresh_token: Some(SecretString::new("ref-v1")),
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(add_duration(clock.now(), Duration::from_secs(600))),
                    scopes: vec!["openid".to_owned()],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await;

    let oauth = Arc::new(MockOAuthClient::new());
    oauth.push_refresh(Ok(TokenSet {
        access_token: SecretString::new("tok-v2"),
        refresh_token: Some(SecretString::new("ref-v2-rotated")),
        token_type: "bearer".to_owned(),
        expires_at: Some(add_duration(clock.now(), Duration::from_secs(4200))),
        scopes: vec!["openid".to_owned(), "email".to_owned()],
    }));

    let (dispenser, _, last_errors) =
        build_dispenser(creds, store.clone(), oauth.clone(), clock.clone());
    last_errors.record(&id, "stale previous error");

    assert_eq!(
        dispenser.dispense(&id).await.unwrap().into_header_value(),
        "Bearer tok-v1"
    );
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 0);

    clock.advance(Duration::from_secs(299));
    assert_eq!(
        dispenser.dispense(&id).await.unwrap().into_header_value(),
        "Bearer tok-v1"
    );
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 0);

    // At t+300s (300s remaining == margin): triggers refresh and clears LastErrors.
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        dispenser.dispense(&id).await.unwrap().into_header_value(),
        "Bearer tok-v2"
    );
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 1);
    assert!(last_errors.get(&id).is_none());

    let req = oauth.last_refresh_req().expect("refresh request recorded");
    assert_eq!(req.client_id, "static-client-id");
    assert!(req.client_secret == Some(SecretString::new("static-client-secret")));
    assert!(req.refresh_token == SecretString::new("ref-v1"));
    assert!(req.scopes.is_empty());
    assert_eq!(
        req.resource.as_ref().map(Url::as_str),
        Some("https://api.example.com/v1")
    );

    let saved = store.load(&id).await.unwrap().unwrap().token.unwrap();
    assert!(saved.access_token == SecretString::new("tok-v2"));
    assert_eq!(saved.token_type, "Bearer");
    assert!(saved.refresh_token == Some(SecretString::new("ref-v2-rotated")));
    assert_eq!(saved.scopes, vec!["openid", "email"]);
}

#[tokio::test]
async fn singleflight_refresh_runs_exactly_once_for_10_concurrent_callers_and_preserves_unrotated_token(
) {
    let id = CredentialId::new("google").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(id.clone(), oauth_static_spec());

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let store = Arc::new(MockStore::new());
    store
        .seed(
            &id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("old-access"),
                    refresh_token: Some(SecretString::new("old-refresh")),
                    token_type: "bearer".to_owned(),
                    expires_at: Some(add_duration(clock.now(), Duration::from_secs(100))),
                    scopes: vec!["openid".to_owned()],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await;

    let refresh_started = Arc::new(Notify::new());
    let refresh_release = Arc::new(Notify::new());

    let mut oauth = MockOAuthClient::new();
    oauth.refresh_started = Some(Arc::clone(&refresh_started));
    oauth.refresh_release = Some(Arc::clone(&refresh_release));
    oauth.push_refresh(Ok(TokenSet {
        access_token: SecretString::new("fresh-access"),
        refresh_token: None,
        token_type: "bearer".to_owned(),
        expires_at: Some(add_duration(clock.now(), Duration::from_secs(3600))),
        scopes: Vec::new(),
    }));
    let oauth = Arc::new(oauth);

    let (dispenser, _, _) = build_dispenser(creds, store.clone(), oauth.clone(), clock);
    let dispenser = Arc::new(dispenser);

    let started_waiter = refresh_started.notified();
    tokio::pin!(started_waiter);

    let mut handles = Vec::with_capacity(10);
    for _ in 0..10 {
        let disp = Arc::clone(&dispenser);
        let cred_id = id.clone();
        handles.push(tokio::spawn(async move {
            disp.dispense(&cred_id).await.unwrap()
        }));
    }

    started_waiter.await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    refresh_release.notify_waiters();

    for handle in handles {
        let header = handle.await.unwrap();
        assert_eq!(header.into_header_value(), "Bearer fresh-access");
    }

    assert_eq!(
        oauth.refresh_calls.load(Ordering::SeqCst),
        1,
        "10 concurrent callers must trigger exactly 1 refresh_token call"
    );
    assert!(
        oauth
            .last_refresh_req()
            .expect("refresh request recorded")
            .scopes
            .is_empty(),
        "routine refresh must omit scope per RFC 6749 §6 / OAuth 2.1 §4.3"
    );

    let saved = store.load(&id).await.unwrap().unwrap().token.unwrap();
    assert!(saved.access_token == SecretString::new("fresh-access"));
    assert!(saved.refresh_token == Some(SecretString::new("old-refresh")));
    assert_eq!(saved.scopes, vec!["openid"]);
    assert_eq!(saved.token_type, "Bearer");
}

#[tokio::test]
async fn per_credential_locks_do_not_block_unrelated_credentials() {
    let cred_a = CredentialId::new("cred-a").unwrap();
    let cred_b = CredentialId::new("cred-b").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(cred_a.clone(), oauth_static_spec());
    creds.insert(cred_b.clone(), oauth_static_spec());

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let store = Arc::new(MockStore::new());
    store
        .seed(
            &cred_a,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("a-old"),
                    refresh_token: Some(SecretString::new("a-ref")),
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(add_duration(clock.now(), Duration::from_secs(60))),
                    scopes: vec![],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await;
    store
        .seed(
            &cred_b,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("b-fresh"),
                    refresh_token: Some(SecretString::new("b-ref")),
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(add_duration(clock.now(), Duration::from_secs(3600))),
                    scopes: vec![],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await;

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let mut oauth = MockOAuthClient::new();
    oauth.refresh_started = Some(Arc::clone(&started));
    oauth.refresh_release = Some(Arc::clone(&release));
    oauth.push_refresh(Ok(TokenSet {
        access_token: SecretString::new("a-new"),
        refresh_token: None,
        token_type: "Bearer".to_owned(),
        expires_at: Some(add_duration(clock.now(), Duration::from_secs(3600))),
        scopes: vec![],
    }));

    let (dispenser, _, _) = build_dispenser(creds, store, Arc::new(oauth), clock);
    let dispenser = Arc::new(dispenser);

    let started_waiter = started.notified();
    tokio::pin!(started_waiter);

    let task_a = {
        let disp = Arc::clone(&dispenser);
        let id = cred_a.clone();
        tokio::spawn(async move { disp.dispense(&id).await.unwrap() })
    };
    started_waiter.await;

    let hdr_b = dispenser.dispense(&cred_b).await.unwrap();
    assert_eq!(hdr_b.into_header_value(), "Bearer b-fresh");

    release.notify_waiters();
    let hdr_a = task_a.await.unwrap();
    assert_eq!(hdr_a.into_header_value(), "Bearer a-new");
}

#[tokio::test]
async fn invalid_grant_deletes_static_client_record_records_error_and_stops_retrying() {
    let id = CredentialId::new("google").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(id.clone(), oauth_static_spec());

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let store = Arc::new(MockStore::new());
    store
        .seed(
            &id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("secret-access-token"),
                    refresh_token: Some(SecretString::new("secret-refresh-token")),
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(add_duration(clock.now(), Duration::from_secs(60))),
                    scopes: vec![],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await;

    let oauth = Arc::new(MockOAuthClient::new());
    oauth.push_refresh(Err(OAuthError::InvalidGrant(
        "Token has been expired or revoked".to_owned(),
    )));

    let (dispenser, _, last_errors) = build_dispenser(creds, store.clone(), oauth.clone(), clock);

    let err = dispenser.dispense(&id).await.unwrap_err();
    match err {
        DispenseError::NotAuthorized { credential, reason } => {
            assert_eq!(credential, id);
            assert!(reason.contains("invalid_grant"));
            assert!(reason.contains("re-authorization"));
            assert!(!reason.contains("secret-access-token"));
            assert!(!reason.contains("secret-refresh-token"));
        }
        other => panic!("expected DispenseError::NotAuthorized, got {other:?}"),
    }

    assert!(store.load(&id).await.unwrap().is_none());
    let recorded = last_errors.get(&id).expect("last error recorded");
    assert!(recorded.contains("invalid_grant"));
    assert!(!recorded.contains("secret-access-token"));
    assert!(!recorded.contains("secret-refresh-token"));

    assert!(matches!(
        dispenser.dispense(&id).await,
        Err(DispenseError::NotAuthorized { .. })
    ));
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn invalid_grant_on_dcr_preserves_registered_client_and_metadata() {
    let id = CredentialId::new("notion").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(id.clone(), oauth_dcr_spec());

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let store = Arc::new(MockStore::new());
    let reg_client = RegisteredClient {
        client_id: "dcr-client-42".to_owned(),
        client_secret: Some(SecretString::new("dcr-client-secret")),
        redirect_uri: "https://broker.example.com/auth/callback".to_owned(),
        registered_at: clock.now(),
    };
    store
        .seed(
            &id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("dcr-access"),
                    refresh_token: Some(SecretString::new("dcr-refresh")),
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(add_duration(clock.now(), Duration::from_secs(60))),
                    scopes: vec!["read".to_owned()],
                }),
                registered_client: Some(reg_client.clone()),
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await;

    let oauth = Arc::new(MockOAuthClient::new());
    oauth.push_refresh(Err(OAuthError::InvalidGrant("revoked".to_owned())));

    let (dispenser, _, last_errors) = build_dispenser(creds, store.clone(), oauth.clone(), clock);

    assert!(matches!(
        dispenser.dispense(&id).await,
        Err(DispenseError::NotAuthorized { .. })
    ));
    assert!(last_errors.get(&id).unwrap().contains("invalid_grant"));

    let saved = store
        .load(&id)
        .await
        .unwrap()
        .expect("DCR record must remain stored");
    assert!(saved.token.is_none());
    assert_eq!(saved.registered_client.as_ref(), Some(&reg_client));
    assert_eq!(saved.auth_server_metadata, Some(sample_auth_meta()));

    assert!(matches!(
        dispenser.dispense(&id).await,
        Err(DispenseError::NotAuthorized { .. })
    ));
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn concurrent_invalid_grant_hits_upstream_only_once() {
    let id = CredentialId::new("google").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(id.clone(), oauth_static_spec());

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let store = Arc::new(MockStore::new());
    store
        .seed(
            &id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("tok"),
                    refresh_token: Some(SecretString::new("revoked-ref")),
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(add_duration(clock.now(), Duration::from_secs(30))),
                    scopes: vec![],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await;

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let mut oauth = MockOAuthClient::new();
    oauth.refresh_started = Some(Arc::clone(&started));
    oauth.refresh_release = Some(Arc::clone(&release));
    oauth.push_refresh(Err(OAuthError::InvalidGrant("revoked".to_owned())));
    let oauth = Arc::new(oauth);

    let (dispenser, _, _) = build_dispenser(creds, store, oauth.clone(), clock);
    let dispenser = Arc::new(dispenser);

    let started_waiter = started.notified();
    tokio::pin!(started_waiter);

    let mut handles = Vec::new();
    for _ in 0..6 {
        let disp = Arc::clone(&dispenser);
        let cred_id = id.clone();
        handles.push(tokio::spawn(async move { disp.dispense(&cred_id).await }));
    }

    started_waiter.await;
    for _ in 0..6 {
        tokio::task::yield_now().await;
    }
    release.notify_waiters();

    for handle in handles {
        assert!(matches!(
            handle.await.unwrap(),
            Err(DispenseError::NotAuthorized { .. })
        ));
    }
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn transient_refresh_failure_serves_unexpired_token_and_fails_once_expired() {
    let id = CredentialId::new("google").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(id.clone(), oauth_static_spec());

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let store = Arc::new(MockStore::new());
    store
        .seed(
            &id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("still-valid-tok"),
                    refresh_token: Some(SecretString::new("ref-tok")),
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(add_duration(clock.now(), Duration::from_secs(100))),
                    scopes: vec!["openid".to_owned()],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await;

    let oauth = Arc::new(MockOAuthClient::new());
    oauth.push_refresh(Err(OAuthError::transport(
        "token refresh",
        "connection reset",
    )));
    oauth.push_refresh(Err(OAuthError::HttpStatus {
        context: "token refresh".to_owned(),
        status: 503,
        body: "temporarily unavailable".to_owned(),
    }));
    oauth.push_refresh(Ok(TokenSet {
        access_token: SecretString::new("recovered-tok"),
        refresh_token: None,
        token_type: "Bearer".to_owned(),
        expires_at: Some(add_duration(clock.now(), Duration::from_secs(3600))),
        scopes: vec![],
    }));

    let (dispenser, _, last_errors) =
        build_dispenser(creds, store.clone(), oauth.clone(), clock.clone());

    let hdr = dispenser.dispense(&id).await.unwrap();
    assert_eq!(hdr.into_header_value(), "Bearer still-valid-tok");
    let err_msg = last_errors.get(&id).expect("proactive error recorded");
    assert!(err_msg.contains("connection reset"));
    assert!(!err_msg.contains("still-valid-tok"));
    assert!(!err_msg.contains("ref-tok"));

    clock.advance(Duration::from_secs(100));
    let err = dispenser.dispense(&id).await.unwrap_err();
    assert!(matches!(
        err,
        DispenseError::OAuth(OAuthError::HttpStatus { status: 503, .. })
    ));
    assert!(last_errors.get(&id).unwrap().contains("503"));

    let recovered = dispenser.dispense(&id).await.unwrap();
    assert_eq!(recovered.into_header_value(), "Bearer recovered-tok");
    assert!(last_errors.get(&id).is_none());
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn dcr_refresh_discovers_metadata_when_uncached_and_caches_it() {
    let id = CredentialId::new("notion").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(id.clone(), oauth_dcr_spec());

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let store = Arc::new(MockStore::new());
    store
        .seed(
            &id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("dcr-old"),
                    refresh_token: Some(SecretString::new("dcr-ref-1")),
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(add_duration(clock.now(), Duration::from_secs(50))),
                    scopes: vec!["read".to_owned()],
                }),
                registered_client: Some(RegisteredClient {
                    client_id: "dcr-client-99".to_owned(),
                    client_secret: Some(SecretString::new("dcr-secret-99")),
                    redirect_uri: "https://broker.example.com/auth/callback".to_owned(),
                    registered_at: DateTime::from_timestamp(1_699_999_000, 0).unwrap(),
                }),
                auth_server_metadata: None,
            },
        )
        .await;

    let oauth = Arc::new(MockOAuthClient::new());
    *oauth.prm.lock().unwrap() = Some(Ok(ProtectedResourceMetadata {
        resource: Url::parse("https://resource.example.com/api").unwrap(),
        authorization_servers: vec![Url::parse("https://auth.example.com").unwrap()],
        scopes_supported: vec!["read".to_owned()],
        bearer_methods_supported: vec!["header".to_owned()],
    }));
    oauth.push_refresh(Ok(TokenSet {
        access_token: SecretString::new("dcr-new-1"),
        refresh_token: Some(SecretString::new("dcr-ref-2")),
        token_type: "Bearer".to_owned(),
        expires_at: Some(add_duration(clock.now(), Duration::from_secs(500))),
        scopes: vec!["read".to_owned()],
    }));
    oauth.push_refresh(Ok(TokenSet {
        access_token: SecretString::new("dcr-new-2"),
        refresh_token: None,
        token_type: "Bearer".to_owned(),
        expires_at: Some(add_duration(clock.now(), Duration::from_secs(4000))),
        scopes: vec![],
    }));

    let (dispenser, _, _) = build_dispenser(creds, store.clone(), oauth.clone(), clock.clone());

    let h1 = dispenser.dispense(&id).await.unwrap();
    assert_eq!(h1.into_header_value(), "Bearer dcr-new-1");
    assert_eq!(oauth.discover_prm_calls.load(Ordering::SeqCst), 1);
    assert_eq!(oauth.discover_as_calls.load(Ordering::SeqCst), 1);
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 1);

    let req = oauth.last_refresh_req().unwrap();
    assert_eq!(req.client_id, "dcr-client-99");
    assert!(req.client_secret == Some(SecretString::new("dcr-secret-99")));
    assert!(req.scopes.is_empty());
    assert_eq!(
        req.resource.as_ref().map(Url::as_str),
        Some("https://resource.example.com/api")
    );

    clock.advance(Duration::from_secs(300));
    let h2 = dispenser.dispense(&id).await.unwrap();
    assert_eq!(h2.into_header_value(), "Bearer dcr-new-2");
    assert_eq!(oauth.discover_prm_calls.load(Ordering::SeqCst), 1);
    assert_eq!(oauth.discover_as_calls.load(Ordering::SeqCst), 1);
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn dcr_without_registered_client_serves_unexpired_and_fails_when_expired() {
    let id = CredentialId::new("notion").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(id.clone(), oauth_dcr_spec());

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let store = Arc::new(MockStore::new());
    store
        .seed(
            &id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("orphan-dcr-tok"),
                    refresh_token: Some(SecretString::new("orphan-dcr-ref")),
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(add_duration(clock.now(), Duration::from_secs(60))),
                    scopes: vec![],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await;

    let oauth = Arc::new(MockOAuthClient::new());
    let (dispenser, _, last_errors) = build_dispenser(creds, store, oauth.clone(), clock.clone());

    let hdr = dispenser.dispense(&id).await.unwrap();
    assert_eq!(hdr.into_header_value(), "Bearer orphan-dcr-tok");
    assert!(last_errors
        .get(&id)
        .unwrap()
        .contains("no dynamically registered OAuth client"));

    clock.advance(Duration::from_secs(60));
    assert!(matches!(
        dispenser.dispense(&id).await,
        Err(DispenseError::RefreshUnavailable { credential, .. }) if credential == id
    ));
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn explicit_discovery_overrides_stale_cached_token_endpoint_and_rejects_invalid_header() {
    let id = CredentialId::new("custom").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(
        id.clone(),
        CredentialSpec::oauth(OAuthSpec {
            client: OAuthClientMode::StaticClient {
                client_id: "cid".to_owned(),
                client_secret: None,
            },
            discovery: DiscoveryMode::Explicit {
                authorization_endpoint: Url::parse("https://new.example.com/authorize").unwrap(),
                token_endpoint: Url::parse("https://new.example.com/token").unwrap(),
                resource: None,
            },
            scopes: vec![],
            redirect_uri: Url::parse("https://broker.example.com/auth/callback").unwrap(),
            pkce: true,
            extra_auth_params: BTreeMap::new(),
        }),
    );

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let store = Arc::new(MockStore::new());
    store
        .seed(
            &id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("good-old-tok"),
                    refresh_token: Some(SecretString::new("ref-tok")),
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(add_duration(clock.now(), Duration::from_secs(60))),
                    scopes: vec![],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await;

    let oauth = Arc::new(MockOAuthClient::new());
    oauth.push_refresh(Ok(TokenSet {
        access_token: SecretString::new("poisoned\r\ntoken"),
        refresh_token: None,
        token_type: "Bearer".to_owned(),
        expires_at: Some(add_duration(clock.now(), Duration::from_secs(3600))),
        scopes: vec![],
    }));

    let (dispenser, _, last_errors) = build_dispenser(creds, store.clone(), oauth.clone(), clock);

    let err = dispenser.dispense(&id).await.unwrap_err();
    assert!(matches!(err, DispenseError::InvalidHeader { .. }));

    assert_eq!(
        oauth.last_refresh_req().unwrap().token_endpoint.as_str(),
        "https://new.example.com/token"
    );
    assert_eq!(oauth.discover_as_calls.load(Ordering::SeqCst), 0);

    let saved = store.load(&id).await.unwrap().unwrap().token.unwrap();
    assert!(saved.access_token == SecretString::new("good-old-tok"));
    let recorded = last_errors.get(&id).unwrap();
    assert!(!recorded.contains("poisoned"));
}

#[tokio::test]
async fn discovery_failure_during_refresh_serves_unexpired_and_fails_when_expired() {
    let id = CredentialId::new("issuer-cred").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(
        id.clone(),
        CredentialSpec::oauth(OAuthSpec {
            client: OAuthClientMode::StaticClient {
                client_id: "cid".to_owned(),
                client_secret: None,
            },
            discovery: DiscoveryMode::Issuer {
                auth_server: Url::parse("https://auth.example.com").unwrap(),
                resource: None,
            },
            scopes: vec!["openid".to_owned()],
            redirect_uri: Url::parse("https://broker.example.com/auth/callback").unwrap(),
            pkce: true,
            extra_auth_params: BTreeMap::new(),
        }),
    );

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let store = Arc::new(MockStore::new());
    store
        .seed(
            &id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("still-good-tok"),
                    refresh_token: Some(SecretString::new("ref-tok")),
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(add_duration(clock.now(), Duration::from_secs(60))),
                    scopes: vec![],
                }),
                registered_client: None,
                auth_server_metadata: None,
            },
        )
        .await;

    let oauth = Arc::new(MockOAuthClient::new());
    *oauth.auth_meta.lock().unwrap() = Some(Err(OAuthError::Discovery(
        "metadata endpoint unreachable".to_owned(),
    )));

    let (dispenser, _, last_errors) = build_dispenser(creds, store, oauth.clone(), clock.clone());

    let hdr = dispenser.dispense(&id).await.unwrap();
    assert_eq!(hdr.into_header_value(), "Bearer still-good-tok");
    assert!(last_errors
        .get(&id)
        .unwrap()
        .contains("metadata endpoint unreachable"));
    assert_eq!(oauth.discover_as_calls.load(Ordering::SeqCst), 1);

    clock.advance(Duration::from_secs(60));
    let err = dispenser.dispense(&id).await.unwrap_err();
    assert!(matches!(
        err,
        DispenseError::OAuth(OAuthError::Discovery(_))
    ));
    assert_eq!(oauth.discover_as_calls.load(Ordering::SeqCst), 2);
}

// ============================================================================
// Part 2: Live Streaming HTTP & SSE Reverse Proxy Tests (L4, S1, S2)
// ============================================================================

#[derive(Clone, Debug)]
struct CapturedRequest {
    method: Method,
    uri: String,
    headers: HeaderMap,
    body: Bytes,
}

async fn echo_upstream(
    State(log): State<Arc<Mutex<Vec<CapturedRequest>>>>,
    req: Request<Body>,
) -> Response {
    let method = req.method().clone();
    let uri = req.uri().to_string();
    let headers = req.headers().clone();
    let body = req.into_body().collect().await.unwrap().to_bytes();

    let auth_echo = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("<none>")
        .to_owned();

    log.lock().unwrap().push(CapturedRequest {
        method,
        uri: uri.clone(),
        headers,
        body: body.clone(),
    });

    Response::builder()
        .status(StatusCode::OK)
        .header("x-upstream-uri", uri)
        .header("x-seen-auth", auth_echo)
        .body(Body::from(body))
        .unwrap()
}

#[tokio::test]
async fn gateway_auth_enforces_bearer_token_and_rejects_missing_wrong_or_duplicate_headers() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let upstream_app = Router::new()
        .fallback(any(echo_upstream))
        .with_state(Arc::clone(&captured));
    let (upstream_url, upstream_handle) = spawn_router(upstream_app).await;

    let cred_id = CredentialId::new("svc").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(
        cred_id.clone(),
        CredentialSpec::Static(
            StaticSpec::new("Bearer", SecretString::new("upstream-secret-tok")).unwrap(),
        ),
    );
    let (dispenser, _, _) = build_dispenser(
        creds,
        Arc::new(MockStore::new()),
        Arc::new(MockOAuthClient::new()),
        FakeClock::from_timestamp_secs(1_700_000_000),
    );
    let routes = RouteTable::new(vec![RouteSpec::new(
        RoutePrefix::new("/svc").unwrap(),
        cred_id,
        upstream_url.clone(),
        vec![],
        true,
    )
    .unwrap()])
    .unwrap();

    let app = build_router(
        Arc::new(dispenser),
        gateway_bearer_settings("gateway-secret-xyz"),
        routes.clone(),
    )
    .unwrap();

    // 1. Missing Authorization -> 401, strictly NO WWW-Authenticate.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/svc/ping")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(!resp.headers().contains_key(WWW_AUTHENTICATE));
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&body);
    assert!(!text.contains("gateway-secret-xyz"));
    assert!(!text.contains("upstream-secret-tok"));

    // 2. Wrong Bearer token -> 401, no WWW-Authenticate.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/svc/ping")
                .header(AUTHORIZATION, "Bearer wrong-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(!resp.headers().contains_key(WWW_AUTHENTICATE));

    // 3. Duplicate Authorization headers (even both valid!) -> 401, no WWW-Authenticate.
    let mut dup_req = Request::builder()
        .uri("/svc/ping")
        .body(Body::empty())
        .unwrap();
    dup_req.headers_mut().append(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer gateway-secret-xyz"),
    );
    dup_req.headers_mut().append(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer gateway-secret-xyz"),
    );
    let resp = app.clone().oneshot(dup_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(!resp.headers().contains_key(WWW_AUTHENTICATE));
    assert!(
        captured.lock().unwrap().is_empty(),
        "rejected requests must never reach upstream"
    );

    // 4. Valid Bearer token -> 200 OK, upstream receives swapped upstream token!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/svc/ping")
                .header(AUTHORIZATION, "Bearer gateway-secret-xyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("x-seen-auth").unwrap(),
        "Bearer upstream-secret-tok"
    );

    // 5. Unauthenticated mode allows requests without inbound Authorization header.
    let cred_id2 = CredentialId::new("svc").unwrap();
    let mut creds2 = BTreeMap::new();
    creds2.insert(
        cred_id2,
        CredentialSpec::Static(
            StaticSpec::new("Bearer", SecretString::new("upstream-unauth-mode")).unwrap(),
        ),
    );
    let (dispenser2, _, _) = build_dispenser(
        creds2,
        Arc::new(MockStore::new()),
        Arc::new(MockOAuthClient::new()),
        FakeClock::from_timestamp_secs(1_700_000_000),
    );
    let unauth_app = build_router(
        Arc::new(dispenser2),
        ProxySettings::new(GatewayAuthMode::Unauthenticated),
        routes,
    )
    .unwrap();
    let resp = unauth_app
        .oneshot(
            Request::builder()
                .uri("/svc/ping")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("x-seen-auth").unwrap(),
        "Bearer upstream-unauth-mode"
    );

    upstream_handle.abort();
}

#[tokio::test]
async fn health_probes_are_unauthenticated_and_token_or_auth_endpoints_return_404() {
    let cred_id = CredentialId::new("svc").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(
        cred_id.clone(),
        CredentialSpec::Static(StaticSpec::new("Bearer", SecretString::new("tok")).unwrap()),
    );
    let (dispenser, _, _) = build_dispenser(
        creds,
        Arc::new(MockStore::new()),
        Arc::new(MockOAuthClient::new()),
        FakeClock::from_timestamp_secs(1_700_000_000),
    );
    let routes = RouteTable::new(vec![RouteSpec::new(
        RoutePrefix::new("/svc").unwrap(),
        cred_id,
        Url::parse("http://127.0.0.1:1").unwrap(),
        vec![],
        true,
    )
    .unwrap()])
    .unwrap();

    let app = build_router(
        Arc::new(dispenser),
        gateway_bearer_settings("gw-secret"),
        routes,
    )
    .unwrap();

    // /_healthz and /healthz return 200 OK without gateway Authorization header.
    for path in ["/_healthz", "/healthz"] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path {path} must return 200");
    }

    // /auth/callback and /token/foo do not exist on proxy listener:
    // unauthenticated -> 401 (no WWW-Authenticate); authenticated -> 404 (no WWW-Authenticate).
    for path in ["/auth/callback", "/token/foo", "/token/svc"] {
        let unauth_resp = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);
        assert!(!unauth_resp.headers().contains_key(WWW_AUTHENTICATE));

        let auth_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(AUTHORIZATION, "Bearer gw-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            auth_resp.status(),
            StatusCode::NOT_FOUND,
            "path {path} must return 404"
        );
        assert!(!auth_resp.headers().contains_key(WWW_AUTHENTICATE));
    }
}

#[tokio::test]
async fn route_resolution_exact_subpath_query_longest_prefix_sibling_and_traversal() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let upstream_app = Router::new()
        .fallback(any(echo_upstream))
        .with_state(Arc::clone(&captured));
    let (upstream_url, upstream_handle) = spawn_router(upstream_app).await;

    let base_cred = CredentialId::new("base").unwrap();
    let admin_cred = CredentialId::new("admin").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(
        base_cred.clone(),
        CredentialSpec::Static(StaticSpec::new("Bearer", SecretString::new("base-tok")).unwrap()),
    );
    creds.insert(
        admin_cred.clone(),
        CredentialSpec::Static(StaticSpec::new("Bearer", SecretString::new("admin-tok")).unwrap()),
    );

    let (dispenser, _, _) = build_dispenser(
        creds,
        Arc::new(MockStore::new()),
        Arc::new(MockOAuthClient::new()),
        FakeClock::from_timestamp_secs(1_700_000_000),
    );

    let base_upstream = upstream_url.join("/v1/base").unwrap();
    let admin_upstream = upstream_url.join("/v2/admin/").unwrap();
    let routes = RouteTable::new(vec![
        RouteSpec::new(
            RoutePrefix::new("/api").unwrap(),
            base_cred,
            base_upstream,
            vec![],
            true,
        )
        .unwrap(),
        RouteSpec::new(
            RoutePrefix::new("/api/admin").unwrap(),
            admin_cred,
            admin_upstream,
            vec![],
            true,
        )
        .unwrap(),
    ])
    .unwrap();

    let app = build_router(
        Arc::new(dispenser),
        ProxySettings::new(GatewayAuthMode::Unauthenticated),
        routes,
    )
    .unwrap();

    // 1. Exact prefix match.
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/api").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-upstream-uri").unwrap(), "/v1/base");
    assert_eq!(
        resp.headers().get("x-seen-auth").unwrap(),
        "Bearer base-tok"
    );

    // 2. Subpath + query string preserved.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/items/42?expand=true&tag=a%20b")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("x-upstream-uri").unwrap(),
        "/v1/base/items/42?expand=true&tag=a%20b"
    );
    assert_eq!(
        resp.headers().get("x-seen-auth").unwrap(),
        "Bearer base-tok"
    );

    // 3. Longest-prefix wins (/api/admin/users hits admin_cred, double-slash-free).
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/users?limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("x-upstream-uri").unwrap(),
        "/v2/admin/users?limit=10"
    );
    assert_eq!(
        resp.headers().get("x-seen-auth").unwrap(),
        "Bearer admin-tok"
    );

    // 4. Sibling prefix and traversal attempts all return 404 without hitting upstream.
    let before_count = captured.lock().unwrap().len();
    for bad_uri in [
        "/apiv2/items",
        "/api-extra",
        "/api/../secret",
        "/api/..%2Fsecret",
        "/api/%2e%2e/secret",
        "/api/./secret",
        "/api/%5c..%5csecret",
    ] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(bad_uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "URI '{bad_uri}' must be rejected with 404"
        );
        assert!(!resp.headers().contains_key(WWW_AUTHENTICATE));
    }
    assert_eq!(captured.lock().unwrap().len(), before_count);

    upstream_handle.abort();
}

#[tokio::test]
async fn true_sse_incremental_streaming_flushes_event_1_before_event_2_is_sent() {
    let send_second_gate = Arc::new(Notify::new());
    let gate_for_upstream = Arc::clone(&send_second_gate);
    let upstream_seen_auth = Arc::new(Mutex::new(None::<String>));
    let auth_for_upstream = Arc::clone(&upstream_seen_auth);

    let upstream_app = Router::new().route(
        "/events",
        get(move |req: Request<Body>| {
            let gate = Arc::clone(&gate_for_upstream);
            let auth_slot = Arc::clone(&auth_for_upstream);
            async move {
                *auth_slot.lock().unwrap() = req
                    .headers()
                    .get(AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);

                let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                tokio::spawn(async move {
                    tx.send(Ok(Bytes::from_static(b"data: event-1\n\n")))
                        .await
                        .unwrap();
                    // Hold stream open until test explicitly confirms event-1 arrived at client!
                    gate.notified().await;
                    tx.send(Ok(Bytes::from_static(b"data: event-2\n\n")))
                        .await
                        .unwrap();
                });

                let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|item| (item, rx))
                });
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .header("cache-control", "no-cache")
                    .body(Body::from_stream(stream))
                    .unwrap()
            }
        }),
    );
    let (upstream_url, upstream_handle) = spawn_router(upstream_app).await;

    let cred_id = CredentialId::new("sse-cred").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(
        cred_id.clone(),
        CredentialSpec::Static(
            StaticSpec::new("Bearer", SecretString::new("sse-upstream-token")).unwrap(),
        ),
    );
    let (dispenser, _, _) = build_dispenser(
        creds,
        Arc::new(MockStore::new()),
        Arc::new(MockOAuthClient::new()),
        FakeClock::from_timestamp_secs(1_700_000_000),
    );
    let routes = RouteTable::new(vec![RouteSpec::new(
        RoutePrefix::new("/stream").unwrap(),
        cred_id,
        upstream_url,
        vec![],
        true,
    )
    .unwrap()])
    .unwrap();

    // Serve real proxy over TCP with request_timeout = None (SSE-safe).
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut settings = gateway_bearer_settings("sse-gateway-tok");
    settings.request_timeout = None;

    let proxy_handle = tokio::spawn(serve(
        proxy_listener,
        Arc::new(dispenser),
        settings,
        routes,
        shutdown_rx,
    ));

    let client = test_http_client();
    let resp = client
        .get(format!("http://{proxy_addr}/stream/events"))
        .header(AUTHORIZATION, "Bearer sse-gateway-tok")
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "text/event-stream"
    );

    let mut stream = resp.bytes_stream();

    // Event 1 MUST arrive BEFORE we notify `send_second_gate`!
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !buf.ends_with(b"\n\n") {
            let chunk = stream
                .next()
                .await
                .expect("stream closed before event-1")
                .expect("chunk read error");
            buf.extend_from_slice(&chunk);
        }
    })
    .await
    .expect("event-1 must flush incrementally before upstream closes stream");
    assert_eq!(buf, b"data: event-1\n\n");

    // Verify upstream saw the swapped token, never the gateway token.
    assert_eq!(
        upstream_seen_auth.lock().unwrap().as_deref(),
        Some("Bearer sse-upstream-token")
    );

    // Now release event 2 and close upstream stream.
    send_second_gate.notify_one();

    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(chunk) = stream.next().await {
            rest.extend_from_slice(&chunk.unwrap());
        }
    })
    .await
    .expect("event-2 and EOF must arrive cleanly");
    assert_eq!(rest, b"data: event-2\n\n");

    // Graceful shutdown of serve().
    shutdown_tx.send(true).unwrap();
    proxy_handle.await.unwrap().unwrap();
    upstream_handle.abort();
}

#[tokio::test]
async fn streaming_and_fixed_length_request_bodies_and_get_without_chunked_te() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let chunk1_received = Arc::new(Notify::new());
    let chunk1_for_upstream = Arc::clone(&chunk1_received);

    let upstream_app = Router::new()
        .route("/echo", any(echo_upstream))
        .route(
            "/stream-in",
            post(move |req: Request<Body>| {
                let notify = Arc::clone(&chunk1_for_upstream);
                async move {
                    let mut stream = req.into_body().into_data_stream();
                    let mut total = Vec::new();
                    let mut signaled = false;
                    while let Some(chunk) = stream.next().await {
                        let bytes = chunk.unwrap();
                        if !bytes.is_empty() {
                            total.extend_from_slice(&bytes);
                            if !signaled && total.starts_with(b"part-one-") {
                                signaled = true;
                                notify.notify_one();
                            }
                        }
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Body::from(total))
                        .unwrap()
                }
            }),
        )
        .with_state(Arc::clone(&captured));
    let (upstream_url, upstream_handle) = spawn_router(upstream_app).await;

    let cred_id = CredentialId::new("rpc").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(
        cred_id.clone(),
        CredentialSpec::Static(StaticSpec::new("Bearer", SecretString::new("rpc-tok")).unwrap()),
    );
    let (dispenser, _, _) = build_dispenser(
        creds,
        Arc::new(MockStore::new()),
        Arc::new(MockOAuthClient::new()),
        FakeClock::from_timestamp_secs(1_700_000_000),
    );
    let routes = RouteTable::new(vec![RouteSpec::new(
        RoutePrefix::new("/rpc").unwrap(),
        cred_id,
        upstream_url,
        vec![],
        true,
    )
    .unwrap()])
    .unwrap();

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let proxy_handle = tokio::spawn(serve(
        proxy_listener,
        Arc::new(dispenser),
        ProxySettings::new(GatewayAuthMode::Unauthenticated),
        routes,
        shutdown_rx,
    ));

    let client = test_http_client();

    // 1. Empty GET -> must NOT attach Transfer-Encoding: chunked.
    let resp = client
        .get(format!("http://{proxy_addr}/rpc/echo"))
        .header("user-agent", "custom-client/1.0")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    {
        let log = captured.lock().unwrap();
        let last = log.last().unwrap();
        assert_eq!(last.method, Method::GET);
        assert_eq!(last.uri, "/echo");
        assert!(!last.headers.contains_key(TRANSFER_ENCODING));
        let uas: Vec<_> = last.headers.get_all("user-agent").iter().collect();
        assert_eq!(uas, vec!["custom-client/1.0"]);
    }

    // 2. Fixed-length JSON-RPC POST -> preserves exact Content-Length while streaming.
    let json_rpc = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let resp = client
        .post(format!("http://{proxy_addr}/rpc/echo"))
        .header("content-type", "application/json")
        .body(Bytes::from_static(json_rpc))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), json_rpc);
    {
        let log = captured.lock().unwrap();
        let last = log.last().unwrap();
        assert_eq!(last.method, Method::POST);
        assert_eq!(last.uri, "/echo");
        assert_eq!(
            last.headers.get(CONTENT_LENGTH).unwrap(),
            json_rpc.len().to_string().as_str()
        );
        assert!(!last.headers.contains_key(TRANSFER_ENCODING));
        assert_eq!(last.body.as_ref(), json_rpc);
    }

    // 3. Empty POST -> arrives with Content-Length: 0 cleanly.
    let resp = client
        .post(format!("http://{proxy_addr}/rpc/echo"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    {
        let log = captured.lock().unwrap();
        let last = log.last().unwrap();
        assert_eq!(last.method, Method::POST);
        assert!(last.body.is_empty());
    }

    // 4. Chunked streaming POST body -> upstream MUST receive part-one BEFORE client sends part-two!
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let waiter = Arc::clone(&chunk1_received).notified_owned();
    let sender_task = tokio::spawn(async move {
        tx.send(Ok(Bytes::from_static(b"part-one-"))).await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), waiter)
            .await
            .expect("upstream must receive part-one before request stream closes");
        tx.send(Ok(Bytes::from_static(b"part-two"))).await.unwrap();
    });
    let req_stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let resp = client
        .post(format!("http://{proxy_addr}/rpc/stream-in"))
        .body(reqwest::Body::wrap_stream(req_stream))
        .send()
        .await
        .unwrap();
    sender_task.await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"part-one-part-two");

    shutdown_tx.send(true).unwrap();
    proxy_handle.await.unwrap().unwrap();
    upstream_handle.abort();
}

#[tokio::test]
async fn header_sanitization_extra_headers_www_authenticate_stripping_and_no_redirect_follow() {
    // Second upstream that MUST NEVER be contacted by a redirected proxy request.
    let redirect_target_hits = Arc::new(AtomicUsize::new(0));
    let hits_for_target = Arc::clone(&redirect_target_hits);
    let target_app = Router::new().fallback(any(move || {
        let hits = Arc::clone(&hits_for_target);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            StatusCode::OK
        }
    }));
    let (redirect_target_url, redirect_target_handle) = spawn_router(target_app).await;
    let redirect_dest = redirect_target_url.join("/stolen").unwrap().to_string();

    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_for_headers = Arc::clone(&captured);
    let dest_for_redirect = redirect_dest.clone();

    let upstream_app = Router::new()
        .route(
            "/inspect",
            get(move |req: Request<Body>| {
                let cap = Arc::clone(&captured_for_headers);
                async move {
                    cap.lock().unwrap().push(CapturedRequest {
                        method: req.method().clone(),
                        uri: req.uri().to_string(),
                        headers: req.headers().clone(),
                        body: Bytes::new(),
                    });
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(WWW_AUTHENTICATE, "Bearer realm=\"upstream-200\"")
                        .header(CONNECTION, "X-Resp-Hop")
                        .header("x-resp-hop", "must-be-stripped")
                        .header("x-keep-me", "visible")
                        .body(Body::from("ok"))
                        .unwrap()
                }
            }),
        )
        .route(
            "/unauth",
            get(|| async {
                Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(
                        WWW_AUTHENTICATE,
                        "Bearer resource_metadata=\"https://upstream/.well-known/oauth-protected-resource\"",
                    )
                    .body(Body::from("upstream 401"))
                    .unwrap()
            }),
        )
        .route(
            "/redirect",
            get(move || {
                let dest = dest_for_redirect.clone();
                async move {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(LOCATION, dest)
                        .body(Body::empty())
                        .unwrap()
                }
            }),
        );
    let (upstream_url, upstream_handle) = spawn_router(upstream_app).await;

    let cred_id = CredentialId::new("api").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(
        cred_id.clone(),
        CredentialSpec::Static(
            StaticSpec::new("Bearer", SecretString::new("real-upstream-secret")).unwrap(),
        ),
    );
    let (dispenser, _, _) = build_dispenser(
        creds,
        Arc::new(MockStore::new()),
        Arc::new(MockOAuthClient::new()),
        FakeClock::from_timestamp_secs(1_700_000_000),
    );

    let extra_headers = vec![
        (
            HeaderName::from_static("x-api-version"),
            HeaderValue::from_static("2026-01"),
        ),
        (
            HeaderName::from_static("x-tenant"),
            HeaderValue::from_static("prod"),
        ),
    ];

    let routes = RouteTable::new(vec![
        RouteSpec::new(
            RoutePrefix::new("/strip").unwrap(),
            cred_id.clone(),
            upstream_url.clone(),
            extra_headers,
            true,
        )
        .unwrap(),
        RouteSpec::new(
            RoutePrefix::new("/preserve").unwrap(),
            cred_id,
            upstream_url,
            vec![],
            false,
        )
        .unwrap(),
    ])
    .unwrap();

    let app = build_router(
        Arc::new(dispenser),
        gateway_bearer_settings("client-gateway-secret"),
        routes,
    )
    .unwrap();

    // 1. Inspect outbound headers, extra_headers override, hop-by-hop stripping, and 200 WWW-Authenticate stripping.
    let req = Request::builder()
        .uri("/strip/inspect")
        .header(AUTHORIZATION, "Bearer client-gateway-secret")
        .header(CONNECTION, "keep-alive, X-Client-Hop")
        .header("x-client-hop", "should-disappear")
        .header("keep-alive", "timeout=5")
        .header("proxy-authorization", "Basic should-disappear")
        .header("te", "trailers")
        .header("x-tenant", "client-spoofed")
        .header("x-forwarded-client-hdr", "preserved")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        !resp.headers().contains_key(WWW_AUTHENTICATE),
        "WWW-Authenticate must be stripped on 200 OK when strip_www_authenticate = true"
    );
    assert!(!resp.headers().contains_key(CONNECTION));
    assert!(!resp.headers().contains_key("x-resp-hop"));
    assert_eq!(resp.headers().get("x-keep-me").unwrap(), "visible");

    {
        let log = captured.lock().unwrap();
        let req_seen = log.last().unwrap();
        assert_eq!(
            req_seen.headers.get(AUTHORIZATION).unwrap(),
            "Bearer real-upstream-secret"
        );
        assert_eq!(req_seen.headers.get("x-api-version").unwrap(), "2026-01");
        assert_eq!(req_seen.headers.get("x-tenant").unwrap(), "prod");
        assert_eq!(
            req_seen.headers.get("x-forwarded-client-hdr").unwrap(),
            "preserved"
        );
        for stripped in [
            "x-client-hop",
            "keep-alive",
            "proxy-authorization",
            "te",
            "connection",
        ] {
            assert!(
                !req_seen.headers.contains_key(stripped),
                "inbound hop-by-hop header '{stripped}' must not reach upstream"
            );
        }
    }

    // 2. Upstream 401 with WWW-Authenticate: stripped when true, preserved when false.
    let resp_stripped = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/strip/unauth")
                .header(AUTHORIZATION, "Bearer client-gateway-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_stripped.status(), StatusCode::UNAUTHORIZED);
    assert!(!resp_stripped.headers().contains_key(WWW_AUTHENTICATE));

    let resp_preserved = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/preserve/unauth")
                .header(AUTHORIZATION, "Bearer client-gateway-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_preserved.status(), StatusCode::UNAUTHORIZED);
    assert!(resp_preserved.headers().contains_key(WWW_AUTHENTICATE));

    // 3. Upstream 302 redirect forwarded verbatim WITHOUT following (zero hits to redirect target!).
    let resp_redir = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/strip/redirect")
                .header(AUTHORIZATION, "Bearer client-gateway-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_redir.status(), StatusCode::FOUND);
    assert_eq!(
        resp_redir.headers().get(LOCATION).unwrap(),
        redirect_dest.as_str()
    );
    assert_eq!(
        redirect_target_hits.load(Ordering::SeqCst),
        0,
        "proxy must NEVER follow upstream redirects"
    );

    upstream_handle.abort();
    redirect_target_handle.abort();
}

#[tokio::test]
async fn proxy_error_mapping_and_transparent_oauth_refresh_never_emit_www_authenticate() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let upstream_app = Router::new()
        .route("/ok", any(echo_upstream))
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(400)).await;
                StatusCode::OK
            }),
        )
        .with_state(Arc::clone(&captured));
    let (upstream_url, upstream_handle) = spawn_router(upstream_app).await;

    let oauth_id = CredentialId::new("oauth-svc").unwrap();
    let mut creds = BTreeMap::new();
    creds.insert(oauth_id.clone(), oauth_static_spec());

    let clock = FakeClock::from_timestamp_secs(1_700_000_000);
    let store = Arc::new(MockStore::new());
    let oauth = Arc::new(MockOAuthClient::new());
    let (dispenser, _, _) = build_dispenser(creds, store.clone(), oauth.clone(), clock.clone());

    let routes = RouteTable::new(vec![
        RouteSpec::new(
            RoutePrefix::new("/svc").unwrap(),
            oauth_id.clone(),
            upstream_url,
            vec![],
            true,
        )
        .unwrap(),
        RouteSpec::new(
            RoutePrefix::new("/dead").unwrap(),
            oauth_id.clone(),
            Url::parse("http://127.0.0.1:1").unwrap(),
            vec![],
            true,
        )
        .unwrap(),
    ])
    .unwrap();

    let mut settings = ProxySettings::new(GatewayAuthMode::Unauthenticated);
    settings.request_timeout = Some(Duration::from_millis(100));
    let client = build_upstream_client(&settings).unwrap();
    let app = build_router_with_client(Arc::new(dispenser), settings, routes, client);

    // 0. CONNECT method -> 400 Bad Request, no WWW-Authenticate.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::CONNECT)
                .uri("/svc/ok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(!resp.headers().contains_key(WWW_AUTHENTICATE));

    // 1. NotAuthorized -> 401, no WWW-Authenticate.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/svc/ok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(!resp.headers().contains_key(WWW_AUTHENTICATE));

    // 2. Expired unrefreshable -> RefreshUnavailable -> 401, no WWW-Authenticate.
    store
        .seed(
            &oauth_id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("expired-tok"),
                    refresh_token: None,
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(clock.now()),
                    scopes: vec![],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/svc/ok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(!resp.headers().contains_key(WWW_AUTHENTICATE));

    // 3. Expired refreshable with upstream OAuth failure -> 502 Bad Gateway, no WWW-Authenticate.
    store
        .seed(
            &oauth_id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("expired-tok"),
                    refresh_token: Some(SecretString::new("ref-tok")),
                    token_type: "Bearer".to_owned(),
                    expires_at: Some(clock.now()),
                    scopes: vec![],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await;
    oauth.push_refresh(Err(OAuthError::HttpStatus {
        context: "token refresh".to_owned(),
        status: 503,
        body: "upstream oauth down".to_owned(),
    }));
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/svc/ok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert!(!resp.headers().contains_key(WWW_AUTHENTICATE));

    // 4. Store failure -> 503 Service Unavailable, no WWW-Authenticate.
    store.set_fail_loads(Some("vault disk full"));
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/svc/ok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!resp.headers().contains_key(WWW_AUTHENTICATE));
    store.set_fail_loads(None);

    // 5. Transparent OAuth refresh inside proxy -> upstream receives fresh token!
    oauth.push_refresh(Ok(TokenSet {
        access_token: SecretString::new("refreshed-live-tok"),
        refresh_token: Some(SecretString::new("ref-tok-2")),
        token_type: "Bearer".to_owned(),
        expires_at: Some(add_duration(clock.now(), Duration::from_secs(3600))),
        scopes: vec![],
    }));
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/svc/ok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("x-seen-auth").unwrap(),
        "Bearer refreshed-live-tok"
    );

    // 6. Upstream timeout -> 504 Gateway Timeout, no WWW-Authenticate.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/svc/slow")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
    assert!(!resp.headers().contains_key(WWW_AUTHENTICATE));

    // 7. Upstream transport failure -> 502 Bad Gateway, no WWW-Authenticate.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/dead/ping")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert!(!resp.headers().contains_key(WWW_AUTHENTICATE));

    upstream_handle.abort();
}
