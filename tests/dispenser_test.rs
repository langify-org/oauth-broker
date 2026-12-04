use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Duration};
use tokio::sync::{Notify, RwLock};
use url::Url;

use oauth_broker::dispenser::TokenDispenser;
use oauth_broker::kernel::{
    AuthServerMetadata, CredentialId, CredentialLocks, CredentialSpec, DiscoveryMode,
    DispenseError, FakeClock, LastErrors, OAuthClientMode, OAuthError, OAuthSpec,
    ProtectedResourceMetadata, RegisteredClient, SecretString, StaticSpec, StoreError,
    StoredRecord, TokenSet,
};
use oauth_broker::protocol::{
    ClientRegistrationRequest, OAuthClient, TokenExchangeRequest, TokenRefreshRequest,
};
use oauth_broker::vault::CredentialStore;

#[derive(Default)]
struct MockStore {
    inner: RwLock<BTreeMap<CredentialId, StoredRecord>>,
    load_calls: AtomicUsize,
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
        self.load_calls.fetch_add(1, Ordering::SeqCst);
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
        Duration::seconds(300),
        store,
        oauth,
        Arc::new(clock),
        locks.clone(),
        last_errors.clone(),
    );
    (dispenser, locks, last_errors)
}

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
    assert_eq!(h1.as_header_value(), "Bearer tok-static-123");
    assert!(h1.as_header_value().is_sensitive());
    assert_eq!(format!("{h1:?}"), "[REDACTED]");

    let h2 = dispenser.dispense(&custom_id).await.unwrap();
    assert_eq!(h2.as_header_value(), "Token tok-custom-456");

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

    // Missing record -> NotAuthorized.
    assert!(matches!(
        dispenser.dispense(&id).await,
        Err(DispenseError::NotAuthorized { credential, .. }) if credential == id
    ));

    // Seed a fresh token outside the 300s margin.
    store
        .seed(
            &id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("fresh-tok"),
                    refresh_token: Some(SecretString::new("ref-tok")),
                    token_type: "bearer".to_owned(),
                    expires_at: Some(clock.now() + Duration::seconds(600)),
                    scopes: vec!["openid".to_owned()],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await;

    // Prove fast path does NOT block on the per-credential lock.
    let held_guard = locks.lock(&id).await.expect("lock exists");
    let header = dispenser.dispense(&id).await.unwrap();
    assert_eq!(header.as_header_value(), "Bearer fresh-tok");
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 0);
    drop(held_guard);

    // Expiring token WITHOUT a refresh token is still served until actually expired.
    store
        .seed(
            &id,
            StoredRecord {
                token: Some(TokenSet {
                    access_token: SecretString::new("pasted-tok"),
                    refresh_token: None,
                    token_type: String::new(),
                    expires_at: Some(clock.now() + Duration::seconds(100)),
                    scopes: vec![],
                }),
                registered_client: None,
                auth_server_metadata: None,
            },
        )
        .await;

    let hdr = dispenser.dispense(&id).await.unwrap();
    assert_eq!(hdr.as_header_value(), "Bearer pasted-tok");
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 0);

    // Advance to exact expiry -> ExpiredUnrefreshable -> RefreshUnavailable, zero LastErrors noise.
    clock.advance(Duration::seconds(100));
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
                    expires_at: Some(clock.now() + Duration::seconds(600)),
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
        expires_at: Some(clock.now() + Duration::seconds(4200)),
        scopes: vec!["openid".to_owned(), "email".to_owned()],
    }));

    let (dispenser, _, last_errors) =
        build_dispenser(creds, store.clone(), oauth.clone(), clock.clone());
    last_errors.record(&id, "stale previous error");

    // At t=0 (600s remaining > 300s margin): no refresh.
    assert_eq!(
        dispenser.dispense(&id).await.unwrap().as_header_value(),
        "Bearer tok-v1"
    );
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 0);

    // At t+299s (301s remaining > 300s margin): still no refresh.
    clock.advance(Duration::seconds(299));
    assert_eq!(
        dispenser.dispense(&id).await.unwrap().as_header_value(),
        "Bearer tok-v1"
    );
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 0);

    // At t+300s (300s remaining == margin): triggers refresh and clears LastErrors!
    clock.advance(Duration::seconds(1));
    assert_eq!(
        dispenser.dispense(&id).await.unwrap().as_header_value(),
        "Bearer tok-v2"
    );
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 1);
    assert!(last_errors.get(&id).is_none());

    let req = oauth.last_refresh_req().expect("refresh request recorded");
    assert_eq!(req.client_id, "static-client-id");
    assert_eq!(
        req.client_secret.as_ref().unwrap().expose_secret(),
        "static-client-secret"
    );
    assert_eq!(req.refresh_token.expose_secret(), "ref-v1");
    assert!(req.scopes.is_empty());
    assert_eq!(
        req.resource.as_ref().map(Url::as_str),
        Some("https://api.example.com/v1")
    );

    let saved = store.load(&id).await.unwrap().unwrap().token.unwrap();
    assert_eq!(saved.access_token.expose_secret(), "tok-v2");
    assert_eq!(saved.token_type, "Bearer");
    assert_eq!(
        saved.refresh_token.unwrap().expose_secret(),
        "ref-v2-rotated"
    );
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
                    expires_at: Some(clock.now() + Duration::seconds(100)),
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
        // Upstream omits refresh_token & scopes -> merge_refreshed must preserve prior values.
        refresh_token: None,
        token_type: "bearer".to_owned(),
        expires_at: Some(clock.now() + Duration::seconds(3600)),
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

    // Wait until the winning caller is actively inside oauth.refresh_token, then
    // yield so the other 9 callers queue on the per-credential RefreshPermit.
    started_waiter.await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    refresh_release.notify_waiters();

    for handle in handles {
        let header = handle.await.unwrap();
        assert_eq!(header.as_header_value(), "Bearer fresh-access");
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
    assert_eq!(saved.access_token.expose_secret(), "fresh-access");
    assert_eq!(saved.refresh_token.unwrap().expose_secret(), "old-refresh");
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
                    expires_at: Some(clock.now() + Duration::seconds(60)),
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
                    expires_at: Some(clock.now() + Duration::seconds(3600)),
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
        expires_at: Some(clock.now() + Duration::seconds(3600)),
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

    // While cred_a is mid-refresh holding its permit, cred_b dispenses immediately.
    let hdr_b = dispenser.dispense(&cred_b).await.unwrap();
    assert_eq!(hdr_b.as_header_value(), "Bearer b-fresh");

    release.notify_waiters();
    let hdr_a = task_a.await.unwrap();
    assert_eq!(hdr_a.as_header_value(), "Bearer a-new");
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
                    expires_at: Some(clock.now() + Duration::seconds(60)),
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

    // Static-client record was deleted cleanly so subsequent calls fail fast without hitting upstream.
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
                    expires_at: Some(clock.now() + Duration::seconds(60)),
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

    // Subsequent dispense fails fast without hitting upstream again.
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
                    expires_at: Some(clock.now() + Duration::seconds(30)),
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
                    expires_at: Some(clock.now() + Duration::seconds(100)),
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
        expires_at: Some(clock.now() + Duration::seconds(3600)),
        scopes: vec![],
    }));

    let (dispenser, _, last_errors) =
        build_dispenser(creds, store.clone(), oauth.clone(), clock.clone());

    // 1. Proactive failure (!expired) records secret-free warning and serves current token.
    let hdr = dispenser.dispense(&id).await.unwrap();
    assert_eq!(hdr.as_header_value(), "Bearer still-valid-tok");
    let err_msg = last_errors.get(&id).expect("proactive error recorded");
    assert!(err_msg.contains("connection reset"));
    assert!(!err_msg.contains("still-valid-tok"));
    assert!(!err_msg.contains("ref-tok"));

    // 2. Advance past expiry: transient failure now fails with DispenseError::OAuth.
    clock.advance(Duration::seconds(100));
    let err = dispenser.dispense(&id).await.unwrap_err();
    assert!(matches!(
        err,
        DispenseError::OAuth(OAuthError::HttpStatus { status: 503, .. })
    ));
    assert!(last_errors.get(&id).unwrap().contains("503"));

    // 3. Upstream recovers: refresh succeeds and clears LastErrors.
    let recovered = dispenser.dispense(&id).await.unwrap();
    assert_eq!(recovered.as_header_value(), "Bearer recovered-tok");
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
                    expires_at: Some(clock.now() + Duration::seconds(50)),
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
        expires_at: Some(clock.now() + Duration::seconds(500)),
        scopes: vec!["read".to_owned()],
    }));
    oauth.push_refresh(Ok(TokenSet {
        access_token: SecretString::new("dcr-new-2"),
        refresh_token: None,
        token_type: "Bearer".to_owned(),
        expires_at: Some(clock.now() + Duration::seconds(4000)),
        scopes: vec![],
    }));

    let (dispenser, _, _) = build_dispenser(creds, store.clone(), oauth.clone(), clock.clone());

    let h1 = dispenser.dispense(&id).await.unwrap();
    assert_eq!(h1.as_header_value(), "Bearer dcr-new-1");
    assert_eq!(oauth.discover_prm_calls.load(Ordering::SeqCst), 1);
    assert_eq!(oauth.discover_as_calls.load(Ordering::SeqCst), 1);
    assert_eq!(oauth.refresh_calls.load(Ordering::SeqCst), 1);

    let req = oauth.last_refresh_req().unwrap();
    assert_eq!(req.client_id, "dcr-client-99");
    assert_eq!(req.client_secret.unwrap().expose_secret(), "dcr-secret-99");
    assert!(req.scopes.is_empty());
    assert_eq!(
        req.resource.as_ref().map(Url::as_str),
        Some("https://resource.example.com/api")
    );

    // Metadata was cached in store -> second refresh skips discovery!
    clock.advance(Duration::seconds(300));
    let h2 = dispenser.dispense(&id).await.unwrap();
    assert_eq!(h2.as_header_value(), "Bearer dcr-new-2");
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
                    expires_at: Some(clock.now() + Duration::seconds(60)),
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
    assert_eq!(hdr.as_header_value(), "Bearer orphan-dcr-tok");
    assert!(last_errors
        .get(&id)
        .unwrap()
        .contains("no dynamically registered OAuth client"));

    clock.advance(Duration::seconds(60));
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
                    expires_at: Some(clock.now() + Duration::seconds(60)),
                    scopes: vec![],
                }),
                registered_client: None,
                auth_server_metadata: Some(sample_auth_meta()),
            },
        )
        .await;

    let oauth = Arc::new(MockOAuthClient::new());
    // Upstream returns an access token with CRLF -> must fail InvalidHeader without persisting!
    oauth.push_refresh(Ok(TokenSet {
        access_token: SecretString::new("poisoned\r\ntoken"),
        refresh_token: None,
        token_type: "Bearer".to_owned(),
        expires_at: Some(clock.now() + Duration::seconds(3600)),
        scopes: vec![],
    }));

    let (dispenser, _, last_errors) = build_dispenser(creds, store.clone(), oauth.clone(), clock);

    let err = dispenser.dispense(&id).await.unwrap_err();
    assert!(matches!(err, DispenseError::InvalidHeader { .. }));

    // Explicit endpoint took precedence over stale cached https://auth.example.com/token.
    assert_eq!(
        oauth.last_refresh_req().unwrap().token_endpoint.as_str(),
        "https://new.example.com/token"
    );
    assert_eq!(oauth.discover_as_calls.load(Ordering::SeqCst), 0);

    // Poisoned token was NOT persisted to store and NOT leaked into LastErrors.
    let saved = store.load(&id).await.unwrap().unwrap().token.unwrap();
    assert_eq!(saved.access_token.expose_secret(), "good-old-tok");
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
                    expires_at: Some(clock.now() + Duration::seconds(60)),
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

    // Proactive refresh discovery failure serves the still-valid access token and records LastErrors.
    let hdr = dispenser.dispense(&id).await.unwrap();
    assert_eq!(hdr.as_header_value(), "Bearer still-good-tok");
    assert!(last_errors
        .get(&id)
        .unwrap()
        .contains("metadata endpoint unreachable"));
    assert_eq!(oauth.discover_as_calls.load(Ordering::SeqCst), 1);

    // Once expired, discovery failure returns DispenseError::OAuth(OAuthError::Discovery(_)).
    clock.advance(Duration::seconds(60));
    let err = dispenser.dispense(&id).await.unwrap_err();
    assert!(matches!(
        err,
        DispenseError::OAuth(OAuthError::Discovery(_))
    ));
    assert_eq!(oauth.discover_as_calls.load(Ordering::SeqCst), 2);
}
