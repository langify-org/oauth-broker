//! Variance-split public runtime API: [`Dataplane`] (proxy forwarder) and
//! [`Operator`] (contravariant control plane with ZERO secret/header return
//! positions).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full, Limited};
use serde::Serialize;
use thiserror::Error;
use tokio::sync::{watch, Mutex as AsyncMutex, Semaphore};
use zeroize::Zeroizing;

use crate::inbound::{split_inbound, InboundError, Reject401};
use crate::machine::{
    decode_hex_32, CommitResult, LeaseAction, PendingEntry, PendingError, PersistFailAction,
    PinnedEndpoints, RefreshDraft, RefreshFlight, RefreshPhase1Action, RegisteredClient,
    Replay401Action, SlotState, StoredGrant, StoredRecord, VaultStore,
    FORCED_REFRESH_COOLDOWN_SECS, MAX_PENDING_GLOBAL,
};
use crate::oauth::{self, OAuthError};
use crate::outbound::{OutboundClient, OutboundError, UpstreamAuthRef};
use crate::policy::ClientKind;
use crate::sealed::VaultError;
use crate::secret::{
    ct_eq_bytes, hmac_sha256, random_bytes, random_urlsafe, AccessSecret, ClientSecret,
    KeyedVerifier, RefreshSecret, ResolvedSecret, SecretError, StaticSecret,
};
use crate::spec::{
    validate_spec, ClientName, ClientRoutes, ConfigError, CredentialId, CredentialSpec,
    EndpointSource, InjectAs, OAuthClientSpec, RoutePrefix, SecretPath, Spec, UiAuthSpec,
};
use crate::time::{format_unix_rfc3339, now_unix_secs};
use crate::url::{OutboundUrl, PublicBaseUrl};

pub use crate::machine::EndpointsSummary;

/// Boxed streaming HTTP body compatible with `http` / `axum`.
pub type ProxyBody = UnsyncBoxBody<Bytes, std::io::Error>;

const MIN_CLIENT_TOKEN_BYTES: usize = 32;
const MIN_OPERATOR_TOKEN_BYTES: usize = 16;
const REPLAY_BUFFER_MAX_BYTES: u64 = 65_536;
const WATCH_WAIT_TIMEOUT: Duration = Duration::from_secs(35);
const SESSION_TTL_SECS: u64 = 30 * 86_400;
const LOGIN_RATE_LIMIT_MAX_FAILURES: usize = 10;
const LOGIN_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);

const RESPONSE_HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub fn empty_body() -> ProxyBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

pub fn full_body(bytes: impl Into<Bytes>) -> ProxyBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

pub fn parse_endpoints_fingerprint_hex(hex: &str) -> Option<[u8; 32]> {
    decode_hex_32(hex)
}

#[derive(Debug, Error)]
pub enum OpenError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("secret loading failed: {0}")]
    Secret(String),
    #[error("client `{client}` token must be at least {min_bytes} bytes")]
    WeakClientToken {
        client: ClientName,
        min_bytes: usize,
    },
    #[error("operator token must be at least {min_bytes} bytes")]
    WeakOperatorToken { min_bytes: usize },
    #[error("static credential `{credential}` value cannot be formatted as an HTTP header")]
    InvalidStaticCredentialHeader { credential: CredentialId },
    #[error("vault open failed: {0}")]
    Vault(String),
    #[error("outbound HTTP client initialization failed: {0}")]
    Outbound(String),
}

impl From<SecretError> for OpenError {
    fn from(e: SecretError) -> Self {
        Self::Secret(e.to_string())
    }
}
impl From<VaultError> for OpenError {
    fn from(e: VaultError) -> Self {
        Self::Vault(e.to_string())
    }
}
impl From<OutboundError> for OpenError {
    fn from(e: OutboundError) -> Self {
        Self::Outbound(e.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LoginError {
    #[error("UI is configured in unauthenticated mode")]
    UnauthenticatedMode,
    #[error("invalid operator token")]
    InvalidToken,
    #[error("too many failed login attempts; try again shortly")]
    RateLimited,
}

#[derive(Debug, Error)]
pub enum OperatorError {
    #[error("unknown credential `{0}`")]
    UnknownCredential(CredentialId),
    #[error("credential `{0}` is static and does not support OAuth operations")]
    NotOAuthCredential(CredentialId),
    #[error("DCR requires a registration_endpoint in metadata")]
    MissingRegistrationEndpoint,
    #[error("OAuth protocol error: {0}")]
    OAuth(String),
    #[error("pending authorization error: {0}")]
    Pending(&'static str),
    #[error("authorization flow was superseded by a revoke or newer login")]
    StaleFlow,
    #[error("vault persistence error: {0}")]
    Vault(String),
    #[error("entropy failure: {0}")]
    Entropy(String),
}

impl From<OAuthError> for OperatorError {
    fn from(e: OAuthError) -> Self {
        Self::OAuth(e.to_string())
    }
}
impl From<VaultError> for OperatorError {
    fn from(e: VaultError) -> Self {
        Self::Vault(e.to_string())
    }
}
impl From<PendingError> for OperatorError {
    fn from(e: PendingError) -> Self {
        match e {
            PendingError::UnknownState => Self::Pending("unknown authorization state"),
            PendingError::FlowCookieMismatch => Self::Pending("flow cookie does not match state"),
            PendingError::Expired => Self::Pending("authorization state expired"),
            PendingError::StaleEpoch => Self::StaleFlow,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiPublicInfo {
    pub title: String,
    pub public_base_url: PublicBaseUrl,
    pub is_https: bool,
    pub is_unauthenticated: bool,
    pub flow_cookie_name: &'static str,
    pub session_cookie_name: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialStateKind {
    Static,
    Active,
    NeedsLogin,
    Refreshing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CredentialStatus {
    pub id: CredentialId,
    pub kind: &'static str,
    pub routes: Vec<RoutePrefix>,
    pub state: CredentialStateKind,
    pub expires_at: Option<String>,
    pub has_refresh_token: bool,
    pub has_dcr_registration: bool,
    pub pinned_endpoints: Option<EndpointsSummary>,
    pub last_error: Option<String>,
    pub backoff_active: bool,
    pub manual_paste: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatusReport {
    pub credentials: Vec<CredentialStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeginOutcome {
    Confirm {
        endpoints: EndpointsSummary,
        changed: bool,
        fingerprint_hex: String,
    },
    Redirect {
        authorize_url: String,
        manual_paste_redirect_uri: Option<String>,
    },
}

struct RouteEntry {
    prefix: RoutePrefix,
    credential: CredentialId,
    upstream: OutboundUrl,
    inject_header: HeaderName,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
}

struct StaticCredRuntime {
    secret: StaticSecret,
    inject: InjectAs,
    routes: Vec<RoutePrefix>,
}

enum OAuthClientRuntime {
    Static {
        client_id: String,
        client_secret: Option<ClientSecret>,
    },
    Dcr {
        client_name: String,
    },
}

struct OAuthCredRuntime {
    binding: [u8; 32],
    endpoint_source: EndpointSource,
    client: OAuthClientRuntime,
    scopes: Vec<String>,
    effective_redirect_uri: String,
    extra_auth_params: BTreeMap<String, String>,
    manual_paste: bool,
    routes: Vec<RoutePrefix>,
}

impl OAuthCredRuntime {
    fn resource_url(&self) -> Option<&OutboundUrl> {
        match &self.endpoint_source {
            EndpointSource::Resource(url) => Some(url),
            _ => None,
        }
    }

    fn kind_str(&self) -> &'static str {
        match &self.client {
            OAuthClientRuntime::Static { .. } => "oauth_static",
            OAuthClientRuntime::Dcr { .. } => "oauth_dcr",
        }
    }

    fn resolve_creds<'a>(
        &'a self,
        reg: Option<&'a RegisteredClient>,
    ) -> (String, Option<&'a ClientSecret>) {
        match &self.client {
            OAuthClientRuntime::Static {
                client_id,
                client_secret,
            } => (client_id.clone(), client_secret.as_ref()),
            OAuthClientRuntime::Dcr { .. } => {
                (reg.map(|r| r.client_id.clone()).unwrap_or_default(), None)
            }
        }
    }
}

struct OAuthSlot {
    id: CredentialId,
    config: OAuthCredRuntime,
    state: Mutex<SlotState>,
    notify: watch::Sender<u64>,
}

impl OAuthSlot {
    async fn revoke_best_effort(
        &self,
        outbound: &OutboundClient,
        endpoints: &PinnedEndpoints,
        registration: Option<&RegisteredClient>,
        access: Option<&AccessSecret>,
        refresh: Option<&RefreshSecret>,
    ) {
        let (cid, sec) = self.config.resolve_creds(registration);
        oauth::revoke_tokens_best_effort(outbound, endpoints, &cid, sec, access, refresh).await;
    }
}

struct CoreRuntime {
    outbound: OutboundClient,
    vault: AsyncMutex<VaultStore>,
    slots: BTreeMap<CredentialId, Arc<OAuthSlot>>,
    static_creds: BTreeMap<CredentialId, StaticCredRuntime>,
    cred_order: Vec<CredentialId>,
    refresh_margin_secs: u64,
    pending_auth_ttl_secs: u64,
}

/// Validates `spec`, loads all secret files inside `broker-core`, opens the
/// AEAD Vault, and returns the disjoint `(`[`Dataplane`]`, `[`Operator`]`)` pair.
pub fn open(
    spec: Spec<SecretPath>,
    creds_dir: Option<&Path>,
) -> Result<(Dataplane, Operator), OpenError> {
    validate_spec(&spec, creds_dir)?;
    let vault_key = ResolvedSecret::load(&spec.storage.key, creds_dir)?.into_vault_key()?;

    let (operator_verifier, session_key, is_unauthenticated) = match &spec.ui.auth {
        UiAuthSpec::AllowUnauthenticated => (None, None, true),
        UiAuthSpec::OperatorToken(path) => {
            let op = ResolvedSecret::load(path, creds_dir)?.into_operator_secret()?;
            if op.expose().len() < MIN_OPERATOR_TOKEN_BYTES {
                return Err(OpenError::WeakOperatorToken {
                    min_bytes: MIN_OPERATOR_TOKEN_BYTES,
                });
            }
            let verifier = KeyedVerifier::single(op.expose().as_bytes())?;
            let sk = Zeroizing::new(hmac_sha256(
                op.expose().as_bytes(),
                b"oauth-broker/session/v1",
            ));
            (Some(verifier), Some(sk), false)
        }
    };

    let mut client_tokens = Vec::with_capacity(spec.clients.len());
    let mut client_routes = Vec::with_capacity(spec.clients.len());
    for (name, c) in &spec.clients {
        let tok = ResolvedSecret::load(&c.token, creds_dir)?.into_text()?;
        if tok.len() < MIN_CLIENT_TOKEN_BYTES {
            return Err(OpenError::WeakClientToken {
                client: name.clone(),
                min_bytes: MIN_CLIENT_TOKEN_BYTES,
            });
        }
        client_tokens.push(tok);
        client_routes.push(c.routes.clone());
    }
    let client_verifier = KeyedVerifier::new(client_tokens.iter().map(|s| s.as_bytes()))?;
    drop(client_tokens);

    let mut routes_by_cred: BTreeMap<CredentialId, Vec<RoutePrefix>> = BTreeMap::new();
    for (prefix, route) in &spec.routes {
        routes_by_cred
            .entry(route.credential.clone())
            .or_default()
            .push(prefix.clone());
    }

    let mut expected_bindings = BTreeMap::new();
    let mut static_creds = BTreeMap::new();
    let mut oauth_configs = BTreeMap::new();
    let cred_order: Vec<CredentialId> = spec.credentials.keys().cloned().collect();

    for (id, cred) in &spec.credentials {
        let routes = routes_by_cred.remove(id).unwrap_or_default();
        match cred {
            CredentialSpec::Static { token, inject } => {
                let secret = ResolvedSecret::load(token, creds_dir)?.into_static_secret()?;
                if HeaderValue::from_str(&Zeroizing::new(format!(
                    "{}{}",
                    inject.prefix(),
                    secret.expose()
                )))
                .is_err()
                {
                    return Err(OpenError::InvalidStaticCredentialHeader {
                        credential: id.clone(),
                    });
                }
                static_creds.insert(
                    id.clone(),
                    StaticCredRuntime {
                        secret,
                        inject: inject.clone(),
                        routes,
                    },
                );
            }
            CredentialSpec::OAuth {
                endpoints,
                client,
                scopes,
                redirect_uri,
                extra_auth_params,
            } => {
                let binding = cred.binding_hash(&spec.ui.public_base_url, id);
                expected_bindings.insert(id.clone(), binding);
                let (kind, client_rt) = match client {
                    OAuthClientSpec::Static {
                        client_id,
                        client_secret,
                    } => (
                        ClientKind::StaticClient,
                        OAuthClientRuntime::Static {
                            client_id: client_id.clone(),
                            client_secret: client_secret
                                .as_ref()
                                .map(|p| ResolvedSecret::load(p, creds_dir)?.into_client_secret())
                                .transpose()?,
                        },
                    ),
                    OAuthClientSpec::Dcr { client_name } => (
                        ClientKind::DcrClient,
                        OAuthClientRuntime::Dcr {
                            client_name: client_name.clone(),
                        },
                    ),
                };
                oauth_configs.insert(
                    id.clone(),
                    (
                        kind,
                        OAuthCredRuntime {
                            binding,
                            endpoint_source: endpoints.clone(),
                            client: client_rt,
                            scopes: scopes.clone(),
                            effective_redirect_uri: cred
                                .effective_redirect_uri(&spec.ui.public_base_url, id)
                                .expect("OAuth redirect"),
                            extra_auth_params: extra_auth_params.clone(),
                            manual_paste: redirect_uri.is_some(),
                            routes,
                        },
                    ),
                );
            }
        }
    }

    let vault_store = VaultStore::open(&spec.storage.dir, vault_key, &expected_bindings)?;
    let (now_mono, now_unix) = (Instant::now(), now_unix_secs());
    let mut slots = BTreeMap::new();
    for (id, (kind, config)) in oauth_configs {
        let default_ep = PinnedEndpoints::from_explicit(&config.endpoint_source);
        let state = match vault_store.record(&id) {
            Some(rec) => SlotState::from_stored(kind, default_ep, rec, now_mono, now_unix),
            None => SlotState::new(kind, default_ep),
        };
        let (notify, _rx) = watch::channel(0u64);
        slots.insert(
            id.clone(),
            Arc::new(OAuthSlot {
                id,
                config,
                state: Mutex::new(state),
                notify,
            }),
        );
    }

    let mut routes: Vec<RouteEntry> = spec
        .routes
        .iter()
        .map(|(prefix, r)| RouteEntry {
            prefix: prefix.clone(),
            credential: r.credential.clone(),
            upstream: r.upstream.clone(),
            inject_header: spec.credentials[&r.credential].inject_header(),
            extra_headers: r
                .extra_headers
                .iter()
                .map(|(k, v)| {
                    (
                        HeaderName::from_bytes(k.as_bytes()).expect("validated"),
                        HeaderValue::from_str(v).expect("validated"),
                    )
                })
                .collect(),
        })
        .collect();
    routes.sort_by_key(|r| std::cmp::Reverse(r.prefix.as_str().len()));

    let core = Arc::new(CoreRuntime {
        outbound: OutboundClient::new(Duration::from_secs(spec.server.connect_timeout_secs))?,
        vault: AsyncMutex::new(vault_store),
        slots,
        static_creds,
        cred_order,
        refresh_margin_secs: spec.server.refresh_margin_secs,
        pending_auth_ttl_secs: spec.server.pending_auth_ttl_secs,
    });

    let is_https = spec.ui.public_base_url.is_https();
    let ui_info = UiPublicInfo {
        title: spec.ui.title,
        public_base_url: spec.ui.public_base_url,
        is_https,
        is_unauthenticated,
        flow_cookie_name: if is_https {
            "__Host-ob_flow"
        } else {
            "ob_flow"
        },
        session_cookie_name: if is_https {
            "__Host-ob_session"
        } else {
            "ob_session"
        },
    };

    Ok((
        Dataplane {
            core: Arc::clone(&core),
            inner: Arc::new(DataplaneInner {
                client_verifier,
                client_routes,
                routes,
                concurrency: Arc::new(Semaphore::new(spec.server.max_concurrent_proxy_requests)),
            }),
        },
        Operator {
            core,
            inner: Arc::new(OperatorInner {
                ui_info,
                operator_verifier,
                session_key,
                flow_cookie_key: Zeroizing::new(random_bytes::<32>()?),
                login_failures: Mutex::new(VecDeque::new()),
            }),
        },
    ))
}

// -----------------------------------------------------------------------------
// Dataplane (Proxy Source / Forwarder)
// -----------------------------------------------------------------------------

struct DataplaneInner {
    client_verifier: KeyedVerifier,
    client_routes: Vec<ClientRoutes>,
    routes: Vec<RouteEntry>,
    concurrency: Arc<Semaphore>,
}

#[derive(Clone)]
pub struct Dataplane {
    core: Arc<CoreRuntime>,
    inner: Arc<DataplaneInner>,
}

impl fmt::Debug for Dataplane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dataplane")
            .field("routes", &self.inner.routes.len())
            .finish()
    }
}

impl Dataplane {
    pub async fn handle(&self, req: Request<ProxyBody>) -> Response<ProxyBody> {
        if matches!(*req.method(), Method::TRACE | Method::CONNECT) {
            return json_error(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "HTTP method is not permitted",
            );
        }
        let Ok(_permit) = Arc::clone(&self.inner.concurrency).try_acquire_owned() else {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "too_many_requests",
                "proxy concurrency limit reached",
            );
        };

        let req_path = req.uri().path().to_string();
        let Some((route, remainder)) = self.match_route(&req_path) else {
            return json_error(
                StatusCode::NOT_FOUND,
                "route_not_found",
                "no route matches request path",
            );
        };
        if remainder.split('/').any(|seg| seg == "..") {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_path",
                "path traversal segments are not allowed",
            );
        }

        let (auth_slot, clean_req) =
            match split_inbound(req, std::slice::from_ref(&route.inject_header)) {
                Ok(pair) => pair,
                Err(InboundError::MethodNotAllowed(_)) => {
                    return json_error(
                        StatusCode::METHOD_NOT_ALLOWED,
                        "method_not_allowed",
                        "HTTP method is not permitted",
                    );
                }
            };

        let proof = match auth_slot.verify(&self.inner.client_verifier) {
            Ok(p) => p,
            Err(Reject401) => return unauthorized_401(),
        };
        if !self.inner.client_routes[proof.client_idx()].allows(&route.prefix) {
            return json_error(
                StatusCode::FORBIDDEN,
                "forbidden",
                "client is not authorized for this route",
            );
        }

        // INVARIANT: Past this line, Dataplane NEVER returns HTTP 401.

        let Ok(target_url) = rewrite_upstream_url(
            &route.upstream,
            &route.prefix,
            &remainder,
            clean_req.uri().query(),
        ) else {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_upstream_url",
                "failed to build upstream URL",
            );
        };
        let armed = clean_req.arm(proof, target_url, &route.extra_headers);

        if let Some(sc) = self.core.static_creds.get(&route.credential) {
            let outbound = armed.map_body(|b| reqwest::Body::wrap_stream(b.into_data_stream()));
            let auth = UpstreamAuthRef::Static {
                secret: &sc.secret,
                inject: &sc.inject,
            };
            return match self.core.outbound.send_proxy_request(outbound, auth).await {
                Ok(resp) => finalize_upstream_response(resp),
                Err(_) => json_error(
                    StatusCode::BAD_GATEWAY,
                    "upstream_error",
                    "upstream request failed",
                ),
            };
        }

        let Some(slot) = self.core.slots.get(&route.credential) else {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "missing_credential",
                "credential missing",
            );
        };

        let can_buffer =
            body_exact_size(armed.body()).is_some_and(|n| n <= REPLAY_BUFFER_MAX_BYTES);
        let (buffered, streaming) = if can_buffer {
            let template = armed.clone_with_body(());
            let (_, _, _, body) = armed.into_parts();
            match Limited::new(body, REPLAY_BUFFER_MAX_BYTES as usize)
                .collect()
                .await
            {
                Ok(col) => (Some((template, col.to_bytes())), None),
                Err(_) => {
                    return json_error(
                        StatusCode::BAD_REQUEST,
                        "body_read_failed",
                        "failed to read body",
                    )
                }
            }
        } else {
            (
                None,
                Some(armed.map_body(|b| reqwest::Body::wrap_stream(b.into_data_stream()))),
            )
        };

        let (access, seen_gen) = match self.core.lease_oauth(slot).await {
            Ok(pair) => pair,
            Err(LeaseError::NeedsLogin) => return needs_login_503(&slot.id),
            Err(LeaseError::Backoff) => {
                return json_error(
                    StatusCode::BAD_GATEWAY,
                    "refresh_backoff",
                    "token refresh temporarily in backoff",
                );
            }
        };

        if let Some(req1) = streaming {
            let Ok(resp) = self
                .core
                .outbound
                .send_proxy_request(req1, UpstreamAuthRef::Bearer(&access))
                .await
            else {
                return json_error(
                    StatusCode::BAD_GATEWAY,
                    "upstream_error",
                    "upstream request failed",
                );
            };
            return if resp.status() == StatusCode::UNAUTHORIZED {
                self.core.handle_streaming_401(slot, seen_gen)
            } else {
                finalize_upstream_response(resp)
            };
        }

        let (template, bytes) = buffered.expect("buffered branch");
        let req1 = template.clone_with_body(reqwest::Body::from(bytes.clone()));
        let Ok(resp1) = self
            .core
            .outbound
            .send_proxy_request(req1, UpstreamAuthRef::Bearer(&access))
            .await
        else {
            return json_error(
                StatusCode::BAD_GATEWAY,
                "upstream_error",
                "upstream request failed",
            );
        };
        if resp1.status() != StatusCode::UNAUTHORIZED {
            return finalize_upstream_response(resp1);
        }

        let retry_access = match self.core.resolve_buffered_401(slot, seen_gen).await {
            Ok(tok) => tok,
            Err(ReplayError::NeedsLogin) => return needs_login_503(&slot.id),
            Err(ReplayError::Reject502) => {
                return json_error(
                    StatusCode::BAD_GATEWAY,
                    "upstream_unauthorized",
                    "upstream rejected credentials",
                );
            }
        };
        let req2 = template.clone_with_body(reqwest::Body::from(bytes));
        match self
            .core
            .outbound
            .send_proxy_request(req2, UpstreamAuthRef::Bearer(&retry_access))
            .await
        {
            Ok(resp2) => finalize_upstream_response(resp2),
            Err(_) => json_error(
                StatusCode::BAD_GATEWAY,
                "upstream_error",
                "upstream retry request failed",
            ),
        }
    }

    fn match_route<'a>(&'a self, path: &str) -> Option<(&'a RouteEntry, String)> {
        for route in &self.inner.routes {
            let prefix = route.prefix.as_str();
            if prefix == "/" {
                return Some((route, path.to_string()));
            }
            if path == prefix {
                return Some((route, String::new()));
            }
            if let Some(rest) = path.strip_prefix(prefix) {
                if rest.starts_with('/') {
                    return Some((route, rest.to_string()));
                }
            }
        }
        None
    }
}

fn rewrite_upstream_url(
    base: &OutboundUrl,
    prefix: &RoutePrefix,
    remainder: &str,
    query: Option<&str>,
) -> Result<OutboundUrl, crate::url::UrlError> {
    let mut url = base.as_url().clone();
    let base_raw = url.path().to_string();
    let base_trimmed = base_raw.trim_end_matches('/');
    let new_path = if remainder.is_empty() {
        if base_raw.is_empty() {
            "/".to_string()
        } else {
            base_raw
        }
    } else if remainder == "/"
        && prefix.as_str() == "/"
        && !base_trimmed.is_empty()
        && !base_raw.ends_with('/')
    {
        base_raw
    } else {
        format!("{base_trimmed}{remainder}")
    };
    url.set_path(&new_path);
    match (url.query().map(str::to_string), query) {
        (None, Some(q)) => url.set_query(Some(q)),
        (Some(ex), Some(q)) if !ex.is_empty() && !q.is_empty() => {
            url.set_query(Some(&format!("{ex}&{q}")))
        }
        _ => {}
    }
    OutboundUrl::parse(url.as_str())
}

fn finalize_upstream_response(resp: reqwest::Response) -> Response<ProxyBody> {
    let status = resp.status();
    if status == StatusCode::UNAUTHORIZED {
        return json_error(
            StatusCode::BAD_GATEWAY,
            "upstream_unauthorized",
            "upstream rejected credentials",
        );
    }
    if status.is_redirection() {
        return json_error(
            StatusCode::BAD_GATEWAY,
            "upstream_redirect",
            "upstream attempted a redirect",
        );
    }
    let http_resp: Response<reqwest::Body> = resp.into();
    let (mut parts, body) = http_resp.into_parts();
    let nominated: Vec<HeaderName> = parts
        .headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .filter_map(|raw| HeaderName::from_bytes(raw.trim_ascii()).ok())
        .collect();
    parts.headers.remove(header::WWW_AUTHENTICATE);
    parts.headers.remove(header::SET_COOKIE);
    for &hdr in RESPONSE_HOP_BY_HOP_HEADERS {
        parts.headers.remove(hdr);
    }
    for hdr in &nominated {
        parts.headers.remove(hdr);
    }
    Response::from_parts(parts, body.map_err(std::io::Error::other).boxed_unsync())
}

fn unauthorized_401() -> Response<ProxyBody> {
    let mut resp = json_error(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "missing or invalid proxy client token",
    );
    resp.headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    resp
}

fn needs_login_503(cred_id: &CredentialId) -> Response<ProxyBody> {
    let body = serde_json::json!({
        "error": "needs_login",
        "credential": cred_id.as_str(),
        "message": "credential requires interactive OAuth login",
    })
    .to_string();
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(header::CONTENT_TYPE, "application/json")
        .body(full_body(body))
        .expect("static builder")
}

fn json_error(status: StatusCode, code: &str, message: &str) -> Response<ProxyBody> {
    let body = serde_json::json!({ "error": code, "message": message }).to_string();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(full_body(body))
        .expect("static builder")
}

// -----------------------------------------------------------------------------
// Operator (Contravariant Sink + Auth + Status — ZERO token/header returns)
// -----------------------------------------------------------------------------

struct OperatorInner {
    ui_info: UiPublicInfo,
    operator_verifier: Option<KeyedVerifier>,
    session_key: Option<Zeroizing<[u8; 32]>>,
    flow_cookie_key: Zeroizing<[u8; 32]>,
    login_failures: Mutex<VecDeque<Instant>>,
}

#[derive(Clone)]
pub struct Operator {
    core: Arc<CoreRuntime>,
    inner: Arc<OperatorInner>,
}

impl fmt::Debug for Operator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Operator")
            .field("public_base_url", &self.inner.ui_info.public_base_url)
            .field("is_unauthenticated", &self.inner.ui_info.is_unauthenticated)
            .finish()
    }
}

impl Operator {
    pub fn ui_config(&self) -> &UiPublicInfo {
        &self.inner.ui_info
    }

    pub fn login(&self, candidate_token: &str) -> Result<String, LoginError> {
        let (Some(verifier), Some(session_key)) = (
            self.inner.operator_verifier.as_ref(),
            self.inner.session_key.as_ref(),
        ) else {
            return Err(LoginError::UnauthenticatedMode);
        };
        let now = Instant::now();
        {
            let mut failures = lock_unpoisoned(&self.inner.login_failures);
            while failures
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) >= LOGIN_RATE_LIMIT_WINDOW)
            {
                failures.pop_front();
            }
            if failures.len() >= LOGIN_RATE_LIMIT_MAX_FAILURES {
                return Err(LoginError::RateLimited);
            }
        }
        if !verifier.verify_single(candidate_token.as_bytes()) {
            lock_unpoisoned(&self.inner.login_failures).push_back(now);
            return Err(LoginError::InvalidToken);
        }
        let exp = now_unix_secs().saturating_add(SESSION_TTL_SECS);
        let payload = format!("v1.{exp}");
        let mac = hmac_sha256(&**session_key, payload.as_bytes());
        Ok(format!("{payload}.{}", URL_SAFE_NO_PAD.encode(mac)))
    }

    pub fn check_session(&self, cookie_val: &str) -> bool {
        let Some(session_key) = self.inner.session_key.as_ref() else {
            return false;
        };
        let mut parts = cookie_val.split('.');
        let (Some("v1"), Some(exp_str), Some(mac_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        let Ok(exp) = exp_str.parse::<u64>() else {
            return false;
        };
        if now_unix_secs() >= exp {
            return false;
        }
        let Ok(decoded) = URL_SAFE_NO_PAD.decode(mac_b64) else {
            return false;
        };
        decoded.len() == 32
            && ct_eq_bytes(
                &decoded,
                &hmac_sha256(&**session_key, format!("v1.{exp}").as_bytes()),
            )
    }

    pub fn check_operator_bearer(&self, bearer: &str) -> bool {
        self.inner
            .operator_verifier
            .as_ref()
            .is_some_and(|v| v.verify_single(bearer.as_bytes()))
    }

    pub fn mint_flow_cookie(&self) -> Result<(String, [u8; 32]), OperatorError> {
        let raw = random_urlsafe(32).map_err(|e| OperatorError::Entropy(e.to_string()))?;
        let hash = self.hash_flow_cookie(&raw);
        Ok((raw, hash))
    }

    pub fn hash_flow_cookie(&self, raw: &str) -> [u8; 32] {
        hmac_sha256(&*self.inner.flow_cookie_key, raw.as_bytes())
    }

    pub fn status(&self) -> StatusReport {
        let now_mono = Instant::now();
        let credentials = self
            .core
            .cred_order
            .iter()
            .filter_map(|id| {
                if let Some(sc) = self.core.static_creds.get(id) {
                    Some(CredentialStatus {
                        id: id.clone(),
                        kind: "static",
                        routes: sc.routes.clone(),
                        state: CredentialStateKind::Static,
                        expires_at: None,
                        has_refresh_token: false,
                        has_dcr_registration: false,
                        pinned_endpoints: None,
                        last_error: None,
                        backoff_active: false,
                        manual_paste: false,
                    })
                } else {
                    let slot = self.core.slots.get(id)?;
                    let v = lock_unpoisoned(&slot.state).status_view(now_mono);
                    let state = if v.is_refreshing {
                        CredentialStateKind::Refreshing
                    } else if v.is_empty || v.is_expired_without_refresh {
                        CredentialStateKind::NeedsLogin
                    } else {
                        CredentialStateKind::Active
                    };
                    Some(CredentialStatus {
                        id: id.clone(),
                        kind: slot.config.kind_str(),
                        routes: slot.config.routes.clone(),
                        state,
                        expires_at: v.expires_at.map(format_unix_rfc3339),
                        has_refresh_token: v.has_refresh_token,
                        has_dcr_registration: v.has_dcr_registration,
                        pinned_endpoints: v.pinned_endpoints,
                        last_error: v.last_error,
                        backoff_active: v.backoff_active,
                        manual_paste: slot.config.manual_paste,
                    })
                }
            })
            .collect();
        StatusReport { credentials }
    }

    pub async fn begin(
        &self,
        cred_id: &CredentialId,
        flow_cookie_hash: [u8; 32],
        confirmed_endpoints_hash: Option<[u8; 32]>,
    ) -> Result<BeginOutcome, OperatorError> {
        let slot = self.oauth_slot(cred_id)?;
        let discovered = oauth::discover(&self.core.outbound, &slot.config.endpoint_source).await?;
        let (existing_ep, existing_reg) = {
            let g = lock_unpoisoned(&slot.state);
            (g.endpoints.clone(), g.registration.clone())
        };

        let endpoints_changed = existing_ep.as_ref() != Some(&discovered);
        if discovered.discovered
            && endpoints_changed
            && confirmed_endpoints_hash != Some(discovered.fingerprint())
        {
            return Ok(BeginOutcome::Confirm {
                endpoints: discovered.summary(),
                changed: existing_ep.is_some(),
                fingerprint_hex: discovered.fingerprint_hex(),
            });
        }

        let mut registration = if endpoints_changed {
            None
        } else {
            existing_reg
        };
        let mut need_persist = endpoints_changed;
        let client_id = match &slot.config.client {
            OAuthClientRuntime::Static { client_id, .. } => client_id.clone(),
            OAuthClientRuntime::Dcr { client_name } => match &registration {
                Some(reg) => reg.client_id.clone(),
                None => {
                    let reg_url = discovered
                        .registration_url
                        .as_ref()
                        .ok_or(OperatorError::MissingRegistrationEndpoint)?;
                    let reg = oauth::register_client(
                        &self.core.outbound,
                        reg_url,
                        client_name,
                        &slot.config.effective_redirect_uri,
                        &slot.config.scopes,
                        now_unix_secs(),
                    )
                    .await?;
                    let cid = reg.client_id.clone();
                    registration = Some(reg);
                    need_persist = true;
                    cid
                }
            },
        };

        if need_persist {
            let mut vault = self.core.vault.lock().await;
            vault.save_stage12(
                &slot.id,
                slot.config.binding,
                Some(discovered.clone()),
                registration.clone(),
            )?;
            lock_unpoisoned(&slot.state).set_stage12(discovered.clone(), registration.clone());
        }

        let (pkce_verifier, code_challenge) = oauth::generate_pkce()?;
        let state_param = random_urlsafe(32).map_err(|e| OperatorError::Entropy(e.to_string()))?;
        let authorize_url = oauth::build_authorize_url(
            &discovered,
            &client_id,
            &slot.config.effective_redirect_uri,
            &state_param,
            &code_challenge,
            &slot.config.scopes,
            slot.config.resource_url(),
            &slot.config.extra_auth_params,
        );

        let now_mono = Instant::now();
        self.enforce_global_pending_cap(now_mono);
        {
            let mut g = lock_unpoisoned(&slot.state);
            let birth_epoch = g.epoch;
            g.pending.insert(
                PendingEntry {
                    state: state_param,
                    flow_cookie_hash,
                    pkce_verifier,
                    endpoints: discovered,
                    registration,
                    birth_epoch,
                    expires_at: now_mono + Duration::from_secs(self.core.pending_auth_ttl_secs),
                    redirect_uri: slot.config.effective_redirect_uri.clone(),
                },
                now_mono,
            );
        }

        Ok(BeginOutcome::Redirect {
            authorize_url,
            manual_paste_redirect_uri: slot
                .config
                .manual_paste
                .then(|| slot.config.effective_redirect_uri.clone()),
        })
    }

    pub async fn complete(
        &self,
        cred_id: &CredentialId,
        flow_cookie_hash: [u8; 32],
        code: &str,
        state: &str,
        iss: Option<&str>,
    ) -> Result<(), OperatorError> {
        let slot = self.oauth_slot(cred_id)?;
        let pending = {
            let mut g = lock_unpoisoned(&slot.state);
            let epoch = g.epoch;
            g.pending
                .take_matching(state, &flow_cookie_hash, epoch, Instant::now())?
        };
        oauth::verify_callback_iss(&pending.endpoints, iss)?;

        let (cid, csec) = slot.config.resolve_creds(pending.registration.as_ref());
        let tokens = oauth::exchange_code(
            &self.core.outbound,
            &pending.endpoints,
            &cid,
            csec,
            code,
            &pending.redirect_uri,
            pending.pkce_verifier,
            slot.config.resource_url(),
        )
        .await?;

        let orphan = {
            let mut vault = self.core.vault.lock().await;
            if lock_unpoisoned(&slot.state).epoch != pending.birth_epoch {
                Some((tokens.access, tokens.refresh))
            } else {
                let (now_mono, now_unix) = (Instant::now(), now_unix_secs());
                let expires_at = tokens.expires_in.map(|d| now_unix.saturating_add(d));
                let stored = StoredGrant::snapshot_from(
                    &tokens.access,
                    tokens.refresh.as_ref(),
                    expires_at,
                    tokens.expires_in,
                );
                vault.save_record(
                    &slot.id,
                    StoredRecord {
                        binding: slot.config.binding,
                        endpoints: Some(pending.endpoints.clone()),
                        registration: pending.registration.clone(),
                        grant: Some(stored),
                    },
                )?;
                let res = {
                    let mut g = lock_unpoisoned(&slot.state);
                    let r = g.commit_handshake(
                        pending.birth_epoch,
                        pending.endpoints.clone(),
                        pending.registration.clone(),
                        tokens,
                        now_mono,
                        now_unix,
                    );
                    if matches!(r, CommitResult::Published) {
                        slot.notify.send_modify(|v| *v += 1);
                    }
                    r
                };
                match res {
                    CommitResult::Published => None,
                    CommitResult::OrphanRevoke { access, refresh } => {
                        let _ = vault.save_record(
                            &slot.id,
                            StoredRecord {
                                binding: slot.config.binding,
                                endpoints: Some(pending.endpoints.clone()),
                                registration: pending.registration.clone(),
                                grant: None,
                            },
                        );
                        Some((access, refresh))
                    }
                }
            }
        };

        if let Some((access, refresh)) = orphan {
            slot.revoke_best_effort(
                &self.core.outbound,
                &pending.endpoints,
                pending.registration.as_ref(),
                Some(&access),
                refresh.as_ref(),
            )
            .await;
            return Err(OperatorError::StaleFlow);
        }
        Ok(())
    }

    pub async fn complete_from_url(
        &self,
        cred_id: &CredentialId,
        flow_cookie_hash: [u8; 32],
        pasted_url_or_code: &str,
    ) -> Result<(), OperatorError> {
        let parsed = oauth::parse_pasted_callback(pasted_url_or_code)?;
        self.complete(
            cred_id,
            flow_cookie_hash,
            &parsed.code,
            &parsed.state,
            parsed.iss.as_deref(),
        )
        .await
    }

    pub async fn revoke(&self, cred_id: &CredentialId) -> Result<(), OperatorError> {
        let slot = self.oauth_slot(cred_id)?;
        let action = {
            let mut g = lock_unpoisoned(&slot.state);
            let act = g.begin_revoke();
            slot.notify.send_modify(|v| *v += 1);
            act
        };
        {
            let mut vault = self.core.vault.lock().await;
            if lock_unpoisoned(&slot.state).epoch == action.new_epoch {
                vault.save_record(
                    &slot.id,
                    StoredRecord {
                        binding: slot.config.binding,
                        endpoints: action.endpoints.clone(),
                        registration: action.registration.clone(),
                        grant: None,
                    },
                )?;
            }
        }
        if let Some(ep) = &action.endpoints {
            slot.revoke_best_effort(
                &self.core.outbound,
                ep,
                action.registration.as_ref(),
                action.access_to_revoke.as_deref(),
                action.refresh_to_revoke.as_ref(),
            )
            .await;
        }
        Ok(())
    }

    fn oauth_slot(&self, cred_id: &CredentialId) -> Result<&Arc<OAuthSlot>, OperatorError> {
        if let Some(slot) = self.core.slots.get(cred_id) {
            return Ok(slot);
        }
        if self.core.static_creds.contains_key(cred_id) {
            return Err(OperatorError::NotOAuthCredential(cred_id.clone()));
        }
        Err(OperatorError::UnknownCredential(cred_id.clone()))
    }

    fn enforce_global_pending_cap(&self, now_mono: Instant) {
        let mut total = 0usize;
        for slot in self.core.slots.values() {
            let mut g = lock_unpoisoned(&slot.state);
            g.pending.prune_expired(now_mono);
            total += g.pending.len();
        }
        while total >= MAX_PENDING_GLOBAL {
            let Some(slot) = self
                .core
                .slots
                .values()
                .max_by_key(|s| lock_unpoisoned(&s.state).pending.len())
            else {
                break;
            };
            if !lock_unpoisoned(&slot.state).pending.evict_oldest() {
                break;
            }
            total -= 1;
        }
    }
}

// -----------------------------------------------------------------------------
// Lease, 401 Replay, and Detached Refresh Orchestration
// -----------------------------------------------------------------------------

enum LeaseError {
    NeedsLogin,
    Backoff,
}
enum ReplayError {
    NeedsLogin,
    Reject502,
}

impl CoreRuntime {
    async fn lease_oauth(
        self: &Arc<Self>,
        slot: &Arc<OAuthSlot>,
    ) -> Result<(Arc<AccessSecret>, u64), LeaseError> {
        for _ in 0..3 {
            enum Step {
                Ready(Arc<AccessSecret>, u64),
                Wait(watch::Receiver<u64>),
                Err(LeaseError),
            }
            let step = {
                let mut g = lock_unpoisoned(&slot.state);
                match g.lease(Instant::now(), self.refresh_margin_secs) {
                    LeaseAction::Serve { access, token_gen } => Step::Ready(access, token_gen),
                    LeaseAction::ServeAndSpawn {
                        access,
                        token_gen,
                        flight,
                    } => {
                        spawn_refresh(Arc::clone(self), Arc::clone(slot), *flight);
                        Step::Ready(access, token_gen)
                    }
                    LeaseAction::SpawnAndWait(flight) => {
                        let rx = slot.notify.subscribe();
                        spawn_refresh(Arc::clone(self), Arc::clone(slot), *flight);
                        Step::Wait(rx)
                    }
                    LeaseAction::JoinFlight => Step::Wait(slot.notify.subscribe()),
                    LeaseAction::NeedsLogin => Step::Err(LeaseError::NeedsLogin),
                    LeaseAction::Reject502 => Step::Err(LeaseError::Backoff),
                }
            };
            match step {
                Step::Ready(a, g) => return Ok((a, g)),
                Step::Err(e) => return Err(e),
                Step::Wait(mut rx) => {
                    if tokio::time::timeout(WATCH_WAIT_TIMEOUT, rx.changed())
                        .await
                        .is_err()
                    {
                        return Err(LeaseError::Backoff);
                    }
                }
            }
        }
        Err(LeaseError::Backoff)
    }

    async fn resolve_buffered_401(
        self: &Arc<Self>,
        slot: &Arc<OAuthSlot>,
        seen_gen: u64,
    ) -> Result<Arc<AccessSecret>, ReplayError> {
        enum Step {
            Retry(Arc<AccessSecret>),
            Wait(watch::Receiver<u64>),
            Reject,
        }
        let step = {
            let mut g = lock_unpoisoned(&slot.state);
            match g.on_upstream_401(
                seen_gen,
                Instant::now(),
                self.refresh_margin_secs,
                FORCED_REFRESH_COOLDOWN_SECS,
            ) {
                Replay401Action::RetryImmediately { access } => Step::Retry(access),
                Replay401Action::SpawnAndWait(flight) => {
                    let rx = slot.notify.subscribe();
                    spawn_refresh(Arc::clone(self), Arc::clone(slot), *flight);
                    Step::Wait(rx)
                }
                Replay401Action::JoinFlightThenRetry => Step::Wait(slot.notify.subscribe()),
                Replay401Action::Reject502 => Step::Reject,
            }
        };
        match step {
            Step::Retry(a) => Ok(a),
            Step::Reject => Err(ReplayError::Reject502),
            Step::Wait(mut rx) => {
                if tokio::time::timeout(WATCH_WAIT_TIMEOUT, rx.changed())
                    .await
                    .is_err()
                {
                    return Err(ReplayError::Reject502);
                }
                match self.lease_oauth(slot).await {
                    Ok((a, new_gen)) if new_gen != seen_gen => Ok(a),
                    Err(LeaseError::NeedsLogin) => Err(ReplayError::NeedsLogin),
                    _ => Err(ReplayError::Reject502),
                }
            }
        }
    }

    fn handle_streaming_401(
        self: &Arc<Self>,
        slot: &Arc<OAuthSlot>,
        seen_gen: u64,
    ) -> Response<ProxyBody> {
        let refreshing = {
            let mut g = lock_unpoisoned(&slot.state);
            match g.on_upstream_401(
                seen_gen,
                Instant::now(),
                self.refresh_margin_secs,
                FORCED_REFRESH_COOLDOWN_SECS,
            ) {
                Replay401Action::SpawnAndWait(flight) => {
                    spawn_refresh(Arc::clone(self), Arc::clone(slot), *flight);
                    true
                }
                Replay401Action::JoinFlightThenRetry | Replay401Action::RetryImmediately { .. } => {
                    true
                }
                Replay401Action::Reject502 => false,
            }
        };
        if refreshing {
            let mut resp = json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream_token_refreshing",
                "token refresh in progress; retry request",
            );
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            resp
        } else {
            json_error(
                StatusCode::BAD_GATEWAY,
                "upstream_unauthorized",
                "upstream rejected credentials",
            )
        }
    }
}

fn spawn_refresh(core: Arc<CoreRuntime>, slot: Arc<OAuthSlot>, flight: RefreshFlight) {
    tokio::spawn(async move {
        let (cid, csec) = slot.config.resolve_creds(flight.registration.as_ref());
        let outcome = oauth::refresh_token(
            &core.outbound,
            &flight.endpoints,
            &cid,
            csec,
            &flight.refresh,
            slot.config.resource_url(),
        )
        .await;

        let phase1 = lock_unpoisoned(&slot.state).on_refresh_http_done(
            flight.flight_epoch,
            outcome,
            flight.refresh,
            Instant::now(),
            now_unix_secs(),
            core.refresh_margin_secs,
            random_jitter_secs(),
        );

        match phase1 {
            RefreshPhase1Action::Ignore => {}
            RefreshPhase1Action::OrphanRevoke { access, refresh } => {
                slot.revoke_best_effort(
                    &core.outbound,
                    &flight.endpoints,
                    flight.registration.as_ref(),
                    Some(&access),
                    refresh.as_ref(),
                )
                .await;
            }
            RefreshPhase1Action::TransientRecorded => {
                slot.notify.send_modify(|v| *v += 1);
            }
            RefreshPhase1Action::PersistCleared(stage12) => {
                let (endpoints, registration) = *stage12;
                {
                    let mut vault = core.vault.lock().await;
                    if lock_unpoisoned(&slot.state).epoch == flight.flight_epoch {
                        if let Err(err) = vault.save_record(
                            &slot.id,
                            StoredRecord {
                                binding: slot.config.binding,
                                endpoints,
                                registration,
                                grant: None,
                            },
                        ) {
                            tracing::error!(credential = %slot.id, error = %err, "failed to persist cleared grant");
                        }
                    }
                }
                slot.notify.send_modify(|v| *v += 1);
            }
            RefreshPhase1Action::PersistThenPublish(draft) => {
                if let Some((acc, rtok)) = finish_refresh_persist(&core, &slot, *draft).await {
                    slot.revoke_best_effort(
                        &core.outbound,
                        &flight.endpoints,
                        flight.registration.as_ref(),
                        Some(&acc),
                        rtok.as_ref(),
                    )
                    .await;
                }
            }
        }
    });
}

async fn finish_refresh_persist(
    core: &CoreRuntime,
    slot: &OAuthSlot,
    draft: RefreshDraft,
) -> Option<(AccessSecret, Option<RefreshSecret>)> {
    let mut vault = core.vault.lock().await;
    if lock_unpoisoned(&slot.state).epoch != draft.flight_epoch {
        return Some((draft.access, Some(draft.refresh)));
    }
    let stored = StoredGrant::snapshot_from(
        &draft.access,
        Some(&draft.refresh),
        draft.expires_at,
        draft.lifetime_secs,
    );
    let rec = StoredRecord {
        binding: slot.config.binding,
        endpoints: draft.endpoints.clone(),
        registration: draft.registration.clone(),
        grant: Some(stored),
    };
    if let Err(err) = vault.save_record(&slot.id, rec) {
        tracing::error!(credential = %slot.id, error = %err, "failed to persist refreshed grant");
        let act = {
            let mut g = lock_unpoisoned(&slot.state);
            let a = g.commit_refresh_persist_failed(
                draft.flight_epoch,
                draft.refresh,
                format!("vault persist failed: {err}"),
                Instant::now(),
                random_jitter_secs(),
            );
            slot.notify.send_modify(|v| *v += 1);
            a
        };
        return match act {
            PersistFailAction::RestoredWithBackoff => None,
            PersistFailAction::OrphanRevoke { refresh } => Some((draft.access, Some(refresh))),
        };
    }

    let (ep, reg) = (draft.endpoints.clone(), draft.registration.clone());
    let commit = {
        let mut g = lock_unpoisoned(&slot.state);
        let c = g.commit_refresh_persisted(draft);
        if matches!(c, CommitResult::Published) {
            slot.notify.send_modify(|v| *v += 1);
        }
        c
    };
    match commit {
        CommitResult::Published => None,
        CommitResult::OrphanRevoke { access, refresh } => {
            let _ = vault.save_record(
                &slot.id,
                StoredRecord {
                    binding: slot.config.binding,
                    endpoints: ep,
                    registration: reg,
                    grant: None,
                },
            );
            Some((access, refresh))
        }
    }
}

fn random_jitter_secs() -> u64 {
    random_bytes::<1>()
        .map(|b| u64::from(b[0] % 4))
        .unwrap_or(0)
}

fn body_exact_size<B: BodyExt>(body: &B) -> Option<u64> {
    body.size_hint().exact()
}

fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}
