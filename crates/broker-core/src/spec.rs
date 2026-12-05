use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use http::header::{HeaderName, HeaderValue, AUTHORIZATION};
use serde::{Deserialize, Deserializer, Serialize};

use crate::refined::{
    canonical_sha256, CleanPath, ClientName, CredentialId, OutboundUrl, PublicBaseUrl, RedirectUrl,
    RoutePrefix,
};
use crate::secret::{
    parse_vault_key, read_secret_file, read_secret_text, Client, ExposeWitness, KeyedVerifier,
    Operator, Secret, SecretError, Static, VaultKey,
};

const MIN_TOKEN_BYTES: usize = 32;
pub(crate) const RESERVED_AUTH_PARAMS: &[&str] = &[
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method",
    "scope",
    "resource",
];
const FORBIDDEN_INJECT_HEADERS: &[&str] = &[
    "host",
    "content-length",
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

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("configuration validation failed: {0}")]
    Invalid(String),
    #[error("secret loading failed for {field}: {message}")]
    Secret { field: String, message: String },
}

fn ensure(cond: bool, msg: impl Into<String>) -> Result<(), ConfigError> {
    cond.then_some(())
        .ok_or_else(|| ConfigError::Invalid(msg.into()))
}
fn non_empty_path(p: &Path, field: &str) -> Result<(), ConfigError> {
    ensure(!p.as_os_str().is_empty(), format!("{field}: empty path"))
}
fn sec_err(field: impl Into<String>) -> impl FnOnce(SecretError) -> ConfigError {
    move |e| ConfigError::Secret {
        field: field.into(),
        message: e.to_string(),
    }
}

/// Phase marker indexing `Spec<P>` (`Parsed` holds paths; `Loaded` holds in-memory secrets).
pub trait Phase {
    type Secret: fmt::Debug;
}
#[derive(Clone, Debug)]
pub struct Parsed;
impl Phase for Parsed {
    type Secret = SecretPath;
}
#[derive(Debug)]
pub(crate) struct Loaded;
impl Phase for Loaded {
    type Secret = LoadedSecret;
}
#[derive(Debug)]
pub(crate) enum LoadedSecret {
    VaultKey(VaultKey),
    Operator(Secret<Operator>),
    InboundClient(Secret<Client>),
    StaticToken(Secret<Static>),
    OAuthClientSecret(Secret<Client>),
}

/// File path to a secret (resolved against `$CREDENTIALS_DIRECTORY` when relative).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretPath(PathBuf);

impl SecretPath {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }
    pub fn as_path(&self) -> &Path {
        &self.0
    }
    pub fn resolve(&self, creds_dir: Option<&Path>) -> PathBuf {
        match creds_dir {
            Some(dir) if self.0.is_relative() => dir.join(&self.0),
            _ => self.0.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "P::Secret: Deserialize<'de>")
)]
pub struct Spec<P: Phase> {
    #[serde(default)]
    pub server: ServerSpec,
    pub storage: StorageSpec<P>,
    pub ui: UiSpec<P>,
    pub clients: BTreeMap<ClientName, ClientSpec<P>>,
    pub credentials: BTreeMap<CredentialId, CredentialSpec<P>>,
    pub routes: BTreeMap<RoutePrefix, RouteSpec>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServerSpec {
    pub proxy_listen: SocketAddr,
    pub ui_listen: SocketAddr,
    pub refresh_margin_secs: u64,
    pub pending_auth_ttl_secs: u64,
    pub connect_timeout_secs: u64,
    pub max_concurrent_proxy_requests: usize,
}
impl Default for ServerSpec {
    fn default() -> Self {
        Self {
            proxy_listen: SocketAddr::from(([127, 0, 0, 1], 8090)),
            ui_listen: SocketAddr::from(([127, 0, 0, 1], 8092)),
            refresh_margin_secs: 300,
            pending_auth_ttl_secs: 600,
            connect_timeout_secs: 10,
            max_concurrent_proxy_requests: 256,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "P::Secret: Deserialize<'de>")
)]
pub struct StorageSpec<P: Phase> {
    pub dir: PathBuf,
    pub key_file: P::Secret,
}

fn default_ui_title() -> String {
    "OAuth Broker".to_owned()
}
fn default_auth_header() -> HeaderName {
    AUTHORIZATION
}
fn default_dcr_client_name() -> String {
    "oauth-broker".to_owned()
}
fn de_header_name<'de, D: Deserializer<'de>>(d: D) -> Result<HeaderName, D::Error> {
    HeaderName::from_bytes(String::deserialize(d)?.as_bytes()).map_err(serde::de::Error::custom)
}

#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "P::Secret: Deserialize<'de>")
)]
pub struct UiSpec<P: Phase> {
    pub public_base_url: PublicBaseUrl,
    #[serde(default = "default_ui_title")]
    pub title: String,
    #[serde(default)]
    pub operator_token_file: Option<P::Secret>,
    #[serde(default)]
    pub allow_unauthenticated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientRoutes {
    All,
    Only(BTreeSet<RoutePrefix>),
}
impl ClientRoutes {
    pub fn allows(&self, prefix: &RoutePrefix) -> bool {
        matches!(self, Self::All) || matches!(self, Self::Only(set) if set.contains(prefix))
    }
}
impl<'de> Deserialize<'de> for ClientRoutes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let items = Vec::<String>::deserialize(d)?;
        if items.is_empty() {
            return Err(serde::de::Error::custom("client routes must not be empty"));
        }
        if items.iter().any(|s| s == "*") {
            return (items.len() == 1).then_some(Self::All).ok_or_else(|| {
                serde::de::Error::custom("wildcard '*' cannot combine with prefixes")
            });
        }
        items
            .into_iter()
            .map(|raw| RoutePrefix::from_str(&raw).map_err(serde::de::Error::custom))
            .collect::<Result<BTreeSet<_>, _>>()
            .map(Self::Only)
    }
}

#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "P::Secret: Deserialize<'de>")
)]
pub struct ClientSpec<P: Phase> {
    pub token_file: P::Secret,
    pub routes: ClientRoutes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InjectAs {
    pub header: HeaderName,
    pub prefix: String,
}

#[derive(Debug, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "P::Secret: Deserialize<'de>")
)]
pub struct StaticCredential<P: Phase> {
    pub token_file: P::Secret,
    #[serde(default = "default_auth_header", deserialize_with = "de_header_name")]
    pub header: HeaderName,
    #[serde(default)]
    pub prefix: Option<String>,
}
impl<P: Phase> StaticCredential<P> {
    pub fn effective_prefix(&self) -> &str {
        self.prefix
            .as_deref()
            .unwrap_or(if self.header == AUTHORIZATION {
                "Bearer "
            } else {
                ""
            })
    }
    pub fn inject_as(&self) -> InjectAs {
        InjectAs {
            header: self.header.clone(),
            prefix: self.effective_prefix().to_owned(),
        }
    }
}

/// Captures any leftover keys from `#[serde(flatten)]` and fails deserialization.
#[derive(Clone, Copy, Debug, Default)]
struct DenyUnknown;
impl<'de> Deserialize<'de> for DenyUnknown {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = DenyUnknown;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("no unknown fields")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut m: A,
            ) -> Result<Self::Value, A::Error> {
                match m.next_key::<String>()? {
                    Some(k) => Err(serde::de::Error::unknown_field(&k, &[])),
                    None => Ok(DenyUnknown),
                }
            }
        }
        d.deserialize_map(V)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OAuthCommon {
    #[serde(alias = "authorization_endpoint")]
    pub auth_url: Option<OutboundUrl>,
    #[serde(alias = "token_endpoint")]
    pub token_url: Option<OutboundUrl>,
    #[serde(alias = "revocation_endpoint")]
    pub revocation_url: Option<OutboundUrl>,
    #[serde(alias = "registration_endpoint")]
    pub registration_url: Option<OutboundUrl>,
    pub auth_server: Option<OutboundUrl>,
    pub resource: Option<OutboundUrl>,
    pub scopes: Vec<String>,
    pub redirect_uri: Option<RedirectUrl>,
    pub extra_auth_params: BTreeMap<String, String>,
    #[serde(flatten, skip_serializing)]
    _deny_unknown: DenyUnknown,
}

#[derive(Clone, Copy, Debug)]
pub enum EndpointMode<'a> {
    AuthServer(&'a OutboundUrl),
    Resource(&'a OutboundUrl),
    Explicit {
        auth_url: &'a OutboundUrl,
        token_url: &'a OutboundUrl,
        revocation_url: Option<&'a OutboundUrl>,
        registration_url: Option<&'a OutboundUrl>,
    },
}
impl OAuthCommon {
    pub fn endpoint_mode(&self) -> Option<EndpointMode<'_>> {
        if let Some(u) = &self.auth_server {
            return Some(EndpointMode::AuthServer(u));
        }
        if let Some(u) = &self.resource {
            return Some(EndpointMode::Resource(u));
        }
        Some(EndpointMode::Explicit {
            auth_url: self.auth_url.as_ref()?,
            token_url: self.token_url.as_ref()?,
            revocation_url: self.revocation_url.as_ref(),
            registration_url: self.registration_url.as_ref(),
        })
    }
    pub fn effective_redirect_uri(&self, base: &PublicBaseUrl, id: &CredentialId) -> RedirectUrl {
        self.redirect_uri
            .clone()
            .unwrap_or_else(|| base.callback_url(id))
    }
    pub fn is_manual_paste(&self) -> bool {
        self.redirect_uri.is_some()
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", bound(deserialize = "P::Secret: Deserialize<'de>"))]
pub enum CredentialSpec<P: Phase> {
    #[serde(rename = "static")]
    Static(StaticCredential<P>),
    #[serde(rename = "oauth_static")]
    OAuthStatic {
        #[serde(flatten)]
        common: OAuthCommon,
        client_id: String,
        #[serde(default)]
        client_secret_file: Option<P::Secret>,
    },
    #[serde(rename = "oauth_dcr")]
    OAuthDcr {
        #[serde(flatten)]
        common: OAuthCommon,
        #[serde(default = "default_dcr_client_name")]
        client_name: String,
    },
}

impl<P: Phase> CredentialSpec<P> {
    pub fn inject_as(&self) -> InjectAs {
        match self {
            Self::Static(s) => s.inject_as(),
            _ => InjectAs {
                header: AUTHORIZATION,
                prefix: "Bearer ".to_owned(),
            },
        }
    }
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Static(_) => "static",
            Self::OAuthStatic { .. } => "oauth_static",
            Self::OAuthDcr { .. } => "oauth_dcr",
        }
    }
    /// Deterministic SHA-256 hash binding vault state to credential config (incl. `extra_auth_params`).
    pub fn binding_hash(&self, base: &PublicBaseUrl, id: &CredentialId) -> [u8; 32] {
        #[derive(Serialize)]
        enum Input<'a> {
            Static(&'a CredentialId, &'a str, &'a str),
            OAuthStatic(
                &'a CredentialId,
                &'a str,
                bool,
                &'a OAuthCommon,
                RedirectUrl,
            ),
            OAuthDcr(&'a CredentialId, &'a str, &'a OAuthCommon, RedirectUrl),
        }
        let input = match self {
            Self::Static(s) => Input::Static(id, s.header.as_str(), s.effective_prefix()),
            Self::OAuthStatic {
                common,
                client_id,
                client_secret_file,
            } => Input::OAuthStatic(
                id,
                client_id,
                client_secret_file.is_some(),
                common,
                common.effective_redirect_uri(base, id),
            ),
            Self::OAuthDcr {
                common,
                client_name,
            } => Input::OAuthDcr(
                id,
                client_name,
                common,
                common.effective_redirect_uri(base, id),
            ),
        };
        canonical_sha256(b"oauth-broker/binding/v2", &input)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSpec {
    pub credential: CredentialId,
    pub upstream: OutboundUrl,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    };
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    let lex = normalize_lexical(path);
    let (mut cur, mut tail) = (lex.as_path(), Vec::new());
    loop {
        if let Ok(mut canon) = fs::canonicalize(cur) {
            tail.into_iter().rev().for_each(|part| canon.push(part));
            return canon;
        }
        match (cur.file_name(), cur.parent()) {
            (Some(n), Some(p)) => {
                tail.push(n.to_os_string());
                cur = p;
            }
            _ => return lex,
        }
    }
}

fn path_inside_dir(dir: &Path, cand: &Path) -> bool {
    normalize_lexical(cand).starts_with(normalize_lexical(dir))
        || canonicalize_best_effort(cand).starts_with(canonicalize_best_effort(dir))
}

fn validate_oauth(
    id: &CredentialId,
    c: &OAuthCommon,
    dcr: bool,
    conf: bool,
) -> Result<(), ConfigError> {
    let exp = c.auth_url.is_some()
        || c.token_url.is_some()
        || c.revocation_url.is_some()
        || c.registration_url.is_some();
    let n =
        usize::from(c.auth_server.is_some()) + usize::from(c.resource.is_some()) + usize::from(exp);
    ensure(
        n == 1,
        format!("credentials.{id}: set exactly one endpoint mode"),
    )?;
    ensure(
        !(c.resource.is_some() && conf),
        format!("credentials.{id}: secret forbidden with resource"),
    )?;
    if exp {
        ensure(
            c.auth_url.is_some() && c.token_url.is_some(),
            format!("credentials.{id}: need auth_url+token_url"),
        )?;
        ensure(
            !dcr || c.registration_url.is_some(),
            format!("credentials.{id}: dcr needs registration_url"),
        )?;
        ensure(
            dcr || c.registration_url.is_none(),
            format!("credentials.{id}: static forbids registration_url"),
        )?;
    }
    for s in &c.scopes {
        let ok = !s.is_empty() && !s.chars().any(|ch| ch.is_whitespace() || ch.is_control());
        ensure(ok, format!("credentials.{id}: invalid scope '{s}'"))?;
    }
    for k in c.extra_auth_params.keys() {
        let reserved = RESERVED_AUTH_PARAMS
            .iter()
            .any(|r| r.eq_ignore_ascii_case(k));
        ensure(
            !k.trim().is_empty() && !reserved,
            format!("credentials.{id}: invalid param '{k}'"),
        )?;
    }
    Ok(())
}

impl Spec<Parsed> {
    pub fn validate(&self, creds_dir: Option<&Path>) -> Result<(), ConfigError> {
        let s = &self.server;
        ensure(
            s.proxy_listen != s.ui_listen,
            "proxy_listen and ui_listen must differ",
        )?;
        ensure(
            s.refresh_margin_secs >= 1,
            "refresh_margin_secs must be >= 1",
        )?;
        ensure(
            (30..=3600).contains(&s.pending_auth_ttl_secs),
            "pending_auth_ttl_secs not in 30..=3600",
        )?;
        ensure(
            s.connect_timeout_secs >= 1,
            "connect_timeout_secs must be >= 1",
        )?;
        ensure(
            s.max_concurrent_proxy_requests >= 1,
            "max_concurrent_proxy_requests < 1",
        )?;
        non_empty_path(&self.storage.dir, "storage.dir")?;
        non_empty_path(self.storage.key_file.as_path(), "storage.key_file")?;
        let key_res = self.storage.key_file.resolve(creds_dir);
        let inside = path_inside_dir(&self.storage.dir, &key_res)
            || path_inside_dir(&self.storage.dir, self.storage.key_file.as_path());
        ensure(
            !inside,
            "storage.key_file must be strictly outside storage.dir",
        )?;
        ensure(
            !self.ui.title.trim().is_empty(),
            "ui.title must not be blank",
        )?;
        match (&self.ui.operator_token_file, self.ui.allow_unauthenticated) {
            (Some(p), false) => non_empty_path(p.as_path(), "ui.operator_token_file")?,
            (None, true) => ensure(
                s.ui_listen.ip().is_loopback() && self.ui.public_base_url.is_loopback_http(),
                "allow_unauthenticated requires loopback ui_listen and loopback http public_base_url",
            )?,
            _ => {
                return Err(ConfigError::Invalid(
                    "ui: XOR operator_token_file / allow_unauthenticated".into(),
                ))
            }
        }
        ensure(!self.clients.is_empty(), "clients must not be empty")?;
        ensure(!self.routes.is_empty(), "routes must not be empty")?;
        for (name, c) in &self.clients {
            non_empty_path(
                c.token_file.as_path(),
                &format!("clients.{name}.token_file"),
            )?;
            if let ClientRoutes::Only(ps) = &c.routes {
                for p in ps {
                    ensure(
                        self.routes.contains_key(p),
                        format!("clients.{name}: unknown route '{p}'"),
                    )?;
                }
            }
        }
        for (id, cred) in &self.credentials {
            match cred {
                CredentialSpec::Static(st) => {
                    non_empty_path(
                        st.token_file.as_path(),
                        &format!("credentials.{id}.token_file"),
                    )?;
                    ensure(
                        !FORBIDDEN_INJECT_HEADERS.contains(&st.header.as_str()),
                        format!("credentials.{id}: forbidden header"),
                    )?;
                    HeaderValue::from_str(&format!("{}x", st.effective_prefix())).map_err(
                        |_| ConfigError::Invalid(format!("credentials.{id}: invalid prefix")),
                    )?;
                }
                CredentialSpec::OAuthStatic {
                    common,
                    client_id,
                    client_secret_file,
                } => {
                    ensure(
                        !client_id.trim().is_empty(),
                        format!("credentials.{id}: blank client_id"),
                    )?;
                    if let Some(p) = client_secret_file {
                        non_empty_path(
                            p.as_path(),
                            &format!("credentials.{id}.client_secret_file"),
                        )?;
                    }
                    validate_oauth(id, common, false, client_secret_file.is_some())?;
                }
                CredentialSpec::OAuthDcr {
                    common,
                    client_name,
                } => {
                    ensure(
                        !client_name.trim().is_empty(),
                        format!("credentials.{id}: blank client_name"),
                    )?;
                    validate_oauth(id, common, true, false)?;
                }
            }
        }
        for (prefix, route) in &self.routes {
            let cred = self.credentials.get(&route.credential).ok_or_else(|| {
                ConfigError::Invalid(format!("routes.{prefix}: unknown credential"))
            })?;
            ensure(
                route.upstream.as_url().query().is_none(),
                format!("routes.{prefix}: upstream URL must not contain a query string"),
            )?;
            CleanPath::parse(route.upstream.as_url().path()).map_err(|e| {
                ConfigError::Invalid(format!("routes.{prefix}: bad upstream path: {e}"))
            })?;
            let inject_hdr = cred.inject_as().header;
            for (k, v) in &route.extra_headers {
                let name = HeaderName::from_bytes(k.as_bytes()).map_err(|_| {
                    ConfigError::Invalid(format!("routes.{prefix}: bad header '{k}'"))
                })?;
                HeaderValue::from_str(v).map_err(|_| {
                    ConfigError::Invalid(format!("routes.{prefix}: bad header value"))
                })?;
                let bad = FORBIDDEN_INJECT_HEADERS.contains(&name.as_str())
                    || matches!(name.as_str(), "authorization" | "cookie")
                    || name == inject_hdr;
                ensure(
                    !bad,
                    format!("routes.{prefix}: forbidden extra_header '{name}'"),
                )?;
            }
        }
        self.reject_unenforceable_carve_outs()
    }

    /// A route allow-list is an access boundary only between *authorities* — a credential,
    /// or an upstream origin. Inside one authority it is not: the upstream decides which
    /// spellings of a path name the same resource (case, `;params`, encodings), and a
    /// client is free to send any header a route would add. So if a client may use route
    /// `P` but not route `Q`, and everything `Q` forwards is also forwardable through `P`
    /// (same credential, same origin, `Q`'s upstream path under `P`'s, and no header pinned
    /// by `P` that `Q` lacks), then withholding `Q` protects nothing. Such a configuration
    /// states a boundary the broker cannot keep, so it is refused rather than half-kept.
    fn reject_unenforceable_carve_outs(&self) -> Result<(), ConfigError> {
        let base = |r: &RouteSpec| CleanPath::parse(r.upstream.as_url().path()).ok();
        let subsumes = |p: &RouteSpec, q: &RouteSpec| {
            let (Some(bp), Some(bq)) = (base(p), base(q)) else {
                return false;
            };
            let pinned_by_q = |k: &str, v: &str| {
                q.extra_headers
                    .iter()
                    .any(|(qk, qv)| qk.eq_ignore_ascii_case(k) && qv == v)
            };
            p.credential == q.credential
                && p.upstream.origin() == q.upstream.origin()
                && bq.segments().starts_with(bp.segments())
                && p.extra_headers.iter().all(|(k, v)| pinned_by_q(k, v))
        };
        for (name, client) in &self.clients {
            let ClientRoutes::Only(allowed) = &client.routes else {
                continue;
            };
            let granted = || {
                allowed
                    .iter()
                    .filter_map(|p| Some((p, self.routes.get(p)?)))
            };
            for (q_prefix, q) in self.routes.iter().filter(|(q, _)| !allowed.contains(q)) {
                if let Some((p_prefix, _)) = granted().find(|(_, p)| subsumes(p, q)) {
                    return Err(ConfigError::Invalid(format!(
                        "clients.{name}: route '{q_prefix}' is withheld, but route '{p_prefix}' \
                         already reaches the same upstream paths with the same credential; a path \
                         prefix is not an access boundary within one upstream. Grant \
                         '{q_prefix}' as well, or give it a separate credential"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Non-destructively verifies `storage.dir` (if present) and every secret file
    /// without opening `state.sealed` or acquiring `vault.lock`.
    pub fn check_secret_files(&self, creds_dir: Option<&Path>) -> Result<(), ConfigError> {
        match fs::symlink_metadata(&self.storage.dir) {
            Ok(m) => ensure(
                !m.file_type().is_symlink() && m.is_dir(),
                "storage.dir must be non-symlink dir",
            )?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(ConfigError::Invalid(format!(
                    "cannot inspect storage.dir: {e}"
                )))
            }
        }
        let _ = load_secrets(self, creds_dir)?;
        Ok(())
    }

    pub(crate) fn load(self, creds_dir: Option<&Path>) -> Result<Spec<Loaded>, ConfigError> {
        self.validate(creds_dir)?;
        load_secrets(&self, creds_dir)
    }
}

fn load_min_token(
    p: &SecretPath,
    dir: Option<&Path>,
    field: &str,
) -> Result<zeroize::Zeroizing<String>, ConfigError> {
    let tok = read_secret_text(p, dir).map_err(sec_err(field))?;
    ensure(
        tok.len() >= MIN_TOKEN_BYTES,
        format!("{field}: must be >= {MIN_TOKEN_BYTES} bytes"),
    )?;
    Ok(tok)
}

fn load_secrets(parsed: &Spec<Parsed>, dir: Option<&Path>) -> Result<Spec<Loaded>, ConfigError> {
    let raw_key =
        read_secret_file(&parsed.storage.key_file, dir).map_err(sec_err("storage.key_file"))?;
    let vault_key = parse_vault_key(&raw_key).map_err(sec_err("storage.key_file"))?;
    let op_tok = parsed
        .ui
        .operator_token_file
        .as_ref()
        .map(|p| {
            load_min_token(p, dir, "ui.operator_token_file")
                .map(|t| LoadedSecret::Operator(Secret::new(t)))
        })
        .transpose()?;

    let mut clients = BTreeMap::new();
    for (name, c) in &parsed.clients {
        let tok = load_min_token(&c.token_file, dir, &format!("clients.{name}.token_file"))?;
        clients.insert(
            name.clone(),
            ClientSpec {
                token_file: LoadedSecret::InboundClient(Secret::new(tok)),
                routes: c.routes.clone(),
            },
        );
    }
    let pairs: Vec<_> = clients
        .iter()
        .map(|(n, c)| match &c.token_file {
            LoadedSecret::InboundClient(s) => (
                n.as_str().to_owned(),
                s.expose(ExposeWitness::for_wire()).as_bytes(),
            ),
            _ => unreachable!(),
        })
        .collect();
    KeyedVerifier::new(pairs).map_err(sec_err("clients"))?;

    let mut credentials = BTreeMap::new();
    for (id, cred) in &parsed.credentials {
        let loaded = match cred {
            CredentialSpec::Static(s) => {
                let f = format!("credentials.{id}.token_file");
                let tok = read_secret_text(&s.token_file, dir).map_err(sec_err(&f))?;
                HeaderValue::from_str(&format!("{}{}", s.effective_prefix(), &*tok))
                    .map_err(|_| ConfigError::Invalid(format!("{f}: invalid HTTP header value")))?;
                CredentialSpec::Static(StaticCredential {
                    token_file: LoadedSecret::StaticToken(Secret::new(tok)),
                    header: s.header.clone(),
                    prefix: s.prefix.clone(),
                })
            }
            CredentialSpec::OAuthStatic {
                common,
                client_id,
                client_secret_file,
            } => {
                let sec = client_secret_file
                    .as_ref()
                    .map(|p| {
                        read_secret_text(p, dir)
                            .map_err(sec_err(format!("credentials.{id}.client_secret_file")))
                            .map(|t| LoadedSecret::OAuthClientSecret(Secret::new(t)))
                    })
                    .transpose()?;
                CredentialSpec::OAuthStatic {
                    common: common.clone(),
                    client_id: client_id.clone(),
                    client_secret_file: sec,
                }
            }
            CredentialSpec::OAuthDcr {
                common,
                client_name,
            } => CredentialSpec::OAuthDcr {
                common: common.clone(),
                client_name: client_name.clone(),
            },
        };
        credentials.insert(id.clone(), loaded);
    }

    Ok(Spec {
        server: parsed.server.clone(),
        storage: StorageSpec {
            dir: parsed.storage.dir.clone(),
            key_file: LoadedSecret::VaultKey(vault_key),
        },
        ui: UiSpec {
            public_base_url: parsed.ui.public_base_url.clone(),
            title: parsed.ui.title.clone(),
            operator_token_file: op_tok,
            allow_unauthenticated: parsed.ui.allow_unauthenticated,
        },
        clients,
        credentials,
        routes: parsed.routes.clone(),
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use tempfile::tempdir;

    use super::*;

    const HOMELAB_SAMPLE_TOML: &str = r#"
[server]
proxy_listen = "0.0.0.0:8090"
ui_listen = "127.0.0.1:8092"
refresh_margin_secs = 300
pending_auth_ttl_secs = 600
connect_timeout_secs = 10
max_concurrent_proxy_requests = 256

[storage]
dir = "/var/lib/oauth-broker/vault"
key_file = "storage.key"

[ui]
public_base_url = "https://homelab.example.ts.net"
title = "Homelab OAuth Broker"
operator_token_file = "operator.token"

[clients.claude]
token_file = "claude.token"
routes = ["/google-personal/drive", "/slack-work", "/notion-work", "/static"]

[clients.admin]
token_file = "admin.token"
routes = ["*"]

[credentials.static-api]
type = "static"
token_file = "static-api.token"
header = "X-API-Key"
prefix = ""

[credentials.google-personal]
type = "oauth_static"
auth_server = "https://accounts.google.com"
client_id = "google-client-id"
client_secret_file = "google.client_secret"
scopes = ["https://www.googleapis.com/auth/drive.readonly"]
extra_auth_params = { access_type = "offline", prompt = "consent" }

[credentials.slack-work]
type = "oauth_static"
resource = "https://mcp.slack.com/mcp"
client_id = "slack-client-id"
redirect_uri = "http://localhost:3118/oauth/callback"

[credentials.notion-work]
type = "oauth_dcr"
resource = "https://mcp.notion.com/mcp"
client_name = "homelab-oauth-broker"

[routes."/static"]
credential = "static-api"
upstream = "https://static.example.com/api"
extra_headers = { "X-Forwarded-Service" = "static-api" }

[routes."/google-personal/drive"]
credential = "google-personal"
upstream = "https://drivemcp.googleapis.com/mcp/v1self"

[routes."/slack-work"]
credential = "slack-work"
upstream = "https://mcp.slack.com/mcp"

[routes."/notion-work"]
credential = "notion-work"
upstream = "https://mcp.notion.com/mcp"
"#;

    fn sample() -> Spec<Parsed> {
        toml::from_str(HOMELAB_SAMPLE_TOML).unwrap()
    }

    #[test]
    fn parses_and_validates_homelab_and_explicit_alias_configs() {
        let spec = sample();
        spec.validate(None).unwrap();
        assert_eq!(spec.credentials.len(), 4);
        assert_eq!(spec.routes.len(), 4);
        let slack_id = CredentialId::from_str("slack-work").unwrap();
        let CredentialSpec::OAuthStatic { common, .. } = &spec.credentials[&slack_id] else {
            panic!("expected oauth_static");
        };
        assert!(common.is_manual_paste());

        let explicit_toml = r#"
[storage]
dir = "/var/lib/oauth-broker/vault"
key_file = "storage.key"
[ui]
public_base_url = "http://127.0.0.1:8092"
allow_unauthenticated = true
[clients.c]
token_file = "c.token"
routes = ["*"]
[credentials.dcr]
type = "oauth_dcr"
authorization_endpoint = "https://idp.example.com/authorize"
token_endpoint = "https://idp.example.com/token"
registration_endpoint = "https://idp.example.com/register"
[credentials.bearer]
type = "static"
token_file = "b.token"
[credentials.key]
type = "static"
token_file = "k.token"
header = "X-API-Key"
[routes."/dcr"]
credential = "dcr"
upstream = "https://api.example.com/v1"
"#;
        let exp: Spec<Parsed> = toml::from_str(explicit_toml).unwrap();
        exp.validate(None).unwrap();
        assert_eq!(
            exp.credentials[&CredentialId::from_str("bearer").unwrap()]
                .inject_as()
                .prefix,
            "Bearer "
        );
        assert_eq!(
            exp.credentials[&CredentialId::from_str("key").unwrap()]
                .inject_as()
                .prefix,
            ""
        );
    }

    #[test]
    fn denies_unknown_fields_in_every_section_and_credential_variant() {
        for (needle, replacement) in [
            (
                "connect_timeout_secs = 10",
                "connect_timeout_secs = 10\nbogus = 1",
            ),
            (
                "key_file = \"storage.key\"",
                "key_file = \"storage.key\"\nbogus = 1",
            ),
            (
                "title = \"Homelab OAuth Broker\"",
                "title = \"Homelab OAuth Broker\"\nbogus = 1",
            ),
            ("routes = [\"*\"]", "routes = [\"*\"]\nbogus = 1"),
            (
                "header = \"X-API-Key\"",
                "header = \"X-API-Key\"\nbogus = 1",
            ),
            (
                "client_id = \"google-client-id\"",
                "client_id = \"google-client-id\"\nbogus = 1",
            ),
            (
                "client_name = \"homelab-oauth-broker\"",
                "client_name = \"homelab-oauth-broker\"\nbogus = 1",
            ),
            (
                "upstream = \"https://mcp.notion.com/mcp\"",
                "upstream = \"https://mcp.notion.com/mcp\"\nbogus = 1",
            ),
        ] {
            let mutated = HOMELAB_SAMPLE_TOML.replace(needle, replacement);
            assert!(
                toml::from_str::<Spec<Parsed>>(&mutated).is_err(),
                "expected unknown field rejection near {needle}"
            );
        }
    }

    #[test]
    fn enforces_cross_field_validation_invariants() {
        let mut s = sample();
        s.server.pending_auth_ttl_secs = 3601;
        assert!(s.validate(None).is_err());

        let mut s = sample();
        s.server.proxy_listen = s.server.ui_listen;
        assert!(s.validate(None).is_err());

        let mut s = sample();
        s.ui.operator_token_file = None;
        s.ui.allow_unauthenticated = true;
        s.server.ui_listen = SocketAddr::from(([0, 0, 0, 0], 8092));
        s.ui.public_base_url = PublicBaseUrl::from_str("http://127.0.0.1:8092").unwrap();
        assert!(s.validate(None).is_err());

        // M1: allow_unauthenticated = true MUST reject non-loopback public_base_url even with loopback ui_listen!
        let mut s = sample();
        s.ui.operator_token_file = None;
        s.ui.allow_unauthenticated = true;
        s.server.ui_listen = SocketAddr::from(([127, 0, 0, 1], 8092));
        s.ui.public_base_url = PublicBaseUrl::from_str("https://example.ts.net").unwrap();
        assert!(s.validate(None).is_err());

        let mut s = sample();
        let slack_id = CredentialId::from_str("slack-work").unwrap();
        if let CredentialSpec::OAuthStatic {
            client_secret_file, ..
        } = s.credentials.get_mut(&slack_id).unwrap()
        {
            *client_secret_file = Some(SecretPath::new("secret.txt"));
        }
        assert!(s.validate(None).is_err());

        let mut s = sample();
        let notion_id = CredentialId::from_str("notion-work").unwrap();
        if let CredentialSpec::OAuthDcr { common, .. } = s.credentials.get_mut(&notion_id).unwrap()
        {
            common.resource = None;
            common.auth_url = Some(OutboundUrl::from_str("https://a.example.com/auth").unwrap());
            common.token_url = Some(OutboundUrl::from_str("https://a.example.com/token").unwrap());
        }
        assert!(s.validate(None).is_err());

        for reserved in ["scope", "resource", "state", "code_challenge"] {
            let mut s = sample();
            let gid = CredentialId::from_str("google-personal").unwrap();
            if let CredentialSpec::OAuthStatic { common, .. } = s.credentials.get_mut(&gid).unwrap()
            {
                common.extra_auth_params.insert(reserved.into(), "x".into());
            }
            assert!(s.validate(None).is_err(), "should reject {reserved}");
        }

        for hdr in ["X-API-Key", "Authorization", "Cookie", "Connection"] {
            let mut s = sample();
            let p = RoutePrefix::from_str("/static").unwrap();
            s.routes
                .get_mut(&p)
                .unwrap()
                .extra_headers
                .insert(hdr.into(), "x".into());
            assert!(s.validate(None).is_err(), "should reject header {hdr}");
        }

        // OAuth endpoint mode ambiguity (0 modes or 2 modes) and static registration_url rejected.
        let mut s = sample();
        let gid = CredentialId::from_str("google-personal").unwrap();
        if let CredentialSpec::OAuthStatic { common, .. } = s.credentials.get_mut(&gid).unwrap() {
            common.resource = Some(OutboundUrl::from_str("https://api.example.com").unwrap());
        }
        assert!(s.validate(None).is_err());

        let mut s = sample();
        if let CredentialSpec::OAuthStatic { common, .. } = s.credentials.get_mut(&gid).unwrap() {
            common.scopes.push("bad scope".into());
        }
        assert!(s.validate(None).is_err());

        // Client route validation: empty, wildcard + prefix, and unknown prefix rejected.
        assert!(toml::from_str::<Spec<Parsed>>(
            &HOMELAB_SAMPLE_TOML.replace("routes = [\"*\"]", "routes = []")
        )
        .is_err());
        assert!(toml::from_str::<Spec<Parsed>>(
            &HOMELAB_SAMPLE_TOML.replace("routes = [\"*\"]", "routes = [\"*\", \"/static\"]")
        )
        .is_err());
        let bad_client: Spec<Parsed> = toml::from_str(
            &HOMELAB_SAMPLE_TOML.replace("routes = [\"*\"]", "routes = [\"/missing\"]"),
        )
        .unwrap();
        assert!(bad_client.validate(None).is_err());

        // Upstream URLs with query strings are rejected (N-L8).
        let mut s = sample();
        let p = RoutePrefix::from_str("/static").unwrap();
        s.routes.get_mut(&p).unwrap().upstream =
            OutboundUrl::from_str("https://static.example.com/api?tenant=1").unwrap();
        assert!(s.validate(None).is_err());
    }

    /// `claude` holds `/static` (-> `https://static.example.com/api`, credential `static-api`).
    /// Adds a route the client is *not* granted and reports whether the config is accepted.
    fn withheld_route_accepted(credential: &str, upstream: &str, headers: &[(&str, &str)]) -> bool {
        let mut s = sample();
        s.routes.insert(
            RoutePrefix::from_str("/static/admin").unwrap(),
            RouteSpec {
                credential: CredentialId::from_str(credential).unwrap(),
                upstream: OutboundUrl::from_str(upstream).unwrap(),
                extra_headers: headers
                    .iter()
                    .map(|&(k, v)| (k.to_owned(), v.to_owned()))
                    .collect(),
            },
        );
        s.validate(None).is_ok()
    }

    #[test]
    fn path_prefix_is_not_an_access_boundary_within_one_upstream() {
        let pinned = [("x-forwarded-service", "static-api")];

        // Unenforceable: the withheld route forwards nothing `/static` cannot already forward
        // (`/static/Admin`, `/static/admin;v=1`, ... are the upstream's to interpret).
        for upstream in [
            "https://static.example.com/api/admin",
            "https://static.example.com/api",
        ] {
            assert!(!withheld_route_accepted("static-api", upstream, &pinned));
            let more = [pinned[0], ("X-Mode", "admin")];
            assert!(!withheld_route_accepted("static-api", upstream, &more));
        }
        let err = {
            let mut s = sample();
            s.routes.insert(
                RoutePrefix::from_str("/static/admin").unwrap(),
                RouteSpec {
                    credential: CredentialId::from_str("static-api").unwrap(),
                    upstream: OutboundUrl::from_str("https://static.example.com/api/admin")
                        .unwrap(),
                    extra_headers: BTreeMap::from([(
                        "X-Forwarded-Service".to_owned(),
                        "static-api".to_owned(),
                    )]),
                },
            );
            s.validate(None).unwrap_err().to_string()
        };
        assert!(
            err.contains("clients.claude") && err.contains("'/static/admin'"),
            "{err}"
        );

        // Enforceable: a different authority, a disjoint upstream path, or a header that
        // only the granted route pins (the upstream may key on it).
        assert!(withheld_route_accepted(
            "google-personal",
            "https://static.example.com/api/admin",
            &pinned
        ));
        assert!(withheld_route_accepted(
            "static-api",
            "https://other.example.com/api/admin",
            &pinned
        ));
        assert!(withheld_route_accepted(
            "static-api",
            "https://static.example.com/admin",
            &pinned
        ));
        assert!(withheld_route_accepted(
            "static-api",
            "https://static.example.com/apiary",
            &pinned
        ));
        assert!(withheld_route_accepted(
            "static-api",
            "https://static.example.com/api/admin",
            &[]
        ));
        assert!(withheld_route_accepted(
            "static-api",
            "https://static.example.com/api/admin",
            &[("X-Forwarded-Service", "other")]
        ));

        // Granting the nested route too, or holding the wildcard, is not a carve-out.
        let nested = RoutePrefix::from_str("/static/admin").unwrap();
        let mut s = sample();
        s.routes.insert(
            nested.clone(),
            RouteSpec {
                credential: CredentialId::from_str("static-api").unwrap(),
                upstream: OutboundUrl::from_str("https://static.example.com/api/admin").unwrap(),
                extra_headers: BTreeMap::new(),
            },
        );
        s.routes
            .get_mut(&RoutePrefix::from_str("/static").unwrap())
            .unwrap()
            .extra_headers
            .clear();
        assert!(s.validate(None).is_err());
        for client in s.clients.values_mut() {
            if let ClientRoutes::Only(allowed) = &mut client.routes {
                allowed.insert(nested.clone());
            }
        }
        s.validate(None).unwrap();
        let mut s = sample();
        s.clients.retain(|name, _| name.as_str() == "admin");
        s.routes.insert(
            nested,
            RouteSpec {
                credential: CredentialId::from_str("static-api").unwrap(),
                upstream: OutboundUrl::from_str("https://static.example.com/api/admin").unwrap(),
                extra_headers: BTreeMap::new(),
            },
        );
        s.validate(None).unwrap();
    }

    #[test]
    fn key_file_inside_storage_dir_rejected_lexically_and_canonically() {
        let tmp = tempdir().unwrap();
        let vault_dir = tmp.path().join("vault");
        fs::create_dir(&vault_dir).unwrap();
        let alias = tmp.path().join("alias");
        symlink(&vault_dir, &alias).unwrap();

        let mut s = sample();
        s.storage.dir = vault_dir.clone();
        s.storage.key_file = SecretPath::new(vault_dir.join("../vault/storage.key"));
        assert!(s.validate(None).is_err());
        s.storage.key_file = SecretPath::new(alias.join("storage.key"));
        assert!(s.validate(None).is_err());
    }

    #[test]
    fn binding_hash_includes_extra_auth_params() {
        let mut s = sample();
        let gid = CredentialId::from_str("google-personal").unwrap();
        let h1 = s.credentials[&gid].binding_hash(&s.ui.public_base_url, &gid);
        if let CredentialSpec::OAuthStatic { common, .. } = s.credentials.get_mut(&gid).unwrap() {
            common
                .extra_auth_params
                .insert("hd".into(), "example.com".into());
        }
        let h2 = s.credentials[&gid].binding_hash(&s.ui.public_base_url, &gid);
        assert_ne!(h1, h2);
    }

    #[test]
    fn check_secret_files_and_load_validate_lengths_and_duplicates() {
        let tmp = tempdir().unwrap();
        let creds = tmp.path().join("creds");
        fs::create_dir(&creds).unwrap();
        fs::write(creds.join("storage.key"), "a".repeat(64)).unwrap();
        fs::write(creds.join("operator.token"), "o".repeat(32)).unwrap();
        fs::write(creds.join("claude.token"), "c".repeat(32)).unwrap();
        fs::write(creds.join("admin.token"), "d".repeat(32)).unwrap();
        fs::write(creds.join("static-api.token"), "api-secret-key").unwrap();
        fs::write(creds.join("google.client_secret"), "google-secret").unwrap();

        let mut s = sample();
        s.storage.dir = tmp.path().join("vault");
        s.validate(Some(&creds)).unwrap();
        s.check_secret_files(Some(&creds)).unwrap();
        assert!(!s.storage.dir.exists());

        fs::write(creds.join("operator.token"), "too-short").unwrap();
        assert!(s.check_secret_files(Some(&creds)).is_err());
        fs::write(creds.join("operator.token"), "o".repeat(32)).unwrap();

        fs::write(creds.join("admin.token"), "c".repeat(32)).unwrap();
        assert!(s.check_secret_files(Some(&creds)).is_err());
        fs::write(creds.join("admin.token"), "d".repeat(32)).unwrap();

        let loaded = s.load(Some(&creds)).unwrap();
        assert_eq!(loaded.clients.len(), 2);
        assert_eq!(loaded.credentials.len(), 4);
    }
}
