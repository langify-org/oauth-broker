use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use url::Url;

use oauth_broker_kernel::{
    validate_auth_scheme, ConfigError, CredentialId, DiscoveryMode, HeaderName, HeaderValue,
    RoutePrefix, RouteSpec, RouteTable, ServerSettings, UiSettings, DEFAULT_DCR_CLIENT_NAME,
    DEFAULT_UI_TITLE, RESERVED_AUTH_PARAMS,
};

use super::raw::{
    RawConfig, RawCredentialConfig, RawProxyConfig, RawRouteConfig, RawStorageConfig,
};
use super::resolved::ResolvedConfig;
use super::secret_ref::{ClientIdRef, SecretRef};

#[derive(Clone, Debug)]
pub(super) enum CheckedProxyAuth {
    Bearer(SecretRef),
    Unauthenticated,
}

#[derive(Clone, Debug)]
pub(super) struct CheckedProxy {
    pub(super) auth: CheckedProxyAuth,
    pub(super) connect_timeout: Duration,
    pub(super) request_timeout: Option<Duration>,
    pub(super) strip_www_authenticate: bool,
}

#[derive(Clone, Debug)]
pub(super) enum CheckedStorage {
    Memory,
    File { dir: PathBuf },
    EncryptedFile { dir: PathBuf, key: SecretRef },
}

#[derive(Clone, Debug)]
pub(super) enum CheckedClient {
    Static {
        client_id: ClientIdRef,
        client_secret: Option<SecretRef>,
    },
    Dcr {
        client_name: String,
    },
}

#[derive(Clone, Debug)]
pub(super) struct CheckedOAuth {
    pub(super) client: CheckedClient,
    pub(super) discovery: DiscoveryMode,
    pub(super) scopes: Vec<String>,
    pub(super) redirect_uri: Url,
    pub(super) pkce: bool,
    pub(super) extra_auth_params: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub(super) enum CheckedCredential {
    Static { token: SecretRef, scheme: String },
    OAuth(Box<CheckedOAuth>),
}

/// Stage 2 of the configuration proof pipeline: witness that TOML syntax,
/// URLs, listen addresses, fail-closed proxy auth, endpoint discovery modes,
/// secret reference arities, and all proxy routes (including credential
/// referential integrity and header rules) are valid — WITHOUT touching
/// runtime env vars or secret files.
///
/// Used directly by `oauth-broker check --syntax-only` (and Nix build-time checks).
/// Fields are private so a `SyntaxCheckedConfig` can ONLY be constructed via
/// `RawConfig::check_syntax`.
#[derive(Clone, Debug)]
pub struct SyntaxCheckedConfig {
    server: ServerSettings,
    proxy: CheckedProxy,
    ui: UiSettings,
    storage: CheckedStorage,
    credentials: BTreeMap<CredentialId, CheckedCredential>,
    routes: RouteTable,
}

impl SyntaxCheckedConfig {
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        RawConfig::parse(input)?.check_syntax()
    }

    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        RawConfig::from_file(path)?.check_syntax()
    }

    pub fn server(&self) -> &ServerSettings {
        &self.server
    }

    pub fn ui(&self) -> &UiSettings {
        &self.ui
    }

    pub fn routes(&self) -> &RouteTable {
        &self.routes
    }

    pub fn credential_count(&self) -> usize {
        self.credentials.len()
    }

    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    /// Transitions Stage 2 -> Stage 3: resolves all `*_env` / `*_file` secret
    /// references using the current process environment and filesystem.
    pub fn resolve(self) -> Result<ResolvedConfig, ConfigError> {
        self.resolve_with(|var| std::env::var(var).ok())
    }

    /// Transitions Stage 2 -> Stage 3 using a custom environment lookup
    /// function for race-free deterministic tests.
    pub fn resolve_with<F>(self, env_lookup: F) -> Result<ResolvedConfig, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        ResolvedConfig::from_checked(self, env_lookup)
    }

    pub(super) fn into_checked_parts(
        self,
    ) -> (
        ServerSettings,
        CheckedProxy,
        UiSettings,
        CheckedStorage,
        BTreeMap<CredentialId, CheckedCredential>,
        RouteTable,
    ) {
        (
            self.server,
            self.proxy,
            self.ui,
            self.storage,
            self.credentials,
            self.routes,
        )
    }

    pub(super) fn from_raw(raw: RawConfig) -> Result<Self, ConfigError> {
        let server = ServerSettings {
            proxy_listen: raw.server.proxy_listen,
            ui_listen: raw.server.ui_listen,
            refresh_margin: Duration::from_secs(raw.server.refresh_margin_secs),
            pending_auth_ttl: Duration::from_secs(raw.server.pending_auth_ttl_secs),
        };
        server.validate()?;

        let proxy = check_proxy(raw.proxy)?;

        validate_base_url("ui.public_base_url", &raw.ui.public_base_url)?;
        let ui = UiSettings {
            public_base_url: raw.ui.public_base_url,
            title: non_blank_or_default("ui.title", raw.ui.title, DEFAULT_UI_TITLE)?,
        };
        let default_callback_url = ui.callback_url();

        let storage = match raw.storage {
            RawStorageConfig::Memory => CheckedStorage::Memory,
            RawStorageConfig::File { dir } => {
                ensure_non_empty_dir(&dir)?;
                CheckedStorage::File { dir }
            }
            RawStorageConfig::EncryptedFile {
                dir,
                key_file,
                key_env,
            } => {
                ensure_non_empty_dir(&dir)?;
                let key = SecretRef::from_required("storage", "key", key_env, key_file)?;
                CheckedStorage::EncryptedFile { dir, key }
            }
        };

        let mut credentials = BTreeMap::new();
        for (raw_id, raw_cred) in raw.credentials {
            let id = CredentialId::new(raw_id)?;
            let checked = check_credential(&id, raw_cred, &default_callback_url)?;
            credentials.insert(id, checked);
        }

        let routes = check_routes(raw.routes, &credentials, proxy.strip_www_authenticate)?;

        Ok(Self {
            server,
            proxy,
            ui,
            storage,
            credentials,
            routes,
        })
    }
}

fn check_proxy(raw: RawProxyConfig) -> Result<CheckedProxy, ConfigError> {
    let has_token = raw.auth_token_env.is_some() || raw.auth_token_file.is_some();
    let auth = match (raw.allow_unauthenticated, has_token) {
        (true, true) => {
            return Err(ConfigError::InvalidSecretSource {
                field: "proxy.auth".to_owned(),
                message: "cannot combine allow_unauthenticated = true with auth_token_env or auth_token_file".to_owned(),
            });
        }
        (false, false) => {
            return Err(ConfigError::InvalidSecretSource {
                field: "proxy.auth".to_owned(),
                message: "must specify exactly one of auth_token_env, auth_token_file, or allow_unauthenticated = true".to_owned(),
            });
        }
        (true, false) => CheckedProxyAuth::Unauthenticated,
        (false, true) => {
            let secret_ref = SecretRef::from_required(
                "proxy",
                "auth_token",
                raw.auth_token_env,
                raw.auth_token_file,
            )?;
            CheckedProxyAuth::Bearer(secret_ref)
        }
    };

    if raw.connect_timeout_secs == 0 {
        return Err(ConfigError::InvalidValue {
            field: "proxy.connect_timeout_secs".to_owned(),
            message: "must be greater than zero".to_owned(),
        });
    }
    let request_timeout = match raw.request_timeout_secs {
        Some(0) => {
            return Err(ConfigError::InvalidValue {
                field: "proxy.request_timeout_secs".to_owned(),
                message: "must be greater than zero when specified".to_owned(),
            });
        }
        Some(secs) => Some(Duration::from_secs(secs)),
        None => None,
    };

    Ok(CheckedProxy {
        auth,
        connect_timeout: Duration::from_secs(raw.connect_timeout_secs),
        request_timeout,
        strip_www_authenticate: raw.strip_www_authenticate,
    })
}

fn check_routes(
    raw_routes: BTreeMap<String, RawRouteConfig>,
    credentials: &BTreeMap<CredentialId, CheckedCredential>,
    default_strip_www_authenticate: bool,
) -> Result<RouteTable, ConfigError> {
    let mut specs = Vec::with_capacity(raw_routes.len());

    for (raw_prefix, raw_route) in raw_routes {
        let prefix = RoutePrefix::new(raw_prefix)?;
        if is_reserved_health_prefix(&prefix) {
            return Err(ConfigError::InvalidValue {
                field: format!("routes.{prefix}"),
                message:
                    "route prefix must not collide with reserved health endpoint '/_healthz' or '/healthz'"
                        .to_owned(),
            });
        }

        let cred_id = CredentialId::new(&raw_route.credential).map_err(|_| {
            ConfigError::UnknownRouteCredential {
                prefix: prefix.as_str().to_owned(),
                credential: raw_route.credential.clone(),
            }
        })?;
        if !credentials.contains_key(&cred_id) {
            return Err(ConfigError::UnknownRouteCredential {
                prefix: prefix.as_str().to_owned(),
                credential: cred_id.as_str().to_owned(),
            });
        }

        let mut extra_headers = Vec::with_capacity(raw_route.extra_headers.len());
        for (raw_name, raw_value) in raw_route.extra_headers {
            if raw_name.trim().is_empty() || raw_name.trim() != raw_name {
                return Err(ConfigError::InvalidValue {
                    field: format!("routes.{prefix}.extra_headers"),
                    message: format!(
                        "header name '{raw_name}' must not be empty or have leading/trailing whitespace"
                    ),
                });
            }
            let name = HeaderName::from_bytes(raw_name.as_bytes()).map_err(|_| {
                ConfigError::InvalidValue {
                    field: format!("routes.{prefix}.extra_headers.{raw_name}"),
                    message: "invalid HTTP header name".to_owned(),
                }
            })?;
            let value =
                HeaderValue::from_str(&raw_value).map_err(|_| ConfigError::InvalidValue {
                    field: format!("routes.{prefix}.extra_headers.{raw_name}"),
                    message: "invalid HTTP header value".to_owned(),
                })?;
            extra_headers.push((name, value));
        }

        let strip_www_authenticate = raw_route
            .strip_www_authenticate
            .unwrap_or(default_strip_www_authenticate);

        let spec = RouteSpec::new(
            prefix,
            cred_id,
            raw_route.upstream,
            extra_headers,
            strip_www_authenticate,
        )?;
        specs.push(spec);
    }

    Ok(RouteTable::new(specs)?)
}

fn is_reserved_health_prefix(prefix: &RoutePrefix) -> bool {
    let s = prefix.as_str();
    s == "/_healthz" || s.starts_with("/_healthz/") || s == "/healthz" || s.starts_with("/healthz/")
}

fn check_credential(
    id: &CredentialId,
    raw_cred: RawCredentialConfig,
    default_callback_url: &Url,
) -> Result<CheckedCredential, ConfigError> {
    let prefix = format!("credentials.{id}");
    match raw_cred {
        RawCredentialConfig::Static(raw) => {
            let token = SecretRef::from_required(&prefix, "token", raw.token_env, raw.token_file)?;
            let scheme =
                validate_auth_scheme(&raw.scheme).map_err(|err| ConfigError::InvalidValue {
                    field: format!("{prefix}.scheme"),
                    message: err.reason,
                })?;
            Ok(CheckedCredential::Static { token, scheme })
        }
        RawCredentialConfig::OAuthStatic(raw) => {
            for (name, url) in [
                ("auth_server", raw.auth_server.as_ref()),
                ("resource", raw.resource.as_ref()),
                (
                    "authorization_endpoint",
                    raw.authorization_endpoint.as_ref(),
                ),
                ("token_endpoint", raw.token_endpoint.as_ref()),
                ("redirect_uri", raw.redirect_uri.as_ref()),
            ] {
                if let Some(u) = url {
                    validate_http_url(&format!("{prefix}.{name}"), u)?;
                }
            }
            validate_extra_auth_params(&prefix, &raw.extra_auth_params)?;

            let discovery = match (
                raw.authorization_endpoint,
                raw.token_endpoint,
                raw.auth_server,
                raw.resource,
            ) {
                (Some(authorization_endpoint), Some(token_endpoint), _, resource) => {
                    DiscoveryMode::Explicit {
                        authorization_endpoint,
                        token_endpoint,
                        resource,
                    }
                }
                (Some(_), None, _, _) | (None, Some(_), _, _) => {
                    return Err(ConfigError::InvalidEndpoint {
                        credential: id.to_string(),
                        message: "authorization_endpoint and token_endpoint must either both be set or both be omitted".to_owned(),
                    });
                }
                (None, None, Some(auth_server), resource) => DiscoveryMode::Issuer {
                    auth_server,
                    resource,
                },
                (None, None, None, Some(resource)) => DiscoveryMode::Resource { resource },
                (None, None, None, None) => {
                    return Err(ConfigError::InvalidEndpoint {
                        credential: id.to_string(),
                        message: "oauth_static requires auth_server, resource, or both authorization_endpoint and token_endpoint".to_owned(),
                    });
                }
            };

            let client_id = ClientIdRef::parse(
                &prefix,
                raw.client_id,
                raw.client_id_env,
                raw.client_id_file,
            )?;
            let client_secret = SecretRef::from_optional(
                &prefix,
                "client_secret",
                raw.client_secret_env,
                raw.client_secret_file,
            )?;

            Ok(CheckedCredential::OAuth(Box::new(CheckedOAuth {
                client: CheckedClient::Static {
                    client_id,
                    client_secret,
                },
                discovery,
                scopes: raw.scopes,
                redirect_uri: raw
                    .redirect_uri
                    .unwrap_or_else(|| default_callback_url.clone()),
                pkce: raw.pkce,
                extra_auth_params: raw.extra_auth_params,
            })))
        }
        RawCredentialConfig::OAuthDcr(raw) => {
            validate_http_url(&format!("{prefix}.resource"), &raw.resource)?;
            for (name, url) in [
                ("auth_server", raw.auth_server.as_ref()),
                ("redirect_uri", raw.redirect_uri.as_ref()),
            ] {
                if let Some(u) = url {
                    validate_http_url(&format!("{prefix}.{name}"), u)?;
                }
            }
            validate_extra_auth_params(&prefix, &raw.extra_auth_params)?;

            let client_name = non_blank_or_default(
                &format!("{prefix}.client_name"),
                raw.client_name,
                DEFAULT_DCR_CLIENT_NAME,
            )?;
            let discovery = match raw.auth_server {
                Some(auth_server) => DiscoveryMode::Issuer {
                    auth_server,
                    resource: Some(raw.resource),
                },
                None => DiscoveryMode::Resource {
                    resource: raw.resource,
                },
            };

            Ok(CheckedCredential::OAuth(Box::new(CheckedOAuth {
                client: CheckedClient::Dcr { client_name },
                discovery,
                scopes: raw.scopes,
                redirect_uri: raw
                    .redirect_uri
                    .unwrap_or_else(|| default_callback_url.clone()),
                pkce: raw.pkce,
                extra_auth_params: raw.extra_auth_params,
            })))
        }
    }
}

fn non_blank_or_default(
    field: &str,
    opt: Option<String>,
    default: &str,
) -> Result<String, ConfigError> {
    match opt {
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: field.to_owned(),
                    message: "must not be blank when specified".to_owned(),
                });
            }
            Ok(trimmed.to_owned())
        }
        None => Ok(default.to_owned()),
    }
}

fn ensure_non_empty_dir(dir: &Path) -> Result<(), ConfigError> {
    if dir.as_os_str().is_empty() {
        return Err(ConfigError::InvalidValue {
            field: "storage.dir".to_owned(),
            message: "must not be empty".to_owned(),
        });
    }
    Ok(())
}

fn validate_http_url(field: &str, url: &Url) -> Result<(), ConfigError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ConfigError::InvalidUrl {
            field: field.to_owned(),
            message: format!(
                "unsupported scheme '{}'; expected http or https",
                url.scheme()
            ),
        });
    }
    if url.host_str().is_none() {
        return Err(ConfigError::InvalidUrl {
            field: field.to_owned(),
            message: "URL must contain a host".to_owned(),
        });
    }
    Ok(())
}

fn validate_base_url(field: &str, url: &Url) -> Result<(), ConfigError> {
    validate_http_url(field, url)?;
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ConfigError::InvalidUrl {
            field: field.to_owned(),
            message: "base URL must not include a query string or fragment".to_owned(),
        });
    }
    Ok(())
}

fn validate_extra_auth_params(
    prefix: &str,
    params: &BTreeMap<String, String>,
) -> Result<(), ConfigError> {
    for key in params.keys() {
        if key.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: format!("{prefix}.extra_auth_params"),
                message: "parameter name must not be empty".to_owned(),
            });
        }
        if key.trim() != key {
            return Err(ConfigError::InvalidValue {
                field: format!("{prefix}.extra_auth_params.{key}"),
                message: "parameter name must not have leading or trailing whitespace".to_owned(),
            });
        }
        if RESERVED_AUTH_PARAMS.contains(&key.as_str()) {
            return Err(ConfigError::InvalidValue {
                field: format!("{prefix}.extra_auth_params.{key}"),
                message: format!("must not override reserved OAuth parameter '{key}'"),
            });
        }
    }
    Ok(())
}
