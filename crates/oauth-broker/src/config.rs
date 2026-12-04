//! Strict TOML configuration loader (`deny_unknown_fields`) mapping directly
//! into `broker_core::Spec<SecretPath>` plus non-destructive runtime file checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use broker_core::{
    ClientName, ClientRoutes, ClientSpec, ConfigError, CredentialId, CredentialSpec,
    EndpointSource, InjectAs, OAuthClientSpec, OutboundUrl, PublicBaseUrl, RedirectUrl,
    RoutePrefix, RouteSpec, SecretPath, ServerSpec, Spec, StorageSpec, UiAuthSpec, UiSpec,
};
use http::header::{self, HeaderName};
use serde::Deserialize;
use thiserror::Error;

const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Error)]
pub enum CliError {
    #[error("failed to read config `{path}`: {source}")]
    ReadConfig {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML config: {0}")]
    ParseToml(#[from] toml::de::Error),
    #[error("configuration error: {0}")]
    Schema(String),
    #[error(transparent)]
    Spec(#[from] ConfigError),
    #[error("runtime file check failed for `{path}`: {reason}")]
    RuntimeFile { path: PathBuf, reason: String },
    #[error(transparent)]
    Open(#[from] broker_core::OpenError),
    #[error("I/O error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{server} server exited unexpectedly: {detail}")]
    ServerExited {
        server: &'static str,
        detail: String,
    },
}

/// Reads `$CREDENTIALS_DIRECTORY` (systemd `LoadCredential=`), if set and non-empty.
pub fn credentials_directory() -> Option<PathBuf> {
    std::env::var_os("CREDENTIALS_DIRECTORY")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Loads and parses a TOML config file into `Spec<SecretPath>` (pure; touches no secrets).
pub fn load_spec(path: &Path) -> Result<Spec<SecretPath>, CliError> {
    let raw = std::fs::read_to_string(path).map_err(|source| CliError::ReadConfig {
        path: path.to_path_buf(),
        source,
    })?;
    parse_spec_str(&raw)
}

/// Parses a TOML configuration string into `Spec<SecretPath>`.
pub fn parse_spec_str(toml_str: &str) -> Result<Spec<SecretPath>, CliError> {
    toml::from_str::<RawSpec>(toml_str)?.into_spec()
}

/// Non-destructive runtime verification for `oauth-broker check` (no vault lock,
/// no secret bytes read into `oauth-broker`).
pub fn check_runtime_files(
    spec: &Spec<SecretPath>,
    creds_dir: Option<&Path>,
) -> Result<(), CliError> {
    let rt_err = |path: PathBuf, reason: String| CliError::RuntimeFile { path, reason };
    match std::fs::symlink_metadata(&spec.storage.dir) {
        Ok(m) if !m.file_type().is_dir() => {
            return Err(rt_err(
                spec.storage.dir.clone(),
                "storage.dir exists but is not a regular directory".into(),
            ));
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(rt_err(spec.storage.dir.clone(), e.to_string()));
        }
        _ => {}
    }
    spec.clone().try_map(|p| {
        let path = p.resolve(creds_dir);
        let file = File::open(&path).map_err(|e| rt_err(path.clone(), e.to_string()))?;
        let meta = file
            .metadata()
            .map_err(|e| rt_err(path.clone(), e.to_string()))?;
        if !meta.is_file() {
            return Err(rt_err(path, "expected a regular file".into()));
        }
        if meta.len() == 0 {
            return Err(rt_err(path, "secret file is empty".into()));
        }
        if meta.len() > MAX_SECRET_FILE_BYTES {
            return Err(rt_err(
                path,
                format!("secret file exceeds {MAX_SECRET_FILE_BYTES} bytes"),
            ));
        }
        Ok(())
    })?;
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSpec {
    #[serde(default)]
    server: RawServer,
    storage: RawStorage,
    ui: RawUi,
    #[serde(default)]
    clients: BTreeMap<ClientName, RawClient>,
    #[serde(default)]
    credentials: BTreeMap<CredentialId, RawCredential>,
    #[serde(default)]
    routes: BTreeMap<RoutePrefix, RawRoute>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServer {
    proxy_listen: Option<SocketAddr>,
    ui_listen: Option<SocketAddr>,
    refresh_margin_secs: Option<u64>,
    pending_auth_ttl_secs: Option<u64>,
    connect_timeout_secs: Option<u64>,
    max_concurrent_proxy_requests: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStorage {
    dir: PathBuf,
    key_file: SecretPath,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUi {
    public_base_url: PublicBaseUrl,
    title: Option<String>,
    operator_token_file: Option<SecretPath>,
    #[serde(default)]
    allow_unauthenticated: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClient {
    token_file: SecretPath,
    routes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum RawCredential {
    Static {
        token_file: SecretPath,
        header: Option<String>,
        prefix: Option<String>,
    },
    OauthStatic {
        auth_server: Option<OutboundUrl>,
        resource: Option<OutboundUrl>,
        #[serde(alias = "authorization_endpoint")]
        auth_url: Option<OutboundUrl>,
        #[serde(alias = "token_endpoint")]
        token_url: Option<OutboundUrl>,
        #[serde(alias = "revocation_endpoint")]
        revocation_url: Option<OutboundUrl>,
        #[serde(alias = "registration_endpoint")]
        registration_url: Option<OutboundUrl>,
        client_id: String,
        client_secret_file: Option<SecretPath>,
        #[serde(default)]
        scopes: Vec<String>,
        redirect_uri: Option<RedirectUrl>,
        #[serde(default)]
        extra_auth_params: BTreeMap<String, String>,
    },
    OauthDcr {
        auth_server: Option<OutboundUrl>,
        resource: Option<OutboundUrl>,
        #[serde(alias = "authorization_endpoint")]
        auth_url: Option<OutboundUrl>,
        #[serde(alias = "token_endpoint")]
        token_url: Option<OutboundUrl>,
        #[serde(alias = "revocation_endpoint")]
        revocation_url: Option<OutboundUrl>,
        #[serde(alias = "registration_endpoint")]
        registration_url: Option<OutboundUrl>,
        client_name: Option<String>,
        #[serde(default)]
        scopes: Vec<String>,
        redirect_uri: Option<RedirectUrl>,
        #[serde(default)]
        extra_auth_params: BTreeMap<String, String>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRoute {
    credential: CredentialId,
    upstream: OutboundUrl,
    #[serde(default)]
    extra_headers: BTreeMap<String, String>,
}

impl RawSpec {
    fn into_spec(self) -> Result<Spec<SecretPath>, CliError> {
        let title = self.ui.title.unwrap_or_else(|| "OAuth Broker".to_string());
        if title.trim().is_empty() {
            return Err(CliError::Schema("ui.title must not be blank".into()));
        }
        let auth = match (self.ui.operator_token_file, self.ui.allow_unauthenticated) {
            (Some(path), false) => UiAuthSpec::OperatorToken(path),
            (None, true) => UiAuthSpec::AllowUnauthenticated,
            (Some(_), true) => {
                return Err(CliError::Schema(
                    "ui.operator_token_file and ui.allow_unauthenticated = true are mutually exclusive".into(),
                ));
            }
            (None, false) => {
                return Err(CliError::Schema(
                    "ui requires either operator_token_file or allow_unauthenticated = true".into(),
                ));
            }
        };

        let mut clients = BTreeMap::new();
        for (name, c) in self.clients {
            clients.insert(
                name.clone(),
                ClientSpec {
                    token: c.token_file,
                    routes: parse_client_routes(&name, c.routes)?,
                },
            );
        }

        let mut credentials = BTreeMap::new();
        for (id, cred) in self.credentials {
            credentials.insert(id.clone(), parse_credential(&id, cred)?);
        }

        let mut routes = BTreeMap::new();
        for (prefix, r) in self.routes {
            if prefix.as_str() == "/healthz" || prefix.as_str().starts_with("/healthz/") {
                return Err(CliError::Schema(format!(
                    "route prefix `{prefix}` collides with reserved `/healthz` endpoint"
                )));
            }
            routes.insert(
                prefix,
                RouteSpec {
                    credential: r.credential,
                    upstream: r.upstream,
                    extra_headers: r.extra_headers,
                },
            );
        }

        let d = ServerSpec::default();
        Ok(Spec {
            server: ServerSpec {
                proxy_listen: self.server.proxy_listen.unwrap_or(d.proxy_listen),
                ui_listen: self.server.ui_listen.unwrap_or(d.ui_listen),
                refresh_margin_secs: self
                    .server
                    .refresh_margin_secs
                    .unwrap_or(d.refresh_margin_secs),
                pending_auth_ttl_secs: self
                    .server
                    .pending_auth_ttl_secs
                    .unwrap_or(d.pending_auth_ttl_secs),
                connect_timeout_secs: self
                    .server
                    .connect_timeout_secs
                    .unwrap_or(d.connect_timeout_secs),
                max_concurrent_proxy_requests: self
                    .server
                    .max_concurrent_proxy_requests
                    .unwrap_or(d.max_concurrent_proxy_requests),
            },
            storage: StorageSpec {
                dir: self.storage.dir,
                key: self.storage.key_file,
            },
            ui: UiSpec {
                public_base_url: self.ui.public_base_url,
                title,
                auth,
            },
            clients,
            credentials,
            routes,
        })
    }
}

fn parse_client_routes(client: &ClientName, raw: Vec<String>) -> Result<ClientRoutes, CliError> {
    if raw.len() == 1 && raw[0] == "*" {
        return Ok(ClientRoutes::All);
    }
    let mut set = BTreeSet::new();
    for entry in raw {
        if entry == "*" {
            return Err(CliError::Schema(format!(
                "client `{client}` cannot combine wildcard `*` with explicit route prefixes"
            )));
        }
        set.insert(RoutePrefix::parse(&entry)?);
    }
    Ok(ClientRoutes::AllowList(set))
}

fn parse_credential(
    id: &CredentialId,
    raw: RawCredential,
) -> Result<CredentialSpec<SecretPath>, CliError> {
    match raw {
        RawCredential::Static {
            token_file,
            header,
            prefix,
        } => {
            let hdr = match header {
                Some(h) => HeaderName::from_bytes(h.as_bytes()).map_err(|_| {
                    CliError::Schema(format!("credential `{id}` has invalid header `{h}`"))
                })?,
                None => header::AUTHORIZATION,
            };
            let pfx = prefix.unwrap_or_else(|| {
                if hdr == header::AUTHORIZATION {
                    "Bearer ".into()
                } else {
                    String::new()
                }
            });
            Ok(CredentialSpec::Static {
                token: token_file,
                inject: InjectAs::new(hdr, pfx)?,
            })
        }
        RawCredential::OauthStatic {
            auth_server,
            resource,
            auth_url,
            token_url,
            revocation_url,
            registration_url,
            client_id,
            client_secret_file,
            scopes,
            redirect_uri,
            extra_auth_params,
        } => Ok(CredentialSpec::OAuth {
            endpoints: parse_endpoints(
                id,
                auth_server,
                resource,
                auth_url,
                token_url,
                revocation_url,
                registration_url,
            )?,
            client: OAuthClientSpec::Static {
                client_id,
                client_secret: client_secret_file,
            },
            scopes,
            redirect_uri,
            extra_auth_params,
        }),
        RawCredential::OauthDcr {
            auth_server,
            resource,
            auth_url,
            token_url,
            revocation_url,
            registration_url,
            client_name,
            scopes,
            redirect_uri,
            extra_auth_params,
        } => Ok(CredentialSpec::OAuth {
            endpoints: parse_endpoints(
                id,
                auth_server,
                resource,
                auth_url,
                token_url,
                revocation_url,
                registration_url,
            )?,
            client: OAuthClientSpec::Dcr {
                client_name: client_name.unwrap_or_else(|| "oauth-broker".into()),
            },
            scopes,
            redirect_uri,
            extra_auth_params,
        }),
    }
}

fn parse_endpoints(
    id: &CredentialId,
    auth_server: Option<OutboundUrl>,
    resource: Option<OutboundUrl>,
    auth_url: Option<OutboundUrl>,
    token_url: Option<OutboundUrl>,
    revocation_url: Option<OutboundUrl>,
    registration_url: Option<OutboundUrl>,
) -> Result<EndpointSource, CliError> {
    let explicit = auth_url.is_some()
        || token_url.is_some()
        || revocation_url.is_some()
        || registration_url.is_some();
    if usize::from(auth_server.is_some()) + usize::from(resource.is_some()) + usize::from(explicit)
        != 1
    {
        return Err(CliError::Schema(format!(
            "credential `{id}` must specify exactly one of `auth_server`, `resource`, or explicit `auth_url` + `token_url`"
        )));
    }
    if let Some(u) = auth_server {
        return Ok(EndpointSource::AuthServer(u));
    }
    if let Some(u) = resource {
        return Ok(EndpointSource::Resource(u));
    }
    match (auth_url, token_url) {
        (Some(auth_url), Some(token_url)) => Ok(EndpointSource::Explicit {
            auth_url,
            token_url,
            revocation_url,
            registration_url,
        }),
        _ => Err(CliError::Schema(format!(
            "credential `{id}` explicit endpoint mode requires both `auth_url` and `token_url`"
        ))),
    }
}
