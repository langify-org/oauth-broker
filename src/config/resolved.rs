use std::collections::BTreeMap;
use std::path::Path;

use crate::kernel::{
    ConfigError, CredentialId, CredentialSpec, OAuthClientMode, OAuthSpec, ServerSettings,
    StaticSpec, StorageSpec, UiSettings,
};

use super::checked::{CheckedClient, CheckedCredential, CheckedStorage, SyntaxCheckedConfig};

/// Stage 3 of the configuration proof pipeline (S3): fully validated,
/// secret-resolved runtime configuration.
///
/// Fields are private so `ResolvedConfig` can ONLY be produced by resolving a
/// `SyntaxCheckedConfig`, proving at compile time that `serve` and `status`
/// never run on unresolved or malformed configuration.
#[derive(Clone, Debug)]
pub struct ResolvedConfig {
    server: ServerSettings,
    ui: UiSettings,
    storage: StorageSpec,
    credentials: BTreeMap<CredentialId, CredentialSpec>,
}

impl ResolvedConfig {
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        SyntaxCheckedConfig::from_toml_str(input)?.resolve()
    }

    pub fn from_toml_str_with_env<F>(input: &str, env_lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        SyntaxCheckedConfig::from_toml_str(input)?.resolve_with(env_lookup)
    }

    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        SyntaxCheckedConfig::from_file(path)?.resolve()
    }

    pub fn server(&self) -> &ServerSettings {
        &self.server
    }

    pub fn ui(&self) -> &UiSettings {
        &self.ui
    }

    pub fn storage(&self) -> &StorageSpec {
        &self.storage
    }

    pub fn credentials(&self) -> &BTreeMap<CredentialId, CredentialSpec> {
        &self.credentials
    }

    pub fn credential(&self, id: &CredentialId) -> Option<&CredentialSpec> {
        self.credentials.get(id)
    }

    /// Consumes the resolved config into pure `kernel` domain settings for the
    /// composition root (`main.rs`), so downstream modules never import `config`.
    pub fn into_parts(
        self,
    ) -> (
        ServerSettings,
        UiSettings,
        StorageSpec,
        BTreeMap<CredentialId, CredentialSpec>,
    ) {
        (self.server, self.ui, self.storage, self.credentials)
    }

    pub(super) fn from_checked<F>(
        checked: SyntaxCheckedConfig,
        env_lookup: F,
    ) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let (server, ui, checked_storage, checked_credentials) = checked.into_checked_parts();

        let storage = match checked_storage {
            CheckedStorage::Memory => StorageSpec::Memory,
            CheckedStorage::File { dir } => StorageSpec::File { dir },
            CheckedStorage::EncryptedFile { dir, key } => StorageSpec::EncryptedFile {
                dir,
                key: key.resolve_key(&env_lookup)?,
            },
        };

        let mut credentials = BTreeMap::new();
        for (id, checked_cred) in checked_credentials {
            let prefix = format!("credentials.{id}");
            let spec = resolve_credential(&prefix, checked_cred, &env_lookup)?;
            credentials.insert(id, spec);
        }

        Ok(Self {
            server,
            ui,
            storage,
            credentials,
        })
    }
}

fn resolve_credential<F>(
    prefix: &str,
    checked: CheckedCredential,
    env_lookup: &F,
) -> Result<CredentialSpec, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match checked {
        CheckedCredential::Static { token, scheme } => {
            let resolved_token = token.resolve_secret(&format!("{prefix}.token"), env_lookup)?;
            let static_spec = StaticSpec::new(scheme, resolved_token).map_err(|source| {
                ConfigError::InvalidAuthHeader {
                    field: format!("{prefix}.token"),
                    source,
                }
            })?;
            Ok(CredentialSpec::Static(static_spec))
        }
        CheckedCredential::OAuth(oauth) => {
            let client = match oauth.client {
                CheckedClient::Static {
                    client_id,
                    client_secret,
                } => {
                    let resolved_id =
                        client_id.resolve(&format!("{prefix}.client_id"), env_lookup)?;
                    let resolved_secret = match client_secret {
                        Some(secret_ref) => Some(
                            secret_ref
                                .resolve_secret(&format!("{prefix}.client_secret"), env_lookup)?,
                        ),
                        None => None,
                    };
                    OAuthClientMode::StaticClient {
                        client_id: resolved_id,
                        client_secret: resolved_secret,
                    }
                }
                CheckedClient::Dcr { client_name } => {
                    OAuthClientMode::DynamicRegistration { client_name }
                }
            };

            Ok(CredentialSpec::oauth(OAuthSpec {
                client,
                discovery: oauth.discovery,
                scopes: oauth.scopes,
                redirect_uri: oauth.redirect_uri,
                pkce: oauth.pkce,
                extra_auth_params: oauth.extra_auth_params,
            }))
        }
    }
}
