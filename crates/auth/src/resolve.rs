use std::fmt;

use oauth_broker_kernel::oauth::{discover_metadata, ClientRegistrationRequest, OAuthClient};
use oauth_broker_kernel::{
    AuthServerMetadata, CredentialId, HandshakeError, OAuthClientMode, OAuthError, OAuthSpec,
    RegisteredClient, SecretString, StoredRecord,
};
use tracing::{debug, info};

/// Resolved client credentials for an in-flight OAuth 2.1 authorization flow.
///
/// Deliberately omits `Clone` and `Copy` so it can live inside the affine
/// `PendingAuth` / `VerifiedHandshake` state machine without accidental duplication.
/// Separates static client credentials from dynamically registered clients so
/// a static flow can never carry a `RegisteredClient` to persist and a DCR flow
/// always carries its matching `RegisteredClient` until callback approval.
pub(crate) enum ResolvedClient {
    Static {
        client_id: String,
        client_secret: Option<SecretString>,
    },
    Dynamic(RegisteredClient),
}

impl ResolvedClient {
    pub(crate) fn client_id(&self) -> &str {
        match self {
            Self::Static { client_id, .. } => client_id,
            Self::Dynamic(reg) => &reg.client_id,
        }
    }

    /// Consumes the resolved client into `(client_id, client_secret, registered_client)`
    /// for code exchange and post-approval persistence.
    pub(crate) fn into_exchange_credentials(
        self,
    ) -> (String, Option<SecretString>, Option<RegisteredClient>) {
        match self {
            Self::Static {
                client_id,
                client_secret,
            } => (client_id, client_secret, None),
            Self::Dynamic(reg) => {
                let client_id = reg.client_id.clone();
                let client_secret = reg.client_secret.clone();
                (client_id, client_secret, Some(reg))
            }
        }
    }
}

impl fmt::Debug for ResolvedClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static {
                client_id,
                client_secret,
            } => f
                .debug_struct("Static")
                .field("client_id", client_id)
                .field(
                    "client_secret",
                    &client_secret.as_ref().map(|_| "[REDACTED]"),
                )
                .finish(),
            Self::Dynamic(reg) => f.debug_tuple("Dynamic").field(reg).finish(),
        }
    }
}

/// Discovery metadata and client credentials resolved at `AuthController::start`.
///
/// Any newly registered DCR client is kept purely in memory inside this struct
/// (and subsequently inside `PendingAuth`) so it is persisted to
/// `CredentialStore` **only** after callback approval and token exchange succeed.
#[derive(Debug)]
pub(crate) struct ResolvedHandshake {
    pub(crate) metadata: AuthServerMetadata,
    pub(crate) client: ResolvedClient,
}

/// Proactively resolves `AuthServerMetadata` via `oauth_broker_kernel::oauth::discover_metadata`
/// and resolves either static or dynamically registered OAuth client credentials.
pub(crate) async fn resolve_for_start(
    id: &CredentialId,
    spec: &OAuthSpec,
    stored: Option<&StoredRecord>,
    oauth: &dyn OAuthClient,
) -> Result<ResolvedHandshake, HandshakeError> {
    let metadata = discover_metadata(oauth, &spec.discovery).await?;

    let client = match &spec.client {
        OAuthClientMode::StaticClient {
            client_id,
            client_secret,
        } => ResolvedClient::Static {
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
        },
        OAuthClientMode::DynamicRegistration { client_name } => {
            if let Some(existing) = stored.and_then(|s| s.reusable_client(&spec.redirect_uri)) {
                debug!(
                    credential = %id,
                    "reusing existing dynamically registered OAuth client"
                );
                ResolvedClient::Dynamic(existing.clone())
            } else {
                let registration_endpoint = metadata
                    .registration_endpoint
                    .clone()
                    .ok_or(OAuthError::MissingEndpoint("registration_endpoint"))?;
                info!(
                    credential = %id,
                    "performing OAuth dynamic client registration"
                );
                let req = ClientRegistrationRequest {
                    registration_endpoint,
                    redirect_uri: spec.redirect_uri.clone(),
                    client_name: client_name.clone(),
                    scopes: spec.scopes.clone(),
                };
                let registered = oauth.register_client(&req).await?;
                ResolvedClient::Dynamic(registered)
            }
        }
    };

    Ok(ResolvedHandshake { metadata, client })
}
