use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::kernel::{
    AuthServerMetadata, RegisteredClient, SecretString, StoreError, StoredRecord, TokenSet,
};

/// Storage-only zeroizing DTO for `TokenSet`.
///
/// S1 boundary: deliberately omits `Debug` and `Display` and zeroizes plaintext
/// secret strings on drop. This module is the sole place in `vault` permitted
/// to call `SecretString::expose_secret()`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenSetDto {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    token_type: String,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    scopes: Vec<String>,
}

impl Drop for TokenSetDto {
    fn drop(&mut self) {
        self.access_token.zeroize();
        if let Some(ref mut rt) = self.refresh_token {
            rt.zeroize();
        }
    }
}

impl From<&TokenSet> for TokenSetDto {
    fn from(value: &TokenSet) -> Self {
        Self {
            access_token: value.access_token.expose_secret().to_owned(),
            refresh_token: value
                .refresh_token
                .as_ref()
                .map(|s| s.expose_secret().to_owned()),
            token_type: value.token_type.clone(),
            expires_at: value.expires_at,
            scopes: value.scopes.clone(),
        }
    }
}

impl From<TokenSetDto> for TokenSet {
    fn from(mut dto: TokenSetDto) -> Self {
        Self {
            access_token: SecretString::new(std::mem::take(&mut dto.access_token)),
            refresh_token: dto.refresh_token.take().map(SecretString::new),
            token_type: std::mem::take(&mut dto.token_type),
            expires_at: dto.expires_at,
            scopes: std::mem::take(&mut dto.scopes),
        }
    }
}

/// Storage-only zeroizing DTO for `RegisteredClient`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisteredClientDto {
    client_id: String,
    #[serde(default)]
    client_secret: Option<String>,
    redirect_uri: String,
    registered_at: DateTime<Utc>,
}

impl Drop for RegisteredClientDto {
    fn drop(&mut self) {
        if let Some(ref mut cs) = self.client_secret {
            cs.zeroize();
        }
    }
}

impl From<&RegisteredClient> for RegisteredClientDto {
    fn from(value: &RegisteredClient) -> Self {
        Self {
            client_id: value.client_id.clone(),
            client_secret: value
                .client_secret
                .as_ref()
                .map(|s| s.expose_secret().to_owned()),
            redirect_uri: value.redirect_uri.clone(),
            registered_at: value.registered_at,
        }
    }
}

impl From<RegisteredClientDto> for RegisteredClient {
    fn from(mut dto: RegisteredClientDto) -> Self {
        Self {
            client_id: std::mem::take(&mut dto.client_id),
            client_secret: dto.client_secret.take().map(SecretString::new),
            redirect_uri: std::mem::take(&mut dto.redirect_uri),
            registered_at: dto.registered_at,
        }
    }
}

/// Storage-only DTO for `StoredRecord`.
///
/// Uses `deny_unknown_fields` so corrupted files or an encrypted envelope
/// mistakenly opened by `FileStore` fail loudly instead of silently
/// deserializing as an empty record.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRecordDto {
    #[serde(default)]
    token: Option<TokenSetDto>,
    #[serde(default)]
    registered_client: Option<RegisteredClientDto>,
    #[serde(default)]
    auth_server_metadata: Option<AuthServerMetadata>,
}

impl From<&StoredRecord> for StoredRecordDto {
    fn from(record: &StoredRecord) -> Self {
        Self {
            token: record.token.as_ref().map(TokenSetDto::from),
            registered_client: record
                .registered_client
                .as_ref()
                .map(RegisteredClientDto::from),
            auth_server_metadata: record.auth_server_metadata.clone(),
        }
    }
}

impl From<StoredRecordDto> for StoredRecord {
    fn from(dto: StoredRecordDto) -> Self {
        Self {
            token: dto.token.map(TokenSet::from),
            registered_client: dto.registered_client.map(RegisteredClient::from),
            auth_server_metadata: dto.auth_server_metadata,
        }
    }
}

pub(crate) fn encode_record(record: &StoredRecord) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let dto = StoredRecordDto::from(record);
    let bytes = serde_json::to_vec(&dto).map_err(|e| StoreError::Serialization(e.to_string()))?;
    Ok(Zeroizing::new(bytes))
}

pub(crate) fn decode_record(bytes: &[u8]) -> Result<StoredRecord, StoreError> {
    let dto: StoredRecordDto =
        serde_json::from_slice(bytes).map_err(|e| StoreError::Serialization(e.to_string()))?;
    Ok(StoredRecord::from(dto))
}
