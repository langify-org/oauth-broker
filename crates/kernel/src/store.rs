use async_trait::async_trait;

use crate::error::StoreError;
use crate::id::CredentialId;
use crate::token::StoredRecord;

/// Persistent or in-memory storage backend for OAuth tokens, dynamically
/// registered clients, and cached discovery metadata.
///
/// Implementations live in `oauth-broker-infra::vault` and serialize
/// `StoredRecord` exclusively through private zeroizing persistence DTOs.
#[async_trait]
pub trait CredentialStore: Send + Sync {
    async fn load(&self, id: &CredentialId) -> Result<Option<StoredRecord>, StoreError>;
    async fn save(&self, id: &CredentialId, record: &StoredRecord) -> Result<(), StoreError>;
    async fn delete(&self, id: &CredentialId) -> Result<(), StoreError>;
    async fn list(&self) -> Result<Vec<CredentialId>, StoreError>;
}
