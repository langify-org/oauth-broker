pub mod aead;
mod codec;
pub mod file;
pub mod memory;

use std::sync::Arc;

use async_trait::async_trait;

use crate::kernel::{CredentialId, StorageSpec, StoreError, StoredRecord};

pub use aead::{seal, unseal, EncryptedEnvelope, EncryptedFileStore, EncryptedStore};
pub use file::{AtomicFileBackend, ByteStore, FileStore};
pub use memory::{MemoryByteStore, MemoryStore};

/// Persistent or in-memory storage backend for OAuth tokens, dynamically
/// registered clients, and cached discovery metadata.
///
/// S1 invariant: implementations serialize `StoredRecord` exclusively through
/// private zeroizing persistence DTOs in `vault::codec` (never adding
/// `Serialize` to kernel secret types).
#[async_trait]
pub trait CredentialStore: Send + Sync {
    async fn load(&self, id: &CredentialId) -> Result<Option<StoredRecord>, StoreError>;
    async fn save(&self, id: &CredentialId, record: &StoredRecord) -> Result<(), StoreError>;
    async fn delete(&self, id: &CredentialId) -> Result<(), StoreError>;
    async fn list(&self) -> Result<Vec<CredentialId>, StoreError>;
}

/// Constructs the configured `CredentialStore` backend from a pure `kernel::StorageSpec`.
pub fn build_store(spec: &StorageSpec) -> Result<Arc<dyn CredentialStore>, StoreError> {
    match spec {
        StorageSpec::Memory => Ok(Arc::new(MemoryStore::new())),
        StorageSpec::File { dir } => Ok(Arc::new(FileStore::new(dir)?)),
        StorageSpec::EncryptedFile { dir, key } => {
            Ok(Arc::new(EncryptedFileStore::new(dir, key.clone())?))
        }
    }
}
