pub mod aead;
mod codec;
pub mod file;
pub mod memory;

use std::sync::Arc;

use oauth_broker_kernel::{StorageSpec, StoreError};

pub use aead::{seal, unseal, EncryptedEnvelope, EncryptedFileStore, EncryptedStore};
pub use file::{AtomicFileBackend, ByteStore, FileStore};
pub use memory::{MemoryByteStore, MemoryStore};
pub use oauth_broker_kernel::CredentialStore;

/// Constructs the configured `CredentialStore` backend from a pure `StorageSpec`.
pub fn build_store(spec: &StorageSpec) -> Result<Arc<dyn CredentialStore>, StoreError> {
    match spec {
        StorageSpec::Memory => Ok(Arc::new(MemoryStore::new())),
        StorageSpec::File { dir } => Ok(Arc::new(FileStore::new(dir)?)),
        StorageSpec::EncryptedFile { dir, key } => {
            Ok(Arc::new(EncryptedFileStore::new(dir, key.clone())?))
        }
    }
}
