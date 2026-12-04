use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;

use crate::config::StorageConfig;
use crate::error::StoreError;
use crate::traits::CredentialStore;
use crate::types::{CredentialId, EncryptionKey, StoredCredential};

/// In-memory credential store (ephemeral; intended for tests and stateless runs).
#[derive(Debug, Default)]
pub struct MemoryStore;

impl MemoryStore {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl CredentialStore for MemoryStore {
    async fn load(&self, _id: &CredentialId) -> Result<Option<StoredCredential>, StoreError> {
        todo!("MemoryStore::load")
    }

    async fn save(&self, _id: &CredentialId, _cred: &StoredCredential) -> Result<(), StoreError> {
        todo!("MemoryStore::save")
    }

    async fn delete(&self, _id: &CredentialId) -> Result<(), StoreError> {
        todo!("MemoryStore::delete")
    }

    async fn list(&self) -> Result<Vec<CredentialId>, StoreError> {
        todo!("MemoryStore::list")
    }
}

/// Plain JSON file-per-credential store with atomic writes and `0600` permissions.
#[derive(Debug)]
pub struct FileStore {
    dir: PathBuf,
}

impl FileStore {
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self, StoreError> {
        Ok(Self { dir: dir.into() })
    }

    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }
}

#[async_trait]
impl CredentialStore for FileStore {
    async fn load(&self, _id: &CredentialId) -> Result<Option<StoredCredential>, StoreError> {
        todo!("FileStore::load")
    }

    async fn save(&self, _id: &CredentialId, _cred: &StoredCredential) -> Result<(), StoreError> {
        todo!("FileStore::save")
    }

    async fn delete(&self, _id: &CredentialId) -> Result<(), StoreError> {
        todo!("FileStore::delete")
    }

    async fn list(&self) -> Result<Vec<CredentialId>, StoreError> {
        todo!("FileStore::list")
    }
}

/// ChaCha20-Poly1305 encrypted file-per-credential store with atomic writes.
#[derive(Debug)]
pub struct EncryptedFileStore {
    dir: PathBuf,
    _key: EncryptionKey,
}

impl EncryptedFileStore {
    pub fn new(dir: impl Into<PathBuf>, key: EncryptionKey) -> Result<Self, StoreError> {
        Ok(Self {
            dir: dir.into(),
            _key: key,
        })
    }

    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }
}

#[async_trait]
impl CredentialStore for EncryptedFileStore {
    async fn load(&self, _id: &CredentialId) -> Result<Option<StoredCredential>, StoreError> {
        todo!("EncryptedFileStore::load")
    }

    async fn save(&self, _id: &CredentialId, _cred: &StoredCredential) -> Result<(), StoreError> {
        todo!("EncryptedFileStore::save")
    }

    async fn delete(&self, _id: &CredentialId) -> Result<(), StoreError> {
        todo!("EncryptedFileStore::delete")
    }

    async fn list(&self) -> Result<Vec<CredentialId>, StoreError> {
        todo!("EncryptedFileStore::list")
    }
}

/// Constructs the configured `CredentialStore` backend.
pub fn build_store(config: &StorageConfig) -> Result<Arc<dyn CredentialStore>, StoreError> {
    match config {
        StorageConfig::Memory => Ok(Arc::new(MemoryStore::new())),
        StorageConfig::File { dir } => Ok(Arc::new(FileStore::new(dir)?)),
        StorageConfig::EncryptedFile { dir, key } => {
            Ok(Arc::new(EncryptedFileStore::new(dir, key.clone())?))
        }
    }
}
