use std::collections::BTreeMap;
use std::sync::RwLock;

use async_trait::async_trait;

use crate::kernel::{CredentialId, StoreError, StoredRecord};

use super::file::ByteStore;
use super::CredentialStore;

/// In-memory credential store (ephemeral; intended for tests and stateless runs).
#[derive(Debug, Default)]
pub struct MemoryStore {
    entries: RwLock<BTreeMap<CredentialId, StoredRecord>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl CredentialStore for MemoryStore {
    async fn load(&self, id: &CredentialId) -> Result<Option<StoredRecord>, StoreError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| StoreError::Backend("MemoryStore RwLock poisoned".to_owned()))?;
        Ok(guard.get(id).cloned())
    }

    async fn save(&self, id: &CredentialId, record: &StoredRecord) -> Result<(), StoreError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| StoreError::Backend("MemoryStore RwLock poisoned".to_owned()))?;
        guard.insert(id.clone(), record.clone());
        Ok(())
    }

    async fn delete(&self, id: &CredentialId) -> Result<(), StoreError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| StoreError::Backend("MemoryStore RwLock poisoned".to_owned()))?;
        guard.remove(id);
        Ok(())
    }

    async fn list(&self) -> Result<Vec<CredentialId>, StoreError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| StoreError::Backend("MemoryStore RwLock poisoned".to_owned()))?;
        Ok(guard.keys().cloned().collect())
    }
}

/// In-memory `ByteStore` backend (composes cleanly with `EncryptedStore<B>`).
#[derive(Debug, Default)]
pub struct MemoryByteStore {
    entries: RwLock<BTreeMap<CredentialId, Vec<u8>>>,
}

impl MemoryByteStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl ByteStore for MemoryByteStore {
    async fn load_bytes(&self, id: &CredentialId) -> Result<Option<Vec<u8>>, StoreError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| StoreError::Backend("MemoryByteStore RwLock poisoned".to_owned()))?;
        Ok(guard.get(id).cloned())
    }

    async fn save_bytes(&self, id: &CredentialId, bytes: &[u8]) -> Result<(), StoreError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| StoreError::Backend("MemoryByteStore RwLock poisoned".to_owned()))?;
        guard.insert(id.clone(), bytes.to_vec());
        Ok(())
    }

    async fn delete_bytes(&self, id: &CredentialId) -> Result<(), StoreError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| StoreError::Backend("MemoryByteStore RwLock poisoned".to_owned()))?;
        guard.remove(id);
        Ok(())
    }

    async fn list_ids(&self) -> Result<Vec<CredentialId>, StoreError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| StoreError::Backend("MemoryByteStore RwLock poisoned".to_owned()))?;
        Ok(guard.keys().cloned().collect())
    }
}
