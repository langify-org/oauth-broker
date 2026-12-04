use std::path::{Path, PathBuf};

use async_trait::async_trait;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::kernel::{CredentialId, EncryptionKey, StoreError, StoredRecord};

use super::codec::{decode_record, encode_record};
use super::file::{AtomicFileBackend, ByteStore};
use super::CredentialStore;

const ENVELOPE_VERSION: u32 = 1;
const NONCE_LEN: usize = 12;

/// Versioned AEAD ciphertext envelope stored at rest by `EncryptedStore` /
/// `EncryptedFileStore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedEnvelope {
    pub v: u32,
    pub nonce: String,
    pub ciphertext: String,
}

/// Seals a `StoredRecord` with ChaCha20-Poly1305 using a fresh 96-bit `OsRng`
/// nonce and mandatory AAD bound to `id.as_str().as_bytes()`.
pub fn seal(
    key: &EncryptionKey,
    id: &CredentialId,
    record: &StoredRecord,
) -> Result<EncryptedEnvelope, StoreError> {
    let plaintext = encode_record(record)?;
    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: id.as_str().as_bytes(),
            },
        )
        .map_err(|e| StoreError::Encryption(format!("ChaCha20-Poly1305 encrypt failed: {e}")))?;

    let b64 = base64::engine::general_purpose::STANDARD;
    Ok(EncryptedEnvelope {
        v: ENVELOPE_VERSION,
        nonce: b64.encode(nonce_bytes),
        ciphertext: b64.encode(ciphertext),
    })
}

/// Unseals and authenticates an `EncryptedEnvelope` with ChaCha20-Poly1305
/// using mandatory AAD bound to `id.as_str().as_bytes()`.
pub fn unseal(
    key: &EncryptionKey,
    id: &CredentialId,
    envelope: &EncryptedEnvelope,
) -> Result<StoredRecord, StoreError> {
    if envelope.v != ENVELOPE_VERSION {
        return Err(StoreError::CorruptedData(format!(
            "unsupported encrypted envelope version {} (expected {ENVELOPE_VERSION})",
            envelope.v
        )));
    }

    let b64 = base64::engine::general_purpose::STANDARD;
    let nonce_bytes = b64.decode(&envelope.nonce).map_err(|e| {
        StoreError::CorruptedData(format!("invalid base64 nonce in encrypted envelope: {e}"))
    })?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(StoreError::CorruptedData(format!(
            "invalid nonce length {} (expected {NONCE_LEN})",
            nonce_bytes.len()
        )));
    }

    let ciphertext = b64.decode(&envelope.ciphertext).map_err(|e| {
        StoreError::CorruptedData(format!(
            "invalid base64 ciphertext in encrypted envelope: {e}"
        ))
    })?;

    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: id.as_str().as_bytes(),
                },
            )
            .map_err(|_| {
                StoreError::Decryption(
                    "ChaCha20-Poly1305 authentication failed (wrong key, tampered data, or credential ID mismatch)".to_owned(),
                )
            })?,
    );

    decode_record(plaintext.as_slice())
}

/// Generic encrypting `CredentialStore` decorator backed by any `ByteStore`.
#[derive(Debug)]
pub struct EncryptedStore<B> {
    inner: B,
    key: EncryptionKey,
}

impl<B> EncryptedStore<B> {
    pub fn new(inner: B, key: EncryptionKey) -> Self {
        Self { inner, key }
    }

    pub fn inner(&self) -> &B {
        &self.inner
    }
}

#[async_trait]
impl<B: ByteStore> CredentialStore for EncryptedStore<B> {
    async fn load(&self, id: &CredentialId) -> Result<Option<StoredRecord>, StoreError> {
        let Some(raw) = self.inner.load_bytes(id).await? else {
            return Ok(None);
        };
        let envelope: EncryptedEnvelope =
            serde_json::from_slice(&raw).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let record = unseal(&self.key, id, &envelope)?;
        Ok(Some(record))
    }

    async fn save(&self, id: &CredentialId, record: &StoredRecord) -> Result<(), StoreError> {
        let envelope = seal(&self.key, id, record)?;
        let encoded =
            serde_json::to_vec(&envelope).map_err(|e| StoreError::Serialization(e.to_string()))?;
        self.inner.save_bytes(id, &encoded).await
    }

    async fn delete(&self, id: &CredentialId) -> Result<(), StoreError> {
        self.inner.delete_bytes(id).await
    }

    async fn list(&self) -> Result<Vec<CredentialId>, StoreError> {
        self.inner.list_ids().await
    }
}

/// ChaCha20-Poly1305 encrypted file-per-credential store (`<dir>/<id>.json`)
/// with `0700` directory creation, `0600` file permissions, and atomic writes.
#[derive(Debug)]
pub struct EncryptedFileStore {
    inner: EncryptedStore<AtomicFileBackend>,
}

impl EncryptedFileStore {
    pub fn new(dir: impl Into<PathBuf>, key: EncryptionKey) -> Result<Self, StoreError> {
        let backend = AtomicFileBackend::new(dir)?;
        Ok(Self {
            inner: EncryptedStore::new(backend, key),
        })
    }

    pub fn dir(&self) -> &Path {
        self.inner.inner().dir()
    }
}

#[async_trait]
impl CredentialStore for EncryptedFileStore {
    async fn load(&self, id: &CredentialId) -> Result<Option<StoredRecord>, StoreError> {
        self.inner.load(id).await
    }

    async fn save(&self, id: &CredentialId, record: &StoredRecord) -> Result<(), StoreError> {
        self.inner.save(id, record).await
    }

    async fn delete(&self, id: &CredentialId) -> Result<(), StoreError> {
        self.inner.delete(id).await
    }

    async fn list(&self) -> Result<Vec<CredentialId>, StoreError> {
        self.inner.list().await
    }
}
