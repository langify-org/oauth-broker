use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use chrono::{DateTime, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::config::StorageConfig;
use crate::error::StoreError;
use crate::traits::CredentialStore;
use crate::types::{
    AuthServerMetadata, CredentialId, EncryptionKey, RegisteredClient, SecretString,
    StoredCredential, TokenSet,
};

const ENVELOPE_VERSION: u32 = 1;
const NONCE_LEN: usize = 12;
const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

/// Explicit storage-only DTO for `TokenSet`.
///
/// Intentionally does NOT implement `Debug` or `Display` so plaintext secrets
/// cannot be accidentally formatted into logs, and zeroizes secret strings on
/// drop.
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

/// Explicit storage-only DTO for `RegisteredClient`.
///
/// Intentionally omits `Debug`/`Display` and zeroizes `client_secret` on drop.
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

/// Explicit storage-only DTO for `StoredCredential`.
///
/// Uses `deny_unknown_fields` so corrupted or wrongly-typed files (e.g. an
/// encrypted envelope opened by a plaintext store) fail loudly instead of
/// silently deserializing as empty credentials.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredCredentialDto {
    #[serde(default)]
    token: Option<TokenSetDto>,
    #[serde(default)]
    registered_client: Option<RegisteredClientDto>,
    #[serde(default)]
    auth_server_metadata: Option<AuthServerMetadata>,
}

impl From<&StoredCredential> for StoredCredentialDto {
    fn from(cred: &StoredCredential) -> Self {
        Self {
            token: cred.token.as_ref().map(TokenSetDto::from),
            registered_client: cred
                .registered_client
                .as_ref()
                .map(RegisteredClientDto::from),
            auth_server_metadata: cred.auth_server_metadata.clone(),
        }
    }
}

impl From<StoredCredentialDto> for StoredCredential {
    fn from(dto: StoredCredentialDto) -> Self {
        Self {
            token: dto.token.map(TokenSet::from),
            registered_client: dto.registered_client.map(RegisteredClient::from),
            auth_server_metadata: dto.auth_server_metadata,
        }
    }
}

fn encode_credential_json(cred: &StoredCredential) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let dto = StoredCredentialDto::from(cred);
    let bytes = serde_json::to_vec(&dto)?;
    Ok(Zeroizing::new(bytes))
}

fn decode_credential_json(bytes: &[u8]) -> Result<StoredCredential, StoreError> {
    let dto: StoredCredentialDto = serde_json::from_slice(bytes)?;
    Ok(StoredCredential::from(dto))
}

/// Versioned AEAD ciphertext envelope stored on disk by `EncryptedStore` /
/// `EncryptedFileStore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedEnvelope {
    pub v: u32,
    pub nonce: String,
    pub ciphertext: String,
}

/// Encrypts a `StoredCredential` using ChaCha20-Poly1305 with a fresh 96-bit
/// random nonce and AAD bound to `id.as_str().as_bytes()`.
pub fn encrypt_envelope(
    key: &EncryptionKey,
    id: &CredentialId,
    cred: &StoredCredential,
) -> Result<EncryptedEnvelope, StoreError> {
    let plaintext = encode_credential_json(cred)?;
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

/// Decrypts and authenticates an `EncryptedEnvelope` using ChaCha20-Poly1305
/// with AAD bound to `id.as_str().as_bytes()`.
pub fn decrypt_envelope(
    key: &EncryptionKey,
    id: &CredentialId,
    envelope: &EncryptedEnvelope,
) -> Result<StoredCredential, StoreError> {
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

    decode_credential_json(plaintext.as_slice())
}

/// Low-level byte-oriented key-value persistence abstraction used by
/// `FileStore` and `EncryptedStore<B>`.
#[async_trait]
pub trait ByteStore: Send + Sync {
    async fn load_bytes(&self, id: &CredentialId) -> Result<Option<Vec<u8>>, StoreError>;
    async fn save_bytes(&self, id: &CredentialId, bytes: &[u8]) -> Result<(), StoreError>;
    async fn delete_bytes(&self, id: &CredentialId) -> Result<(), StoreError>;
    async fn list_ids(&self) -> Result<Vec<CredentialId>, StoreError>;
}

/// In-memory byte backend (handy for wrapping in `EncryptedStore` during tests).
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

/// Filesystem byte backend storing `<dir>/<id>.json` with `0700` directory,
/// `0600` file mode, and strict atomic temp-file + `sync_all` + `rename`.
#[derive(Clone, Debug)]
pub struct AtomicFileBackend {
    dir: PathBuf,
}

impl AtomicFileBackend {
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let dir = dir.into();
        ensure_dir_0700(&dir)?;
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn path_for(&self, id: &CredentialId) -> PathBuf {
        self.dir.join(format!("{}.json", id.as_str()))
    }
}

#[async_trait]
impl ByteStore for AtomicFileBackend {
    async fn load_bytes(&self, id: &CredentialId) -> Result<Option<Vec<u8>>, StoreError> {
        let path = self.path_for(id);
        tokio::task::spawn_blocking(move || match fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(StoreError::Io {
                path: Some(path),
                source,
            }),
        })
        .await
        .map_err(|e| StoreError::Backend(format!("blocking load task failed: {e}")))?
    }

    async fn save_bytes(&self, id: &CredentialId, bytes: &[u8]) -> Result<(), StoreError> {
        let dir = self.dir.clone();
        let target_path = self.path_for(id);
        let id_str = id.as_str().to_owned();
        let data = Zeroizing::new(bytes.to_vec());

        tokio::task::spawn_blocking(move || {
            ensure_dir_0700(&dir)?;
            atomic_write_0600(&dir, &id_str, &target_path, data.as_slice())
        })
        .await
        .map_err(|e| StoreError::Backend(format!("blocking save task failed: {e}")))?
    }

    async fn delete_bytes(&self, id: &CredentialId) -> Result<(), StoreError> {
        let path = self.path_for(id);
        tokio::task::spawn_blocking(move || match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(StoreError::Io {
                path: Some(path),
                source,
            }),
        })
        .await
        .map_err(|e| StoreError::Backend(format!("blocking delete task failed: {e}")))?
    }

    async fn list_ids(&self) -> Result<Vec<CredentialId>, StoreError> {
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || list_json_credential_ids(&dir))
            .await
            .map_err(|e| StoreError::Backend(format!("blocking list task failed: {e}")))?
    }
}

fn ensure_dir_0700(dir: &Path) -> Result<(), StoreError> {
    if dir.exists() {
        let meta = fs::metadata(dir).map_err(|source| StoreError::Io {
            path: Some(dir.to_path_buf()),
            source,
        })?;
        if !meta.is_dir() {
            return Err(StoreError::Io {
                path: Some(dir.to_path_buf()),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotADirectory,
                    "storage path exists and is not a directory",
                ),
            });
        }
        return Ok(());
    }

    DirBuilder::new()
        .recursive(true)
        .mode(DIR_MODE)
        .create(dir)
        .map_err(|source| StoreError::Io {
            path: Some(dir.to_path_buf()),
            source,
        })?;

    fs::set_permissions(dir, fs::Permissions::from_mode(DIR_MODE)).map_err(|source| {
        StoreError::Io {
            path: Some(dir.to_path_buf()),
            source,
        }
    })?;
    Ok(())
}

fn atomic_write_0600(
    dir: &Path,
    id_str: &str,
    target_path: &Path,
    data: &[u8],
) -> Result<(), StoreError> {
    let mut rand_suffix = [0u8; 8];
    OsRng.fill_bytes(&mut rand_suffix);
    let mut hex_suffix = String::with_capacity(16);
    for b in rand_suffix {
        use std::fmt::Write as _;
        let _ = write!(&mut hex_suffix, "{b:02x}");
    }
    let tmp_path = dir.join(format!(".{id_str}.{hex_suffix}.tmp"));

    let write_res = (|| -> Result<(), StoreError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(FILE_MODE)
            .open(&tmp_path)
            .map_err(|source| StoreError::Io {
                path: Some(tmp_path.clone()),
                source,
            })?;

        file.set_permissions(fs::Permissions::from_mode(FILE_MODE))
            .map_err(|source| StoreError::Io {
                path: Some(tmp_path.clone()),
                source,
            })?;

        file.write_all(data).map_err(|source| StoreError::Io {
            path: Some(tmp_path.clone()),
            source,
        })?;

        file.sync_all().map_err(|source| StoreError::Io {
            path: Some(tmp_path.clone()),
            source,
        })?;
        drop(file);

        fs::rename(&tmp_path, target_path).map_err(|source| StoreError::Io {
            path: Some(target_path.to_path_buf()),
            source,
        })?;

        // Best-effort directory fsync for crash durability.
        if let Ok(dir_file) = File::open(dir) {
            let _ = dir_file.sync_all();
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    write_res
}

fn list_json_credential_ids(dir: &Path) -> Result<Vec<CredentialId>, StoreError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(StoreError::Io {
                path: Some(dir.to_path_buf()),
                source,
            })
        }
    };

    let mut ids = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| StoreError::Io {
            path: Some(dir.to_path_buf()),
            source,
        })?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name.starts_with('.') || name.ends_with(".tmp") {
            continue;
        }
        let Some(stem) = name.strip_suffix(".json") else {
            continue;
        };
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        if let Ok(id) = CredentialId::new(stem) {
            ids.push(id);
        }
    }
    ids.sort();
    Ok(ids)
}

/// In-memory credential store (ephemeral; intended for deterministic tests and
/// stateless runs).
#[derive(Debug, Default)]
pub struct MemoryStore {
    entries: RwLock<BTreeMap<CredentialId, StoredCredential>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl CredentialStore for MemoryStore {
    async fn load(&self, id: &CredentialId) -> Result<Option<StoredCredential>, StoreError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| StoreError::Backend("MemoryStore RwLock poisoned".to_owned()))?;
        Ok(guard.get(id).cloned())
    }

    async fn save(&self, id: &CredentialId, cred: &StoredCredential) -> Result<(), StoreError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| StoreError::Backend("MemoryStore RwLock poisoned".to_owned()))?;
        guard.insert(id.clone(), cred.clone());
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

/// Plain JSON file-per-credential store (`<dir>/<id>.json`) with `0700`
/// directory creation, `0600` file permissions, and atomic temp-file writes.
#[derive(Debug)]
pub struct FileStore {
    backend: AtomicFileBackend,
}

impl FileStore {
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self, StoreError> {
        Ok(Self {
            backend: AtomicFileBackend::new(dir)?,
        })
    }

    pub fn dir(&self) -> &Path {
        self.backend.dir()
    }
}

#[async_trait]
impl CredentialStore for FileStore {
    async fn load(&self, id: &CredentialId) -> Result<Option<StoredCredential>, StoreError> {
        let Some(raw) = self.backend.load_bytes(id).await? else {
            return Ok(None);
        };
        let raw = Zeroizing::new(raw);
        let cred = decode_credential_json(raw.as_slice())?;
        Ok(Some(cred))
    }

    async fn save(&self, id: &CredentialId, cred: &StoredCredential) -> Result<(), StoreError> {
        let json = encode_credential_json(cred)?;
        self.backend.save_bytes(id, json.as_slice()).await
    }

    async fn delete(&self, id: &CredentialId) -> Result<(), StoreError> {
        self.backend.delete_bytes(id).await
    }

    async fn list(&self) -> Result<Vec<CredentialId>, StoreError> {
        self.backend.list_ids().await
    }
}

/// Generic encrypting `CredentialStore` decorator backed by any `ByteStore`.
///
/// Stores a versioned JSON `EncryptedEnvelope` (`{"v":1,"nonce":"...","ciphertext":"..."}`)
/// encrypted with ChaCha20-Poly1305 using a fresh 96-bit nonce per save and
/// AAD bound to `id.as_str().as_bytes()`.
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
    async fn load(&self, id: &CredentialId) -> Result<Option<StoredCredential>, StoreError> {
        let Some(raw) = self.inner.load_bytes(id).await? else {
            return Ok(None);
        };
        let envelope: EncryptedEnvelope = serde_json::from_slice(&raw)?;
        let cred = decrypt_envelope(&self.key, id, &envelope)?;
        Ok(Some(cred))
    }

    async fn save(&self, id: &CredentialId, cred: &StoredCredential) -> Result<(), StoreError> {
        let envelope = encrypt_envelope(&self.key, id, cred)?;
        let encoded = serde_json::to_vec(&envelope)?;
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
    async fn load(&self, id: &CredentialId) -> Result<Option<StoredCredential>, StoreError> {
        self.inner.load(id).await
    }

    async fn save(&self, id: &CredentialId, cred: &StoredCredential) -> Result<(), StoreError> {
        self.inner.save(id, cred).await
    }

    async fn delete(&self, id: &CredentialId) -> Result<(), StoreError> {
        self.inner.delete(id).await
    }

    async fn list(&self) -> Result<Vec<CredentialId>, StoreError> {
        self.inner.list().await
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

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use url::Url;

    use super::*;

    fn sample_credential(tag: &str) -> StoredCredential {
        let now = DateTime::from_timestamp(1_735_000_000, 0).unwrap();
        StoredCredential {
            token: Some(TokenSet {
                access_token: SecretString::new(format!("access-secret-{tag}")),
                refresh_token: Some(SecretString::new(format!("refresh-secret-{tag}"))),
                token_type: "Bearer".to_owned(),
                expires_at: Some(now + chrono::Duration::seconds(3600)),
                scopes: vec!["openid".to_owned(), "drive.readonly".to_owned()],
            }),
            registered_client: Some(RegisteredClient {
                client_id: format!("client-{tag}"),
                client_secret: Some(SecretString::new(format!("client-secret-{tag}"))),
                redirect_uri: "https://broker.example.net/auth/callback".to_owned(),
                registered_at: now,
            }),
            auth_server_metadata: Some(AuthServerMetadata {
                issuer: Some(Url::parse("https://auth.example.net").unwrap()),
                authorization_endpoint: Url::parse("https://auth.example.net/authorize").unwrap(),
                token_endpoint: Url::parse("https://auth.example.net/token").unwrap(),
                registration_endpoint: Some(
                    Url::parse("https://auth.example.net/register").unwrap(),
                ),
                revocation_endpoint: None,
                scopes_supported: vec!["openid".to_owned()],
                code_challenge_methods_supported: vec!["S256".to_owned()],
                token_endpoint_auth_methods_supported: vec!["none".to_owned()],
            }),
        }
    }

    fn cid(s: &str) -> CredentialId {
        CredentialId::new(s).unwrap()
    }

    #[tokio::test]
    async fn memory_store_crud_and_list() {
        let store = MemoryStore::new();
        let a = cid("alpha");
        let b = cid("beta");

        assert_eq!(store.load(&a).await.unwrap(), None);
        assert!(store.list().await.unwrap().is_empty());
        // Idempotent delete on missing key
        store.delete(&a).await.unwrap();

        let cred_a = sample_credential("a");
        let cred_b = sample_credential("b");
        store.save(&b, &cred_b).await.unwrap();
        store.save(&a, &cred_a).await.unwrap();

        assert_eq!(store.load(&a).await.unwrap(), Some(cred_a.clone()));
        assert_eq!(store.load(&b).await.unwrap(), Some(cred_b.clone()));
        assert_eq!(store.list().await.unwrap(), vec![a.clone(), b.clone()]);

        let cred_a2 = sample_credential("a2");
        store.save(&a, &cred_a2).await.unwrap();
        assert_eq!(store.load(&a).await.unwrap(), Some(cred_a2));

        store.delete(&a).await.unwrap();
        assert_eq!(store.load(&a).await.unwrap(), None);
        assert_eq!(store.list().await.unwrap(), vec![b]);
    }

    #[tokio::test]
    async fn file_store_permissions_atomic_overwrite_delete_and_list() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("nested").join("creds");
        let store = FileStore::new(&state_dir).unwrap();

        let dir_mode = fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);

        let google = cid("google-work");
        let slack = cid("slack");

        assert_eq!(store.load(&google).await.unwrap(), None);
        store.delete(&google).await.unwrap(); // idempotent

        let cred1 = sample_credential("one");
        store.save(&google, &cred1).await.unwrap();

        let file_path = state_dir.join("google-work.json");
        let file_mode = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
        assert_eq!(store.load(&google).await.unwrap(), Some(cred1));

        // Atomic overwrite
        let cred2 = sample_credential("two");
        store.save(&google, &cred2).await.unwrap();
        assert_eq!(store.load(&google).await.unwrap(), Some(cred2));
        let file_mode_after = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode_after, 0o600);

        // Save another credential and plant ignored files (.tmp, hidden, non-json, subdir)
        store
            .save(&slack, &sample_credential("slack"))
            .await
            .unwrap();
        fs::write(state_dir.join(".google-work.deadbeef.tmp"), b"partial").unwrap();
        fs::write(state_dir.join("stale.tmp"), b"partial").unwrap();
        fs::write(state_dir.join("README.txt"), b"ignore").unwrap();
        fs::write(state_dir.join("BadUpper.json"), b"{}").unwrap();
        fs::create_dir(state_dir.join("subdir.json")).unwrap();

        assert_eq!(
            store.list().await.unwrap(),
            vec![google.clone(), slack.clone()]
        );

        // Ensure no stray .tmp files were left by save itself
        let stray_tmps: Vec<_> = fs::read_dir(&state_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with(".slack.") && n.ends_with(".tmp")
            })
            .collect();
        assert!(stray_tmps.is_empty());

        store.delete(&google).await.unwrap();
        assert_eq!(store.load(&google).await.unwrap(), None);
        assert_eq!(store.list().await.unwrap(), vec![slack]);
        store.delete(&google).await.unwrap(); // still idempotent
    }

    #[tokio::test]
    async fn encrypted_file_store_roundtrip_fresh_nonce_and_no_plaintext_on_disk() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("enc");
        let key = EncryptionKey::from_bytes([0x11; 32]);
        let store = EncryptedFileStore::new(&state_dir, key.clone()).unwrap();

        let id = cid("notion");
        let cred = sample_credential("secret-marker-xyz");

        store.save(&id, &cred).await.unwrap();

        let path = state_dir.join("notion.json");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let raw1 = fs::read_to_string(&path).unwrap();
        assert!(!raw1.contains("secret-marker-xyz"));
        assert!(!raw1.contains("access-secret"));
        assert!(!raw1.contains("refresh-secret"));
        assert!(!raw1.contains("client-secret"));

        let env1: EncryptedEnvelope = serde_json::from_str(&raw1).unwrap();
        assert_eq!(env1.v, 1);

        assert_eq!(store.load(&id).await.unwrap(), Some(cred.clone()));
        assert_eq!(store.list().await.unwrap(), vec![id.clone()]);

        // Re-saving identical credential uses a fresh random 96-bit nonce
        store.save(&id, &cred).await.unwrap();
        let raw2 = fs::read_to_string(&path).unwrap();
        let env2: EncryptedEnvelope = serde_json::from_str(&raw2).unwrap();
        assert_ne!(env1.nonce, env2.nonce);
        assert_ne!(env1.ciphertext, env2.ciphertext);
        assert_eq!(store.load(&id).await.unwrap(), Some(cred));

        // Opening an encrypted file with plaintext FileStore must fail loudly
        let plain_store = FileStore::new(&state_dir).unwrap();
        assert!(plain_store.load(&id).await.is_err());

        store.delete(&id).await.unwrap();
        assert_eq!(store.load(&id).await.unwrap(), None);
    }

    #[tokio::test]
    async fn encrypted_file_store_rejects_wrong_key_tamper_and_aad_swap() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("enc-security");
        let key_a = EncryptionKey::from_bytes([0xAA; 32]);
        let key_b = EncryptionKey::from_bytes([0xBB; 32]);

        let store_a = EncryptedFileStore::new(&state_dir, key_a.clone()).unwrap();
        let store_b = EncryptedFileStore::new(&state_dir, key_b).unwrap();

        let id_a = cid("cred-a");
        let id_b = cid("cred-b");
        let cred = sample_credential("sensitive");
        store_a.save(&id_a, &cred).await.unwrap();

        // 1. Wrong key fails cleanly with StoreError::Decryption
        assert!(matches!(
            store_b.load(&id_a).await,
            Err(StoreError::Decryption(_))
        ));

        // 2. Cross-ID file swap fails cleanly with StoreError::Decryption (AAD mismatch)
        let path_a = state_dir.join("cred-a.json");
        let path_b = state_dir.join("cred-b.json");
        fs::copy(&path_a, &path_b).unwrap();
        assert!(matches!(
            store_a.load(&id_b).await,
            Err(StoreError::Decryption(_))
        ));

        // 3. Ciphertext tamper (flip 1 bit) fails cleanly with StoreError::Decryption
        let mut envelope: EncryptedEnvelope =
            serde_json::from_slice(&fs::read(&path_a).unwrap()).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut ct = b64.decode(&envelope.ciphertext).unwrap();
        ct[0] ^= 0x01;
        envelope.ciphertext = b64.encode(ct);
        fs::write(&path_a, serde_json::to_vec(&envelope).unwrap()).unwrap();
        assert!(matches!(
            store_a.load(&id_a).await,
            Err(StoreError::Decryption(_))
        ));

        // 4. Unsupported version fails cleanly with StoreError::CorruptedData
        let mut bad_ver: EncryptedEnvelope =
            serde_json::from_slice(&fs::read(&path_b).unwrap()).unwrap();
        bad_ver.v = 99;
        fs::write(&path_b, serde_json::to_vec(&bad_ver).unwrap()).unwrap();
        assert!(matches!(
            store_a.load(&id_b).await,
            Err(StoreError::CorruptedData(_))
        ));

        // 5. Tampered nonce (bit flip) fails cleanly with StoreError::Decryption
        store_a.save(&id_a, &cred).await.unwrap();
        let mut bad_nonce: EncryptedEnvelope =
            serde_json::from_slice(&fs::read(&path_a).unwrap()).unwrap();
        let mut nonce_raw = b64.decode(&bad_nonce.nonce).unwrap();
        nonce_raw[0] ^= 0x80;
        bad_nonce.nonce = b64.encode(nonce_raw);
        fs::write(&path_a, serde_json::to_vec(&bad_nonce).unwrap()).unwrap();
        assert!(matches!(
            store_a.load(&id_a).await,
            Err(StoreError::Decryption(_))
        ));

        // 6. Wrong nonce length fails cleanly with StoreError::CorruptedData
        let mut short_nonce: EncryptedEnvelope =
            serde_json::from_slice(&fs::read(&path_a).unwrap()).unwrap();
        short_nonce.nonce = b64.encode([0u8; 8]);
        fs::write(&path_a, serde_json::to_vec(&short_nonce).unwrap()).unwrap();
        assert!(matches!(
            store_a.load(&id_a).await,
            Err(StoreError::CorruptedData(_))
        ));
    }

    #[tokio::test]
    async fn concurrent_atomic_saves_never_corrupt_file() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(
            EncryptedFileStore::new(
                tmp.path().join("concurrent"),
                EncryptionKey::from_bytes([0x33; 32]),
            )
            .unwrap(),
        );
        let id = cid("shared");

        let mut handles = Vec::new();
        for i in 0..16 {
            let s = Arc::clone(&store);
            let id = id.clone();
            handles.push(tokio::spawn(async move {
                s.save(&id, &sample_credential(&format!("w{i}")))
                    .await
                    .unwrap();
            }));
        }
        for h in handles {
            h.await.unwrap();
        }

        let loaded = store.load(&id).await.unwrap().expect("credential present");
        let token = loaded.token.expect("token present");
        assert!(token
            .access_token
            .expose_secret()
            .starts_with("access-secret-w"));
    }

    #[tokio::test]
    async fn encrypted_store_decorator_works_over_memory_byte_store() {
        let key = EncryptionKey::from_bytes([0x77; 32]);
        let store = EncryptedStore::new(MemoryByteStore::new(), key);
        let id = cid("mem-enc");
        let cred = sample_credential("mem");

        store.save(&id, &cred).await.unwrap();
        assert_eq!(store.load(&id).await.unwrap(), Some(cred));
        assert_eq!(store.list().await.unwrap(), vec![id.clone()]);
        store.delete(&id).await.unwrap();
        assert_eq!(store.load(&id).await.unwrap(), None);
    }

    #[tokio::test]
    async fn build_store_supports_all_three_variants() {
        let tmp = TempDir::new().unwrap();
        let id = cid("svc");
        let cred = sample_credential("factory");

        let configs = [
            StorageConfig::Memory,
            StorageConfig::File {
                dir: tmp.path().join("plain"),
            },
            StorageConfig::EncryptedFile {
                dir: tmp.path().join("encrypted"),
                key: EncryptionKey::from_bytes([0x55; 32]),
            },
        ];

        for cfg in configs {
            let store = build_store(&cfg).unwrap();
            store.save(&id, &cred).await.unwrap();
            assert_eq!(store.load(&id).await.unwrap(), Some(cred.clone()));
            assert_eq!(store.list().await.unwrap(), vec![id.clone()]);
            store.delete(&id).await.unwrap();
            assert_eq!(store.load(&id).await.unwrap(), None);
        }
    }
}
