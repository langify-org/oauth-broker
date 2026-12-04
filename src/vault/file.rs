use std::fmt::Write as _;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::kernel::{CredentialId, StoreError, StoredRecord};

use super::codec::{decode_record, encode_record};
use super::CredentialStore;

const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

/// Low-level byte-oriented key-value persistence abstraction backing
/// `FileStore` and `EncryptedStore<B>`.
#[async_trait]
pub trait ByteStore: Send + Sync {
    async fn load_bytes(&self, id: &CredentialId) -> Result<Option<Vec<u8>>, StoreError>;
    async fn save_bytes(&self, id: &CredentialId, bytes: &[u8]) -> Result<(), StoreError>;
    async fn delete_bytes(&self, id: &CredentialId) -> Result<(), StoreError>;
    async fn list_ids(&self) -> Result<Vec<CredentialId>, StoreError>;
}

/// Filesystem byte backend storing `<dir>/<id>.json` with `0700` directory
/// permissions, `0600` file permissions, and atomic sibling temp-file +
/// `sync_all` + `rename`.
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

/// Plain JSON file-per-credential store (`<dir>/<id>.json`) with `0700`
/// directory creation, `0600` file permissions, and atomic writes.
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
    async fn load(&self, id: &CredentialId) -> Result<Option<StoredRecord>, StoreError> {
        let Some(raw) = self.backend.load_bytes(id).await? else {
            return Ok(None);
        };
        let raw = Zeroizing::new(raw);
        let record = decode_record(raw.as_slice())?;
        Ok(Some(record))
    }

    async fn save(&self, id: &CredentialId, record: &StoredRecord) -> Result<(), StoreError> {
        let json = encode_record(record)?;
        self.backend.save_bytes(id, json.as_slice()).await
    }

    async fn delete(&self, id: &CredentialId) -> Result<(), StoreError> {
        self.backend.delete_bytes(id).await
    }

    async fn list(&self) -> Result<Vec<CredentialId>, StoreError> {
        self.backend.list_ids().await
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
            });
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
