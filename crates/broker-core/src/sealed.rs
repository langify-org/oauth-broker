//! Domain-agnostic AEAD-sealed file store (`XChaCha20Poly1305`) with strict
//! directory mode (`0700`), symlink rejection, process-lifetime OS locking,
//! and atomic temp+fsync+rename persistence.

#![allow(dead_code)]

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::de::DeserializeOwned;
use serde::Serialize;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::secret::{random_bytes, SecretError, VaultKey};

const MAGIC: &[u8; 4] = b"OBV1";
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const AAD: &[u8] = b"oauth-broker/vault/v1";
const LOCK_FILE_NAME: &str = "vault.lock";
const STATE_FILE_NAME: &str = "state.sealed";
const TMP_FILE_NAME: &str = "state.sealed.tmp";

#[derive(Debug, Error)]
pub(crate) enum VaultError {
    #[error("vault I/O error at `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("vault path `{0}` must not be a symlink")]
    SymlinkNotAllowed(PathBuf),
    #[error("vault path `{0}` is not a directory")]
    NotADirectory(PathBuf),
    #[error("vault path `{0}` is not a regular file")]
    NotAFile(PathBuf),
    #[error("vault directory `{path}` has insecure permissions {mode:#05o} (expected 0700)")]
    InsecurePermissions { path: PathBuf, mode: u32 },
    #[error("vault `{0}` is already locked by another process")]
    Locked(PathBuf),
    #[error("sealed vault file is truncated or has invalid magic header")]
    BadFormat,
    #[error("sealed vault AEAD decryption failed (wrong key or tampered ciphertext)")]
    DecryptFailed,
    #[error("sealed vault AEAD encryption failed")]
    EncryptFailed,
    #[error("sealed vault payload is corrupt JSON")]
    CorruptPayload,
    #[error("failed to serialize vault payload: {0}")]
    Serialize(serde_json::Error),
    #[error(transparent)]
    Secret(#[from] SecretError),
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> VaultError + '_ {
    move |source| VaultError::Io {
        path: path.to_path_buf(),
        source,
    }
}

pub(crate) struct SealedFile<T> {
    dir: PathBuf,
    cipher: XChaCha20Poly1305,
    _lock: File,
    _marker: PhantomData<fn() -> T>,
}

impl<T> fmt::Debug for SealedFile<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedFile")
            .field("dir", &self.dir)
            .finish()
    }
}

impl<T> SealedFile<T> {
    /// Opens (or initializes) an AEAD-sealed directory store, enforces mode
    /// `0700` and non-symlink invariants, acquires an exclusive non-blocking
    /// `vault.lock`, and decrypts `state.sealed` if present.
    pub(crate) fn open(dir: &Path, key: VaultKey) -> Result<(Self, Option<T>), VaultError>
    where
        T: DeserializeOwned,
    {
        ensure_secure_dir(dir)?;

        let lock_path = dir.join(LOCK_FILE_NAME);
        let lock_file = open_no_symlink(&lock_path, true, false)?;
        lock_file.try_lock().map_err(|err| match err {
            std::fs::TryLockError::WouldBlock => VaultError::Locked(lock_path.clone()),
            std::fs::TryLockError::Error(source) => io_err(&lock_path)(source),
        })?;

        let cipher = key.into_cipher();
        let state_path = dir.join(STATE_FILE_NAME);
        let initial = match fs::symlink_metadata(&state_path) {
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(io_err(&state_path)(e)),
            Ok(_) => {
                let mut raw = Vec::new();
                open_no_symlink(&state_path, false, false)?
                    .read_to_end(&mut raw)
                    .map_err(io_err(&state_path))?;
                Some(decrypt_frame::<T>(&cipher, &raw)?)
            }
        };

        Ok((
            Self {
                dir: dir.to_path_buf(),
                cipher,
                _lock: lock_file,
                _marker: PhantomData,
            },
            initial,
        ))
    }

    /// Atomically seals and persists `value` to `<dir>/state.sealed` with a
    /// fresh 24-byte random nonce, `fsync(tmp)`, `rename`, and `fsync(dir)`.
    pub(crate) fn save(&mut self, value: &T) -> Result<(), VaultError>
    where
        T: Serialize,
    {
        verify_dir(&self.dir)?;

        let plaintext = Zeroizing::new(serde_json::to_vec(value).map_err(VaultError::Serialize)?);
        let nonce = random_bytes::<NONCE_LEN>()?;
        let ct = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: AAD,
                },
            )
            .map_err(|_| VaultError::EncryptFailed)?;

        let mut frame = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ct.len());
        frame.extend_from_slice(MAGIC);
        frame.extend_from_slice(&nonce);
        frame.extend_from_slice(&ct);

        let tmp_path = self.dir.join(TMP_FILE_NAME);
        let state_path = self.dir.join(STATE_FILE_NAME);
        {
            let mut tmp = open_no_symlink(&tmp_path, true, true)?;
            tmp.write_all(&frame).map_err(io_err(&tmp_path))?;
            tmp.sync_all().map_err(io_err(&tmp_path))?;
        }
        fs::rename(&tmp_path, &state_path).map_err(io_err(&state_path))?;
        File::open(&self.dir)
            .map_err(io_err(&self.dir))?
            .sync_all()
            .map_err(io_err(&self.dir))
    }
}

fn decrypt_frame<T: DeserializeOwned>(
    cipher: &XChaCha20Poly1305,
    raw: &[u8],
) -> Result<T, VaultError> {
    if raw.len() < MAGIC.len() + NONCE_LEN + TAG_LEN || &raw[..MAGIC.len()] != MAGIC {
        return Err(VaultError::BadFormat);
    }
    let nonce = XNonce::from_slice(&raw[MAGIC.len()..MAGIC.len() + NONCE_LEN]);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &raw[MAGIC.len() + NONCE_LEN..],
                    aad: AAD,
                },
            )
            .map_err(|_| VaultError::DecryptFailed)?,
    );
    serde_json::from_slice(&plaintext).map_err(|_| VaultError::CorruptPayload)
}

fn ensure_secure_dir(dir: &Path) -> Result<(), VaultError> {
    if let Err(e) = fs::symlink_metadata(dir) {
        if e.kind() != ErrorKind::NotFound {
            return Err(io_err(dir)(e));
        }
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(dir).map_err(io_err(dir))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io_err(dir))?;
        }
    }
    verify_dir(dir)
}

fn verify_dir(dir: &Path) -> Result<(), VaultError> {
    let meta = fs::symlink_metadata(dir).map_err(io_err(dir))?;
    if meta.file_type().is_symlink() {
        return Err(VaultError::SymlinkNotAllowed(dir.to_path_buf()));
    }
    if !meta.is_dir() {
        return Err(VaultError::NotADirectory(dir.to_path_buf()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o700 {
            return Err(VaultError::InsecurePermissions {
                path: dir.to_path_buf(),
                mode,
            });
        }
    }
    Ok(())
}

fn open_no_symlink(path: &Path, write: bool, truncate: bool) -> Result<File, VaultError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(VaultError::SymlinkNotAllowed(path.to_path_buf()));
        }
        Ok(m) if !m.is_file() => return Err(VaultError::NotAFile(path.to_path_buf())),
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(path)(e)),
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    if write {
        opts.write(true).create(true).truncate(truncate);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if write {
            opts.mode(0o600);
        }
        if O_NOFOLLOW != 0 {
            opts.custom_flags(O_NOFOLLOW);
        }
    }

    let file = opts.open(path).map_err(|source| {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if source.raw_os_error() == Some(ELOOP_ERRNO) {
            return VaultError::SymlinkNotAllowed(path.to_path_buf());
        }
        io_err(path)(source)
    })?;

    if !file.metadata().map_err(io_err(path))?.is_file() {
        return Err(VaultError::NotAFile(path.to_path_buf()));
    }
    #[cfg(unix)]
    if write {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(io_err(path))?;
    }
    Ok(file)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    unix,
    not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos"
    ))
))]
const O_NOFOLLOW: i32 = 0;

#[cfg(target_os = "linux")]
const ELOOP_ERRNO: i32 = 40;
#[cfg(target_os = "macos")]
const ELOOP_ERRNO: i32 = 62;

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};
    use tempfile::TempDir;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SampleState {
        counter: u64,
        label: String,
    }

    fn key(byte: u8) -> VaultKey {
        VaultKey::from_bytes([byte; 32])
    }

    #[test]
    fn open_save_reopen_roundtrip_and_fresh_nonces() {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");

        let (mut cell, initial) = SealedFile::<SampleState>::open(&vault_dir, key(0x11)).unwrap();
        assert!(initial.is_none());

        let s1 = SampleState {
            counter: 42,
            label: "hello".into(),
        };
        cell.save(&s1).unwrap();
        let bytes1 = fs::read(vault_dir.join(STATE_FILE_NAME)).unwrap();
        assert_eq!(&bytes1[..4], MAGIC);

        cell.save(&s1).unwrap();
        let bytes2 = fs::read(vault_dir.join(STATE_FILE_NAME)).unwrap();
        assert_ne!(bytes1, bytes2);
        drop(cell);

        let (_cell2, loaded) = SealedFile::<SampleState>::open(&vault_dir, key(0x11)).unwrap();
        assert_eq!(loaded, Some(s1));
    }

    #[test]
    fn wrong_key_and_tampered_ciphertext_fail_decryption() {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");

        let (mut cell, _) = SealedFile::<SampleState>::open(&vault_dir, key(0x22)).unwrap();
        cell.save(&SampleState {
            counter: 1,
            label: "secret".into(),
        })
        .unwrap();
        drop(cell);

        assert!(matches!(
            SealedFile::<SampleState>::open(&vault_dir, key(0x33)),
            Err(VaultError::DecryptFailed)
        ));

        let state_path = vault_dir.join(STATE_FILE_NAME);
        let mut bytes = fs::read(&state_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        fs::write(&state_path, &bytes).unwrap();
        assert!(matches!(
            SealedFile::<SampleState>::open(&vault_dir, key(0x22)),
            Err(VaultError::DecryptFailed)
        ));

        bytes[0] = b'X';
        fs::write(&state_path, &bytes).unwrap();
        assert!(matches!(
            SealedFile::<SampleState>::open(&vault_dir, key(0x22)),
            Err(VaultError::BadFormat)
        ));
    }

    #[test]
    fn exclusive_lock_blocks_second_opener_until_drop() {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");

        let (cell1, _) = SealedFile::<SampleState>::open(&vault_dir, key(0x44)).unwrap();
        assert!(matches!(
            SealedFile::<SampleState>::open(&vault_dir, key(0x44)),
            Err(VaultError::Locked(_))
        ));
        drop(cell1);
        assert!(SealedFile::<SampleState>::open(&vault_dir, key(0x44)).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_insecure_dir_mode_and_symlinks_and_enforces_modes() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let tmp = TempDir::new().unwrap();

        let loose_dir = tmp.path().join("loose");
        fs::create_dir(&loose_dir).unwrap();
        fs::set_permissions(&loose_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            SealedFile::<SampleState>::open(&loose_dir, key(0x55)),
            Err(VaultError::InsecurePermissions { mode: 0o755, .. })
        ));

        let real_dir = tmp.path().join("real");
        fs::create_dir(&real_dir).unwrap();
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let link_dir = tmp.path().join("link_dir");
        symlink(&real_dir, &link_dir).unwrap();
        assert!(matches!(
            SealedFile::<SampleState>::open(&link_dir, key(0x55)),
            Err(VaultError::SymlinkNotAllowed(_))
        ));

        let target = tmp.path().join("outside");
        fs::write(&target, b"dummy").unwrap();
        symlink(&target, real_dir.join(STATE_FILE_NAME)).unwrap();
        assert!(matches!(
            SealedFile::<SampleState>::open(&real_dir, key(0x55)),
            Err(VaultError::SymlinkNotAllowed(_))
        ));
        fs::remove_file(real_dir.join(STATE_FILE_NAME)).unwrap();

        let (mut cell, _) = SealedFile::<SampleState>::open(&real_dir, key(0x55)).unwrap();
        symlink(&target, real_dir.join(TMP_FILE_NAME)).unwrap();
        assert!(matches!(
            cell.save(&SampleState {
                counter: 7,
                label: "x".into()
            }),
            Err(VaultError::SymlinkNotAllowed(_))
        ));
        fs::remove_file(real_dir.join(TMP_FILE_NAME)).unwrap();
        drop(cell);

        fs::remove_file(real_dir.join(LOCK_FILE_NAME)).unwrap();
        symlink(&target, real_dir.join(LOCK_FILE_NAME)).unwrap();
        assert!(matches!(
            SealedFile::<SampleState>::open(&real_dir, key(0x55)),
            Err(VaultError::SymlinkNotAllowed(_))
        ));
        fs::remove_file(real_dir.join(LOCK_FILE_NAME)).unwrap();

        assert!(matches!(
            SealedFile::<SampleState>::open(&target, key(0x55)),
            Err(VaultError::NotADirectory(_))
        ));

        let fresh = tmp.path().join("fresh_vault");
        let (mut cell, _) = SealedFile::<SampleState>::open(&fresh, key(0x55)).unwrap();
        cell.save(&SampleState {
            counter: 9,
            label: "perms".into(),
        })
        .unwrap();
        assert_eq!(
            fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(fresh.join(LOCK_FILE_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(fresh.join(STATE_FILE_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}
