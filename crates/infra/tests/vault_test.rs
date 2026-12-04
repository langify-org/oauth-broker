use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use base64::Engine as _;
use chrono::{DateTime, TimeDelta};
use tempfile::TempDir;
use url::Url;

use oauth_broker_infra::vault::{
    build_store, seal, unseal, CredentialStore, EncryptedEnvelope, EncryptedFileStore,
    EncryptedStore, FileStore, MemoryByteStore, MemoryStore,
};
use oauth_broker_kernel::{
    AuthServerMetadata, CredentialId, EncryptionKey, RegisteredClient, SecretString, StorageSpec,
    StoreError, StoredRecord, TokenSet,
};

fn sample_record(tag: &str) -> StoredRecord {
    let now = DateTime::from_timestamp(1_735_000_000, 0).unwrap();
    StoredRecord {
        token: Some(TokenSet {
            access_token: SecretString::new(format!("access-secret-{tag}")),
            refresh_token: Some(SecretString::new(format!("refresh-secret-{tag}"))),
            token_type: "Bearer".to_owned(),
            expires_at: Some(now + TimeDelta::seconds(3600)),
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
            registration_endpoint: Some(Url::parse("https://auth.example.net/register").unwrap()),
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

    let rec_a = sample_record("a");
    let rec_b = sample_record("b");
    store.save(&b, &rec_b).await.unwrap();
    store.save(&a, &rec_a).await.unwrap();

    assert_eq!(store.load(&a).await.unwrap(), Some(rec_a));
    assert_eq!(store.load(&b).await.unwrap(), Some(rec_b));
    assert_eq!(store.list().await.unwrap(), vec![a.clone(), b.clone()]);

    let rec_a2 = sample_record("a2");
    store.save(&a, &rec_a2).await.unwrap();
    assert_eq!(store.load(&a).await.unwrap(), Some(rec_a2));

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
    store.delete(&google).await.unwrap();

    let rec1 = sample_record("one");
    store.save(&google, &rec1).await.unwrap();

    let file_path = state_dir.join("google-work.json");
    let file_mode = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(file_mode, 0o600);
    assert_eq!(store.load(&google).await.unwrap(), Some(rec1));

    // Atomic overwrite preserves 0600 mode
    let rec2 = sample_record("two");
    store.save(&google, &rec2).await.unwrap();
    assert_eq!(store.load(&google).await.unwrap(), Some(rec2));
    let file_mode_after = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(file_mode_after, 0o600);

    // Plant ignored files (.tmp, hidden, non-json, invalid uppercase id, subdirectory)
    store.save(&slack, &sample_record("slack")).await.unwrap();
    fs::write(state_dir.join(".google-work.deadbeef.tmp"), b"partial").unwrap();
    fs::write(state_dir.join("stale.tmp"), b"partial").unwrap();
    fs::write(state_dir.join("README.txt"), b"ignore").unwrap();
    fs::write(state_dir.join("BadUpper.json"), b"{}").unwrap();
    fs::create_dir(state_dir.join("subdir.json")).unwrap();

    assert_eq!(
        store.list().await.unwrap(),
        vec![google.clone(), slack.clone()]
    );

    store.delete(&google).await.unwrap();
    assert!(!file_path.exists());
    assert_eq!(store.load(&google).await.unwrap(), None);
    assert_eq!(store.list().await.unwrap(), vec![slack]);
}

#[tokio::test]
async fn file_store_rejects_encrypted_envelope_via_deny_unknown_fields() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("creds");
    let id = cid("svc");
    let key = EncryptionKey::from_bytes([0x11; 32]);

    let enc = EncryptedFileStore::new(&dir, key).unwrap();
    enc.save(&id, &sample_record("secret")).await.unwrap();

    // Opening an encrypted file with plaintext FileStore must fail loudly.
    let plain = FileStore::new(&dir).unwrap();
    assert!(matches!(
        plain.load(&id).await,
        Err(StoreError::Serialization(_))
    ));
}

#[tokio::test]
async fn file_store_rejects_unknown_fields_in_nested_dtos_and_handles_null_arrays() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("creds");
    let store = FileStore::new(&dir).unwrap();

    // Unknown field inside auth_server_metadata fails loudly via deny_unknown_fields.
    let bad_id = cid("bad-nested");
    fs::write(
        dir.join("bad-nested.json"),
        br#"{
            "auth_server_metadata": {
                "authorization_endpoint": "https://auth.example.net/authorize",
                "token_endpoint": "https://auth.example.net/token",
                "unexpected_extra": true
            }
        }"#,
    )
    .unwrap();
    assert!(matches!(
        store.load(&bad_id).await,
        Err(StoreError::Serialization(_))
    ));

    // Explicit JSON null arrays decode safely as empty vectors.
    let null_id = cid("null-arrays");
    fs::write(
        dir.join("null-arrays.json"),
        br#"{
            "token": {
                "access_token": "tok-1",
                "token_type": "Bearer",
                "scopes": null
            },
            "auth_server_metadata": {
                "authorization_endpoint": "https://auth.example.net/authorize",
                "token_endpoint": "https://auth.example.net/token",
                "scopes_supported": null,
                "code_challenge_methods_supported": null,
                "token_endpoint_auth_methods_supported": null
            }
        }"#,
    )
    .unwrap();
    let loaded = store.load(&null_id).await.unwrap().expect("record present");
    assert_eq!(loaded.token.unwrap().scopes, Vec::<String>::new());
    let meta = loaded.auth_server_metadata.unwrap();
    assert!(meta.scopes_supported.is_empty());
    assert!(meta.code_challenge_methods_supported.is_empty());
    assert!(meta.token_endpoint_auth_methods_supported.is_empty());
}

#[tokio::test]
async fn encrypted_file_store_hides_plaintext_rotates_nonces_and_enforces_aead_and_aad() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("enc");
    let key_a = EncryptionKey::from_bytes([0x11; 32]);
    let key_b = EncryptionKey::from_bytes([0x22; 32]);

    let store_a = EncryptedFileStore::new(&dir, key_a.clone()).unwrap();
    let store_wrong_key = EncryptedFileStore::new(&dir, key_b).unwrap();

    let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);

    let id_a = cid("cred-a");
    let id_b = cid("cred-b");
    let record = sample_record("topsecret");

    store_a.save(&id_a, &record).await.unwrap();
    let path_a = dir.join("cred-a.json");
    let file_mode = fs::metadata(&path_a).unwrap().permissions().mode() & 0o777;
    assert_eq!(file_mode, 0o600);

    // Zero plaintext secrets on disk
    let raw_1 = fs::read_to_string(&path_a).unwrap();
    assert!(!raw_1.contains("access-secret-topsecret"));
    assert!(!raw_1.contains("refresh-secret-topsecret"));
    assert!(!raw_1.contains("client-secret-topsecret"));

    // Roundtrip succeeds with right key & ID
    assert_eq!(store_a.load(&id_a).await.unwrap(), Some(record.clone()));

    // Saving identical record produces a fresh random nonce & distinct ciphertext
    let env_1: EncryptedEnvelope = serde_json::from_str(&raw_1).unwrap();
    store_a.save(&id_a, &record).await.unwrap();
    let env_2: EncryptedEnvelope = serde_json::from_slice(&fs::read(&path_a).unwrap()).unwrap();
    assert_ne!(env_1.nonce, env_2.nonce);
    assert_ne!(env_1.ciphertext, env_2.ciphertext);
    assert_eq!(store_a.load(&id_a).await.unwrap(), Some(record.clone()));

    // 1. Wrong key -> Decryption error
    assert!(matches!(
        store_wrong_key.load(&id_a).await,
        Err(StoreError::Decryption(_))
    ));

    // 2. Credential ID swap (copy cred-a.json -> cred-b.json) fails AAD authentication
    let path_b = dir.join("cred-b.json");
    fs::copy(&path_a, &path_b).unwrap();
    assert!(matches!(
        store_a.load(&id_b).await,
        Err(StoreError::Decryption(_))
    ));

    // 3. Ciphertext tamper (flip 1 bit) -> Decryption error
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut envelope: EncryptedEnvelope =
        serde_json::from_slice(&fs::read(&path_a).unwrap()).unwrap();
    let mut ct = b64.decode(&envelope.ciphertext).unwrap();
    ct[0] ^= 0x01;
    envelope.ciphertext = b64.encode(ct);
    fs::write(&path_a, serde_json::to_vec(&envelope).unwrap()).unwrap();
    assert!(matches!(
        store_a.load(&id_a).await,
        Err(StoreError::Decryption(_))
    ));

    // 4. Unsupported envelope version -> CorruptedData
    let mut bad_ver: EncryptedEnvelope =
        serde_json::from_slice(&fs::read(&path_b).unwrap()).unwrap();
    bad_ver.v = 99;
    fs::write(&path_b, serde_json::to_vec(&bad_ver).unwrap()).unwrap();
    assert!(matches!(
        store_a.load(&id_b).await,
        Err(StoreError::CorruptedData(_))
    ));

    // 5. Tampered nonce (bit flip) -> Decryption error
    store_a.save(&id_a, &record).await.unwrap();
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

    // 6. Wrong nonce length -> CorruptedData
    let mut short_nonce: EncryptedEnvelope =
        serde_json::from_slice(&fs::read(&path_a).unwrap()).unwrap();
    short_nonce.nonce = b64.encode([0u8; 8]);
    fs::write(&path_a, serde_json::to_vec(&short_nonce).unwrap()).unwrap();
    assert!(matches!(
        store_a.load(&id_a).await,
        Err(StoreError::CorruptedData(_))
    ));

    // 7. Malformed base64 ciphertext -> CorruptedData
    let mut bad_b64 = env_2.clone();
    bad_b64.ciphertext = "!!!not-base64!!!".to_owned();
    assert!(matches!(
        unseal(&key_a, &id_a, &bad_b64),
        Err(StoreError::CorruptedData(_))
    ));
}

#[test]
fn seal_and_unseal_enforce_credential_id_aad_binding() {
    let key = EncryptionKey::from_bytes([0xAA; 32]);
    let id_a = cid("service-a");
    let id_b = cid("service-b");
    let record = sample_record("aad");

    let env = seal(&key, &id_a, &record).unwrap();
    assert_eq!(unseal(&key, &id_a, &env).unwrap(), record);
    assert!(matches!(
        unseal(&key, &id_b, &env),
        Err(StoreError::Decryption(_))
    ));
}

#[tokio::test]
async fn concurrent_atomic_saves_never_corrupt_file_or_leave_tmp_files() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("concurrent");
    let store =
        Arc::new(EncryptedFileStore::new(&dir, EncryptionKey::from_bytes([0x33; 32])).unwrap());
    let id = cid("shared");

    let mut handles = Vec::new();
    for i in 0..16 {
        let s = Arc::clone(&store);
        let id = id.clone();
        handles.push(tokio::spawn(async move {
            s.save(&id, &sample_record(&format!("w{i}"))).await.unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let loaded = store.load(&id).await.unwrap().expect("record present");
    let token = loaded.token.expect("token present");
    assert!(token
        .access_token
        .expose_secret()
        .starts_with("access-secret-w"));

    // Verify no leftover .tmp files exist in the directory.
    let entries: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["shared.json"]);
}

#[tokio::test]
async fn encrypted_store_decorator_works_over_memory_byte_store() {
    let key = EncryptionKey::from_bytes([0x77; 32]);
    let store = EncryptedStore::new(MemoryByteStore::new(), key);
    let id = cid("mem-enc");
    let record = sample_record("mem");

    store.save(&id, &record).await.unwrap();
    assert_eq!(store.load(&id).await.unwrap(), Some(record));
    assert_eq!(store.list().await.unwrap(), vec![id.clone()]);
    store.delete(&id).await.unwrap();
    assert_eq!(store.load(&id).await.unwrap(), None);
}

#[tokio::test]
async fn build_store_supports_all_three_variants() {
    let tmp = TempDir::new().unwrap();
    let id = cid("svc");
    let record = sample_record("factory");

    let specs = [
        StorageSpec::Memory,
        StorageSpec::File {
            dir: tmp.path().join("plain"),
        },
        StorageSpec::EncryptedFile {
            dir: tmp.path().join("encrypted"),
            key: EncryptionKey::from_bytes([0x55; 32]),
        },
    ];

    for spec in specs {
        let store = build_store(&spec).unwrap();
        store.save(&id, &record).await.unwrap();
        assert_eq!(store.load(&id).await.unwrap(), Some(record.clone()));
        assert_eq!(store.list().await.unwrap(), vec![id.clone()]);
        store.delete(&id).await.unwrap();
        assert_eq!(store.load(&id).await.unwrap(), None);
    }
}
