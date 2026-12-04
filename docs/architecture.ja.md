# アーキテクチャ

[English](architecture.md) | 日本語

[README](../README.ja.md) に戻る · [設定リファレンス](configuration.ja.md)

`oauth-broker` は、正当性とセキュリティ要件を Rust の型システム・アフィン所有権・モジュール可視性で直接表現しています。本ドキュメントでは、最上位の命題から型・モジュール DAG・ネットワーク境界・監査対象となる最小限の TCB（Trusted Computing Base）までを一貫して整理します。

## 1. システム命題 (`P = L ∧ S`)

認可済みのアップストリーム通信には常に有効かつ新鮮な `Authorization` ヘッダーを供給しつつ（`L`）、秘密値と権限操作を型・モジュール・ディスク・ネットワークの各層で隔離します（`S`）。

`P = (L1 ∧ L2 ∧ L3) ∧ (S1 ∧ S2 ∧ S3)`

**活性（Liveness: `L`）**

- **L1（設定仕様の妥当性）**: 起動前に全クレデンシャルが過不足のない有効な仕様へ解決される。
- **L2（トークンライフサイクル）**: OAuth 2.1 のディスカバリ、DCR、コード交換、鮮度判定により利用可能なトークンが得られる。
- **L3（Singleflight リフレッシュ）**: 期限切れ間近のトークンに対する同時リクエストでも、上流へのリフレッシュ呼び出しは最大 1 回に抑えられる。

**安全性（Safety: `S`）**

- **S1（秘密値の非漏洩）**: トークン・クライアントシークレット・暗号鍵がログ、エラー、ステータス表示、意図しないシリアライズへ漏れない。
- **S2（権限とフローの分離）**: 運用 UI からトークンを発行できず、クロスサイト POST は遮断され、コールバックの `state` は一度きりしか使えない。
- **S3（段階的設定検証と認証付き永続化）**: ビルド時チェックは実行時シークレットに触れず、保存済みトークンは改ざんやファイル差し替えを検出できる。

## 2. Curry-Howard 対応（命題 -> Rust の型）

| 命題 | 不変条件 | コンパイル時の強制手段 |
|---|---|---|
| `L1` | クレデンシャル・エンドポイント仕様の完備 | `CredentialSpec`、`DiscoveryMode`、`StaticSpec::new` |
| `L2` | 鮮度判定とリフレッシュ根拠の紐付け | `TokenSet::refresh_decision` -> `RefreshDecision<'a>` |
| `L3` | ロック取得を前提としたリフレッシュ | 非公開 `RefreshPermit<'a>` + `SingleflightRefresher` |
| `S1` | 秘密値の偶発的な露出防止 | `SecretString`、`AuthorizedHeader`、非 `Serialize` レコード |
| `S2` | UI/トークン分離・CSRF 対策・1 回限り state | `TokenDispenser` / `AuthController`、`SameOriginPost(())`、`!Clone` ハンドシェイク |
| `S3` | ビルド/実行時の分離と ID 束縛 AEAD | `RawConfig` -> `SyntaxCheckedConfig` -> `ResolvedConfig`、`&CredentialId` AAD |

### 権限の分離（`TokenDispenser` と `AuthController`）

- `dispenser::TokenDispenser` の公開 API は `new` と `dispense(&CredentialId) -> Result<AuthorizedHeader, DispenseError>` のみ。
- `handshake::AuthController` は `start`・`complete`・`complete_from_url`・`revoke`・`status`・`status_all` を提供し、`AuthorizedHeader` や `SecretString` を一切返さない。
- 両モジュールは互いを import せず、`kernel` のプリミティブ（`CredentialLocks`・`LastErrors`）と `vault::CredentialStore` だけで協調する。

### アフィン型によるハンドシェイク（`PendingAuth` -> `VerifiedHandshake`）

- `PendingAuth`・`VerifiedHandshake`・`ResolvedClient` は `Clone`/`Copy` を実装せず、`PendingAuth` と `VerifiedHandshake` の全フィールドを `src/handshake/pending.rs` に隠蔽している。
- `PendingTable::consume` は 256-bit の `state` を排他的に取り除き、厳密な有効期限（`now < expires_at`）を検証する。別クレデンシャルへの誤貼り付け時にも元のエントリは残す。
- `VerifiedHandshake::into_exchange(self, code)` が値をムーブ消費して `TokenExchangeRequest` を組み立てるため、`state` の再利用は型エラーになる。
- RFC 7591 で動的登録した DCR クライアントはコード交換成功まで `PendingAuth` 内のメモリに留まり、途中離脱で不要な永続レコードを作らない。

### Singleflight ロック証人（`RefreshPermit<'a>` + `RefreshDecision`）

- `TokenSet::refresh_decision(now, margin)` が `Serve` / `Refresh { refresh_token, expired }` / `ExpiredUnrefreshable` を返し、`Option` の unwrap なしで `&SecretString` の存在を保証する。
- `src/dispenser/singleflight.rs` の `SingleflightRefresher` が `OAuthClient` を非公開で所有するため、`RefreshPermit<'a>` なしに `refresh_token` は呼べない。
- `RefreshPermit<'a>` は `CredentialLocks` の `OwnedMutexGuard<()>` と対象 `&'a CredentialId` を組で保持し、ロック後に `CredentialStore` を再読込（Double-Checked Locking）してから更新する。
- 通常リフレッシュでは `scopes` を空にして元の認可スコープを維持し（RFC 6749 §6）、`invalid_grant` 応答時は DCR 登録を残したまま無効トークンだけを消去する。

### CSRF 検証エクストラクタ（`SameOriginPost(())`）

- `SameOriginPost(())` の内部ユニットフィールドは `src/boundary/auth/csrf.rs` に閉じられており、`FromRequestParts` 以外からは生成できない。
- 状態変更を伴う全 `POST` ハンドラ（`/auth/start/{cred}`、`/auth/paste/{cred}`、`/auth/revoke/{cred}`）が引数に `SameOriginPost` を要求する。
- `get_all` で全ての `Sec-Fetch-Site` ヘッダーを検査し、`same-origin`・`none` 以外の値が 1 つでもあれば HTTP `403` で拒否する。

### 3 段階の設定パイプライン（`RawConfig -> SyntaxCheckedConfig -> ResolvedConfig`）

- `RawConfig`（`src/config/raw.rs`）は `deny_unknown_fields` 付きで TOML をパースし、シークレットは `*_env` / `*_file` 参照のみ受け付ける（直書き不可）。
- `SyntaxCheckedConfig`（`src/config/checked.rs`）は `RawConfig::check_syntax()` からのみ生成でき、環境変数やシークレットファイルに触れず URL・リッスンアドレス重複・`DiscoveryMode`・予約済み `extra_auth_params`・参照の過不足を検証する（`check --syntax-only`）。
- `ResolvedConfig`（`src/config/resolved.rs`）は `SyntaxCheckedConfig::resolve()` からのみ生成でき、シークレット解決と `StaticSpec` ヘッダー検証を終えたうえで `into_parts()` により純粋な `kernel` 型へ分解する。
- `boundary::serve` は `kernel` の設定型と構築済みの `TokenDispenser` / `AuthController` しか受け取らないため、未解決の設定ではデーモンを起動できない。

### 秘密値型（`SecretString`、`AuthorizedHeader`、非 `Serialize` レコード）

- `SecretString`（`src/kernel/secret.rs`）はドロップ時にメモリをゼロ化し、定数時間で比較する。`Debug`・`Display`・`Serialize` を実装しないため、これを含む構造体への誤った `#[derive(Debug/Serialize)]` もコンパイルエラーで止まる。
- `AuthorizedHeader` は `sensitive` 印付きの `HeaderValue` を包み、`crate::kernel` 内部（`StaticSpec` または `TokenSet::to_authorized_header`）からしか作れない。結果として `boundary::token` は生の秘密文字列を一切扱わない。
- `TokenSet`・`RegisteredClient`・`StoredRecord` も `Serialize`・`Display` を持たず、永続化は `src/vault/codec.rs` の非公開ゼロ化 DTO に限定される。
- `CredentialStatusView` は秘密値フィールドを一切持たず、コールバック入力（`CallbackQuery`、`PasteCallbackForm`）も `Debug` を外して認可コードのログ出力を防ぐ。

## 3. モジュール DAG とディレクトリ構成

```text
                       kernel
                   /            \
            vault & protocol    config
               /        \          |
         dispenser   handshake     |   (相互独立)
             |           |         |
      boundary/token boundary/auth |   (S2 隔離)
              \         /          |
            boundary/mod.rs        |
                    \             /
                        main.rs        (唯一の配線点)
```

### 依存ルール

`grep -rn "crate::" src/` で機械的に検証できます。

- `kernel` は他の `crate::` モジュールを一切 import しない。
- `vault`・`protocol`・`config` は `kernel`（および自配下のサブモジュール）のみ import する。
- `dispenser` は `kernel`・`vault`・`protocol` のみ import する。
- `handshake` は `kernel`・`vault`・`protocol` のみ import する。
- `boundary/token.rs` は `kernel` と `dispenser` のみ import する。
- `boundary/auth/*` は `kernel` と `handshake` のみ import する（`csrf.rs` と `views.rs` は `kernel` のみ）。
- `dispenser` と `handshake` を組み合わせるのは `boundary/mod.rs` と `main.rs` だけ。`config` と `vault::build_store` を呼ぶのも `main.rs` に限られる。

### ディレクトリ構成

```text
src/
├── lib.rs
├── main.rs                    # CLI (serve / check / status) と構成ルート
├── kernel/
│   ├── mod.rs
│   ├── clock.rs               # Clock トレイト、SystemClock、FakeClock
│   ├── error.rs               # 層ごとのエラー型
│   ├── id.rs                  # 検証済み CredentialId（パス・URL 安全）
│   ├── secret.rs              # SecretString、EncryptionKey、AuthorizedHeader
│   ├── spec.rs                # CredentialSpec、StaticSpec、OAuthSpec、DiscoveryMode
│   └── token.rs               # TokenSet、RefreshDecision、StoredRecord、CredentialStatusView、CredentialLocks、LastErrors
├── config/
│   ├── mod.rs
│   ├── raw.rs                 # Stage 1: RawConfig（TOML、deny_unknown_fields）
│   ├── checked.rs             # Stage 2: SyntaxCheckedConfig（ビルド時検証）
│   ├── resolved.rs            # Stage 3: ResolvedConfig（シークレット解決 -> kernel）
│   └── secret_ref.rs          # *_env / *_file ローダと 32-byte 鍵パーサ
├── vault/
│   ├── mod.rs                 # CredentialStore トレイトと build_store()
│   ├── codec.rs               # 非公開ゼロ化永続化 DTO
│   ├── file.rs                # ByteStore トレイト、AtomicFileBackend、FileStore
│   ├── aead.rs                # ChaCha20-Poly1305 seal/unseal、EncryptedStore、EncryptedFileStore
│   └── memory.rs              # MemoryStore、MemoryByteStore
├── protocol/
│   ├── mod.rs                 # OAuthClient トレイト、リクエスト DTO、discover_metadata()
│   ├── client.rs              # ReqwestOAuthClient（rustls、リダイレクト無効）
│   ├── discovery.rs           # RFC 9728 + RFC 8414 / OIDC ディスカバリ
│   ├── dcr.rs                 # RFC 7591 Dynamic Client Registration
│   ├── pkce.rs                # CSPRNG state と PKCE S256 verifier/challenge
│   └── auth_url.rs            # 認可 URL ビルダー（RFC 8707 resource、予約パラメータ保護）
├── dispenser/
│   ├── mod.rs                 # TokenDispenser（new、dispense）
│   └── singleflight.rs        # 非公開 RefreshPermit<'a> と SingleflightRefresher
├── handshake/
│   ├── mod.rs                 # AuthController（start、complete、complete_from_url、revoke、status）
│   ├── pending.rs             # アフィン型 PendingAuth、VerifiedHandshake、PendingTable
│   └── resolve.rs             # 事前ディスカバリと DCR クライアント解決
└── boundary/
    ├── mod.rs                 # SIGINT/SIGTERM 終了対応のデュアルリスナー serve()
    ├── token.rs               # 内部向け GET /token/{cred}・ヘルスチェックルーター
    └── auth/
        ├── mod.rs             # 運用 UI ルーター（/、/auth/*、ヘルスチェック）
        ├── csrf.rs            # SameOriginPost(()) Fetch Metadata エクストラクタ
        └── views.rs           # ゼロ JS の maud HTML ビューとセキュリティヘッダー

tests/
├── kernel_test.rs
├── config_test.rs
├── vault_test.rs
├── protocol_test.rs
├── dispenser_test.rs
├── handshake_test.rs
└── boundary_test.rs
```

## 4. ネットワークとプロキシ境界

- **デュアルリスナー**: `token_listen`（既定 `127.0.0.1:8091`、`GET /token/{cred}` とヘルスチェックのみ）と `ui_listen`（既定 `127.0.0.1:8092`、`/`・`/auth/*`・ヘルスチェック）を別ソケットで待ち受ける。同一アドレス指定は `SyntaxCheckedConfig` が拒否する。
- **Caddy `forward_auth`**: 各プロキシルートは `forward_auth http://<token_listen>`（`uri /token/<cred>`）を呼び、呼び出し元の受信ヘッダーを落としたうえで（`header_up -Authorization`）、払い出された `Authorization` ヘッダーを上流へ付与する（`copy_headers Authorization`）。トークン応答には常に `Cache-Control: no-store` を付ける。
- **`/token/*` の遮断**: `ui_listen` に `/token/*` ルートが存在しないことに加え、Caddy 側の全バーチャルホストでも `/token` と `/token/*` を明示的に `404` で拒否する。
- **`WWW-Authenticate` の除去**: `boundary::token` は `WWW-Authenticate` を一切出力せず（エラー本文も `&'static str` のみ）、Caddy も上流の `WWW-Authenticate` を除去（`header_down -WWW-Authenticate`）してクライアント独自の OAuth 開始を防ぐ。
- **フェイルクローズな受信 Bearer 認証**: Caddy がリクエストごとに `{env.<VAR>} != "" && {http.request.header.Authorization} == "Bearer " + {env.<VAR>}` を評価し、未設定・空文字・不一致はすべて `401` で弾く。Caddy の `environmentFile` は `oauth-broker` 本体とは分離している。
- **ゼロ JS の CSP**: `maud` 製の HTML UI は JavaScript を一切含まず、`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`Cache-Control: no-store` を送出する。

## 5. Trusted Computing Base（TCB）

人手で監査すべきコードは `src/` 内の **7 ファイル**に限定されます。それ以外の箇所は Rust の型チェッカ・アフィン所有権・モジュール可視性によって強制されます。

### 秘密値の露出境界（`expose_secret()` — 厳密に 4 ファイル）

`grep -rn "expose_secret" src/` で検証できます（`config/`・`dispenser/`・`handshake/`・`boundary/`・`main.rs` には 0 件）。

- `src/kernel/secret.rs` — `SecretString` / `EncryptionKey` の実装本体と `AuthorizedHeader::from_scheme_and_token`（`Zeroizing<String>` 経由で整形し、`HeaderValue::set_sensitive(true)` を設定）。
- `src/vault/codec.rs` — 非公開の永続化 DTO（`TokenSetDto`、`RegisteredClientDto`）。`Drop` で秘密フィールドを明示的にゼロ化する。
- `src/protocol/auth_url.rs` — 公開値 `code_challenge` を計算するため、`pkce_verifier` を `SHA-256`（`pkce_s256_challenge`）へ渡す箇所。
- `src/protocol/client.rs` — `client_secret`・`code`・`pkce_verifier`・`refresh_token` を `oauth2` の送信リクエストへ詰める箇所。通信は rustls 専用で HTTP リダイレクトは無効化（`Policy::none()`）。

### 永続化・暗号・リクエスト境界のプリミティブ（3 ファイル）

- `src/vault/aead.rs` — ChaCha20-Poly1305 の `seal` / `unseal`（`EncryptionKey::as_bytes()`）。保存ごとに 96-bit の `OsRng` ナンスを生成し、`&CredentialId` の AAD 束縛と `Zeroizing` 平文バッファで改ざん・差し替えを防ぐ。
- `src/vault/file.rs` — `AtomicFileBackend`。`0700` ディレクトリ配下にランダム名の一時ファイルを `create_new(true)`（`O_EXCL`）・モード `0600` で作成し、`sync_all()` 後に原子的 `rename()` で置き換える。
- `src/boundary/auth/csrf.rs` — 全 `Sec-Fetch-Site` ヘッダーを検証する `SameOriginPost` の `FromRequestParts` 実装。
