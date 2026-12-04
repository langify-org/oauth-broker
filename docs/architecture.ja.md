# アーキテクチャ

[English](architecture.md) | 日本語

[README](../README.ja.md) に戻る · [設定リファレンス](configuration.ja.md)

`oauth-broker` は、正当性とセキュリティ要件を Rust の型システム・アフィン所有権・`Cargo.toml` のクレート境界で直接表現しています。本ドキュメントでは、最上位の命題から型・5 クレートワークスペース DAG・ネットワーク境界・監査対象となる最小限の TCB（Trusted Computing Base）までを一貫して整理します。

## 1. システム命題 (`P = L ∧ S`)

認可済みのアップストリーム通信には常に有効かつ新鮮な `Authorization` ヘッダーをストリーミングリバースプロキシ経由で供給しつつ（`L`）、秘密値と権限操作を型・クレート・ディスク・ネットワークの各層で隔離します（`S`）。

`P = (L1 ∧ L2 ∧ L3 ∧ L4) ∧ (S1 ∧ S2 ∧ S3)`

**活性（Liveness: `L`）**

- **L1（設定仕様の妥当性）**: 起動前に全クレデンシャル・プロキシ設定・ルートが過不足のない有効な仕様へ解決される。
- **L2（トークンライフサイクル）**: OAuth 2.1 のディスカバリ、DCR、コード交換、鮮度判定により利用可能な上流トークンが得られる。
- **L3（Singleflight リフレッシュ）**: 期限切れ間近のトークンに対する同時リクエストでも、上流へのリフレッシュ呼び出しは最大 1 回に抑えられる。
- **L4（ストリーミングプロキシ転送）**: 最長一致ルーティングが RFC 9110 の hop-by-hop フィルタを適用し、上流リダイレクトを追従せずに HTTP/SSE ストリームを逐次転送する。

**安全性（Safety: `S`）**

- **S1（秘密値の非漏洩）**: `/token/*` HTTP エンドポイントは存在せず、アフィン型 `!Clone` の `AuthorizedHeader` が `TokenDispenser` から送信 `rustls` HTTPS へ直接ムーブされ、生の秘密値がログ・エラー・ステータス表示・意図しないシリアライズへ漏れない。
- **S2（権限とフローの分離）**: プロキシ受信は定数時間検証の `VerifiedGatewayToken` を必須とし、上流の `WWW-Authenticate` は `SanitizedUpstreamResponse` で除去され、運用 UI からトークンは発行できず、クロスサイト POST は `SameOriginPost` で遮断し、コールバック `state` はアフィン型で一度きり（`VerifiedHandshake`）しか使えない。
- **S3（段階的設定検証と認証付き永続化）**: 単一の `config.toml` で `credentials`・`proxy`・`routes` を統合し、`RawConfig -> SyntaxCheckedConfig -> ResolvedConfig` を通じてビルド時検証をシークレットから分離しつつ、保存済みトークンは原子的 `0600` ファイルと AAD 束縛 AEAD で保護する。

## 2. Curry-Howard 対応（命題 -> Rust の型・Cargo 境界）

| 命題 | 不変条件 | コンパイル時の強制手段 |
|---|---|---|
| `L1` | クレデンシャル・プロキシ・ルート仕様の完備 | `CredentialSpec`、`DiscoveryMode`、`StaticSpec::new`、`RouteTable` |
| `L2` | 鮮度判定とリフレッシュ根拠の紐付け | `TokenSet::refresh_decision` -> `RefreshDecision<'a>` |
| `L3` | ロック取得を前提としたリフレッシュ | 非公開 `RefreshPermit<'a>` + `SingleflightRefresher` |
| `L4` | 安全な最長一致ストリーミング転送 | `RoutePrefix`/`RouteSpec`、`build_upstream_client`、`SanitizedUpstreamResponse` |
| `S1` | アフィン秘密値と `/token/*` 非公開 | `SecretString`、`!Clone` `AuthorizedHeader`/`PkceVerifier`、`kernel` の `serde` 排除 |
| `S2` | クレート隔離・ゲートウェイ認証・CSRF・1 回限り state | `proxy` ⊥ `auth`、`VerifiedGatewayToken(())`、`SanitizedUpstreamResponse`、`SameOriginPost(())`、`!Clone` `VerifiedHandshake` |
| `S3` | 統合 3 段階設定と ID 束縛 AEAD | `RawConfig` -> `SyntaxCheckedConfig` -> `ResolvedConfig`、`&CredentialId` AAD |

### アフィン秘密値型と compile-fail 証明（`SecretString`、`AuthorizedHeader`、`PkceVerifier`）

- `SecretString`（`crates/kernel/src/secret.rs`）はドロップ時にメモリをゼロ化し、`subtle::ConstantTimeEq` で定数時間比較する。`Debug`・`Display`・`Serialize` を実装しないため、これを含む構造体への誤った `#[derive(Debug/Serialize)]` もコンパイルエラーで止まる。
- `AuthorizedHeader` は `Clone`・`Copy`・`Display`・`Serialize` を外し、`HeaderValue::set_sensitive(true)` を設定したうえで `oauth-broker-kernel` 内部（`StaticSpec::dispense_header` または `TokenSet::to_authorized_header`）からのみ生成できる。
- `AuthorizedHeader::into_header_value(self)` は `crates/proxy/src/forward.rs` で所有権をムーブ消費するため、払い出された認証情報は最大 1 回の送信リクエストにしか付与できない。
- `PkceVerifier` は `Clone`・`Copy` を実装せずドロップ時にゼロ化され、RFC 7636 の `S256` チャレンジ算出を `crates/kernel/src/secret.rs` 内（`s256_challenge`）で完結させたうえで、`into_secret(self)` による一度きりのムーブで `TokenExchangeRequest` へ渡される。
- `crates/kernel/src/secret.rs` 内の 5 本の `compile_fail` doctest により、`SecretString` の `{:?}`/`{}` 禁止、`PkceVerifier` の `.clone()` 禁止、`AuthorizedHeader` の `.clone()` および二重 `into_header_value()` 禁止を `cargo test` で機械的に検証する。
- `TokenSet`・`RegisteredClient`・`StoredRecord` も `Serialize`・`Display` を持たず（`oauth-broker-kernel` の `serde` 非依存で強制）、`CredentialStatusView` は秘密値フィールドを一切持たない。コールバック入力（`CallbackQuery`、`PasteCallbackForm`）も `Debug` を外して認可コードのログ出力を防ぐ。

### ゲートウェイ認証とレスポンス浄化証人（`VerifiedGatewayToken(())`、`SanitizedUpstreamResponse`、`RouteTable`）

- `VerifiedGatewayToken(())`（`crates/proxy/src/gateway_auth.rs`）は内部ユニットフィールドを `FromRequestParts` エクストラクタに閉じており、`proxy_handler` の先頭引数と `forward_request` の引数に要求することで未認証転送を型レベルで不可能にする。
- `GatewayAuthMode::Bearer(GatewayToken)` では、`GatewayToken::verify_authorization_header` が `get_all(AUTHORIZATION)` を検査し、欠落・重複・定数時間不一致をすべて `WWW-Authenticate` なしの `401` で拒否する。
- `RouteTable::resolve`（`crates/kernel/src/route.rs`）は事前ソート済みの最長プレフィックスをパスセグメント境界で照合し、生・パーセントエンコード済みの `.`/`..` トラバーサルやバックスラッシュを拒否しつつ、クエリ文字列を保った上流 URL を組み立てる。
- `SanitizedUpstreamResponse`（`crates/proxy/src/forward.rs`）は全フィールドと `from_upstream` コンストラクタを非公開にし、すべての転送応答から RFC 9110 §7.6.1 および `Connection` 指定の hop-by-hop ヘッダー（さらに有効時は `WWW-Authenticate`）を除去してから `Body::from_stream` でストリーミング返却する。

### Singleflight ロック証人（`RefreshPermit<'a>` + `RefreshDecision`）

- `TokenSet::refresh_decision(now, margin)` が `Serve` / `Refresh { refresh_token, expired }` / `ExpiredUnrefreshable` を返し、`Option` の unwrap なしで `&SecretString` の存在を保証する。
- `crates/proxy/src/singleflight.rs` の `SingleflightRefresher` が `OAuthClient` と `CredentialLocks` を非公開で所有するため、非公開の `RefreshPermit<'a>` なしに上流リフレッシュは呼べない。
- `RefreshPermit<'a>` は `OwnedMutexGuard<()>` と対象 `&'a CredentialId` を組で保持し、ロック後に `CredentialStore` を再読込（Double-Checked Locking）してから更新する。
- 通常リフレッシュでは `scopes` を空にして元の認可スコープを維持し（RFC 6749 §6）、`invalid_grant` 応答時は DCR 登録を残したまま無効トークンだけを消去する。

### アフィンハンドシェイクと CSRF 証人（`PendingAuth` -> `VerifiedHandshake`、`SameOriginPost(())`）

- `PendingAuth`・`VerifiedHandshake`・`ResolvedClient` は `Clone`/`Copy` を実装せず、`PendingAuth` と `VerifiedHandshake` の全フィールドを `crates/auth/src/pending.rs` に隠蔽している。
- `PendingTable::consume` は 256-bit の `state` を排他的に取り除き、厳密な有効期限（`now < expires_at`）を検証する。手動ペーストで別クレデンシャルを指定した場合も元のエントリは残す。
- `VerifiedHandshake::into_exchange(self, code)` が値をムーブ消費（`PkceVerifier` も `into_secret` でムーブ）するため `state` の再利用はコンパイルエラーになり、RFC 7591 で新規登録した DCR クライアントはコード交換成功までメモリ内に留まる。
- `SameOriginPost(())`（`crates/auth/src/csrf.rs`）の内部ユニットフィールドは `FromRequestParts` 以外から生成できない。状態変更を伴う全 UI `POST` ハンドラ（`/auth/start/{cred}`、`/auth/paste/{cred}`、`/auth/revoke/{cred}`）がこれを要求し、`get_all` で全 `Sec-Fetch-Site` ヘッダーを検査して `same-origin`・`none` 以外を HTTP `403` で拒否する。

### 統合 3 段階設定パイプライン（`RawConfig -> SyntaxCheckedConfig -> ResolvedConfig`）

- `RawConfig`（`crates/cli/src/config/raw.rs`）は `[server]`・`[proxy]`・`[ui]`・`[storage]`・`[credentials.*]`・`[routes.*]` をまとめた単一 `config.toml` を `deny_unknown_fields` 付きでパースし、シークレットは `*_env` / `*_file` 参照のみ受け付ける。
- `SyntaxCheckedConfig`（`crates/cli/src/config/checked.rs`）は `RawConfig::check_syntax()` からのみ生成でき、環境変数やシークレットファイルに触れず、フェイルクローズな `[proxy]` 認証の排他制約・リッスンアドレス重複・URL・`DiscoveryMode`・予約済み `extra_auth_params`・ルートプレフィックス（`/_healthz`・`/healthz` を禁止）・ルートのクレデンシャル参照整合性・禁止ヘッダーを検証する（`check --syntax-only`）。
- `ResolvedConfig`（`crates/cli/src/config/resolved.rs`）は `SyntaxCheckedConfig::resolve()` からのみ生成でき、シークレット解決と `GatewayToken` / `StaticSpec` ヘッダー検証を終えたうえで `into_parts()` により純粋な `oauth-broker-kernel` 型へ分解する。
- `oauth_broker_proxy::serve` と `oauth_broker_auth::serve` は `kernel` 型と構築済みコントローラしか受け取らないため未解決設定での起動は不可能であり、`oauth-broker status` は `AuthController` のみを構築し `TokenDispenser` は生成しない。

## 3. 5 クレート Cargo ワークスペース DAG とディレクトリ構成

```text
                        oauth-broker-kernel
                     (pure domain, zero serde)
                    /            |             \
    oauth-broker-infra   oauth-broker-proxy   oauth-broker-auth
    (vault + protocol)   (dispenser + proxy)  (handshake + UI)
                    \            |             /
                            oauth-broker
                    (crates/cli: config + main)
```

セキュリティ境界に沿って 5 クレートへ分割したことで、隔離の根拠は人手の `grep` 監査から **`Cargo.toml` と `rustc` によるコンパイル時不可能性**へ引き上げられました。兄弟クレート同士の参照や禁止 I/O クレートの混入は、`Cargo.toml` を明示的に変更しない限りコンパイルが通りません。

### クレート依存ルール（`cargo tree -e normal --depth 1`）

- **`oauth-broker-kernel`**: DAG の最上位。`serde`・`toml`・`reqwest`・`oauth2`・`axum`・`maud`・`chacha20poly1305`・`clap` を一切持たず、ドメイン型への `Serialize` 付与を構造的に防ぎ、すべての通信・保存形式を境界クレートの非公開 DTO へ閉じ込める。
- **`oauth-broker-infra`**: ワークスペース依存は `oauth-broker-kernel` のみ（`axum`・`maud`・`toml`・`clap`・`oauth-broker-proxy`・`oauth-broker-auth` は 0）。
- **`oauth-broker-proxy`**: ワークスペース依存は `oauth-broker-kernel` のみ（`oauth-broker-auth`・`oauth-broker-infra`・`maud`・`oauth2`・`chacha20poly1305`・`serde` は 0）。公開 API は `TokenDispenser`・`build_upstream_client`・`build_router`・`build_router_with_client`・`serve` に限定。
- **`oauth-broker-auth`**: ワークスペース依存は `oauth-broker-kernel` のみ（`oauth-broker-proxy`・`oauth-broker-infra`・`reqwest`・`oauth2`・`chacha20poly1305` は 0）。公開 API は `AuthController`・`router`・`serve` に限定され、UI リスナーからのトークン発行やプロキシ転送を構造的に不可能にする。
- **`oauth-broker`（`crates/cli`）**: 4 ライブラリクレートを束ねる唯一の構成ルートで、`axum`・`reqwest`・`maud`・`oauth2`・`chacha20poly1305` への直接依存を持たない。`proxy` と `auth` は `kernel` のトレイトとプリミティブ（`CredentialStore`・`OAuthClient`・`CredentialLocks`・`LastErrors`）だけで協調する。

### ディレクトリ構成

```text
crates/
├── kernel/                    # oauth-broker-kernel（純粋ドメイン、serde なし）
│   ├── src/
│   │   ├── lib.rs
│   │   ├── clock.rs           # Clock トレイト、SystemClock、FakeClock、オーバーフロー安全な Duration 演算
│   │   ├── error.rs           # 層ごとのエラー型
│   │   ├── id.rs              # 検証済み CredentialId（パス・URL 安全）
│   │   ├── oauth.rs           # OAuthClient トレイト、discover_metadata()、認可 URL ビルダー
│   │   ├── route.rs           # RoutePrefix、RouteSpec、RouteTable、GatewayAuthMode、ProxySettings
│   │   ├── secret.rs          # SecretString、EncryptionKey、PkceVerifier、AuthorizedHeader、GatewayToken（compile_fail 5 本）
│   │   ├── spec.rs            # CredentialSpec、StaticSpec、OAuthSpec、DiscoveryMode、ServerSettings、UiSettings、StorageSpec
│   │   ├── store.rs           # CredentialStore トレイト
│   │   └── token.rs           # TokenSet、RefreshDecision、StoredRecord、CredentialStatusView、CredentialLocks、LastErrors
│   └── tests/kernel_test.rs
├── infra/                     # oauth-broker-infra（暗号化ストレージ + 送信 OAuth 2.1）
│   ├── src/
│   │   ├── lib.rs
│   │   ├── vault/
│   │   │   ├── mod.rs         # build_store() と再エクスポート（codec は非公開）
│   │   │   ├── codec.rs       # 非公開ゼロ化永続化 DTO
│   │   │   ├── file.rs        # ByteStore トレイト、AtomicFileBackend（0700/0600）、FileStore
│   │   │   ├── aead.rs        # ChaCha20-Poly1305 seal/unseal、EncryptedStore、EncryptedFileStore
│   │   │   └── memory.rs      # MemoryStore、MemoryByteStore
│   │   └── protocol/
│   │       ├── mod.rs         # プロトコルファサード
│   │       ├── client.rs      # ReqwestOAuthClient（rustls、redirect::Policy::none()）
│   │       ├── discovery.rs   # RFC 9728 + RFC 8414 / OIDC ディスカバリ
│   │       └── dcr.rs         # RFC 7591 Dynamic Client Registration
│   └── tests/{vault_test.rs,protocol_test.rs}
├── proxy/                     # oauth-broker-proxy（ディスペンサ + ストリーミングプロキシ）
│   ├── src/
│   │   ├── lib.rs             # TokenDispenser、build_upstream_client、build_router*、serve のみ公開
│   │   ├── dispenser.rs       # TokenDispenser（new、dispense）
│   │   ├── singleflight.rs    # 非公開 RefreshPermit<'a> と SingleflightRefresher
│   │   ├── gateway_auth.rs    # VerifiedGatewayToken(()) 定数時間 Bearer エクストラクタ
│   │   ├── forward.rs         # ストリーミング HTTP/SSE 転送、rustls クライアント、SanitizedUpstreamResponse
│   │   └── router.rs          # プロキシルーター（/_healthz、/healthz、fallback）と serve()
│   └── tests/proxy_test.rs
├── auth/                      # oauth-broker-auth（ハンドシェイク + ゼロ JS UI）
│   ├── src/
│   │   ├── lib.rs             # AuthController、router、serve のみ公開
│   │   ├── handshake.rs       # AuthController（start、complete、complete_from_url、revoke、status）
│   │   ├── pending.rs         # アフィン型 PendingAuth、VerifiedHandshake、PendingTable
│   │   ├── resolve.rs         # ディスカバリと DCR クライアント解決（ResolvedClient）
│   │   ├── csrf.rs            # SameOriginPost(()) Fetch Metadata エクストラクタ
│   │   ├── views.rs           # ゼロ JS の maud HTML ビューとセキュリティヘッダー
│   │   └── router.rs          # 運用 UI ルーター（/、/auth/*、/_healthz、/healthz）と serve()
│   └── tests/auth_test.rs
└── cli/                       # oauth-broker（設定パイプライン + 構成ルート）
    ├── src/
    │   ├── lib.rs
    │   ├── main.rs            # CLI（serve / check / status）と唯一の構成ルート
    │   └── config/
    │       ├── mod.rs
    │       ├── raw.rs         # Stage 1: RawConfig（TOML、deny_unknown_fields）
    │       ├── checked.rs     # Stage 2: SyntaxCheckedConfig（ビルド時検証）
    │       ├── resolved.rs    # Stage 3: ResolvedConfig（シークレット解決 -> kernel）
    │       └── secret_ref.rs  # *_env / *_file ローダと 32-byte 鍵パーサ
    └── tests/config_test.rs
```

## 4. ネットワーク境界

- **デュアルリスナー**: `proxy_listen`（既定 `127.0.0.1:8090`、プロキシルートとヘルスチェック）と `ui_listen`（既定 `127.0.0.1:8092`、`/`・`/auth/*`・ヘルスチェック）を別ソケットで待ち受け、同一アドレス指定は `SyntaxCheckedConfig` が拒否する。
- **`/token/*` エンドポイントなし**: どちらのリスナーにも生トークンを返すエンドポイントは存在せず、上流認証情報はプロセス内で `TokenDispenser` から送信 HTTPS リクエストへ直接ムーブされる（`proxy_listen` の `/token/*`・`/auth/*` と `ui_listen` の `/token/*` はすべて `404`）。
- **無認証ヘルスチェック**: 両リスナーで `GET /_healthz` と `GET /healthz` を無認証公開し、`SyntaxCheckedConfig` がこれらをプロキシルートに割り当てる設定を禁止する。
- **フェイルクローズな定数時間 Bearer 認証**: `proxy_listen` は `[proxy]` で `auth_token_env` XOR `auth_token_file` XOR 明示的 `allow_unauthenticated = true` を強制し、単一の `Authorization: Bearer <token>` ヘッダーを定数時間で照合して失敗時は `401`（`Cache-Control: no-store`、`WWW-Authenticate` なし）を返す。
- **ストリーミング転送・リダイレクト禁止・`-WWW-Authenticate`**: 送信転送は HTTP/SSE ボディを全量バッファリングせず逐次中継し（`request_timeout` の既定値は `None`）、hop-by-hop・`Host`・受信 `Authorization` を除去したうえでリダイレクトを無効化（`redirect::Policy::none()`）する。ルートの `extra_headers` を優先適用して最後に `AuthorizedHeader` を `rustls` 通信へ付与し、既定（`strip_www_authenticate = true`）で上流の `WWW-Authenticate` を除去してクライアント独自の OAuth 開始を防ぐ。
- **ゼロ JS の CSP**: `maud` 製の HTML UI は JavaScript を一切含まず、`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`Cache-Control: no-store` を送出する。
- **受信 TLS はエッジへ委譲**: ローカルリスナーは平文 HTTP で待ち受け、受信 TLS 終端とネットワーク ACL は Tailscale（`tailscale serve`）や既存のエッジプロキシへ任せる一方、上流 OAuth およびプロキシ先への送信通信はすべて `rustls` HTTPS を直接使用する。

## 5. Trusted Computing Base（TCB）

人手で監査すべきコードはワークスペース全体で **8 ファイル**（秘密値の露出境界 **3 ファイル** + 永続化・暗号・HTTP 境界プリミティブ **5 ファイル**）に限定されます。それ以外の箇所は `rustc`・アフィン所有権・`Cargo.toml` のクレート隔離によって強制されます。

### 秘密値の露出境界（`expose_secret()` — 厳密に 3 ファイル）

`grep -rn '\.expose_secret(' crates/*/src/` で機械的に検証できます（`crates/proxy/`・`crates/auth/`・`crates/cli/` および他の `kernel`/`infra` ソースファイルには 0 件）。

1. `crates/kernel/src/secret.rs` — `SecretString` / `EncryptionKey` の実装本体、`PkceVerifier::s256_challenge`、`AuthorizedHeader::from_scheme_and_token`（`Zeroizing<String>` 経由で整形し `HeaderValue::set_sensitive(true)` を設定）、および `GatewayToken::verify_authorization_header`（`subtle::ConstantTimeEq` による定数時間検証）。
2. `crates/infra/src/vault/codec.rs` — 非公開の永続化 DTO（`TokenSetDto`、`RegisteredClientDto`）。`Drop` で秘密フィールドを明示的にゼロ化する。
3. `crates/infra/src/protocol/client.rs` — `client_secret`・`code`・`pkce_verifier`・`refresh_token` を `oauth2` の送信リクエストへ詰める箇所。通信は `rustls` 専用で HTTP リダイレクトは無効化（`redirect::Policy::none()`）。

### 境界・永続化・暗号プリミティブ（5 ファイル）

1. `crates/infra/src/vault/aead.rs` — ChaCha20-Poly1305 の `seal` / `unseal`（`EncryptionKey::as_bytes()`）。保存ごとに 96-bit の `OsRng` ナンスを生成し、`&CredentialId` の AAD 束縛と `Zeroizing` 平文バッファで改ざん・差し替えを防ぐ。
2. `crates/infra/src/vault/file.rs` — `AtomicFileBackend`。`0700` ディレクトリ配下にランダム名の一時ファイルを `create_new(true)`（`O_EXCL`）・モード `0600` で作成し、`sync_all()`・原子的 `rename()`・ディレクトリ fsync で永続化する。
3. `crates/proxy/src/gateway_auth.rs` — `GatewayAuthMode` を検証し、失敗時に秘密値を含まない `401`（`Cache-Control: no-store`、`WWW-Authenticate` なし）を返す `VerifiedGatewayToken` の `FromRequestParts` 実装。
4. `crates/proxy/src/forward.rs` — `build_upstream_client`（`rustls` + `redirect::Policy::none()`）、RFC 9110 hop-by-hop フィルタ、アフィン `AuthorizedHeader::into_header_value` のムーブ消費、および `SanitizedUpstreamResponse`（`-WWW-Authenticate` + `Body::from_stream` によるストリーミング返却）。
5. `crates/auth/src/csrf.rs` — `get_all` で全 `Sec-Fetch-Site` ヘッダーを検証する `SameOriginPost` の `FromRequestParts` 実装。
