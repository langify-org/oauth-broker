# アーキテクチャ

[English](architecture.md) | 日本語

[README](../README.ja.md) に戻る · [設定リファレンス](configuration.ja.md)

`oauth-broker` は、安全性と正当性の根拠を 3 つの階層に分けて明示します。コンパイル時に `rustc` と `Cargo.toml` が強制する性質、網羅的モデル検査と統合テストで検証する実行時不変条件、そしてブローカー外の前提（外部公理・非目標）です。
HTTP と OAuth 2.1 以外のプロトコル依存はありません。

## 1. ワークスペース構成と依存防火壁

```text
                Spec<Parsed> + $CREDENTIALS_DIRECTORY
                                 |
                         broker_core::open()
               (Spec<Parsed> -> Spec<Loaded>、Vault 開封)
                    /            |             \
                   v             v              v
              Dataplane       Operator     ShutdownHandle
                  |              |         (SIGTERM 待機)
                  v              v
     proxy_listen (:8090)   ui_listen (:8092)
     - Req<Raw->Armed>      - Host + Origin/Sec-Fetch-Site CSRF
     - CleanPath & ACL      - &SessionProof + 非 DoS AuthGate
     - 有界 1 回 401 再送   - 失効可能 epoch セッション & flow Cookie
     - rustls + PermitBody  - ゼロ JS Maud HTML + /api/status
```

```text
crates/
├── broker-core/            # Trusted Computing Base (lib, #![forbid(unsafe_code)])
│   ├── src/
│   │   ├── lib.rs          # 公開 API + 4 本の compile_fail doctest
│   │   ├── refined.rs      # Refined<T, P>、URL 型、CleanPath、BoundedExpiry、canonical_sha256
│   │   ├── spec.rs         # フェーズ添字付き Spec<Parsed> -> Spec<Loaded>、DenyUnknown、binding_hash
│   │   ├── time.rs         # 標準ライブラリのみの UTC RFC 3339 整形（chrono なし）
│   │   ├── secret.rs       # [pub(crate)] Secret<K> (!Clone)、VaultKey、ExposeWitness、KeyedVerifier、AuthGate
│   │   ├── sealed.rs       # [pub(crate)] SealedFile<T> (OBV1 XChaCha20-Poly1305、0700/0600、O_NOFOLLOW)
│   │   ├── chain.rs        # [pub(crate)] 依存 Chain テレスコープ、#[must_use] Displaced、VaultStore
│   │   ├── lifecycle.rs    # [pub(crate)] 16 セル lease/view_state、Slot::step、PendingTable、BFS + Fuzzer
│   │   ├── pipeline.rs     # [pub(crate)] Req<S>、Pre と 401 不可 Post、strip_headers、PermitBody
│   │   ├── outbound.rs     # [pub(crate)] rustls OutboundClient + sensitive ヘッダー直接注入
│   │   ├── oauth.rs        # [pub(crate)] RFC 9728/8414/7591/7636/9207/7009 プロトコル
│   │   └── runtime.rs      # [pub(crate)] open()、副作用インタプリタ、Watchdog、Dataplane/Operator/ShutdownHandle
│   └── tests/integration_test.rs
└── oauth-broker/           # 薄い CLI / HTTP シェル (bin, #![forbid(unsafe_code)])
    └── src/                # lib.rs、main.rs、config.rs、proxy.rs、ui.rs
```

`crates/oauth-broker/Cargo.toml` の直接依存は `broker-core`・`axum`・`maud`・`clap`・`toml`・`serde`・`serde_json`・`thiserror`・`tokio`・`bytes`・`http`・`http-body-util`・`tracing`・`tracing-subscriber` のみです。
`reqwest`・`chacha20poly1305`・`zeroize`・`sha2`・`subtle`・`getrandom`・`url`・`percent-encoding`・`base64`・`tower` への直接依存はありません。
ワークスペース内の `Cargo.toml` でも `oauth2`・`chrono`・`rand`・`async-trait`・`futures-util` は直接依存として採用していません（`axum`・`reqwest`・`chacha20poly1305` が引き込む推移依存は `Cargo.lock` に含まれます）。

## 2. 4 つの中核定義

1. **`lease`（16 セル）+ `observe_401` + `on_401`（32 セル）+ `view_state`（16 セル）**（`lifecycle.rs`）:
   グラント判断を 2 つの有限軸 `Freshness`（`Missing | Fresh | Stale | Expired`）× `Repair`（`Spawn | Join | Cooling | Impossible`）に分解し、バックオフと 60 秒強制リフレッシュ抑止をともに `Repair::Cooling` へ統合しています（余剰軸ゼロ、`unreachable!()` ゼロ）。
   コンパイル時の `const _: ()` ブロックが全セルを網羅検証し、`Missing`/`Expired` の送出禁止、`Join`/`Cooling`/`Impossible` での再起動禁止、旧世代 401 の即時再送（`RetryNow`）、および `view_state` と `lease` の整合（`NeedsLogin` ↔ `NeedsLogin`、`Backoff` ↔ `Backoff`）を保証します。
2. **依存型テレスコープ `Chain` + `#[must_use] Displaced`**（`chain.rs`）:
   `Chain` は `Unpinned | Pinned(Box<PinnedEndpoints>) | Registered(Arc<Issuer>) | Granted(Arc<Issuer>, Grant)` の 4 段階です。
   `Grant` は発行元の `Issuer` なしには存在できず、`install_initial_stage12()` は `Granted` を拒否するため、`begin()` で再ディスカバリ後にログインを中断しても稼働中グラントの発行元やトークンエンドポイントを破壊しません。
   トークンを除去・置換・孤児化する全遷移は `#[must_use] Displaced`（型付き `RevokeSecret::{Access, Refresh}` と `Arc<Issuer>` を持つ `Vec<RevokeItem>`）を返し、RFC 7009 失効へ確実に引き渡します。
3. **純粋ミーリー機械 `Slot::step(now_mono, now_unix, Event) -> Vec<Effect>`**（`lifecycle.rs`、`runtime.rs`）:
   本番ランタイム（`interpret_effects`）と網羅的 BFS モデル検査器が、**まったく同一の `Slot::step`** をゴーストディスクおよびトークン保存台帳に対して実行します。
4. **型状態パイプライン `Req<Raw, B> -> Req<Authed, B> -> Req<Routed<'r>, B> -> Armed<'r, B>` + 自由モノイド `CleanPath` + 401 不可 `Post`**（`pipeline.rs`、`refined.rs`）:
   `Raw::authenticate` がルーティング前に Bearer 認証を完了するため、未認証のルート列挙を許しません。
   `CleanPath` が `.`・`..`・`%2e%2e`・`/.%2E`・`/%2f`・`/%5c`・`\`・NUL・不正 UTF-8 を拒否し、左除算（`strip_prefix`）と接頭辞保存の `join` により上流ベースパス逸脱を代数的に防ぎます。
   共通関数 `strip_headers` が受信側の hop-by-hop・`Connection` 指定・`Authorization`・`Host`・`Forwarded`・`X-Forwarded-*`（応答側の `WWW-Authenticate`・`Set-Cookie`・hop-by-hop）を一括除去します。
   認証後のエラー型 `Post` は `401` バリアントを持たず（全 7 バリアントを `const _: ()` で検証）、「認証後の Dataplane は `401` を返さない」性質を Tier 1 に引き上げています。

## 3. Tier 1 — コンパイル時保証（`rustc`）

両クレートで `#![forbid(unsafe_code)]` を有効にし、`pub(in crate::...)` による可視性漏れもゼロです。

| 仕組み | 実装箇所 | `rustc` が強制する性質 |
|---|---|---|
| 2 クレート直接依存防火壁 | `crates/*/Cargo.toml` | `Cargo.toml` を変更しない限り、`oauth-broker` から `reqwest`・AEAD・暗号・`url` クレートを直接呼べない。 |
| フェーズ添字 `Spec` と秘密不透明化 | `spec.rs`、`secret.rs`、`sealed.rs`、`lib.rs` | `secret`・`sealed`・`chain`・`lifecycle`・`pipeline`・`oauth`・`outbound`・`runtime`・`Loaded` はクレート非公開。秘密読込は `open()` 内に限定される。 |
| ハンドル分離と `&SessionProof` | `runtime.rs` | `open()` は分離した `(Dataplane, Operator, ShutdownHandle)` を返す。`Operator` は秘密を返さず、`status`/`begin`/`complete`/`complete_from_url`/`revoke`/`logout` は偽造不能な `&SessionProof`（`!Clone`・非公開構築子）を必須とする。 |
| 線形秘密型と `Chain` / `Displaced` | `secret.rs`、`chain.rs` | `Secret<K>` と `VaultKey` は `!Clone` かつ drop 時ゼロ化。`Secret<Refresh>` を実行中タスクへムーブすることで二重更新を型で防ぎ、`Displaced` に `#[must_use]` を課す。 |
| 型状態パイプラインと 401 不可 `Post` | `pipeline.rs` | `Armed` は `authenticate` → `route` → `arm` の順にのみ構築可能。`Post` は HTTP `401` を表現できない（`const _: ()` 検証済み）。 |
| 16 セル `lease` / `view_state` 全数証明 | `lifecycle.rs` | `const _: ()` が `lease`（16）・`on_401`（32）・`view_state`（16）の全セルをビルド時に検査する。 |

`crates/broker-core/src/lib.rs` の 4 本の `compile_fail` doctest が毎回の `cargo test` で検証されます。
1. `broker_core::secret::Secret` はクレート非公開で外部からインポート不可。
2. `broker_core::sealed::SealedFile` はクレート非公開で外部からインポート不可。
3. `broker_core::Loaded` フェーズマーカーはクレート非公開で外部から参照不可。
4. `Operator::revoke` は `&SessionProof` なしで呼び出し不可。

## 4. Tier 2 — 機械検証・テスト済みの実行時不変条件

### 双模倣 BFS モデル検査とマルチシードファザー（`lifecycle.rs`）

- **本番 `Slot::step` に対する網羅的 BFS**: リース・`401`・ローテーション有無リフレッシュ・`invalid_grant`・一時障害・ウォッチドッグ強制回収・永続化成功/失敗・ハンドシェイク・失効の全インターリーブを探索し、**1,428** 正規状態・**18,511** 遷移で不変条件違反 **0** 件を確認（`active_no_refresh` 468 状態、ウォッチドッグ復帰 1,177 回、永続化失敗 1,438 回、置換/孤児失効 11,754 件、トークン保存則検査 18,511 回）。
- **マルチシードファザー**: **10 シード × 1,000 ステップ**（計 10,000 ステップ）で毎ステップの Singleflight・永続化先行・ディスクテレスコープ整合・トークン保存則を検証し違反 **0** 件。

### リフレッシュ活性・書込順序・`SealedFile<T>`（`runtime.rs`、`chain.rs`、`sealed.rs`）

| 段階 | 保存データ | `revoke` / `invalid_grant` 後の維持 | 破棄条件 |
|---|---|---|---|
| Stage 1 | `endpoints`（固定 URL・issuer） | 維持 | `binding_hash` 変化（`extra_auth_params` 含む）または承認済み再探索 |
| Stage 2 | `registration`（RFC 7591 `client_id`） | 維持 | `binding_hash` 変化またはエンドポイント変更 |
| Stage 3 | `grant`（`access`・任意 `refresh`・期限） | 消去（同一挙動） | `revoke()`、`invalid_grant`、`binding_hash` 変化 |

- **ウォッチドッグ活性と SIGTERM 完了待機**: 切り離し `tokio::spawn` 更新タスクは 45 秒ウォッチドッグとパニック/中断時回収用 RAII `RefreshGuard` を備え、`SIGTERM`/`SIGINT` 時は `ShutdownHandle::drain(15s)` が進行中リフレッシュの永続化完了を待機します。
- **非対称な書込順序**: グラント確定は `tokio::task::spawn_blocking` でディスクへ永続化してから公開します。リフレッシュ永続化失敗時は新アクセストークンを即時期限切れ扱い（送出禁止）としつつ、生存するリフレッシュトークンを保持して決定的指数バックオフ（5 秒〜300 秒）で再試行します。ハンドシェイク永続化失敗時は新グラントを破棄し RFC 7009 失効へ渡します。`revoke()` と `invalid_grant` は先に `epoch` を進めて Stage 3 を消去し、続けて永続化とベストエフォートの RFC 7009 失効（ディスク書込失敗時も実行）を行います。
- **単一 AEAD Vault（`SealedFile<T>`）**: `"OBV1" || nonce24 || XChaCha20-Poly1305(json, AAD = "oauth-broker/vault/v2")`、`VAULT_VERSION = 2`。バージョン不一致時はフェイルクローズし、未設定の既存レコードは警告を出してディスク上に温存します。読込・書込双方で `fstat` により `0700` ディレクトリと `0600` ファイル（`state.sealed`・`vault.lock`）を検証し、`symlink_metadata` + `O_NOFOLLOW`（未知の Unix アーキテクチャは `compile_error!`）、排他 `File::try_lock`、`tmp -> fsync -> rename -> dir fsync` を強制します。
- **オーバーフロー安全な期限計算**: `BoundedExpiry` が `expires_in` を `MAX_EXPIRY_SECS`（10 年）に上限クランプし、`checked_add`（`safe_mono_add`）で単調時計へ加算するため、`u64::MAX` でもパニックしません。

### プロキシステータス分離・リプレイ・`PermitBody`（`pipeline.rs`、`outbound.rs`、`runtime.rs`）

| ステータス | 意味 |
|---|---|
| `401` | ルーティング前の受信クライアント Bearer 認証失敗のみ（`WWW-Authenticate: Bearer`）。 |
| `400` / `403` / `404` / `405` | 不正な `CleanPath`（`400`）、クライアント ACL 拒否（`403`）、未一致ルート（`404`）、`TRACE`/`CONNECT`（`405`）。 |
| `304` | 上流の `304 Not Modified` はそのまま透過。 |
| `503` | `needs_login`、ストリーム時上流 `401` による更新中（`upstream_token_refreshing`、`Retry-After: 1`）、同時実行上限（`too_many_requests`）。 |
| `502` | 上流通信障害、未回復の上流 `401`、リフレッシュバックオフ中、上流リダイレクト（`301/302/303/307/308` -> `upstream_redirect`、`redirect::Policy::none()`）。 |

- **1 回限りのリアクティブ 401 リプレイ**: `size_hint().exact() <= 64 KiB` の本文のみバッファして最大 1 回再送。旧世代 `token_gen` は即再送し、現行世代 `401` は 60 秒クールダウン付きで強制リフレッシュします。
- **SSE 同時接続制御**: `PermitBody` がストリーミング応答の EOF・エラー・ドロップまで `OwnedSemaphorePermit` を保持します。`OutboundClient` は `rustls`・`no_proxy()`・応答ヘッダー 60 秒タイムアウト（SSE 本文は無制限）・`set_sensitive(true)` を適用します。

### 運用者 `AuthGate`・CSRF・Cookie・対話ディスカバリ（`secret.rs`、`oauth.rs`、`ui.rs`）

- **非 DoS `AuthGate`**: 運用者トークン（32 バイト以上）を定数時間で**先に照合**し、不一致時のみ 60 秒あたり 10 回制限を `POST /login` と `GET /api/status` 共通で適用するため、総当たり攻撃で正規運用者が締め出されません。
- **Vault 連携の失効可能セッション**: Vault 保存のランダム 32 バイト `session_key` で署名した `v1.<epoch>.<exp>.<sig>`（30 日有効、HTTPS 時は `__Host-broker_session` + `Secure`）。`POST /logout` は `session_epoch` を更新・永続化して全既存セッションを即時失効します。
- **UI とディスカバリ保護**: `/healthz` を除く全 UI ルートで常時 `Host` 検証、全 `POST` でフェイルクローズな `Origin` + `Sec-Fetch-Site` 検証、複数同名 Cookie シャドーイング耐性（全候補を照合）、フロー Cookie TTL 更新、サブパス `public_base_url` マウント、厳格 CSP 付きゼロ JS `maud` HTML、非破壊 `PendingTable`（認証情報ごと 8 件 / 全体 128 件）、対話時限定 RFC 9728/8414/OIDC ディスカバリ + SHA-256 確認画面、必須 PKCE `S256`、厳格な RFC 9207 `iss` 完全一致検証を備えます。

## 5. Tier 3 — 外部公理と明示的な非目標

- **OS・カーネル・systemd・TLS WebPKI**: プロセス隔離、`0700`/`0600` 権限、`flock`、`MemorySwapMax = 0`、CSPRNG エントロピーは OS に依存し、送信 TLS は `rustls` WebPKI ルートを信頼します。受信 TLS とネットワーク ACL はエッジ／メッシュ層（例: Tailscale Serve / Tailnet）へ委譲します。
- **UI/HTTP シェルの TCB 境界**: `crates/oauth-broker/src/ui.rs`（Host/Origin/Cookie ミドルウェア・HTML 画面）および `crates/oauth-broker/src/main.rs`（`Dataplane -> proxy_listen`・`Operator -> ui_listen` 配線）は UI/HTTP 側の TCB に含まれます（上流トークン自体は `broker-core` 内に隔離されたままです）。
- **通信バッファのゼロ化範囲**: `reqwest`/`hyper`/`rustls` は TLS 送受信内部で標準の非ゼロ化 HTTP バッファを確保します（ゼロ化は `broker-core` が所有する `Secret<K>`・`VaultKey`・`ZeroStr`・送信/Vault 組立バッファに適用されます）。
- **ディスクロールバック耐性なし**: AEAD は改ざんと誤鍵を検出しますが、ファイルシステム書込権限を持つ攻撃者が `state.sealed` を過去の正当なコピーへ差し替える攻撃は防げません。
- **対話ディスカバリの信頼前提**: 設定した `auth_server` / `resource` オリジンが対話ログイン時に有界（256 KiB 以下）の well-known メタデータを返す前提であり、運用者が確認画面でエンドポイントを検証・固定します。

## 6. 検証コマンドの再現

```bash
# Tier 1 compile_fail doctest + Tier 2 BFS モデル検査・ファザー・統合テストを実行
nix develop --command cargo test --workspace

# 2 クレート直接依存防火壁を確認
nix develop --command cargo tree -p oauth-broker -e normal --depth 1
```
