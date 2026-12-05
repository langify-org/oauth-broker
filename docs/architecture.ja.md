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
     - CleanPath & ACL      - &SessionProof + 先照合 AuthGate
     - 有界 1 回 401 再送   - 失効可能 epoch セッション & flow Cookie
     - rustls + PermitBody  - ゼロ JS Maud HTML + /api/status
```

```text
crates/
├── broker-core/            # Trusted Computing Base (lib, #![forbid(unsafe_code)])
│   ├── src/
│   │   ├── lib.rs          # 公開 API + 4 本の compile_fail doctest
│   │   ├── refined.rs      # Refined<T, P>、URL 型、CleanPath、clamp_expiry_secs/safe_mono_add、canonical_sha256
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
   `Grant` は発行元の `Issuer` なしには存在できず、`install_initial_stage12()` は `Unpinned | Pinned(_)` にのみ Stage 1/2 を設定します。すでに `Registered` または `Granted` のチェーンが存在する場合、Stage 1/2 の差し替えはハンドシェイク確定時に原子的に行われるため、`begin()` で再ディスカバリ後にログインを中断しても稼働中グラントの発行元やトークンエンドポイントを破壊しません。
   `Chain::rebase_grant` は置換された旧グラントを無条件に `#[must_use] Displaced`（型付き `RevokeSecret::{Access, Refresh}` と `Arc<Issuer>` を持つ `Vec<RevokeItem>`）として返し、`Slot::step` 末尾の単一の統一出口フィルタが、遷移後の稼働中 `Chain::Granted` と `same_grant_scope` が一致する `Effect::RevokeRemote` 要素のみを除外します（Google 等の RFC 7009 §2.1 グラント一括失効による新グラントの自己失効を、同一発行元の再ログイン・ハンドシェイク永続化失敗・排出された旧コミット・旧エポックリフレッシュ孤児のすべてで一括防止しつつ、異発行元切替や明示的 `Revoke`/`InvalidGrant` 後の孤児は引き続き RFC 7009 失効へ送出します）。
3. **純粋ミーリー機械 `Slot::step(now_mono, now_unix, Event) -> Vec<Effect>`**（`lifecycle.rs`、`runtime.rs`）:
   本番ランタイム（`interpret_effects`）と本番 `Slot::step` に対する有界な網羅的 BFS 状態空間探索が、**まったく同一の `Slot::step`** をゴーストディスクおよびトークン保存台帳に対して実行します。
4. **型状態パイプライン `Req<Raw, B> -> Req<Authed, B> -> Req<Routed<'r>, B> -> Armed<'r, B>` + `CleanPath` + 401 不可 `Post`**（`pipeline.rs`、`refined.rs`）:
   `Raw::authenticate` がルーティング前に Bearer 認証を完了するため、未認証のルート列挙を許しません。
   `CleanPath` はルート照合と転送の双方に先立って RFC 3986 非予約文字（`A-Za-z0-9-._~`）のパーセントエンコードを正規化し（例: `/api/%61dmin/x` → `/api/admin/x`）、予約文字・非 ASCII のパーセントエスケープと末尾スラッシュを保持しつつ、`//`・`.`・`..`・`%2e%2e`・`/.%2E`・`..;`・`.;`・`/%2f`・`/%5c`・`\`・`%00`・NUL・不正 UTF-8 を拒否します。左除算（`strip_prefix`）と接頭辞保存の `join` により上流ベースパス逸脱を防ぎます。なお非ドットセグメントのマトリクスパラメータ（例: `/api/admin;v=1`）はそのまま保持されるため、上流が `;params` を除去する場合は入れ子ルートプレフィックスのみを唯一の ACL 境界にしないでください。
   共通関数 `strip_headers` が受信側の hop-by-hop・`Connection` 指定・`Authorization`・`Host`・`Forwarded`・`X-Forwarded-*`（応答側の `WWW-Authenticate`・`Set-Cookie`・hop-by-hop）を一括除去します。
   認証後のエラー型 `Post` はコンパイル時に `401` バリアントを持たず（全 7 バリアントを `const _: ()` で検証）、さらに上流成功経路では `check_upstream_status` が上流 `401` 応答を実行時に `502` へ写像します。

## 3. Tier 1 — コンパイル時保証（`rustc`）

両クレートで `#![forbid(unsafe_code)]` を有効にし、`pub(in crate::...)` による可視性漏れもゼロです。

| 仕組み | 実装箇所 | `rustc` が強制する性質 |
|---|---|---|
| 2 クレート直接依存防火壁 | `crates/*/Cargo.toml` | `Cargo.toml` を変更しない限り、`oauth-broker` から `reqwest`・AEAD・暗号・`url` クレートを直接呼べない。 |
| フェーズ添字 `Spec` と秘密不透明化 | `spec.rs`、`secret.rs`、`sealed.rs`、`lib.rs` | `secret`・`sealed`・`chain`・`lifecycle`・`pipeline`・`oauth`・`outbound`・`runtime`・`Loaded` はクレート非公開。秘密読込は `open()` 内に限定される。 |
| ハンドル分離と `&SessionProof` | `runtime.rs` | `open()` は分離した `(Dataplane, Operator, ShutdownHandle)` を返す。`Operator` は秘密を返さず、`status`/`begin`/`complete`/`complete_from_url`/`revoke`/`logout` は偽造不能な `&SessionProof`（`!Clone`・非公開構築子）を必須とする。 |
| 線形秘密型と `Chain` / `Displaced` | `secret.rs`、`chain.rs` | `Secret<K>` と `VaultKey` は `!Clone` かつ drop 時ゼロ化。`Secret<Refresh>` を実行中タスクへムーブすることで二重更新を型で防ぎ、`Displaced` に `#[must_use]` を課す。 |
| 型状態パイプラインと 401 不可 `Post` | `pipeline.rs` | `Armed` は `authenticate` → `route` → `arm` の順にのみ構築可能。`Post` エラー型は HTTP `401` バリアントを持たない（`const _: ()` 検証済み。上流 `401` 応答は実行時に `502` へ写像）。 |
| 16 セル `lease` / `view_state` 全数証明 | `lifecycle.rs` | `const _: ()` が `lease`（16）・`on_401`（32）・`view_state`（16）の全セルをビルド時に検査する。 |

`crates/broker-core/src/lib.rs` の 4 本の `compile_fail` doctest が毎回の `cargo test` で検証されます。
1. `broker_core::secret::Secret` はクレート非公開で外部からインポート不可。
2. `broker_core::sealed::SealedFile` はクレート非公開で外部からインポート不可。
3. `broker_core::Loaded` フェーズマーカーはクレート非公開で外部から参照不可。
4. `Operator::revoke` は `&SessionProof` なしで呼び出し不可。

## 4. Tier 2 — 機械検証・テスト済みの実行時不変条件

### 本番 `Slot::step` に対する有界な網羅的 BFS 状態空間探索とマルチシードファザー（`lifecycle.rs`）

- **本番 `Slot::step` に対する有界な網羅的 BFS 状態空間探索**: リース・`401`・ローテーション有無リフレッシュ・`invalid_grant`・一時障害・ウォッチドッグタイムアウト/パニック・ウォッチドッグ後の同一エポック結果到達・永続化成功/失敗・エポック柵による旧書込拒否・ハンドシェイク（異発行元およびリフレッシュ無しグラントを含む）・失効の全インターリーブを探索し、**9,937** 正規状態・**129,378** 遷移で不変条件違反 **0** 件を確認（`active_no_refresh` 2,208 状態、`visited_issuer2_granted` 288 状態、`visited_refreshless_handshake_committed` 1,293 件、ウォッチドッグ復帰 7,033 回、ウォッチドッグ後同一エポック回復 3,168 回、永続化失敗 16,397 回、エポック柵による旧書込遮断 8,205 回、同一発行元サイレント破棄 13,682 回、置換/孤児失効 37,052 件、トークン保存則・L3 出口フィルタ・ディスク整合検査 129,378 回）。
- **マルチシードファザー**: **10 シード × 1,000 ステップ**（計 10,000 ステップ）で毎ステップの Singleflight・永続化先行・ディスクエポック柵とテレスコープ整合・トークン保存則を検証し違反 **0** 件。

### リフレッシュ活性・書込順序・`SealedFile<T>`（`runtime.rs`、`chain.rs`、`sealed.rs`）

| 段階 | 保存データ | `revoke` / `invalid_grant` 後の維持 | 破棄条件 |
|---|---|---|---|
| Stage 1 | `endpoints`（固定 URL・issuer） | 維持 | `binding_hash` 変化（`extra_auth_params` 含む）またはハンドシェイク確定時の原子的置換 |
| Stage 2 | `registration`（RFC 7591 `client_id`） | 維持 | `binding_hash` 変化またはハンドシェイク確定時の原子的置換 |
| Stage 3 | `grant`（`access`・任意 `refresh`・期限） | 消去（同一挙動） | `revoke()`、`invalid_grant`、`binding_hash` 変化 |

- **ウォッチドッグ活性・遅延結果回復・SIGTERM 完了待機**: 切り離し `tokio::spawn` タスクは spawn 前に `InFlightGuard` で `in_flight` を加算します。リフレッシュタスクは 45 秒ウォッチドッグとパニック/中断時回収用 RAII `RefreshGuard` を備え、`check_watchdog` 後に到着した同一エポックの `RefreshHttpDone` も正常受理します（`Ok` は永続化へ進み、`InvalidGrant` は Stage 3 を消去し、`Transient` はバックオフ回数を二重加算せずリフレッシュトークンを戻します）。運用者の `complete`・`revoke`・`logout`・初回 Stage 1/2 永続化も追跡付き切り離しタスクで実行するため、ブラウザ切断時も永続化と RFC 7009 失効が完了し、`SIGTERM`/`SIGINT` 時は `ShutdownHandle::drain(15s)` が完了を待機します。
- **エポック柵付き非対称書込順序**: すべての `Effect::Persist` はコミット後の `(epoch, txn)` 柵を付与し（`HandshakeCommit` は `epoch + 1`、`Revoke`/`InvalidGrant` は先に `epoch` を加算）、`VaultStore::save_record` は `(epoch, txn) <= last_written` を `Ok(false)` で拒否するため、より大きい `txn` を持つ旧エポックのリフレッシュでも新しいログインや失効をディスク上で上書きできません。`file.save` 失敗時は `VaultInner.snap`・`last_written`（および `session_epoch`）をロールバックします。グラント確定は `tokio::task::spawn_blocking` でディスクへ永続化してから公開します。リフレッシュ永続化失敗時は新アクセストークンを即時期限切れ扱い（送出禁止）としつつ、生存するリフレッシュトークンを保持して決定的指数バックオフ（5 秒〜300 秒）で再試行します。ハンドシェイク永続化失敗時は、同一グラント範囲の稼働中グラントが存在しない場合のみ RFC 7009 失効へ渡します。`revoke()` と `invalid_grant` は先に `epoch` を進めて Stage 3 を消去し、続けて永続化とベストエフォートの RFC 7009 失効（ディスク書込失敗時も実行）を行います。
- **単一 AEAD Vault（`SealedFile<T>`）**: `"OBV1" || nonce24 || XChaCha20-Poly1305(json, AAD = "oauth-broker/vault/v2")`、`VAULT_VERSION = 2`。バージョン不一致時はフェイルクローズし、未設定の既存レコードは警告を出してディスク上に温存します。読込・書込双方で、`0700` Vault ディレクトリをパスベースの `symlink_metadata`（非シンボリックリンクのディレクトリ確認、UID 検査なし）で検証し、`0600` 通常ファイル（`state.sealed`・`state.sealed.tmp`・`vault.lock`）は `O_NOFOLLOW`（未知の Unix アーキテクチャは `compile_error!`）で開いた後に `fstat` で検証します。排他 `File::try_lock` と `tmp -> fsync -> rename -> dir fsync` を強制します。
- **オーバーフロー安全な期限計算**: `clamp_token_lifetime_secs` が `expires_in` を `1..=MAX_EXPIRY_SECS`（下限 1 秒・上限 10 年）にクランプして 0 秒ループを防ぎ、`clamp_expiry_secs` が期間・復元残時間を `0..=MAX_EXPIRY_SECS` に制限し、`safe_mono_add` が `checked_add` で単調時計へ加算するため `u64::MAX` でもパニックしません。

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

- **先照合 `AuthGate`**: 有効な運用者トークン（32 バイト以上）を定数時間で**失敗ウィンドウ判定より先に照合**し、不一致時のみ 60 秒あたり 10 回制限を `POST /login` と `GET /api/status` 共通で適用します。未認証トラフィックによる運用者ロックアウトを防ぐ設計上、総当たり耐性は `429` 応答のレート制限ではなく 32 バイト以上の運用者トークンのエントロピーに依拠します。
- **Vault 連携の失効可能セッション**: `operator_token_file` 設定時は `HMAC-SHA256(vault.session_key, operator_token)` で署名した `v1.<epoch>.<exp>.<sig>`（30 日有効、HTTPS 時は `__Host-broker_session` + `Secure`）を用い、生の `v1.<ep>.<exp>` バイト列に対して HMAC 検証を行います（`+1` や `01` の非正規整数表現を拒否）。`operator_token_file` をローテーションして再起動するだけで、Vault スキーマを変更せず全既存セッション Cookie が自動失効します。`POST /logout` は `VaultStore::bump_and_save_session_epoch` で `session_epoch` を原子的に加算・永続化してから（永続化先行）メモリ上の `AuthGate` を `fetch_max` で更新し、ディスク書込失敗時でもブラウザ Cookie（`Max-Age=0`）は必ず消去します。
- **UI とディスカバリ保護**: `allow_unauthenticated = true` はループバックの `server.ui_listen` とループバック HTTP の `ui.public_base_url`（`http://127.0.0.1...` または `http://[::1]...`）の**双方**を必須とします。`/healthz` を除く全 UI ルートで常時 `Host` 検証、全 `POST` でフェイルクローズな `Origin` + `Sec-Fetch-Site` 検証、複数同名 Cookie シャドーイング耐性（全候補を照合）、フロー Cookie TTL 更新、サブパス `public_base_url` マウント、厳格 CSP 付きゼロ JS `maud` HTML（Chromium の `303` OAuth リダイレクトを阻害しないよう HTTPS 時は `form-action 'self' https:`、ループバック HTTP 時は `form-action 'self' https: http:`）、非破壊 `PendingTable`（認証情報ごと 8 件 / 全体 128 件）、対話時限定 RFC 9728/8414/OIDC ディスカバリ + SHA-256 確認画面、必須 PKCE `S256`、厳格な RFC 9207 `iss` 完全一致検証を備えます。

## 5. Tier 3 — 外部公理と明示的な非目標

- **OS・カーネル・systemd・TLS WebPKI**: プロセス隔離、`0700`/`0600` 権限、`flock`、`MemorySwapMax = 0`、CSPRNG エントロピーは OS に依存し、送信 TLS は `rustls` WebPKI ルートを信頼します。受信 TLS とネットワーク ACL はエッジ／メッシュ層（例: Tailscale Serve / Tailnet）へ委譲します。
- **UI/HTTP シェルの TCB 境界**: `crates/oauth-broker/src/ui.rs`（Host/Origin/Cookie ミドルウェア・HTML 画面）および `crates/oauth-broker/src/main.rs`（`Dataplane -> proxy_listen`・`Operator -> ui_listen` 配線）は UI/HTTP 側の TCB に含まれます（上流トークン自体は `broker-core` 内に隔離されたままです）。
- **メモリゼロ化の適用範囲**: ゼロ化は `broker-core` が長期保持する秘密ラッパー（`Secret<K>`・`VaultKey`・`ZeroStr`・`AuthGate`/`KeyedVerifier` の鍵・`VaultSnapshot.session_key`）および `SealedFile` の最終 `Zeroizing` 平文ベクタに適用されます。`reqwest`/`hyper`/`rustls` 内部バッファ、`serde_json` の再確保、`outbound.rs` のフォーム/応答組立、`ui.rs` の Axum フォーム入力といった一時バッファは通常の非ゼロ化バッファです。
- **ディスクロールバック耐性なし**: AEAD は改ざんと誤鍵を検出しますが、ファイルシステム書込権限を持つ攻撃者が `state.sealed` を過去の正当なコピーへ差し替える攻撃は防げません。
- **対話ディスカバリの信頼前提**: 設定した `auth_server` / `resource` オリジンが対話ログイン時に有界（256 KiB 以下）の well-known メタデータを返す前提であり、運用者が確認画面でエンドポイントを検証・固定します。

## 6. 検証コマンドの再現

```bash
# Tier 1 compile_fail doctest + Tier 2 BFS モデル検査・ファザー・統合テストを実行
nix develop --command cargo test --workspace

# 2 クレート直接依存防火壁を確認
nix develop --command cargo tree -p oauth-broker -e normal --depth 1
```
