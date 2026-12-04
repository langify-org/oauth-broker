# アーキテクチャ

[English](architecture.md) | 日本語

[README](../README.ja.md) に戻る · [設定リファレンス](configuration.ja.md)

`oauth-broker` は、安全性と正当性の根拠を 3 つの階層に分けて明示します。コンパイル時に `rustc` と `Cargo.toml` が強制する性質、網羅的状態探索とテストで検証する実行時不変条件、そしてブローカー外の前提（外部公理・非目標）です。
HTTP と OAuth 2.1 以外のプロトコル依存はありません。

## 1. ワークスペース構成と変性分離

```text
                     Spec<SecretPath> + $CREDENTIALS_DIRECTORY
                                         |
                                 broker_core::open()
                        (秘密ファイル読込・AEAD Vault 開封)
                                /                  \
                               v                    v
                       Dataplane                  Operator
                  (プロキシデータソース)      (反変な制御シンク:
                           |               トークン・ヘッダー戻り値なし)
                           v                           |
              proxy_listen (例: :8090)                 v
              - split_inbound -> 検証         ui_listen (例: :8092)
              - 最長プレフィックス転送         - Host + Origin/CSRF 検証
              - 有界 1 回 401 リプレイ        - HMAC セッション + flow cookie
              - rustls ストリーミング         - ゼロ JS HTML + /api/status
```

```text
crates/
├── broker-core/            # Trusted Computing Base (lib, #![forbid(unsafe_code)])
│   ├── src/
│   │   ├── lib.rs          # 公開 API + 4 本の compile_fail 隔離 doctest
│   │   ├── broker.rs       # open() -> (Dataplane, Operator) + プロキシ/更新/UI 核
│   │   ├── policy.rs       # const fn decide() + コンパイル時 384 セル証明 (P1–P7)
│   │   ├── inbound.rs      # split_inbound() -> (InboundAuthSlot, HopStrippedReq)
│   │   ├── spec.rs         # パラメトリック Spec<S>、validate_spec()、binding_hash()
│   │   ├── url.rs          # OutboundUrl / RedirectUrl / PublicBaseUrl
│   │   ├── time.rs         # 標準ライブラリのみの UTC RFC 3339 整形（chrono なし）
│   │   ├── secret.rs       # [pub(crate)] 名前付き Zeroizing 秘密型、HMAC、KeyedVerifier
│   │   ├── sealed.rs       # [pub(crate)] SealedFile<T> XChaCha20-Poly1305 AEAD Vault
│   │   ├── machine.rs      # [pub(crate)] Sans-I/O SlotState、PendingTable、BFS + Fuzzer
│   │   ├── oauth.rs        # [pub(crate)] RFC 9728/8414/7591/7636/9207/7009 プロトコル
│   │   └── outbound.rs     # [pub(crate)] rustls reqwest クライアント + 直接ヘッダー注入
│   └── tests/integration_test.rs
└── oauth-broker/           # 薄い CLI / HTTP シェル (bin, #![forbid(unsafe_code)])
    └── src/                # main.rs（約 30 行の配線）、config.rs、proxy.rs、ui.rs
```

バイナリクレート（`oauth-broker`）の依存は `broker-core`・`axum`・`maud`・`clap`・`toml`・`tower` などの薄い HTTP/CLI 部品のみです。
`reqwest`・`chacha20poly1305`・`zeroize`・`sha2`・`subtle`・`getrandom` への直接依存はありません。
ワークスペース全体でも `oauth2`・`chrono`・`rand`・`async-trait`・`futures-util` を一切使いません。

## 2. Tier 1 — コンパイル時保証（`rustc`）

両クレートで `#![forbid(unsafe_code)]` を有効にし、`pub(in crate::...)` による上位可視性漏れもゼロに抑えています。以下はビルドが通るすべてのバイナリで静的に成立します。

| 仕組み | 実装箇所 | `rustc` が強制する性質 |
|---|---|---|
| 2 クレート依存防火壁 | `crates/*/Cargo.toml` | `Cargo.toml` を書き換えない限り、`oauth-broker` から `reqwest` や暗号クレートを直接呼べない。 |
| 秘密値の不透明化 | `broker-core/src/{lib,secret,sealed}.rs` | `secret`・`sealed`・`machine`・`oauth`・`outbound` は `pub(crate)`。`open(Spec<SecretPath>, creds_dir)` が `broker-core` 内で秘密ファイルを読むため、公開 API に秘密型が現れない。 |
| 変性分離（Variance split） | `broker-core/src/broker.rs` | `open()` は分離した `(Dataplane, Operator)` を返す。`Operator` はトークンや `HeaderValue` を返すメソッドを持たない（`lib.rs` の 4 本の `compile_fail` doctest で検証）。 |
| 分離論理に基づく破壊的分割 | `broker-core/src/inbound.rs` | `split_inbound(req, extra_strip) -> (InboundAuthSlot, HopStrippedReq)` が `Authorization`・`Host`・hop-by-hop・`Connection` 指定ヘッダー・ルートの `InjectAs.header` を物理除去してから `arm(GatewayProof, ...)` で非公開 `ArmedRequest` を作る。 |
| 線形 `!Clone` リフレッシュ所有権 | `broker-core/src/{secret,machine}.rs` | `RefreshSecret`・`PkceSecret`・`VaultKey` は `!Clone`。`RefreshSecret` を `GrantState::Active` から `RefreshFlight` へムーブするため、同一トークンの同時リフレッシュが型とムーブ意味論で不可能。 |
| コンパイル時ポリシー証明 | `broker-core/src/policy.rs` | `const fn decide(PolicyCell) -> Decision` の全 384 セルをビルド時に全数検査する（`const _: () = { ... }`、定理 P1–P7）。 |

### コンパイル時隔離 doctest（`lib.rs`）

`crates/broker-core/src/lib.rs` の 4 本の `compile_fail` doctest が毎回の `cargo test` で公開境界を固定します。

- `broker_core::secret::AccessSecret` は `broker-core` 外からインポートできない。
- `broker_core::sealed::SealedFile` は `broker-core` 外からインポートできない。
- `broker_core::machine::SlotState` は `broker-core` 外からインポートできない。
- `broker_core::Operator` はトークンや `http::HeaderValue` を返すメソッドを持たない。

### コンパイル時モデル検査済みポリシー表（`policy.rs`）

グラントのライフサイクル判断を、5 つの有限軸からなる全域関数 `const fn decide(PolicyCell) -> Decision` に切り出しています。
`Freshness` (4) × `RefreshCap` (4) × `ClientKind` (2) × `RegState` (2) × `Trigger` (6) = **384 セル** すべてを `const _: () = { ... };` で `rustc` 内に全数評価し（Lean 4 の `decide` に相当）、次の 7 定理が 1 つでも破れるとコンパイルが失敗します。

- **P1（期限切れ送出禁止）**: `Missing`・`Expired` は `Serve`・`ServeAndSpawnRefresh` を決して返さない。
- **P2（Revoke と `invalid_grant` の一致）**: `Revoke` と `InvalidGrant` は `ClientKind`・`RegState` によらず常に `ClearGrantKeepStage12` を返す。
- **P3（Singleflight）**: `InFlight` は二重リフレッシュを起動しない。`Lease` 時は `Fresh`/`Stale` なら `Serve`、`Expired` なら `JoinFlight`、`Missing` なら `NeedsLogin`。
- **P4（リフレッシュ権限）**: `NoRefresh` はリフレッシュ起動を返さない。
- **P5（一時障害の耐性）**: `TransientRefreshErr` は常に `RecordTransientKeepGrant` を返し、有効グラントを消さない。
- **P6（旧世代 401 の重複排除）**: `Fresh`/`Stale` 状態での `Upstream401StaleGen` は常に `RetryWithNewGen` を返し、不要なリフレッシュを起こさない。
- **P7（バックオフ遵守）**: `Backoff` 中はリフレッシュを起動しない（`Lease` 時は `Fresh`/`Stale` なら `Serve`、`Missing` なら `NeedsLogin`、`Expired` なら `Reject502`）。

## 3. Tier 2 — 機械検証・テスト済みの実行時不変条件

並行スケジュール、I/O 順序、OS・HTTP 境界に関わる性質は、網羅的モデル検査・ファザー・ループバック統合テスト（`cargo test --workspace`）で検証します。

### 純粋 Sans-I/O 状態機械・BFS モデル検査・ファザー（`machine.rs`）

`SlotState` は非同期ランタイム・ネットワーク・ファイル I/O を持たず、時刻 `(now_mono, now_unix)` を引数で受け取る純粋な同期状態機械です。

- **網羅的 BFS モデル検査**: `Lease`・`Upstream401`・`RefreshOk/InvalidGrant/Transient`・`PersistOk/Fail`・`HandshakeStart/Commit`・`Revoke`・`Tick` の並行インターリーブを探索し、到達可能な **816** 正規状態・**8,952** 遷移で不変条件違反 **0** 件を確認（孤児リフレッシュ失効 724 経路・孤児ハンドシェイク失効 408 経路・永続化失敗 424 経路を含む）。
- **決定的スケジュールファザー**: **5,000 ステップ**の疑似乱数インターリーブを実行し、毎ステップで Singleflight・エポック保護・非破壊 Pending・永続化先行順序を検証する。

### リフレッシュ・エポック保護・3 段階単調 Vault（`broker.rs`、`sealed.rs`）

各 OAuth 認証情報は `<storage.dir>/state.sealed` 内に 3 段階レコードとして保存されます。

| 段階 | 保存データ | 書込タイミング | `revoke` / `invalid_grant` 後の維持 | 破棄条件 |
|---|---|---|---|---|
| Stage 1 | `endpoints`（固定 URL・issuer） | 対話 `begin()` | 維持 | `binding_hash` 変化または承認済み再探索 |
| Stage 2 | `registration`（RFC 7591 `client_id`） | 対話 `begin()`（DCR） | 維持 | `binding_hash` 変化またはエンドポイント変更 |
| Stage 3 | `grant`（`access`・任意 `refresh`・期限） | `complete()` / リフレッシュ | 消去（同一挙動） | `revoke()`、`invalid_grant`、`binding_hash` 変化 |

- **切り離し実行によるキャンセル耐性**: リフレッシュは独立した `tokio::spawn` タスクで実行するため、クライアント切断でローテーション途中のリフレッシュトークンが失われない。
- **メモリ内 `epoch: u64` フェンシング**: `revoke()` と `commit_handshake()` が `epoch` を進める。古い `epoch` で完了したリフレッシュやハンドシェイクは現在状態を書き換えず、ベストエフォートで RFC 7009 孤児失効を行う。
- **非対称な書込順序**:
  - **グラント確定（ログイン／更新）**: 暗号化 Vault へ**先に永続化**し、成功後にメモリへ公開する。書込失敗時は新トークンを公開せず、指数バックオフ（5 秒〜300 秒 + ジッタ）付きで元のリフレッシュトークンを復元する。
  - **失効（Revoke）**: メモリ上のグラントを**先に空にして `epoch` を更新**し、続けて Vault 永続化とベストエフォートの RFC 7009 失効を行う。
- **Stale-while-revalidate**: 期限の `min(refresh_margin_secs, lifetime / 2)` 前から既存トークンを返し続けつつ背景更新を開始する。
- **単一 AEAD 封印 Vault（`SealedFile<T>`）**: 保存ごとに 24 バイト CSPRNG ナンスで `"OBV1" || nonce24 || XChaCha20-Poly1305(json, AAD = "oauth-broker/vault/v1")` として封印する。`symlink_metadata` + `O_NOFOLLOW`、`0700` ディレクトリ / `0600` ファイル、`vault.lock` の非ブロッキング排他ロック（`File::try_lock`）、`state.sealed.tmp` → `fsync` → `rename` → ディレクトリ `fsync`、および `storage.key_file` の `storage.dir` 外配置を強制する。

### 対話時限定のディスカバリ固定（`oauth.rs`）

- ディスカバリ（RFC 9728 保護リソース → RFC 8414 / OIDC 認可サーバ）は対話操作 `Operator::begin()` でのみ実行する。通常のリフレッシュは固定済み Stage 1 エンドポイントのみを使い、再ディスカバリしない。
- `resource` と `issuer` の完全一致、PKCE `S256` 非対応サーバの拒否、HTTPS アンカーからの HTTP ダウングレード禁止、OAuth 応答の 256 KiB 上限、および対応時の RFC 9207 `iss` 検証を強制する。
- 初回ディスカバリまたはエンドポイント変更時は、SHA-256 フィンガープリントに紐づく確認画面で運用者が明示承認するまで DCR・認可リダイレクトを行わない。

### プロキシステータス分離と有界 401 リプレイ（`broker.rs`、`outbound.rs`）

受信クライアント認証（起動時ソルト付き定数時間 `KeyedVerifier` + クライアント別ルート許可リスト）を通過したあと、`Dataplane` は決して HTTP `401` を返しません。

| ステータス | 意味 |
|---|---|
| `401` | 受信クライアント認証失敗のみ（Bearer 欠落・重複・不一致、`WWW-Authenticate: Bearer`）。 |
| `403` | 認証済みクライアントに許可されていないルートプレフィックス。 |
| `405` | `TRACE` / `CONNECT` をルーティング前に拒否。 |
| `503` | 未ログイン・更新不能な期限切れ（`needs_login`）、ストリーミング時上流 `401` による背景更新中（`upstream_token_refreshing`、`Retry-After: 1`）、または同時接続上限。 |
| `502` | 上流通信エラー、リプレイ後も解消しない上流 `401`、リフレッシュバックオフ中、または上流 `3xx` リダイレクト（`upstream_redirect`、`redirect::Policy::none()` で追従禁止）。 |

- **1 回限りのリアクティブ 401 リプレイ**: `body.size_hint().exact() <= 64 KiB` の場合のみ本文をバッファして最大 1 回再送する。旧世代 `token_gen` は新世代で即再送し、最新世代の `401` は 60 秒クールダウン付きで強制リフレッシュを行う。
- **ヘッダー衛生**: `OutboundClient` は `rustls` + `no_proxy()` で送信し、注入ヘッダーへ `set_sensitive(true)` を設定する。応答では上流の `WWW-Authenticate`・`Set-Cookie`・RFC 9110 hop-by-hop ヘッダーを常に除去しつつ HTTP/SSE 本文を逐次転送する。

### UI 認証・Cookie・CSRF・URL 型分離（`broker.rs`、`url.rs`、`ui.rs`）

- **フェイルクローズな UI 認証**: `operator_token_file`（16 バイト以上、60 秒あたり 10 回失敗でレート制限）XOR `allow_unauthenticated = true`（ループバック `ui_listen` のみ許可）。
- **ステートレス HMAC セッション Cookie**: `v1.<exp>.<hmac>`（有効期限 30 日、`HttpOnly; SameSite=Lax; Path=/`、HTTPS 時は `__Host-` + `Secure`）。
- **フロー Cookie 紐付け `PendingTable`**: クレデンシャルごと上限 8 件・全体上限 128 件。長さ秘匿の非破壊 `ct_eq_bytes` で照合し、誤った `state` や Cookie 不一致で進行中の認可エントリを消さない。
- **Host 固定とフェイルクローズ CSRF**: `/healthz` を除く全 UI ルートで `Host` を `public_base_url` と照合し、全 `POST` で `Origin` 一致と `Sec-Fetch-Site` 検査をフェイルクローズ（`403`）で強制する。HTML はゼロ JS の `maud` テンプレートと厳格 CSP（`default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`）で配信する。
- **URL 型の分離**: `OutboundUrl` は `https://` とループバック IP リテラル（`127.0.0.1`、`[::1]`）のみ許可して `http://localhost` を拒否する。`RedirectUrl` は手動ペースト用の RFC 8252 `http://localhost` を許可するが、`OutboundClient` へは渡せない。

## 4. Tier 3 — 外部公理と明示的な非目標

以下の前提は `oauth-broker` の外側にあり、コードやテストでは証明しません。

- **OS・カーネル・TLS WebPKI の信頼**: メモリ隔離、`0700`/`0600` 権限、`flock`、CSPRNG エントロピーは OS に依存し、送信 TLS は `rustls` WebPKI ルートを信頼する。ローカルリスナーの受信 TLS 終端とネットワーク ACL はエッジ層（例: Tailscale Serve）へ委譲する。
- **設定済み上流の誠実性**: 設定した `auth_server` / `resource` オリジンが対話ログイン時に有界（256 KiB 以下）のメタデータを返す前提であり、発見されたエンドポイントは確認画面で運用者が確認・固定する。
- **ディスクロールバック耐性なし**: AEAD は暗号文改ざんと誤鍵を検出するが、ファイルシステム書込権限を持つ攻撃者が `state.sealed` を過去の正当なコピーへ巻き戻す攻撃は防げない。
- **リスナー配線の目視監査（約 30 行）**: `crates/oauth-broker/src/main.rs`（`run_serve`）が `Dataplane` を `proxy_listen` のみ、`Operator` を `ui_listen` のみへ接続している点は、`main.rs` を直接読んで確認する。

## 5. 検証コマンドの再現

```bash
# Tier 1 compile_fail doctest + Tier 2 BFS モデル検査・ファザー・E2E テストを実行
nix develop --command cargo test --workspace

# 2 クレート依存防火壁を直接確認
nix develop --command cargo tree -p oauth-broker -e normal --depth 1
```
