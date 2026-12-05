# oauth-broker

[English](README.md) | 日本語

`oauth-broker` は、単一の Rust バイナリで完結する OAuth 2.1 トークンブローカー兼ストリーミング HTTP/SSE リバースプロキシ、およびゼロ JS の運用 UI です。
HTTP と OAuth 2.1 以外の特定プロトコルに依存しない設計のため、Bearer トークンやカスタム静的ヘッダーを使う任意の HTTP API でそのまま動作します（受信 TLS 終端は Tailscale Serve などのエッジ層やプライベートメッシュへ委譲します）。

## 主な機能

- **OAuth 2.1 ライフサイクル**: 対話時限定の RFC 9728 / RFC 8414 / OIDC ディスカバリとエンドポイント固定、RFC 7591 Dynamic Client Registration（DCR）、必須 PKCE S256、厳格な RFC 9207 `iss` 検証、および明示失効・`invalid_grant`・異発行元切替・旧エポック孤児に対するベストエフォート RFC 7009 失効（同一発行元の再ログインでは Google 等の RFC 7009 §2.1 グラント一括失効による自己失効を避けるため RFC 7009 なしで旧トークンを破棄）。
- **高耐性なトークン供給**: 切り離し実行のキャンセル耐性 Singleflight リフレッシュ（45 秒ウォッチドッグ復帰・ウォッチドッグ後の同一エポック結果回収・SIGTERM 時の運用者永続化/失効を含む完了待機）、Stale-while-revalidate、有界な 1 回リアクティブ `401` リプレイ（`64 KiB` 以下の本文）、オーバーフロー安全な期限クランプ（`1..=MAX_EXPIRY_SECS`）、複数ルートでの N:1 認証情報共有。
- **スコープ付きストリーミングプロキシ**: ルーティング前 Bearer 認証、`CleanPath` によるパス走査拒否（`400`、末尾スラッシュを保持しつつ `//`・`.`・`..`・`%2e%2e`・`..;`・`\`・`%2f`・`%5c`・`%00` を拒否）、クライアント別ルート許可リスト、カスタム静的ヘッダー注入（`InjectAs`）、`401` を表現しない `Post` エラー型（上流 `401` は実行時に `502` へ写像）、`304` 透過（`301/302/303/307/308 -> 502`）、`PermitBody` による SSE 同時接続制御。
- **単一 AEAD Vault**: 全 OAuth 状態を `<storage.dir>/state.sealed`（`OBV1`、`XChaCha20-Poly1305`、読込・書込双方で `0700`/`0600` 検証、`O_NOFOLLOW`、排他 `vault.lock`、`spawn_blocking` 原子的リネーム、エポック柵付き `(epoch, txn)` 書込と書込失敗時ロールバック、バージョン不一致時のフェイルクローズ）へ暗号化保存し、`config.toml` に生シークレットを置きません。
- **ゼロ JS 運用 UI と JSON ステータス**: フェイルクローズ認証（`operator_token_file` 32 バイト以上、またはループバック限定無認証）、`/login` と `/api/status` 共通の先照合ロックアウト防止レート制限、Vault 連携の失効可能セッション Cookie（`POST /logout` で `session_epoch` を更新）、Host + Origin/Sec-Fetch-Site CSRF 保護、サブパス `public_base_url`、手動ペースト対応。
- **2 クレート防火壁**: `#![forbid(unsafe_code)]`、`broker-core` 内への秘密値隔離、`&SessionProof` ケーパビリティ強制、コンパイル時検証済み 16 セル `lease` / `view_state` 表、本番 `Slot::step` に対する 9,937 状態の有界な網羅的 BFS 状態空間探索。

## アーキテクチャ概要

```text
API / Agent Clients                                    Operator Browser / CLI
        |                                                       |
        | Bearer <client-token>                                 | HTTPS (Edge / Tailnet)
        v                                                       v
+----------------------------------------+    +------------------------------------+
| oauth-broker (bin: 薄い Axum + Maud)   |    | oauth-broker (bin: 薄い Axum + UI) |
| proxy_listen (例: :8090)               |    | ui_listen (例: :8092)              |
|   GET /healthz                         |    |   GET /healthz, /api/status        |
|   /* -> Dataplane                      |    |   /, /login, /logout, /auth/*      |
+-------------------+--------------------+    +-----------------+------------------+
                    |                                           |
====================|======== 2 クレート防火壁 =================|===================
                    v                                           v
+----------------------------------------------------------------------------------+
| broker-core (lib TCB: 非公開 secret/sealed/chain/lifecycle/pipeline/oauth/...)   |
|   Dataplane                    |   Operator (&SessionProof 必須)                 |
|   - Req<Raw->Authed->Routed>   |   - AuthGate (先照合 10/60s + 失効可能 epoch)   |
|   - CleanPath & 401 不可 Post  |   - 対話ディスカバリ + 確認画面 + DCR           |
|   - Slot::step + PermitBody    |   - PKCE S256 コールバック / 手動ペースト / 失効|
|   - rustls ストリーミング転送  |   - シークレット抜き StatusReport               |
|                    \           |          /                                      |
|                     +--> SealedFile<VaultSnapshot> (state.sealed, AEAD)          |
+----------------------------------------+-----------------------------------------+
                                         |
                                         | Streaming HTTP / SSE + 注入認証ヘッダー
                                         v
                                   Upstream APIs
```

どちらのリスナーにも `/token/*` エンドポイントは存在せず、上流資格情報は `broker-core` の外へ出ません。

## クイックスタート

### ビルド・検証・起動

```bash
# リリースバイナリのビルドと全テスト実行（compile_fail・BFS モデル検査を含む）
nix build
nix develop --command cargo test --workspace

# オフライン構文・整合性チェック（ビルド時安全、シークレットファイル未読込）
oauth-broker check --config /etc/oauth-broker/config.toml --offline

# 実行前チェック（Vault ロック無しでシークレットファイル・32B 以上・重複を非破壊確認）
oauth-broker check --config /etc/oauth-broker/config.toml

# proxy_listen と ui_listen を起動（SIGTERM/SIGINT 時は更新完了を待機して終了）
oauth-broker serve --config /etc/oauth-broker/config.toml

# 運用者 Bearer トークン（または UI セッション Cookie）で状態 JSON を取得
curl -sf \
  -H "Authorization: Bearer $(cat /run/secrets/oauth-broker/operator.token)" \
  https://auth.example.com/api/status
```

### NixOS モジュール記述例

`oauth-broker.nixosModules.default` をインポートし、systemd `LoadCredential=` と RFC 42 形式の `services.oauth-broker.settings` で宣言します。

```nix
services.oauth-broker = {
  enable = true;

  # $CREDENTIALS_DIRECTORY へ読み込む（/nix/store に秘密を残さない・各トークン 32 バイト以上）
  credentials = {
    "storage.key" = "/run/secrets/oauth-broker/storage.key";
    "operator.token" = "/run/secrets/oauth-broker/operator.token";
    "agent.token" = "/run/secrets/oauth-broker/agent.token";
    "google.client_secret" = "/run/secrets/oauth-broker/google.client_secret";
  };

  settings = {
    server = {
      proxy_listen = "127.0.0.1:8090";
      ui_listen = "127.0.0.1:8092";
    };
    storage.key_file = "storage.key"; # dir の既定値は /var/lib/oauth-broker/vault
    ui = {
      public_base_url = "https://auth.example.com";
      operator_token_file = "operator.token";
    };
    clients.agent = {
      token_file = "agent.token";
      routes = [ "/google/drive" ];
    };
    credentials.google = {
      type = "oauth_static";
      auth_server = "https://accounts.google.com";
      client_id = "your-client-id.apps.googleusercontent.com";
      client_secret_file = "google.client_secret";
      scopes = [ "https://www.googleapis.com/auth/drive.readonly" ];
    };
    routes."/google/drive" = {
      credential = "google";
      upstream = "https://www.googleapis.com/drive/v3";
    };
  };
};
```

## ドキュメント

- [アーキテクチャと 3 層セキュリティモデル](docs/architecture.ja.md) — 4 つの中核定義、2 クレート防火壁、Tier 1 コンパイル時証明、Tier 2 本番 `Slot::step` に対する有界な網羅的 BFS 状態空間探索と実行時不変条件、Tier 3 外部公理。
- [設定・エンドポイント・NixOS モジュール](docs/configuration.ja.md) — CLI リファレンス、`config.toml` 全スキーマ、HTTP エンドポイント（`/api/status`・UI・プロキシ）、NixOS RFC 42 モジュール。
- [複数プロバイダの NixOS ゲートウェイ例](examples/homelab-mcp-gateway.nix) — Incus LXC 内で Tailnet 経由に Google Workspace・Slack・Notion の MCP サーバを仲介する構成例。

## ライセンス

MIT — [`LICENSE`](LICENSE) を参照してください。
