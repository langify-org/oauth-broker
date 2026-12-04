# oauth-broker

[English](README.md) | 日本語

`oauth-broker` は、単一の Rust バイナリで完結する OAuth 2.1 トークンブローカー兼ストリーミング HTTP/SSE リバースプロキシ、およびゼロ JS の運用 UI です。
特定プロトコルに依存しない設計のため、Bearer トークンやカスタム静的ヘッダーを使う任意の HTTP API で利用できます（受信 TLS 終端は Tailscale Serve などのエッジ層へ委譲します）。

## 主な機能

- **OAuth 2.1 ライフサイクル**: 対話時限定の RFC 9728 / RFC 8414 / OIDC ディスカバリとエンドポイント固定、RFC 7591 Dynamic Client Registration（DCR）、必須 PKCE S256、RFC 9207 `iss` 検証、RFC 7009 失効。
- **高耐性なトークン供給**: 切り離し実行によるキャンセル耐性 Singleflight リフレッシュ、Stale-while-revalidate、有界な 1 回リアクティブ `401` リプレイ（`64 KiB` 以下の本文）、複数ルートでの N:1 認証情報共有。
- **スコープ付きストリーミングプロキシ**: ルート許可リスト付きクライアント別 Bearer 認証、カスタム静的ヘッダー注入（`InjectAs`）、厳格なステータス分離（`401` は受信認証失敗のみ）、`WWW-Authenticate`・`Set-Cookie` を除去する HTTP/SSE ストリーミング転送。
- **単一 AEAD Vault**: 全 OAuth 状態を `<storage.dir>/state.sealed`（`XChaCha20-Poly1305`、`0700`/`0600`、排他 `vault.lock`、原子的リネーム）へ暗号化保存し、`config.toml` に生シークレットを置きません。
- **ゼロ JS 運用 UI と JSON ステータス**: フェイルクローズ認証（`operator_token_file` またはループバック限定無認証）、ステートレス HMAC セッション Cookie、Host + Origin CSRF 検証、ループバック手動ペースト対応、`GET /api/status`。
- **2 クレート防火壁**: `#![forbid(unsafe_code)]`、`broker-core` 内への秘密値隔離、コンパイル時検証済み 384 セルポリシー表、816 状態の網羅的 BFS モデル検査。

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
|   /* -> Dataplane                      |    |   /, /login, /auth/* -> Operator   |
+-------------------+--------------------+    +-----------------+------------------+
                    |                                           |
====================|======== 2 クレート防火壁 =================|===================
                    v                                           v
+----------------------------------------------------------------------------------+
| broker-core (lib TCB: 非公開 secret/sealed/machine/oauth/outbound モジュール)    |
|   Dataplane (プロキシソース)   |   Operator (反変シンク、トークン戻り値ゼロ)     |
|   - split_inbound & 検証       |   - 対話ディスカバリ + 確認画面 + DCR           |
|   - Singleflight & 401 リプレイ|   - PKCE S256 コールバック / 手動ペースト / 失効|
|   - rustls ストリーミング転送  |   - シークレット抜きステータスレポート          |
|                    \           |          /                                      |
|                     +--> SealedFile<T> (state.sealed, XChaCha20-Poly1305)        |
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

# 実行前チェック（シークレットファイルの存在・可読性も非破壊で確認）
oauth-broker check --config /etc/oauth-broker/config.toml

# proxy_listen と ui_listen を起動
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

  # $CREDENTIALS_DIRECTORY へ読み込む（/nix/store にシークレットを残さない）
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

- [アーキテクチャと 3 層セキュリティモデル](docs/architecture.ja.md) — 2 クレート防火壁、Tier 1 コンパイル時証明、Tier 2 BFS モデル検査と実行時不変条件、Tier 3 外部公理。
- [設定・エンドポイント・NixOS モジュール](docs/configuration.ja.md) — CLI リファレンス、`config.toml` 全スキーマ、HTTP エンドポイント（`/api/status`・UI・プロキシ）、NixOS RFC 42 モジュール。
- [複数プロバイダの NixOS ゲートウェイ例](examples/homelab-mcp-gateway.nix) — Incus LXC 内で Google Workspace・Slack・Notion の MCP サーバを仲介する利用例。

## ライセンス

MIT — [`LICENSE`](LICENSE) を参照してください。
