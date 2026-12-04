# oauth-broker

[English](README.md) | 日本語

`oauth-broker` は、単一の Rust バイナリで完結する OAuth 2.1 トークンブローカー兼ストリーミング HTTP/SSE リバースプロキシです。
OAuth 2.1 トークンのライフサイクル管理（ディスカバリ、DCR、PKCE S256、Singleflight リフレッシュ）、定数時間のインバウンド Bearer 認証、最長プレフィックスルーティング、`WWW-Authenticate` 除去、JavaScript 不使用の運用 UI を内蔵し、外部リバースプロキシなしで動作します（TLS 終端は Tailscale などのエッジ層へ任せます）。
特定プロトコルに依存しない設計のため、HTTP / Bearer 認証を使う任意の上流 API でそのまま利用できます。

## 実行時のリクエストフロー

```text
API / Agent Clients                              Operator Browser
        |                                                |
        | Bearer <gateway-token>                         | Tailnet / HTTPS
        v                                                v
+------------------------------------------+   +---------------------------+
| oauth-broker  proxy_listen (e.g. :8090)  |   | oauth-broker              |
|  1. Constant-time Bearer auth            |   | ui_listen (e.g. :8092)    |
|  2. Longest-prefix route match           |   |                           |
|  3. Singleflight token dispense          |   | Zero-JS HTML UI           |
|  4. Streaming HTTPS forward              |   |  / , /auth/*              |
|     (+Authorization, -WWW-Authenticate)  |   |                           |
+------------------------------------------+   +---------------------------+
        |
        | Streaming HTTP / SSE + Upstream Bearer
        v
+------------------------------------------+
| Upstream APIs                            |
+------------------------------------------+
```

どちらのリスナーにも `/token/*` エンドポイントは存在せず、上流トークンは送信 HTTPS リクエストへ直接注入されます。
1 つの認証情報を複数の上流ルートで共有でき（N:1）、`config.toml` はシークレットの生値を含めない読み取り専用ファイルとして運用します。

## クイックスタート

Nix flake（`nixos-26.05`）でビルドとテストを行い、`check` / `serve` / `status` の各サブコマンドで運用します。

```bash
# リリースバイナリのビルドと全クレートのテスト実行
nix build
nix develop --command cargo test --workspace

# 構文・スキーマのみの検証（ビルド時向け）またはシークレットを含めた完全検証
oauth-broker check --config /etc/oauth-broker/config.toml --syntax-only
oauth-broker check --config /etc/oauth-broker/config.toml

# 両リスナー（proxy_listen / ui_listen）を起動
oauth-broker serve --config /etc/oauth-broker/config.toml

# 設定済み認証情報の状態を確認（シークレット値は出力しない）
oauth-broker status --config /etc/oauth-broker/config.toml
oauth-broker status --config /etc/oauth-broker/config.toml --json
```

最小の `config.toml` 例（シークレットはインライン記述せず `*_env` / `*_file` で参照します）：

```toml
[proxy]
auth_token_env = "GATEWAY_BEARER_TOKEN"

[ui]
public_base_url = "https://auth.example.com"

[storage]
type = "encrypted_file"
dir = "/var/lib/oauth-broker/credentials"
key_file = "/var/lib/oauth-broker/storage.key"

[credentials.google]
type = "oauth_static"
auth_server = "https://accounts.google.com"
client_id_env = "GOOGLE_CLIENT_ID"
client_secret_env = "GOOGLE_CLIENT_SECRET"
scopes = ["https://www.googleapis.com/auth/drive.readonly"]

[routes."/google/drive"]
credential = "google"
upstream = "https://www.googleapis.com/drive/v3"
```

NixOS では `oauth-broker.nixosModules.default` をインポートし、ビルド時検証と systemd ハードニングを備えた `services.oauth-broker` を宣言的に構成できます。
全オプション・ストレージ方式・NixOS モジュールの詳細は [設定リファレンス](docs/configuration.ja.md) を参照してください。

## ドキュメント

- [アーキテクチャ・型による保証・セキュリティモデル](docs/architecture.ja.md) — システム不変条件、コンパイル時保証、5 クレート構成の DAG、ネットワーク境界、監査対象 TCB。
- [設定・ストレージ・NixOS モジュール](docs/configuration.ja.md) — CLI リファレンス、`config.toml` スキーマ、ストレージバックエンド、NixOS モジュール設定。
- [複数プロバイダのデプロイ例](examples/homelab-mcp-gateway.nix) — Google Workspace・Slack・Notion 向けの完全な NixOS ゲートウェイ構成。

## ライセンス

MIT — [`LICENSE`](LICENSE) を参照してください。
