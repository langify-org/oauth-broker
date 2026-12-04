# oauth-broker

[English](README.md) | 日本語

`oauth-broker` は、Caddy（`forward_auth`）などのリバースプロキシと組み合わせて使う独立した OAuth 2.1 トークンブローカーです。
OAuth 2.1 トークンのライフサイクル管理（ディスカバリ、DCR、PKCE S256、Singleflight による先行リフレッシュ）、`forward_auth` 向けの `Authorization` ヘッダー配布、JavaScript 不使用の運用 UI に専念し、TLS 終端・ルーティング・ストリーミング・インバウンド認証はプロキシ側へ任せます。
特定プロトコルに依存しない設計のため、HTTP / Bearer 認証を使う任意の上流 API でそのまま利用できます。

## 実行時のリクエストフロー

```text
API / Agent Client                           Operator Browser
       |                                            |
       | Bearer <gateway-token>                     | HTTPS (/, /auth/*)
       v                                            v
+-------------------------------+            +-------------------------+
| Caddy Proxy (e.g. :8090)      |            | Caddy UI (e.g. :8093)   |
+-------------------------------+            +-------------------------+
   |                       |                            |
   | 1. forward_auth       | 2. reverse_proxy           | reverse_proxy
   |    GET /token/{cred}  |    + Authorization         | /, /auth/*
   |    <- Authorization   |    - WWW-Authenticate      |
   v                       v                            v
+---------------------+  +--------------+    +-------------------------+
| oauth-broker        |  | Upstream API |    | oauth-broker            |
| token_listen (:8091)|  +--------------+    | ui_listen (:8092)       |
+---------------------+                      +-------------------------+
```

1 つの認証情報を複数の上流ルートで共有できます（N:1）。
トークン配布用と運用 UI 用でリスナーを分離し、`config.toml` はシークレットの生値を含めない読み取り専用ファイルとして扱います。

## クイックスタート

Nix flake（`nixos-26.05`）でビルドとテストを行い、`check` / `serve` / `status` の各サブコマンドで運用します。

```bash
# リリースビルドとテスト実行
nix build
nix develop --command cargo test

# 構文・スキーマのみの検証（ビルド時向け）またはシークレットを含めた完全検証
oauth-broker check --config /etc/oauth-broker/config.toml --syntax-only
oauth-broker check --config /etc/oauth-broker/config.toml

# 両リスナー（token_listen / ui_listen）を起動
oauth-broker serve --config /etc/oauth-broker/config.toml

# 設定済み認証情報の状態を確認（シークレット値は出力しない）
oauth-broker status --config /etc/oauth-broker/config.toml
```

最小の `config.toml` 例（シークレットはインライン記述せず `*_env` / `*_file` で参照します）：

```toml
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
scopes = ["openid", "email"]
```

NixOS では `oauth-broker.nixosModules.default` をインポートし、`services.oauth-broker` と Caddy 連携を宣言的に構成できます。
全オプション・ストレージ方式・NixOS モジュールの詳細は [設定リファレンス](docs/configuration.ja.md) を参照してください。

## ドキュメント

- [アーキテクチャ・型による保証・セキュリティモデル](docs/architecture.ja.md) — システム不変条件、型レベルの保証、モジュール DAG、プロキシ境界、TCB 監査対象。
- [設定・ストレージ・NixOS モジュール](docs/configuration.ja.md) — CLI リファレンス、`config.toml` スキーマ、ストレージバックエンド、NixOS / Caddy 設定。
- [複数プロバイダのデプロイ例](examples/homelab-mcp-gateway.nix) — Google Workspace・Slack・Notion 向けの完全な NixOS + Caddy 構成。

## ライセンス

MIT — [`LICENSE`](LICENSE) を参照してください。
