# oauth-broker

[English](README.md) | 日本語

Caddy（`forward_auth`）などのリバースプロキシと組み合わせて使うための、独立した OAuth 2.1 トークンブローカーデーモンです。

`oauth-broker` は認証情報の永続化、OAuth 2.1 認可フロー（RFC 9728 / RFC 8414 ディスカバリ、RFC 7591 Dynamic Client Registration、PKCE S256、RFC 8707 リソースインジケータ）、プロアクティブな Singleflight トークンリフレッシュ、および JavaScript 不使用の HTML 運用 UI を担います。TLS 終端、インバウンド認証、パス書き換え、ストリーミング、上流への HTTP 転送はリバースプロキシ側の責務です。

Rust クレート・NixOS モジュールのいずれにも特定のプロトコル（MCP の処理など）に依存するコードは含まれておらず、HTTP / Bearer 認証を用いる任意の上流 API でそのまま利用できます。

## 設計原則

- **Unix 流の関心の分離**：`oauth-broker` は上流向け `Authorization` ヘッダーの発行と更新のみを担い、HTTP プロキシ処理は Caddy の `forward_auth` に委譲します。
- **認証情報とルートの N:1 マッピング**：単一の認証情報（例：複数スコープを持つ 1 つの Google OAuth 認可）を複数の異なる上流ルートで共有でき、トークンやログインフローを重複させません。
- **厳格なリスナー分離**：内部トークンエンドポイント（`/token/{cred}`）と運用者向け認可 UI（`/`、`/auth/*`）は別々のソケットにバインドします。UI リスナーには `/token/*` を一切マウントしません。
- **読み取り専用の設定ファイル**：`config.toml` は実行時に一切書き換えず、シークレットの生値も持たせません（`*_env` / `*_file` 参照のみ）。そのため `/nix/store` にそのまま生成できます。

## アーキテクチャ

```text
  API / Agent Clients                          Operator Browser (Tailnet / VPN)
          |                                                   |
          | Authorization: Bearer <gateway-token>             | HTTPS (/, /auth/*)
          v                                                   v
  +---------------------------------------+   +---------------------------------+
  | Caddy Proxy VHost (e.g. :8090)        |   | Caddy UI VHost (e.g. :8093)     |
  | - Fail-closed Bearer check ({env.*})  |   | - Proxies /, /auth/*, /_healthz |
  | - Blocks /token/* (404)               |   | - Blocks /token/* (404)         |
  +---------------------------------------+   +---------------------------------+
          |                     |                             |
          | 1. forward_auth     | 2. reverse_proxy            | reverse_proxy
          |    GET /token/<id>  |    + Authorization          |
          |    <- Authorization |    - WWW-Authenticate       |
          v                     v                             v
  +-----------------------+  +-----------------+   +----------------------------+
  | oauth-broker          |  | Upstream APIs   |   | oauth-broker               |
  | token_listen          |  | (Google, Slack, |   | ui_listen                  |
  | 127.0.0.1:8091        |  |  Notion, ...)   |   | 127.0.0.1:8092             |
  | - GET /token/{cred}   |  +-----------------+   | - GET  /                   |
  | - GET /_healthz       |                        | - POST /auth/start/{cred}  |
  +-----------+-----------+                        | - GET  /auth/callback      |
              |                                    | - POST /auth/paste/{cred}  |
              +----------------+-------------------+ - POST /auth/revoke/{cred} |
                               |                   | - GET  /_healthz           |
                               v                   +----------------------------+
                   +-----------------------+
                   | TokenManager          |
                   | - Singleflight Mutex  |
                   | - PendingAuth (PKCE)  |
                   | - CredentialStore     |
                   |   (AEAD / file / mem) |
                   +-----------------------+
```

## クイックスタートと CLI

このリポジトリは `rustc`、`cargo`、`clippy`、`rustfmt`、`caddy`、`pkg-config` を提供する Nix flake（`nixos-26.05`）を使用しています。

```bash
# 開発シェルに入りテストを実行
nix develop --command cargo test

# リリースパッケージをビルド
nix build

# 実行時シークレットなしで設定の構文・スキーマを検証（ビルド時に安全に実行可能）
oauth-broker check --config /etc/oauth-broker/config.toml --syntax-only

# 設定を検証し、すべての *_env / *_file シークレット参照を解決
oauth-broker check --config /etc/oauth-broker/config.toml

# 両リスナー（token_listen + ui_listen）を起動（SIGINT/SIGTERM でグレースフルシャットダウン）
oauth-broker serve --config /etc/oauth-broker/config.toml

# 設定済み認証情報のステータスを確認（シークレット値は含まない）
oauth-broker status --config /etc/oauth-broker/config.toml
oauth-broker status --config /etc/oauth-broker/config.toml --json
```

すべてのサブコマンドは、`--config` / `-c` が省略された場合に環境変数 `OAUTH_BROKER_CONFIG` を参照します。

## 設定（`config.toml`）

パースには `deny_unknown_fields` を使用しており、未知のキーがある場合は即座にエラーになります。認証情報 ID は `^[a-z0-9][a-z0-9_-]{0,63}$` に一致する必要があります。シークレットファイル末尾の `\r` / `\n` は自動で除去されます。

```toml
[server]
token_listen = "127.0.0.1:8091"   # デフォルト。ui_listen とは異なるアドレスを指定する必要あり
ui_listen = "127.0.0.1:8092"      # デフォルト
refresh_margin_secs = 300         # 有効期限前に先行リフレッシュを行う猶予秒数（デフォルト: 300）
pending_auth_ttl_secs = 600       # CSRF state + PKCE の有効期間（デフォルト: 600、> 0 必須）

[ui]
public_base_url = "https://auth.example.com"  # 必須の http(s) URL（クエリ・フラグメント不可）
title = "OAuth Broker"                        # 任意

[storage]
type = "encrypted_file"           # "encrypted_file" | "file" | "memory"
dir = "/var/lib/oauth-broker/credentials"
key_file = "/var/lib/oauth-broker/storage.key" # または key_env = "OAUTH_BROKER_KEY"

# 1. 静的トークン（環境変数またはファイルから読み込み。インライン記述は不可）
[credentials.internal-api]
type = "static"
token_env = "INTERNAL_API_TOKEN"  # または token_file = "/run/secrets/internal-api"
scheme = "Bearer"                 # 任意（デフォルト: "Bearer"）

# 2. 事前登録済み OAuth 2.1 クライアント
[credentials.google-work]
type = "oauth_static"
auth_server = "https://accounts.google.com"   # または resource、あるいは authorization_endpoint + token_endpoint の明示指定
client_id_env = "GOOGLE_CLIENT_ID"            # または client_id / client_id_file
client_secret_env = "GOOGLE_CLIENT_SECRET"    # 任意。または client_secret_file（パブリック PKCE クライアントでは省略）
scopes = ["openid", "email"]
pkce = true                                   # デフォルト: true
# redirect_uri = "https://auth.example.com/auth/callback" # デフォルト: {ui.public_base_url}/auth/callback

[credentials.google-work.extra_auth_params]
access_type = "offline"
prompt = "consent"

# 3. RFC 9728 / RFC 8414 ディスカバリ + RFC 7591 Dynamic Client Registration を用いる OAuth 2.1
[credentials.notion]
type = "oauth_dcr"
resource = "https://api.example.com/resource"
# auth_server = "https://auth.example.com"    # 任意の上書き指定
scopes = ["read"]
pkce = true                                   # デフォルト: true
client_name = "oauth-broker"                  # 任意（デフォルト: "oauth-broker"）
```

### ストレージバックエンド

| `storage.type`   | フィールド                       | 動作 |
|------------------|----------------------------------|------|
| `encrypted_file` | `dir`、`key_file` XOR `key_env`  | `<dir>/<id>.json` にバージョン付き ChaCha20-Poly1305 エンベロープ（`{"v":1,"nonce":"...","ciphertext":"..."}`）を保存。保存ごとに新規ランダム 96-bit ナンスを生成し、AAD を認証情報 ID に束縛してパーミッション `0600` でアトミック書き込みを行う。鍵は生 32 バイト（ファイルのみ）、64 文字 hex、または 32 バイト base64 に対応。 |
| `file`           | `dir`                            | `<dir>/<id>.json` に平文 JSON を保存。ディレクトリは `0700`、ファイルは `0600` でアトミック書き込み（`create_new`、`sync_all`、`rename`）。 |
| `memory`         | （なし）                         | 揮発性のインメモリマップ（テストやステートレス実行向け）。 |

## NixOS モジュール

この flake は `nixosModules.default`（`nix/module.nix` をインポートし、`services.oauth-broker.package` のデフォルトを本 flake のパッケージに設定）と `overlays.default` をエクスポートします。

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    oauth-broker.url = "github:langify-org/oauth-broker";
  };

  outputs = { nixpkgs, oauth-broker, ... }: {
    nixosConfigurations.gateway = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        oauth-broker.nixosModules.default
        {
          services.oauth-broker = {
            enable = true;
            stateDir = "/var/lib/oauth-broker";
            environmentFile = "/var/lib/oauth-broker/secrets.env";

            ui.publicBaseUrl = "https://auth.example.com";

            storage = {
              type = "encrypted_file";
              keyFile = "/var/lib/oauth-broker/storage.key";
            };

            credentials.google = {
              type = "oauth_static";
              authServer = "https://accounts.google.com";
              clientIdEnv = "GOOGLE_CLIENT_ID";
              clientSecretEnv = "GOOGLE_CLIENT_SECRET";
              scopes = [ "https://www.googleapis.com/auth/drive.readonly" ];
              extraAuthParams = {
                access_type = "offline";
                prompt = "consent";
              };
            };

            caddy = {
              enable = true;
              virtualHost = "http://:8090";
              authTokenEnv = "GATEWAY_BEARER_TOKEN";
              environmentFile = "/var/lib/oauth-broker/caddy.env";

              routes."/google/drive" = {
                credential = "google";
                upstream = "https://www.googleapis.com/drive/v3";
              };

              ui = {
                enable = true;
                virtualHost = "http://:8093";
              };
            };
          };
        }
      ];
    };
  };
}
```

モジュールが提供する主な保証：
- 読み取り専用の `/nix/store/...-oauth-broker.toml`（`/etc/oauth-broker/config.toml` にリンク）を生成し、Nix ビルド時に `oauth-broker check --syntax-only` で検証します。
- 評価時アサーションにより、シークレットファイル系オプションへの `/nix/store/...` パス指定、不正な認証情報 ID、`/token/*` ルートの衝突、および Caddy と `oauth-broker` 間のポート衝突を拒否します。
- ハードニングされた systemd サービス（`UMask = "0077"`、`StateDirectoryMode = "0700"`）の起動前に、`ExecStartPre` で `oauth-broker check --config ...` を実行します。
- `caddy.environmentFile` と `services.oauth-broker.environmentFile` を分離して管理します。

複数プロバイダ（Caddy 背後の Google Workspace、Slack、Notion MCP エンドポイント）の完全なデプロイ例は [`examples/homelab-mcp-gateway.nix`](examples/homelab-mcp-gateway.nix) を参照してください。

## セキュリティモデル

- **シークレットのマスクとゼロ化**：`SecretString` と `EncryptionKey` は `Debug` / `Display` 出力時に常に `[REDACTED]` として表示され、ドロップ時にメモリをゼロ化します。`SecretString` にはデフォルトの `serde::Serialize` を意図的に実装せず、永続化には `src/store.rs` 内の非公開ゼロ化 DTO を使用します。`CredentialStatusView` は構造上シークレットを含みません。
- **設定ファイルおよび Nix ストアへのシークレット非混入**：`config.toml` にはトークン、クライアントシークレット、暗号鍵のインラインフィールドが存在せず、すべてのシークレット参照は実行時の環境変数またはファイルから解決されます。
- **保存時の認証付き暗号化**：`encrypted_file` は ChaCha20-Poly1305 を使用し、書き込みごとに CSPRNG で新規 96-bit ナンスを生成するとともに AAD を認証情報 ID に束縛します。そのため、改ざん・誤った鍵・別 ID へのファイル名変更はいずれも復号エラーとして検出されます。
- **`0600` でのアトミックな永続化**：同一ディレクトリ内に `O_EXCL`（`create_new`）かつモード `0600` でランダム名の一時ファイルを作成して書き込み、`fsync` したうえで `0700` ディレクトリ内へアトミックにリネームします。
- **Singleflight リフレッシュ**：認証情報ごとの非同期ミューテックスとダブルチェックによるストア再読み込みにより、並列の `/token/{cred}` リクエストが発生しても上流へのリフレッシュは最大 1 回に抑え、ローテーション型リフレッシュトークンの競合を防ぎます。
- **OAuth フローの堅牢化**：デフォルトで PKCE S256 を有効化し、厳格な TTL 付きのワンタイム CSPRNG CSRF `state`、`maud` によるコンパイル時自動エスケープ付きの JavaScript 不使用 HTML UI、およびトークン応答への `Cache-Control: no-store` を適用しています。
- **プロキシ分離**：`/token/*` は `ui_listen` 上で一切提供せず、Caddy の仮想ホスト上でも明示的にブロック（`404`）します。上流の `WWW-Authenticate` ヘッダーは除去（`header_down -WWW-Authenticate`）し、上流トークン失効時に下流クライアントが競合する OAuth フローを開始してしまうのを防ぎます。Caddy でのインバウンド Bearer 検証はリクエスト時に `{env.<VAR>}` を評価し、環境変数が未設定または空の場合はフェイルクローズ（`401`）します。

## ライセンス

MIT — [`LICENSE`](LICENSE) を参照してください。
