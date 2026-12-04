# 設定リファレンス

[English](configuration.md) | 日本語

[README](../README.ja.md) に戻る · [アーキテクチャ](architecture.ja.md)

## CLI リファレンス

すべてのサブコマンドは `-c, --config <PATH>` を受け取り、省略時は環境変数 `OAUTH_BROKER_CONFIG` を参照します。
ログレベルは `RUST_LOG` で制御できます（デフォルト: `info`）。

| コマンド | フラグ | 動作 |
|---|---|---|
| `oauth-broker serve` | `-c, --config <PATH>` | シークレットを解決し、`SIGINT`/`SIGTERM` まで両リスナーを実行 |
| `oauth-broker check` | `-c, --config <PATH>`, `--syntax-only` | 設定とシークレットを検証（`--syntax-only` で実行時シークレット参照を省略） |
| `oauth-broker status` | `-c, --config <PATH>`, `--json` | 全認証情報の状態をシークレット抜きで表形式または JSON で出力 |

```bash
export OAUTH_BROKER_CONFIG=/etc/oauth-broker/config.toml

oauth-broker check --syntax-only   # ビルド時に安全実行可（シークレット未読込）
oauth-broker check                 # 構文検証と *_env / *_file の解決
oauth-broker serve                 # token_listen と ui_listen を起動
oauth-broker status --json         # 機械可読な JSON で状態出力
```

`status` は設定済みストレージを開き、`CREDENTIAL`・`KIND`・`STATUS`・`EXPIRES (UTC)`・`REFRESH`（エラー記録がある場合は `ERROR` 列も）を表示します。

## 設定ファイル（`config.toml`）

読み込み時の共通ルール：

- **厳格なスキーマ（`deny_unknown_fields`）**：未定義のキーがあるとパース時点でエラーになります。
- **実行時は読み取り専用**：`oauth-broker` は `config.toml` を書き換えないため、`/nix/store` 上のファイルをそのまま渡せます。
- **認証情報 ID**：`[credentials.<id>]` の `<id>` は `^[a-z0-9][a-z0-9_-]{0,63}$` に一致する必要があります。
- **シークレット参照（`*_env` / `*_file`）**：トークン・クライアントシークレット・暗号鍵のインライン記述フィールドはありません。
  - 必須シークレットは `*_env` と `*_file` の **どちらか 1 つだけ** 指定します。
  - 任意シークレットは **最大 1 つ** 指定できます。
  - 末尾の `\r` / `\n` は自動で除去され、空文字列はエラーになります。
- **`extra_auth_params`**：キーは空文字・前後空白不可で、予約済み OAuth パラメータ（`response_type`、`client_id`、`redirect_uri`、`state`、`code_challenge`、`code_challenge_method`）は上書きできません。

### `[server]`

省略可能なセクションです。すべての項目にデフォルト値があります。

| フィールド | 型 | デフォルト | 制約 |
|---|---|---|---|
| `token_listen` | `SocketAddr` | `"127.0.0.1:8091"` | `ui_listen` と異なるアドレス（ポート `0` 除く） |
| `ui_listen` | `SocketAddr` | `"127.0.0.1:8092"` | `token_listen` と異なるアドレス（ポート `0` 除く） |
| `refresh_margin_secs` | 整数 | `300` | 期限切れ前に先行更新を始める猶予秒数（`>= 0`） |
| `pending_auth_ttl_secs` | 整数 | `600` | 認可待ち `state`/PKCE の有効秒数（`> 0`） |

### `[ui]`

必須セクションです。

| フィールド | 型 | デフォルト | 制約 |
|---|---|---|---|
| `public_base_url` | URL | *(必須)* | ホスト付き `http`/`https`（クエリ・フラグメント不可） |
| `title` | 文字列 | `"OAuth Broker"` | 指定時は空白のみ不可 |

### `[storage]`

必須セクションです。バックエンド種別と鍵形式は [ストレージバックエンド](#ストレージバックエンド) を参照してください。

### `[credentials.<id>]`

任意のマップです（デフォルトは空）。各エントリで `type` に `static`、`oauth_static`、`oauth_dcr` のいずれかを指定します。

#### `type = "static"`

起動時に検証済みの静的 `Authorization` ヘッダーを配布します。

| フィールド | 型 | デフォルト | 制約 |
|---|---|---|---|
| `token_env` | 文字列 | — | `token_env` / `token_file` のどちらか 1 つ |
| `token_file` | パス | — | `token_env` / `token_file` のどちらか 1 つ |
| `scheme` | 文字列 | `"Bearer"` | 有効な HTTP 認証スキーム名 |

#### `type = "oauth_static"`

事前登録済みの OAuth 2.1 クライアント向け設定です。

| フィールド | 型 | デフォルト | 制約 |
|---|---|---|---|
| `auth_server` | URL | — | RFC 8414 / OIDC ディスカバリ用 Issuer URL |
| `resource` | URL | — | 保護リソース URL（RFC 9728 / RFC 8707） |
| `authorization_endpoint` | URL | — | `token_endpoint` とセットで指定 |
| `token_endpoint` | URL | — | `authorization_endpoint` とセットで指定 |
| `client_id` | 文字列 | — | `client_id` / `*_env` / `*_file` から 1 つ |
| `client_id_env` | 文字列 | — | クライアント ID の環境変数名 |
| `client_id_file` | パス | — | クライアント ID のファイルパス |
| `client_secret_env` | 文字列 | — | 任意（`*_env` / `*_file` は最大 1 つ） |
| `client_secret_file` | パス | — | 任意（パブリック PKCE では両方省略） |
| `scopes` | 文字列配列 | `[]` | 認可時に要求するスコープ一覧 |
| `redirect_uri` | URL | `{ui.public_base_url}/auth/callback` | ループバック指定時は UI の手動ペーストに対応 |
| `pkce` | 真偽値 | `true` | PKCE S256 を有効化 |
| `extra_auth_params` | テーブル | `{}` | 認可 URL へ追加するクエリパラメータ |

エンドポイント解決は次の 3 パターンのいずれかを選びます（URL はすべてホスト付き `http`/`https`）。

1. **明示指定**：`authorization_endpoint` と `token_endpoint` を両方設定（`resource` は任意）。片方のみの設定はエラーです。
2. **Issuer 指定**：`auth_server` を設定（`resource` は任意）。
3. **リソース指定**：`resource` を設定し、RFC 9728 -> RFC 8414 の順で探索します。

#### `type = "oauth_dcr"`

RFC 9728 / RFC 8414 ディスカバリと RFC 7591 Dynamic Client Registration を使う設定です。

| フィールド | 型 | デフォルト | 制約 |
|---|---|---|---|
| `resource` | URL | *(必須)* | RFC 9728 探索先および RFC 8707 リソース識別子 |
| `auth_server` | URL | — | Issuer を直接指定（RFC 9728 探索を省略） |
| `scopes` | 文字列配列 | `[]` | 認可時に要求するスコープ一覧 |
| `redirect_uri` | URL | `{ui.public_base_url}/auth/callback` | ループバック指定時は UI の手動ペーストに対応 |
| `pkce` | 真偽値 | `true` | PKCE S256 を有効化 |
| `extra_auth_params` | テーブル | `{}` | 認可 URL へ追加するクエリパラメータ |
| `client_name` | 文字列 | `"oauth-broker"` | DCR 登録名（指定時は空白のみ不可） |

### 設定例

```toml
[server]
token_listen = "127.0.0.1:8091"
ui_listen = "127.0.0.1:8092"
refresh_margin_secs = 300
pending_auth_ttl_secs = 600

[ui]
public_base_url = "https://auth.example.com"
title = "OAuth Broker"

[storage]
type = "encrypted_file"
dir = "/var/lib/oauth-broker/credentials"
key_file = "/var/lib/oauth-broker/storage.key"

[credentials.internal-api]
type = "static"
token_env = "INTERNAL_API_TOKEN"
scheme = "Bearer"

[credentials.google-work]
type = "oauth_static"
auth_server = "https://accounts.google.com"
client_id_env = "GOOGLE_CLIENT_ID"
client_secret_env = "GOOGLE_CLIENT_SECRET"
scopes = ["openid", "email"]
pkce = true

[credentials.google-work.extra_auth_params]
access_type = "offline"
prompt = "consent"

[credentials.notion]
type = "oauth_dcr"
resource = "https://api.example.com/resource"
scopes = ["read"]
client_name = "oauth-broker"
```

## ストレージバックエンド

| `storage.type` | 必須フィールド | 保存形式 | 特性 |
|---|---|---|---|
| `encrypted_file` | `dir`, `key_file` XOR `key_env` | `<dir>/<id>.json`（ChaCha20-Poly1305 v1） | 保存ごとに 96-bit ナンス生成、ID 束縛 AAD、`0600` アトミック書込 |
| `file` | `dir` | `<dir>/<id>.json`（平文 JSON） | `0700` ディレクトリ、`0600` アトミック書込（保存時暗号化なし） |
| `memory` | *(なし)* | インメモリマップ | 揮発性（テスト・ステートレス実行向け） |

補足：

- **暗号鍵の形式**：`key_file` は生 32 バイト・64 文字 hex・32 バイト base64（標準 / URL-safe、パディング有無どちらも可）に対応します。`key_env` は 64 文字 hex または 32 バイト base64 に対応します。
- **アトミック書き込み**：`file` と `encrypted_file` は `0700` ディレクトリを用意し、同ディレクトリ内のランダム名一時ファイル（`O_EXCL` / `0600`）へ書き込み・`fsync` 後にリネームします。

## NixOS モジュール

Flake は次の出力を提供します。

- `nixosModules.default` — `nix/module.nix` をインポートし、`services.oauth-broker.package` のデフォルトを本 flake のパッケージに設定。
- `nixosModules.oauth-broker` — 単体の `nix/module.nix`（`pkgs.oauth-broker` または明示的な `package` 指定が必要）。
- `overlays.default` — `pkgs.oauth-broker` を追加するオーバーレイ。

### オプション構成

| 名前空間 | 役割 | 主なデフォルト |
|---|---|---|
| `services.oauth-broker.*` | 実行ユーザー、状態ディレクトリ、`environmentFile` | `user`/`group = "oauth-broker"`, `stateDir = "/var/lib/oauth-broker"` |
| `services.oauth-broker.server.*` | リスナーアドレス・タイマー設定 | `[server]` と同一（`127.0.0.1:8091`, `:8092`） |
| `services.oauth-broker.ui.*` | 公開ベース URL・画面タイトル | `title = null`（ブローカー既定は `"OAuth Broker"`） |
| `services.oauth-broker.storage.*` | ストレージ方式と鍵参照 | `type = "file"`, `dir = "${stateDir}/credentials"` |
| `services.oauth-broker.credentials.<id>.*` | 認証情報の宣言的定義 | `config.toml` キーの camelCase 版 |
| `services.oauth-broker.caddy.*` | プロキシ vhost・インバウンド認証・ルート定義 | `virtualHost = "http://:8090"`, `stripWwwAuthenticate = true` |
| `services.oauth-broker.caddy.ui.*` | `/`・`/auth/*` 用の Caddy vhost | 既定無効（専用 vhost の分離を推奨） |

### 設定例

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

### モジュールの検証とハードニング

- **ビルド時検証**：読み取り専用の `/nix/store/...-oauth-broker.toml`（`/etc/oauth-broker/config.toml` へリンク）を生成し、Nix ビルド中に `oauth-broker check --syntax-only` を実行します。
- **評価時アサーション**：実行時パス・シークレット系オプションへの `/nix/store/` 指定、不正な認証情報 ID やフィールド組み合わせ、`/token/*` ルート衝突、`extraHeaders` の `Authorization`、未認証ルート（`allowUnauthenticated = true` 指定時を除く）、ワイルドカードポート衝突を拒否します。
- **systemd ハードニング**：`ExecStartPre` で `oauth-broker check --config ...` を実行し、`UMask = "0077"`・`0700` ディレクトリに加えて厳格な隔離（`ProtectSystem = "strict"`、`NoNewPrivileges`、`PrivateTmp`、`MemoryDenyWriteExecute`、ケイパビリティ空）を適用します。
- **Caddy 権限分離**：`caddy.environmentFile` を `services.oauth-broker.environmentFile` と分離し、`/token/*` を `404` で遮断、`{env.<authTokenEnv>}` が未設定または空なら `401` でフェイルクローズします。
- **Caddy プロキシ既定動作**：最長プレフィックス優先でルーティングし、上流の `WWW-Authenticate` を既定で除去、ストリーミング（`flush_interval -1`）を有効にします。
- **CLI の導入**：`services.oauth-broker.package` を `environment.systemPackages` へ追加するため、ホスト上で `oauth-broker status` をすぐ実行できます。

Google Workspace・Slack・Notion を Caddy 配下でまとめて運用する完全な構成例は [`examples/homelab-mcp-gateway.nix`](../examples/homelab-mcp-gateway.nix) を参照してください。
