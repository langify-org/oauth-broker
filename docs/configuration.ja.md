# 設定リファレンス

[English](configuration.md) | 日本語

[README](../README.ja.md) に戻る · [アーキテクチャ](architecture.ja.md)

## CLI リファレンス

すべてのサブコマンドは `-c, --config <PATH>` を受け取り、省略時は環境変数 `OAUTH_BROKER_CONFIG` を参照します。
ログレベルは `RUST_LOG` で制御できます（デフォルト: `info`）。

| コマンド | フラグ | 動作 |
|---|---|---|
| `oauth-broker serve` | `-c, --config <PATH>` | シークレットを解決し、`SIGINT`/`SIGTERM` まで両リスナー（`proxy_listen`・`ui_listen`）を実行 |
| `oauth-broker check` | `-c, --config <PATH>`, `--syntax-only` | 設定・ルート・シークレットを検証（`--syntax-only` は実行時 env/file 参照を省略） |
| `oauth-broker status` | `-c, --config <PATH>`, `--json` | 全認証情報の状態をシークレット抜きで表形式または JSON で出力 |

```bash
export OAUTH_BROKER_CONFIG=/etc/oauth-broker/config.toml

oauth-broker check --syntax-only   # ビルド時に安全実行可（シークレット未読込）
oauth-broker check                 # 構文・ルート検証と *_env / *_file の解決
oauth-broker serve                 # proxy_listen と ui_listen を起動
oauth-broker status                # 人間向けの表形式で状態出力
oauth-broker status --json         # 機械可読な JSON で状態出力
```

`status` はリスナーを起動せず設定済みストレージのみを開き、`CREDENTIAL`・`KIND`・`STATUS`・`EXPIRES (UTC)`・`REFRESH`（エラー記録がある場合は `ERROR` 列も）を表示します。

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
| `proxy_listen` | `SocketAddr` | `"127.0.0.1:8090"` | `ui_listen` と異なるアドレス（ポート `0` 除く） |
| `ui_listen` | `SocketAddr` | `"127.0.0.1:8092"` | `proxy_listen` と異なるアドレス（ポート `0` 除く） |
| `refresh_margin_secs` | 整数 | `300` | 期限切れ前に先行更新を始める猶予秒数（`>= 0`） |
| `pending_auth_ttl_secs` | 整数 | `600` | 認可待ち `state`/PKCE の有効秒数（`> 0`） |

`proxy_listen` は未認証の `GET /_healthz`・`GET /healthz` と認証付きリバースプロキシを提供し、`ui_listen` は `/`・`/auth/*` で JavaScript 不使用の運用 UI を提供します。どちらにも `/token/*` は存在しません。

### `[proxy]`

必須セクションです（フェイルクローズ）。

| フィールド | 型 | デフォルト | 制約 |
|---|---|---|---|
| `auth_token_env` | 文字列 | — | `auth_token_env` / `auth_token_file` / `allow_unauthenticated = true` から 1 つ |
| `auth_token_file` | パス | — | インバウンド認証用 Bearer トークンのファイルパス |
| `allow_unauthenticated` | 真偽値 | `false` | インバウンド認証を明示的に無効化（`auth_token_*` と併用不可） |
| `connect_timeout_secs` | 整数 | `10` | 上流への TCP/TLS 接続タイムアウト秒数（`> 0`） |
| `request_timeout_secs` | 整数 | *(なし)* | 上流リクエスト全体のタイムアウト秒数（`> 0`、長期 SSE では省略） |
| `strip_www_authenticate` | 真偽値 | `true` | 上流レスポンスの `WWW-Authenticate` ヘッダーを既定で除去 |

動作のポイント：

- **フェイルクローズなインバウンド認証**：3 つの認証指定をすべて省略した場合や、`allow_unauthenticated = true` とトークン参照を併用した場合は検証エラーになります。Bearer 照合は定数時間で行われ、重複した `Authorization` ヘッダーも拒否します。
- **ストリーミング HTTPS 転送**：リクエスト・レスポンス本文を逐次ストリーミング転送（SSE 対応）し、`rustls` を使用して RFC 9110 の hop-by-hop ヘッダーを除去します。また HTTP リダイレクト追従を無効化し、注入済み `Authorization` ヘッダーがリダイレクト先へ漏れるのを防ぎます。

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

起動時に検証済みの静的 `Authorization` ヘッダーを上流リクエストへ注入します。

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

### `[routes."<prefix>"]`

任意のマップです（デフォルトは空）。パスセグメント境界で最長プレフィックス一致を行い、クエリ文字列を保持したまま `upstream` へ転送します。複数ルートで 1 つの認証情報を共有できます（N:1）。

| フィールド | 型 | デフォルト | 制約 |
|---|---|---|---|
| `credential` | 文字列 | *(必須)* | `[credentials]` に定義済みの ID を指定 |
| `upstream` | URL | *(必須)* | ホスト付き `http`/`https`（userinfo・クエリ・フラグメント不可） |
| `extra_headers` | テーブル | `{}` | 上流へ付与する静的・非シークレットヘッダー（クライアント値を上書き） |
| `strip_www_authenticate` | 真偽値 | `[proxy].strip_www_authenticate` | ルート単位の `WWW-Authenticate` 除去オーバーライド |

ルートの検証ルール：

- **プレフィックス（`<prefix>`）**：`/` 始まり・末尾 `/` 不可（`"/"` 除く）・`//`/`.`/`..`/`?`/`#`/`\`・空白・制御文字を含められず、予約済みヘルスエンドポイント（`/_healthz`・`/healthz` および配下）とも重複できません。
- **`extra_headers`**：有効かつ前後空白のない HTTP ヘッダー名を指定し、`Authorization`・`Host`・`Content-Length` および hop-by-hop ヘッダー（`Connection`、`Keep-Alive`、`Proxy-Authenticate`、`Proxy-Authorization`、`Proxy-Connection`、`TE`、`Trailer`、`Transfer-Encoding`、`Upgrade`）は指定できません。

### 設定例

```toml
[server]
proxy_listen = "127.0.0.1:8090"
ui_listen = "127.0.0.1:8092"
refresh_margin_secs = 300
pending_auth_ttl_secs = 600

[proxy]
auth_token_env = "GATEWAY_BEARER_TOKEN"
connect_timeout_secs = 10
strip_www_authenticate = true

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
scopes = [
  "https://www.googleapis.com/auth/drive.readonly",
  "https://www.googleapis.com/auth/gmail.readonly",
]
pkce = true

[credentials.google-work.extra_auth_params]
access_type = "offline"
prompt = "consent"

[credentials.notion]
type = "oauth_dcr"
resource = "https://api.example.com/resource"
scopes = ["read"]
client_name = "oauth-broker"

[routes."/internal"]
credential = "internal-api"
upstream = "https://internal.example.com/v1"
extra_headers = { "X-Forwarded-Service" = "internal-api" }

[routes."/google/drive"]
credential = "google-work"
upstream = "https://www.googleapis.com/drive/v3"

[routes."/google/gmail"]
credential = "google-work"
upstream = "https://gmail.googleapis.com/gmail/v1"
strip_www_authenticate = false

[routes."/notion"]
credential = "notion"
upstream = "https://api.example.com/resource"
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
| `services.oauth-broker.*` | 実行ユーザー/グループ、状態ディレクトリ、単一 `environmentFile` | `user`/`group = "oauth-broker"`, `stateDir = "/var/lib/oauth-broker"` |
| `services.oauth-broker.server.*` | リスナーアドレス・タイマー設定 | `proxyListen = "127.0.0.1:8090"`, `uiListen = "127.0.0.1:8092"` |
| `services.oauth-broker.proxy.*` | インバウンド Bearer 認証・タイムアウト・`WWW-Authenticate` 除去 | `allowUnauthenticated = false`, `connectTimeoutSecs = 10`, `stripWwwAuthenticate = true` |
| `services.oauth-broker.ui.*` | 公開ベース URL・画面タイトル | `title = "OAuth Broker"` |
| `services.oauth-broker.storage.*` | ストレージ方式と鍵参照 | `type = "file"`, `dir = "${stateDir}/credentials"` |
| `services.oauth-broker.credentials.<id>.*` | 認証情報の宣言的定義 | `[credentials.<id>]` の camelCase 版 |
| `services.oauth-broker.routes."<prefix>".*` | 最長プレフィックスのリバースプロキシルート | `extraHeaders = {}`, `stripWwwAuthenticate = null`（`proxy` を継承） |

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

            server = {
              proxyListen = "0.0.0.0:8090";
              uiListen = "127.0.0.1:8092";
            };

            proxy = {
              authTokenEnv = "GATEWAY_BEARER_TOKEN";
              connectTimeoutSecs = 10;
              stripWwwAuthenticate = true;
            };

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

            routes."/google/drive" = {
              credential = "google";
              upstream = "https://www.googleapis.com/drive/v3";
            };
          };
        }
      ];
    };
  };
}
```

### モジュールの検証とハードニング

- **ビルド時検証**：読み取り専用の `/nix/store/...-oauth-broker.toml`（`/etc/oauth-broker/config.toml` へリンク）を生成し、Nix ビルド中に `oauth-broker check --config ... --syntax-only` を実行します。
- **評価時アサーション**：実行時パス・シークレット系オプションへの `/nix/store/` 指定、`proxyListen == uiListen` の重複、フェイルクローズな `proxy` 認証指定の不備、空白のみの `ui.title`、不正なストレージ・認証情報設定や ID、不正または `/healthz`・`/_healthz` と衝突するルートプレフィックス、不正な上流 URL、未定義の認証情報参照を拒否します。
- **単一 `environmentFile` と TLS エッジ**：ゲートウェイ認証と上流向けシークレットを 1 つの systemd `EnvironmentFile` から読み込みます。`uiListen` は `127.0.0.1` に留め、Tailscale Serve など任意のエッジで HTTPS 公開する運用を想定しています。
- **systemd ハードニング**：`Type = "exec"` と `ExecStartPre` の `oauth-broker check --config ...` に加え、`UMask = "0077"`・`0700` ディレクトリ、上書き可能（`lib.mkDefault`）な厳格隔離（`ProtectSystem = "strict"`、`NoNewPrivileges`、`PrivateTmp`、`PrivateDevices`、`MemoryDenyWriteExecute`、ケイパビリティ空）を適用します。
- **CLI の導入**：`services.oauth-broker.package` を `environment.systemPackages` へ追加するため、ホスト上で `oauth-broker status` をすぐ実行できます。

Google Workspace・Slack・Notion をまとめて運用する完全な NixOS ゲートウェイ構成例は [`examples/homelab-mcp-gateway.nix`](../examples/homelab-mcp-gateway.nix) を参照してください。
