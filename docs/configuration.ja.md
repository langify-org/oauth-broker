# 設定リファレンス

[English](configuration.md) | 日本語

[README](../README.ja.md) に戻る · [アーキテクチャ](architecture.ja.md)

## CLI リファレンス

どちらのサブコマンドも `-c, --config <PATH>` を受け取り、省略時は `OAUTH_BROKER_CONFIG` を参照します。
ログレベルは `RUST_LOG` で制御します（既定: `info`）。
相対パスのシークレットファイルは、設定されていれば `$CREDENTIALS_DIRECTORY`（systemd `LoadCredential=`）基準で解決されます。

| コマンド | フラグ | 動作 |
|---|---|---|
| `oauth-broker serve` | `-c, --config <PATH>` | `broker-core` 内でシークレット読込と AEAD Vault 開封を行い、`SIGINT`/`SIGTERM` まで両リスナーを実行（最大 10 秒ドレイン）。 |
| `oauth-broker check` | `-c, --config <PATH>`, `--offline` | TOML 構文と不変条件を検証。`--offline` なしの場合は `vault.lock` を取らずに `storage.dir`（存在時）と全シークレットファイルの存在・可読・サイズ（`64 KiB` 以下）も非破壊で確認。 |

```bash
export OAUTH_BROKER_CONFIG=/etc/oauth-broker/config.toml

oauth-broker check --offline   # ビルド時安全（シークレット・Vault に一切触れない）
oauth-broker check             # シークレットファイルの存在・サイズ確認を含む起動前チェック
oauth-broker serve             # proxy_listen と ui_listen を起動
```

## 設定ファイル（`config.toml`）

`config.rs` と `broker_core::validate_spec` が共通で強制するルール：

- **厳格スキーマ（`deny_unknown_fields`）**: 未定義キーはすべてパースエラーになります。
- **読み取り専用・ファイル参照のみ**: `config.toml` への書き戻しはなく、インライン記述や環境変数によるシークレット指定はありません。シークレットファイル上限は `64 KiB`、テキストトークンは末尾 `\r`/`\n` を除去し空値を拒否します。
- **識別子**: `[clients.<name>]` の `<name>` と `[credentials.<id>]` の `<id>` は `[a-zA-Z0-9_-]{1,64}` に一致する必要があります。
- **型付き URL**: `OutboundUrl`（`upstream`・`auth_server`・`resource`・明示エンドポイント）は `https://` またはループバック IP リテラル（`http://127.0.0.1`、`http://[::1]`）のみ許可し、`http://localhost`・userinfo・フラグメントを拒否します。`RedirectUrl`（`redirect_uri`）は RFC 8252 の `http://localhost` も許可します。

### `[server]`

省略可能なセクションです。すべての項目に既定値があります。

| フィールド | 型 | 既定値 | 制約 |
|---|---|---|---|
| `proxy_listen` | `SocketAddr` | `"127.0.0.1:8090"` | `ui_listen` と異なるアドレス |
| `ui_listen` | `SocketAddr` | `"127.0.0.1:8092"` | `proxy_listen` と異なるアドレス |
| `refresh_margin_secs` | 整数 | `300` | 先行リフレッシュ猶予秒数（`>= 1`、上限 `lifetime / 2`） |
| `pending_auth_ttl_secs` | 整数 | `600` | 認可待ち `state`/PKCE の有効秒数（`>= 30`） |
| `connect_timeout_secs` | 整数 | `10` | 上流 TCP/TLS 接続タイムアウト秒数（`>= 1`） |
| `max_concurrent_proxy_requests` | 整数 | `256` | プロキシ同時処理リクエスト上限（`>= 1`） |

### `[storage]`

必須セクションです（XChaCha20-Poly1305 AEAD Vault 固定、平文・メモリモードなし）。

| フィールド | 型 | 既定値 | 制約 |
|---|---|---|---|
| `dir` | パス | *(必須、NixOS 既定: `"${stateDir}/vault"`)* | `state.sealed` と `vault.lock` を置くディレクトリパス（空不可、`0700`、非シンボリックリンク） |
| `key_file` | `SecretPath` | *(必須)* | `storage.dir` 外に配置すること。生 32 バイト・64 文字 hex・43/44 文字 base64/base64url に対応 |

### `[ui]`

必須セクションです（フェイルクローズ認証）。

| フィールド | 型 | 既定値 | 制約 |
|---|---|---|---|
| `public_base_url` | `PublicBaseUrl` | *(必須)* | `https://` またはループバック IP の `http://`（`http://localhost`・クエリ・フラグメント不可） |
| `title` | 文字列 | `"OAuth Broker"` | 空白のみ不可 |
| `operator_token_file` | `SecretPath` | — | `allow_unauthenticated = true` と排他（`16` バイト以上） |
| `allow_unauthenticated` | 真偽値 | `false` | `operator_token_file` と排他（`server.ui_listen` がループバック時のみ許可） |

### `[clients.<name>]`

1 件以上必須のマップです。プロキシクライアントごとの認証トークンと最小権限ルートを定義します。

| フィールド | 型 | 既定値 | 制約 |
|---|---|---|---|
| `token_file` | `SecretPath` | *(必須)* | 受信プロキシ Bearer トークン（`32` バイト以上） |
| `routes` | 文字列配列 | *(必須)* | `["*"]`（ワイルドカード、個別プレフィックスと併用不可）または定義済みルートプレフィックスの非空配列 |

### `[credentials.<id>]`

上流向け認証情報のマップです。`type` に `static`・`oauth_static`・`oauth_dcr` のいずれかを指定します。

#### `type = "static"`

起動時に検証済みの静的ヘッダー（`InjectAs { header, prefix }`）を注入します。

| フィールド | 型 | 既定値 | 制約 |
|---|---|---|---|
| `token_file` | `SecretPath` | *(必須)* | 非空の UTF-8 シークレットファイル |
| `header` | 文字列 | `"Authorization"` | 有効な HTTP ヘッダー名（`Host`・`Content-Length`・hop-by-hop は禁止） |
| `prefix` | 文字列 | `"Authorization"` 時は `"Bearer "`、それ以外は `""` | シークレット先頭に付与する有効なヘッダー値プレフィックス |

#### `type = "oauth_static"` と `type = "oauth_dcr"`

PKCE `S256` は常に必須で設定項目はありません。
エンドポイント指定は次の 3 モードから **ちょうど 1 つ** を選びます。

1. `auth_server = "<OutboundUrl>"` — 対話ログイン時に RFC 8414 / OIDC ディスカバリを実行。
2. `resource = "<OutboundUrl>"` — RFC 9728 保護リソース探索（RFC 8707 `resource` パラメータ付与）。`oauth_static` で `client_secret_file` 指定時は**禁止**。
3. 明示指定 — `auth_url` + `token_url` + 任意の `revocation_url` + 任意の `registration_url`（`oauth_dcr` では**必須**）。別名 `authorization_endpoint`・`token_endpoint`・`revocation_endpoint`・`registration_endpoint` も受理。

| フィールド | 型 | 対象 | 既定値・制約 |
|---|---|---|---|
| `client_id` | 文字列 | `oauth_static` | 必須・空白のみ不可 |
| `client_secret_file` | `SecretPath` | `oauth_static` | 任意（パブリック PKCE では省略、`resource` と併用不可） |
| `client_name` | 文字列 | `oauth_dcr` | 既定 `"oauth-broker"`・空白のみ不可 |
| `scopes` | 文字列配列 | 両方 | 既定 `[]`（空文字・空白文字不可） |
| `redirect_uri` | `RedirectUrl` | 両方 | 既定 `{ui.public_base_url}/auth/callback/{id}`。指定時は UI の手動ペーストモードを有効化 |
| `extra_auth_params` | テーブル | 両方 | 既定 `{}`。`response_type`・`client_id`・`redirect_uri`・`state`・`code_challenge`・`code_challenge_method`・`scope`・`resource` は指定不可 |

### `[routes."<prefix>"]`

1 件以上必須のマップです。パスセグメント境界で最長一致し、1 つの認証情報を複数ルートで共有（N:1）できます。

| フィールド | 型 | 既定値 | 制約 |
|---|---|---|---|
| `credential` | 文字列 | *(必須)* | `[credentials]` に定義済みの ID |
| `upstream` | `OutboundUrl` | *(必須)* | 転送先ベース URL（クエリ文字列を保持してプレフィックス置換） |
| `extra_headers` | テーブル | `{}` | 静的・非シークレットヘッダー（`Host`・`Authorization`・`Cookie`・`Content-Length`・hop-by-hop、および対象認証情報の `InjectAs.header` と重複する名前は禁止） |

`<prefix>` は `/` 始まり・末尾 `/` 不可（`"/"` 除く）・`..` / `//` / `\` / `?` / `#` / 空白 / 制御文字を含められず、予約済み `/healthz`（および配下）とも重複できません。

### 完全な `config.toml` 例

```toml
[server]
proxy_listen = "127.0.0.1:8090"
ui_listen = "127.0.0.1:8092"

[storage]
dir = "/var/lib/oauth-broker/vault"
key_file = "storage.key"

[ui]
public_base_url = "https://auth.example.com"
title = "Example Broker"
operator_token_file = "operator.token"

[clients.worker]
token_file = "worker.token"
routes = ["/static", "/google/drive", "/dcr"]

[credentials.api-key]
type = "static"
token_file = "api-key.token"
header = "X-API-Key"
prefix = ""

[credentials.google]
type = "oauth_static"
auth_server = "https://accounts.google.com"
client_id = "your-client-id.apps.googleusercontent.com"
client_secret_file = "google.client_secret"
scopes = ["https://www.googleapis.com/auth/drive.readonly"]
extra_auth_params = { access_type = "offline", prompt = "consent" }

[credentials.dcr-api]
type = "oauth_dcr"
resource = "https://api.example.com/v1"
client_name = "oauth-broker"

[routes."/static"]
credential = "api-key"
upstream = "https://static.example.com/api"
extra_headers = { "X-Forwarded-Service" = "api-key" }

[routes."/google/drive"]
credential = "google"
upstream = "https://www.googleapis.com/drive/v3"

[routes."/dcr"]
credential = "dcr-api"
upstream = "https://api.example.com/v1"
```

## HTTP エンドポイント

| リスナー | エンドポイント | 認証・保護 | 動作 |
|---|---|---|---|
| `proxy_listen` | `GET /healthz` | なし | `200 OK` JSON `{"status":"ok"}` |
| `proxy_listen` | `/*` | クライアント Bearer + ルート許可リスト | ストリーミング転送（`401` 受信認証のみ、`403` 権限外、`405` `TRACE`/`CONNECT`、`503` 未ログイン／ストリーム更新中、`502` 上流エラー／3xx／401） |
| `ui_listen` | `GET /healthz` | なし | `200 OK` JSON `{"status":"ok"}` |
| `ui_listen` | `GET /api/status` | `Host` +（セッション Cookie または運用者 Bearer、または無認証ループバック） | `200 OK` シークレット抜き JSON（`credentials[]`: `id`・`kind`・`routes`・`state`・`expires_at`・`has_refresh_token`・`has_dcr_registration`・`pinned_endpoints`・`last_error`・`backoff_active`・`manual_paste`） |
| `ui_listen` | `GET /login`, `POST /login`, `POST /logout` | `Host`（`POST` は `Origin`/`Sec-Fetch-Site` も必須） | 運用者ログイン（60 秒 10 回失敗で制限）、30 日有効 HMAC セッション Cookie（HTTPS 時は `__Host-ob_session`）発行 |
| `ui_listen` | `GET /` | `Host` + ブラウザセッション | ゼロ JS の HTML ダッシュボード |
| `ui_listen` | `POST /auth/start/{id}` | `Host` + `Origin` + セッション | 対話ディスカバリ・確認画面（初回／変更時）・DCR・フロー Cookie 発行とリダイレクト（または手動ペースト画面） |
| `ui_listen` | `GET /auth/callback/{id}` | `Host` + セッション + フロー Cookie | OAuth 2.1 コールバック（PKCE S256・RFC 9207 `iss`・Vault 永続化） |
| `ui_listen` | `POST /auth/paste/{id}` | `Host` + `Origin` + セッション + フロー Cookie | ループバック `redirect_uri` 用のコールバック URL / クエリ手動貼付 |
| `ui_listen` | `POST /auth/revoke/{id}` | `Host` + `Origin` + セッション | Stage 3 グラント失効（Stage 1 エンドポイント・Stage 2 DCR 登録は保持） |

## NixOS モジュール

Flake 出力: `nixosModules.default`（`package` を自動設定）、`nixosModules.oauth-broker`（単体 `nix/module.nix`）、`overlays.default`、`packages.default`、`checks.{package,nixos-module}`。

| オプション | 型 | 既定値 | 役割 |
|---|---|---|---|
| `services.oauth-broker.enable` | bool | `false` | デーモンと systemd ユニットを有効化 |
| `services.oauth-broker.package` | package | `pkgs.oauth-broker` | `oauth-broker` パッケージ |
| `services.oauth-broker.user` / `group` | string | `"oauth-broker"` | 専用システムユーザー・グループ |
| `services.oauth-broker.uid` / `gid` | int \| null | `null` | 永続ボリューム向け固定 UID/GID（既定ユーザー／グループ時のみ有効） |
| `services.oauth-broker.stateDir` | string | `"/var/lib/oauth-broker"` | 永続状態ディレクトリ（`0700`、`/nix/store` 外） |
| `services.oauth-broker.credentials` | `attrsOf path` | `{}` | 認証情報名 → ホストパスのマップ（systemd `LoadCredential=` 出力） |
| `services.oauth-broker.encryptedCredentials` | `attrsOf path` | `{}` | 認証情報名 → ホストパスのマップ（`LoadCredentialEncrypted=` 出力） |
| `services.oauth-broker.openFirewall` | bool | `false` | `proxy_listen` の TCP ポートのみ開放（`ui_listen` は非開放） |
| `services.oauth-broker.settings` | RFC 42 TOML | `{}` | `/etc/oauth-broker/config.toml` へ出力するフリーフォーム TOML（`storage.dir` 既定値は `"${stateDir}/vault"`） |

モジュールの保護機能：

- **ビルド時検証**: `/etc/oauth-broker/config.toml` 生成時に `oauth-broker check --config ... --offline` を実行します。
- **評価時アサーション**: `credentials`・`encryptedCredentials`・`stateDir`・`storage.dir`・全 `*_file` への `/nix/store/` 指定や Nix パスリテラル、および `storage.dir` 内への `storage.key_file` 配置を拒否します。
- **systemd ハードニング**: `Type = "exec"`、`UMask = "0077"`、`0700` の `tmpfiles`/`StateDirectory`、`ReadWritePaths = [ storage.dir ]`、上書き可能（`lib.mkDefault`）な厳格隔離（`LimitCORE = 0`、`ProtectProc = "invisible"`、`ProtectSystem = "strict"`、`MemoryDenyWriteExecute = true`、`CapabilityBoundingSet = ""`、システムコール制限）を適用します。

複数プロバイダの完全な NixOS 構成例（利用例として MCP サーバを仲介）は [`examples/homelab-mcp-gateway.nix`](../examples/homelab-mcp-gateway.nix) を参照してください。
