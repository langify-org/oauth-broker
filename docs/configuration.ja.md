# 設定リファレンス

[English](configuration.md) | 日本語

[README](../README.ja.md) に戻る · [アーキテクチャ](architecture.ja.md)

## CLI リファレンス

どちらのサブコマンドも `-c, --config <PATH>` を受け取り、省略時は `OAUTH_BROKER_CONFIG` を参照します。
ログレベルは `RUST_LOG` で制御します（既定: `info`）。
相対パスのシークレットファイルは、設定されていれば `$CREDENTIALS_DIRECTORY`（systemd `LoadCredential=`）基準で解決されます。

| コマンド | フラグ | 動作 |
|---|---|---|
| `oauth-broker serve` | `-c, --config <PATH>` | `broker-core` 内でシークレット読込と AEAD Vault 開封を行い、`SIGINT`/`SIGTERM` まで両リスナーを実行（HTTP 停止待機 10 秒、続けて `ShutdownHandle::drain` で進行中リフレッシュ完了を最大 15 秒待機）。 |
| `oauth-broker check` | `-c, --config <PATH>`, `--offline` | TOML を `Spec<Parsed>` へ直接デシリアライズして不変条件を検証。`--offline` なしの場合は `vault.lock` を取得せず `Spec::check_secret_files` で `storage.dir`（存在時）・Vault 鍵形式・運用者／クライアントトークン（32 バイト以上・クライアント重複禁止）・各シークレットファイル可読性（64 KiB 以下）を非破壊で確認。 |

```bash
export OAUTH_BROKER_CONFIG=/etc/oauth-broker/config.toml

oauth-broker check --offline   # ビルド時安全（シークレット・Vault に一切触れない）
oauth-broker check             # シークレットファイルの存在・妥当性確認を含む起動前チェック
oauth-broker serve             # proxy_listen と ui_listen を起動
```

## 設定ファイル（`config.toml`）

`Spec<Parsed>` デシリアライズと `Spec::validate` が強制する全体ルール：

- **厳格スキーマ（`deny_unknown_fields` / `DenyUnknown`）**: フラット化された OAuth 認証情報テーブルを含め、未定義キーはすべてパースエラーになります。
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
| `pending_auth_ttl_secs` | 整数 | `600` | 認可待ち `state`/PKCE の有効秒数（`30..=3600`） |
| `connect_timeout_secs` | 整数 | `10` | 上流 TCP/TLS 接続タイムアウト秒数（`>= 1`） |
| `max_concurrent_proxy_requests` | 整数 | `256` | プロキシ同時処理リクエスト上限（`>= 1`、`PermitBody` で SSE ストリーム全体を通じて保持） |

### `[storage]`

必須セクションです（XChaCha20-Poly1305 AEAD Vault 固定、平文・メモリモードなし）。

| フィールド | 型 | 既定値 | 制約 |
|---|---|---|---|
| `dir` | パス | *(必須、NixOS 既定: `"${stateDir}/vault"`)* | `state.sealed`（`0600`、`OBV1` v2）と `vault.lock`（`0600`）を置く非シンボリックリンクの `0700` ディレクトリ |
| `key_file` | `SecretPath` | *(必須)* | `storage.dir` 外に配置すること。生 32 バイト・64 文字 hex・43/44 文字 base64/base64url に対応 |

### `[ui]`

必須セクションです（フェイルクローズ認証）。

| フィールド | 型 | 既定値 | 制約 |
|---|---|---|---|
| `public_base_url` | `PublicBaseUrl` | *(必須)* | `https://` またはループバック IP の `http://`（`http://localhost`・クエリ・フラグメント不可）。サブパス（例: `https://auth.example.com/broker`）指定時は UI をその配下にマウントし、`/healthz` はルート・サブパス双方で応答 |
| `title` | 文字列 | `"OAuth Broker"` | 空白のみ不可 |
| `operator_token_file` | `SecretPath` | — | `allow_unauthenticated = true` と排他（`32` バイト以上。ファイル更新後の再起動で全既存セッション Cookie を自動失効） |
| `allow_unauthenticated` | 真偽値 | `false` | `operator_token_file` と排他（`server.ui_listen` がループバック **かつ** `ui.public_base_url` がループバック HTTP `http://127.0.0.1...` / `http://[::1]...` の場合のみ許可） |

### `[clients.<name>]`

1 件以上必須のマップです。プロキシクライアントごとの認証トークンと最小権限ルートを定義します。

| フィールド | 型 | 既定値 | 制約 |
|---|---|---|---|
| `token_file` | `SecretPath` | *(必須)* | 受信プロキシ Bearer トークン（`32` バイト以上、クライアント間の重複トークンは起動時に拒否） |
| `routes` | 文字列配列 | *(必須)* | `["*"]`（ワイルドカード、個別プレフィックスと併用不可）または定義済みルートプレフィックスの非空配列 |

### `[credentials.<id>]`

上流向け認証情報のマップです。`type` に `static`・`oauth_static`・`oauth_dcr` のいずれかを指定します。
Vault レコードは `binding_hash`（認証情報設定・実効 `redirect_uri`・`extra_auth_params` の SHA-256）で設定に紐づいており、これらを変更すると該当認証情報の古いキャッシュのみ無効化され、無関係なレコードはディスク上に保持されます。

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
3. 明示指定 — `auth_url` + `token_url` + 任意の `revocation_url` + 任意の `registration_url`（`oauth_dcr` では**必須**、`oauth_static` では**禁止**）。別名 `authorization_endpoint`・`token_endpoint`・`revocation_endpoint`・`registration_endpoint` も受理。

| フィールド | 型 | 対象 | 既定値・制約 |
|---|---|---|---|
| `client_id` | 文字列 | `oauth_static` | 必須・空白のみ不可 |
| `client_secret_file` | `SecretPath` | `oauth_static` | 任意（パブリック PKCE では省略、`resource` と併用不可） |
| `client_name` | 文字列 | `oauth_dcr` | 既定 `"oauth-broker"`・空白のみ不可 |
| `scopes` | 文字列配列 | 両方 | 既定 `[]`（空文字・空白・制御文字不可） |
| `redirect_uri` | `RedirectUrl` | 両方 | 既定 `{ui.public_base_url}/auth/callback/{id}`。指定時は UI の手動ペーストモードを有効化 |
| `extra_auth_params` | テーブル | 両方 | 既定 `{}`（`binding_hash` に含まれる）。`response_type`・`client_id`・`redirect_uri`・`state`・`code_challenge`・`code_challenge_method`・`scope`・`resource` は指定不可 |

### `[routes."<prefix>"]`

1 件以上必須のマップです。パスセグメント境界で最長一致し、1 つの認証情報を複数ルートで共有（N:1）できます。

| フィールド | 型 | 既定値 | 制約 |
|---|---|---|---|
| `credential` | 文字列 | *(必須)* | `[credentials]` に定義済みの ID |
| `upstream` | `OutboundUrl` | *(必須)* | 転送先ベース URL（`CleanPath` 検証済み・クエリ文字列不可。末尾スラッシュとリクエスト側クエリ文字列を保持してプレフィックス置換） |
| `extra_headers` | テーブル | `{}` | 静的・非シークレットヘッダー（`Host`・`Authorization`・`Cookie`・`Content-Length`・hop-by-hop、および対象認証情報の `InjectAs.header` と重複する名前は禁止） |

`<prefix>` は `/` 始まり・末尾 `/` 不可（`"/"` 除く）・`CleanPath` 適合（RFC 3986 非予約文字の `%xx` を正規化し、`//`・`.`・`..`・`%2e%2e`・`..;`・`\`・`%2f`・`%5c`・`%00`・`?`・`#`・空白・制御文字を拒否）とし、予約済み `/healthz`（および配下）とは重複できません。非ドットのマトリクスパラメータ（例: `;v=1`）はそのまま保持されるため、上流がパスセグメントのマトリクスパラメータを除去する環境では入れ子ルートプレフィックスのみに ACL 隔離を依存させないでください。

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

`ui.public_base_url` にサブパス（例: `/broker`）がある場合、全 UI と `/api/status` はその配下にマウントされ、`/healthz` は `/healthz` と `{base_path}/healthz` の双方で応答します。

| リスナー | エンドポイント | 認証・保護 | 動作 |
|---|---|---|---|
| `proxy_listen` | `GET /healthz` | なし | `200 OK` JSON `{"status":"ok"}` |
| `proxy_listen` | `/*` | ルーティング前クライアント Bearer + ルート許可リスト | ストリーミング転送（`401` 受信認証のみ、`400` 不正 `CleanPath`、`403` 権限外、`404` 未一致ルート、`405` `TRACE`/`CONNECT`、`304` 透過、`503` 未ログイン／ストリーム更新中／同時上限、`502` 上流エラー／`301`–`308` リダイレクト／未回復 `401`） |
| `ui_listen` | `GET /healthz` | なし | `200 OK` JSON `{"status":"ok"}` |
| `ui_listen` | `GET /api/status` | `Host` +（セッション Cookie、先照合 `AuthGate` 経由の運用者 Bearer、または無認証ループバック） | `200 OK` シークレット抜き JSON（制限超過時 `429` + `Retry-After: 60`、`credentials[]`: `id`・`kind`・`routes`・`state`・`expires_at`・`has_refresh_token`・`has_dcr_registration`・`pinned_endpoints`・`last_error`・`backoff_active`・`manual_paste`） |
| `ui_listen` | `GET /login`, `POST /login` | `Host`（`POST` は `Origin`/`Sec-Fetch-Site` 必須） | 運用者ログイン（失敗ウィンドウ判定より先に定数時間照合 + 60 秒 10 回失敗で制限）、30 日有効の失効可能セッション Cookie（HTTPS 時は `__Host-broker_session`、ループバック HTTP 時は `broker_session`）を発行 |
| `ui_listen` | `POST /logout` | `Host` + `Origin`/`Sec-Fetch-Site` | 加算した `session_epoch` を先に Vault へ原子的に永続化してからメモリ上の `AuthGate` を更新（**すべての**既存セッションを永続的に失効）し、Vault エラー時でもブラウザ Cookie を必ず破棄（`Max-Age=0`） |
| `ui_listen` | `GET /` | `Host` + ブラウザセッション | ゼロ JS の HTML ダッシュボード |
| `ui_listen` | `POST /auth/start/{id}` | `Host` + `Origin`/`Sec-Fetch-Site` + セッション | 対話ディスカバリ・確認画面（初回／変更時）・DCR・フロー Cookie（HTTPS 時は `__Host-broker_flow`、ループバック HTTP 時は `broker_flow`、15 分 TTL・再利用時延長）発行とリダイレクト（または手動ペースト画面） |
| `ui_listen` | `GET /auth/callback/{id}` | `Host` + セッション + フロー Cookie | OAuth 2.1 コールバック（PKCE S256・厳格 RFC 9207 `iss`・Vault 永続化） |
| `ui_listen` | `POST /auth/paste/{id}` | `Host` + `Origin`/`Sec-Fetch-Site` + セッション + フロー Cookie | ループバック `redirect_uri` 用のコールバック URL / クエリ手動貼付 |
| `ui_listen` | `POST /auth/revoke/{id}` | `Host` + `Origin`/`Sec-Fetch-Site` + セッション | Stage 3 グラント失効 + RFC 7009 ベストエフォート（Stage 1 エンドポイント・Stage 2 DCR 登録は保持） |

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
| `services.oauth-broker.openFirewall` | bool | `false` | `proxy_listen` の TCP ポートのみ開放（`ui_listen` は非開放。Tailnet／ループバック束縛と `false` の併用を推奨） |
| `services.oauth-broker.settings` | RFC 42 TOML | `{}` | `/etc/oauth-broker/config.toml` へ出力するフリーフォーム TOML（`storage.dir` 既定値は `"${stateDir}/vault"`） |

モジュールの保護機能：

- **ビルド時検証**: `/etc/oauth-broker/config.toml` 生成時に `oauth-broker check --config ... --offline` を実行します。
- **評価時アサーション**: `credentials`・`encryptedCredentials`・`stateDir`・`storage.dir`・全 `*_file` への `/nix/store/` 指定や Nix パスリテラル、`storage.dir` 内への `storage.key_file` 配置、および `ui.allow_unauthenticated = true` 時の非ループバック HTTP `ui.public_base_url`（`http://127.0.0.1`・`http://[::1]` 以外）を拒否します。
- **ディレクトリ起動順序と名前空間安全性**: `/var/lib/*` 配下の state/vault は `StateDirectory=`（`0700`）で管理し、`/var/lib` 外の `stateDir`/`storage.dir` では `systemd-tmpfiles-setup.service` への `after`/`wants` と `ReadWritePaths = [ "-${storage.dir}" ]` を設定して初回切替時の `226/NAMESPACE` を防ぎます。
- **systemd ハードニング**: 中核ハードニングは `lib.mkDefault` なしで常時適用（`MemorySwapMax = 0`、`LimitCORE = 0`、`UMask = "0077"`、`NoNewPrivileges = true`、`CapabilityBoundingSet = ""`、`AmbientCapabilities = ""`、`SystemCallArchitectures = "native"`）し、コンテナ環境向けサンドボックス（`ProtectProc = "invisible"`、`ProcSubset = "pid"`、`ProtectSystem = "strict"`、`ProtectHome = true`、`MemoryDenyWriteExecute = true`、`RestrictAddressFamilies`、システムコール制限）は非特権 Incus LXC でも上書きできるよう `lib.mkDefault` で提供しています。

Tailnet 経由で複数プロバイダ（利用例として MCP サーバ）を仲介する完全な NixOS 構成例は [`examples/homelab-mcp-gateway.nix`](../examples/homelab-mcp-gateway.nix) を参照してください。
