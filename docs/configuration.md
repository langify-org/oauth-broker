# Configuration

English | [日本語](configuration.ja.md)

Back to [README](../README.md) · See also [Architecture](architecture.md)

## CLI Reference

Every subcommand takes `-c, --config <PATH>` and falls back to `OAUTH_BROKER_CONFIG` when omitted.
Log verbosity is controlled via `RUST_LOG` (default: `info`).

| Command | Flags | Behavior |
|---|---|---|
| `oauth-broker serve` | `-c, --config <PATH>` | Resolve secrets and run both HTTP listeners (`proxy_listen`, `ui_listen`) until `SIGINT`/`SIGTERM` |
| `oauth-broker check` | `-c, --config <PATH>`, `--syntax-only` | Validate config, routes, and secrets (`--syntax-only` skips runtime env/file reads) |
| `oauth-broker status` | `-c, --config <PATH>`, `--json` | Print secret-free status for all credentials (table or JSON) |

```bash
export OAUTH_BROKER_CONFIG=/etc/oauth-broker/config.toml

oauth-broker check --syntax-only   # Build-time safe; does not read secrets
oauth-broker check                 # Validates syntax, routes, and *_env / *_file
oauth-broker serve                 # Starts proxy_listen and ui_listen
oauth-broker status                # Human-readable credential status table
oauth-broker status --json         # Machine-readable credential status JSON
```

`status` opens the configured storage backend without starting either listener and prints `CREDENTIAL`, `KIND`, `STATUS`, `EXPIRES (UTC)`, `REFRESH` (plus `ERROR` when any credential has a recorded error).

## Configuration File (`config.toml`)

General rules enforced on every load:

- **Strict schema (`deny_unknown_fields`)**: unknown keys anywhere in the file fail parsing.
- **Read-only at runtime**: `oauth-broker` never writes to `config.toml`, making `/nix/store` files safe.
- **Credential IDs**: keys under `[credentials.<id>]` must match `^[a-z0-9][a-z0-9_-]{0,63}$`.
- **Secret references (`*_env` / `*_file`)**: inline tokens, client secrets, and encryption keys do not exist.
  - Required secret fields accept **exactly one** of `*_env` or `*_file`.
  - Optional secret fields accept **at most one** of `*_env` or `*_file`.
  - Trailing `\r` and `\n` are stripped automatically; empty values are rejected.
- **`extra_auth_params`**: keys must be non-empty, have no leading or trailing whitespace, and cannot override reserved OAuth parameters (`response_type`, `client_id`, `redirect_uri`, `state`, `code_challenge`, `code_challenge_method`).

### `[server]`

Optional section; all fields default when omitted.

| Field | Type | Default | Constraints |
|---|---|---|---|
| `proxy_listen` | `SocketAddr` | `"127.0.0.1:8090"` | Must differ from `ui_listen` (unless port `0`) |
| `ui_listen` | `SocketAddr` | `"127.0.0.1:8092"` | Must differ from `proxy_listen` (unless port `0`) |
| `refresh_margin_secs` | integer | `300` | Proactive refresh window before expiry (`>= 0`) |
| `pending_auth_ttl_secs` | integer | `600` | Pending OAuth `state`/PKCE lifetime (`> 0`) |

`proxy_listen` serves unauthenticated `GET /_healthz` and `GET /healthz` plus the authenticated reverse proxy; `ui_listen` serves the zero-JS operator UI at `/` and `/auth/*`. Neither exposes `/token/*`.

### `[proxy]`

Required section (fail-closed).

| Field | Type | Default | Constraints |
|---|---|---|---|
| `auth_token_env` | string | — | Exactly one of `auth_token_env`, `auth_token_file`, or `allow_unauthenticated = true` |
| `auth_token_file` | path | — | File holding the inbound gateway Bearer token |
| `allow_unauthenticated` | bool | `false` | Opt out of inbound auth; cannot combine with `auth_token_*` |
| `connect_timeout_secs` | integer | `10` | Upstream TCP/TLS connect timeout in seconds (`> 0`) |
| `request_timeout_secs` | integer | *(none)* | Optional total upstream timeout (`> 0`); omit for long-lived SSE streams |
| `strip_www_authenticate` | bool | `true` | Strip upstream `WWW-Authenticate` response headers by default |

Behavior notes:

- **Fail-closed inbound auth**: omitting all three auth options or combining `allow_unauthenticated = true` with a token source fails validation; Bearer checks use constant-time equality and reject duplicate `Authorization` headers.
- **Streaming HTTPS transport**: forwards request and response bodies incrementally (supporting SSE), uses `rustls`, strips RFC 9110 hop-by-hop headers, and disables HTTP redirects so injected `Authorization` headers never leak to redirect targets.

### `[ui]`

Required section.

| Field | Type | Default | Constraints |
|---|---|---|---|
| `public_base_url` | URL | *(required)* | `http` or `https` with host; no query or fragment |
| `title` | string | `"OAuth Broker"` | Must not be blank when specified |

### `[storage]`

Required section. See [Storage Backends](#storage-backends) for backend types and key formats.

### `[credentials.<id>]`

Optional map (defaults to empty). Each entry sets `type` to `static`, `oauth_static`, or `oauth_dcr`.

#### `type = "static"`

Injects a static `Authorization` header validated at startup.

| Field | Type | Default | Constraints |
|---|---|---|---|
| `token_env` | string | — | Exactly one of `token_env` or `token_file` |
| `token_file` | path | — | Exactly one of `token_env` or `token_file` |
| `scheme` | string | `"Bearer"` | Valid HTTP authorization scheme token |

#### `type = "oauth_static"`

Pre-registered OAuth 2.1 client.

| Field | Type | Default | Constraints |
|---|---|---|---|
| `auth_server` | URL | — | Issuer URL for RFC 8414 / OIDC discovery |
| `resource` | URL | — | Protected resource URL (RFC 9728 / RFC 8707) |
| `authorization_endpoint` | URL | — | Must be paired with `token_endpoint` |
| `token_endpoint` | URL | — | Must be paired with `authorization_endpoint` |
| `client_id` | string | — | Exactly one of `client_id`, `client_id_env`, `client_id_file` |
| `client_id_env` | string | — | Env var holding client ID |
| `client_id_file` | path | — | File holding client ID |
| `client_secret_env` | string | — | Optional; at most one of `*_env` / `*_file` |
| `client_secret_file` | path | — | Optional; omit both for public PKCE clients |
| `scopes` | string[] | `[]` | Requested OAuth scopes |
| `redirect_uri` | URL | `{ui.public_base_url}/auth/callback` | Loopback hosts enable manual callback paste in UI |
| `pkce` | bool | `true` | Enables PKCE S256 |
| `extra_auth_params` | table | `{}` | Extra query params appended to authorize URL |

Endpoint discovery requires one of three modes (all URLs must be `http` or `https` with a host):

1. **Explicit**: set both `authorization_endpoint` and `token_endpoint` (optional `resource`). Setting only one fails validation.
2. **Issuer**: set `auth_server` (optional `resource`).
3. **Resource**: set `resource` for RFC 9728 -> RFC 8414 discovery.

#### `type = "oauth_dcr"`

OAuth 2.1 client discovered via RFC 9728 / RFC 8414 and registered via RFC 7591 Dynamic Client Registration.

| Field | Type | Default | Constraints |
|---|---|---|---|
| `resource` | URL | *(required)* | RFC 9728 discovery target and RFC 8707 indicator |
| `auth_server` | URL | — | Optional issuer override (skips RFC 9728 lookup) |
| `scopes` | string[] | `[]` | Requested OAuth scopes |
| `redirect_uri` | URL | `{ui.public_base_url}/auth/callback` | Loopback hosts enable manual callback paste in UI |
| `pkce` | bool | `true` | Enables PKCE S256 |
| `extra_auth_params` | table | `{}` | Extra query params appended to authorize URL |
| `client_name` | string | `"oauth-broker"` | DCR registration name; must not be blank when set |

### `[routes."<prefix>"]`

Optional map (defaults to empty). Routes match longest-prefix-first on path-segment boundaries, rewrite the matched prefix onto `upstream` while preserving query strings, and allow multiple routes to share one credential (N:1).

| Field | Type | Default | Constraints |
|---|---|---|---|
| `credential` | string | *(required)* | Must match an existing ID under `[credentials]` |
| `upstream` | URL | *(required)* | `http` or `https` with host; no userinfo, query, or fragment |
| `extra_headers` | table | `{}` | Static non-secret headers sent upstream (overrides client values) |
| `strip_www_authenticate` | bool | `[proxy].strip_www_authenticate` | Optional per-route override for stripping `WWW-Authenticate` |

Route validation rules:

- **Prefix (`<prefix>`)**: must start with `/`, have no trailing `/` (except `"/"`), contain no `//`, `.`, `..`, `?`, `#`, `\`, whitespace, or control characters, and must not collide with `/_healthz` or `/healthz` (or subpaths under them).
- **`extra_headers`**: names must be valid, non-empty HTTP header names with no leading or trailing whitespace, and cannot set `Authorization`, `Host`, `Content-Length`, or hop-by-hop headers (`Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `Proxy-Connection`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`).

### Complete Example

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

## Storage Backends

| `storage.type` | Required fields | Persistence format | Properties |
|---|---|---|---|
| `encrypted_file` | `dir`, `key_file` XOR `key_env` | `<dir>/<id>.json` (ChaCha20-Poly1305 v1) | Fresh 96-bit nonce, ID-bound AAD, `0600` atomic write |
| `file` | `dir` | `<dir>/<id>.json` (plain JSON) | `0700` dir, `0600` atomic write, no encryption at rest |
| `memory` | *(none)* | In-memory map | Ephemeral; for tests and stateless runs |

Notes:

- **Encryption key formats**: `key_file` accepts raw 32 bytes, 64-character hex, or 32-byte base64 (standard or URL-safe, padded or unpadded). `key_env` accepts 64-character hex or 32-byte base64.
- **Atomic writes**: `file` and `encrypted_file` create a `0700` directory and write to a random `O_EXCL` (`0600`) sibling temp file, call `fsync`, and atomically rename into place.

## NixOS Module

Flake exports:

- `nixosModules.default` — imports `nix/module.nix` and defaults `services.oauth-broker.package` to this flake's package.
- `nixosModules.oauth-broker` — raw `nix/module.nix` (requires `pkgs.oauth-broker` or an explicit `package`).
- `overlays.default` — adds `pkgs.oauth-broker`.

### Option Groups

| Namespace | Purpose | Notable defaults |
|---|---|---|
| `services.oauth-broker.*` | Service user/group, state dir, single `environmentFile` | `user`/`group = "oauth-broker"`, `stateDir = "/var/lib/oauth-broker"` |
| `services.oauth-broker.server.*` | Listener addresses and timers | `proxyListen = "127.0.0.1:8090"`, `uiListen = "127.0.0.1:8092"` |
| `services.oauth-broker.proxy.*` | Inbound Bearer auth, timeouts, `WWW-Authenticate` stripping | `allowUnauthenticated = false`, `connectTimeoutSecs = 10`, `stripWwwAuthenticate = true` |
| `services.oauth-broker.ui.*` | Public base URL and page title | `title = "OAuth Broker"` |
| `services.oauth-broker.storage.*` | Storage backend and key path/env | `type = "file"`, `dir = "${stateDir}/credentials"` |
| `services.oauth-broker.credentials.<id>.*` | Declarative credential entries | CamelCase equivalents of `[credentials.<id>]` |
| `services.oauth-broker.routes."<prefix>".*` | Longest-prefix reverse proxy routes | `extraHeaders = {}`, `stripWwwAuthenticate = null` (inherits `proxy`) |

### Example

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

### Module Checks & Hardening

- **Build-time validation**: renders read-only `/nix/store/...-oauth-broker.toml` (linked to `/etc/oauth-broker/config.toml`) and runs `oauth-broker check --config ... --syntax-only` during the Nix build.
- **Evaluation-time assertions**: rejects `/nix/store/` paths on runtime/secret options, `proxyListen == uiListen` collisions, fail-closed `proxy` auth arity errors, blank `ui.title`, invalid storage/credential option combinations or IDs, invalid or health-colliding route prefixes (`/healthz`, `/_healthz`), malformed upstream URLs, and unknown route credentials.
- **Single `environmentFile` & TLS edge**: loads gateway and upstream secrets from one systemd `EnvironmentFile`; keep `uiListen` bound to `127.0.0.1` and expose it over HTTPS with Tailscale Serve or your preferred TLS edge.
- **Systemd hardening**: uses `Type = "exec"`, runs `oauth-broker check --config ...` in `ExecStartPre`, sets `UMask = "0077"` and `0700` state directories, and applies strict overridable (`lib.mkDefault`) sandboxing (`ProtectSystem = "strict"`, `NoNewPrivileges`, `PrivateTmp`, `PrivateDevices`, `MemoryDenyWriteExecute`, empty capabilities).
- **CLI availability**: adds `services.oauth-broker.package` to `environment.systemPackages` so `oauth-broker status` works out of the box.

For a complete multi-provider NixOS gateway (Google Workspace, Slack, and Notion), see [`examples/homelab-mcp-gateway.nix`](../examples/homelab-mcp-gateway.nix).
