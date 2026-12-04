# Configuration

English | [日本語](configuration.ja.md)

Back to [README](../README.md) · See also [Architecture](architecture.md)

## CLI Reference

Every subcommand takes `-c, --config <PATH>` and falls back to `OAUTH_BROKER_CONFIG` when omitted.
Log verbosity is controlled via `RUST_LOG` (default: `info`).

| Command | Flags | Behavior |
|---|---|---|
| `oauth-broker serve` | `-c, --config <PATH>` | Resolve secrets and run both HTTP listeners until `SIGINT`/`SIGTERM` |
| `oauth-broker check` | `-c, --config <PATH>`, `--syntax-only` | Validate config and secrets (`--syntax-only` skips runtime env/file reads) |
| `oauth-broker status` | `-c, --config <PATH>`, `--json` | Print secret-free status for all credentials (table or JSON) |

```bash
export OAUTH_BROKER_CONFIG=/etc/oauth-broker/config.toml

oauth-broker check --syntax-only   # Build-time safe; does not read secrets
oauth-broker check                 # Validates syntax and resolves *_env / *_file
oauth-broker serve                 # Starts token_listen and ui_listen
oauth-broker status --json         # Machine-readable credential status
```

`status` opens the configured storage backend and prints `CREDENTIAL`, `KIND`, `STATUS`, `EXPIRES (UTC)`, `REFRESH` (plus `ERROR` when any credential has a recorded error).

## Configuration File (`config.toml`)

General rules enforced on every load:

- **Strict schema (`deny_unknown_fields`)**: unknown keys anywhere in the file fail parsing.
- **Read-only at runtime**: `oauth-broker` never modifies `config.toml`, making `/nix/store` files safe.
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
| `token_listen` | `SocketAddr` | `"127.0.0.1:8091"` | Must differ from `ui_listen` (unless port `0`) |
| `ui_listen` | `SocketAddr` | `"127.0.0.1:8092"` | Must differ from `token_listen` (unless port `0`) |
| `refresh_margin_secs` | integer | `300` | Proactive refresh window before expiry (`>= 0`) |
| `pending_auth_ttl_secs` | integer | `600` | Pending OAuth `state`/PKCE lifetime (`> 0`) |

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

Dispenses a static `Authorization` header validated at startup.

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

### Complete Example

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
| `services.oauth-broker.*` | Service user, state dir, `environmentFile` | `user`/`group = "oauth-broker"`, `stateDir = "/var/lib/oauth-broker"` |
| `services.oauth-broker.server.*` | Listener addresses and timers | Matches `[server]` defaults (`127.0.0.1:8091`, `:8092`) |
| `services.oauth-broker.ui.*` | Public base URL and page title | `title = null` (broker defaults to `"OAuth Broker"`) |
| `services.oauth-broker.storage.*` | Storage backend and key path/env | `type = "file"`, `dir = "${stateDir}/credentials"` |
| `services.oauth-broker.credentials.<id>.*` | Declarative credential entries | CamelCase equivalents of `config.toml` keys |
| `services.oauth-broker.caddy.*` | Proxy vhost, inbound Bearer check, routes | `virtualHost = "http://:8090"`, `stripWwwAuthenticate = true` |
| `services.oauth-broker.caddy.ui.*` | Dedicated Caddy vhost for `/`, `/auth/*` | Disabled by default; separate vhost recommended |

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

### Module Checks & Hardening

- **Build-time validation**: renders `/nix/store/...-oauth-broker.toml` (linked to `/etc/oauth-broker/config.toml`) and runs `oauth-broker check --syntax-only` during the Nix build.
- **Evaluation-time assertions**: rejects `/nix/store/` paths on runtime/secret options, invalid credential IDs or field combinations, `/token/*` route collisions, `Authorization` in `extraHeaders`, unauthenticated routes (unless `allowUnauthenticated = true`), and wildcard port collisions.
- **Systemd hardening**: runs `oauth-broker check --config ...` in `ExecStartPre`, sets `UMask = "0077"` and `0700` state directories, and applies strict sandboxing (`ProtectSystem = "strict"`, `NoNewPrivileges`, `PrivateTmp`, `MemoryDenyWriteExecute`, empty capabilities).
- **Caddy isolation**: keeps `caddy.environmentFile` separate from `services.oauth-broker.environmentFile`, blocks `/token/*` (`404`), and fails closed (`401`) if `{env.<authTokenEnv>}` is unset or empty.
- **Caddy proxy defaults**: matches routes longest-prefix-first, strips upstream `WWW-Authenticate` by default, and enables streaming (`flush_interval -1`).
- **CLI availability**: adds `services.oauth-broker.package` to `environment.systemPackages` so `oauth-broker status` works out of the box.

For a full multi-provider gateway (Google Workspace, Slack, and Notion behind Caddy), see [`examples/homelab-mcp-gateway.nix`](../examples/homelab-mcp-gateway.nix).
