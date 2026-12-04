# oauth-broker

English | [日本語](README.ja.md)

Standalone OAuth 2.1 token broker daemon designed to pair with a reverse proxy
such as Caddy (`forward_auth`).

`oauth-broker` owns credential storage, OAuth 2.1 authorization flows
(RFC 9728 / RFC 8414 discovery, RFC 7591 Dynamic Client Registration, PKCE S256,
RFC 8707 resource indicators), proactive singleflight token refresh, and a
zero-JavaScript HTML operator UI. The reverse proxy owns TLS termination,
inbound authentication, path rewriting, streaming, and upstream HTTP forwarding.

Neither the Rust crate nor the NixOS module contains protocol-specific code
(such as MCP handling); any HTTP/Bearer upstream works out of the box.

## Design Principles

- **Unix separation of concerns**: `oauth-broker` mints and refreshes upstream
  `Authorization` headers; Caddy handles HTTP proxying via `forward_auth`.
- **N:1 credential-to-route mapping**: a single credential (for example one
  Google OAuth grant with multiple scopes) can authenticate multiple distinct
  upstream routes without duplicating tokens or login flows.
- **Strict listener separation**: the internal token endpoint (`/token/{cred}`)
  and the operator authorization UI (`/`, `/auth/*`) bind to separate sockets.
  `/token/*` is never mounted on the UI listener.
- **Read-only configuration**: `config.toml` is never modified at runtime and
  contains no inline secrets (only `*_env` / `*_file` references), making it
  safe to generate into `/nix/store`.

## Architecture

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

## Quick Start & CLI

This repository uses a Nix flake (`nixos-26.05`) providing `rustc`, `cargo`,
`clippy`, `rustfmt`, `caddy`, and `pkg-config`.

```bash
# Enter dev shell and run tests
nix develop --command cargo test

# Build release package
nix build

# Validate config syntax/schema without runtime secrets (build-time safe)
oauth-broker check --config /etc/oauth-broker/config.toml --syntax-only

# Validate config and resolve all *_env / *_file secret references
oauth-broker check --config /etc/oauth-broker/config.toml

# Run both listeners (token_listen + ui_listen) with graceful SIGINT/SIGTERM shutdown
oauth-broker serve --config /etc/oauth-broker/config.toml

# Inspect secret-free status of all configured credentials
oauth-broker status --config /etc/oauth-broker/config.toml
oauth-broker status --config /etc/oauth-broker/config.toml --json
```

All subcommands also read `OAUTH_BROKER_CONFIG` when `--config` / `-c` is omitted.

## Configuration (`config.toml`)

Parsing uses `deny_unknown_fields`: unknown keys fail loudly. Credential IDs
must match `^[a-z0-9][a-z0-9_-]{0,63}$`. Secret files have trailing `\r`/`\n`
stripped automatically.

```toml
[server]
token_listen = "127.0.0.1:8091"   # default; must differ from ui_listen
ui_listen = "127.0.0.1:8092"      # default
refresh_margin_secs = 300         # proactive refresh window before expiry (default: 300)
pending_auth_ttl_secs = 600       # CSRF state + PKCE lifetime (default: 600, must be > 0)

[ui]
public_base_url = "https://auth.example.com"  # required http(s) URL, no query/fragment
title = "OAuth Broker"                        # optional

[storage]
type = "encrypted_file"           # "encrypted_file" | "file" | "memory"
dir = "/var/lib/oauth-broker/credentials"
key_file = "/var/lib/oauth-broker/storage.key" # or key_env = "OAUTH_BROKER_KEY"

# 1. Static token (read from env or file; never inline)
[credentials.internal-api]
type = "static"
token_env = "INTERNAL_API_TOKEN"  # or token_file = "/run/secrets/internal-api"
scheme = "Bearer"                 # optional (default: "Bearer")

# 2. Pre-registered OAuth 2.1 client
[credentials.google-work]
type = "oauth_static"
auth_server = "https://accounts.google.com"   # or resource, or explicit authorization_endpoint + token_endpoint
client_id_env = "GOOGLE_CLIENT_ID"            # or client_id / client_id_file
client_secret_env = "GOOGLE_CLIENT_SECRET"    # optional; or client_secret_file (omit for public PKCE)
scopes = ["openid", "email"]
pkce = true                                   # default: true
# redirect_uri = "https://auth.example.com/auth/callback" # default: {ui.public_base_url}/auth/callback

[credentials.google-work.extra_auth_params]
access_type = "offline"
prompt = "consent"

# 3. OAuth 2.1 with RFC 9728 / RFC 8414 discovery + RFC 7591 Dynamic Client Registration
[credentials.notion]
type = "oauth_dcr"
resource = "https://api.example.com/resource"
# auth_server = "https://auth.example.com"    # optional override
scopes = ["read"]
pkce = true                                   # default: true
client_name = "oauth-broker"                  # optional (default: "oauth-broker")
```

### Storage Backends

| `storage.type`   | Fields                           | Behavior |
|------------------|----------------------------------|----------|
| `encrypted_file` | `dir`, `key_file` XOR `key_env`  | `<dir>/<id>.json` holding a versioned ChaCha20-Poly1305 envelope (`{"v":1,"nonce":"...","ciphertext":"..."}`), fresh random 96-bit nonce per save, AAD bound to credential ID, mode `0600` atomic write. Key may be raw 32 bytes (file only), 64-char hex, or 32-byte base64. |
| `file`           | `dir`                            | `<dir>/<id>.json` plain JSON, `0700` dir, `0600` atomic write (`create_new`, `sync_all`, `rename`). |
| `memory`         | (none)                           | Ephemeral in-memory map (for tests and stateless runs). |

## NixOS Module

The flake exports `nixosModules.default` (which imports `nix/module.nix` and
defaults `services.oauth-broker.package` to this flake's package) and
`overlays.default`.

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

Key module guarantees:
- Generates read-only `/nix/store/...-oauth-broker.toml` (linked at
  `/etc/oauth-broker/config.toml`) and validates it at Nix build time with
  `oauth-broker check --syntax-only`.
- Evaluation-time assertions reject `/nix/store/...` paths on any secret file
  option, invalid credential IDs, `/token/*` route collisions, and port
  collisions between Caddy and `oauth-broker`.
- Runs `oauth-broker check --config ...` in `ExecStartPre` before starting the
  hardened systemd service (`UMask = "0077"`, `StateDirectoryMode = "0700"`).
- Keeps `caddy.environmentFile` separate from `services.oauth-broker.environmentFile`.

For a complete multi-provider deployment example (Google Workspace, Slack, and
Notion MCP endpoints behind Caddy), see
[`examples/homelab-mcp-gateway.nix`](examples/homelab-mcp-gateway.nix).

## Security Model

- **Secret redaction & zeroization**: `SecretString` and `EncryptionKey` always
  format as `[REDACTED]` in `Debug` and `Display` and zeroize memory on drop.
  `SecretString` intentionally omits default `serde::Serialize`; persistence
  uses private zeroizing DTOs inside `src/store.rs`, and `CredentialStatusView`
  structurally contains no secrets.
- **No secrets in config or Nix store**: `config.toml` has no inline token,
  client secret, or encryption key fields; all secret references are resolved
  from runtime environment variables or files.
- **Authenticated encryption at rest**: `encrypted_file` uses ChaCha20-Poly1305
  with a fresh CSPRNG 96-bit nonce per write and AAD bound to the credential ID,
  so tampering, wrong keys, or renaming one credential file to another all fail
  decryption cleanly.
- **Atomic `0600` persistence**: files are written to a random sibling temp file
  created with `O_EXCL` (`create_new`) and mode `0600`, `fsync`ed, and renamed
  atomically into a `0700` directory.
- **Singleflight refresh**: per-credential async mutex with double-checked store
  re-reads ensures concurrent `/token/{cred}` requests trigger at most one
  upstream refresh and avoid rotating-refresh-token races.
- **OAuth flow hardening**: PKCE S256 enabled by default, CSPRNG one-time CSRF
  `state` with strict TTL expiry, zero-JS HTML UI (auto-escaped at compile time
  via `maud`), and `Cache-Control: no-store` on token responses.
- **Proxy isolation**: `/token/*` is never served on `ui_listen` and is
  explicitly blocked (`404`) on Caddy virtual hosts. Upstream `WWW-Authenticate`
  headers are stripped (`header_down -WWW-Authenticate`) so expired upstream
  tokens do not induce downstream clients to start competing OAuth flows.
  Inbound Bearer checks in Caddy evaluate `{env.<VAR>}` at request time and fail
  closed (`401`) if the environment variable is unset or empty.

## License

MIT — see [`LICENSE`](LICENSE).
