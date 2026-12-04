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
- **Compile-time authority isolation**: the internal token listener
  (`/token/{cred}`) and the operator authorization UI (`/`, `/auth/*`) bind to
  separate sockets and are backed by mutually independent Rust modules
  (`dispenser` vs `handshake`) so `/token/*` and raw bearer tokens are
  unreachable from the UI by construction.
- **Read-only configuration**: `config.toml` is never modified at runtime and
  contains no inline secrets (only `*_env` / `*_file` references), making it
  safe to generate into `/nix/store`.

## Architecture

### Runtime Topology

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
  | boundary::token       |  | Upstream APIs   |   | boundary::auth             |
  | token_listen          |  | (Google, Slack, |   | ui_listen                  |
  | 127.0.0.1:8091        |  |  Notion, ...)   |   | 127.0.0.1:8092             |
  | - GET /token/{cred}   |  +-----------------+   | - GET  /                   |
  | - GET /_healthz       |                        | - POST /auth/start/{cred}  |
  +-----------+-----------+                        | - GET  /auth/callback      |
              |                                    | - POST /auth/paste/{cred}  |
              v                                    | - POST /auth/revoke/{cred} |
  +-----------------------+                        | - GET  /_healthz           |
  | TokenDispenser        |                        +-------------+--------------+
  | (dispense only)       |                                      |
  +-----------+-----------+                                      v
              |                                    +----------------------------+
              |                                    | AuthController             |
              |                                    | (handshake & status only)  |
              |                                    +-------------+--------------+
              |                                                  |
              +------------------------+-------------------------+
                                       v
               +-----------------------------------------------+
               | Shared kernel/vault/protocol primitives       |
               | - CredentialStore (AEAD / file / memory)      |
               | - OAuthClient (RFC 9728 / 8414 / 7591 / 2.1)  |
               | - CredentialLocks & LastErrors (secret-free)  |
               +-----------------------------------------------+
```

### Proof-Tree Module Architecture

The crate is structured as a strict one-way dependency DAG whose modules,
private constructors, and affine types encode the system proposition
`P = (L1 ∧ L2 ∧ L3) ∧ (S1 ∧ S2 ∧ S3)` at compile time:

```text
                    kernel
                 /    |     \
              vault protocol  config
                 \   / \   /
            dispenser   handshake        <- mutually independent
                |           |
         boundary/token  boundary/auth   <- compile-time S2 isolation
                 \         /
                   main.rs               <- sole composition root
```

| Proposition | Guarantee | Compile-Time Witness / Enforcement |
|---|---|---|
| **L1** | Valid credential specs | `CredentialSpec`, `OAuthClientMode`, and `DiscoveryMode` (`Explicit` / `Issuer` / `Resource`) make missing or partial endpoint configs unrepresentable; `StaticSpec::new` pre-validates HTTP header bytes at startup. |
| **L2** | OAuth 2.1 lifecycle & freshness | `TokenSet::evaluate` / `RefreshDecision` classifies `Fresh` / `NeedsRefresh` / `ExpiredUnrefreshable` and carries `&SecretString` evidence; `protocol` implements RFC 9728, RFC 8414, RFC 7591, PKCE S256, and RFC 8707. |
| **L3** | Singleflight refresh | Private `RefreshPermit<'a>` inside `dispenser::singleflight::SingleflightRefresher` (backed by `CredentialLocks`) is the sole path to outbound `refresh_token` calls, with double-checked store reloads and RFC 6749 §6 empty-scope refresh. |
| **S1** | Secret non-leakage | `SecretString` omits `Debug`, `Display`, and `Serialize`; `TokenSet`, `RegisteredClient`, and `StoredRecord` omit `Serialize`/`Deserialize` (serialized solely via private zeroizing DTOs in `vault/codec.rs`); `AuthorizedHeader` wraps a `sensitive` `HeaderValue` constructible only inside `kernel`; `CredentialStatusView` is structurally secret-free. |
| **S2** | Authority separation & CSRF/state safety | `boundary::token` imports only `kernel` + `dispenser` (`TokenDispenser::dispense`), while `boundary::auth` imports only `kernel` + `handshake` (`AuthController`, which never returns `AuthorizedHeader` or `SecretString`). Every UI `POST` handler requires the private `SameOriginPost` extractor (`Sec-Fetch-Site`). `PendingAuth` and `VerifiedHandshake` are `!Clone`/`!Copy` affine types consumed by move on code exchange. |
| **S3** | Staged config & authenticated persistence | Private-field pipeline `RawConfig -> SyntaxCheckedConfig -> ResolvedConfig` separates build-time `--syntax-only` checks from runtime secret resolution (`serve` consumes only resolved `kernel` specs). `vault/aead.rs` requires `&CredentialId` AAD binding on both `seal` and `unseal` over atomic `0600`/`0700` file writes. |

### Directory Layout

```text
src/
├── kernel/          # Pure domain types, SecretString/AuthorizedHeader, DiscoveryMode, errors, Clock
├── config/          # 3-stage pipeline: raw.rs -> checked.rs -> resolved.rs (+ secret_ref.rs)
├── vault/           # CredentialStore trait, private zeroizing codec.rs, memory.rs, file.rs, aead.rs
├── protocol/        # OAuthClient trait/DTOs (mod.rs), client.rs, discovery.rs, dcr.rs, pkce.rs, auth_url.rs
├── dispenser/       # TokenDispenser (dispense-only) + private RefreshPermit singleflight.rs
├── handshake/       # AuthController (start/complete/paste/revoke/status), affine pending.rs, resolve.rs
├── boundary/
│   ├── mod.rs       # Dual-listener server with graceful SIGINT/SIGTERM shutdown
│   ├── token.rs     # Internal /token/{cred} router (imports only kernel + dispenser)
│   └── auth/        # Zero-JS HTML UI router (mod.rs), SameOriginPost (csrf.rs), maud views (views.rs)
├── lib.rs
└── main.rs          # CLI (serve / check / status) and sole composition root
tests/               # Focused integration suites per layer: kernel, config, vault, protocol, dispenser, handshake, boundary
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

- **Secret non-leakage & zeroization (S1)**: `SecretString` omits `Debug`,
  `Display`, and `serde::Serialize` and zeroizes memory on drop;
  `EncryptionKey` and `AuthorizedHeader` redact `Debug`, omit `Display` /
  `Serialize`, and mark HTTP header values `sensitive`. `TokenSet`,
  `RegisteredClient`, and `StoredRecord` omit `Serialize` entirely — persistence
  goes exclusively through private zeroizing DTOs in `src/vault/codec.rs`, and
  `CredentialStatusView` structurally contains no secret types.
- **No secrets in config or Nix store (S3)**: `config.toml` has no inline token,
  client secret, or encryption key fields; `RawConfig -> SyntaxCheckedConfig ->
  ResolvedConfig` enforces that build-time checks never touch runtime secrets
  and `serve` only accepts fully resolved specifications.
- **Authenticated encryption at rest (S3)**: `encrypted_file` (`src/vault/aead.rs`)
  uses ChaCha20-Poly1305 with a fresh CSPRNG 96-bit nonce per write and mandatory
  AAD bound to `CredentialId`, so tampering, wrong keys, or renaming one
  credential file to another all fail decryption cleanly.
- **Atomic `0600` persistence**: `src/vault/file.rs` writes to a random sibling
  temp file created with `O_EXCL` (`create_new`) and mode `0600`, `fsync`s, and
  renames atomically into a `0700` directory.
- **Singleflight refresh (L3)**: `RefreshPermit<'a>` over shared per-credential
  `CredentialLocks` with double-checked store reloads ensures concurrent
  `/token/{cred}` requests trigger at most one upstream refresh and serialize
  cleanly against re-authorization and revocation.
- **OAuth flow & UI hardening (S2)**: PKCE S256 enabled by default, one-time
  CSPRNG CSRF `state` backed by `!Clone`/`!Copy` `PendingAuth` /
  `VerifiedHandshake` with strict TTL expiry, mandatory `SameOriginPost`
  (`Sec-Fetch-Site`) CSRF extractor on every state-changing UI `POST` route,
  zero-JS `maud` HTML UI with hardened CSP (`default-src 'none'; style-src
  'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'`), and
  `Cache-Control: no-store` on token responses.
- **Proxy isolation (S2)**: `boundary::auth` cannot import `dispenser`, so
  `/token/*` is structurally absent from `ui_listen`, and Caddy virtual hosts
  also explicitly block `/token/*` (`404`). Upstream `WWW-Authenticate` headers
  are stripped (`header_down -WWW-Authenticate`) and `boundary::token` never
  emits `WWW-Authenticate` on `401`/`503`. Inbound Bearer checks in Caddy
  evaluate `{env.<VAR>}` at request time and fail closed (`401`) if unset or
  empty.

## License

MIT — see [`LICENSE`](LICENSE).
