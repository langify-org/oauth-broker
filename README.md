# oauth-broker

English | [日本語](README.ja.md)

`oauth-broker` is a standalone OAuth 2.1 token broker, streaming HTTP/SSE reverse proxy, and zero-JavaScript operator UI shipped as a single Rust binary.
It has zero protocol-specific coupling beyond HTTP and OAuth 2.1, so any HTTP API using Bearer tokens or custom static headers works out of the box; inbound TLS termination is delegated to your edge or private mesh layer (such as Tailscale Serve).

## Key Features

- **OAuth 2.1 lifecycle**: RFC 9728/8414/OIDC interactive-only discovery with endpoint pinning, RFC 7591 Dynamic Client Registration (DCR), mandatory PKCE S256, strict RFC 9207 `iss` verification, and best-effort RFC 7009 revocation for explicit revocations, `invalid_grant`, cross-issuer switches, and stale-epoch orphans (same-issuer re-login drops superseded tokens without RFC 7009 to avoid RFC 7009 §2.1 grant-wide self-revocation on providers like Google).
- **Resilient token dispensing**: detached cancel-safe singleflight refresh with 45s watchdog recovery, post-watchdog same-epoch refresh recovery, and SIGTERM drain (also covering detached operator persistence/revocation), stale-while-revalidate, bounded 1× reactive `401` replay (`<= 64 KiB` bodies), overflow-safe expiry clamping (`1..=MAX_EXPIRY_SECS`), and N:1 credential sharing across routes.
- **Scoped streaming reverse proxy**: authenticate-before-route Bearer verification, `CleanPath` traversal rejection (`400`; preserves trailing slashes while rejecting `//`, `.`, `..`, `%2e%2e`, `..;`, `\`, `%2f`, `%5c`, `%00`), per-client route allowlists, custom static header injection (`InjectAs`), `401`-free `Post` error enum (with upstream `401` mapped to `502` at runtime), `304` passthrough (`301/302/303/307/308 -> 502`), and semaphore-bounded HTTP/SSE streaming (`PermitBody`).
- **Single AEAD vault**: all OAuth state encrypted at rest in `<storage.dir>/state.sealed` (`OBV1`, `XChaCha20-Poly1305`, `0700`/`0600` enforced on read and write, `O_NOFOLLOW`, exclusive `vault.lock`, `spawn_blocking` atomic rename, epoch-fenced `(epoch, txn)` writes with rollback on save error, fail-closed version check) with no inline secrets in `config.toml`.
- **Zero-JS operator UI & JSON status**: fail-closed auth (`operator_token_file >= 32 bytes` or loopback-only unauthenticated mode), verify-first non-lockout rate limiting across `/login` and `/api/status`, vault-backed revocable session cookies (`POST /logout` bumps `session_epoch`), Host + Origin/Sec-Fetch-Site CSRF guards, subpath `public_base_url`, and manual-paste loopback callback support.
- **2-crate security firewall**: `#![forbid(unsafe_code)]`, secret opacity inside `broker-core`, `&SessionProof` capability enforcement, compile-time checked 16-cell `lease` / `view_state` tables, and a 9,937-state bounded exhaustive BFS state-space exploration over the production `Slot::step`.

## Architecture Overview

```text
API / Agent Clients                                    Operator Browser / CLI
        |                                                       |
        | Bearer <client-token>                                 | HTTPS (Edge / Tailnet)
        v                                                       v
+----------------------------------------+    +------------------------------------+
| oauth-broker (bin: thin Axum + Maud)   |    | oauth-broker (bin: thin Axum + UI) |
| proxy_listen (e.g. :8090)              |    | ui_listen (e.g. :8092)             |
|   GET /healthz                         |    |   GET /healthz, /api/status        |
|   /* -> Dataplane                      |    |   /, /login, /logout, /auth/*      |
+-------------------+--------------------+    +-----------------+------------------+
                    |                                           |
====================|======== 2-Crate Firewall =================|===================
                    v                                           v
+----------------------------------------------------------------------------------+
| broker-core (lib TCB: private secret/sealed/chain/lifecycle/pipeline/oauth/...)  |
|   Dataplane                    |   Operator (&SessionProof required)             |
|   - Req<Raw->Authed->Routed>   |   - AuthGate (verify-first 10/60s + epoch)      |
|   - CleanPath & 401-free Post  |   - interactive discovery + confirm + DCR       |
|   - Slot::step + PermitBody    |   - PKCE S256 callback / manual paste / revoke  |
|   - rustls streaming forward   |   - secret-free StatusReport                    |
|                    \           |          /                                      |
|                     +--> SealedFile<VaultSnapshot> (state.sealed, AEAD)          |
+----------------------------------------+-----------------------------------------+
                                         |
                                         | Streaming HTTP / SSE + Injected Auth
                                         v
                                   Upstream APIs
```

Neither listener exposes a `/token/*` endpoint; upstream credentials never leave `broker-core`.

## Quick Start

### Build, Check & Run

```bash
# Build release binary and run workspace tests (incl. compile_fail + BFS model check)
nix build
nix develop --command cargo test --workspace

# Offline schema/cross-field check (build-time safe; reads zero secret files)
oauth-broker check --config /etc/oauth-broker/config.toml --offline

# Full preflight check (verifies secret files, >=32B tokens, and uniqueness without locking vault)
oauth-broker check --config /etc/oauth-broker/config.toml

# Run proxy_listen and ui_listen (drains in-flight refreshes on SIGTERM/SIGINT)
oauth-broker serve --config /etc/oauth-broker/config.toml

# Query secret-free credential status via operator Bearer token (or UI session cookie)
curl -sf \
  -H "Authorization: Bearer $(cat /run/secrets/oauth-broker/operator.token)" \
  https://auth.example.com/api/status
```

### NixOS Module Snippet

Import `oauth-broker.nixosModules.default` and configure `services.oauth-broker.settings` (RFC 42 TOML) with systemd `LoadCredential=`:

```nix
services.oauth-broker = {
  enable = true;

  # Loaded into $CREDENTIALS_DIRECTORY (zero secrets in /nix/store; tokens >= 32 bytes)
  credentials = {
    "storage.key" = "/run/secrets/oauth-broker/storage.key";
    "operator.token" = "/run/secrets/oauth-broker/operator.token";
    "agent.token" = "/run/secrets/oauth-broker/agent.token";
    "google.client_secret" = "/run/secrets/oauth-broker/google.client_secret";
  };

  settings = {
    server = {
      proxy_listen = "127.0.0.1:8090";
      ui_listen = "127.0.0.1:8092";
    };
    storage.key_file = "storage.key"; # dir defaults to /var/lib/oauth-broker/vault
    ui = {
      public_base_url = "https://auth.example.com";
      operator_token_file = "operator.token";
    };
    clients.agent = {
      token_file = "agent.token";
      routes = [ "/google/drive" ];
    };
    credentials.google = {
      type = "oauth_static";
      auth_server = "https://accounts.google.com";
      client_id = "your-client-id.apps.googleusercontent.com";
      client_secret_file = "google.client_secret";
      scopes = [ "https://www.googleapis.com/auth/drive.readonly" ];
    };
    routes."/google/drive" = {
      credential = "google";
      upstream = "https://www.googleapis.com/drive/v3";
    };
  };
};
```

## Documentation

- [Architecture & 3-Tier Security Model](docs/architecture.md) — 4 core definitions, 2-crate firewall, Tier 1 compile-time proofs, Tier 2 bounded exhaustive BFS state-space exploration & runtime invariants, and Tier 3 external axioms.
- [Configuration, Endpoints & NixOS Module](docs/configuration.md) — CLI reference, full `config.toml` schema, HTTP endpoints (`/api/status`, UI, proxy), and NixOS RFC 42 module options.
- [Multi-provider NixOS gateway example](examples/homelab-mcp-gateway.nix) — example deployment brokering Google Workspace, Slack, and Notion MCP servers inside an Incus LXC container over a Tailnet.

## License

MIT — see [`LICENSE`](LICENSE).
