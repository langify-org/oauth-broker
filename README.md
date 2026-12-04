# oauth-broker

English | [日本語](README.ja.md)

`oauth-broker` is a standalone OAuth 2.1 token broker, streaming HTTP/SSE reverse proxy, and zero-JavaScript operator UI shipped as a single Rust binary.
It has zero protocol-specific coupling, so any HTTP API using Bearer tokens or custom static headers works out of the box; inbound TLS termination is delegated to your edge layer (such as Tailscale Serve).

## Key Features

- **OAuth 2.1 lifecycle**: RFC 9728/8414/OIDC interactive-only discovery with endpoint pinning, RFC 7591 Dynamic Client Registration (DCR), mandatory PKCE S256, RFC 9207 `iss` verification, and RFC 7009 revocation.
- **Resilient token dispensing**: detached cancel-safe singleflight refresh, stale-while-revalidate, bounded 1× reactive `401` replay (`<= 64 KiB` bodies), and N:1 credential sharing across routes.
- **Scoped streaming reverse proxy**: per-client Bearer auth with route allowlists, custom static header injection (`InjectAs`), strict proxy status separation (`401` inbound auth only), and streaming HTTP/SSE forwarding with `WWW-Authenticate` and `Set-Cookie` stripped.
- **Single AEAD vault**: all OAuth state encrypted at rest in `<storage.dir>/state.sealed` (`XChaCha20-Poly1305`, `0700`/`0600`, exclusive `vault.lock`, atomic rename) with no inline secrets in `config.toml`.
- **Zero-JS operator UI & JSON status**: fail-closed auth (`operator_token_file` or loopback-only unauthenticated mode), stateless HMAC session cookies, Host + Origin CSRF checks, manual-paste loopback callback support, and `GET /api/status`.
- **2-crate security firewall**: `#![forbid(unsafe_code)]`, secret opacity inside `broker-core`, compile-time verified 384-cell policy table, and an 816-state BFS model checker.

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
|   /* -> Dataplane                      |    |   /, /login, /auth/* -> Operator   |
+-------------------+--------------------+    +-----------------+------------------+
                    |                                           |
====================|======== 2-Crate Firewall =================|===================
                    v                                           v
+----------------------------------------------------------------------------------+
| broker-core (lib TCB: private secret/sealed/machine/oauth/outbound modules)      |
|   Dataplane (proxy source)     |   Operator (contravariant sink, 0 token returns)|
|   - split_inbound & verify     |   - interactive discovery + confirm + DCR       |
|   - singleflight & 401 replay  |   - PKCE S256 callback / manual paste / revoke  |
|   - rustls streaming forward   |   - secret-free status report                   |
|                    \           |          /                                      |
|                     +--> SealedFile<T> (state.sealed, XChaCha20-Poly1305)        |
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

# Full preflight check (also verifies secret files exist and are readable)
oauth-broker check --config /etc/oauth-broker/config.toml

# Run proxy_listen and ui_listen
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

  # Loaded into $CREDENTIALS_DIRECTORY (zero secrets in /nix/store)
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

- [Architecture & 3-Tier Security Model](docs/architecture.md) — 2-crate firewall, Tier 1 compile-time proofs, Tier 2 BFS model checker & runtime invariants, and Tier 3 external axioms.
- [Configuration, Endpoints & NixOS Module](docs/configuration.md) — CLI reference, full `config.toml` schema, HTTP endpoints (`/api/status`, UI, proxy), and NixOS RFC 42 module options.
- [Multi-provider NixOS gateway example](examples/homelab-mcp-gateway.nix) — example consumer brokering Google Workspace, Slack, and Notion MCP servers inside an Incus LXC container.

## License

MIT — see [`LICENSE`](LICENSE).
