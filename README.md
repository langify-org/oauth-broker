# oauth-broker

English | [日本語](README.ja.md)

`oauth-broker` is a standalone OAuth 2.1 token broker daemon for reverse proxies such as Caddy (`forward_auth`).
It handles the OAuth 2.1 token lifecycle (discovery, DCR, PKCE S256, singleflight refresh), `forward_auth` `Authorization` header dispensing, and a zero-JavaScript operator UI; Caddy handles TLS, routing, streaming, and inbound authentication.
The broker has zero protocol-specific coupling, so any HTTP/Bearer upstream API works out of the box.

## Runtime Flow

```text
API / Agent Client                           Operator Browser
       |                                            |
       | Bearer <gateway-token>                     | HTTPS (/, /auth/*)
       v                                            v
+-------------------------------+            +-------------------------+
| Caddy Proxy (e.g. :8090)      |            | Caddy UI (e.g. :8093)   |
+-------------------------------+            +-------------------------+
   |                       |                            |
   | 1. forward_auth       | 2. reverse_proxy           | reverse_proxy
   |    GET /token/{cred}  |    + Authorization         | /, /auth/*
   |    <- Authorization   |    - WWW-Authenticate      |
   v                       v                            v
+---------------------+  +--------------+    +-------------------------+
| oauth-broker        |  | Upstream API |    | oauth-broker            |
| token_listen (:8091)|  +--------------+    | ui_listen (:8092)       |
+---------------------+                      +-------------------------+
```

One credential can authenticate multiple upstream routes (N:1).
The token listener and operator UI run on separate sockets, and `config.toml` stays read-only with no inline secrets.

## Quick Start

Build and test with the Nix flake (`nixos-26.05`), then run the broker CLI:

```bash
# Build release package and run tests
nix build
nix develop --command cargo test

# Validate syntax/schema (build-time safe) or resolve all runtime secrets
oauth-broker check --config /etc/oauth-broker/config.toml --syntax-only
oauth-broker check --config /etc/oauth-broker/config.toml

# Run both listeners (token_listen and ui_listen)
oauth-broker serve --config /etc/oauth-broker/config.toml

# Inspect secret-free status of configured credentials
oauth-broker status --config /etc/oauth-broker/config.toml
```

Minimal `config.toml` (secrets are referenced via `*_env` or `*_file`, never inline):

```toml
[ui]
public_base_url = "https://auth.example.com"

[storage]
type = "encrypted_file"
dir = "/var/lib/oauth-broker/credentials"
key_file = "/var/lib/oauth-broker/storage.key"

[credentials.google]
type = "oauth_static"
auth_server = "https://accounts.google.com"
client_id_env = "GOOGLE_CLIENT_ID"
client_secret_env = "GOOGLE_CLIENT_SECRET"
scopes = ["openid", "email"]
```

On NixOS, import `oauth-broker.nixosModules.default` to configure `services.oauth-broker` and optional Caddy routes declaratively.
See [Configuration](docs/configuration.md) for the full `config.toml` schema, storage backends, and NixOS module options.

## Documentation

- [Architecture, proofs & security model](docs/architecture.md) — system invariants, type-level guarantees, module DAG, proxy boundaries, and TCB audit list.
- [Configuration, storage & NixOS module](docs/configuration.md) — CLI reference, `config.toml` schema, storage backends, and NixOS/Caddy setup.
- [Multi-provider deployment example](examples/homelab-mcp-gateway.nix) — complete NixOS + Caddy gateway for Google Workspace, Slack, and Notion.

## License

MIT — see [`LICENSE`](LICENSE).
