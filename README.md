# oauth-broker

English | [日本語](README.ja.md)

`oauth-broker` is a standalone OAuth 2.1 token broker and streaming HTTP/SSE reverse proxy shipped as a single Rust binary.
It handles the OAuth 2.1 token lifecycle (discovery, DCR, PKCE S256, singleflight refresh), constant-time inbound Bearer auth, longest-prefix routing, `WWW-Authenticate` stripping, and a zero-JavaScript operator UI with no external reverse proxy required; TLS termination is left to Tailscale or your preferred edge.
The broker has zero protocol-specific coupling, so any HTTP/Bearer upstream API works out of the box.

## Runtime Flow

```text
API / Agent Clients                              Operator Browser
        |                                                |
        | Bearer <gateway-token>                         | Tailnet / HTTPS
        v                                                v
+------------------------------------------+   +---------------------------+
| oauth-broker  proxy_listen (e.g. :8090)  |   | oauth-broker              |
|  1. Constant-time Bearer auth            |   | ui_listen (e.g. :8092)    |
|  2. Longest-prefix route match           |   |                           |
|  3. Singleflight token dispense          |   | Zero-JS HTML UI           |
|  4. Streaming HTTPS forward              |   |  / , /auth/*              |
|     (+Authorization, -WWW-Authenticate)  |   |                           |
+------------------------------------------+   +---------------------------+
        |
        | Streaming HTTP / SSE + Upstream Bearer
        v
+------------------------------------------+
| Upstream APIs                            |
+------------------------------------------+
```

No `/token/*` endpoint exists anywhere; upstream tokens are injected directly into outbound HTTPS requests.
One credential can authenticate multiple upstream routes (N:1), and `config.toml` stays read-only with no inline secrets.

## Quick Start

Build and test with the Nix flake (`nixos-26.05`), then run the CLI:

```bash
# Build release binary and run workspace tests
nix build
nix develop --command cargo test --workspace

# Validate syntax/schema (build-time safe) or resolve all runtime secrets
oauth-broker check --config /etc/oauth-broker/config.toml --syntax-only
oauth-broker check --config /etc/oauth-broker/config.toml

# Run both listeners (proxy_listen and ui_listen)
oauth-broker serve --config /etc/oauth-broker/config.toml

# Inspect secret-free status of configured credentials
oauth-broker status --config /etc/oauth-broker/config.toml
oauth-broker status --config /etc/oauth-broker/config.toml --json
```

Minimal `config.toml` (secrets use `*_env` or `*_file`, never inline values):

```toml
[proxy]
auth_token_env = "GATEWAY_BEARER_TOKEN"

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
scopes = ["https://www.googleapis.com/auth/drive.readonly"]

[routes."/google/drive"]
credential = "google"
upstream = "https://www.googleapis.com/drive/v3"
```

On NixOS, import `oauth-broker.nixosModules.default` to declare `services.oauth-broker` with build-time config checks and systemd hardening.
See [Configuration](docs/configuration.md) for the full `config.toml` reference, storage backends, and NixOS module guide.

## Documentation

- [Architecture, proofs & security model](docs/architecture.md) — system invariants, compile-time guarantees, 5-crate workspace DAG, network boundaries, and audited TCB.
- [Configuration, storage & NixOS module](docs/configuration.md) — CLI reference, `config.toml` schema, storage backends, and NixOS module setup.
- [Multi-provider deployment example](examples/homelab-mcp-gateway.nix) — complete NixOS gateway for Google Workspace, Slack, and Notion.

## License

MIT — see [`LICENSE`](LICENSE).
