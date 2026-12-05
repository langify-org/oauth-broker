# Configuration

English | [日本語](configuration.ja.md)

Back to [README](../README.md) · See also [Architecture](architecture.md)

## CLI Reference

Both subcommands accept `-c, --config <PATH>` (falling back to `OAUTH_BROKER_CONFIG`).
Set `RUST_LOG` to adjust tracing verbosity (default: `info`). Security-relevant events use the `oauth_broker::audit` target (see [Audit Log](#audit-log)); `RUST_LOG=warn,oauth_broker::audit=info` keeps the audit trail and little else.
Relative secret file paths resolve against `$CREDENTIALS_DIRECTORY` (systemd `LoadCredential=`) when set.

| Command | Flags | Behavior |
|---|---|---|
| `oauth-broker serve` | `-c, --config <PATH>` | Load secrets and open the AEAD vault inside `broker-core`, run `proxy_listen` + `ui_listen` until `SIGINT`/`SIGTERM` (10s HTTP drain, then 15s in-flight refresh drain via `ShutdownHandle::drain`). Listeners speak plain HTTP/1.1; a connection that does not deliver a complete request head within 30 s (first request or idle keep-alive) is closed. Startup logs a warning when the configuration leans on a deployment assumption (wildcard `proxy_listen`, non-loopback `ui_listen`, subpath `public_base_url`). |
| `oauth-broker check` | `-c, --config <PATH>`, `--offline` | Parse TOML directly into `Spec<Parsed>` and validate invariants; without `--offline`, also runs `Spec::check_secret_files` non-destructively (verifying `storage.dir` if present, vault key format, `>= 32B` operator/client tokens, client token uniqueness, and secret file readability `<= 64 KiB` without acquiring `vault.lock`). |

```bash
export OAUTH_BROKER_CONFIG=/etc/oauth-broker/config.toml

oauth-broker check --offline   # Build-time safe; touches zero secret files or vault
oauth-broker check             # Preflight check including secret file presence/validity
oauth-broker serve             # Start proxy_listen and ui_listen
```

## Configuration File (`config.toml`)

Global rules enforced by `Spec<Parsed>` deserialization and `Spec::validate`:

- **Strict schema (`deny_unknown_fields` / `DenyUnknown`)**: unknown keys anywhere (including flattened OAuth credential tables) fail parsing.
- **Read-only, file-based secrets**: `oauth-broker` never modifies `config.toml`; inline secrets and environment-variable secret keys do not exist. Secret files cap at `64 KiB`, trim trailing `\r`/`\n` for text tokens, and reject empty values.
- **Identifiers**: `<name>` in `[clients.<name>]` and `<id>` in `[credentials.<id>]` must match `[a-zA-Z0-9_-]{1,64}`.
- **Typed URLs**: `OutboundUrl` (`upstream`, `auth_server`, `resource`, explicit endpoints) allows `https://` or loopback IP literals (`http://127.0.0.1`, `http://[::1]`) and rejects `http://localhost`, userinfo, and fragments. `RedirectUrl` (`redirect_uri`) additionally allows RFC 8252 `http://localhost`.

### `[server]`

Optional section; every field has a default.

| Field | Type | Default | Constraints |
|---|---|---|---|
| `proxy_listen` | `SocketAddr` | `"127.0.0.1:8090"` | Must differ from `ui_listen`. Plain HTTP: bind loopback or a private-overlay address |
| `ui_listen` | `SocketAddr` | `"127.0.0.1:8092"` | Must differ from `proxy_listen`. Plain HTTP: keep it loopback behind a TLS-terminating proxy |
| `refresh_margin_secs` | integer | `300` | Proactive refresh window (`>= 1`, capped at `lifetime / 2`) |
| `pending_auth_ttl_secs` | integer | `600` | Pending OAuth `state`/PKCE TTL (`30..=3600`) |
| `connect_timeout_secs` | integer | `10` | Upstream TCP/TLS connect timeout (`>= 1`) |
| `max_concurrent_proxy_requests` | integer | `256` | Concurrent proxy request limit (`>= 1`, held across SSE streams via `PermitBody`) |

### `[storage]`

Required section (mandatory XChaCha20-Poly1305 AEAD vault; no plaintext or memory mode).

| Field | Type | Default | Constraints |
|---|---|---|---|
| `dir` | path | *(required; NixOS: `"${stateDir}/vault"`)* | Non-empty non-symlink directory (mode `0700`) holding `state.sealed` (`0600`, `OBV1` v2) and `vault.lock` (`0600`) |
| `key_file` | `SecretPath` | *(required)* | Must lie strictly outside `storage.dir`; accepts 32 raw bytes, 64 hex chars, or 43/44 base64/base64url chars |

### `[ui]`

Required section (fail-closed authentication).

| Field | Type | Default | Constraints |
|---|---|---|---|
| `public_base_url` | `PublicBaseUrl` | *(required)* | `https://` or loopback IP `http://` (no `http://localhost`, query, or fragment); optional clean subpath (e.g. `https://auth.example.com/broker`) mounts the UI at that subpath while keeping `/healthz` at root and subpath. Give the UI a hostname of its own: cookies are host-scoped, so every service on that hostname (any port) receives the session cookie, and a subpath additionally trusts every application on the origin |
| `title` | string | `"OAuth Broker"` | Must not be blank |
| `operator_token_file` | `SecretPath` | — | XOR with `allow_unauthenticated = true`; token must be `>= 32` bytes — length is all the broker can check, so generate it from a CSPRNG, e.g. `openssl rand -base64 48` (rotating and restarting automatically invalidates all existing session cookies) |
| `allow_unauthenticated` | bool | `false` | XOR with `operator_token_file`; permitted **only** when `server.ui_listen` is loopback **and** `ui.public_base_url` is loopback HTTP (`http://127.0.0.1...` or `http://[::1]...`) |

### `[clients.<name>]`

Required non-empty map defining authenticated proxy clients and least-privilege route scopes.

| Field | Type | Default | Constraints |
|---|---|---|---|
| `token_file` | `SecretPath` | *(required)* | Inbound proxy Bearer token (`>= 32` bytes from a CSPRNG; duplicate tokens across clients rejected at startup) |
| `routes` | string[] | *(required)* | Either `["*"]` (wildcard, not combinable with prefixes) or a non-empty list of configured route prefixes; a withheld route must be an enforceable boundary (see the route rules below) |

### `[credentials.<id>]`

Map of upstream credentials selected by `type`: `static`, `oauth_static`, or `oauth_dcr`.
Vault records are bound to credential configuration via `binding_hash` (SHA-256 over credential fields, effective `redirect_uri`, and `extra_auth_params`); changing those fields invalidates stale cached state for that credential while preserving unrelated records on disk.

#### `type = "static"`

Injects a static header (`InjectAs { header, prefix }`) validated at startup.

| Field | Type | Default | Constraints |
|---|---|---|---|
| `token_file` | `SecretPath` | *(required)* | Non-empty UTF-8 secret file |
| `header` | string | `"Authorization"` | Valid HTTP header name; forbids `Host`, `Content-Length`, and hop-by-hop headers |
| `prefix` | string | `"Bearer "` (if `Authorization`) / `""` (otherwise) | Valid HTTP header value prefix prepended to secret |

#### `type = "oauth_static"` and `type = "oauth_dcr"`

PKCE `S256` is always enabled and non-configurable.
Each OAuth credential must select **exactly one** endpoint mode:

1. `auth_server = "<OutboundUrl>"` — RFC 8414 / OIDC discovery on interactive login.
2. `resource = "<OutboundUrl>"` — RFC 9728 protected-resource discovery (and RFC 8707 `resource` indicator); **forbidden** when `oauth_static` sets `client_secret_file`.
3. Explicit endpoints — `auth_url` + `token_url` + optional `revocation_url` + optional `registration_url` (**required** for `oauth_dcr`, **forbidden** for `oauth_static`). Aliases `authorization_endpoint`, `token_endpoint`, `revocation_endpoint`, and `registration_endpoint` are also accepted.

| Field | Type | Applies To | Default / Constraints |
|---|---|---|---|
| `client_id` | string | `oauth_static` | Required, non-blank |
| `client_secret_file` | `SecretPath` | `oauth_static` | Optional (omit for public PKCE; forbidden with `resource`) |
| `client_name` | string | `oauth_dcr` | Default `"oauth-broker"`, non-blank |
| `scopes` | string[] | both | Default `[]`; no empty items, whitespace, or control chars |
| `redirect_uri` | `RedirectUrl` | both | Default `{ui.public_base_url}/auth/callback/{id}`; setting enables manual-paste mode in UI |
| `extra_auth_params` | table | both | Default `{}`; included in `binding_hash`; cannot override `response_type`, `client_id`, `redirect_uri`, `state`, `code_challenge`, `code_challenge_method`, `scope`, or `resource` |

### `[routes."<prefix>"]`

Required non-empty map matched longest-prefix-first on path-segment boundaries (N:1 credential sharing supported).

| Field | Type | Default | Constraints |
|---|---|---|---|
| `credential` | string | *(required)* | Must match an ID in `[credentials]` |
| `upstream` | `OutboundUrl` | *(required)* | Target base URL (clean path, no query string); matched prefix is rewritten via `CleanPath` preserving trailing slashes and request query strings |
| `extra_headers` | table | `{}` | Static non-secret headers; forbids `Host`, `Authorization`, `Cookie`, `Content-Length`, hop-by-hop headers, and colliding with the credential's `InjectAs.header` |

Route `<prefix>` must start with `/`, omit trailing `/` (except `"/"`), pass `CleanPath` (canonicalizing RFC 3986 unreserved `%xx` escapes while rejecting `//`, `.`, `..`, `%2e%2e`, `..;`, `\`, `%2f`, `%5c`, `%00`, `?`, `#`, whitespace, and control chars), and cannot equal or sit under `/healthz`. Non-dot matrix parameters (e.g. `;v=1`) are preserved verbatim.

**What a route allow-list separates.** A client allowed on a route may send any method, any path below the prefix, any query, and any header the upstream accepts, with the route's credential injected: the credential's own scope is the privilege boundary, and an upstream that echoes request headers will echo the credential. An allow-list therefore separates *authorities* — credentials and upstream origins — not paths inside one of them, because which spellings of a path are equivalent (`/Admin`, `/admin;v=1`, reserved escapes) is the upstream's decision. `Spec::validate` rejects a configuration in which a client holds route `P` but is denied route `Q` while `Q` forwards nothing `P` cannot: same credential, same upstream origin, `Q`'s upstream path under `P`'s, and no `extra_headers` entry pinned by `P` that `Q` lacks. Grant `Q` as well, or give it a separate credential.

### Complete `config.toml` Example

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

## HTTP Endpoints

When `ui.public_base_url` includes a subpath (e.g. `/broker`), all UI and `/api/status` paths mount under that prefix while `/healthz` remains available at both `/healthz` and `{base_path}/healthz`.

| Listener | Endpoint | Auth & Guards | Behavior |
|---|---|---|---|
| `proxy_listen` | `GET /healthz` | None | `200 OK` JSON `{"status":"ok"}` |
| `proxy_listen` | `/*` | Client Bearer (checked before routing) + route allowlist | Streaming reverse proxy (`401` inbound auth only; `400` bad `CleanPath`; `403` scope; `404` unmatched route; `405` `TRACE`/`CONNECT`; `304` passed through; `503` needs login / streaming refresh / busy; `502` upstream error / `301`–`308` redirect / unrecovered `401`); every authenticated request is recorded in the [audit log](#audit-log) |
| `ui_listen` | `GET /healthz` | None | `200 OK` JSON `{"status":"ok"}` |
| `ui_listen` | `GET /api/status` | `Host` + (session cookie OR constant-time-verified operator Bearer OR unauth loopback) | `200 OK` secret-free JSON (`401` otherwise: there is no failure limiter and no `429`; `credentials[]` with `id`, `kind`, `routes`, `state`, `expires_at`, `has_refresh_token`, `has_dcr_registration`, `pinned_endpoints`, `last_error`, `backoff_active`, `manual_paste`) |
| `ui_listen` | `GET /login`, `POST /login` | `Host` (+ [provenance](#request-provenance-csrf) on `POST`) | Operator login (constant-time check; a wrong token is always `401`) issuing a 12 h revocable session cookie (`__Host-broker_session` on HTTPS, `__Secure-broker_session` with `Path=<subpath>` on an HTTPS subpath, `broker_session` on loopback HTTP) |
| `ui_listen` | `POST /logout` | `Host` + provenance | Atomically persists incremented `session_epoch` to the vault before updating in-memory `AuthGate` (revoking **all** active sessions durably), and always expires the browser session cookie (`Max-Age=0`) even on vault error |
| `ui_listen` | `GET /` | `Host` + browser session | Zero-JS HTML credential dashboard |
| `ui_listen` | `POST /auth/start/{id}` | `Host` + provenance + session | Interactive discovery, confirmation screen (on first/changed endpoints), DCR, flow cookie (`__Host-broker_flow` / `__Secure-broker_flow` / `broker_flow` by the same rule as the session cookie; 15m TTL refreshed on reuse) + redirect or manual-paste form |
| `ui_listen` | `GET /auth/callback/{id}` | `Host` + session + flow cookie | OAuth 2.1 callback (PKCE S256 + strict RFC 9207 `iss` + vault persist) |
| `ui_listen` | `POST /auth/paste/{id}` | `Host` + provenance + session + flow cookie | Complete loopback `redirect_uri` flow by pasting callback URL or query |
| `ui_listen` | `POST /auth/revoke/{id}` | `Host` + provenance + session | Clears the Stage 3 grant locally, sends RFC 7009 revocation, and redirects with the [observed outcome](#revocation-outcomes) (preserves Stage 1 endpoints & Stage 2 DCR registration) |

### Request Provenance (CSRF)

Every UI request other than `GET`/`HEAD`/`OPTIONS` must come from the UI's own pages. `Sec-Fetch-Site` decides whenever the browser sends it; `Origin` is only the fallback, because browsers legitimately send `Origin: null` on same-origin requests (for example under `Referrer-Policy: no-referrer`). A failing request gets `403`. UI form bodies are limited to `256 KiB` and must arrive within 10 s (`413` / `408`).

| `Sec-Fetch-Site` | `Origin` | Verdict |
|---|---|---|
| `same-origin` | `public_base_url` origin, `null`, or absent | Accept |
| `same-origin` | Any other origin | Reject (contradictory) |
| Any other value | — | Reject |
| Absent | `public_base_url` origin | Accept (clients without Fetch Metadata, e.g. `curl`) |
| Absent | `null`, absent, or any other origin | Reject |

Repeated or non-ASCII values of either header are rejected. The `Host` check runs first; it is what defeats DNS rebinding.

### Revocation Outcomes

`POST /auth/revoke/{id}` always deletes the grant from the broker and the vault. What the provider did is reported separately, and only the first row is presented as a success:

| Redirect | `RemoteRevocation` | Meaning |
|---|---|---|
| `/?notice=revoked` | `Confirmed` | The provider acknowledged every revocation request |
| `/?notice=cleared` | `NothingToRevoke` | No tokens were stored |
| `/?notice=revoked-locally` | `NoEndpoint` | The provider advertises no revocation endpoint; tokens may stay valid there until they expire |
| `/?notice=revoke-unconfirmed` | `Unconfirmed` | A request failed or was refused, or a refresh was in flight; treat the tokens as live and revoke the grant in the provider's own settings |

### Audit Log

Target `oauth_broker::audit`, written with the rest of the log (the journal under systemd):

| Level | Event | Fields |
|---|---|---|
| `INFO` | `proxy request`, one per authenticated request | `client`, `method`, `path` (no query string), `status`, `elapsed_ms`, plus `route` and `credential` once the request is routed |
| `INFO` | Operator logged in / logged out / started authorization / connected credential / revoked credential | `credential`; for a revocation also `remote` and `vault_persisted` |
| `WARN` | Operator authentication failed (at most one line per second) | `via` (`login` or `bearer`) |
| `WARN` | Displaced tokens not confirmed revoked at the provider | `credential`, `outcome` |

Requests rejected before client authentication are logged at `DEBUG` only. Tokens, header values, and query strings are never logged.

## NixOS Module

Flake exports: `nixosModules.default` (sets `package` automatically), `nixosModules.oauth-broker` (raw `nix/module.nix`), `overlays.default`, `packages.default`, and `checks.{package,nixos-module}`.

| Option | Type | Default | Purpose |
|---|---|---|---|
| `services.oauth-broker.enable` | bool | `false` | Enable the daemon and systemd unit |
| `services.oauth-broker.package` | package | `pkgs.oauth-broker` | Package providing `oauth-broker` |
| `services.oauth-broker.user` / `group` | string | `"oauth-broker"` | Dedicated system user and group |
| `services.oauth-broker.uid` / `gid` | int \| null | `null` | Optional fixed UID/GID for persistent volumes (applies to default user/group) |
| `services.oauth-broker.stateDir` | string | `"/var/lib/oauth-broker"` | Persistent state directory (`0700`, outside `/nix/store`) |
| `services.oauth-broker.credentials` | `attrsOf path` | `{}` | Map of credential name → host path emitted as systemd `LoadCredential=` |
| `services.oauth-broker.encryptedCredentials` | `attrsOf path` | `{}` | Map of credential name → host path emitted as `LoadCredentialEncrypted=` |
| `services.oauth-broker.openFirewall` | bool | `false` | Open only the `proxy_listen` TCP port (never `ui_listen`; prefer Tailnet/loopback binding with `false`) |
| `services.oauth-broker.settings` | RFC 42 TOML | `{}` | Freeform TOML written to `/etc/oauth-broker/config.toml` (`storage.dir` defaults to `"${stateDir}/vault"`) |

Logs, including the audit target, go to the journal: `journalctl -u oauth-broker`.

Module safeguards:

- **Build-time check**: runs `oauth-broker check --config ... --offline` while building `/etc/oauth-broker/config.toml`.
- **Eval-time assertions**: rejects `/nix/store/` paths or Nix path literals on all `credentials`, `encryptedCredentials`, `stateDir`, `storage.dir`, and `*_file` keys, blocks `storage.key_file` inside `storage.dir`, and requires a loopback HTTP `ui.public_base_url` (`http://127.0.0.1` or `http://[::1]`) whenever `ui.allow_unauthenticated = true`.
- **Directory ordering & namespace safety**: manages `/var/lib/*` state/vault directories via `StateDirectory=` (`0700`), orders non-`/var/lib` `stateDir`/`storage.dir` units after/wants `systemd-tmpfiles-setup.service`, and sets `ReadWritePaths = [ "-${storage.dir}" ]` so initial switches never hit `226/NAMESPACE`.
- **Systemd hardening**: non-`mkDefault` core hardening (`MemorySwapMax = 0`, `LimitCORE = 0`, `UMask = "0077"`, `NoNewPrivileges = true`, `CapabilityBoundingSet = ""`, `AmbientCapabilities = ""`, `SystemCallArchitectures = "native"`) plus `lib.mkDefault` container-adaptable sandboxing (`ProtectProc = "invisible"`, `ProcSubset = "pid"`, `ProtectSystem = "strict"`, `ProtectHome = true`, `MemoryDenyWriteExecute = true`, `RestrictAddressFamilies`, syscall filters) so unprivileged Incus LXC containers can override proc/mount sandboxing cleanly if needed.

See [`examples/homelab-mcp-gateway.nix`](../examples/homelab-mcp-gateway.nix) for a full multi-provider NixOS deployment example (using MCP servers as sample consumers over a Tailnet).
