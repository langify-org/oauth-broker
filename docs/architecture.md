# Architecture

English | [日本語](architecture.ja.md)

Back to [README](../README.md) · See also [Configuration](configuration.md)

`oauth-broker` encodes its correctness and security guarantees directly in
Rust's type system, affine ownership, and `Cargo.toml` crate boundaries. This
document traces that design from the root proposition down to the bounded
Trusted Computing Base (TCB).

## 1. System Proposition (`P = L ∧ S`)

Every authorized upstream request receives a valid, fresh `Authorization` header
over a streaming reverse proxy (`L`), while raw secrets and privileged
operations stay isolated across types, crates, disk, and network (`S`).

`P = (L1 ∧ L2 ∧ L3 ∧ L4) ∧ (S1 ∧ S2 ∧ S3)`

**Liveness (`L`)**

- **L1 (Valid specs)**: Every configured credential, proxy setting, and route resolves to a complete, valid specification before startup.
- **L2 (Token lifecycle)**: OAuth 2.1 discovery, dynamic client registration, code exchange, and freshness evaluation yield usable upstream tokens.
- **L3 (Singleflight refresh)**: Concurrent requests for an expiring token trigger at most one upstream refresh.
- **L4 (Streaming proxy forwarding)**: Longest-prefix routing forwards HTTP and SSE streams incrementally with RFC 9110 hop-by-hop filtering and without following upstream redirects.

**Safety (`S`)**

- **S1 (Secret non-leakage)**: No `/token/*` HTTP endpoint exists; affine `!Clone` `AuthorizedHeader` moves directly from `TokenDispenser` into outbound `rustls` HTTPS, while raw secrets never leak into logs, errors, status views, or accidental serialization.
- **S2 (Authority & flow isolation)**: Inbound proxy traffic requires a constant-time `VerifiedGatewayToken`, upstream `WWW-Authenticate` headers are stripped via `SanitizedUpstreamResponse`, the operator UI cannot dispense tokens, cross-site POSTs require `SameOriginPost`, and callback `state` is affine and single-use (`VerifiedHandshake`).
- **S3 (Staged config & authenticated storage)**: A single `config.toml` unifies `credentials`, `proxy`, and `routes` through `RawConfig -> SyntaxCheckedConfig -> ResolvedConfig` (so build-time checks never touch runtime secrets), while persisted tokens use atomic `0600` files and AAD-bound AEAD at rest.

## 2. Curry-Howard Mapping (`Proposition -> Rust Type & Cargo Boundary`)

| Prop | Invariant | Compile-time mechanism |
|---|---|---|
| `L1` | Complete credential, proxy & route specs | `CredentialSpec`, `DiscoveryMode`, `StaticSpec::new`, `RouteTable` |
| `L2` | Checked freshness & refresh evidence | `TokenSet::refresh_decision` -> `RefreshDecision<'a>` |
| `L3` | Lock-gated singleflight refresh | Private `RefreshPermit<'a>` + `SingleflightRefresher` |
| `L4` | Safe longest-prefix streaming proxy | `RoutePrefix`/`RouteSpec`, `build_upstream_client`, `SanitizedUpstreamResponse` |
| `S1` | Affine secrets & zero `/token/*` exposure | `SecretString`, `!Clone` `AuthorizedHeader`/`PkceVerifier`, zero `serde` in `kernel` |
| `S2` | Crate-isolated proxy/UI, gateway auth, CSRF, one-time state | `proxy` ⊥ `auth`, `VerifiedGatewayToken(())`, `SanitizedUpstreamResponse`, `SameOriginPost(())`, `!Clone` `VerifiedHandshake` |
| `S3` | Unified staged config & ID-bound AEAD | `RawConfig` -> `SyntaxCheckedConfig` -> `ResolvedConfig`, `&CredentialId` AAD |

### Affine Secret Witnesses & Compile-Fail Proofs (`SecretString`, `AuthorizedHeader`, `PkceVerifier`)

- `SecretString` (`crates/kernel/src/secret.rs`) zeroizes on drop, compares in constant time (`subtle::ConstantTimeEq`), and omits `Debug`, `Display`, and `Serialize` — breaking accidental `#[derive(Debug/Serialize)]` on any containing struct.
- `AuthorizedHeader` omits `Clone`, `Copy`, `Display`, and `Serialize`, marks its `HeaderValue` sensitive, and is constructible only inside `oauth-broker-kernel` (`StaticSpec::dispense_header` or `TokenSet::to_authorized_header`).
- `AuthorizedHeader::into_header_value(self)` consumes the header by move inside `crates/proxy/src/forward.rs`, so a dispensed credential attaches to at most one outbound upstream request.
- `PkceVerifier` omits `Clone` and `Copy`, zeroizes on drop, derives its RFC 7636 `S256` challenge inside `crates/kernel/src/secret.rs` (`s256_challenge`), and moves once via `into_secret(self)` into `TokenExchangeRequest`.
- Five `compile_fail` doctests in `crates/kernel/src/secret.rs` verify under `cargo test` that `SecretString` rejects `{:?}`/`{}`, `PkceVerifier` rejects `.clone()`, and `AuthorizedHeader` rejects both `.clone()` and double `into_header_value()`.
- `TokenSet`, `RegisteredClient`, and `StoredRecord` omit `Serialize` and `Display` (enforced by zero `serde` in `oauth-broker-kernel`); `CredentialStatusView` holds zero secret fields, and callback inputs (`CallbackQuery`, `PasteCallbackForm`) omit `Debug`.

### Gateway Auth & Sanitized Proxy Witnesses (`VerifiedGatewayToken(())`, `SanitizedUpstreamResponse`, `RouteTable`)

- `VerifiedGatewayToken(())` (`crates/proxy/src/gateway_auth.rs`) keeps its inner unit field private to its `FromRequestParts` extractor; `proxy_handler` requires it first and passes it to `forward_request`, making unauthenticated forwarding uncompilable.
- Under `GatewayAuthMode::Bearer(GatewayToken)`, `GatewayToken::verify_authorization_header` inspects `get_all(AUTHORIZATION)`, rejecting missing, duplicate, or constant-time-mismatched headers with `401` and no `WWW-Authenticate`.
- `RouteTable::resolve` (`crates/kernel/src/route.rs`) matches pre-sorted longest prefixes on path-segment boundaries, rejects raw or percent-encoded `.`/`..` traversal and backslashes, and rewrites upstream URLs while preserving query strings.
- `SanitizedUpstreamResponse` (`crates/proxy/src/forward.rs`) keeps its fields and `from_upstream` constructor private so every upstream response strips RFC 9110 §7.6.1 and `Connection`-nominated hop-by-hop headers (plus `WWW-Authenticate` when enabled) before streaming via `Body::from_stream`.

### Singleflight Lock Witness (`RefreshPermit<'a>` + `RefreshDecision`)

- `TokenSet::refresh_decision(now, margin)` returns `Serve`, `Refresh { refresh_token, expired }`, or `ExpiredUnrefreshable`, carrying `&SecretString` evidence without `Option` unwrapping.
- `SingleflightRefresher` (`crates/proxy/src/singleflight.rs`) owns `OAuthClient` and `CredentialLocks` privately, making outbound `refresh_token` calls unreachable without a private `RefreshPermit<'a>`.
- `RefreshPermit<'a>` binds an `OwnedMutexGuard<()>` to `&'a CredentialId` and reloads `CredentialStore` (double-checked locking) before refreshing.
- Routine refreshes omit `scopes` (RFC 6749 §6) to preserve granted scopes; `invalid_grant` clears the stale token while preserving DCR registration.

### Affine Handshake & CSRF Witnesses (`PendingAuth` -> `VerifiedHandshake`, `SameOriginPost(())`)

- `PendingAuth`, `VerifiedHandshake`, and `ResolvedClient` omit `Clone`/`Copy`, with all fields of `PendingAuth` and `VerifiedHandshake` private to `crates/auth/src/pending.rs`.
- `PendingTable::consume` atomically removes the 256-bit `state`, enforces strict expiry (`now < expires_at`), and preserves entries when a manual paste targets the wrong credential.
- `VerifiedHandshake::into_exchange(self, code)` consumes the witness by move (moving `PkceVerifier` via `into_secret`) so state replay is a compile error, while newly registered RFC 7591 DCR clients remain in memory until code exchange succeeds.
- `SameOriginPost(())` (`crates/auth/src/csrf.rs`) keeps its unit field private to its `FromRequestParts` extractor; every state-changing UI `POST` handler (`/auth/start/{cred}`, `/auth/paste/{cred}`, `/auth/revoke/{cred}`) requires it, rejecting any `Sec-Fetch-Site` header (checked via `get_all`) other than `same-origin` or `none` with HTTP `403`.

### 3-Stage Unified Config (`RawConfig -> SyntaxCheckedConfig -> ResolvedConfig`)

- `RawConfig` (`crates/cli/src/config/raw.rs`) parses a single `config.toml` unifying `[server]`, `[proxy]`, `[ui]`, `[storage]`, `[credentials.*]`, and `[routes.*]` with `deny_unknown_fields` and `*_env`/`*_file`-only secret references.
- `SyntaxCheckedConfig` (`crates/cli/src/config/checked.rs`) has private fields constructible only via `RawConfig::check_syntax()`, validating fail-closed `[proxy]` auth arity, distinct listeners, URLs, `DiscoveryMode`, reserved `extra_auth_params`, route prefixes (forbidding `/_healthz` and `/healthz`), route-to-credential referential integrity, and forbidden route headers without touching runtime secrets (`check --syntax-only`).
- `ResolvedConfig` (`crates/cli/src/config/resolved.rs`) has private fields constructible only via `SyntaxCheckedConfig::resolve()`, resolving secret references, pre-validating `GatewayToken` and `StaticSpec` headers, and unpacking pure `oauth-broker-kernel` values via `into_parts()`.
- `oauth_broker_proxy::serve` and `oauth_broker_auth::serve` accept only `kernel` types and constructed controllers, preventing startup on unresolved config; `oauth-broker status` constructs only `AuthController`, never `TokenDispenser`.

## 3. 5-Crate Cargo Workspace DAG & Directory Layout

```text
                        oauth-broker-kernel
                     (pure domain, zero serde)
                    /            |             \
    oauth-broker-infra   oauth-broker-proxy   oauth-broker-auth
    (vault + protocol)   (dispenser + proxy)  (handshake + UI)
                    \            |             /
                            oauth-broker
                    (crates/cli: config + main)
```

Splitting the workspace along security boundaries upgrades isolation from a
manual `grep` audit to a **`Cargo.toml` + `rustc` compile-time impossibility**.
Neither sibling crate can import the other or pull forbidden I/O stacks without
explicitly modifying `Cargo.toml`.

### Crate Dependency Rules (`cargo tree -e normal --depth 1`)

- **`oauth-broker-kernel`**: Root of the DAG with zero `serde`, `toml`, `reqwest`, `oauth2`, `axum`, `maud`, `chacha20poly1305`, or `clap`; domain records cannot derive `Serialize`, so every wire and storage format owns private DTOs in its boundary crate.
- **`oauth-broker-infra`**: Depends only on `oauth-broker-kernel` (zero `axum`, `maud`, `toml`, `clap`, `oauth-broker-proxy`, or `oauth-broker-auth`).
- **`oauth-broker-proxy`**: Depends only on `oauth-broker-kernel` (zero `oauth-broker-auth`, `oauth-broker-infra`, `maud`, `oauth2`, `chacha20poly1305`, or `serde`); exports strictly `TokenDispenser`, `build_upstream_client`, `build_router`, `build_router_with_client`, and `serve`.
- **`oauth-broker-auth`**: Depends only on `oauth-broker-kernel` (zero `oauth-broker-proxy`, `oauth-broker-infra`, `reqwest`, `oauth2`, or `chacha20poly1305`); exports strictly `AuthController`, `router`, and `serve`, making token dispensing or proxying from the UI structurally impossible.
- **`oauth-broker` (`crates/cli`)**: Sole composition root wiring all four library crates with zero direct `axum`, `reqwest`, `maud`, `oauth2`, or `chacha20poly1305` dependencies; `proxy` and `auth` coordinate exclusively through `kernel` traits and primitives (`CredentialStore`, `OAuthClient`, `CredentialLocks`, `LastErrors`).

### Directory Layout

```text
crates/
├── kernel/                    # oauth-broker-kernel (pure domain, zero serde)
│   ├── src/
│   │   ├── lib.rs
│   │   ├── clock.rs           # Clock trait, SystemClock, FakeClock, overflow-safe Duration helpers
│   │   ├── error.rs           # Layer-scoped error enums
│   │   ├── id.rs              # Validated CredentialId (path- & URL-safe)
│   │   ├── oauth.rs           # OAuthClient trait, discover_metadata(), authorization URL builder
│   │   ├── route.rs           # RoutePrefix, RouteSpec, RouteTable, GatewayAuthMode, ProxySettings
│   │   ├── secret.rs          # SecretString, EncryptionKey, PkceVerifier, AuthorizedHeader, GatewayToken (+ 5 compile_fail doctests)
│   │   ├── spec.rs            # CredentialSpec, StaticSpec, OAuthSpec, DiscoveryMode, ServerSettings, UiSettings, StorageSpec
│   │   ├── store.rs           # CredentialStore trait
│   │   └── token.rs           # TokenSet, RefreshDecision, StoredRecord, CredentialStatusView, CredentialLocks, LastErrors
│   └── tests/kernel_test.rs
├── infra/                     # oauth-broker-infra (vault + outbound OAuth 2.1)
│   ├── src/
│   │   ├── lib.rs
│   │   ├── vault/
│   │   │   ├── mod.rs         # build_store() & re-exports (codec is private)
│   │   │   ├── codec.rs       # Private zeroizing persistence DTOs
│   │   │   ├── file.rs        # ByteStore trait, AtomicFileBackend (0700/0600), FileStore
│   │   │   ├── aead.rs        # ChaCha20-Poly1305 seal/unseal, EncryptedStore, EncryptedFileStore
│   │   │   └── memory.rs      # MemoryStore, MemoryByteStore
│   │   └── protocol/
│   │       ├── mod.rs         # Protocol facade
│   │       ├── client.rs      # ReqwestOAuthClient (rustls, redirect::Policy::none())
│   │       ├── discovery.rs   # RFC 9728 + RFC 8414 / OIDC discovery
│   │       └── dcr.rs         # RFC 7591 Dynamic Client Registration
│   └── tests/{vault_test.rs,protocol_test.rs}
├── proxy/                     # oauth-broker-proxy (dispenser + streaming reverse proxy)
│   ├── src/
│   │   ├── lib.rs             # Exports only TokenDispenser, build_upstream_client, build_router*, serve
│   │   ├── dispenser.rs       # TokenDispenser (new, dispense)
│   │   ├── singleflight.rs    # Private RefreshPermit<'a> & SingleflightRefresher
│   │   ├── gateway_auth.rs    # VerifiedGatewayToken(()) constant-time Bearer extractor
│   │   ├── forward.rs         # Streaming HTTP/SSE forwarder, rustls client, SanitizedUpstreamResponse
│   │   └── router.rs          # Proxy router (/_healthz, /healthz, fallback) & serve()
│   └── tests/proxy_test.rs
├── auth/                      # oauth-broker-auth (handshake + zero-JS UI)
│   ├── src/
│   │   ├── lib.rs             # Exports only AuthController, router, serve
│   │   ├── handshake.rs       # AuthController (start, complete, complete_from_url, revoke, status)
│   │   ├── pending.rs         # Affine PendingAuth, VerifiedHandshake, PendingTable
│   │   ├── resolve.rs         # Discovery & DCR client resolution (ResolvedClient)
│   │   ├── csrf.rs            # SameOriginPost(()) Fetch Metadata extractor
│   │   ├── views.rs           # Zero-JS maud HTML views & security headers
│   │   └── router.rs          # Operator UI router (/, /auth/*, /_healthz, /healthz) & serve()
│   └── tests/auth_test.rs
└── cli/                       # oauth-broker (config pipeline + composition root)
    ├── src/
    │   ├── lib.rs
    │   ├── main.rs            # CLI (serve / check / status) & sole composition root
    │   └── config/
    │       ├── mod.rs
    │       ├── raw.rs         # Stage 1: RawConfig (TOML, deny_unknown_fields)
    │       ├── checked.rs     # Stage 2: SyntaxCheckedConfig (build-time validation)
    │       ├── resolved.rs    # Stage 3: ResolvedConfig (secret resolution -> kernel)
    │       └── secret_ref.rs  # *_env / *_file loaders & 32-byte key parser
    └── tests/config_test.rs
```

## 4. Network Boundary

- **Dual listeners**: `proxy_listen` (default `127.0.0.1:8090`, serving proxied routes and health probes) and `ui_listen` (default `127.0.0.1:8092`, serving `/`, `/auth/*`, and health probes) bind to distinct sockets enforced by `SyntaxCheckedConfig`.
- **Zero `/token/*` endpoint**: Neither listener exposes any raw-token endpoint; upstream credentials move directly in-process from `TokenDispenser` into outbound HTTPS requests (`/token/*` and `/auth/*` return `404` on `proxy_listen`, and `/token/*` returns `404` on `ui_listen`).
- **Unauthenticated health probes**: Both listeners serve unauthenticated `GET /_healthz` and `GET /healthz`, and `SyntaxCheckedConfig` rejects proxy routes under either prefix.
- **Constant-time inbound Bearer auth**: `proxy_listen` is fail-closed via `[proxy]` (`auth_token_env` XOR `auth_token_file` XOR explicit `allow_unauthenticated = true`), validating strictly one `Authorization: Bearer <token>` header in constant time and rejecting failures with `401` (`Cache-Control: no-store`, no `WWW-Authenticate`).
- **Streaming forwarding, no redirects, `-WWW-Authenticate`**: Outbound forwarding streams HTTP and SSE bodies without full-body buffering (`request_timeout` defaults to `None`), strips hop-by-hop/`Host`/inbound `Authorization` headers, disables redirects (`redirect::Policy::none()`), applies route `extra_headers` authoritatively, injects `AuthorizedHeader` last over `rustls`, and strips upstream `WWW-Authenticate` by default (`strip_www_authenticate = true`) so clients do not trigger competing OAuth flows.
- **Zero-JS CSP on UI**: The `maud` HTML UI serves zero JavaScript with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
- **Inbound TLS at the edge**: Local listeners speak plain HTTP and leave inbound TLS termination and network ACLs to Tailscale (`tailscale serve`) or an existing edge proxy, while all outbound OAuth and upstream proxy connections use `rustls` HTTPS directly.

## 5. Trusted Computing Base (TCB)

Manual security review is bounded to **8 files** across the workspace (**3**
secret-exposure sites and **5** boundary/storage primitives). Everything else is
enforced by `rustc`, affine ownership, and `Cargo.toml` crate isolation.

### Secret Exposure Boundaries (`expose_secret()` — Strictly 3 Files)

Verify with `grep -rn '\.expose_secret(' crates/*/src/` (zero matches in
`crates/proxy/`, `crates/auth/`, `crates/cli/`, or any other `kernel`/`infra`
source file):

1. `crates/kernel/src/secret.rs` — `SecretString` / `EncryptionKey` core, `PkceVerifier::s256_challenge`, `AuthorizedHeader::from_scheme_and_token` (`Zeroizing<String>` + `HeaderValue::set_sensitive(true)`), and `GatewayToken::verify_authorization_header` (constant-time `subtle::ConstantTimeEq`).
2. `crates/infra/src/vault/codec.rs` — Private `TokenSetDto` and `RegisteredClientDto` persistence boundaries, explicitly zeroized in `Drop`.
3. `crates/infra/src/protocol/client.rs` — Copies `client_secret`, `code`, `pkce_verifier`, and `refresh_token` into `oauth2` wire requests over `rustls` with HTTP redirects disabled (`redirect::Policy::none()`).

### Boundary, Storage & Crypto Primitives (5 Files)

1. `crates/infra/src/vault/aead.rs` — ChaCha20-Poly1305 `seal` / `unseal` (`EncryptionKey::as_bytes()`), fresh 96-bit `OsRng` nonce per write, mandatory `&CredentialId` AAD binding, and `Zeroizing` plaintext buffers.
2. `crates/infra/src/vault/file.rs` — `AtomicFileBackend` enforcing `0700` directories and `0600` files via random sibling temp files (`create_new(true)` / `O_EXCL`), `sync_all()`, atomic `rename()`, and directory fsync.
3. `crates/proxy/src/gateway_auth.rs` — `VerifiedGatewayToken` `FromRequestParts` extractor enforcing `GatewayAuthMode` and rejecting failures with secret-free `401` (`Cache-Control: no-store`, no `WWW-Authenticate`).
4. `crates/proxy/src/forward.rs` — `build_upstream_client` (`rustls` + `redirect::Policy::none()`), RFC 9110 hop-by-hop filtering, affine `AuthorizedHeader::into_header_value` move, and `SanitizedUpstreamResponse` (`-WWW-Authenticate` + streaming `Body::from_stream`).
5. `crates/auth/src/csrf.rs` — `SameOriginPost` `FromRequestParts` check validating every `Sec-Fetch-Site` header via `get_all`.
