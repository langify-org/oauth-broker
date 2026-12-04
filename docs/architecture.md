# Architecture

English | [日本語](architecture.ja.md)

Back to [README](../README.md) · See also [Configuration](configuration.md)

`oauth-broker` encodes its correctness and security guarantees directly in
Rust's type system, affine ownership, and module visibility. This document
traces that design from the root proposition down to the audited Trusted
Computing Base (TCB).

## 1. System Proposition (`P = L ∧ S`)

Every authorized upstream request receives a valid, fresh `Authorization` header
(`L`), while raw secrets and privileged operations stay isolated across types,
modules, disk, and network (`S`).

`P = (L1 ∧ L2 ∧ L3) ∧ (S1 ∧ S2 ∧ S3)`

**Liveness (`L`)**

- **L1 (Valid specs)**: Every configured credential resolves to a complete, valid specification before startup.
- **L2 (Token lifecycle)**: OAuth 2.1 discovery, dynamic client registration, code exchange, and freshness evaluation yield usable upstream tokens.
- **L3 (Singleflight refresh)**: Concurrent requests for an expiring token trigger at most one upstream refresh.

**Safety (`S`)**

- **S1 (Secret non-leakage)**: Raw tokens, client secrets, and encryption keys never leak into logs, errors, status views, or accidental serialization.
- **S2 (Authority & flow isolation)**: The operator UI cannot dispense tokens, cross-site POSTs are blocked, and callback `state` is single-use.
- **S3 (Staged config & authenticated storage)**: Build-time checks never touch runtime secrets, and persisted tokens are tamper- and swap-resistant at rest.

## 2. Curry-Howard Mapping (`Proposition -> Rust Type`)

| Prop | Invariant | Compile-time mechanism |
|---|---|---|
| `L1` | Complete credential & endpoint specs | `CredentialSpec`, `DiscoveryMode`, `StaticSpec::new` |
| `L2` | Checked freshness & refresh evidence | `TokenSet::refresh_decision` -> `RefreshDecision<'a>` |
| `L3` | Lock-gated singleflight refresh | Private `RefreshPermit<'a>` + `SingleflightRefresher` |
| `S1` | No accidental secret exposure | `SecretString`, `AuthorizedHeader`, non-`Serialize` records |
| `S2` | UI/token split, CSRF, one-time state | `TokenDispenser` vs `AuthController`, `SameOriginPost(())`, `!Clone` handshake |
| `S3` | Build/runtime split & bound AEAD | `RawConfig` -> `SyntaxCheckedConfig` -> `ResolvedConfig`, `&CredentialId` AAD |

### Capability Split (`TokenDispenser` vs `AuthController`)

- `dispenser::TokenDispenser` exposes only `new` and `dispense(&CredentialId) -> Result<AuthorizedHeader, DispenseError>`.
- `handshake::AuthController` exposes `start`, `complete`, `complete_from_url`, `revoke`, `status`, and `status_all` — never returning `AuthorizedHeader` or `SecretString`.
- Neither module imports the other; they coordinate solely through `kernel` primitives (`CredentialLocks`, `LastErrors`) and `vault::CredentialStore`.

### Affine Handshake (`PendingAuth` -> `VerifiedHandshake`)

- `PendingAuth`, `VerifiedHandshake`, and `ResolvedClient` omit `Clone`/`Copy`, and `PendingAuth` / `VerifiedHandshake` keep all fields private to `src/handshake/pending.rs`.
- `PendingTable::consume` atomically removes the 256-bit `state`, enforces strict expiry (`now < expires_at`), and preserves entries when a paste targets the wrong credential.
- `VerifiedHandshake::into_exchange(self, code)` consumes the witness by move to build `TokenExchangeRequest`, turning state replay into a compile error.
- Newly registered RFC 7591 DCR clients stay in memory inside `PendingAuth` until code exchange succeeds, preventing orphaned records on abandoned logins.

### Singleflight Lock Witness (`RefreshPermit<'a>` + `RefreshDecision`)

- `TokenSet::refresh_decision(now, margin)` returns `Serve`, `Refresh { refresh_token, expired }`, or `ExpiredUnrefreshable`, carrying `&SecretString` evidence without `Option` unwrapping.
- `SingleflightRefresher` (`src/dispenser/singleflight.rs`) owns `OAuthClient` privately, making outbound `refresh_token` calls unreachable without a `RefreshPermit<'a>`.
- `RefreshPermit<'a>` binds an `OwnedMutexGuard<()>` from `CredentialLocks` to `&'a CredentialId`, then reloads `CredentialStore` (double-checked locking) before refreshing.
- Routine refreshes send empty `scopes` (RFC 6749 §6) to preserve granted scopes; `invalid_grant` clears the stale token while preserving DCR registration.

### CSRF Extractor Witness (`SameOriginPost(())`)

- `SameOriginPost(())` holds a private unit field inside `src/boundary/auth/csrf.rs`, preventing construction outside its `FromRequestParts` extractor.
- Every state-changing UI `POST` handler (`/auth/start/{cred}`, `/auth/paste/{cred}`, `/auth/revoke/{cred}`) requires a `SameOriginPost` parameter.
- The extractor inspects all `Sec-Fetch-Site` headers via `get_all`, rejecting any value other than `same-origin` or `none` with HTTP `403`.

### 3-Stage Config (`RawConfig -> SyntaxCheckedConfig -> ResolvedConfig`)

- `RawConfig` (`src/config/raw.rs`) parses TOML with `deny_unknown_fields` and accepts only `*_env` / `*_file` references for secrets (never inline values).
- `SyntaxCheckedConfig` (`src/config/checked.rs`) has private fields constructible only via `RawConfig::check_syntax()`, checking URLs, distinct listeners, `DiscoveryMode`, reserved `extra_auth_params`, and reference arity without reading env vars or secret files (`check --syntax-only`).
- `ResolvedConfig` (`src/config/resolved.rs`) has private fields constructible only via `SyntaxCheckedConfig::resolve()`, resolving secrets and pre-validating `StaticSpec` headers before unpacking into pure `kernel` types via `into_parts()`.
- `boundary::serve` accepts only `kernel` settings plus constructed `TokenDispenser` and `AuthController`, so the daemon cannot start on unresolved config.

### Secret Types (`SecretString`, `AuthorizedHeader`, Non-`Serialize` Records)

- `SecretString` (`src/kernel/secret.rs`) zeroizes on drop, compares in constant time, and omits `Debug`, `Display`, and `Serialize` — breaking `#[derive(Debug/Serialize)]` on any containing struct.
- `AuthorizedHeader` wraps a `sensitive` `HeaderValue` constructible only inside `crate::kernel` (via `StaticSpec` or `TokenSet::to_authorized_header`), keeping raw secret strings out of `boundary::token`.
- `TokenSet`, `RegisteredClient`, and `StoredRecord` omit `Serialize` and `Display`; persistence flows exclusively through private zeroizing DTOs in `src/vault/codec.rs`.
- `CredentialStatusView` contains zero secret fields, and callback inputs (`CallbackQuery`, `PasteCallbackForm`) omit `Debug` so authorization codes are never logged.

## 3. Module DAG & Directory Layout

```text
                       kernel
                   /            \
            vault & protocol    config
               /        \          |
         dispenser   handshake     |   (mutually independent)
             |           |         |
      boundary/token boundary/auth |   (S2 isolation)
              \         /          |
            boundary/mod.rs        |
                    \             /
                        main.rs        (sole composition root)
```

### Dependency Rules

Verify mechanically with `grep -rn "crate::" src/`:

- `kernel` imports no other `crate::` module.
- `vault`, `protocol`, and `config` import only `kernel` (and their own submodules).
- `dispenser` imports only `kernel`, `vault`, and `protocol`.
- `handshake` imports only `kernel`, `vault`, and `protocol`.
- `boundary/token.rs` imports only `kernel` and `dispenser`.
- `boundary/auth/*` imports only `kernel` and `handshake` (`csrf.rs` and `views.rs` import only `kernel`).
- `boundary/mod.rs` and `main.rs` are the only files wiring `dispenser` and `handshake` together; `main.rs` is the sole user of `config` and `vault::build_store`.

### Directory Layout

```text
src/
├── lib.rs
├── main.rs                    # CLI (serve / check / status) & composition root
├── kernel/
│   ├── mod.rs
│   ├── clock.rs               # Clock trait, SystemClock, FakeClock
│   ├── error.rs               # Layer-scoped error enums
│   ├── id.rs                  # Validated CredentialId (path- & URL-safe)
│   ├── secret.rs              # SecretString, EncryptionKey, AuthorizedHeader
│   ├── spec.rs                # CredentialSpec, StaticSpec, OAuthSpec, DiscoveryMode
│   └── token.rs               # TokenSet, RefreshDecision, StoredRecord, CredentialStatusView, CredentialLocks, LastErrors
├── config/
│   ├── mod.rs
│   ├── raw.rs                 # Stage 1: RawConfig (TOML, deny_unknown_fields)
│   ├── checked.rs             # Stage 2: SyntaxCheckedConfig (build-time checks)
│   ├── resolved.rs            # Stage 3: ResolvedConfig (secret resolution -> kernel)
│   └── secret_ref.rs          # *_env / *_file loaders & 32-byte key parser
├── vault/
│   ├── mod.rs                 # CredentialStore trait & build_store()
│   ├── codec.rs               # Private zeroizing persistence DTOs
│   ├── file.rs                # ByteStore trait, AtomicFileBackend, FileStore
│   ├── aead.rs                # ChaCha20-Poly1305 seal/unseal, EncryptedStore, EncryptedFileStore
│   └── memory.rs              # MemoryStore, MemoryByteStore
├── protocol/
│   ├── mod.rs                 # OAuthClient trait, request DTOs, discover_metadata()
│   ├── client.rs              # ReqwestOAuthClient (rustls, redirects disabled)
│   ├── discovery.rs           # RFC 9728 + RFC 8414 / OIDC discovery
│   ├── dcr.rs                 # RFC 7591 Dynamic Client Registration
│   ├── pkce.rs                # CSPRNG state & PKCE S256 verifier/challenge
│   └── auth_url.rs            # Authorization URL builder (RFC 8707 resource, reserved-param guard)
├── dispenser/
│   ├── mod.rs                 # TokenDispenser (new, dispense)
│   └── singleflight.rs        # Private RefreshPermit<'a> & SingleflightRefresher
├── handshake/
│   ├── mod.rs                 # AuthController (start, complete, complete_from_url, revoke, status)
│   ├── pending.rs             # Affine PendingAuth, VerifiedHandshake, PendingTable
│   └── resolve.rs             # Proactive discovery & DCR client resolution
└── boundary/
    ├── mod.rs                 # Dual-listener serve() with SIGINT/SIGTERM shutdown
    ├── token.rs               # Internal GET /token/{cred} & health router
    └── auth/
        ├── mod.rs             # Operator UI router (/, /auth/*, health)
        ├── csrf.rs            # SameOriginPost(()) Fetch Metadata extractor
        └── views.rs           # Zero-JS maud HTML views & security headers

tests/
├── kernel_test.rs
├── config_test.rs
├── vault_test.rs
├── protocol_test.rs
├── dispenser_test.rs
├── handshake_test.rs
└── boundary_test.rs
```

## 4. Network & Proxy Boundary

- **Dual listeners**: `token_listen` (default `127.0.0.1:8091`, serving `GET /token/{cred}` and health) and `ui_listen` (default `127.0.0.1:8092`, serving `/`, `/auth/*`, and health) bind to distinct sockets validated by `SyntaxCheckedConfig`.
- **Caddy `forward_auth`**: Proxied routes call `forward_auth http://<token_listen>` with `uri /token/<cred>`, strip the caller's inbound header (`header_up -Authorization`), and inject the minted upstream header (`copy_headers Authorization`). Token responses always set `Cache-Control: no-store`.
- **`/token/*` blocking**: Every Caddy virtual host explicitly returns `404` for `/token` and `/token/*`, backing up the structural absence of `/token/*` on `ui_listen`.
- **`WWW-Authenticate` stripping**: `boundary::token` never emits `WWW-Authenticate` (and accepts only `&'static str` error bodies), while Caddy strips upstream `WWW-Authenticate` (`header_down -WWW-Authenticate`) so clients do not start their own OAuth flows.
- **Fail-closed inbound Bearer auth**: Caddy evaluates `{env.<VAR>} != "" && {http.request.header.Authorization} == "Bearer " + {env.<VAR>}` per request, returning `401` if unset, empty, or mismatched. Caddy's `environmentFile` is kept separate from `oauth-broker`'s.
- **Zero-JS CSP**: The `maud` HTML UI serves zero JavaScript with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.

## 5. Trusted Computing Base (TCB)

Manual security review is bounded to **7 files** in `src/`. Everything else is
enforced by the Rust type checker, affine ownership, and module visibility.

### Secret Exposure Boundaries (`expose_secret()` — 4 files)

Verify with `grep -rn "expose_secret" src/` (zero matches in `config/`, `dispenser/`, `handshake/`, `boundary/`, or `main.rs`):

- `src/kernel/secret.rs` — `SecretString` / `EncryptionKey` core and `AuthorizedHeader::from_scheme_and_token` (formats via `Zeroizing<String>` and sets `HeaderValue::set_sensitive(true)`).
- `src/vault/codec.rs` — Private `TokenSetDto` and `RegisteredClientDto` serialization boundaries, explicitly zeroized in `Drop`.
- `src/protocol/auth_url.rs` — Passes `pkce_verifier` to `SHA-256` (`pkce_s256_challenge`) to derive the public `code_challenge`.
- `src/protocol/client.rs` — Copies `client_secret`, `code`, `pkce_verifier`, and `refresh_token` into `oauth2` wire requests over rustls with HTTP redirects disabled (`Policy::none()`).

### Storage, Crypto & Request Primitives (3 files)

- `src/vault/aead.rs` — ChaCha20-Poly1305 `seal` / `unseal` (`EncryptionKey::as_bytes()`), fresh 96-bit `OsRng` nonce per write, mandatory `&CredentialId` AAD binding, and `Zeroizing` plaintext buffers.
- `src/vault/file.rs` — `AtomicFileBackend` enforcing `0700` directories and `0600` files via random sibling temp files (`create_new(true)` / `O_EXCL`), `sync_all()`, and atomic `rename()`.
- `src/boundary/auth/csrf.rs` — `SameOriginPost` `FromRequestParts` check validating every `Sec-Fetch-Site` header.
