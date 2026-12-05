# Architecture

English | [日本語](architecture.ja.md)

Back to [README](../README.md) · See also [Configuration](configuration.md)

`oauth-broker` separates security claims into three explicit tiers: properties enforced at compile time by `rustc` and `Cargo.toml`, runtime invariants checked by exhaustive model checking and integration tests, and external axioms outside the broker's control.
Two rules keep the tiers honest. **A claim is never stronger than its mechanism**: the UI says "revoked" only when the provider confirmed it, and nothing is called a rate limiter that does not limit. **An assumption about something outside the broker** — a browser, an upstream, a provider, the network — **is eliminated if it can be, checked if it cannot, and otherwise written down in Tier 3**, in that order of preference.
The design has zero protocol-specific coupling beyond HTTP and OAuth 2.1.

## 1. Workspace Topology & Dependency Firewall

```text
                Spec<Parsed> + $CREDENTIALS_DIRECTORY
                                 |
                         broker_core::open()
               (Spec<Parsed> -> Spec<Loaded>, opens Vault)
                    /            |             \
                   v             v              v
              Dataplane       Operator     ShutdownHandle
                  |              |          (SIGTERM drain)
                  v              v
     proxy_listen (:8090)   ui_listen (:8092)
     - Req<Raw->Armed>      - Host + Sec-Fetch-Site/Origin provenance
     - CleanPath & ACL      - &SessionProof + constant-time AuthGate
     - 1x 401 replay        - revocable 12h epoch sessions & flow cookie
     - rustls + PermitBody  - zero-JS Maud HTML + /api/status
     - audit line/request   - audit events + reported revoke outcome
     (both listeners: serve.rs, plain HTTP/1.1, 30s request-head deadline)
```

```text
crates/
├── broker-core/            # Trusted Computing Base (lib, #![forbid(unsafe_code)])
│   ├── src/
│   │   ├── lib.rs          # Public surface + 4 compile_fail doctests
│   │   ├── refined.rs      # Refined<T, P>, URL types, CleanPath, clamp_expiry_secs/safe_mono_add, canonical_sha256
│   │   ├── spec.rs         # Phase-indexed Spec<Parsed> -> Spec<Loaded>, DenyUnknown, binding_hash, carve-out check
│   │   ├── time.rs         # Std-only UTC RFC 3339 formatter (zero chrono)
│   │   ├── secret.rs       # [pub(crate)] Secret<K> (!Clone), VaultKey, ExposeWitness, KeyedVerifier, AuthGate (no limiter, TTL-bounded sessions)
│   │   ├── sealed.rs       # [pub(crate)] SealedFile<T> (OBV1 XChaCha20-Poly1305, 0700/0600, O_NOFOLLOW)
│   │   ├── chain.rs        # [pub(crate)] Dependent Chain telescope, #[must_use] Displaced, VaultStore
│   │   ├── lifecycle.rs    # [pub(crate)] 16-cell lease/view_state, Slot::step, PendingTable, BFS + fuzzer
│   │   ├── pipeline.rs     # [pub(crate)] Req<S>, Pre vs 401-free Post, strip_headers, PermitBody
│   │   ├── outbound.rs     # [pub(crate)] rustls OutboundClient + direct sensitive header injection, RevokeAttempt
│   │   ├── oauth.rs        # [pub(crate)] RFC 9728/8414/7591/7636/9207/7009 protocol, #[must_use] RemoteRevocation
│   │   └── runtime.rs      # [pub(crate)] open(), effect interpreter, Watchdog, Dataplane/Operator/ShutdownHandle, audit events
│   └── tests/integration_test.rs
└── oauth-broker/           # Thin CLI / HTTP shell (bin, #![forbid(unsafe_code)])
    ├── src/
    │   ├── lib.rs          # Module map of the shell
    │   ├── main.rs         # CLI, listener wiring, startup exposure warnings, shutdown
    │   ├── config.rs       # TOML -> Spec<Parsed> (never opens a secret file)
    │   ├── proxy.rs        # Streaming adapter around Dataplane
    │   ├── serve.rs        # HTTP/1.1 accept loop with a request-head deadline
    │   └── ui.rs           # Zero-JS UI: Host/provenance guards, cookie scope, outcome notices
    └── tests/bin_test.rs
```

`crates/oauth-broker/Cargo.toml` depends only on `broker-core`, `axum`, `hyper`, `hyper-util`, `maud`, `clap`, `toml`, `serde`, `serde_json`, `thiserror`, `tokio`, `bytes`, `http`, `http-body-util`, `tracing`, and `tracing-subscriber`.
It has **zero** direct dependency on `reqwest`, `chacha20poly1305`, `zeroize`, `sha2`, `subtle`, `getrandom`, `url`, `percent-encoding`, `base64`, or `tower`.
Across workspace `Cargo.toml` files, `oauth2`, `chrono`, `rand`, `async-trait`, and `futures-util` are absent as direct dependencies (transitive crates such as `rand` or `futures-util` pulled in by `axum`, `reqwest`, or `chacha20poly1305` remain in `Cargo.lock`).

## 2. Four Core Definitions

1. **`lease` (16 cells) + `observe_401` + `on_401` (32 cells) + `view_state` (16 cells)** (`lifecycle.rs`):
   Grant decisions factor over two finite axes: `Freshness` (`Missing | Fresh | Stale | Expired`) × `Repair` (`Spawn | Join | Cooling | Impossible`), where both backoff and the 60s forced-refresh cooldown map into `Repair::Cooling` (zero phantom axes, zero `unreachable!()`).
   A compile-time `const _: ()` block exhaustively verifies every cell: `Missing`/`Expired` never serve, `Join`/`Cooling`/`Impossible` never spawn, `on_401` retries stale generations immediately (`RetryNow`) and maps current-generation `401`s via `observe_401`, and `view_state` stays coherent with `lease` (`NeedsLogin` ↔ `NeedsLogin`, `Backoff` ↔ `Backoff`).
2. **Dependent `Chain` telescope + `#[must_use] Displaced`** (`chain.rs`):
   `Chain` is `Unpinned | Pinned(Box<PinnedEndpoints>) | Registered(Arc<Issuer>) | Granted(Arc<Issuer>, Grant)`.
   A `Grant` cannot exist outside the `Issuer` that minted it: `install_initial_stage12()` only installs Stage 1/2 on `Unpinned | Pinned(_)`, so when a `Registered` or `Granted` chain already exists, Stage 1/2 replacement happens atomically on handshake commit (an abandoned re-login in `begin()` never mutates a live grant's issuer or token endpoint).
   `Chain::rebase_grant` unconditionally returns any superseded grant in `#[must_use] Displaced` (`Vec<RevokeItem>` holding typed `RevokeSecret::{Access, Refresh}` + `Arc<Issuer>`); a single unified exit filter at the end of `Slot::step` then drops any `Effect::RevokeRemote` item whose issuer shares `same_grant_scope` with the post-step live `Chain::Granted` (preventing RFC 7009 §2.1 grant-wide self-revocation on providers like Google across same-issuer re-login, failed handshake persist, drained stale commits, and stale-epoch refresh orphans, while still revoking cross-issuer switches and orphans after explicit `Revoke` or `InvalidGrant`).
3. **Pure Mealy `Slot::step(now_mono, now_unix, Event) -> Vec<Effect>`** (`lifecycle.rs`, `runtime.rs`):
   Production (`interpret_effects`) and the bounded exhaustive BFS state-space exploration execute the **exact same `Slot::step`** against a ghost disk and token conservation ledger.
4. **Typestate `Req<Raw, B> -> Req<Authed, B> -> Req<Routed<'r>, B> -> Armed<'r, B>` + `CleanPath` + 401-free `Post`** (`pipeline.rs`, `refined.rs`):
   `Raw::authenticate` validates Bearer auth before routing (preventing unauthenticated route enumeration).
   `CleanPath` canonicalizes percent-encoded RFC 3986 unreserved characters (`A-Za-z0-9-._~`) before both route matching and forwarding (e.g. `/api/%61dmin/x` → `/api/admin/x`) while preserving reserved/non-ASCII escapes and trailing slashes, and rejects `//`, `.`, `..`, `%2e%2e`, `/.%2E`, `..;`, `.;`, `/%2f`, `/%5c`, `\`, `%00`, NUL, and invalid UTF-8; left-division (`strip_prefix`) and prefix-preserving `join` prevent upstream base-path escapes. Non-dot matrix parameters (e.g. `/api/admin;v=1`) are preserved verbatim, and which spellings name the same resource (case, `;params`, reserved escapes) is the upstream's decision. A route allow-list therefore separates *authorities* — credentials and upstream origins — not paths inside one: `Spec::validate` rejects a client that holds route `P` but is denied route `Q` when `Q` forwards nothing `P` cannot (same credential and origin, `Q`'s upstream path under `P`'s, no `extra_headers` entry pinned only by `P`).
   Unified `strip_headers` removes RFC 9110 hop-by-hop + `Connection`-nominated headers plus `Authorization`, `Host`, `Forwarded`, and `X-Forwarded-*` on inbound requests (and `WWW-Authenticate`, `Set-Cookie`, and hop-by-hop headers on responses).
   Post-auth errors return `Post`, whose error enum has no `401` variant at compile time (`const _: ()` checked across all 7 variants); on the upstream success path, `check_upstream_status` additionally maps upstream `401` responses to `502` at runtime.

## 3. Tier 1 — Compile-Time Guarantees (`rustc`)

Both crates enforce `#![forbid(unsafe_code)]` with zero `pub(in crate::...)` visibility escapes.

| Mechanism | Source | What `rustc` Enforces |
|---|---|---|
| 2-crate direct-dep firewall | `crates/*/Cargo.toml` | `oauth-broker` cannot directly call `reqwest`, AEAD, crypto, or `url` crates without editing `Cargo.toml`. |
| Phase-indexed `Spec` & secret opacity | `spec.rs`, `secret.rs`, `sealed.rs`, `lib.rs` | `secret`, `sealed`, `chain`, `lifecycle`, `pipeline`, `oauth`, `outbound`, `runtime`, and `Loaded` are crate-private; `open()` reads secrets strictly inside `broker-core`. |
| Disjoint handles & `&SessionProof` | `runtime.rs` | `open()` returns `(Dataplane, Operator, ShutdownHandle)`; `Operator` returns zero tokens/headers, and `status`, `begin`, `complete`, `complete_from_url`, `revoke`, and `logout` all require an unforgeable `&SessionProof` (`!Clone`, private constructor). |
| Linear secrets & `Chain` / `Displaced` | `secret.rs`, `chain.rs` | `Secret<K>` and `VaultKey` are `!Clone` zeroize-on-drop; moving `Secret<Refresh>` into an active refresh makes duplicate concurrent refreshes on the same token unrepresentable; `Displaced` is `#[must_use]`. |
| Typestate pipeline & 401-free `Post` | `pipeline.rs` | `Armed` can only be constructed after `authenticate` → `route` → `arm`; `Post` error enum has no HTTP `401` variant (`const _: ()` verified; upstream `401` responses are additionally mapped to `502` at runtime). |
| Exhaustive 16-cell `lease` / `view_state` proof | `lifecycle.rs` | `const _: ()` verifies every `lease` (16), `on_401` (32), and `view_state` (16) cell at compile time. |
| Revocation outcome as a value | `oauth.rs`, `runtime.rs`, `ui.rs` | `Operator::revoke` returns `#[must_use] RemoteRevocation` instead of `()`; the UI turns it into a redirect code and wording through wildcard-free `match`es, so an outcome without its own wording does not compile. |

Four `compile_fail` doctests in `crates/broker-core/src/lib.rs` run under `cargo test`:
1. `broker_core::secret::Secret` is crate-private.
2. `broker_core::sealed::SealedFile` is crate-private.
3. `broker_core::Loaded` phase marker is crate-private.
4. `Operator::revoke` cannot be called without `&SessionProof`.

## 4. Tier 2 — Mechanically Checked & Tested Runtime Invariants

### Bounded Exhaustive BFS State-Space Exploration & Schedule Fuzzer (`lifecycle.rs`)

- **Bounded exhaustive BFS state-space exploration over the production `Slot::step`**: explores **9,937** canonical states and **129,378** transitions across interleaved leases, `401`s, rotating/non-rotating refreshes, `invalid_grant`, transient errors, watchdog timeouts/panics, post-watchdog late refresh completions, disk persist ok/fail, epoch-fenced stale writes, handshakes (including cross-issuer and refreshless grants), and revocations with **0** violations (`2,208` `active_no_refresh` states, `288` `visited_issuer2_granted` states, `1,293` `visited_refreshless_handshake_committed` commits, `7,033` watchdog recoveries, `3,168` post-watchdog same-epoch refresh recoveries, `16,397` persist failures, `8,205` epoch-fenced stale writes rejected, `13,682` same-issuer silent drops, `37,052` displaced/orphan revokes, and `129,378` token conservation, L3 exit-filter, & disk consistency checks).
- **Multi-seed schedule fuzzer**: **10 seeds × 1,000 steps** (`10,000` steps) asserting singleflight, persist-before-publish, disk epoch fencing & telescope integrity, and token conservation at every step with **0** violations.

### Refresh Liveness, Write Ordering & `SealedFile<T>` (`runtime.rs`, `chain.rs`, `sealed.rs`)

| Stage | Stored Data | Survives `revoke` / `invalid_grant` | Dropped On |
|---|---|---|---|
| Stage 1 | `endpoints` (pinned URLs + issuer) | Yes | `binding_hash` change (incl. `extra_auth_params`) or atomic replacement on handshake commit |
| Stage 2 | `registration` (RFC 7591 `client_id`) | Yes | `binding_hash` change or atomic replacement on handshake commit |
| Stage 3 | `grant` (`access`, optional `refresh`, expiry) | No (cleared identically) | `revoke()`, `invalid_grant`, or `binding_hash` change |

- **Watchdog liveness, post-watchdog recovery & SIGTERM drain**: detached `tokio::spawn` tasks increment `in_flight` via pre-spawn `InFlightGuard` before spawning; refresh tasks carry a 45s `Watchdog` timeout and RAII `RefreshGuard` (releasing the slot on panic/abort), and same-epoch `RefreshHttpDone` arriving after a lazy `check_watchdog` timeout is accepted cleanly (`Ok` stages persist, `InvalidGrant` clears Stage 3, `Transient` restores the refresh token without double-incrementing backoff). Operator `complete`, `revoke`, `logout`, and initial Stage 1/2 persists also run in tracked detached tasks so browser disconnects never cancel persistence or RFC 7009 revocation and `ShutdownHandle::drain(15s)` waits for them on `SIGTERM`/`SIGINT`.
- **Epoch-fenced asymmetric persist ordering**: every `Effect::Persist` carries its post-commit `(epoch, txn)` fence (`HandshakeCommit` uses `epoch + 1`; `Revoke` / `InvalidGrant` bump `epoch` first); `VaultStore::save_record` rejects `(epoch, txn) <= last_written` (`Ok(false)`) so an older-epoch refresh can never overwrite a newer login or revocation on disk even with a larger `txn`, and rolls back `VaultInner.snap` and `last_written` (and `session_epoch`) on `file.save` error. Grant commits persist via `tokio::task::spawn_blocking` before publishing. On refresh persist failure, the new access token is marked immediately expired (never served) while retaining any surviving refresh token under deterministic exponential backoff (`5s`–`300s`); on handshake persist failure, the new grant is rejected and handed to RFC 7009 revocation unless a live same-grant-scope grant already exists. On `revoke()` or `invalid_grant`, `epoch` increments and Stage 3 clears first, followed by persist and single-shot RFC 7009 revocation (which still runs if disk persist fails); what each request observed is returned, not discarded (see below).
- **Single AEAD vault (`SealedFile<T>`)**: `"OBV1" || nonce24 || XChaCha20-Poly1305(json, AAD = "oauth-broker/vault/v2")`, `VAULT_VERSION = 2`. Fails closed on version mismatch, preserves unknown/unconfigured records on disk, checks the `0700` vault directory via path-based `symlink_metadata` (non-symlink dir, without owner UID check) and checks `0600` regular files (`state.sealed`, `state.sealed.tmp`, `vault.lock`) via `fstat` after opening with `O_NOFOLLOW` (`compile_error!` on unknown Unix arch), holds exclusive `File::try_lock`, and commits via `tmp -> fsync -> rename -> dir fsync`.
- **Overflow-safe expiry**: `clamp_token_lifetime_secs` clamps token `expires_in` to `1..=MAX_EXPIRY_SECS` (preventing `0`-second refresh tight loops and 10-year ceiling overflow), `clamp_expiry_secs` bounds durations/hydrated remaining times to `0..=MAX_EXPIRY_SECS`, and `safe_mono_add` adds to monotonic `Instant` via `checked_add`, so `u64::MAX` never panics.

### Proxy Status Separation, Replay & `PermitBody` (`pipeline.rs`, `outbound.rs`, `runtime.rs`)

| Status | Meaning |
|---|---|
| `401` | Pre-auth inbound client Bearer rejection only (`WWW-Authenticate: Bearer`); checked before routing. |
| `400` / `403` / `404` / `405` | Unsafe `CleanPath` (`400`), client ACL deny (`403`), unmatched route (`404`), `TRACE`/`CONNECT` (`405`). |
| `304` | Upstream `304 Not Modified` passed through unchanged. |
| `503` | `needs_login`, streaming `401` triggering refresh (`upstream_token_refreshing`, `Retry-After: 1`), or concurrency cap (`too_many_requests`). |
| `502` | Upstream transport failure, unrecovered `401`, refresh backoff, or upstream redirect (`301/302/303/307/308` -> `upstream_redirect`; `redirect::Policy::none()`). |

- **1× reactive 401 replay**: buffers bodies only when `size_hint().exact() <= 64 KiB`; stale `token_gen` retries immediately, current-gen `401` triggers at most one forced refresh per 60s cooldown.
- **SSE concurrency bounding**: `PermitBody` holds the `OwnedSemaphorePermit` until streaming responses reach EOF, error, or drop. `OutboundClient` uses `rustls`, `no_proxy()`, 60s response-header timeout (unbounded SSE body), and `set_sensitive(true)` auth headers.

### Operator `AuthGate`, CSRF, Cookies & Discovery (`secret.rs`, `oauth.rs`, `ui.rs`)

- **`AuthGate` without a limiter**: operator tokens (`>= 32 bytes`) are verified in constant time on both `POST /login` and `GET /api/status`, and nothing counts failures. Brute-force resistance is the token's entropy. A failure counter that an anonymous peer can drive either locks the operator out or — if it only rewrites error responses — slows no guess down, so there is none, and nothing here claims one. Failed attempts are logged on the audit target, at most one line per second.
- **Revocable vault-backed sessions**: `v1.<epoch>.<exp>.<sig>` signed with `HMAC-SHA256(vault.session_key, operator_token)` when `operator_token_file` is configured (12 h TTL, enforced when minting **and** when verifying, so a cookie signed under an earlier, longer TTL is refused rather than honoured; `__Host-broker_session` + `Secure` over HTTPS, `__Secure-broker_session` + `Path=<subpath>` when mounted under a subpath, `broker_session` on loopback HTTP), verifying the HMAC over the raw `v1.<ep>.<exp>` payload bytes (rejecting non-canonical integers such as `+1` or `01`). Rotating `operator_token_file` and restarting automatically invalidates all existing session cookies without changing the vault schema. `POST /logout` atomically increments and persists `session_epoch` (`VaultStore::bump_and_save_session_epoch`) **before** updating in-memory `AuthGate` (`fetch_max`), and always clears the browser cookie (`Max-Age=0`) even if vault persistence fails.
- **UI & discovery guards**: `allow_unauthenticated = true` requires **both** loopback `server.ui_listen` and loopback HTTP `ui.public_base_url` (`http://127.0.0.1...` or `http://[::1]...`). Always-on `Host` validation (all UI routes except `/healthz`), a fail-closed provenance check on every state-changing request (`Sec-Fetch-Site: same-origin` when the browser sends Fetch Metadata — with `Origin` absent, `null`, or matching, any other combination rejected — and an exact `Origin` match only as the fallback when it does not; pages are served under `Referrer-Policy: same-origin`, because `no-referrer` makes browsers serialise `Origin: null` on same-origin POSTs), form bodies read up front under a size and time bound (`<= 256 KiB`, 10 s), multi-cookie shadowing resistance (iterates all matching `Cookie:` values), flow-cookie TTL refresh, subpath `public_base_url` mounting, zero-JS `maud` HTML with strict CSP (`form-action 'self' https:` on HTTPS; `form-action 'self' https: http:` on loopback HTTP so Chromium allows `303` OAuth redirects), non-destructive `PendingTable` (8/cred, 128 global), interactive-only RFC 9728/8414/OIDC discovery with SHA-256 fingerprint confirmation, mandatory PKCE `S256`, and strict RFC 9207 `iss` exact equality.

### Reported Outcomes, Audit Trail & Connection Bounds (`oauth.rs`, `runtime.rs`, `ui.rs`, `serve.rs`)

- **Revocation reports what was observed**: each RFC 7009 request yields a `RevokeAttempt` (`Acknowledged | NoEndpoint | Failed`), folded into `RemoteRevocation` (`NothingToRevoke < Confirmed < NoEndpoint < Unconfirmed`; the weakest observation wins, and a revoke issued while a refresh is in flight is never `Confirmed`). `Operator::revoke` returns it, the UI gives every variant its own redirect code and wording, and only `Confirmed` is presented as a success. The local grant is cleared in every case.
- **Audit trail**: the `oauth_broker::audit` tracing target carries one `INFO` line per authenticated proxy request (`client`, `method`, `path` without query string, `route`, `credential`, `status`, `elapsed_ms`) and one per operator login, logout, authorization start/completion, and revocation with its outcome; `WARN` for failed operator authentication and for displaced tokens not confirmed revoked. Requests rejected before client authentication stay at `DEBUG`, so an anonymous peer cannot flood the trail. Tokens, header values, and query strings are never logged.
- **Bounded unauthenticated phase**: `serve.rs` drives hyper's HTTP/1.1 connections directly so that one which has not delivered a complete request head within 30 s (first request or idle keep-alive) is closed; the proxy rejects unauthenticated requests from the head alone, without reading a body. The number of concurrent connections is not capped (Tier 3).

## 5. Tier 3 — External Axioms & Explicit Non-Goals

Each axiom below is something the broker relies on and cannot enforce. They are listed so that a deployment can check them instead of discovering them.

- **Network placement**: both listeners speak plain HTTP/1.1 and are meant for loopback or a private overlay, with TLS terminated in front. The broker bounds how long a connection may stay unauthenticated, not how many connections exist, and it rate-limits nothing: a hostile peer that can reach a listener can exhaust it. `serve` warns at startup about a wildcard `proxy_listen` and a non-loopback `ui_listen`.
- **Browser semantics**: the UI's guards rest on three browser facts — `Sec-Fetch-Site` is set by the browser and cannot be forged by page script; cookies are scoped by host, never by port; applications that share an origin can act for one another. The UI therefore needs a hostname of its own: every other service on that hostname, on any port, receives the session cookie, and under a subpath `public_base_url` every sibling application is as trusted as the operator (path-scoped `__Secure-` cookies limit accidental exposure, not a hostile sibling; `serve` warns).
- **Upstream semantics**: the broker decides which route a request takes and which credential it carries, not what the request does. A client allowed on a route may use every method, path, query, and header the upstream accepts with that credential, so the credential's own scope is the privilege boundary. Which path spellings are equivalent beyond `CleanPath` is the upstream's decision, and an upstream that reflects request headers into its responses hands the injected credential to the client. The audit trail records who called what.
- **Provider semantics**: RFC 7009 support is optional and a revocation request can fail; the broker reports what it observed and cannot prove a token dead. Even an acknowledgement is the provider's word: self-contained access tokens may be honoured by resource servers until they expire.
- **Secret entropy**: the broker checks only the length (`>= 32` bytes) of operator and client tokens; generating them from a CSPRNG is the operator's job.
- **OS, kernel, systemd & TLS WebPKI**: the OS enforces process isolation, `0700`/`0600` permissions, `flock`, `MemorySwapMax = 0`, and CSPRNG entropy; outbound TLS trusts `rustls` WebPKI roots; inbound TLS and network ACLs are delegated to an edge/mesh layer (e.g., Tailscale Serve / Tailnet).
- **UI/HTTP shell TCB**: `crates/oauth-broker/src/ui.rs` (Host/provenance/cookie middleware and HTML views), `serve.rs` (accept loop), and `main.rs` (listener wiring `Dataplane -> proxy_listen`, `Operator -> ui_listen`) remain part of the UI/HTTP TCB, while upstream tokens stay confined inside `broker-core`.
- **Memory zeroization scope**: zeroization covers `broker-core`'s long-lived secret wrappers (`Secret<K>`, `VaultKey`, `ZeroStr`, `AuthGate`/`KeyedVerifier` keys, `VaultSnapshot.session_key`) and the final `Zeroizing` plaintext vectors in `SealedFile`; transient buffers in `reqwest`/`hyper`/`rustls`, `serde_json` reallocations, `outbound.rs` form/response assembly, and `ui.rs` Axum form inputs remain standard non-zeroized buffers.
- **No disk rollback protection**: AEAD detects tampering and wrong keys, but cannot stop an attacker with filesystem write access from replacing `state.sealed` with an older valid copy. A copy of `state.sealed` together with the vault key decrypts every stored refresh token, so backups of either are secrets.
- **Interactive discovery trust**: configured `auth_server` / `resource` origins serve bounded (`<= 256 KiB`) well-known metadata on interactive login; operators review and pin endpoints on the confirmation screen.

## 6. Reproducing Verification Checks

```bash
# Run Tier 1 compile_fail doctests + Tier 2 BFS model checker, fuzzer, and E2E tests
nix develop --command cargo test --workspace

# Inspect the 2-crate direct-dependency firewall
nix develop --command cargo tree -p oauth-broker -e normal --depth 1
```
