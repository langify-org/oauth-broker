# Architecture

English | [日本語](architecture.ja.md)

Back to [README](../README.md) · See also [Configuration](configuration.md)

`oauth-broker` separates security claims into three explicit tiers: properties enforced at compile time by `rustc` and `Cargo.toml`, runtime invariants checked by exhaustive model checking and integration tests, and external axioms outside the broker's control.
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
     - Req<Raw->Armed>      - Host + Origin/Sec-Fetch-Site CSRF
     - CleanPath & ACL      - &SessionProof + verify-first AuthGate
     - 1x 401 replay        - revocable epoch sessions & flow cookie
     - rustls + PermitBody  - zero-JS Maud HTML + /api/status
```

```text
crates/
├── broker-core/            # Trusted Computing Base (lib, #![forbid(unsafe_code)])
│   ├── src/
│   │   ├── lib.rs          # Public surface + 4 compile_fail doctests
│   │   ├── refined.rs      # Refined<T, P>, URL types, CleanPath, clamp_expiry_secs/safe_mono_add, canonical_sha256
│   │   ├── spec.rs         # Phase-indexed Spec<Parsed> -> Spec<Loaded>, DenyUnknown, binding_hash
│   │   ├── time.rs         # Std-only UTC RFC 3339 formatter (zero chrono)
│   │   ├── secret.rs       # [pub(crate)] Secret<K> (!Clone), VaultKey, ExposeWitness, KeyedVerifier, AuthGate
│   │   ├── sealed.rs       # [pub(crate)] SealedFile<T> (OBV1 XChaCha20-Poly1305, 0700/0600, O_NOFOLLOW)
│   │   ├── chain.rs        # [pub(crate)] Dependent Chain telescope, #[must_use] Displaced, VaultStore
│   │   ├── lifecycle.rs    # [pub(crate)] 16-cell lease/view_state, Slot::step, PendingTable, BFS + fuzzer
│   │   ├── pipeline.rs     # [pub(crate)] Req<S>, Pre vs 401-free Post, strip_headers, PermitBody
│   │   ├── outbound.rs     # [pub(crate)] rustls OutboundClient + direct sensitive header injection
│   │   ├── oauth.rs        # [pub(crate)] RFC 9728/8414/7591/7636/9207/7009 protocol
│   │   └── runtime.rs      # [pub(crate)] open(), effect interpreter, Watchdog, Dataplane/Operator/ShutdownHandle
│   └── tests/integration_test.rs
└── oauth-broker/           # Thin CLI / HTTP shell (bin, #![forbid(unsafe_code)])
    └── src/                # lib.rs, main.rs, config.rs, proxy.rs, ui.rs
```

`crates/oauth-broker/Cargo.toml` depends only on `broker-core`, `axum`, `maud`, `clap`, `toml`, `serde`, `serde_json`, `thiserror`, `tokio`, `bytes`, `http`, `http-body-util`, `tracing`, and `tracing-subscriber`.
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
   `CleanPath` canonicalizes percent-encoded RFC 3986 unreserved characters (`A-Za-z0-9-._~`) before both route matching and forwarding (e.g. `/api/%61dmin/x` → `/api/admin/x`) while preserving reserved/non-ASCII escapes and trailing slashes, and rejects `//`, `.`, `..`, `%2e%2e`, `/.%2E`, `..;`, `.;`, `/%2f`, `/%5c`, `\`, `%00`, NUL, and invalid UTF-8; left-division (`strip_prefix`) and prefix-preserving `join` prevent upstream base-path escapes. Non-dot matrix parameters (e.g. `/api/admin;v=1`) are preserved verbatim, so nested route prefixes should not be used as the sole ACL boundary when an upstream strips `;params`.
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
- **Epoch-fenced asymmetric persist ordering**: every `Effect::Persist` carries its post-commit `(epoch, txn)` fence (`HandshakeCommit` uses `epoch + 1`; `Revoke` / `InvalidGrant` bump `epoch` first); `VaultStore::save_record` rejects `(epoch, txn) <= last_written` (`Ok(false)`) so an older-epoch refresh can never overwrite a newer login or revocation on disk even with a larger `txn`, and rolls back `VaultInner.snap` and `last_written` (and `session_epoch`) on `file.save` error. Grant commits persist via `tokio::task::spawn_blocking` before publishing. On refresh persist failure, the new access token is marked immediately expired (never served) while retaining any surviving refresh token under deterministic exponential backoff (`5s`–`300s`); on handshake persist failure, the new grant is rejected and handed to RFC 7009 revocation unless a live same-grant-scope grant already exists. On `revoke()` or `invalid_grant`, `epoch` increments and Stage 3 clears first, followed by persist and best-effort RFC 7009 revocation (which still runs if disk persist fails).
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

- **Verify-first `AuthGate`**: verifies valid operator tokens (`>= 32 bytes`) in constant time **before** checking the 10-failures / 60s sliding window across both `POST /login` and `GET /api/status`. This prevents unauthenticated traffic from locking out the operator; brute-force resistance relies on the entropy of the `>= 32`-byte operator token rather than the `429` error-response limiter.
- **Revocable vault-backed sessions**: `v1.<epoch>.<exp>.<sig>` signed with `HMAC-SHA256(vault.session_key, operator_token)` when `operator_token_file` is configured (30d TTL, `__Host-broker_session` + `Secure` over HTTPS), verifying the HMAC over the raw `v1.<ep>.<exp>` payload bytes (rejecting non-canonical integers such as `+1` or `01`). Rotating `operator_token_file` and restarting automatically invalidates all existing session cookies without changing the vault schema. `POST /logout` atomically increments and persists `session_epoch` (`VaultStore::bump_and_save_session_epoch`) **before** updating in-memory `AuthGate` (`fetch_max`), and always clears the browser cookie (`Max-Age=0`) even if vault persistence fails.
- **UI & discovery guards**: `allow_unauthenticated = true` requires **both** loopback `server.ui_listen` and loopback HTTP `ui.public_base_url` (`http://127.0.0.1...` or `http://[::1]...`). Always-on `Host` validation (all UI routes except `/healthz`), fail-closed `Origin` + `Sec-Fetch-Site` on `POST`, multi-cookie shadowing resistance (iterates all matching `Cookie:` values), flow-cookie TTL refresh, subpath `public_base_url` mounting, zero-JS `maud` HTML with strict CSP (`form-action 'self' https:` on HTTPS; `form-action 'self' https: http:` on loopback HTTP so Chromium allows `303` OAuth redirects), non-destructive `PendingTable` (8/cred, 128 global), interactive-only RFC 9728/8414/OIDC discovery with SHA-256 fingerprint confirmation, mandatory PKCE `S256`, and strict RFC 9207 `iss` exact equality.

## 5. Tier 3 — External Axioms & Explicit Non-Goals

- **OS, kernel, systemd & TLS WebPKI**: the OS enforces process isolation, `0700`/`0600` permissions, `flock`, `MemorySwapMax = 0`, and CSPRNG entropy; outbound TLS trusts `rustls` WebPKI roots; inbound TLS and network ACLs are delegated to an edge/mesh layer (e.g., Tailscale Serve / Tailnet).
- **UI/HTTP shell TCB**: `crates/oauth-broker/src/ui.rs` (Host/Origin/cookie middleware and HTML views) and `crates/oauth-broker/src/main.rs` (listener wiring `Dataplane -> proxy_listen`, `Operator -> ui_listen`) remain part of the UI/HTTP TCB, while upstream tokens stay confined inside `broker-core`.
- **Memory zeroization scope**: zeroization covers `broker-core`'s long-lived secret wrappers (`Secret<K>`, `VaultKey`, `ZeroStr`, `AuthGate`/`KeyedVerifier` keys, `VaultSnapshot.session_key`) and the final `Zeroizing` plaintext vectors in `SealedFile`; transient buffers in `reqwest`/`hyper`/`rustls`, `serde_json` reallocations, `outbound.rs` form/response assembly, and `ui.rs` Axum form inputs remain standard non-zeroized buffers.
- **No disk rollback protection**: AEAD detects tampering and wrong keys, but cannot stop an attacker with filesystem write access from replacing `state.sealed` with an older valid copy.
- **Interactive discovery trust**: configured `auth_server` / `resource` origins serve bounded (`<= 256 KiB`) well-known metadata on interactive login; operators review and pin endpoints on the confirmation screen.

## 6. Reproducing Verification Checks

```bash
# Run Tier 1 compile_fail doctests + Tier 2 BFS model checker, fuzzer, and E2E tests
nix develop --command cargo test --workspace

# Inspect the 2-crate direct-dependency firewall
nix develop --command cargo tree -p oauth-broker -e normal --depth 1
```
