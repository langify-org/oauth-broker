# Architecture

English | [日本語](architecture.ja.md)

Back to [README](../README.md) · See also [Configuration](configuration.md)

`oauth-broker` separates security claims into three explicit tiers: properties enforced at compile time by `rustc` and `Cargo.toml`, runtime invariants verified by exhaustive state-space exploration and tests, and external axioms outside the broker's control.
The architecture has zero protocol-specific coupling beyond HTTP and OAuth 2.1.

## 1. Workspace Topology & Variance Split

```text
                     Spec<SecretPath> + $CREDENTIALS_DIRECTORY
                                         |
                                 broker_core::open()
                         (reads secrets & opens AEAD Vault)
                                /                  \
                               v                    v
                       Dataplane                  Operator
                   (proxy data source)      (contravariant control sink:
                           |                 zero token/header returns)
                           v                           |
              proxy_listen (e.g. :8090)                v
              - split_inbound -> verify      ui_listen (e.g. :8092)
              - longest-prefix routing       - Host + Origin/CSRF guard
              - 1x bounded 401 replay        - HMAC session + flow cookie
              - rustls streaming proxy       - zero-JS HTML + /api/status
```

```text
crates/
├── broker-core/            # Trusted Computing Base (lib, #![forbid(unsafe_code)])
│   ├── src/
│   │   ├── lib.rs          # Public surface + 4 compile_fail isolation doctests
│   │   ├── broker.rs       # open() -> (Dataplane, Operator) + proxy/refresh/UI core
│   │   ├── policy.rs       # const fn decide() + compile-time 384-cell proof (P1–P7)
│   │   ├── inbound.rs      # split_inbound() -> (InboundAuthSlot, HopStrippedReq)
│   │   ├── spec.rs         # Parametric Spec<S>, validate_spec(), canonical binding_hash()
│   │   ├── url.rs          # OutboundUrl vs RedirectUrl vs PublicBaseUrl
│   │   ├── time.rs         # Std-only UTC RFC 3339 formatter (zero chrono)
│   │   ├── secret.rs       # [pub(crate)] Nominal Zeroizing secrets, HMAC, KeyedVerifier
│   │   ├── sealed.rs       # [pub(crate)] SealedFile<T> XChaCha20-Poly1305 AEAD vault
│   │   ├── machine.rs      # [pub(crate)] Sans-I/O SlotState, PendingTable, BFS + fuzzer
│   │   ├── oauth.rs        # [pub(crate)] RFC 9728/8414/7591/7636/9207/7009 protocol
│   │   └── outbound.rs     # [pub(crate)] rustls reqwest client + direct secret injection
│   └── tests/integration_test.rs
└── oauth-broker/           # Thin CLI / HTTP shell (bin, #![forbid(unsafe_code)])
    └── src/                # main.rs (~30-line wiring), config.rs, proxy.rs, ui.rs
```

The binary crate (`oauth-broker`) depends only on `broker-core`, `axum`, `maud`, `clap`, `toml`, `tower`, and standard HTTP/tracing utilities.
It has **zero** direct dependency on `reqwest`, `chacha20poly1305`, `zeroize`, `sha2`, `subtle`, or `getrandom`.
Across the entire workspace, `oauth2`, `chrono`, `rand`, `async-trait`, and `futures-util` are absent.

## 2. Tier 1 — Compile-Time Guarantees (`rustc`)

These properties hold for every binary that compiles, with `#![forbid(unsafe_code)]` in both crates and zero `pub(in crate::...)` upward visibility escapes.

| Mechanism | Source | What `rustc` Enforces |
|---|---|---|
| 2-crate dependency firewall | `crates/*/Cargo.toml` | `oauth-broker` cannot call `reqwest` or crypto crates directly without changing `Cargo.toml`. |
| Secret opacity | `broker-core/src/{lib,secret,sealed}.rs` | `secret`, `sealed`, `machine`, `oauth`, and `outbound` are `pub(crate)`; `open(Spec<SecretPath>, creds_dir)` loads secret files inside `broker-core`, so secret types never appear on the public API. |
| Variance split | `broker-core/src/broker.rs` | `open()` returns disjoint `(Dataplane, Operator)`; `Operator` has zero token or `HeaderValue` return positions (checked by 4 `compile_fail` doctests in `lib.rs`). |
| Separation-logic inbound split | `broker-core/src/inbound.rs` | `split_inbound(req, extra_strip) -> (InboundAuthSlot, HopStrippedReq)` physically removes `Authorization`, `Host`, RFC 9110 hop-by-hop + `Connection`-nominated headers, and the route's `InjectAs.header` before `HopStrippedReq::arm(GatewayProof, ...)` can build a crate-private `ArmedRequest`. |
| Linear `!Clone` refresh ownership | `broker-core/src/{secret,machine}.rs` | `RefreshSecret`, `PkceSecret`, and `VaultKey` are `!Clone`; moving `RefreshSecret` out of `GrantState::Active` into `RefreshFlight` makes concurrent refreshes on the same token unrepresentable by move semantics. |
| Compile-time policy proof | `broker-core/src/policy.rs` | `const fn decide(PolicyCell) -> Decision` is exhaustively model-checked over all 384 cells at build time (`const _: () = { ... }`, Theorems P1–P7). |

### Compile-Time Isolation Doctests (`lib.rs`)

Four `compile_fail` doctests in `crates/broker-core/src/lib.rs` execute on every `cargo test` run to lock the public surface:

- `broker_core::secret::AccessSecret` cannot be imported outside `broker-core`.
- `broker_core::sealed::SealedFile` cannot be imported outside `broker-core`.
- `broker_core::machine::SlotState` cannot be imported outside `broker-core`.
- `broker_core::Operator` exposes no method returning tokens or `http::HeaderValue`.

### Compile-Time Model-Checked Policy Table (`policy.rs`)

Grant lifecycle branching is extracted into a total `const fn decide(PolicyCell) -> Decision` over five finite axes:
`Freshness` (4) × `RefreshCap` (4) × `ClientKind` (2) × `RegState` (2) × `Trigger` (6) = **384 cells**.
An exhaustive `const _: () = { ... };` block (analogous to Lean 4 `decide`) evaluates every cell inside `rustc`; breaking any theorem fails compilation:

- **P1 (No expired serve)**: `Missing` or `Expired` never produces `Serve` or `ServeAndSpawnRefresh`.
- **P2 (Revoke / `invalid_grant` parity)**: `Revoke` and `InvalidGrant` always produce `ClearGrantKeepStage12` identically across all `ClientKind` and `RegState`.
- **P3 (Singleflight)**: `InFlight` never spawns a second refresh; on `Lease`, it yields `Serve` (`Fresh`/`Stale`), `JoinFlight` (`Expired`), or `NeedsLogin` (`Missing`).
- **P4 (Refresh capability)**: `NoRefresh` never spawns a refresh.
- **P5 (Transient resilience)**: `TransientRefreshErr` always produces `RecordTransientKeepGrant` and never clears an active grant.
- **P6 (Stale-gen 401 dedup)**: `Upstream401StaleGen` on a `Fresh`/`Stale` grant always returns `RetryWithNewGen` without spawning a redundant refresh.
- **P7 (Backoff respect)**: `Backoff` never spawns a refresh during cooldown (`Serve` if `Fresh`/`Stale`, `NeedsLogin` if `Missing`, `Reject502` if `Expired`).

## 3. Tier 2 — Mechanically Verified & Tested Runtime Invariants

These properties depend on concurrency schedules, I/O ordering, or OS/HTTP boundary enforcement, and are verified by exhaustive model checking, fuzzing, and loopback E2E tests (`cargo test --workspace`).

### Pure Sans-I/O State Machine, BFS Model Checker & Fuzzer (`machine.rs`)

`SlotState` is a pure synchronous state machine taking explicit `(now_mono, now_unix)` timestamps with zero async runtime, network, or filesystem dependencies.

- **Exhaustive BFS model check**: explores **816** reachable canonical states across **8,952** transitions over interleaved `(Lease, Upstream401, RefreshOk/InvalidGrant/Transient, PersistOk/Fail, HandshakeStart/Commit, Revoke, Tick)` schedules with **0** invariant violations (724 orphan refresh revokes, 408 orphan handshake revokes, and 424 disk-persist failure recoveries exercised).
- **Deterministic schedule fuzzer**: runs **5,000** pseudo-random interleaved steps asserting singleflight, epoch fencing, non-destructive pending lookups, and persist-before-publish invariants after every step.

### Refresh, Epoch Fencing & 3-Stage Monotone Vault (`broker.rs`, `sealed.rs`)

Each OAuth credential stores a 3-stage record in `<storage.dir>/state.sealed`:

| Stage | Stored Data | Populated By | Survives `revoke` / `invalid_grant` | Dropped On |
|---|---|---|---|---|
| Stage 1 | `endpoints` (pinned URLs + issuer) | Interactive `begin()` | Yes | `binding_hash` change or confirmed re-discovery |
| Stage 2 | `registration` (RFC 7591 `client_id`) | Interactive `begin()` (DCR) | Yes | `binding_hash` change or endpoint change |
| Stage 3 | `grant` (`access`, optional `refresh`, expiry) | `complete()` / refresh | No (cleared identically) | `revoke()`, `invalid_grant`, or `binding_hash` change |

- **Detached cancel-safe refresh**: refreshes execute in detached `tokio::spawn` tasks, so an inbound client disconnect cannot abort an in-flight rotating refresh token.
- **In-memory `epoch: u64` fencing**: `revoke()` and `commit_handshake()` increment `epoch`. Any refresh or handshake finishing under a stale `epoch` never mutates live state and triggers best-effort RFC 7009 orphan revocation.
- **Asymmetric write ordering**:
  - **Grant commit (login / refresh)**: persist encrypted vault **first**, then publish into memory. If disk persistence fails, the new token is not published and the slot restores its prior refresh token under exponential backoff (5s–300s + jitter).
  - **Revoke**: clear memory and advance `epoch` **first**, then persist vault, then invoke best-effort RFC 7009 revocation.
- **Stale-while-revalidate**: proactive background refresh starts at `min(refresh_margin_secs, lifetime / 2)` before expiry while continuing to serve the active access token.
- **Single sealed AEAD vault (`SealedFile<T>`)**: frames the JSON snapshot as `"OBV1" || nonce24 || XChaCha20-Poly1305(plaintext, AAD = "oauth-broker/vault/v1")` with a fresh 24-byte CSPRNG nonce per write. Enforces `symlink_metadata` + `O_NOFOLLOW`, exact `0700` directory and `0600` file modes, exclusive non-blocking `File::try_lock` on `vault.lock`, atomic `state.sealed.tmp` → `fsync` → `rename` → directory `fsync`, and `storage.key_file` strictly outside `storage.dir`.

### Interactive-Only Discovery Pinning (`oauth.rs`)

- Discovery (RFC 9728 protected resource → RFC 8414 / OIDC authorization server) runs **only** inside interactive `Operator::begin()`. Routine refresh uses pinned Stage 1 endpoints and **never** rediscovers.
- Validation enforces exact `resource` and `issuer` equality, rejects servers excluding PKCE `S256`, forbids HTTP downgrades from HTTPS anchors, caps OAuth responses at 256 KiB, and checks RFC 9207 `iss` callbacks when supported.
- First discovery or any endpoint change requires explicit operator confirmation bound to the SHA-256 endpoint fingerprint before DCR or authorization redirect.

### Proxy Status Separation & Bounded 401 Replay (`broker.rs`, `outbound.rs`)

Once inbound client auth succeeds (boot-salted constant-time `KeyedVerifier` + per-client route allowlist), `Dataplane` **never** emits HTTP `401`:

| Status | Meaning |
|---|---|
| `401` | Inbound client auth failed only (missing, duplicate, or invalid Bearer token; `WWW-Authenticate: Bearer`). |
| `403` | Authenticated client is not permitted on the matched route prefix. |
| `405` | `TRACE` or `CONNECT` rejected before routing. |
| `503` | Missing/expired unrefreshable grant (`needs_login`), streaming upstream `401` triggering detached refresh (`upstream_token_refreshing`, `Retry-After: 1`), or proxy concurrency cap. |
| `502` | Upstream transport failure, unrecovered upstream `401`, refresh backoff, or upstream `3xx` redirect (`upstream_redirect`; redirects disabled via `redirect::Policy::none()`). |

- **1× reactive 401 replay**: enabled strictly when `body.size_hint().exact() <= 64 KiB`. Stale `token_gen` retries immediately with the newer generation; fresh-generation `401`s trigger at most one forced refresh per 60s cooldown.
- **Header hygiene**: `OutboundClient` uses `rustls` with `no_proxy()` and marks injected credentials `set_sensitive(true)`. Responses always strip upstream `WWW-Authenticate`, `Set-Cookie`, and RFC 9110 hop-by-hop headers while streaming HTTP/SSE bodies untouched.

### UI Auth, Cookies, CSRF & Typed URLs (`broker.rs`, `url.rs`, `ui.rs`)

- **Fail-closed UI auth**: `operator_token_file` (≥ 16 bytes, rate-limited at 10 failures / 60s) XOR `allow_unauthenticated = true` (loopback `ui_listen` only).
- **Stateless HMAC session cookie**: `v1.<exp>.<hmac>` (30-day TTL, `HttpOnly; SameSite=Lax; Path=/`, `__Host-` + `Secure` over HTTPS).
- **Flow-cookie-bound `PendingTable`**: capped at 8 entries per credential / 128 globally; lookup uses non-destructive length-hiding `ct_eq_bytes` so wrong `state` or cookie mismatches never evict a live login flow.
- **Host + fail-closed CSRF**: all UI routes except `/healthz` validate exact `Host` against `public_base_url`; all `POST` routes require matching `Origin` and reject non-`same-origin` `Sec-Fetch-Site` (`403`). Views are zero-JS `maud` HTML with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`.
- **Typed URL separation**: `OutboundUrl` permits `https://` or loopback IP literals (`127.0.0.1`, `[::1]`) and rejects `http://localhost`; `RedirectUrl` permits RFC 8252 `http://localhost` for manual-paste flows and is never accepted by `OutboundClient`.

## 4. Tier 3 — External Axioms & Explicit Non-Goals

These assumptions sit outside `oauth-broker` and are not proven by code or tests:

- **Host, kernel & TLS WebPKI trust**: the OS enforces memory isolation, `0700`/`0600` modes, `flock`, and CSPRNG entropy; outbound TLS trusts `rustls` WebPKI roots; inbound TLS and network ACLs on local listeners are delegated to an edge layer (e.g., Tailscale Serve).
- **Honest configured upstreams**: configured `auth_server` / `resource` origins are trusted to serve one bounded (≤ 256 KiB) discovery document during interactive login; operators review and pin discovered endpoints on the confirmation screen.
- **No disk rollback protection**: AEAD detects tampering and wrong keys, but cannot prevent an attacker with filesystem write access from replacing `state.sealed` with an older valid sealed copy.
- **Listener wiring audit (~30 lines)**: `run_serve` in `crates/oauth-broker/src/main.rs` binds `Dataplane` solely to `proxy_listen` and `Operator` solely to `ui_listen`; verifying this wiring requires reading `main.rs` directly.

## 5. Reproducing Verification Checks

```bash
# Run Tier 1 compile_fail doctests + Tier 2 BFS model checker, fuzzer, and E2E tests
nix develop --command cargo test --workspace

# Inspect the 2-crate dependency firewall directly
nix develop --command cargo tree -p oauth-broker -e normal --depth 1
```
