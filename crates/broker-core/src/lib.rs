#![forbid(unsafe_code)]

//! `broker-core` — Trusted Computing Base for `oauth-broker`.
//!
//! Built around 4 core definitions (`lease`, `Chain`, `Slot::step`, `Req<S>`) and 6 laws.
//! Secret types (`secret`), AEAD persistence (`sealed`), the dependent token chain (`chain`),
//! lifecycle machine (`lifecycle`), request pipeline (`pipeline`), OAuth protocol (`oauth`),
//! outbound injector (`outbound`), and runtime internals (`runtime`) are all crate-private.
//!
//! # Compile-Time Isolation & Capability Proofs
//!
//! 1. `broker_core::secret` is crate-private and cannot be imported outside `broker-core`:
//! ```compile_fail
//! use broker_core::secret::Secret;
//! ```
//!
//! 2. `broker_core::sealed` is crate-private and cannot be imported outside `broker-core`:
//! ```compile_fail
//! use broker_core::sealed::SealedFile;
//! ```
//!
//! 3. `broker_core::Loaded` phase marker is crate-private and cannot be named externally:
//! ```compile_fail
//! use broker_core::Loaded;
//! ```
//!
//! 4. `Operator::revoke` cannot be called without a minted `&SessionProof`:
//! ```compile_fail
//! async fn unauthenticated_revoke(op: &broker_core::Operator, id: &broker_core::CredentialId) {
//!     let _ = op.revoke(id).await;
//! }
//! ```

mod chain;
mod lifecycle;
mod oauth;
mod outbound;
mod pipeline;
mod refined;
mod runtime;
mod sealed;
mod secret;
mod spec;
mod time;

pub use crate::chain::EndpointsSummary;
pub use crate::lifecycle::CredentialStateKind;
pub use crate::pipeline::{empty_body, full_body, ProxyBody};
pub use crate::refined::{
    CleanPath, ClientName, CredentialId, IdentPred, OutboundUrl, OutboundUrlPred, PathError,
    Predicate, PublicBaseUrl, PublicBaseUrlPred, RedirectUrl, RedirectUrlPred, Refined,
    RefinedError, RoutePrefix, RoutePrefixPred, MAX_EXPIRY_SECS,
};
pub use crate::runtime::{
    open, parse_endpoints_fingerprint_hex, BeginOutcome, CredentialStatus, Dataplane, FlowBinding,
    LoginError, OpenError, Operator, OperatorError, SessionProof, ShutdownHandle, StatusReport,
    UiPublicInfo,
};
pub use crate::spec::{
    ClientRoutes, ClientSpec, ConfigError, CredentialSpec, EndpointMode, InjectAs, OAuthCommon,
    Parsed, Phase, RouteSpec, SecretPath, ServerSpec, Spec, StaticCredential, StorageSpec, UiSpec,
};
pub use crate::time::format_unix_rfc3339;
