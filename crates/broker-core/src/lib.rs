#![forbid(unsafe_code)]

//! `broker-core` — Trusted Computing Base for `oauth-broker`.
//!
//! Secret types (`secret`), AEAD vault persistence (`sealed`), outbound
//! credential injection (`outbound`), and the synchronous grant state machine
//! (`machine`) are strictly crate-private and never exposed outside this crate.
//!
//! # Compile-Time Secret Isolation Proofs
//!
//! `broker_core::secret` cannot be imported outside `broker-core`:
//! ```compile_fail
//! use broker_core::secret::AccessSecret;
//! ```
//!
//! `broker_core::sealed` cannot be imported outside `broker-core`:
//! ```compile_fail
//! use broker_core::sealed::SealedFile;
//! ```
//!
//! `Operator` has no method returning secret tokens or `HeaderValue`:
//! ```compile_fail
//! fn leak_header(op: &broker_core::Operator) -> http::HeaderValue {
//!     op.authorization_header()
//! }
//! ```
//!
//! `broker_core::machine` cannot be imported outside `broker-core`:
//! ```compile_fail
//! use broker_core::machine::SlotState;
//! ```

pub mod broker;
pub mod inbound;
pub mod policy;
pub mod spec;
pub mod time;
pub mod url;

pub(crate) mod machine;
pub(crate) mod oauth;
pub(crate) mod outbound;
pub(crate) mod sealed;
pub(crate) mod secret;

pub use broker::{
    empty_body, full_body, open, parse_endpoints_fingerprint_hex, BeginOutcome,
    CredentialStateKind, CredentialStatus, Dataplane, EndpointsSummary, LoginError, OpenError,
    Operator, OperatorError, ProxyBody, StatusReport, UiPublicInfo,
};
pub use inbound::{split_inbound, HopStrippedReq, InboundAuthSlot, InboundError, Reject401};
pub use policy::{
    decide, ClientKind, Decision, Freshness, PolicyCell, RefreshCap, RegState, Trigger,
};
pub use spec::{
    validate_spec, ClientName, ClientRoutes, ClientSpec, ConfigError, CredentialId, CredentialSpec,
    EndpointSource, InjectAs, OAuthClientSpec, RoutePrefix, RouteSpec, SecretPath, ServerSpec,
    Spec, StorageSpec, UiAuthSpec, UiSpec, DEFAULT_CONNECT_TIMEOUT_SECS,
    DEFAULT_MAX_CONCURRENT_PROXY_REQUESTS, DEFAULT_PENDING_AUTH_TTL_SECS,
    DEFAULT_REFRESH_MARGIN_SECS, RESERVED_AUTH_PARAMS,
};
pub use time::{format_unix_rfc3339, now_unix_secs};
pub use url::{OutboundUrl, PublicBaseUrl, RedirectUrl, UrlError};
