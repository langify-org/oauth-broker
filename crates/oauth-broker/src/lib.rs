#![forbid(unsafe_code)]

//! `oauth-broker` HTTP application layer. It holds no secrets and makes no security
//! decision that `broker-core` could make instead; what lives here is what necessarily
//! touches the outside world:
//!
//! - [`config`] — TOML into `broker_core::Spec<Parsed>`.
//! - [`proxy`] — streaming adapter around `broker_core::Dataplane`.
//! - [`ui`] — zero-JS operator UI: the guards that depend on browser behaviour.
//! - [`serve`] — HTTP/1.1 accept loop with a bound on unauthenticated connections.

pub mod config;
pub mod proxy;
pub mod serve;
pub mod ui;
