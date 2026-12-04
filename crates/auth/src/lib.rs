//! Interactive OAuth 2.1 handshake controller and zero-JS HTML operator UI.
//!
//! Compile-time isolation: depends ONLY on `oauth-broker-kernel` (never
//! `oauth-broker-proxy` or `oauth-broker-infra`), making it structurally
//! impossible for the UI listener to dispense tokens or proxy upstream traffic.

mod csrf;
mod handshake;
mod pending;
mod resolve;
mod router;
mod views;

pub use handshake::AuthController;
pub use router::{router, serve};
