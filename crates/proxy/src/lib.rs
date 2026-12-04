//! Streaming HTTP/SSE reverse proxy and singleflight OAuth token dispenser.
//!
//! Upstream credentials are dispensed as affine `AuthorizedHeader` witnesses
//! and consumed directly into outbound HTTPS requests; no raw-token HTTP
//! endpoint and no interactive OAuth endpoint exist in this crate.

mod dispenser;
mod forward;
mod gateway_auth;
mod router;
mod singleflight;

pub use dispenser::TokenDispenser;
pub use forward::build_upstream_client;
pub use router::{build_router, build_router_with_client, serve};
