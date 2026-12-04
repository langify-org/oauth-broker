#![forbid(unsafe_code)]

//! `oauth-broker` HTTP application layer: strict TOML config parsing, thin
//! streaming reverse proxy router, and zero-JS operator Web UI.

pub mod config;
pub mod proxy;
pub mod ui;
