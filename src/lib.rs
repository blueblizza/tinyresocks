//! tinyresocks — a transparent TCP/UDP-to-proxy redirector.
//!
//! This is a Rust rewrite of redsocks. Each accepted connection runs as one
//! async task: find the original destination, do the upstream proxy handshake,
//! then pump bytes in both directions.

pub const VERSION: &str = concat!("tinyresocks/", env!("CARGO_PKG_VERSION"));

#[macro_use]
pub mod log;
pub mod base;
pub mod config;
pub mod net;
pub mod proxy;
pub mod tcp;
pub mod udp;
pub mod util;
