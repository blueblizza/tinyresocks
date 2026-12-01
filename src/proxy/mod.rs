//! Upstream proxy protocols.
//!
//! [`Upstream::establish`] takes an accepted client and its original
//! destination. It connects to the proxy, runs the handshake for the
//! configured type and returns both connections, ready for the pump. These
//! typed async functions replace the C per-protocol `state` integers and
//! read/write callback juggling.

mod conn;
pub mod socks4;
pub mod socks5;
pub mod http;
#[cfg(test)]
mod testutil;

pub use conn::Conn;

use std::fmt;
use std::io;
use std::net::SocketAddrV4;
use std::sync::{Mutex, MutexGuard};

use crate::config::{ProxyType, RedsocksConfig};
use crate::log::Level;
use http::auth::AuthState;
use crate::net::{Keepalive, tcp_connect};

/// Which side of the connection a failure came from. Client-side problems
/// are logged at INFO and relay-side problems at NOTICE, as in redsocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Client,
    Relay,
}

#[derive(Debug)]
pub struct Error {
    pub side: Side,
    pub msg: String,
}

impl Error {
    pub fn relay(msg: impl Into<String>) -> Self {
        Error { side: Side::Relay, msg: msg.into() }
    }

    pub fn client(msg: impl Into<String>) -> Self {
        Error { side: Side::Client, msg: msg.into() }
    }

    pub fn relay_io(e: io::Error) -> Self {
        Error::relay(io_msg("relay", &e))
    }

    pub fn client_io(e: io::Error) -> Self {
        Error::client(io_msg("client", &e))
    }

    pub fn level(&self) -> Level {
        match self.side {
            Side::Client => Level::Info,
            Side::Relay => Level::Notice,
        }
    }
}

fn io_msg(who: &str, e: &io::Error) -> String {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        format!("{who} closed connection during handshake")
    } else {
        format!("{who}: {e}")
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

/// How the pump should run once the handshake is done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PumpMode {
    /// Relay both directions.
    Both,
    /// The proxy refused and its error reply is being forwarded: the client's
    /// input is ignored and the relay's write side is shut down
    /// (`on_proxy_fail = forward_http_err`).
    RelayToClientOnly,
}

/// Connections ready for the pump. Bytes buffered in either [`Conn`] still
/// have to be delivered to the other side.
pub struct Established {
    pub client: Conn,
    pub relay: Conn,
    /// Sent to the client before pumping starts (for example a forwarded
    /// HTTP response head).
    pub to_client: Vec<u8>,
    pub mode: PumpMode,
}

/// Per-connection facts the handshake needs.
pub struct Target {
    pub client_addr: SocketAddrV4,
    pub dest: SocketAddrV4,
}

/// One `redsocks { }` instance's view of its upstream proxy.
pub struct Upstream {
    pub cfg: RedsocksConfig,
    pub keepalive: Keepalive,
    /// Validated SOCKS5 credentials.
    socks5_creds: Option<(String, String)>,
    /// Last HTTP proxy challenge, shared by all connections of the instance.
    http_auth: Mutex<AuthState>,
}

impl Upstream {
    /// Checks the credentials for the proxy type and warns about anything
    /// that will be ignored (`*_instance_init`).
    pub fn new(cfg: RedsocksConfig, keepalive: Keepalive) -> Self {
        if cfg.proxy == ProxyType::Socks4
            && let Some(pw) = &cfg.password
        {
            log_warn!("password <{pw}> is ignored for socks4 connections");
        }
        if cfg.proxy == ProxyType::HttpRelay {
            log_warn!("{}", http::relay::CVE_WARNING);
        }
        let socks5_creds = match cfg.proxy {
            ProxyType::Socks5 => socks5::sanitize_creds(cfg.login.clone(), cfg.password.clone()),
            _ => None,
        };
        Upstream { cfg, keepalive, socks5_creds, http_auth: Mutex::default() }
    }

    fn http_auth(&self) -> MutexGuard<'_, AuthState> {
        self.http_auth.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Login and password for HTTP proxies; both are required.
    fn http_creds(&self) -> Option<(&str, &str)> {
        Some((self.cfg.login.as_deref()?, self.cfg.password.as_deref()?))
    }

    pub async fn connect(&self) -> Result<Conn, Error> {
        let s = tcp_connect(self.cfg.relayaddr, self.keepalive)
            .await
            .map_err(|e| Error::relay(format!("connect: {e}")))?;
        Ok(Conn::new(s))
    }

    pub async fn establish(&self, client: Conn, target: &Target) -> Result<Established, Error> {
        let relay = match self.cfg.proxy {
            ProxyType::HttpConnect => return http::connect::establish(self, client, target).await,
            ProxyType::HttpRelay => return http::relay::establish(self, client, target).await,
            ProxyType::Socks4 => {
                let mut relay = self.connect().await?;
                socks4::handshake(&mut relay, target.dest, self.cfg.login.as_deref()).await?;
                relay
            }
            ProxyType::Socks5 => {
                let mut relay = self.connect().await?;
                let creds = self.socks5_creds.as_ref().map(|(l, p)| (l.as_str(), p.as_str()));
                socks5::connect(&mut relay, target.dest, creds).await?;
                relay
            }
        };
        Ok(Established { client, relay, to_client: Vec::new(), mode: PumpMode::Both })
    }
}
