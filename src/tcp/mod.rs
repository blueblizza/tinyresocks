//! Transparent TCP redirector: the `redsocks { }` instances.
//!
//! Each accepted client runs in its own task: original destination →
//! upstream handshake ([`crate::proxy`]) → [`pump`]. A global [`Tracker`]
//! counts connections and handles connection pressure.

mod pressure;
mod pump;
mod server;

pub use pressure::{Registration, Tracker};
pub use pump::pump;
pub use server::{Instance, serve};

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

// tokio's Instant is std's Instant unless the clock is paused in tests.
use tokio::time::Instant;

use crate::log::Level;

pub const CLIENT_RD: u8 = 1;
pub const CLIENT_WR: u8 = 2;
pub const RELAY_RD: u8 = 4;
pub const RELAY_WR: u8 = 8;
const ALL: u8 = CLIENT_RD | CLIENT_WR | RELAY_RD | RELAY_WR;

/// Activity and half-close state of one client, shared between its task and
/// the tracker (`first_event`, `last_event`, `*_evshut` in redsocks).
#[derive(Debug)]
pub struct ConnState {
    first: Instant,
    /// Microseconds after `first` of the last I/O.
    last_us: AtomicU64,
    shut: AtomicU8,
}

impl Default for ConnState {
    fn default() -> Self {
        ConnState { first: Instant::now(), last_us: AtomicU64::new(0), shut: AtomicU8::new(0) }
    }
}

impl ConnState {
    pub fn touch(&self) {
        self.last_us.store(self.first.elapsed().as_micros() as u64, Ordering::Relaxed);
    }

    pub fn age(&self) -> Duration {
        self.first.elapsed()
    }

    pub fn idle(&self) -> Duration {
        self.first.elapsed().saturating_sub(Duration::from_micros(self.last_us.load(Ordering::Relaxed)))
    }

    pub fn set_shut(&self, bits: u8) {
        self.shut.fetch_or(bits, Ordering::Relaxed);
    }

    /// Both directions of both sockets are shut: a clean close.
    pub fn shut_both(&self) -> bool {
        self.shut.load(Ordering::Relaxed) == ALL
    }

    /// Open directions of one side as "R/W", "R/-", "-/W" or "-/-".
    fn open_str(&self, client: bool) -> &'static str {
        let shut = self.shut.load(Ordering::Relaxed);
        let (rd, wr) = if client { (CLIENT_RD, CLIENT_WR) } else { (RELAY_RD, RELAY_WR) };
        match (shut & rd == 0, shut & wr == 0) {
            (true, true) => "R/W",
            (true, false) => "R/-",
            (false, true) => "-/W",
            (false, false) => "-/-",
        }
    }
}

fn secs(d: Duration) -> String {
    format!("{}.{:06}", d.as_secs(), d.subsec_micros())
}

/// Addresses of one client, for log messages.
#[derive(Debug, Clone, Copy)]
pub struct Peer {
    pub client: SocketAddrV4,
    pub dest: SocketAddrV4,
    /// The instance's proxy address, for the "proxy using proxy" check.
    pub relay_ip: Ipv4Addr,
}

impl Peer {
    pub fn client(&self) -> SocketAddr {
        SocketAddr::V4(self.client)
    }

    pub fn dest(&self) -> SocketAddr {
        SocketAddr::V4(self.dest)
    }

    fn loopback_destination(&self) -> bool {
        let net = self.dest.ip().octets()[0];
        *self.dest.ip() == self.relay_ip || net == 127 || net == 0
    }
}

/// The `redsocks_drop_client` messages: "connection closed" after a clean
/// close, otherwise the open directions and idle time (plus, at most once
/// an hour, a hint when the destination looks like the proxy itself).
pub fn log_finish(peer: &Peer, st: &ConnState) {
    if st.shut_both() {
        clog!(Level::Info, peer.client(), peer.dest(), "connection closed");
        return;
    }
    if peer.loopback_destination() {
        static LAST: Mutex<Option<Instant>> = Mutex::new(None);
        let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
        if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(3600)) {
            *last = Some(Instant::now());
            clog!(
                Level::Notice,
                peer.client(),
                peer.dest(),
                "client tries to connect to the proxy using proxy! Usual proxy security policy is to drop alike connection"
            );
        }
    }
    clog!(
        Level::Info,
        peer.client(),
        peer.dest(),
        "dropping client ({}), relay ({}), idle {}s",
        st.open_str(true),
        st.open_str(false),
        secs(st.idle())
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_strings() {
        let st = ConnState::default();
        assert_eq!(st.open_str(true), "R/W");
        st.set_shut(CLIENT_RD | RELAY_WR);
        assert_eq!(st.open_str(true), "-/W");
        assert_eq!(st.open_str(false), "R/-");
        assert!(!st.shut_both());
        st.set_shut(CLIENT_WR | RELAY_RD);
        assert!(st.shut_both());
        assert_eq!(secs(Duration::from_micros(1_000_042)), "1.000042");
    }

    #[test]
    fn loopback_destination() {
        let peer = |dest: &str| Peer {
            client: "10.0.0.1:1000".parse().unwrap(),
            dest: dest.parse().unwrap(),
            relay_ip: Ipv4Addr::new(192, 168, 1, 1),
        };
        assert!(peer("127.0.0.2:80").loopback_destination());
        assert!(peer("0.0.0.0:80").loopback_destination());
        assert!(peer("192.168.1.1:1080").loopback_destination());
        assert!(!peer("1.2.3.4:80").loopback_destination());
    }
}
