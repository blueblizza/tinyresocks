//! Socket helpers: creating listeners and clients, looking up the original
//! destination of a redirected connection, and transparent UDP.

mod redirector;
mod socket;
mod udp;

pub use redirector::original_dst;
pub use socket::{Keepalive, check_ip_transparent, tcp_connect, tcp_listener, udp_socket};
pub use udp::{recv_from_with_origdst, transparent_udp_bound_to};

use std::net::{SocketAddr, SocketAddrV4};

/// Narrows an address to IPv4, since redsocks works with IPv4 only.
pub fn v4(addr: SocketAddr) -> Option<SocketAddrV4> {
    match addr {
        SocketAddr::V4(a) => Some(a),
        SocketAddr::V6(a) => a.ip().to_ipv4_mapped().map(|ip| SocketAddrV4::new(ip, a.port())),
    }
}
