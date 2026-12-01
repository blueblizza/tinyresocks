//! Transparent UDP redirector: the `redudp { }` instances, relaying
//! datagrams through SOCKS5 UDP ASSOCIATE (port of redudp.c).
//!
//! A session is created per client address on its first datagram. Until the
//! proxy answers the UDP ASSOCIATE request, up to `max_pktqueue` datagrams
//! are queued; later ones are forwarded right away. The session ends after
//! `udp_timeout` seconds without traffic or when the proxy closes the TCP
//! control connection.

mod sender;
mod server;
mod session;

pub use server::UdpInstance;

use std::net::{Ipv4Addr, SocketAddrV4};

use crate::proxy::socks5::ATYP_IPV4;

/// Size of the SOCKS5 UDP request header for an IPv4 address.
const HEADER_LEN: usize = 10;

/// Largest UDP payload.
const MAX_PKT: usize = 0xFFFF;

/// `RSV RSV FRAG ATYP DST.ADDR DST.PORT` followed by the payload.
fn encapsulate(dest: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&[0, 0, 0, ATYP_IPV4]);
    out.extend_from_slice(&dest.ip().octets());
    out.extend_from_slice(&dest.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Checks a datagram from the proxy and returns its payload. Errors carry
/// the redudp.c message and whether it is a WARNING (fragments) rather than
/// a NOTICE.
fn decapsulate(pkt: &[u8], dest: SocketAddrV4) -> Result<&[u8], (bool, String)> {
    if pkt.len() < HEADER_LEN {
        return Err((false, format!("Got short packet from Socks5 server: {} bytes.", pkt.len())));
    }
    if pkt[2] != 0 {
        return Err((true, format!("Got fragment #{}. Packet fragmentation is not supported!", pkt[2])));
    }
    if pkt[3] != ATYP_IPV4 {
        return Err((false, format!("Got address type #{} instead of expected #{ATYP_IPV4} (IPv4).", pkt[3])));
    }
    let from = SocketAddrV4::new(
        Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]),
        u16::from_be_bytes([pkt[8], pkt[9]]),
    );
    if from != dest {
        return Err((false, format!("Socks5 server relayed packet from unexpected address {from}.")));
    }
    Ok(&pkt[HEADER_LEN..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let dest: SocketAddrV4 = "8.8.8.8:53".parse().unwrap();
        let pkt = encapsulate(dest, b"query");
        assert_eq!(&pkt[..HEADER_LEN], &[0, 0, 0, 1, 8, 8, 8, 8, 0, 53]);
        assert_eq!(decapsulate(&pkt, dest).unwrap(), b"query");
    }

    #[test]
    fn rejects() {
        let dest: SocketAddrV4 = "8.8.8.8:53".parse().unwrap();
        let mut pkt = encapsulate(dest, b"x");
        pkt[2] = 1;
        assert!(decapsulate(&pkt, dest).unwrap_err().0, "fragments are a warning");
        pkt[2] = 0;
        pkt[3] = 4;
        assert_eq!(decapsulate(&pkt, dest).unwrap_err().1, "Got address type #4 instead of expected #1 (IPv4).");
        let other = encapsulate("8.8.4.4:53".parse().unwrap(), b"x");
        assert_eq!(
            decapsulate(&other, dest).unwrap_err().1,
            "Socks5 server relayed packet from unexpected address 8.8.4.4:53."
        );
        assert!(decapsulate(&[0; 4], dest).is_err());
    }
}
