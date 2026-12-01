use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::time::Duration;

use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use tokio::net::{TcpSocket, TcpStream};

use crate::config::BaseConfig;

/// TCP keepalive settings from the `base` section. A zero field keeps the
/// kernel default, as in `apply_tcp_keepalive`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Keepalive {
    pub time: u16,
    pub probes: u16,
    pub intvl: u16,
}

impl Keepalive {
    pub fn from_base(b: &BaseConfig) -> Self {
        Keepalive { time: b.tcp_keepalive_time, probes: b.tcp_keepalive_probes, intvl: b.tcp_keepalive_intvl }
    }

    /// Turns on SO_KEEPALIVE and sets the non-zero TCP_KEEP* options.
    pub fn apply<'s>(&self, sock: impl Into<SockRef<'s>>) -> io::Result<()> {
        let sock = sock.into();
        let mut ka = TcpKeepalive::new();
        if self.time != 0 {
            ka = ka.with_time(Duration::from_secs(self.time.into()));
        }
        if self.intvl != 0 {
            ka = ka.with_interval(Duration::from_secs(self.intvl.into()));
        }
        if self.probes != 0 {
            ka = ka.with_retries(self.probes.into());
        }
        sock.set_tcp_keepalive(&ka)
    }
}

/// A non-blocking listening socket with SO_REUSEADDR (`red_socket_server`).
pub fn tcp_listener(addr: SocketAddrV4, backlog: u16) -> io::Result<std::net::TcpListener> {
    let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    s.set_reuse_address(true)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::V4(addr).into())?;
    s.listen(backlog.into())?;
    Ok(s.into())
}

/// Connects to `addr` with keepalive applied before the handshake (`red_connect_relay`).
pub async fn tcp_connect(addr: SocketAddrV4, keepalive: Keepalive) -> io::Result<TcpStream> {
    let s = TcpSocket::new_v4()?;
    keepalive.apply(&s)?;
    s.connect(SocketAddr::V4(addr)).await
}

/// A non-blocking UDP socket bound to `addr`. `transparent` sets IP_TRANSPARENT
/// before the bind (needed for TPROXY); `recv_origdst` turns on
/// IP_RECVORIGDSTADDR so [`super::recv_from_with_origdst`] can report where a
/// packet was originally sent.
pub fn udp_socket(addr: SocketAddrV4, transparent: bool, recv_origdst: bool) -> io::Result<std::net::UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    if transparent {
        s.set_ip_transparent_v4(true)
            .map_err(|e| io::Error::new(e.kind(), format!("setsockopt(IP_TRANSPARENT): {e}")))?;
    }
    if recv_origdst {
        set_int_opt(&s, libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1)
            .map_err(|e| io::Error::new(e.kind(), format!("setsockopt(IP_RECVORIGDSTADDR): {e}")))?;
    }
    s.bind(&SocketAddr::V4(addr).into())?;
    s.set_nonblocking(true)?;
    Ok(s.into())
}

/// Checks that this process may still set IP_TRANSPARENT. A TPROXY redudp
/// needs it for every new reply socket ([`super::transparent_udp_bound_to`]),
/// and the capability for it is lost when privileges are dropped.
pub fn check_ip_transparent() -> io::Result<()> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_ip_transparent_v4(true)
}

fn set_int_opt(s: &Socket, level: libc::c_int, name: libc::c_int, value: libc::c_int) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: valid fd and a pointer to a c_int of the size we pass.
    let rc = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            level,
            name,
            (&value as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_transparent_needs_privileges() {
        // SAFETY: plain geteuid.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(check_ip_transparent().unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
    }
}
