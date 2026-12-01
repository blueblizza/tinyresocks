use std::io;
use std::net::SocketAddrV4;

use socket2::SockRef;
use tokio::net::TcpStream;

use crate::config::Redirector;

/// Finds where the client was really connecting to before it was redirected
/// to us (`getdestaddr`).
pub fn original_dst(redirector: Redirector, stream: &TcpStream) -> io::Result<SocketAddrV4> {
    let addr = match redirector {
        Redirector::Iptables => SockRef::from(stream).original_dst_v4()?.as_socket(),
        Redirector::Generic => Some(stream.local_addr()?),
    };
    addr.and_then(super::v4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "original destination is not IPv4"))
}
