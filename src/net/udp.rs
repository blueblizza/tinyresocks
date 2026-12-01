use std::io;
use std::mem::{MaybeUninit, size_of};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::AsRawFd;

use tokio::io::Interest;
use tokio::net::UdpSocket;

/// Receives one datagram and returns its length, its source and, if
/// IP_RECVORIGDSTADDR is on, the address it was originally sent to
/// (`red_recv_udp_pkt`). A datagram that does not fit in `buf` is an error.
pub async fn recv_from_with_origdst(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddrV4, Option<SocketAddrV4>)> {
    sock.async_io(Interest::READABLE, || recvmsg(sock.as_raw_fd(), buf)).await
}

fn recvmsg(fd: i32, buf: &mut [u8]) -> io::Result<(usize, SocketAddrV4, Option<SocketAddrV4>)> {
    let mut from = MaybeUninit::<libc::sockaddr_in>::zeroed();
    // u64 storage keeps the control buffer aligned for cmsghdr.
    let mut control = [0u64; 128];
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    // SAFETY: an all-zero msghdr is valid; the fields set below point at
    // buffers that outlive the call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = from.as_mut_ptr().cast();
    msg.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = size_of_val(&control) as _;

    // SAFETY: fd is a valid socket and msg is fully initialised.
    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = n as usize;
    // SAFETY: the kernel filled `from` (or left it zeroed).
    let from = unsafe { from.assume_init() };
    if msg.msg_namelen as usize != size_of::<libc::sockaddr_in>()
        || from.sin_family != libc::AF_INET as libc::sa_family_t
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected address length or family"));
    }
    let from = sockaddr_to_v4(&from);
    if msg.msg_flags & libc::MSG_TRUNC != 0 || n >= buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("wow! Truncated udp packet from {from}! impossible! dropping it..."),
        ));
    }

    let mut origdst = None;
    // SAFETY: standard CMSG iteration over the buffer the kernel filled in.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let c = &*cmsg;
            if c.cmsg_level == libc::SOL_IP
                && c.cmsg_type == libc::IP_ORIGDSTADDR
                && c.cmsg_len as usize >= libc::CMSG_LEN(size_of::<libc::sockaddr_in>() as u32) as usize
            {
                let sin = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::sockaddr_in>());
                origdst = Some(sockaddr_to_v4(&sin));
            } else {
                log_warn!("unexepcted cmsg (level,type) = ({},{})", c.cmsg_level, c.cmsg_type);
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    if let Some(d) = origdst {
        log_debug!("IP_ORIGDSTADDR: {d}");
    }
    Ok((n, from, origdst))
}

fn sockaddr_to_v4(sin: &libc::sockaddr_in) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)), u16::from_be(sin.sin_port))
}

/// A transparent UDP socket bound to a foreign address, used to send TPROXY
/// replies that appear to come from the original destination.
pub fn transparent_udp_bound_to(addr: SocketAddrV4) -> io::Result<UdpSocket> {
    UdpSocket::from_std(super::udp_socket(addr, true, false)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn recv_plain_and_origdst() {
        // IP_RECVORIGDSTADDR works without privileges on a normal socket too.
        let rx =
            UdpSocket::from_std(crate::net::udp_socket("127.0.0.1:0".parse().unwrap(), false, true).unwrap()).unwrap();
        let rx_addr = rx.local_addr().unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        tx.send_to(b"hello", rx_addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, from, orig) = recv_from_with_origdst(&rx, &mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(std::net::SocketAddr::V4(from), tx.local_addr().unwrap());
        assert_eq!(orig.map(std::net::SocketAddr::V4), Some(rx_addr));

        // Truncation is reported as an error.
        tx.send_to(&[0u8; 32], rx_addr).await.unwrap();
        let mut small = [0u8; 16];
        assert!(recv_from_with_origdst(&rx, &mut small).await.is_err());
    }
}
