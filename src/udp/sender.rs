//! Shared transparent sockets bound to original destinations, used to send
//! TPROXY replies that appear to come from the address the client talked to
//! (`bound_udp4_get` / `bound_udp4_put`). Sockets are shared through `Arc`
//! because only one socket can bind a given address.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddrV4;
use std::sync::{Arc, LazyLock, Mutex, Weak};

use tokio::net::UdpSocket;

use crate::net::transparent_udp_bound_to;

static POOL: LazyLock<Mutex<HashMap<SocketAddrV4, Weak<UdpSocket>>>> = LazyLock::new(Mutex::default);

pub fn get(addr: SocketAddrV4) -> io::Result<Arc<UdpSocket>> {
    let mut pool = POOL.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(sock) = pool.get(&addr).and_then(Weak::upgrade) {
        return Ok(sock);
    }
    pool.retain(|_, w| w.strong_count() > 0);
    let sock = Arc::new(transparent_udp_bound_to(addr)?);
    pool.insert(addr, Arc::downgrade(&sock));
    Ok(sock)
}
