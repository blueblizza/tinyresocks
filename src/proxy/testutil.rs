//! Helpers for handshake tests: scripted proxies and config builders.

use std::net::SocketAddrV4;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use super::{Conn, Upstream};
use crate::config::{DiscloseSrc, OnProxyFail, ProxyType, RedsocksConfig};
use crate::net::Keepalive;

pub fn config(proxy: ProxyType, relayaddr: SocketAddrV4) -> RedsocksConfig {
    RedsocksConfig {
        bindaddr: "127.0.0.1:0".parse().unwrap(),
        relayaddr,
        proxy,
        login: None,
        password: None,
        listenq: 128,
        disclose_src: DiscloseSrc::None,
        on_proxy_fail: OnProxyFail::Close,
    }
}

pub fn upstream(cfg: RedsocksConfig) -> Upstream {
    Upstream::new(cfg, Keepalive::default())
}

/// A connected socket pair: (peer end, our `Conn` end).
pub async fn pair() -> (TcpStream, Conn) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
    let (b, _) = l.accept().await.unwrap();
    (a, Conn::new(b))
}

/// An HTTP proxy that serves one scripted reply per connection. It returns
/// the request head received on each connection.
pub async fn http_proxy(replies: Vec<&'static [u8]>) -> (SocketAddrV4, JoinHandle<Vec<String>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = match l.local_addr().unwrap() {
        std::net::SocketAddr::V4(a) => a,
        _ => unreachable!(),
    };
    let h = tokio::spawn(async move {
        let mut heads = Vec::new();
        for reply in replies {
            let (mut s, _) = l.accept().await.unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if s.read(&mut b).await.unwrap() == 0 {
                    break;
                }
                head.push(b[0]);
            }
            heads.push(String::from_utf8(head).unwrap());
            s.write_all(reply).await.unwrap();
            // Hold the connection until the client side closes it.
            let mut sink = [0u8; 1024];
            while matches!(s.read(&mut sink).await, Ok(n) if n > 0) {}
        }
        heads
    });
    (addr, h)
}
