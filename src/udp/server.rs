//! The listening side of one `redudp { }` instance (`redudp_pkt_from_client`).

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::net::UdpSocket;

use super::MAX_PKT;
use super::session::{self, Session};
use crate::config::RedudpConfig;
use crate::log::Level;
use crate::net::{Keepalive, recv_from_with_origdst};
use crate::proxy::socks5::sanitize_creds;

pub struct UdpInstance {
    pub cfg: RedudpConfig,
    pub keepalive: Keepalive,
    pub(super) creds: Option<(String, String)>,
    pub(super) listener: UdpSocket,
    sessions: Mutex<HashMap<SocketAddrV4, Arc<Session>>>,
}

impl UdpInstance {
    /// `listener` is the socket bound before privileges were dropped (see
    /// [`crate::net::udp_socket`]: transparent with IP_RECVORIGDSTADDR in
    /// TPROXY mode). Must be called inside the runtime.
    pub fn new(cfg: RedudpConfig, keepalive: Keepalive, listener: std::net::UdpSocket) -> io::Result<Arc<Self>> {
        if cfg.is_tproxy() {
            log_debug!("redudp @ {}: TPROXY", cfg.bindaddr);
        } else {
            log_debug!("redudp @ {}: destaddr={}", cfg.bindaddr, cfg.destaddr);
        }
        Ok(Arc::new(UdpInstance {
            creds: sanitize_creds(cfg.login.clone(), cfg.password.clone()),
            cfg,
            keepalive,
            listener: UdpSocket::from_std(listener)?,
            sessions: Mutex::default(),
        }))
    }

    fn sessions(&self) -> MutexGuard<'_, HashMap<SocketAddrV4, Arc<Session>>> {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Receives client datagrams forever.
    pub async fn serve(self: Arc<Self>) {
        let mut buf = vec![0u8; MAX_PKT];
        loop {
            let (n, client, origdst) = match recv_from_with_origdst(&self.listener, &mut buf).await {
                Ok(r) => r,
                Err(e) => {
                    log_warn!("recvmsg: {e}");
                    continue;
                }
            };
            let dest = if self.cfg.is_tproxy() {
                match origdst {
                    Some(d) => d,
                    None => {
                        log_warn!("recvmsg: no original destination for a packet from {client}");
                        continue;
                    }
                }
            } else {
                self.cfg.destaddr
            };
            self.on_packet(client, dest, &buf[..n]);
        }
    }

    fn on_packet(self: &Arc<Self>, client: SocketAddrV4, dest: SocketAddrV4, pkt: &[u8]) {
        let existing = self.sessions().get(&client).cloned();
        if let Some(s) = existing {
            // Sessions are keyed by client address only, as in redudp.c.
            s.client_packet(pkt);
            return;
        }
        let s = Session::new(client, dest, self.cfg.max_pktqueue);
        s.client_packet(pkt);
        self.sessions().insert(client, s.clone());
        clog!(Level::Info, SocketAddr::V4(client), SocketAddr::V4(dest), "got 1st packet from client");
        let task = tokio::spawn(session::run(self.clone(), s.clone()));
        s.set_abort(task.abort_handle());
    }

    /// Forgets a finished session (unless a newer one took its place).
    pub(super) fn remove(&self, s: &Arc<Session>) {
        let mut sessions = self.sessions();
        if sessions.get(&s.client).is_some_and(|cur| Arc::ptr_eq(cur, s)) {
            sessions.remove(&s.client);
        }
    }

    pub fn session_count(&self) -> usize {
        self.sessions().len()
    }

    /// Drops every session, for shutdown.
    pub fn drop_all(&self) {
        let all: Vec<_> = self.sessions().values().cloned().collect();
        if !all.is_empty() {
            log_warn!("There are connected clients during shutdown! Disconnecting them.");
        }
        for s in all {
            s.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::udp::{decapsulate, encapsulate};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn localhost(port: u16) -> SocketAddrV4 {
        SocketAddrV4::new([127, 0, 0, 1].into(), port)
    }

    /// Answers one UDP ASSOCIATE, relays one datagram back as "pong", then
    /// closes the control connection when told to.
    async fn mock_socks5(dest: SocketAddrV4) -> (SocketAddrV4, tokio::sync::oneshot::Sender<()>) {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = crate::net::v4(tcp.local_addr().unwrap()).unwrap();
        let (close_tx, close_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut ctl, _) = tcp.accept().await.unwrap();
            let mut b = [0u8; 3];
            ctl.read_exact(&mut b).await.unwrap();
            assert_eq!(b, [5, 1, 0]);
            ctl.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            ctl.read_exact(&mut req).await.unwrap();
            assert_eq!(req[..4], [5, 3, 0, 1]);
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = udp.local_addr().unwrap().port();
            let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
            reply.extend_from_slice(&port.to_be_bytes());
            ctl.write_all(&reply).await.unwrap();

            let mut buf = [0u8; 1500];
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(decapsulate(&buf[..n], dest).unwrap(), b"ping");
            udp.send_to(&encapsulate(dest, b"pong"), from).await.unwrap();
            let _ = close_rx.await;
            drop(ctl);
        });
        (addr, close_tx)
    }

    #[tokio::test]
    async fn relays_through_udp_associate() {
        let dest = localhost(53);
        let (proxy, close) = mock_socks5(dest).await;
        let cfg = RedudpConfig {
            bindaddr: localhost(0),
            relayaddr: proxy,
            login: None,
            password: None,
            destaddr: dest,
            udp_timeout: 30,
            udp_timeout_stream: 180,
            max_pktqueue: 5,
        };
        let listener = crate::net::udp_socket(localhost(0), false, false).unwrap();
        let bound = listener.local_addr().unwrap();
        let inst = UdpInstance::new(cfg, Keepalive::default(), listener).unwrap();
        tokio::spawn(inst.clone().serve());

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"ping", bound).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, from) =
            tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"pong");
        assert_eq!(from, bound, "replies come from the redudp listener");
        assert_eq!(inst.session_count(), 1);

        close.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while inst.session_count() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("session ends with the control connection");
    }

    #[tokio::test]
    async fn queue_is_bounded_while_associating() {
        let s = Session::new(localhost(1), localhost(53), 2);
        for _ in 0..4 {
            s.client_packet(b"x");
        }
        assert_eq!(s.queued(), 2);
    }
}
