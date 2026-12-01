//! One client's UDP session: SOCKS5 UDP ASSOCIATE over a TCP control
//! connection, then datagram relaying in both directions.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use socket2::SockRef;
use tokio::io::AsyncReadExt;
use tokio::net::UdpSocket;
use tokio::task::AbortHandle;
use tokio::time::Instant;

use super::{MAX_PKT, UdpInstance, decapsulate, encapsulate, sender};
use crate::log::Level;
use crate::net::tcp_connect;
use crate::proxy::socks5::{self, CMD_UDP_ASSOCIATE};
use crate::proxy::{Conn, Error};

enum Relay {
    /// Waiting for the proxy; datagrams queue up to `max_pktqueue`.
    Pending(Vec<Vec<u8>>),
    /// Connected to the proxy's UDP relay address.
    Ready(Arc<UdpSocket>),
}

pub struct Session {
    pub client: SocketAddrV4,
    /// The fixed `dest_ip:dest_port`, or the original destination in TPROXY mode.
    pub dest: SocketAddrV4,
    max_queue: usize,
    relay: Mutex<Relay>,
    times: Mutex<Times>,
    abort: OnceLock<AbortHandle>,
}

struct Times {
    first: u64,
    last_client: u64,
    last_relay: u64,
    /// Last traffic in either direction, for `udp_timeout`.
    last: Instant,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Session {
    pub fn new(client: SocketAddrV4, dest: SocketAddrV4, max_queue: usize) -> Arc<Self> {
        let now = unix_now();
        Arc::new(Session {
            client,
            dest,
            max_queue,
            relay: Mutex::new(Relay::Pending(Vec::new())),
            times: Mutex::new(Times { first: now, last_client: now, last_relay: 0, last: Instant::now() }),
            abort: OnceLock::new(),
        })
    }

    fn c(&self) -> SocketAddr {
        SocketAddr::V4(self.client)
    }

    fn d(&self) -> SocketAddr {
        SocketAddr::V4(self.dest)
    }

    fn times(&self) -> MutexGuard<'_, Times> {
        self.times.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn relay(&self) -> MutexGuard<'_, Relay> {
        self.relay.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn set_abort(&self, h: AbortHandle) {
        let _ = self.abort.set(h);
    }

    pub fn abort(&self) {
        if let Some(h) = self.abort.get() {
            h.abort();
        }
    }

    /// A datagram from the client: forward it, or queue it while the
    /// association is being set up.
    pub fn client_packet(&self, pkt: &[u8]) {
        {
            let mut t = self.times();
            t.last_client = unix_now();
            t.last = Instant::now();
        }
        let mut relay = self.relay();
        match &mut *relay {
            Relay::Ready(sock) => self.forward(sock, pkt),
            Relay::Pending(queue) if queue.len() >= self.max_queue => {
                clog!(
                    Level::Warning,
                    self.c(),
                    self.d(),
                    "There are already {} packets in queue. Dropping.",
                    queue.len()
                );
            }
            Relay::Pending(queue) => queue.push(pkt.to_vec()),
        }
    }

    #[cfg(test)]
    pub fn queued(&self) -> usize {
        match &*self.relay() {
            Relay::Pending(q) => q.len(),
            Relay::Ready(_) => 0,
        }
    }

    fn forward(&self, sock: &UdpSocket, pkt: &[u8]) {
        let data = encapsulate(self.dest, pkt);
        // A direct non-blocking send, like redudp.c's sendmsg: tokio's
        // try_send would refuse until the reactor has seen writability.
        match SockRef::from(sock).send(&data) {
            Ok(n) if n == data.len() => {}
            Ok(n) => clog!(
                Level::Warning,
                self.c(),
                self.d(),
                "sendmsg: I was sending {} bytes, but only {n} were sent.",
                data.len()
            ),
            Err(e) => clog!(Level::Warning, self.c(), self.d(), "sendmsg: Can't forward packet, dropping it: {e}"),
        }
    }

    /// Switches to direct forwarding and sends the queued datagrams
    /// (`redudp_flush_queue`).
    fn start_relay(&self, sock: Arc<UdpSocket>) {
        clog!(Level::Info, self.c(), self.d(), "Starting UDP relay");
        let mut relay = self.relay();
        if let Relay::Pending(queue) = std::mem::replace(&mut *relay, Relay::Ready(sock.clone())) {
            for pkt in queue {
                self.forward(&sock, &pkt);
            }
        }
    }
}

/// Removes the session from its instance when the task ends or is aborted.
struct Cleanup {
    inst: Arc<UdpInstance>,
    session: Arc<Session>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        clog!(Level::Info, self.session.c(), self.session.d(), "Dropping...");
        self.inst.remove(&self.session);
    }
}

pub async fn run(inst: Arc<UdpInstance>, s: Arc<Session>) {
    let _cleanup = Cleanup { inst: inst.clone(), session: s.clone() };
    let timeout = Duration::from_secs(inst.cfg.udp_timeout.into());
    let result = tokio::select! {
        r = relay(&inst, &s) => r,
        _ = idle_timeout(&s, timeout) => {
            let t = s.times();
            clog!(
                Level::Info,
                s.c(),
                s.d(),
                "Client timeout. First: {}, last_client: {}, last_relay: {}.",
                t.first,
                t.last_client,
                t.last_relay
            );
            Ok(())
        }
    };
    if let Err(e) = result {
        clog!(e.level(), s.c(), s.d(), "{e}");
    }
}

async fn idle_timeout(s: &Session, timeout: Duration) {
    loop {
        let deadline = s.times().last + timeout;
        if deadline <= Instant::now() {
            return;
        }
        tokio::time::sleep_until(deadline).await;
    }
}

async fn associate(inst: &UdpInstance, s: &Session) -> Result<(Conn, Arc<UdpSocket>), Error> {
    clog!(Level::Debug, s.c(), s.d(), "via {}", inst.cfg.relayaddr);
    let stream =
        tcp_connect(inst.cfg.relayaddr, inst.keepalive).await.map_err(|e| Error::relay(format!("connect: {e}")))?;
    let mut ctl = Conn::new(stream);
    let creds = inst.creds.as_ref().map(|(l, p)| (l.as_str(), p.as_str()));
    socks5::negotiate(&mut ctl, creds).await?;
    let any = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
    let Some(relay_addr) = socks5::request(&mut ctl, CMD_UDP_ASSOCIATE, any).await? else {
        return Err(Error::relay("Socks5 server reported unexpected address type for UDP dgram destination"));
    };
    let sock = UdpSocket::bind(SocketAddr::V4(any)).await.map_err(|e| Error::relay(format!("socket: {e}")))?;
    sock.connect(SocketAddr::V4(relay_addr)).await.map_err(|e| Error::relay(format!("connect: {e}")))?;
    Ok((ctl, Arc::new(sock)))
}

async fn relay(inst: &UdpInstance, s: &Session) -> Result<(), Error> {
    let (ctl, sock) = associate(inst, s).await?;
    s.start_relay(sock.clone());
    let (mut ctl, _) = ctl.into_parts();

    // In TPROXY mode the reply must come from the original destination; the
    // socket is bound lazily, after the proxy has answered (avoids a trivial DoS).
    let mut sender: Option<Arc<UdpSocket>> = None;
    let mut buf = vec![0u8; MAX_PKT];
    let mut ctl_buf = [0u8; 512];
    loop {
        tokio::select! {
            r = ctl.read(&mut ctl_buf) => match r {
                // The association lives as long as the control connection.
                Ok(0) => return Err(Error::relay("Socks5 server closed the control connection")),
                Ok(_) => {}
                Err(e) => return Err(Error::relay(format!("control connection: {e}"))),
            },
            r = sock.recv(&mut buf) => {
                let n = match r {
                    Ok(n) => n,
                    Err(e) => {
                        clog!(Level::Notice, s.c(), s.d(), "recv: {e}");
                        continue;
                    }
                };
                match decapsulate(&buf[..n], s.dest) {
                    Ok(payload) => to_client(inst, s, &mut sender, payload),
                    Err((warn, msg)) => {
                        let lvl = if warn { Level::Warning } else { Level::Notice };
                        clog!(lvl, s.c(), s.d(), "{msg}");
                    }
                }
            }
        }
    }
}

fn to_client(inst: &UdpInstance, s: &Session, sender: &mut Option<Arc<UdpSocket>>, payload: &[u8]) {
    {
        let mut t = s.times();
        t.last_relay = unix_now();
        t.last = Instant::now();
    }
    let sock: &UdpSocket = if inst.cfg.is_tproxy() {
        if sender.is_none() {
            match sender::get(s.dest) {
                Ok(sk) => *sender = Some(sk),
                Err(e) => {
                    clog!(Level::Warning, s.c(), s.d(), "bound_udp4_get failure: {e}");
                    return;
                }
            }
        }
        sender.as_deref().expect("set above")
    } else {
        &inst.listener
    };
    match SockRef::from(sock).send_to(payload, &s.c().into()) {
        Ok(n) if n == payload.len() => {}
        Ok(n) => clog!(
            Level::Warning,
            s.c(),
            s.d(),
            "sendto: I was sending {} bytes, but only {n} were sent.",
            payload.len()
        ),
        Err(e) => clog!(Level::Warning, s.c(), s.d(), "sendto: {e}"),
    }
}
