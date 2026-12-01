//! Accept loop of one `redsocks { }` instance and the per-client task
//! (`redsocks_accept_client` up to `redsocks_drop_client`).

use std::sync::Arc;

use tokio::net::{TcpListener, TcpStream};

use super::{ConnState, Peer, Registration, Tracker, log_finish, pump};
use crate::config::{BaseConfig, Redirector, RedsocksConfig};
use crate::log::Level;
use crate::net::{Keepalive, original_dst, v4};
use crate::proxy::{Conn, Target, Upstream};

/// Everything one instance's clients share.
pub struct Instance {
    /// Position in the config, used to group the SIGUSR1 dump.
    pub index: usize,
    pub upstream: Upstream,
    pub redirector: Redirector,
    pub keepalive: Keepalive,
}

impl Instance {
    /// The `index`th `redsocks { }` section, with the settings it takes from `base { }`.
    pub fn new(index: usize, cfg: RedsocksConfig, base: &BaseConfig) -> Self {
        let keepalive = Keepalive::from_base(base);
        Instance { index, upstream: Upstream::new(cfg, keepalive), redirector: base.redirector, keepalive }
    }
}

/// Accepts clients forever, honouring the tracker's backoff.
pub async fn serve(listener: TcpListener, inst: Arc<Instance>, tracker: Arc<Tracker>) {
    loop {
        tracker.gate().await;
        // Another listener may fill the last slot while this one waits in
        // accept(). A pause abandons the wait, as redsocks' event_del on every
        // listener does. Registration below follows accept() without an
        // await, so on the current-thread runtime no other listener can
        // accept in between.
        let accepted = tokio::select! {
            biased;
            _ = tracker.paused() => continue,
            r = listener.accept() => r,
        };
        let stream = match accepted {
            Ok((stream, _)) => stream,
            Err(e) => {
                tracker.accept_failed(&e);
                continue;
            }
        };
        tracker.accepted();
        let Some(peer) = identify(&stream, &inst) else { continue };
        if let Err(e) = inst.keepalive.apply(&stream) {
            log_warn!("setsockopt(keepalive): {e}");
        }

        let state = Arc::new(ConnState::default());
        let reg = tracker.register(inst.index, peer, state.clone());
        let id = reg.id();
        let task = tokio::spawn(client(stream, peer, inst.clone(), state, reg));
        tracker.set_abort(id, task.abort_handle());
    }
}

fn identify(stream: &TcpStream, inst: &Instance) -> Option<Peer> {
    let client = match stream.peer_addr().map(v4) {
        Ok(Some(a)) => a,
        Ok(None) => {
            log_warn!("accept: non-IPv4 client");
            return None;
        }
        Err(e) => {
            log_warn!("getpeername: {e}");
            return None;
        }
    };
    let dest = match original_dst(inst.redirector, stream) {
        Ok(d) => d,
        Err(e) => {
            log_warn!("[{client}]: error while getting destaddr: {e}");
            return None;
        }
    };
    Some(Peer { client, dest, relay_ip: *inst.upstream.cfg.relayaddr.ip() })
}

/// One client's life. `_reg` unregisters it on return or abort.
async fn client(stream: TcpStream, peer: Peer, inst: Arc<Instance>, state: Arc<ConnState>, _reg: Registration) {
    let (c, d) = (peer.client(), peer.dest());
    clog!(Level::Info, c, d, "accepted");
    let target = Target { client_addr: peer.client, dest: peer.dest };
    let result = async {
        let est = inst.upstream.establish(Conn::new(stream), &target).await?;
        state.touch();
        clog!(Level::Debug, c, d, "data relaying started");
        pump(est, &state).await
    }
    .await;
    if let Err(e) = result {
        clog!(e.level(), c, d, "{e}");
    }
    log_finish(&peer, &state);
}
