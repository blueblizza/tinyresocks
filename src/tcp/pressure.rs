//! Connection accounting and connection pressure (redsocks.c
//! `conn_pressure`, `drop_idle_connections`, accept backoff, SIGUSR1 dump).
//!
//! When the number of clients reaches `redsocks_conn_max`, or `accept` runs
//! out of descriptors, clients idle for `connpres_idle_timeout` seconds are
//! dropped. If none can be dropped, every listener pauses for a randomized,
//! exponentially growing backoff (at most `max_accept_backoff` ms). The pause
//! ends early when a connection closes and the count drops below the limit.

use std::collections::BTreeMap;
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::time::Instant;

use super::{ConnState, Peer, log_finish, secs};
use crate::log::Level;

struct Entry {
    instance: usize,
    peer: Peer,
    state: Arc<ConnState>,
    abort: Option<AbortHandle>,
}

#[derive(Default)]
struct Inner {
    next_id: u64,
    clients: BTreeMap<u64, Entry>,
    backoff_ms: u32,
}

pub struct Tracker {
    conn_max: usize,
    idle_timeout: Duration,
    max_backoff_ms: u32,
    inner: Mutex<Inner>,
    /// `Some(deadline)` while accepting is paused.
    paused: watch::Sender<Option<Instant>>,
}

/// Removes the client from the tracker when its task ends or is aborted.
pub struct Registration {
    tracker: Arc<Tracker>,
    id: u64,
}

impl Registration {
    pub fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.tracker.remove(self.id);
    }
}

impl Tracker {
    pub fn new(conn_max: u32, idle_timeout_s: u32, max_backoff_ms: u32) -> Arc<Self> {
        Arc::new(Tracker {
            conn_max: conn_max.max(1) as usize,
            idle_timeout: Duration::from_secs(idle_timeout_s.into()),
            max_backoff_ms: max_backoff_ms.max(1),
            inner: Mutex::default(),
            paused: watch::Sender::new(None),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn len(&self) -> usize {
        self.lock().clients.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn register(self: &Arc<Self>, instance: usize, peer: Peer, state: Arc<ConnState>) -> Registration {
        let mut inner = self.lock();
        let id = inner.next_id;
        inner.next_id += 1;
        inner.clients.insert(id, Entry { instance, peer, state, abort: None });
        if inner.clients.len() >= self.conn_max {
            log_warn!("reached redsocks_conn_max limit, {} connections", inner.clients.len());
            self.conn_pressure(&mut inner);
        }
        Registration { tracker: self.clone(), id }
    }

    pub fn set_abort(&self, id: u64, handle: AbortHandle) {
        if let Some(e) = self.lock().clients.get_mut(&id) {
            e.abort = Some(handle);
        }
    }

    fn remove(&self, id: u64) {
        let mut inner = self.lock();
        if inner.clients.remove(&id).is_some() && inner.clients.len() < self.conn_max {
            // conn_pressure_lowered
            self.paused.send_if_modified(|p| p.take().is_some());
        }
    }

    /// A successful accept resets the backoff.
    pub fn accepted(&self) {
        self.lock().backoff_ms = 0;
    }

    /// Handles a failed `accept`: running out of descriptors or memory is
    /// connection pressure.
    pub fn accept_failed(&self, e: &io::Error) {
        log_warn!("accept: {e}");
        if matches!(e.raw_os_error(), Some(libc::ENFILE | libc::EMFILE | libc::ENOBUFS | libc::ENOMEM)) {
            let mut inner = self.lock();
            self.conn_pressure(&mut inner);
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<Option<Instant>> {
        self.paused.subscribe()
    }

    /// Resolves once accepting is paused (at once if it already is).
    pub async fn paused(&self) {
        let _ = self.subscribe().wait_for(Option::is_some).await;
    }

    /// Waits until accepting is allowed (`redsocks_accept_backoff`).
    pub async fn gate(&self) {
        let mut rx = self.subscribe();
        loop {
            let Some(deadline) = *rx.borrow_and_update() else { return };
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => self.backoff_expired(deadline),
                _ = rx.changed() => {}
            }
        }
    }

    fn backoff_expired(&self, deadline: Instant) {
        let mut inner = self.lock();
        if *self.paused.borrow() != Some(deadline) {
            return; // another listener already handled it
        }
        if self.pressure_ongoing(&inner) {
            self.conn_pressure(&mut inner);
        } else {
            self.paused.send_replace(None);
        }
    }

    fn pressure_ongoing(&self, inner: &Inner) -> bool {
        if inner.clients.len() >= self.conn_max {
            return true;
        }
        // SAFETY: plain socket(2)/close(2) on a descriptor we own.
        unsafe {
            let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
            if fd == -1 {
                return true;
            }
            libc::close(fd);
        }
        false
    }

    fn conn_pressure(&self, inner: &mut Inner) {
        let mut next = None;
        if !self.idle_timeout.is_zero() {
            match self.drop_idle(inner) {
                None => {
                    log_warn!("dropped connections idle for {}+ seconds", self.idle_timeout.as_secs());
                    return; // pressure solved
                }
                Some(n) => next = Some(n),
            }
        }

        inner.backoff_ms = ((inner.backoff_ms << 1) + 1).clamp(1, self.max_backoff_ms);
        let mut delay = Duration::from_millis(u64::from(crate::util::rand_u32() % inner.backoff_ms + 1));
        if let Some(n) = next
            && n < delay
        {
            delay = n;
        }
        log_warn!("accept: backing off for {}s", secs(delay));
        self.paused.send_replace(Some(Instant::now() + delay));
    }

    /// Drops clients idle for `idle_timeout` or longer. Returns `None` if any
    /// were dropped, otherwise the time until the next one would be idle long
    /// enough.
    fn drop_idle(&self, inner: &mut Inner) -> Option<Duration> {
        let mut best_next = self.idle_timeout;
        let mut dropped = false;
        inner.clients.retain(|_, e| {
            let idle = e.state.idle();
            if idle >= self.idle_timeout {
                drop_entry(e);
                dropped = true;
                false
            } else {
                best_next = best_next.min(self.idle_timeout - idle);
                true
            }
        });
        (!dropped).then_some(best_next)
    }

    /// Drops every client, for shutdown (`redsocks_fini_instance`).
    pub fn drop_all(&self) {
        let mut inner = self.lock();
        if !inner.clients.is_empty() {
            log_warn!("There are connected clients during shutdown! Disconnecting them.");
        }
        for (_, e) in std::mem::take(&mut inner.clients) {
            drop_entry(&e);
        }
    }

    /// Logs the client list of every instance (SIGUSR1). `instances` holds
    /// each instance's proxy type and listen address.
    pub fn dump(&self, instances: &[(&str, SocketAddrV4)]) {
        let inner = self.lock();
        for (idx, (kind, bind)) in instances.iter().enumerate() {
            log_notice!("Dumping client list for {kind} at {bind}:");
            let mut n = 0;
            for e in inner.clients.values().filter(|e| e.instance == idx) {
                n += 1;
                clog!(
                    Level::Notice,
                    SocketAddr::V4(e.peer.client),
                    SocketAddr::V4(e.peer.dest),
                    "client: ({}), relay: ({}), age: {} sec, idle: {} sec.",
                    e.state.open_str(true),
                    e.state.open_str(false),
                    secs(e.state.age()),
                    secs(e.state.idle())
                );
            }
            log_notice!("End of client list. {n} clients.");
        }
    }
}

fn drop_entry(e: &Entry) {
    log_finish(&e.peer, &e.state);
    if let Some(h) = &e.abort {
        h.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(n: u8) -> Peer {
        Peer {
            client: SocketAddrV4::new([10, 0, 0, n].into(), 1000),
            dest: "1.1.1.1:80".parse().unwrap(),
            relay_ip: [127, 0, 0, 1].into(),
        }
    }

    fn paused(t: &Tracker) -> bool {
        t.subscribe().borrow().is_some()
    }

    #[tokio::test(start_paused = true)]
    async fn limit_pauses_until_a_client_leaves() {
        let t = Tracker::new(2, 0, 100);
        let a = t.register(0, peer(1), Arc::default());
        assert!(!paused(&t));
        let b = t.register(0, peer(2), Arc::default());
        assert!(paused(&t), "reaching conn_max pauses accept");
        drop(a);
        assert!(!paused(&t), "dropping below the limit resumes");
        assert_eq!(t.len(), 1);
        drop(b);
        assert!(t.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn backoff_rearms_while_pressure_lasts() {
        let t = Tracker::new(1, 0, 8);
        let _a = t.register(0, peer(1), Arc::default());
        assert!(paused(&t));
        // Still at the limit when the backoff expires: the gate stays shut.
        let gate = tokio::time::timeout(Duration::from_secs(5), t.gate()).await;
        assert!(gate.is_err());
        assert_eq!(t.lock().backoff_ms, 8, "backoff grows up to max_accept_backoff");
        t.accepted();
        assert_eq!(t.lock().backoff_ms, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_clients_are_dropped_under_pressure() {
        let t = Tracker::new(2, 10, 100);
        let task = tokio::spawn(std::future::pending::<()>());
        let old = t.register(0, peer(1), Arc::default());
        t.set_abort(old.id(), task.abort_handle());
        tokio::time::sleep(Duration::from_secs(11)).await;

        let _new = t.register(0, peer(2), Arc::default());
        assert!(!paused(&t), "dropping the idle client relieved the pressure");
        assert_eq!(t.len(), 1);
        assert!(task.await.unwrap_err().is_cancelled());
        drop(old); // already gone from the registry: no double removal
        assert_eq!(t.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn backoff_is_capped_by_next_idle_drop() {
        let t = Tracker::new(2, 10, 60_000);
        let _a = t.register(0, peer(1), Arc::default());
        tokio::time::sleep(Duration::from_secs(9)).await;
        t.lock().backoff_ms = 30_000;
        let _b = t.register(0, peer(2), Arc::default());
        let deadline = t.subscribe().borrow().unwrap();
        assert!(deadline <= Instant::now() + Duration::from_secs(1));
    }
}
