//! The place of the running tunnel client in whole-system mode. It can be emptied and filled
//! again while whole-system mode runs: the tunnel mode set to Off and back, or a new server or
//! key, restart only the tunnel.
//!
//! The splitter, the DNS service, the state watch and the downstream all go through the slot,
//! never through a client directly. While the slot is empty, nothing is sent (no keep-alives),
//! the tunnel counts as down, and new flows go direct.
//!
//! [`TunnelSlot::set`] stops the old client and waits until its task has ended (at most
//! [`STOP_WAIT`]) before the new one starts, so two clients never run at once.

use std::fmt;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock, RwLockReadGuard};
use std::time::Duration;

use linkfuse_core::Treatment;
use linkfuse_wire::keys::PublicKey;
use tokio::sync::oneshot;

use super::{TunnelClient, TunnelDown, TunnelParams, TunnelState};

/// How long [`TunnelClient::shutdown`] waits for the client task to end.
pub const STOP_WAIT: Duration = Duration::from_secs(1);

/// IP bytes sent into and received from the tunnel. Kept by the slot, so they add up across
/// clients while whole-system mode runs. `day`, when set, gets both directions too (the
/// engine's count of today's tunnel bytes).
#[derive(Debug, Default)]
pub struct TunnelCounters {
    up: AtomicU64,
    down: AtomicU64,
    day: Option<Arc<AtomicU64>>,
}

impl TunnelCounters {
    pub fn new(day: Option<Arc<AtomicU64>>) -> TunnelCounters {
        TunnelCounters { day, ..TunnelCounters::default() }
    }

    /// An IP packet of `n` bytes went into the tunnel.
    pub fn add_up(&self, n: u64) {
        self.up.fetch_add(n, Ordering::Relaxed);
        self.add_day(n);
    }

    /// An IP packet of `n` bytes came out of the tunnel. Counted once it crossed the wire and
    /// was opened, even if the adapter queue then drops it (it was still data use).
    pub fn add_down(&self, n: u64) {
        self.down.fetch_add(n, Ordering::Relaxed);
        self.add_day(n);
    }

    fn add_day(&self, n: u64) {
        if let Some(day) = &self.day {
            day.fetch_add(n, Ordering::Relaxed);
        }
    }

    pub fn up(&self) -> u64 {
        self.up.load(Ordering::Relaxed)
    }

    pub fn down(&self) -> u64 {
        self.down.load(Ordering::Relaxed)
    }
}

/// A running tunnel client as the slot sees it. The real one is [`TunnelClient`]; tests use
/// fakes.
pub trait SlotClient: Send + Sync {
    /// See [`TunnelClient::send`].
    fn send(&self, pkt: &[u8], t: Treatment) -> Result<(), TunnelDown>;
    /// See [`TunnelClient::measure`]. A client that cannot measure says `None`.
    fn measure(&self, _addr: Ipv4Addr) -> Option<oneshot::Receiver<Option<Duration>>> {
        None
    }
    fn is_up(&self) -> bool;
    fn state(&self) -> TunnelState;
    /// Whether its task still runs (only a bug ends it early).
    fn is_running(&self) -> bool;
    /// Stops it and waits until its task has ended.
    fn shutdown(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>>;
}

impl SlotClient for TunnelClient {
    fn send(&self, pkt: &[u8], t: Treatment) -> Result<(), TunnelDown> {
        TunnelClient::send(self, pkt, t)
    }
    fn measure(&self, addr: Ipv4Addr) -> Option<oneshot::Receiver<Option<Duration>>> {
        TunnelClient::measure(self, addr)
    }
    fn is_up(&self) -> bool {
        TunnelClient::is_up(self)
    }
    fn state(&self) -> TunnelState {
        TunnelClient::state(self)
    }
    fn is_running(&self) -> bool {
        TunnelClient::is_running(self)
    }
    fn shutdown(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin((*self).shutdown())
    }
}

/// Starts a client for these parameters, counting its bytes in these counters. Called inside
/// the tokio runtime.
pub type StartClient = Box<dyn Fn(TunnelParams, Arc<TunnelCounters>) -> Box<dyn SlotClient> + Send + Sync>;

struct Current {
    client: Box<dyn SlotClient>,
    server: SocketAddr,
    server_key: PublicKey,
    /// This PC's public key.
    own_key: PublicKey,
}

/// See the module notes.
pub struct TunnelSlot {
    current: RwLock<Option<Current>>,
    start: StartClient,
    counters: Arc<TunnelCounters>,
    /// Runs after a client has stopped (the splitter forgets the tunnel's flows).
    on_stop: OnceLock<Box<dyn Fn() + Send + Sync>>,
    /// Runs with the server of a client about to start (the splitter keeps it direct).
    on_start: OnceLock<Box<dyn Fn(SocketAddr) + Send + Sync>>,
    /// One change at a time.
    changing: tokio::sync::Mutex<()>,
}

impl fmt::Debug for TunnelSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelSlot").field("server", &self.server()).finish_non_exhaustive()
    }
}

impl TunnelSlot {
    /// An empty slot.
    pub fn new(start: StartClient, counters: Arc<TunnelCounters>) -> TunnelSlot {
        TunnelSlot {
            current: RwLock::new(None),
            start,
            counters,
            on_stop: OnceLock::new(),
            on_start: OnceLock::new(),
            changing: tokio::sync::Mutex::new(()),
        }
    }

    /// What to do after a client has stopped. Set once; later calls are ignored.
    pub fn set_on_stop(&self, f: Box<dyn Fn() + Send + Sync>) {
        let _ = self.on_stop.set(f);
    }

    /// What to do with the server of a client, just before it starts. Set once; later calls
    /// are ignored.
    pub fn set_on_start(&self, f: Box<dyn Fn(SocketAddr) + Send + Sync>) {
        let _ = self.on_start.set(f);
    }

    fn read(&self) -> RwLockReadGuard<'_, Option<Current>> {
        self.current.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stops the running client (if any) and waits until its task has ended, then starts one
    /// for `params` (none for `None`: the tunnel stays off, nothing is sent).
    pub async fn set(&self, params: Option<TunnelParams>) {
        let _one = self.changing.lock().await;
        let old = self.current.write().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(old) = old {
            old.client.shutdown().await;
            if let Some(f) = self.on_stop.get() {
                f();
            }
            // The server's address only at debug level, like every other address.
            tracing::info!("tunnel client stopped");
            tracing::debug!(server = %old.server, "the stopped tunnel client's server");
        }
        if let Some(params) = params {
            let (server, server_key, own_key) = (params.server, params.server_key, params.keypair.public);
            if let Some(f) = self.on_start.get() {
                f(server);
            }
            let client = (self.start)(params, Arc::clone(&self.counters));
            *self.current.write().unwrap_or_else(PoisonError::into_inner) =
                Some(Current { client, server, server_key, own_key });
            tracing::info!("tunnel client started");
            tracing::debug!(%server, "the started tunnel client's server");
        }
    }

    /// Takes the client out and drops it at once, without waiting (dropping a
    /// [`TunnelClient`] aborts its task). For stopping everything (the engine's stop is not
    /// async); live changes use [`TunnelSlot::set`], which waits for the task to end.
    pub fn clear(&self) {
        let old = self.current.write().unwrap_or_else(PoisonError::into_inner).take();
        drop(old);
    }

    /// Whether a running client already uses `params`: the same server, server key and key of
    /// this PC. A client that ended by itself doesn't count.
    pub fn runs_with(&self, params: &TunnelParams) -> bool {
        self.read().as_ref().is_some_and(|c| {
            c.server == params.server
                && c.server_key == params.server_key
                && c.own_key == params.keypair.public
                && c.client.is_running()
        })
    }

    /// Whether a client runs in the slot.
    pub fn has_client(&self) -> bool {
        self.read().is_some()
    }

    /// The state and server of the client in the slot; `None` while it is empty.
    pub fn status(&self) -> Option<(TunnelState, SocketAddr)> {
        self.read().as_ref().map(|c| (c.client.state(), c.server))
    }

    /// The state of the client in the slot; `None` while it is empty.
    pub fn state(&self) -> Option<TunnelState> {
        self.read().as_ref().map(|c| c.client.state())
    }

    /// The server of the client in the slot.
    pub fn server(&self) -> Option<SocketAddr> {
        self.read().as_ref().map(|c| c.server)
    }

    /// Whether the tunnel is up now. `false` while the slot is empty.
    pub fn is_up(&self) -> bool {
        self.read().as_ref().is_some_and(|c| c.client.is_up())
    }

    /// The client in the slot has ended by itself (a bug).
    pub fn client_stopped(&self) -> bool {
        self.read().as_ref().is_some_and(|c| !c.client.is_running())
    }

    /// Into the tunnel; `Err` while the slot is empty or the tunnel is down.
    pub fn send(&self, pkt: &[u8], t: Treatment) -> Result<(), TunnelDown> {
        match self.read().as_ref() {
            Some(c) => c.client.send(pkt, t),
            None => Err(TunnelDown),
        }
    }

    /// Asks the server to measure its round-trip time to `addr`; see
    /// [`TunnelClient::measure`]. `None` while the slot is empty.
    pub fn measure(&self, addr: Ipv4Addr) -> Option<oneshot::Receiver<Option<Duration>>> {
        self.read().as_ref().and_then(|c| c.client.measure(addr))
    }

    pub fn counters(&self) -> &Arc<TunnelCounters> {
        &self.counters
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::Features;
    use linkfuse_wire::keys::{PublicKey, StaticKeypair};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    /// What the fakes saw.
    #[derive(Default)]
    struct Log {
        started: AtomicUsize,
        stopped: AtomicUsize,
        /// For each start: whether every earlier client had fully ended by then.
        clean_starts: Mutex<Vec<bool>>,
        /// One flag per client: its task has ended.
        ended: Mutex<Vec<Arc<AtomicBool>>>,
        forgotten: AtomicUsize,
        /// Clients dropped (a real client's drop aborts its task).
        dropped: AtomicUsize,
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            self.log.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct Fake {
        up: bool,
        ended: Arc<AtomicBool>,
        log: Arc<Log>,
        stop_takes: Duration,
    }

    impl SlotClient for Fake {
        fn send(&self, _: &[u8], _: Treatment) -> Result<(), TunnelDown> {
            if self.up { Ok(()) } else { Err(TunnelDown) }
        }
        fn is_up(&self) -> bool {
            self.up
        }
        fn state(&self) -> TunnelState {
            if self.up {
                TunnelState::Up {
                    path: "home".into(),
                    rtt_ms: 20,
                    features: Features(0),
                    features_known: false,
                    bonding: Vec::new(),
                }
            } else {
                TunnelState::Connecting
            }
        }
        fn is_running(&self) -> bool {
            !self.ended.load(Ordering::SeqCst)
        }
        fn shutdown(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
            Box::pin(async move {
                // The old task needs a moment to end.
                tokio::time::sleep(self.stop_takes).await;
                self.ended.store(true, Ordering::SeqCst);
                self.log.stopped.fetch_add(1, Ordering::SeqCst);
            })
        }
    }

    fn slot(log: &Arc<Log>, up: bool, stop_takes: Duration) -> TunnelSlot {
        let l = Arc::clone(log);
        let start: StartClient = Box::new(move |_params, _counters| {
            l.started.fetch_add(1, Ordering::SeqCst);
            let mut ended = l.ended.lock().expect("lock");
            let clean = ended.iter().all(|e| e.load(Ordering::SeqCst));
            l.clean_starts.lock().expect("lock").push(clean);
            let flag = Arc::new(AtomicBool::new(false));
            ended.push(Arc::clone(&flag));
            Box::new(Fake { up, ended: flag, log: Arc::clone(&l), stop_takes })
        });
        let s = TunnelSlot::new(start, Arc::default());
        let l = Arc::clone(log);
        s.set_on_stop(Box::new(move || {
            l.forgotten.fetch_add(1, Ordering::SeqCst);
        }));
        s
    }

    fn params(port: u16) -> TunnelParams {
        TunnelParams {
            server: SocketAddr::from(([203, 0, 113, 9], port)),
            server_key: PublicKey([7; 32]),
            keypair: StaticKeypair::generate(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn mode_off_stops_the_client_and_on_starts_it() {
        let log = Arc::new(Log::default());
        let s = slot(&log, true, Duration::from_millis(10));
        // Empty at first: down, nothing to send through.
        assert!(!s.has_client() && !s.is_up() && s.status().is_none());
        assert_eq!(s.send(&[0x45], Treatment::default()), Err(TunnelDown));

        s.set(Some(params(443))).await;
        assert_eq!(log.started.load(Ordering::SeqCst), 1);
        assert!(s.is_up());
        assert_eq!(s.send(&[0x45], Treatment::default()), Ok(()));
        let (state, server) = s.status().expect("a client");
        assert!(matches!(state, TunnelState::Up { .. }));
        assert_eq!(server.port(), 443);

        // Off: the client is stopped, the splitter forgets the tunnel's flows, nothing runs.
        s.set(None).await;
        assert_eq!(log.stopped.load(Ordering::SeqCst), 1);
        assert_eq!(log.forgotten.load(Ordering::SeqCst), 1);
        assert!(!s.has_client() && !s.is_up() && s.state().is_none());
        assert_eq!(s.send(&[0x45], Treatment::default()), Err(TunnelDown), "new flows go direct");
        s.set(None).await;
        assert_eq!(log.forgotten.load(Ordering::SeqCst), 1, "nothing to stop");

        // On again: a new client.
        s.set(Some(params(443))).await;
        assert_eq!(log.started.load(Ordering::SeqCst), 2);
        assert!(s.is_up());
    }

    #[tokio::test(start_paused = true)]
    async fn restart_tunnel_waits_for_the_old_client() {
        let log = Arc::new(Log::default());
        let s = Arc::new(slot(&log, false, Duration::from_millis(300)));
        s.set(Some(params(443))).await;
        s.set(Some(params(8443))).await;
        assert_eq!(*log.clean_starts.lock().expect("lock"), vec![true, true], "the old client had ended first");
        assert_eq!(s.server().map(|a| a.port()), Some(8443));

        // Two changes at once still run one after the other.
        let (a, b) = (Arc::clone(&s), Arc::clone(&s));
        tokio::join!(a.set(Some(params(1))), b.set(Some(params(2))));
        assert_eq!(*log.clean_starts.lock().expect("lock"), vec![true; 4]);
        assert_eq!(log.started.load(Ordering::SeqCst), 4);
        assert_eq!(log.stopped.load(Ordering::SeqCst), 3);
        assert!(!s.client_stopped());
    }

    #[tokio::test(start_paused = true)]
    async fn runs_with_compares_the_server_and_both_keys() {
        let log = Arc::new(Log::default());
        let s = slot(&log, true, Duration::from_millis(1));
        let p = params(443);
        let same = || TunnelParams {
            server: p.server,
            server_key: p.server_key,
            keypair: StaticKeypair::from_private_base64(&p.keypair.private_to_base64()).expect("key"),
        };
        assert!(!s.runs_with(&p), "empty");
        s.set(Some(same())).await;
        assert!(s.runs_with(&p));
        assert!(!s.runs_with(&params(8443)), "another server");
        assert!(!s.runs_with(&TunnelParams { server_key: PublicKey([8; 32]), ..same() }), "another server key");
        assert!(!s.runs_with(&TunnelParams { keypair: StaticKeypair::generate(), ..same() }), "another key of this PC");
        // A client that ended by itself doesn't count.
        log.ended.lock().expect("lock")[0].store(true, Ordering::SeqCst);
        assert!(!s.runs_with(&p));
        s.set(None).await;
        assert!(!s.runs_with(&p));
    }

    #[tokio::test(start_paused = true)]
    async fn clear_drops_the_client_at_once() {
        let log = Arc::new(Log::default());
        let s = slot(&log, true, Duration::from_millis(10));
        s.set(Some(params(443))).await;
        // No await: the engine's stop is not async.
        s.clear();
        assert_eq!(log.dropped.load(Ordering::SeqCst), 1, "dropped at once");
        assert!(!s.has_client() && !s.is_up());
        s.clear();
        assert_eq!(log.dropped.load(Ordering::SeqCst), 1, "nothing left to drop");
    }

    /// A tracing subscriber that records each event's level and text (message and fields).
    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<(tracing::Level, String)>>>);

    struct Text<'a>(&'a mut String);

    impl tracing::field::Visit for Text<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push_str(&format!(" {}={value:?}", field.name()));
        }
    }

    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, e: &tracing::Event<'_>) {
            let mut text = String::new();
            e.record(&mut Text(&mut text));
            self.0.lock().expect("lock").push((*e.metadata().level(), text));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[tokio::test(start_paused = true)]
    async fn the_servers_address_is_logged_at_debug_level_only() {
        let cap = Capture::default();
        // A second registered subscriber: with only one, a log line first hit by another
        // test's thread is switched off for all threads (see `capture_logs` in the datapath
        // tests).
        let _second = tracing::Dispatch::new(Capture::default());
        let _guard = tracing::subscriber::set_default(cap.clone());
        let log = Arc::new(Log::default());
        let s = slot(&log, true, Duration::from_millis(1));
        s.set(Some(params(4433))).await;
        s.set(None).await;
        let events = cap.0.lock().expect("lock").clone();
        let has_server = |t: &String| t.contains("203.0.113.9");
        assert!(events.iter().any(|(l, t)| *l == tracing::Level::INFO && t.contains("tunnel client started")), "{events:?}");
        assert!(events.iter().any(|(l, t)| *l == tracing::Level::INFO && t.contains("tunnel client stopped")), "{events:?}");
        assert!(!events.iter().any(|(l, t)| *l < tracing::Level::DEBUG && has_server(t)), "{events:?}");
        assert_eq!(events.iter().filter(|(l, t)| *l == tracing::Level::DEBUG && has_server(t)).count(), 2, "{events:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn on_start_gets_each_new_clients_server_before_it_starts() {
        let log = Arc::new(Log::default());
        let s = slot(&log, true, Duration::from_millis(1));
        let seen: Arc<Mutex<Vec<(u16, usize)>>> = Arc::default();
        let (seen2, log2) = (Arc::clone(&seen), Arc::clone(&log));
        s.set_on_start(Box::new(move |server| {
            seen2.lock().expect("lock").push((server.port(), log2.started.load(Ordering::SeqCst)));
        }));
        s.set(Some(params(1))).await;
        s.set(None).await;
        s.set(Some(params(2))).await;
        s.set(Some(params(3))).await;
        // With the number of clients started before it: the hook runs first.
        assert_eq!(*seen.lock().expect("lock"), vec![(1, 0), (2, 1), (3, 2)]);
        s.set_on_start(Box::new(|_| panic!("a second hook must be ignored")));
        s.set(Some(params(4))).await;
    }

    #[test]
    fn counters_add_up_and_feed_the_day() {
        let day = Arc::new(AtomicU64::new(0));
        let c = TunnelCounters::new(Some(Arc::clone(&day)));
        c.add_up(100);
        c.add_down(40);
        c.add_down(2);
        assert_eq!((c.up(), c.down(), day.load(Ordering::Relaxed)), (100, 42, 142));
        let alone = TunnelCounters::default();
        alone.add_up(1);
        assert_eq!(alone.up(), 1);
    }

    // ---- tester additions (Task 14) ----

    #[tokio::test(start_paused = true)]
    async fn set_none_set_sequences_keep_the_counters_and_forget_each_time() {
        let log = Arc::new(Log::default());
        let s = slot(&log, true, Duration::from_millis(5));
        s.counters().add_up(10);
        s.set(None).await; // empty slot: nothing to stop, nothing started
        assert_eq!((log.started.load(Ordering::SeqCst), log.forgotten.load(Ordering::SeqCst)), (0, 0));
        for i in 0..5u16 {
            s.set(Some(params(1000 + i))).await;
            assert_eq!(s.server().map(|a| a.port()), Some(1000 + i));
            s.counters().add_down(1);
            if i % 2 == 0 {
                s.set(None).await;
                assert!(!s.has_client());
            }
        }
        assert_eq!(log.started.load(Ordering::SeqCst), 5);
        assert_eq!(log.stopped.load(Ordering::SeqCst), log.forgotten.load(Ordering::SeqCst));
        assert_eq!(log.stopped.load(Ordering::SeqCst), 5, "every client was stopped once");
        assert_eq!((s.counters().up(), s.counters().down()), (10, 5), "counters live across clients");
        assert!(log.clean_starts.lock().expect("lock").iter().all(|c| *c));
        // The on-stop hook is set once.
        s.set_on_stop(Box::new(|| panic!("a second hook must be ignored")));
        s.set(None).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_set_leaves_the_slot_usable() {
        let log = Arc::new(Log::default());
        let s = slot(&log, true, Duration::from_secs(10));
        s.set(Some(params(1))).await;
        // Cancelled while the old client is stopping (as a caller's timeout would).
        let r = tokio::time::timeout(Duration::from_millis(100), s.set(Some(params(2)))).await;
        assert!(r.is_err());
        assert!(!s.has_client(), "the old client was taken out; no client is better than two");
        s.set(Some(params(3))).await; // the change lock was released
        assert_eq!(s.server().map(|a| a.port()), Some(3));
    }

    /// A fake that notes a send that happens after its shutdown finished.
    struct Strict {
        ended: Arc<AtomicBool>,
        late_sends: Arc<AtomicUsize>,
        sends: Arc<AtomicUsize>,
    }

    impl SlotClient for Strict {
        fn send(&self, _: &[u8], _: Treatment) -> Result<(), TunnelDown> {
            if self.ended.load(Ordering::SeqCst) {
                self.late_sends.fetch_add(1, Ordering::SeqCst);
            }
            self.sends.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn is_up(&self) -> bool {
            true
        }
        fn state(&self) -> TunnelState {
            TunnelState::Connecting
        }
        fn is_running(&self) -> bool {
            !self.ended.load(Ordering::SeqCst)
        }
        fn shutdown(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
            Box::pin(async move {
                tokio::task::yield_now().await;
                self.ended.store(true, Ordering::SeqCst);
            })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sends_during_swaps_never_reach_a_stopped_client() {
        let late = Arc::new(AtomicUsize::new(0));
        let sends = Arc::new(AtomicUsize::new(0));
        let (l, n) = (Arc::clone(&late), Arc::clone(&sends));
        let start: StartClient = Box::new(move |_, _| {
            Box::new(Strict { ended: Arc::default(), late_sends: Arc::clone(&l), sends: Arc::clone(&n) })
        });
        let s = Arc::new(TunnelSlot::new(start, Arc::default()));
        s.set(Some(params(1))).await;
        let stop = Arc::new(AtomicBool::new(false));
        let (ok, down) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let (s, stop, ok, down) = (Arc::clone(&s), Arc::clone(&stop), Arc::clone(&ok), Arc::clone(&down));
                std::thread::spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        match s.send(&[0x45], Treatment::default()) {
                            Ok(()) => ok.fetch_add(1, Ordering::Relaxed),
                            Err(TunnelDown) => down.fetch_add(1, Ordering::Relaxed),
                        };
                        let _ = (s.is_up(), s.state(), s.status(), s.client_stopped());
                    }
                })
            })
            .collect();
        // On a slow machine the swaps below can finish before the sender threads run at all,
        // and then nothing is tested. Start the swaps only once the senders are sending.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while ok.load(Ordering::Relaxed) == 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(ok.load(Ordering::Relaxed) > 0, "the sender threads never got to send");
        for i in 0..300u16 {
            s.set(if i % 3 == 2 { None } else { Some(params(i)) }).await;
            if i % 3 == 2 {
                assert_eq!(s.send(&[1], Treatment::default()), Err(TunnelDown), "empty right after set(None) returns");
            } else {
                assert_eq!(s.send(&[1], Treatment::default()), Ok(()), "the new client right after set returns");
            }
        }
        stop.store(true, Ordering::SeqCst);
        for t in threads {
            t.join().expect("a sender thread panicked");
        }
        assert_eq!(late.load(Ordering::SeqCst), 0, "no send after a client's shutdown finished");
        assert!(sends.load(Ordering::SeqCst) > 0 && ok.load(Ordering::Relaxed) > 0);
    }

    /// A real client whose task ignores the abort (it blocks its thread) for `block`.
    fn stuck_client(block: Duration) -> TunnelClient {
        let (up, _rx) = tokio::sync::mpsc::channel(1);
        let task = tokio::spawn(async move {
            std::thread::sleep(block);
        });
        TunnelClient { up, shared: Arc::new(super::super::Shared::new()), task }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn shutdown_waits_at_most_a_second_for_a_hung_task() {
        let c = stuck_client(Duration::from_secs(3));
        tokio::time::sleep(Duration::from_millis(100)).await; // let it start blocking
        let t = std::time::Instant::now();
        c.shutdown().await;
        let took = t.elapsed();
        assert!(took >= Duration::from_millis(900) && took < Duration::from_millis(2500), "{took:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn set_returns_after_the_bound_when_the_old_task_hangs() {
        let first = Arc::new(AtomicBool::new(true));
        let f = Arc::clone(&first);
        let start: StartClient = Box::new(move |_, _| {
            if f.swap(false, Ordering::SeqCst) {
                Box::new(stuck_client(Duration::from_secs(3)))
            } else {
                Box::new(Strict { ended: Arc::default(), late_sends: Arc::default(), sends: Arc::default() })
            }
        });
        let s = TunnelSlot::new(start, Arc::default());
        let forgot = Arc::new(AtomicUsize::new(0));
        let fg = Arc::clone(&forgot);
        s.set_on_stop(Box::new(move || {
            fg.fetch_add(1, Ordering::SeqCst);
        }));
        s.set(Some(params(1))).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let t = std::time::Instant::now();
        s.set(Some(params(2))).await;
        let took = t.elapsed();
        assert!(took < Duration::from_millis(2500), "bounded: {took:?}");
        assert_eq!(forgot.load(Ordering::SeqCst), 1);
        assert_eq!(s.server().map(|a| a.port()), Some(2), "the new client runs");
    }

    #[tokio::test]
    async fn the_downstream_channel_survives_swaps_of_real_clients() {
        use linkfuse_core::{Config, LinkTable};
        let (down_tx, mut down_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let table = Arc::new(LinkTable::new(Config::default()));
        let start: StartClient = Box::new(move |p, counters| {
            Box::new(TunnelClient::start_counted(p, Arc::clone(&table), down_tx.clone(), counters))
        });
        let s = TunnelSlot::new(start, Arc::default());
        for i in 0..3u16 {
            s.set(Some(params(2000 + i))).await;
            assert!(s.has_client() && !s.client_stopped());
            assert!(matches!(down_rx.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Empty)), "still open");
            s.set(None).await;
            assert!(matches!(down_rx.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Empty)), "open while empty");
        }
        s.set(Some(params(1))).await;
        assert!(s.send(&[0x45], Treatment::default()).is_err(), "a client that is not up refuses packets");
    }
}
