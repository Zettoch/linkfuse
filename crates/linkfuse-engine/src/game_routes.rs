//! Learning the route of each listed game set to "auto": direct over a link, or through the
//! user's own server (see `linkfuse_core::game_routes`).
//!
//! Every [`EVERY`], while whole-system mode runs with the tunnel, a games list exists and send
//! twice is off, the task asks the splitter which addresses the listed games talk to now. For
//! each game set to "auto", for up to [`ADDRESSES_PER_GAME`] of them (the ones it talks to over
//! UDP first: that is its game traffic), it measures:
//!
//! - through the server: the round trip of a measure request, from the PC to the server, the
//!   server's ping to the address, and back (`TunnelSlot::measure`; only with a server that has
//!   the measure feature);
//! - direct: one ping to the address from the link a new direct game flow would use now (the
//!   same choice, data saver included; never a link over its daily cap), with
//!   `linkfuse_core::iface::ping_from`.
//!
//! The server is asked first. Without its answer nothing is pinged and nothing is recorded: a
//! game never measured goes direct, and the window says that it can't be measured. With both
//! answers for at least one address, the averages are recorded and the routes saved. Send twice
//! sends the listed games through the server anyway, so nothing is measured while it is on. A game
//! that doesn't run is not measured.
//!
//! The routes are recorded under the write lock for a moment, then copied: the copy is saved
//! off the runtime's threads, so the lock is never held while the file is written (the splitter
//! takes the read lock for each new flow).

use std::collections::BTreeMap;
use std::future::Future;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use linkfuse_core::LinkTable;
use linkfuse_core::config::{GameRouteChoice, TunnelMode};
use linkfuse_core::game_routes::SharedGameRoutes;
use linkfuse_core::tunnel_rules::LiveRules;
use linkfuse_tun::splitter::GameDestinations;
use linkfuse_tun::tunnel::{Features, TunnelSlot, TunnelState};
use tokio::task::JoinHandle;

/// How often the games are measured.
pub(crate) const EVERY: Duration = Duration::from_secs(60);
/// Most addresses measured for one game in one round.
pub(crate) const ADDRESSES_PER_GAME: usize = 3;
/// How long the direct ping waits for its answer.
pub(crate) const PING_TIMEOUT: Duration = Duration::from_secs(1);
/// How long the server's measurement may take, all in all.
pub(crate) const MEASURE_TIMEOUT: Duration = Duration::from_secs(3);
/// The least time between two requests to the server: it takes at most 4 a second.
pub(crate) const MEASURE_GAP: Duration = Duration::from_millis(250);

/// One direct ping: from a link's address to a game's, with a timeout. Blocks its thread.
pub(crate) type Pinger = Arc<dyn Fn(Ipv4Addr, Ipv4Addr, Duration) -> Option<Duration> + Send + Sync>;
/// The round-trip time to an address through the server, or `None`.
pub(crate) type Measurer = Arc<dyn Fn(Ipv4Addr) -> MeasureFuture + Send + Sync>;
/// What a [`Measurer`] answers.
pub(crate) type MeasureFuture = Pin<Box<dyn Future<Output = Option<Duration>> + Send>>;
/// The address of the link the direct ping goes out on, now.
pub(crate) type DirectSource = Arc<dyn Fn() -> Option<Ipv4Addr> + Send + Sync>;

/// What the task needs. Tests give it fakes.
pub(crate) struct Measuring {
    pub(crate) rules: Arc<LiveRules>,
    pub(crate) destinations: GameDestinations,
    pub(crate) source: DirectSource,
    pub(crate) pinger: Pinger,
    pub(crate) measurer: Measurer,
    pub(crate) routes: SharedGameRoutes,
    /// `game-routes.toml`; `None`: not saved.
    pub(crate) path: Option<PathBuf>,
    /// The wait between two requests to the server ([`MEASURE_GAP`]).
    pub(crate) pace: Duration,
}

impl Measuring {
    /// One round of measuring (see the module notes). Returns how many games were recorded.
    pub(crate) async fn round(&self, now: Instant) -> usize {
        let rules = self.rules.get();
        if !rules.has_games() || rules.send_twice() || rules.mode() == TunnelMode::Off {
            return 0;
        }
        // The "auto" games that run, each with up to 3 of its addresses (listed name as key),
        // the ones with UDP flows first. The sort keeps the order within each kind.
        let mut found = (self.destinations)(now);
        found.sort_by_key(|d| !d.udp);
        let mut games: BTreeMap<Arc<str>, Vec<Ipv4Addr>> = BTreeMap::new();
        for d in found {
            let Some((name, GameRouteChoice::Auto)) = rules.listed_game(&d.game) else { continue };
            let addrs = games.entry(name).or_default();
            if addrs.len() < ADDRESSES_PER_GAME && !addrs.contains(&d.addr) {
                addrs.push(d.addr);
            }
        }
        if games.is_empty() {
            return 0;
        }
        let Some(src) = (self.source)() else {
            tracing::debug!("no healthy link to ping the games' servers from; not measured");
            return 0;
        };
        let mut results = Vec::new();
        let mut unanswered = Vec::new();
        let mut first = true;
        for (game, addrs) in games {
            let mut pairs = Vec::new();
            for addr in addrs {
                if !std::mem::take(&mut first) {
                    tokio::time::sleep(self.pace).await;
                }
                if let Some(pair) = self.measure(src, addr).await {
                    pairs.push(pair);
                }
            }
            if let Some((direct, via)) = average(&pairs) {
                results.push((game, direct, via));
            } else {
                unanswered.push(game);
            }
        }
        if !unanswered.is_empty() {
            let mut routes = self.routes.write().unwrap_or_else(PoisonError::into_inner);
            for game in &unanswered {
                routes.note_unanswered(game);
            }
        }
        self.record(&results).await;
        results.len()
    }

    /// Both round-trip times to `addr`: direct from `src`, and through the server. The server
    /// is asked first: without its answer nothing is pinged.
    async fn measure(&self, src: Ipv4Addr, addr: Ipv4Addr) -> Option<(Duration, Duration)> {
        let via = tokio::time::timeout(MEASURE_TIMEOUT, (self.measurer)(addr)).await.ok().flatten()?;
        let pinger = Arc::clone(&self.pinger);
        // The ping blocks its thread for up to a second: not on the runtime's threads. A panic
        // there is this task's panic, as with the save.
        let direct = match tokio::task::spawn_blocking(move || pinger(src, addr, PING_TIMEOUT)).await {
            Ok(direct) => direct?,
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Err(_) => return None,
        };
        let (direct_ms, via_ms) = (direct.as_millis() as u64, via.as_millis() as u64);
        tracing::debug!(%addr, direct_ms, via_ms, "game server measured");
        Some((direct, via))
    }

    /// Records `results` (game, direct, through the server), then saves a copy of the routes,
    /// so the lock is not held while the file is written.
    async fn record(&self, results: &[(Arc<str>, Duration, Duration)]) {
        if results.is_empty() {
            return;
        }
        let copy = {
            let mut routes = self.routes.write().unwrap_or_else(PoisonError::into_inner);
            for (game, direct, via) in results {
                let before = routes.get(game).map(|g| g.route);
                routes.record(game, *direct, *via);
                let after = routes.route(game);
                if before != Some(after) {
                    tracing::info!(
                        game = %game,
                        route = ?after,
                        "a game's faster route is learned; it applies once the game has no open connection"
                    );
                }
            }
            routes.clone()
        };
        let Some(path) = self.path.clone() else { return };
        match tokio::task::spawn_blocking(move || copy.save(&path)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!(error = %e, "could not save the learned game routes"),
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Err(_) => {}
        }
    }
}

/// The averages of the direct and through-the-server times; `None` for none.
fn average(pairs: &[(Duration, Duration)]) -> Option<(Duration, Duration)> {
    let n = u32::try_from(pairs.len()).ok().filter(|n| *n > 0)?;
    let direct: Duration = pairs.iter().map(|(d, _)| *d).sum();
    let via: Duration = pairs.iter().map(|(_, v)| *v).sum();
    Some((direct / n, via / n))
}

/// Measures the games every [`EVERY`] (the first round after one period), until aborted.
pub(crate) fn spawn(m: Measuring) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + EVERY, EVERY);
        // A long round (many games) delays the next one instead of rushing it.
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            m.round(Instant::now()).await;
        }
    })
}

/// The time to `addr` through the server: the round trip of one measure request, timed here
/// from asking the tunnel to send it until the server's result comes back. That covers the way
/// to the server and back as well as the server's own ping to `addr`, so it is the whole route.
/// `None` while the tunnel is not up, when its server can't measure, or when the server refuses
/// or doesn't answer.
pub(crate) fn slot_measurer(slot: Arc<TunnelSlot>) -> Measurer {
    Arc::new(move |addr| {
        let slot = Arc::clone(&slot);
        Box::pin(async move {
            let Some(TunnelState::Up { features, .. }) = slot.state() else { return None };
            if !features.contains(Features::MEASURE) {
                return None;
            }
            let sent = tokio::time::Instant::now();
            // The result holds the server's ping alone; only whether there is one matters here.
            slot.measure(addr)?.await.ok()??;
            Some(sent.elapsed())
        })
    })
}

/// The address the direct ping goes out from: the link a game's new direct UDP flow would use
/// now, by the same choice (data saver included; see `LinkTable::peek_low_latency_v4`), but
/// without making it. A link over its daily cap is never pinged from. `None` without a link.
pub(crate) fn direct_source(table: &LinkTable) -> Option<Ipv4Addr> {
    table.peek_low_latency_v4().and_then(|l| l.addrs().v4)
}

/// The measuring task for a whole-system start with the tunnel; `None` without it.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn start(
    table: &Arc<LinkTable>,
    part: &crate::tunnel::TunnelPart,
    destinations: Option<GameDestinations>,
) -> Option<JoinHandle<()>> {
    let (rules, slot, traffic) = (part.rules.as_ref()?, part.slot.as_ref()?, part.traffic.as_ref()?);
    let destinations = destinations?;
    let table = Arc::clone(table);
    Some(spawn(Measuring {
        rules: Arc::clone(rules),
        destinations,
        source: Arc::new(move || direct_source(&table)),
        pinger: Arc::new(linkfuse_core::iface::ping_from),
        measurer: slot_measurer(Arc::clone(slot)),
        routes: Arc::clone(&traffic.game_routes),
        path: traffic.game_routes_path.clone(),
        pace: MEASURE_GAP,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use linkfuse_core::config::{BondingConfig, GameEntry, GamesConfig, TunnelConfig};
    use linkfuse_core::game_routes::{GameRoutes, Learned};
    use linkfuse_core::tunnel_rules::TunnelRules;
    use linkfuse_tun::splitter::GameDestination;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const LINK: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);
    const GAME: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 20);

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn tmp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("linkfuse-engine-game-routes-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn rules(send_twice: bool, games: &[(&str, GameRouteChoice)]) -> Arc<LiveRules> {
        let games = GamesConfig {
            send_twice,
            apps: games.iter().map(|(n, r)| GameEntry { name: n.to_string(), route: *r }).collect(),
        };
        let cfg = TunnelConfig { mode: TunnelMode::All, ..TunnelConfig::default() };
        Arc::new(LiveRules::new(TunnelRules::new(&cfg, &BondingConfig::default(), &games)))
    }

    /// Fakes: the splitter's game flows, the pings and the server's answers, with what each saw.
    #[derive(Default)]
    struct Fakes {
        flows: Mutex<Vec<GameDestination>>,
        asked_for_flows: AtomicUsize,
        direct: Mutex<HashMap<Ipv4Addr, Duration>>,
        via: Mutex<HashMap<Ipv4Addr, Duration>>,
        pinged: Mutex<Vec<(Ipv4Addr, Ipv4Addr)>>,
        measured: Mutex<Vec<Ipv4Addr>>,
    }

    impl Fakes {
        /// A UDP flow of `game` to `addr`.
        fn flow(&self, game: &str, addr: Ipv4Addr) {
            self.flows.lock().expect("lock").push(GameDestination { game: Arc::from(game), addr, udp: true });
        }
        /// Only TCP flows of `game` to `addr`.
        fn tcp_flow(&self, game: &str, addr: Ipv4Addr) {
            self.flows.lock().expect("lock").push(GameDestination { game: Arc::from(game), addr, udp: false });
        }
        fn times(&self, addr: Ipv4Addr, direct: Option<u64>, via: Option<u64>) {
            if let Some(d) = direct {
                self.direct.lock().expect("lock").insert(addr, ms(d));
            }
            if let Some(v) = via {
                self.via.lock().expect("lock").insert(addr, ms(v));
            }
        }
        fn pinged(&self) -> Vec<(Ipv4Addr, Ipv4Addr)> {
            self.pinged.lock().expect("lock").clone()
        }
        fn measured(&self) -> Vec<Ipv4Addr> {
            self.measured.lock().expect("lock").clone()
        }
    }

    fn measuring(rules: Arc<LiveRules>, path: Option<PathBuf>) -> (Measuring, Arc<Fakes>) {
        let fakes = Arc::new(Fakes::default());
        let (f1, f2, f3) = (Arc::clone(&fakes), Arc::clone(&fakes), Arc::clone(&fakes));
        let m = Measuring {
            rules,
            destinations: Arc::new(move |_| {
                f1.asked_for_flows.fetch_add(1, Ordering::SeqCst);
                f1.flows.lock().expect("lock").clone()
            }),
            source: Arc::new(|| Some(LINK)),
            pinger: Arc::new(move |src, dst, timeout| {
                assert_eq!(timeout, PING_TIMEOUT);
                f2.pinged.lock().expect("lock").push((src, dst));
                f2.direct.lock().expect("lock").get(&dst).copied()
            }),
            measurer: Arc::new(move |addr| {
                f3.measured.lock().expect("lock").push(addr);
                let got = f3.via.lock().expect("lock").get(&addr).copied();
                Box::pin(async move { got })
            }),
            routes: SharedGameRoutes::default(),
            path,
            pace: Duration::ZERO,
        };
        (m, fakes)
    }

    fn learned(m: &Measuring) -> GameRoutes {
        m.routes.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    #[tokio::test]
    async fn records_the_faster_route() {
        let dir = tmp_dir("faster");
        let path = dir.join("game-routes.toml");
        let (m, fakes) = measuring(rules(false, &[("cs2.exe", GameRouteChoice::Auto)]), Some(path.clone()));
        fakes.flow("cs2.exe", GAME);
        fakes.times(GAME, Some(50), Some(20));
        assert_eq!(m.round(Instant::now()).await, 1);
        assert_eq!(fakes.pinged(), vec![(LINK, GAME)], "pinged from the link's address");
        assert_eq!(fakes.measured(), vec![GAME]);
        let got = learned(&m);
        assert_eq!(got.route("cs2.exe"), Learned::Server);
        assert!(got.measured("cs2.exe"));
        assert_eq!(GameRoutes::load(&path), got, "saved");

        // The direct route gets faster: it takes over (3 ms or more), and is saved.
        fakes.times(GAME, Some(10), Some(20));
        assert_eq!(m.round(Instant::now()).await, 1);
        assert_eq!(learned(&m).route("cs2.exe"), Learned::Direct);
        assert_eq!(GameRoutes::load(&path).route("cs2.exe"), Learned::Direct);

        // Two addresses: their averages are recorded.
        let other = Ipv4Addr::new(203, 0, 113, 21);
        fakes.flow("cs2.exe", other);
        fakes.times(GAME, Some(40), Some(30));
        fakes.times(other, Some(60), Some(10));
        assert_eq!(m.round(Instant::now()).await, 1);
        let g = learned(&m).get("cs2.exe").cloned().expect("recorded");
        assert_eq!((g.direct, g.via, g.route), (ms(50), ms(20), Learned::Server));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn no_measure_feature_records_nothing() {
        // The server can't measure (a 0.7 server, or one without the feature), or the tunnel
        // is down: no answer through the server. Nothing is pinged and nothing is recorded: the
        // game goes direct, and the window can say that it can't be measured.
        let dir = tmp_dir("no-feature");
        let path = dir.join("game-routes.toml");
        let (m, fakes) = measuring(rules(false, &[("cs2.exe", GameRouteChoice::Auto)]), Some(path.clone()));
        fakes.flow("cs2.exe", GAME);
        fakes.times(GAME, Some(50), None);
        assert_eq!(m.round(Instant::now()).await, 0);
        assert_eq!(fakes.measured(), vec![GAME], "asked");
        assert!(fakes.pinged().is_empty(), "no direct ping without the other half");
        assert!(!learned(&m).measured("cs2.exe"));
        assert!(learned(&m).unanswered("cs2.exe"), "it ran: the window says it can't be measured");
        assert!(!path.exists(), "nothing saved");

        // The server answers, but the direct ping doesn't: nothing either.
        fakes.direct.lock().expect("lock").clear();
        fakes.times(GAME, None, Some(20));
        assert_eq!(m.round(Instant::now()).await, 0);
        assert!(learned(&m).is_empty() && !path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn only_while_the_game_runs() {
        use GameRouteChoice::*;
        // No games listed: the splitter isn't even asked.
        let (m, fakes) = measuring(rules(false, &[]), None);
        fakes.flow("cs2.exe", GAME);
        fakes.times(GAME, Some(50), Some(20));
        assert_eq!(m.round(Instant::now()).await, 0);
        assert_eq!(fakes.asked_for_flows.load(Ordering::SeqCst), 0);

        // Listed, but not running: nothing is measured.
        let (m, fakes) = measuring(rules(false, &[("cs2.exe", Auto)]), None);
        assert_eq!(m.round(Instant::now()).await, 0);
        assert_eq!(fakes.asked_for_flows.load(Ordering::SeqCst), 1);
        assert!(fakes.measured().is_empty() && fakes.pinged().is_empty());

        // Running, but its route is set (not "auto"): not measured either.
        let (m, fakes) = measuring(rules(false, &[("cs2.exe", Direct), ("dota2.exe", Server)]), None);
        fakes.flow("cs2.exe", GAME);
        fakes.flow("dota2.exe", GAME);
        fakes.times(GAME, Some(50), Some(20));
        assert_eq!(m.round(Instant::now()).await, 0);
        assert!(fakes.measured().is_empty() && fakes.pinged().is_empty());

        // Send twice on: every listed game goes through the server anyway.
        let (m, fakes) = measuring(rules(true, &[("cs2.exe", Auto)]), None);
        fakes.flow("cs2.exe", GAME);
        fakes.times(GAME, Some(50), Some(20));
        assert_eq!(m.round(Instant::now()).await, 0);
        assert_eq!(fakes.asked_for_flows.load(Ordering::SeqCst), 0);
        assert!(fakes.measured().is_empty() && learned(&m).is_empty());

        // Running and "auto": measured.
        let (m, fakes) = measuring(rules(false, &[("cs2.exe", Auto)]), None);
        fakes.flow("CS2.exe", GAME);
        fakes.times(GAME, Some(50), Some(20));
        assert_eq!(m.round(Instant::now()).await, 1);
        assert!(learned(&m).measured("cs2.exe"));
    }

    #[tokio::test]
    async fn at_most_three_addresses() {
        use GameRouteChoice::*;
        let (m, fakes) = measuring(rules(false, &[("cs2.exe", Auto), ("valorant.exe", Auto)]), None);
        let addrs: Vec<Ipv4Addr> = (1..=5).map(|i| Ipv4Addr::new(203, 0, 113, 30 + i)).collect();
        for a in &addrs {
            fakes.flow("cs2.exe", *a);
            fakes.times(*a, Some(50), Some(20));
        }
        let riot = Ipv4Addr::new(198, 51, 100, 3);
        fakes.flow("valorant.exe", riot);
        fakes.times(riot, Some(30), Some(60));
        assert_eq!(m.round(Instant::now()).await, 2);
        let measured = fakes.measured();
        assert_eq!(measured.iter().filter(|a| addrs.contains(a)).count(), ADDRESSES_PER_GAME, "{measured:?}");
        assert_eq!(fakes.pinged().len(), ADDRESSES_PER_GAME + 1);
        assert!(measured.contains(&riot), "the other game is measured too");
        let got = learned(&m);
        assert_eq!((got.route("cs2.exe"), got.route("valorant.exe")), (Learned::Server, Learned::Direct));
    }

    #[tokio::test]
    async fn the_addresses_with_udp_flows_come_first() {
        // Three addresses with only TCP flows (a login, a shop) come first in the list, then the
        // game's UDP server: the UDP one is measured, and the TCP ones fill the rest.
        let (m, fakes) = measuring(rules(false, &[("cs2.exe", GameRouteChoice::Auto)]), None);
        let tcp: Vec<Ipv4Addr> = (1..=3).map(|i| Ipv4Addr::new(198, 51, 100, i)).collect();
        for a in &tcp {
            fakes.tcp_flow("cs2.exe", *a);
            fakes.times(*a, Some(50), Some(20));
        }
        fakes.flow("cs2.exe", GAME);
        fakes.times(GAME, Some(50), Some(20));
        assert_eq!(m.round(Instant::now()).await, 1);
        assert_eq!(fakes.measured(), vec![GAME, tcp[0], tcp[1]]);
    }

    #[tokio::test]
    #[should_panic(expected = "the pinger broke")]
    async fn a_panic_in_the_direct_ping_is_the_tasks_panic() {
        let (mut m, fakes) = measuring(rules(false, &[("cs2.exe", GameRouteChoice::Auto)]), None);
        m.pinger = Arc::new(|_, _, _| panic!("the pinger broke"));
        fakes.flow("cs2.exe", GAME);
        fakes.times(GAME, Some(50), Some(20));
        m.round(Instant::now()).await;
    }

    /// A tunnel client that is up with `features`, and whose server answers each measurement
    /// with `server` after `took`. Its keep-alives have no round trip yet (`rtt_ms` 0).
    struct Client {
        features: Features,
        server: Option<Duration>,
        took: Duration,
        asked: Arc<AtomicUsize>,
    }

    impl linkfuse_tun::tunnel::SlotClient for Client {
        fn send(&self, _: &[u8], _: linkfuse_core::Treatment) -> Result<(), linkfuse_tun::tunnel::TunnelDown> {
            Ok(())
        }
        fn measure(&self, _: Ipv4Addr) -> Option<tokio::sync::oneshot::Receiver<Option<Duration>>> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            let (tx, rx) = tokio::sync::oneshot::channel();
            let (server, took) = (self.server, self.took);
            tokio::spawn(async move {
                tokio::time::sleep(took).await;
                let _ = tx.send(server);
            });
            Some(rx)
        }
        fn is_up(&self) -> bool {
            true
        }
        fn state(&self) -> TunnelState {
            TunnelState::Up {
                path: "home".into(),
                rtt_ms: 0,
                features: self.features,
                features_known: true,
                bonding: Vec::new(),
            }
        }
        fn is_running(&self) -> bool {
            true
        }
        fn shutdown(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
            Box::pin(async {})
        }
    }

    async fn slot_with(features: Features, server: Option<Duration>) -> (Arc<TunnelSlot>, Arc<AtomicUsize>) {
        let asked = Arc::new(AtomicUsize::new(0));
        let a = Arc::clone(&asked);
        let start: linkfuse_tun::tunnel::StartClient = Box::new(move |_, _| {
            Box::new(Client { features, server, took: ms(40), asked: Arc::clone(&a) })
        });
        let slot = Arc::new(TunnelSlot::new(start, Arc::default()));
        let params = linkfuse_tun::tunnel::TunnelParams {
            server: "203.0.113.9:443".parse().expect("addr"),
            server_key: linkfuse_wire::keys::PublicKey([7; 32]),
            keypair: linkfuse_wire::keys::StaticKeypair::generate(),
        };
        slot.set(Some(params)).await;
        (slot, asked)
    }

    #[tokio::test]
    async fn through_the_server_is_the_round_trip_of_the_measure_request() {
        // The answer comes 40 ms after the request; the server's own ping in it was 15 ms. The
        // route through the server took the 40 ms: to the server, its ping, and back. The
        // keep-alives' round trip (none yet) plays no part: the old sum gave 0 + 15 ms.
        let (slot, asked) = slot_with(Features::ALL_08, Some(ms(15))).await;
        let via = slot_measurer(Arc::clone(&slot))(GAME).await.expect("measured");
        assert!(via >= ms(40) && via < ms(2_000), "{via:?}");
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        // The server refuses (or its ping got no answer): nothing.
        let (slot, asked) = slot_with(Features::ALL_08, None).await;
        assert_eq!(slot_measurer(Arc::clone(&slot))(GAME).await, None);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        // A server without the measure feature isn't asked.
        let (slot, asked) = slot_with(Features::BONDING.union(Features::TWICE), Some(ms(15))).await;
        assert_eq!(slot_measurer(Arc::clone(&slot))(GAME).await, None);
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        // No client (mode Off): nothing.
        slot.set(None).await;
        assert_eq!(slot_measurer(slot)(GAME).await, None);
    }

    #[test]
    fn the_direct_ping_goes_out_where_a_new_game_flow_would() {
        use linkfuse_core::link::LinkAddrs;
        use linkfuse_core::{Config, LinkKind};
        let table = LinkTable::new(Config::default());
        assert_eq!(direct_source(&table), None, "no link");
        let v4 = |a: [u8; 4]| LinkAddrs { v4: Some(Ipv4Addr::from(a)), ..LinkAddrs::default() };
        let wifi = table.add_static("Wi-Fi", LinkKind::Wifi, v4([192, 168, 1, 20]), 1);
        let eth = table.add_static("Ethernet", LinkKind::Ethernet, v4([10, 0, 0, 5]), 1);
        table.add_static("no IPv4", LinkKind::Ethernet, LinkAddrs::default(), 1);
        wifi.record_probe(Some(ms(30)), 2);
        eth.record_probe(Some(ms(5)), 2);
        assert_eq!(direct_source(&table), Some(Ipv4Addr::new(10, 0, 0, 5)), "the lowest latency");
        assert_eq!(table.game_link(), None, "looking chooses nothing");
        // The game link, as the games' direct UDP flows use it (here: Ethernet).
        assert!(table.pick_low_latency(true, false, &[]).is_some());
        let game = table.game_link().expect("chosen");
        assert_eq!(direct_source(&table), table.links()[game].addrs().v4);
        // A link that is down doesn't count.
        for _ in 0..5 {
            eth.record_probe(None, 2);
        }
        assert!(!eth.is_healthy());
        assert_eq!(direct_source(&table), Some(Ipv4Addr::new(192, 168, 1, 20)));

        // Data saver on: Ethernet at 25 ms, not the phone with a cap at 20 ms.
        let table = LinkTable::new(Config::default());
        let eth = table.add_static("Ethernet", LinkKind::Ethernet, v4([10, 0, 0, 5]), 1);
        let phone = table.add_static("phone", LinkKind::Usb, v4([192, 168, 42, 7]), 1);
        phone.set_data_cap(Some(1 << 30));
        for _ in 0..4 {
            eth.record_probe(Some(ms(25)), 2);
            phone.record_probe(Some(ms(20)), 2);
        }
        assert_eq!(direct_source(&table), Some(Ipv4Addr::new(10, 0, 0, 5)));
        // The phone used up, with Ethernet down: no link to ping from.
        phone.set_data_cap(Some(1));
        phone.restore_usage(10);
        assert!(phone.is_capped());
        eth.record_probe(None, 1);
        assert_eq!(direct_source(&table), None);
    }

    #[tokio::test]
    async fn no_link_for_the_direct_ping_records_nothing() {
        let (mut m, fakes) = measuring(rules(false, &[("cs2.exe", GameRouteChoice::Auto)]), None);
        m.source = Arc::new(|| None);
        fakes.flow("cs2.exe", GAME);
        fakes.times(GAME, Some(50), Some(20));
        assert_eq!(m.round(Instant::now()).await, 0);
        assert!(fakes.measured().is_empty() && fakes.pinged().is_empty() && learned(&m).is_empty());
    }
}
