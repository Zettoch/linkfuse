//! LinkFuse engine: everything needed to run LinkFuse, shared by the CLI and the GUI.
//!
//! [`Engine::start`] discovers links, restores today's data usage, starts the background tasks
//! (health checks, automatic weights, public-IP checks, usage saving), the local proxies and,
//! optionally, whole-system mode. [`Engine::stop`] saves usage, removes the routes and virtual
//! adapter, and stops every task and listener, so it can be started again in the same process.
#![forbid(unsafe_code)]

pub mod crash;
pub mod format;
pub mod logfile;
pub mod paths;
pub mod settings;

use anyhow::{Context, Result, bail};
use linkfuse_core::config::Ipv6Mode;
use linkfuse_core::{CapMove, Config, LinkSnapshot, LinkTable, clock, health, publicip, rates, usage};
use linkfuse_proxy::{Protocol, ProxyCtx, bind_and_spawn};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

/// The log filter when `RUST_LOG` isn't set. ipstack, the TCP/IP stack under whole-system mode,
/// reports harmless races (a late packet for a connection that has just closed) as warnings and
/// errors. They mean nothing to users, so they stay out of the log unless `RUST_LOG` asks for
/// them, for example `RUST_LOG=info,ipstack=debug`.
pub const DEFAULT_LOG_FILTER: &str = "info,ipstack=off";

/// Options that aren't part of the config file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EngineOptions {
    /// Whole-system mode (virtual adapter; needs administrator rights).
    pub system: bool,
}

/// A running LinkFuse.
pub struct Engine {
    table: Arc<LinkTable>,
    config: Config,
    source: String,
    system: bool,
    listening: Vec<String>,
    usage_file: Option<PathBuf>,
    /// Caps that followed a phone to a new name and were saved, for the window to announce.
    cap_moves: Arc<Mutex<Vec<CapMove>>>,
    /// Background tasks and proxy listeners, by name; aborted on stop. Each runs as long as
    /// LinkFuse does, so one that has ended has failed (see [`Engine::stopped_task`]).
    tasks: Vec<(&'static str, JoinHandle<()>)>,
    #[cfg(windows)]
    system_mode: Option<linkfuse_tun::SystemMode>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine").field("system", &self.system).field("listening", &self.listening).finish_non_exhaustive()
    }
}

/// A point-in-time view for displays.
#[derive(Debug, Clone)]
pub struct EngineStatus {
    pub links: Vec<LinkSnapshot>,
    pub game_link: Option<usize>,
    /// A daily cap's adapter is missing and a phone without a cap is connected, but which phone
    /// has which cap isn't clear: what to tell the user.
    pub cap_unclear: Option<String>,
}

/// Another LinkFuse already has the virtual adapter.
#[derive(Debug)]
pub struct AlreadyRunning;

impl std::fmt::Display for AlreadyRunning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LinkFuse is already running")
    }
}
impl std::error::Error for AlreadyRunning {}

/// A proxy port is taken (by another LinkFuse or another program).
#[derive(Debug)]
pub struct PortInUse(pub SocketAddr);

impl std::fmt::Display for PortInUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "port {} is already in use (by another LinkFuse, or another program)", self.0)
    }
}
impl std::error::Error for PortInUse {}

/// Start failures that need a specific hint for the user (each app words it its own way).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    AlreadyRunning,
    NeedsAdmin,
    PortInUse(SocketAddr),
    Other,
}

/// Classify an error returned by [`Engine::start`].
pub fn problem(err: &anyhow::Error) -> Problem {
    for cause in err.chain() {
        if cause.is::<AlreadyRunning>() {
            return Problem::AlreadyRunning;
        }
        if let Some(PortInUse(addr)) = cause.downcast_ref::<PortInUse>() {
            return Problem::PortInUse(*addr);
        }
        if matches!(cause.downcast_ref::<linkfuse_tun::SystemError>(), Some(linkfuse_tun::SystemError::NotElevated)) {
            return Problem::NeedsAdmin;
        }
    }
    Problem::Other
}

impl Engine {
    /// Start LinkFuse. Must be called inside a tokio runtime.
    pub async fn start(config: Config, source: String, opts: EngineOptions) -> Result<Engine> {
        config.validate()?;
        #[cfg(windows)]
        if opts.system && another_instance_running() {
            return Err(AlreadyRunning.into());
        }
        let table = Arc::new(LinkTable::new(config.clone()));
        let usage_file = paths::usage_path();
        if let Some(p) = &usage_file {
            usage::restore(&table, p); // before discovery, so links pick up today's usage at once
        }
        table.refresh().context("listing network adapters")?;
        if table.links().is_empty() {
            bail!("no usable internet connection found. Run `linkfuse list --all` to see why.");
        }

        // From here on, anything started is owned by `engine`, so an error below stops it again.
        let config_file = Some(PathBuf::from(&source)).filter(|p| p.is_file());
        let mut engine = Engine {
            table: Arc::clone(&table),
            config: config.clone(),
            source,
            system: opts.system,
            listening: Vec::new(),
            usage_file: usage_file.clone(),
            cap_moves: Arc::default(),
            tasks: Vec::new(),
            #[cfg(windows)]
            system_mode: None,
        };
        if let Some(p) = usage_file {
            engine.tasks.push(("saving data use", usage::spawn(Arc::clone(&table), p)));
        }
        let cap_saver = spawn_cap_saver(Arc::clone(&table), config_file, Arc::clone(&engine.cap_moves));
        engine.tasks.push(("saving moved data caps", cap_saver));
        engine.tasks.push(("checking the connections", health::spawn(Arc::clone(&table))));
        engine.tasks.push(("measuring speeds", rates::spawn(Arc::clone(&table))));
        if let Some(t) = publicip::spawn(Arc::clone(&table)) {
            engine.tasks.push(("checking public IPs", t));
        }

        let ctx = Arc::new(ProxyCtx::from_table(Arc::clone(&table)));
        let proxies = [
            (config.proxy.socks_addr()?, Protocol::Socks5, "SOCKS5", "the SOCKS5 proxy"),
            (config.proxy.http_addr()?, Protocol::Http, "HTTP", "the HTTP proxy"),
        ];
        for (addr, proto, label, task_name) in proxies {
            let Some(addr) = addr else { continue };
            match bind_and_spawn(addr, proto, Arc::clone(&ctx)).await {
                Ok((local, task)) => {
                    engine.tasks.push((task_name, task));
                    engine.listening.push(format!("{label} {local}"));
                }
                Err(e) => {
                    engine.stop_inner(false);
                    if e.kind() == std::io::ErrorKind::AddrInUse {
                        return Err(PortInUse(addr).into());
                    }
                    return Err(anyhow::Error::new(e)).with_context(|| format!("starting the {label} proxy on {addr}"));
                }
            }
        }

        if opts.system {
            #[cfg(windows)]
            match linkfuse_tun::start(Arc::clone(&table)).await {
                Ok(s) => engine.system_mode = Some(s),
                Err(e) => {
                    engine.stop_inner(false);
                    return Err(anyhow::Error::new(e)).context("starting whole-system mode");
                }
            }
            #[cfg(not(windows))]
            {
                engine.stop_inner(false);
                bail!("whole-system mode is only available on Windows");
            }
        }
        tracing::info!(
            listening = ?engine.listening,
            links = table.links().len(),
            config = %engine.source,
            system = opts.system,
            "LinkFuse running"
        );
        Ok(engine)
    }

    pub fn status(&self) -> EngineStatus {
        EngineStatus { links: self.table.snapshot(), game_link: self.table.game_link(), cap_unclear: self.table.cap_unclear() }
    }

    /// Daily caps that followed a phone to a new adapter name since the last call; already in
    /// effect and saved in the config file (for the window to tell the user).
    pub fn take_cap_moves(&self) -> Vec<CapMove> {
        std::mem::take(&mut *self.cap_moves.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn table(&self) -> &Arc<LinkTable> {
        &self.table
    }
    pub fn config(&self) -> &Config {
        &self.config
    }
    /// Where the config came from (a path, or "built-in defaults").
    pub fn source(&self) -> &str {
        &self.source
    }
    pub fn system(&self) -> bool {
        self.system
    }
    /// The proxies' addresses, e.g. "SOCKS5 127.0.0.1:1080".
    pub fn listening(&self) -> &[String] {
        &self.listening
    }

    /// Save today's usage now.
    pub fn save_usage(&self) {
        if let Some(p) = &self.usage_file {
            match usage::save(p, &usage::snapshot(&self.table, clock::today())) {
                Ok(()) => tracing::info!("data usage saved"),
                Err(e) => tracing::warn!(error = %e, "could not save data usage"),
            }
        }
    }

    /// Stop everything: save usage, remove routes and the virtual adapter, stop background tasks
    /// and close the proxy listeners. Blocks until Windows has removed the adapter (normally well
    /// under a second), so LinkFuse can start again right away.
    pub fn stop(mut self, reason: &str) {
        tracing::info!(reason, "stopping LinkFuse");
        #[cfg(windows)]
        let had_adapter = self.system_mode.is_some();
        self.stop_inner(true);
        // Windows removes the virtual adapter a moment after LinkFuse lets go of it (once the
        // stopped tasks have let go too). Starting again before that would find the adapter and
        // take it for another LinkFuse, so wait until it's gone.
        #[cfg(windows)]
        if had_adapter {
            let started = Instant::now();
            if wait_until(ADAPTER_REMOVAL_LIMIT, || !another_instance_running()) {
                tracing::info!(ms = started.elapsed().as_millis() as u64, "virtual adapter removed");
            } else {
                tracing::warn!(
                    "the virtual adapter was still there {} s after stopping",
                    ADAPTER_REMOVAL_LIMIT.as_secs()
                );
            }
        }
        tracing::info!("LinkFuse stopped cleanly");
    }

    fn stop_inner(&mut self, save: bool) {
        if save {
            self.save_usage();
        }
        #[cfg(windows)]
        drop(self.system_mode.take()); // removes the routes, then the virtual adapter
        for (_, t) in self.tasks.drain(..) {
            t.abort();
        }
    }

    /// A part of LinkFuse that should run as long as it does, but has ended (it panicked, or
    /// the virtual adapter stopped answering): its name. Checked by the watchdog in the window
    /// and the console app (see [`Watchdog`]).
    pub fn stopped_task(&self) -> Option<&'static str> {
        if let Some((name, _)) = self.tasks.iter().find(|(_, t)| t.is_finished()) {
            return Some(name);
        }
        #[cfg(windows)]
        if let Some(name) = self.system_mode.as_ref().and_then(linkfuse_tun::SystemMode::stopped_task) {
            return Some(name);
        }
        None
    }

    /// Add a task that panics at once, as a stand-in for a failing part (tests only).
    #[cfg(test)]
    fn add_failing_task(&mut self) {
        self.tasks.push(("a test task", tokio::spawn(async { panic!("a test task failed on purpose") })));
    }
}

/// How long after an automatic restart a second failure stops LinkFuse instead of restarting it
/// again (no restart loop).
pub const RESTART_WINDOW: Duration = Duration::from_secs(10 * 60);

/// What to do when a part of LinkFuse has stopped (see [`Engine::stopped_task`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Restart LinkFuse once.
    Restart,
    /// It failed again soon after a restart: stop and tell the user.
    GiveUp,
}

/// Restarts LinkFuse once when a part of it stops, and gives up on a second failure within
/// [`RESTART_WINDOW`].
#[derive(Debug, Default)]
pub struct Watchdog {
    last_restart: Option<Instant>,
}

impl Watchdog {
    pub fn failed(&mut self, now: Instant) -> Verdict {
        if self.last_restart.is_some_and(|t| now.saturating_duration_since(t) < RESTART_WINDOW) {
            Verdict::GiveUp
        } else {
            self.last_restart = Some(now);
            Verdict::Restart
        }
    }
}

impl Drop for Engine {
    /// Safety net: if an `Engine` is dropped without `stop`, still remove routes/adapter and stop
    /// tasks (usage was saved within the last 5 s by the background task).
    fn drop(&mut self) {
        self.stop_inner(false);
    }
}

/// Once a second, save caps that followed a phone to its new adapter name in the config file
/// (so they stay after a restart and the Settings screen shows them), then hand them to the
/// window. Without a config file there are no caps, so nothing to save.
fn spawn_cap_saver(table: Arc<LinkTable>, file: Option<PathBuf>, moved: Arc<Mutex<Vec<CapMove>>>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            let moves = table.take_cap_moves();
            if moves.is_empty() {
                continue;
            }
            for m in &moves {
                let Some(path) = &file else { continue };
                match settings::move_cap(path, &m.from, &m.to) {
                    Ok(true) => tracing::info!(from = %m.from, to = %m.to, "the cap's new name is saved in the settings"),
                    Ok(false) => {}
                    Err(e) => tracing::warn!(from = %m.from, to = %m.to, "could not save the cap's new name: {e:#}"),
                }
            }
            moved.lock().unwrap_or_else(PoisonError::into_inner).extend(moves);
        }
    })
}

/// How long [`Engine::stop`] waits for Windows to remove the virtual adapter.
#[cfg(windows)]
const ADAPTER_REMOVAL_LIMIT: Duration = Duration::from_secs(10);

/// Check `done` every 50 ms until it is true (returns true) or `limit` has passed (returns false).
#[cfg_attr(not(windows), allow(dead_code))]
fn wait_until(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        if done() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Whether a LinkFuse virtual adapter already exists (another instance is in system mode).
#[cfg(windows)]
fn another_instance_running() -> bool {
    linkfuse_core::iface::list()
        .map(|all| all.iter().any(|i| i.name.eq_ignore_ascii_case(linkfuse_tun::ADAPTER_NAME)))
        .unwrap_or(false)
}

/// One line describing system mode, for headers and status displays.
pub fn mode_text(cfg: &Config, system: bool) -> &'static str {
    match (system, cfg.system.ipv6) {
        (false, _) => "Proxy mode: apps set to use the local proxy go through LinkFuse",
        (true, Ipv6Mode::Block) => "System mode: ON - every app's traffic goes through LinkFuse (IPv6 refused, apps use IPv4)",
        (true, Ipv6Mode::Pass) => "System mode: ON - every app's IPv4 traffic goes through LinkFuse (IPv6 bypasses it)",
        (true, Ipv6Mode::Route) => {
            "System mode: ON - every app's traffic goes through LinkFuse (IPv6 via links that have it)"
        }
    }
}

/// Load the config: an explicit path, else `%APPDATA%\LinkFuse\linkfuse.toml` if it exists, else
/// defaults. Returns the config, where it came from, and an optional note to show the user.
pub fn load_config(explicit: Option<PathBuf>) -> Result<(Config, String, Option<String>)> {
    let path = explicit.or_else(|| paths::config_path().filter(|p| p.is_file()));
    let note = (PathBuf::from("linkfuse.toml").is_file() && path.as_deref() != Some(std::path::Path::new("linkfuse.toml")))
        .then(|| {
            format!(
                "note: ignoring ./linkfuse.toml in the current folder. Move it to {} or pass --config.",
                paths::config_path().map_or_else(|| "%APPDATA%\\LinkFuse\\".into(), |p| p.display().to_string())
            )
        });
    match path {
        Some(p) => {
            let cfg = Config::load(&p).with_context(|| format!("loading {}", p.display()))?;
            Ok((cfg, p.display().to_string(), note))
        }
        None => Ok((Config::default(), "built-in defaults".into(), note)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Proxy mode on ephemeral loopback ports: no admin rights needed.
    fn test_config() -> Config {
        Config::from_toml("[proxy]\nsocks_listen = \"127.0.0.1:0\"\nhttp_listen = \"127.0.0.1:0\"").expect("valid")
    }

    /// Starting the engine needs a network link LinkFuse would use. Machines without one, like
    /// the virtual machines GitHub Actions runs on (LinkFuse leaves Hyper-V adapters alone), skip
    /// the tests that start it, and say so.
    fn no_usable_link() -> bool {
        let t = LinkTable::new(Config::default());
        let none = t.refresh().is_err() || t.links().is_empty();
        if none {
            eprintln!("skipped: no network link that LinkFuse would use on this machine");
        }
        none
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn start_stop_start_again_in_one_process() {
        if no_usable_link() {
            return;
        }
        let e = Engine::start(test_config(), "test".into(), EngineOptions::default()).await.expect("start");
        assert_eq!(e.listening().len(), 2);
        let socks: std::net::SocketAddr = e.listening()[0].trim_start_matches("SOCKS5 ").parse().expect("addr");
        assert!(tokio::net::TcpStream::connect(socks).await.is_ok(), "proxy is listening");
        assert!(!e.status().links.is_empty());
        e.stop("test");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(tokio::net::TcpStream::connect(socks).await.is_err(), "listener closed after stop");
        // A second start in the same process works (nothing left behind).
        let e2 = Engine::start(test_config(), "test".into(), EngineOptions::default()).await.expect("restart");
        e2.stop("test");
    }

    /// Needs the internet: `cargo test -p linkfuse-engine -- --ignored public_ips`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the internet"]
    async fn public_ips_are_known_within_seconds_of_starting() {
        let e = Engine::start(test_config(), "test".into(), EngineOptions::default()).await.expect("start");
        let started = std::time::Instant::now();
        loop {
            let links = e.status().links;
            let up: Vec<_> = links.iter().filter(|l| l.up).collect();
            if !up.is_empty() && up.iter().all(|l| l.public_ip.is_some()) {
                let names: Vec<_> = up.iter().map(|l| l.name.as_str()).collect();
                println!("links up, with their public IP: {names:?}");
                break;
            }
            let known: Vec<_> = links.iter().map(|l| (l.name.as_str(), l.up, l.public_ip.is_some())).collect();
            assert!(started.elapsed() < Duration::from_secs(5), "not known after 5 s (name, up, known): {known:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        println!("public IPs of every link that is up known after {:?}", started.elapsed());
        e.stop("test");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_taken_port_is_a_clear_error() {
        if no_usable_link() {
            return; // the start fails earlier, before the port is tried
        }
        let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = taken.local_addr().expect("addr").port();
        let cfg = Config::from_toml(&format!("[proxy]\nsocks_listen = \"127.0.0.1:{port}\"\nhttp_listen = \"\"")).expect("valid");
        let err = Engine::start(cfg, "test".into(), EngineOptions::default()).await.expect_err("port in use");
        assert_eq!(problem(&err), Problem::PortInUse(format!("127.0.0.1:{port}").parse().expect("addr")));
        assert!(err.to_string().contains("already in use"), "{err:#}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_part_that_stops_is_noticed() {
        // An engine with one real background task and nothing else, so no network link is needed.
        let table = Arc::new(LinkTable::new(Config::default()));
        let mut e = Engine {
            table: Arc::clone(&table),
            config: Config::default(),
            source: "test".into(),
            system: false,
            listening: Vec::new(),
            usage_file: None,
            cap_moves: Arc::default(),
            tasks: vec![("measuring speeds", rates::spawn(table))],
            #[cfg(windows)]
            system_mode: None,
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(e.stopped_task(), None, "everything runs");
        e.add_failing_task();
        let started = Instant::now();
        while e.stopped_task().is_none() {
            assert!(started.elapsed() < Duration::from_secs(5), "not noticed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(e.stopped_task(), Some("a test task"));
        e.stop("test");
    }

    #[test]
    fn the_watchdog_restarts_once_then_gives_up() {
        let mut w = Watchdog::default();
        let t0 = Instant::now();
        assert_eq!(w.failed(t0), Verdict::Restart);
        assert_eq!(w.failed(t0 + Duration::from_secs(60)), Verdict::GiveUp, "again within 10 minutes");
        let later = t0 + RESTART_WINDOW + Duration::from_secs(1);
        assert_eq!(w.failed(later), Verdict::Restart, "a failure long after the last restart");
        assert_eq!(w.failed(later + Duration::from_secs(1)), Verdict::GiveUp);
    }

    #[test]
    fn waiting_ends_when_done_or_at_the_limit() {
        let start = Instant::now();
        assert!(wait_until(Duration::from_secs(5), || true));
        assert!(start.elapsed() < Duration::from_millis(40), "done at once: no waiting");
        let mut checks = 0;
        assert!(wait_until(Duration::from_secs(5), || {
            checks += 1;
            checks == 3
        }));
        assert_eq!(checks, 3);
        let start = Instant::now();
        assert!(!wait_until(Duration::from_millis(120), || false));
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(120) && took < Duration::from_secs(2), "{took:?}");
    }

    #[test]
    fn problems_are_found_anywhere_in_the_error_chain() {
        let wrapped = anyhow::Error::new(linkfuse_tun::SystemError::NotElevated).context("starting whole-system mode");
        assert_eq!(problem(&wrapped), Problem::NeedsAdmin);
        assert_eq!(problem(&anyhow::Error::new(AlreadyRunning)), Problem::AlreadyRunning);
        assert_eq!(problem(&anyhow::anyhow!("no usable internet connection found")), Problem::Other);
    }

    #[test]
    fn mode_texts() {
        let mut cfg = Config::default();
        assert!(mode_text(&cfg, false).starts_with("Proxy mode"));
        assert!(mode_text(&cfg, true).contains("IPv6 refused"));
        cfg.system.ipv6 = Ipv6Mode::Pass;
        assert!(mode_text(&cfg, true).contains("bypasses"));
        cfg.system.ipv6 = Ipv6Mode::Route;
        assert!(mode_text(&cfg, true).contains("links that have it"));
    }
}
