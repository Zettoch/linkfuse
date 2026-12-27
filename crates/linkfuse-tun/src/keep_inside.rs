//! Keeps every app on LinkFuse in whole-system mode.
//!
//! A program can bind a socket to a link's own address. Windows then sends it out over that link,
//! past LinkFuse's routes: browsers do that in video calls. The daily caps, the tunnel and the
//! usage count don't hold for such data. So Windows is asked to refuse it, with filters
//! ([`filters`]) that exist only as long as this process: the program then uses LinkFuse.
//!
//! Refused is TCP and UDP to the internet over one of the links. Let through are LinkFuse's own
//! programs, those the user lists, the local network, and Windows' DNS service: Windows asks each
//! adapter's DNS servers over that adapter, and waits long for an answer that never comes.
//!
//! After adding filters, LinkFuse tries a connection of its own. If they refuse that too, they go
//! at once and stay away until the settings change: better without filters than without internet.
//!
//! They go too while LinkFuse's routes are missing (another VPN or a network reset can remove
//! them): Windows then sends everything directly, and the filters would leave it no way out.
//!
//! [`KeepInside`] follows the links and the settings. If Windows doesn't take the filters,
//! LinkFuse runs on without them and tells the user ([`KeepInside::notice`]).

use crate::strong_host::{CHECK_EVERY, Notice, used_interfaces};
use linkfuse_core::LinkTable;
use linkfuse_core::config::SystemConfig;
use linkfuse_core::hardening::system_dir;
use linkfuse_core::iface::{self, Interface};
use linkfuse_wire::NEVER_TUNNELLED;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::task::{JoinError, spawn_blocking};

/// How often to look whether Windows still has the filters (its filter service can restart), and
/// whether the programs to let through are there.
const ALIVE_EVERY: Duration = Duration::from_secs(10);
/// How long to wait before trying the same filters again when Windows refused them.
const RETRY_AFTER: Duration = Duration::from_secs(60);
/// How long to wait for a look at the programs. It can take long when a path leads to another
/// computer; then the last result holds until it is done.
const LOOK_UP_WAIT: Duration = Duration::from_secs(2);
/// Well-known public addresses in the halves that LinkFuse's two routes cover (`0.0.0.0/1` and
/// `128.0.0.0/1`), to ask Windows where it sends them. Several, as one can have a route of its own.
const EACH_HALF: [[Ipv4Addr; 3]; 2] = [
    [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(9, 9, 9, 9)],
    [Ipv4Addr::new(193, 0, 14, 129), Ipv4Addr::new(199, 7, 83, 42), Ipv4Addr::new(208, 67, 222, 222)],
];
/// A link's own network counts as local only from this prefix length on. A wider one is a mistake
/// (or a trick) that would let the internet through.
const MIN_PREFIX_V4: u8 = 16;
const MIN_PREFIX_V6: u8 = 48;
/// DNS over HTTPS and over TLS.
const ENCRYPTED_DNS_PORTS: [u16; 2] = [443, 853];
/// Local IPv6: loopback, unique local, link-local and multicast. For IPv4: [`NEVER_TUNNELLED`].
const LOCAL_V6: [(Ipv6Addr, u8); 4] = [
    (Ipv6Addr::LOCALHOST, 128),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

const REFUSED_TEXT: &str = "Windows refused LinkFuse's filter, so apps can still go around LinkFuse, for example in \
                            video calls. LinkFuse tries again every minute; the log says why.";
const BLOCKED_US_TEXT: &str = "The filter that keeps apps on LinkFuse also blocked LinkFuse itself, so it is off. Apps \
                               can still go around LinkFuse. To try again, turn Keep every app on LinkFuse off and on.";
/// After so many checks in a row without LinkFuse's routes, the user is told. They are also gone for
/// a moment when the PC goes to sleep, and come back by themselves.
const ROUTES_GONE_CHECKS: u32 = 10;
const ROUTES_GONE_TEXT: &str = "LinkFuse's routes in Windows are gone, so apps go around LinkFuse. Another VPN or a \
                                network reset can remove them. Restart LinkFuse to put them back.";

/// A link that programs may not use directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRule {
    /// The adapter's name in Windows, for texts.
    pub name: String,
    /// See `linkfuse_core::iface::luid`.
    pub luid: u64,
    /// The networks the adapter itself is on.
    pub networks: Vec<(IpAddr, u8)>,
    /// The adapter's DNS servers. Windows may ask them encrypted, over HTTPS or TLS.
    pub dns: Vec<IpAddr>,
}

/// What to refuse, and what to let through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    pub links: Vec<LinkRule>,
    /// Refuse IPv6 too (not with `ipv6 = "pass"`, which leaves IPv6 alone).
    pub v6: bool,
    /// LinkFuse's own programs.
    pub own: Vec<PathBuf>,
    /// The programs the user lets through.
    pub outside: Vec<PathBuf>,
    /// The program of Windows' DNS service.
    pub dns_service: PathBuf,
}

/// What a filter looks at in a new connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cond {
    /// The program's file.
    Program(PathBuf),
    /// The adapter it leaves through (its LUID).
    Link(u64),
    /// The network it goes to.
    Net(IpAddr, u8),
    Tcp,
    Udp,
    RemotePort(u16),
}

/// One filter for Windows. Of several conditions of one kind (TCP and UDP are one kind), any may
/// match; different kinds must all match. Filters that let through win over those that block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    pub name: String,
    /// For IPv6 connections; otherwise for IPv4 ones.
    pub v6: bool,
    pub block: bool,
    /// Never empty: a filter without conditions matches everything.
    pub conds: Vec<Cond>,
}

/// The filters for these rules.
pub fn filters(rules: &Rules) -> Vec<Filter> {
    let mut out = Vec::new();
    for v6 in [false, true] {
        if v6 && !rules.v6 {
            continue;
        }
        let mut add = |name: &str, block: bool, conds: Vec<Cond>| {
            if !conds.is_empty() {
                out.push(Filter { name: name.to_string(), v6, block, conds });
            }
        };
        let programs = |list: &[PathBuf]| list.iter().cloned().map(Cond::Program).collect();
        add("LinkFuse", false, programs(&rules.own));
        add("programs that may go around LinkFuse", false, programs(&rules.outside));
        add("Windows' DNS service", false, vec![Cond::Program(rules.dns_service.clone()), Cond::RemotePort(53)]);
        let local = if v6 {
            LOCAL_V6.iter().map(|&(net, prefix)| Cond::Net(net.into(), prefix)).collect()
        } else {
            NEVER_TUNNELLED.iter().map(|&(net, prefix)| Cond::Net(net.into(), prefix)).collect()
        };
        add("the local network", false, local);
        for link in &rules.links {
            let servers = link.dns.iter().filter(|ip| ip.is_ipv6() == v6);
            let mut conds: Vec<Cond> = servers.map(|&ip| Cond::Net(ip, if v6 { 128 } else { 32 })).collect();
            if !conds.is_empty() {
                conds.push(Cond::Program(rules.dns_service.clone()));
                conds.push(Cond::Link(link.luid));
                conds.extend(ENCRYPTED_DNS_PORTS.map(Cond::RemotePort));
                add(&format!("Windows' encrypted DNS on {}", link.name), false, conds);
            }
            let min = if v6 { MIN_PREFIX_V6 } else { MIN_PREFIX_V4 };
            let own = link.networks.iter().filter(|(net, prefix)| net.is_ipv6() == v6 && *prefix >= min);
            let mut conds: Vec<Cond> = own.map(|&(net, prefix)| Cond::Net(net, prefix)).collect();
            if !conds.is_empty() {
                conds.push(Cond::Link(link.luid));
                add(&format!("the network of {}", link.name), false, conds);
            }
            add(&link.name, true, vec![Cond::Link(link.luid), Cond::Tcp, Cond::Udp]);
        }
    }
    out
}

/// The real file behind `path`, without links and short names, as Windows' filter knows a running
/// program. `None` when there is no such file, or it is on another computer.
fn real_path(path: &Path) -> Option<PathBuf> {
    let real = path.canonicalize().ok()?;
    local_path(real.to_str()?).filter(|p| p.is_file())
}

/// A canonical path in its usual form (without `\\?\`); `None` unless it is on a drive.
fn local_path(canonical: &str) -> Option<PathBuf> {
    let path = canonical.strip_prefix(r"\\?\").unwrap_or(canonical);
    matches!(path.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic()).then(|| path.into())
}

/// LinkFuse's own programs: `exe` (the running one, always first, even when its file is gone), and
/// the window and the command line next to it if they exist. Each also as its real path if that
/// differs.
pub fn own_programs(exe: &Path) -> Vec<PathBuf> {
    let same = |a: &Path, b: &Path| a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase();
    let mut out: Vec<PathBuf> = vec![exe.to_path_buf()];
    out.extend(real_path(exe).filter(|real| !same(real, exe)));
    for path in ["linkfuse-gui.exe", "linkfuse.exe"].map(|name| exe.with_file_name(name)) {
        for path in [path.is_file().then(|| path.clone()), real_path(&path)].into_iter().flatten() {
            if !out.iter().any(|known| same(known, &path)) {
                out.push(path);
            }
        }
    }
    out
}

/// What came of trying a connection of LinkFuse itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Windows lets it out (whether or not anything answers).
    Fine,
    /// Windows refuses it.
    Refused,
    /// Not clear, as when the address has just gone.
    Unknown,
}

/// Whether Windows can make a filter for a program.
pub type Identify = Arc<dyn Fn(&Path) -> io::Result<()> + Send + Sync>;

/// Hands filters to Windows. Tests use a made-up one: they never touch the real filters.
pub trait Backend: Send {
    /// Replaces all filters in one step. On an error the old ones stay, or none do ([`Backend::alive`]).
    fn apply(&mut self, filters: &[Filter]) -> io::Result<()>;
    /// Removes all filters.
    fn clear(&mut self);
    /// Whether Windows still has the filters.
    fn alive(&mut self) -> bool;
    /// Tries a connection of LinkFuse itself from this address.
    fn probe(&mut self, from: Ipv4Addr) -> Probe;
    /// See [`Identify`]. Apart from the rest, as looking at a file can take long.
    fn identify(&self) -> Identify;
    /// The address of this PC that Windows would send from to `to`, by its routes. Sends nothing.
    fn leaves_from(&mut self, to: Ipv4Addr) -> Option<Ipv4Addr>;
}

/// The user's choice, from the settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// `system.keep_apps_inside`.
    pub on: bool,
    /// `system.outside_apps`.
    pub outside: Vec<PathBuf>,
}

impl From<&SystemConfig> for Choice {
    fn from(cfg: &SystemConfig) -> Self {
        Choice { on: cfg.keep_apps_inside, outside: cfg.outside_apps.iter().map(PathBuf::from).collect() }
    }
}

/// The programs to let through, as last looked up.
#[derive(Debug, Default)]
struct Programs {
    own: Vec<PathBuf>,
    /// The listed ones, by their real path.
    listed: Vec<PathBuf>,
    /// The listed ones that aren't there, and those Windows can't make a filter for.
    missing: Vec<PathBuf>,
    unknown: Vec<PathBuf>,
}

/// A look at the programs to let through, done without [`KeepInside`]'s lock: a path can lead to a
/// computer that doesn't answer.
pub struct LookUp {
    version: u64,
    own: Vec<PathBuf>,
    outside: Vec<PathBuf>,
    identify: Identify,
}

/// What a [`LookUp`] found, for [`KeepInside::looked_up`].
#[derive(Debug)]
pub struct Found {
    version: u64,
    programs: Programs,
}

impl LookUp {
    /// Looks at each program on its own: one that is gone or that Windows can't identify must not
    /// stop the filters. Can block for long.
    pub fn run(self) -> Found {
        let mut programs = Programs::default();
        for (i, own) in self.own.into_iter().enumerate() {
            // The running program always: without it nothing may be refused, so then `apply` fails.
            if i == 0 || (self.identify)(&own).is_ok() {
                programs.own.push(own);
            }
        }
        for path in self.outside {
            match real_path(&path) {
                None => programs.missing.push(path),
                Some(real) if (self.identify)(&real).is_ok() => programs.listed.push(real),
                Some(_) => programs.unknown.push(path),
            }
        }
        Found { version: self.version, programs }
    }
}

/// A [`LookUp`] for the [`Looker`]: where its result goes, and whom to tell.
struct Job {
    look: LookUp,
    keep: Arc<Mutex<KeepInside>>,
    done: tokio::sync::oneshot::Sender<()>,
}

/// The thread that looks up programs: one that stays. In the window's process every new thread can
/// leave memory behind for good (about 80 KB with some graphics software), and a look is due every
/// 10 s. The thread ends when this is dropped. Not one of the runtime's: the runtime waits for those
/// when LinkFuse ends, and a look can hang.
#[derive(Default)]
struct Looker {
    jobs: Option<Sender<Job>>,
    /// Whether that thread still looks.
    busy: Arc<AtomicBool>,
}

impl Looker {
    /// Hands `job` to the thread. If that one still looks, or is gone, a new one takes its place; the
    /// old one ends after its look.
    fn start(&mut self, mut job: Job) -> io::Result<()> {
        if let Some(jobs) = &self.jobs
            && !self.busy.swap(true, Ordering::AcqRel)
        {
            match jobs.send(job) {
                Ok(()) => return Ok(()),
                Err(back) => job = back.0,
            }
        }
        let (jobs, take) = channel();
        let busy = Arc::new(AtomicBool::new(true));
        let theirs = Arc::clone(&busy);
        std::thread::Builder::new().name("looking up programs".into()).spawn(move || look_up_all(&take, &theirs))?;
        // The new thread waits for it, so this can't fail.
        let _ = jobs.send(job);
        (self.jobs, self.busy) = (Some(jobs), busy);
        Ok(())
    }
}

/// The thread of a [`Looker`]: one job after the other, until the `Looker` is gone.
fn look_up_all(jobs: &Receiver<Job>, busy: &AtomicBool) {
    while let Ok(Job { look, keep, done }) = jobs.recv() {
        let found = look.run();
        lock(&keep).looked_up(found);
        // Or the guard, and with it the other end of `jobs`, would live as long as this thread.
        drop(keep);
        busy.store(false, Ordering::Release);
        let _ = done.send(());
    }
}

/// Filters that Windows refused, and when to try the same ones again.
#[derive(Debug)]
struct Failed {
    wanted: Vec<Filter>,
    again: Instant,
}

/// Keeps the filters in step with the links and the settings (see the module notes).
pub struct KeepInside {
    backend: Box<dyn Backend>,
    own: Vec<PathBuf>,
    v6: bool,
    choice: Choice,
    links: Vec<LinkRule>,
    /// The links' IPv4 addresses, to see whether LinkFuse can still connect from them.
    addresses: Vec<Ipv4Addr>,
    /// `None`: not known yet, and then nothing is refused.
    programs: Option<Programs>,
    /// Goes up when the list changes: an older look doesn't count then.
    version: u64,
    looking_up: bool,
    looked_at: Option<Instant>,
    looker: Looker,
    /// What Windows has now; empty: nothing.
    applied: Vec<Filter>,
    checked_alive: Option<Instant>,
    failed: Option<Failed>,
    /// Whether LinkFuse still has to see that these filters let itself through.
    untested: bool,
    /// Something else on this PC refuses the connection LinkFuse tries, so trying says nothing.
    blocked_elsewhere: bool,
    /// The filters refused LinkFuse itself: none until the settings change. Trying again would only
    /// cut LinkFuse's connections again.
    gave_up: bool,
    /// For how many checks in a row Windows has sent internet traffic past LinkFuse: no filters
    /// meanwhile.
    routes_gone: u32,
    notice: Notice,
    /// Whole-system mode is stopping: no filter is added any more.
    closed: bool,
}

impl std::fmt::Debug for KeepInside {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeepInside").field("choice", &self.choice).field("links", &self.links).finish_non_exhaustive()
    }
}

impl KeepInside {
    /// `own`: see [`own_programs`]. `v6`: see [`Rules::v6`]. Nothing is refused before the first
    /// [`KeepInside::check`].
    pub fn new(backend: Box<dyn Backend>, own: Vec<PathBuf>, v6: bool, choice: Choice) -> Self {
        KeepInside {
            backend,
            own,
            v6,
            choice,
            links: Vec::new(),
            addresses: Vec::new(),
            programs: None,
            version: 0,
            looking_up: false,
            looked_at: None,
            looker: Looker::default(),
            applied: Vec::new(),
            checked_alive: None,
            failed: None,
            untested: false,
            blocked_elsewhere: false,
            gave_up: false,
            routes_gone: 0,
            notice: Notice::default(),
            closed: false,
        }
    }

    /// What to tell the user, if anything.
    pub fn notice(&self) -> Notice {
        self.notice.clone()
    }

    /// The settings changed. Next: [`KeepInside::look_up_due`], then [`KeepInside::update`].
    pub fn choose(&mut self, choice: Choice) {
        self.choice = choice;
        self.version += 1;
        self.looking_up = false;
        self.looked_at = None;
        self.failed = None;
        self.gave_up = false;
        self.blocked_elsewhere = false;
    }

    /// The look at the programs that is due now, if any. One at a time.
    pub fn look_up_due(&mut self, now: Instant) -> Option<LookUp> {
        let fresh = self.looked_at.is_some_and(|at| now < at + ALIVE_EVERY);
        if self.closed || !self.choice.on || self.gave_up || self.looking_up || fresh {
            return None;
        }
        self.looking_up = true;
        self.looked_at = Some(now);
        let (own, outside) = (self.own.clone(), self.choice.outside.clone());
        Some(LookUp { version: self.version, own, outside, identify: self.backend.identify() })
    }

    /// Takes the result, for the next check.
    pub fn looked_up(&mut self, found: Found) {
        if found.version == self.version {
            self.looking_up = false;
            self.programs = Some(found.programs);
        }
    }

    /// These are the links now, with the IPv4 address LinkFuse connects from.
    pub fn check(&mut self, mut links: Vec<(LinkRule, Option<Ipv4Addr>)>, now: Instant) {
        // Windows doesn't always list them in the same order.
        links.sort_by_key(|(link, _)| link.luid);
        self.addresses = links.iter().filter_map(|(_, ip)| *ip).collect();
        self.links = links.into_iter().map(|(link, _)| link).collect();
        self.update(now);
    }

    /// Whole-system mode stops: removes the filters, and later calls add none.
    pub fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            // Whatever `applied` says.
            self.backend.clear();
            self.applied.clear();
        }
        self.notice.set(None);
    }

    /// Brings the filters in step with what is known now.
    pub fn update(&mut self, now: Instant) {
        if self.closed {
            return;
        }
        if !self.choice.on || self.links.is_empty() {
            if !self.applied.is_empty() {
                tracing::info!("apps may go around LinkFuse again");
            }
            self.clear();
            self.failed = None;
            self.routes_gone = 0;
            self.tell();
            return;
        }
        if self.gave_up {
            return;
        }
        self.routes_gone = if self.sent_directly() { self.routes_gone.saturating_add(1) } else { 0 };
        if self.routes_gone > 0 {
            self.clear();
            self.failed = None;
            self.tell();
            return;
        }
        let Some(programs) = &self.programs else { return };
        let (own, outside) = (programs.own.clone(), programs.listed.clone());
        if !self.applied.is_empty() && self.checked_alive.is_none_or(|at| now >= at + ALIVE_EVERY) {
            self.checked_alive = Some(now);
            if !self.backend.alive() {
                tracing::warn!("Windows dropped LinkFuse's filters; adding them again");
                self.clear();
            }
        }
        let wanted = filters(&Rules {
            links: self.links.clone(),
            v6: self.v6,
            own,
            outside,
            dns_service: system_dir().join("svchost.exe"),
        });
        if wanted == self.applied {
            self.failed = None;
        } else if self.failed.as_ref().is_none_or(|f| now >= f.again || f.wanted != wanted) {
            self.apply(wanted, now);
        }
        if self.untested && !self.applied.is_empty() {
            self.test_ourselves(now);
        }
        self.tell();
    }

    /// Whether Windows sends the internet, or a half of it, directly over a link: LinkFuse's routes
    /// are gone.
    fn sent_directly(&mut self) -> bool {
        let (backend, links) = (&mut self.backend, &self.addresses);
        let mut direct = |to: &Ipv4Addr| backend.leaves_from(*to).is_some_and(|from| links.contains(&from));
        EACH_HALF.iter().any(|half| half.iter().all(&mut direct))
    }

    /// Hands `wanted` to Windows.
    fn apply(&mut self, wanted: Vec<Filter>, now: Instant) {
        if let Err(e) = self.backend.apply(&wanted) {
            tracing::warn!(error = %e, "Windows refused the filters that keep apps on LinkFuse");
            if !self.backend.alive() {
                // The old ones are gone too: start afresh next time.
                self.backend.clear();
                self.applied.clear();
            }
            // A program may just have gone.
            self.looked_at = None;
            self.failed = Some(Failed { wanted, again: now + RETRY_AFTER });
            return;
        }
        let links: Vec<&str> = self.links.iter().map(|l| l.name.as_str()).collect();
        tracing::info!(links = links.join(", "), "apps can't go around LinkFuse over these connections");
        self.applied = wanted;
        self.checked_alive = Some(now);
        self.failed = None;
        self.untested = !self.blocked_elsewhere;
    }

    /// Whether Windows lets LinkFuse itself out. One link is enough: the same filter lets it out on
    /// all of them.
    fn probe(&mut self) -> Probe {
        let mut result = Probe::Unknown;
        for from in &self.addresses {
            match self.backend.probe(*from) {
                Probe::Fine => return Probe::Fine,
                Probe::Refused => result = Probe::Refused,
                Probe::Unknown => {}
            }
        }
        result
    }

    /// Removes the filters again if they refuse LinkFuse itself.
    fn test_ourselves(&mut self, now: Instant) {
        match self.probe() {
            Probe::Fine => self.untested = false,
            Probe::Unknown => {} // asked again at the next check
            Probe::Refused => {
                self.untested = false;
                let filters = std::mem::take(&mut self.applied);
                self.backend.clear();
                if self.probe() == Probe::Refused {
                    tracing::info!("something else on this PC refuses the connection LinkFuse tries; going on without that test");
                    self.blocked_elsewhere = true;
                    self.apply(filters, now);
                } else {
                    let own = self.programs.as_ref().map(|p| &p.own);
                    tracing::warn!(?own, "the filters also refused LinkFuse's own connections; removed them");
                    self.gave_up = true;
                }
            }
        }
    }

    fn clear(&mut self) {
        if !self.applied.is_empty() {
            self.backend.clear();
            self.applied.clear();
        }
    }

    /// Shows the user what is wrong now, and logs it when it is new.
    fn tell(&self) {
        let mut parts: Vec<String> = Vec::new();
        if self.gave_up {
            parts.push(BLOCKED_US_TEXT.into());
        } else if self.routes_gone >= ROUTES_GONE_CHECKS {
            parts.push(ROUTES_GONE_TEXT.into());
        } else if self.failed.is_some() {
            parts.push(REFUSED_TEXT.into());
        }
        if let Some(programs) = &self.programs
            && self.choice.on
            && !self.gave_up
        {
            let (missing, unknown) = (&programs.missing, &programs.unknown);
            for (why, paths) in [("Not found on this PC", missing), ("Windows can't identify the program", unknown)] {
                if !paths.is_empty() {
                    let paths: Vec<String> = paths.iter().map(|p| p.display().to_string()).collect();
                    parts.push(format!("{why}, so not let around LinkFuse: {}.", paths.join(", ")));
                }
            }
        }
        let text = (!parts.is_empty()).then(|| parts.join(" "));
        if self.notice.set(text.clone())
            && let Some(text) = text
        {
            tracing::warn!("{text}");
        }
    }
}

/// The links that `table` uses now, as the filters need them; `None` when Windows can't list them.
fn links_now(table: &LinkTable) -> Option<Vec<(LinkRule, Option<Ipv4Addr>)>> {
    let link = |i: Interface| {
        let luid = iface::luid(i.adapter_id.as_deref()?);
        let luid = luid.inspect_err(|e| tracing::debug!(adapter = %i.name, error = %e, "can't read the adapter's LUID"));
        let address = i.usable_v4();
        let (mut networks, mut dns) = (i.networks, i.dns);
        // Another order is no change.
        networks.sort_unstable();
        dns.sort_unstable();
        Some((LinkRule { luid: luid.ok()??, name: i.name, networks, dns }, address))
    };
    Some(used_interfaces(table)?.into_iter().filter_map(link).collect())
}

pub(crate) fn lock(keep: &Mutex<KeepInside>) -> MutexGuard<'_, KeepInside> {
    keep.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs `before`, then a look at the programs if one is due (at most [`LOOK_UP_WAIT`]), then `after`.
/// Off the runtime's threads: another program may hold up a change of the filters.
async fn look_up_between(
    keep: &Arc<Mutex<KeepInside>>,
    before: impl FnOnce(&mut KeepInside) + Send + 'static,
    after: impl FnOnce(&mut KeepInside) + Send + 'static,
) -> Result<(), JoinError> {
    let shared = Arc::clone(keep);
    let started = spawn_blocking(move || {
        let mut keep = lock(&shared);
        before(&mut keep);
        let look = keep.look_up_due(Instant::now())?;
        let (done, finished) = tokio::sync::oneshot::channel();
        if let Err(e) = keep.looker.start(Job { look, keep: Arc::clone(&shared), done }) {
            tracing::debug!(error = %e, "can't start a thread to look up programs");
            keep.looking_up = false;
            return None;
        }
        Some(finished)
    });
    if let Some(finished) = started.await?
        && tokio::time::timeout(LOOK_UP_WAIT, finished).await.is_err()
    {
        tracing::debug!("looking up the programs that may go around LinkFuse takes long");
    }
    let keep = Arc::clone(keep);
    spawn_blocking(move || after(&mut lock(&keep))).await
}

/// One check with the links that `table` uses now. An error is a panic: a bug.
pub async fn check_now(table: &Arc<LinkTable>, keep: &Arc<Mutex<KeepInside>>) -> Result<(), JoinError> {
    let table = Arc::clone(table);
    match spawn_blocking(move || links_now(&table)).await? {
        Some(links) => look_up_between(keep, |_| (), move |k| k.check(links, Instant::now())).await,
        None => Ok(()),
    }
}

/// The settings changed: applies them at once. An error is a panic: a bug.
pub async fn set_choice(keep: &Arc<Mutex<KeepInside>>, choice: Choice) -> Result<(), JoinError> {
    look_up_between(keep, |k| k.choose(choice), |k| k.update(Instant::now())).await
}

/// Checks every [`CHECK_EVERY`], the first time after that long. Ends only when a check panics; the
/// watchdog then sees this task stopped.
pub async fn watch(table: Arc<LinkTable>, keep: Arc<Mutex<KeepInside>>) {
    loop {
        tokio::time::sleep(CHECK_EVERY).await;
        if check_now(&table, &keep).await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::Wfp;
