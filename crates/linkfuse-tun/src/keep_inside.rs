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
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How often to look whether Windows still has the filters (its filter service can restart), and
/// whether the listed programs are there.
const ALIVE_EVERY: Duration = Duration::from_secs(10);
/// How long to wait before trying again when the filters didn't work.
const RETRY_AFTER: Duration = Duration::from_secs(60);
/// A link's own network counts as local only from this prefix length on. A wider one is a mistake
/// (or a trick) that would let the internet through.
const MIN_PREFIX_V4: u8 = 16;
const MIN_PREFIX_V6: u8 = 48;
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
                               can still go around LinkFuse. The log says more.";

/// A link that programs may not use directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRule {
    /// The adapter's name in Windows, for texts.
    pub name: String,
    /// See `linkfuse_core::iface::luid`.
    pub luid: u64,
    /// The networks the adapter itself is on.
    pub networks: Vec<(IpAddr, u8)>,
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

/// LinkFuse's own programs: `exe` (the running one), and the window and the command line next to
/// it. Only those that exist.
pub fn own_programs(exe: &Path) -> Vec<PathBuf> {
    let beside = ["linkfuse-gui.exe", "linkfuse.exe"].map(|name| exe.with_file_name(name));
    let mut out: Vec<PathBuf> = Vec::new();
    for path in std::iter::once(exe.to_path_buf()).chain(beside) {
        let same = |p: &PathBuf| p.to_string_lossy().to_lowercase() == path.to_string_lossy().to_lowercase();
        if path.is_file() && !out.iter().any(same) {
            out.push(path);
        }
    }
    out
}

/// Hands filters to Windows. Tests use a made-up one: they never touch the real filters.
pub trait Backend: Send {
    /// Replaces all filters in one step. On an error the old ones stay.
    fn apply(&mut self, filters: &[Filter]) -> io::Result<()>;
    /// Removes all filters.
    fn clear(&mut self);
    /// Whether Windows still has the filters.
    fn alive(&mut self) -> bool;
    /// Whether Windows refuses a connection of LinkFuse itself from this address.
    fn blocks_us(&mut self, from: Ipv4Addr) -> bool;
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

/// The listed programs, as last looked up.
#[derive(Debug, Default)]
struct Listed {
    at: Option<Instant>,
    found: Vec<PathBuf>,
    missing: Vec<PathBuf>,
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
    listed: Listed,
    /// What Windows has now; empty: nothing.
    applied: Vec<Filter>,
    checked_alive: Option<Instant>,
    /// What went wrong at the last try, and when to try again.
    failed: Option<(&'static str, Instant)>,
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
            listed: Listed::default(),
            applied: Vec::new(),
            checked_alive: None,
            failed: None,
            notice: Notice::default(),
            closed: false,
        }
    }

    /// What to tell the user, if anything.
    pub fn notice(&self) -> Notice {
        self.notice.clone()
    }

    /// The settings changed: applies them at once.
    pub fn set_choice(&mut self, choice: Choice, now: Instant) {
        self.choice = choice;
        self.listed.at = None;
        self.failed = None;
        self.update(now);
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
        self.closed = true;
        self.clear();
        self.notice.set(None);
    }

    fn update(&mut self, now: Instant) {
        if self.closed {
            return;
        }
        if !self.choice.on || self.links.is_empty() {
            if !self.applied.is_empty() {
                tracing::info!("apps may go around LinkFuse again");
            }
            self.clear();
            self.failed = None;
            self.tell();
            return;
        }
        self.look_up_listed(now);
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
            own: self.own.clone(),
            outside: self.listed.found.clone(),
            dns_service: system_dir().join("svchost.exe"),
        });
        if wanted != self.applied && self.failed.is_none_or(|(_, again)| now >= again) {
            self.failed = self.apply(wanted, now).err().map(|why| (why, now + RETRY_AFTER));
        }
        self.tell();
    }

    /// Hands `wanted` to Windows. The error is the text for the user.
    fn apply(&mut self, wanted: Vec<Filter>, now: Instant) -> Result<(), &'static str> {
        if let Err(e) = self.backend.apply(&wanted) {
            tracing::warn!(error = %e, "Windows refused the filters that keep apps on LinkFuse");
            if !self.backend.alive() {
                // The old ones are gone too: start afresh next time.
                self.backend.clear();
                self.applied.clear();
            }
            return Err(REFUSED_TEXT);
        }
        if let Some(from) = self.addresses.iter().find(|ip| self.backend.blocks_us(**ip)) {
            // Better without filters than without internet.
            tracing::warn!(%from, own = ?self.own, "the filters also refuse LinkFuse's own connections; removing them");
            self.backend.clear();
            self.applied.clear();
            return Err(BLOCKED_US_TEXT);
        }
        let links: Vec<&str> = self.links.iter().map(|l| l.name.as_str()).collect();
        tracing::info!(links = links.join(", "), "apps can't go around LinkFuse over these connections");
        self.applied = wanted;
        self.checked_alive = Some(now);
        Ok(())
    }

    fn clear(&mut self) {
        if !self.applied.is_empty() {
            self.backend.clear();
            self.applied.clear();
        }
    }

    /// Looks which of the listed programs are there: Windows takes no filter for one that isn't.
    fn look_up_listed(&mut self, now: Instant) {
        if self.listed.at.is_some_and(|at| now < at + ALIVE_EVERY) {
            return;
        }
        let (found, missing) = self.choice.outside.iter().cloned().partition(|p| p.is_file());
        self.listed = Listed { at: Some(now), found, missing };
    }

    /// Shows the user what is wrong now, and logs it when it is new.
    fn tell(&self) {
        let mut parts: Vec<String> = self.failed.iter().map(|(why, _)| (*why).to_string()).collect();
        if self.choice.on && !self.listed.missing.is_empty() {
            let missing: Vec<String> = self.listed.missing.iter().map(|p| p.display().to_string()).collect();
            parts.push(format!("Not found, so not let around LinkFuse: {}.", missing.join(", ")));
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
        Some((LinkRule { luid: luid.ok()??, name: i.name, networks: i.networks }, address))
    };
    Some(used_interfaces(table)?.into_iter().filter_map(link).collect())
}

pub(crate) fn lock(keep: &Mutex<KeepInside>) -> MutexGuard<'_, KeepInside> {
    keep.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One check with the links that `table` uses now. Blocks: it may change Windows' filters.
pub fn check_now(table: &LinkTable, keep: &Mutex<KeepInside>) {
    if let Some(links) = links_now(table) {
        lock(keep).check(links, Instant::now());
    }
}

/// The settings changed (see [`KeepInside::set_choice`]). Blocks like [`check_now`].
pub fn set_choice(keep: &Mutex<KeepInside>, choice: Choice) {
    lock(keep).set_choice(choice, Instant::now());
}

/// Checks every [`CHECK_EVERY`], the first time after that long.
pub async fn watch(table: Arc<LinkTable>, keep: Arc<Mutex<KeepInside>>) {
    loop {
        tokio::time::sleep(CHECK_EVERY).await;
        let (table, keep) = (Arc::clone(&table), Arc::clone(&keep));
        // Off the runtime's threads: another program may hold up a change of the filters.
        if tokio::task::spawn_blocking(move || check_now(&table, &keep)).await.is_err() {
            return; // it panicked: a bug; the watchdog sees this task stopped
        }
    }
}

#[cfg(test)]
mod tests;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::Wfp;
