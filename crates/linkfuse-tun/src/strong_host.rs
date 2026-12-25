//! Keeps each connection on the adapter LinkFuse picked for it.
//!
//! LinkFuse binds a connection to an adapter's address, and Windows then sends it through that
//! adapter. That is not so while "weak host send" or forwarding is on for the adapter: Windows
//! then only follows its routes. In whole-system mode those lead back into LinkFuse, so nothing
//! works; in proxy mode everything uses one link. Mobile Hotspot turns forwarding on.
//!
//! Whole-system mode turns both off on the adapters it uses ([`StrongHost::check`]) and puts the
//! old values back when it stops ([`StrongHost::close`]). Forwarding comes back only while Windows
//! still shares the internet: the user may have turned the hotspot off meanwhile, and a PC that
//! still forwards would let others on its network reach through it. The change is active-only, so a restart
//! of Windows undoes it too. The old values are also noted outside the process ([`HostNotes`]),
//! for the next start after a crash. Proxy mode has no administrator rights: it only says so.

use crate::routes::all_at_once;
use linkfuse_core::hardening::{ToolRun, run_system_tool};
use linkfuse_core::iface::{self, HostSettings, Interface};
use linkfuse_core::LinkTable;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How often the settings are read again (a hotspot can be turned on at any time).
pub const CHECK_EVERY: Duration = Duration::from_secs(1);
/// A netsh run still going after this is stopped, so it can't hold up the stop of LinkFuse.
const NETSH_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to wait before trying again to turn off a setting that stayed on.
const RETRY_AFTER: Duration = Duration::from_secs(60);

/// An adapter LinkFuse uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adapter {
    /// Its name in Windows, for texts.
    pub name: String,
    /// See `Interface::adapter_id`.
    pub id: String,
}

/// What LinkFuse turned off on one adapter, for one IP version, and has to turn on again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub adapter_id: String,
    pub v6: bool,
    pub weak_send: bool,
    pub forwarding: bool,
}

impl Note {
    fn is_for(&self, adapter_id: &str, v6: bool) -> bool {
        self.adapter_id == adapter_id && self.v6 == v6
    }
}

/// Keeps notes where they outlive a crash, but not a restart of Windows.
pub trait HostNotes: Send + Sync {
    fn load(&self) -> io::Result<Vec<Note>>;
    /// Replaces the note for the same adapter and IP version.
    fn save(&self, note: &Note) -> io::Result<()>;
    fn remove(&self, note: &Note) -> io::Result<()>;
}

/// What to tell the user about the adapters' settings, if anything. Clones share the text.
#[derive(Debug, Clone, Default)]
pub struct Notice(Arc<Mutex<Option<String>>>);

impl Notice {
    pub fn get(&self) -> Option<String> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
    /// Returns whether the text changed.
    pub(crate) fn set(&self, text: Option<String>) -> bool {
        let mut old = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let changed = *old != text;
        *old = text;
        changed
    }
}

type ReadFn = Box<dyn Fn(&str) -> io::Result<Vec<HostSettings>> + Send + Sync>;
type RunFn = Box<dyn Fn(&[String]) -> io::Result<()> + Send + Sync>;
/// The ids of all adapters that are up, also those LinkFuse doesn't use.
type AllFn = Box<dyn Fn() -> Vec<String> + Send + Sync>;

fn all_adapters() -> Vec<String> {
    let found = iface::list().unwrap_or_default();
    found.into_iter().filter(|i| i.up).filter_map(|i| i.adapter_id).collect()
}

/// Runs netsh with `args`, without the user's environment variables: other programs can set those.
fn run_netsh(args: &[String]) -> io::Result<()> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let how = ToolRun { timeout: NETSH_TIMEOUT, max_read: 4096, clean_env: true };
    let out = run_system_tool("netsh.exe", &args, how).map_err(|e| io::Error::other(format!("netsh: {e:?}")))?;
    if out.success {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&out.stdout);
    let said: String = said.chars().filter(|c| !c.is_control()).take(300).collect();
    Err(io::Error::other(format!("netsh {} failed: {}", args.join(" "), said.trim())))
}

/// Arguments that turn the given settings of interface `if_index` on or off until the next
/// restart of Windows.
fn set_args(v6: bool, if_index: u32, weak_send: bool, forwarding: bool, on: bool) -> Vec<String> {
    let value = if on { "enabled" } else { "disabled" };
    let mut args: Vec<String> =
        ["interface", if v6 { "ipv6" } else { "ipv4" }, "set", "interface"].map(String::from).into();
    args.push(format!("interface={if_index}"));
    if weak_send {
        args.push(format!("weakhostsend={value}"));
    }
    if forwarding {
        args.push(format!("forwarding={value}"));
    }
    args.push("store=active".into());
    args
}

/// What stayed on.
#[derive(Debug)]
struct Stuck {
    adapter: Adapter,
    settings: HostSettings,
    retry_at: Instant,
}

/// Watches the settings of the adapters LinkFuse uses (see the module notes).
pub struct StrongHost {
    read: ReadFn,
    /// Runs one netsh command; `None`: only warn (proxy mode).
    run: Option<RunFn>,
    all: AllFn,
    notes: Option<Arc<dyn HostNotes>>,
    /// What was turned off, with the adapter's name (none for a note left by a crash).
    held: Vec<(Option<String>, Note)>,
    stuck: Vec<Stuck>,
    notice: Notice,
    /// Whole-system mode is stopping: nothing is turned off any more.
    closed: bool,
}

impl std::fmt::Debug for StrongHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StrongHost").field("held", &self.held).field("stuck", &self.stuck).finish_non_exhaustive()
    }
}

impl StrongHost {
    /// For whole-system mode: turns the settings off, and keeps the old values in `notes` too.
    pub fn changing(notes: Option<Arc<dyn HostNotes>>) -> Self {
        Self::with(Box::new(iface::host_settings), Some(Box::new(run_netsh)), Box::new(all_adapters), notes)
    }

    /// For proxy mode: changes nothing, only tells the user.
    pub fn warning_only() -> Self {
        Self::with(Box::new(iface::host_settings), None, Box::new(all_adapters), None)
    }

    fn with(read: ReadFn, run: Option<RunFn>, all: AllFn, notes: Option<Arc<dyn HostNotes>>) -> Self {
        let (held, stuck) = (Vec::new(), Vec::new());
        StrongHost { read, run, all, notes, held, stuck, notice: Notice::default(), closed: false }
    }

    pub fn notice(&self) -> Notice {
        self.notice.clone()
    }

    /// Puts back what a LinkFuse that crashed had turned off. For the start of whole-system mode.
    pub fn restore_leftover(&mut self) {
        let Some(notes) = &self.notes else { return };
        match notes.load() {
            Ok(found) if found.is_empty() => {}
            Ok(found) => {
                tracing::info!("LinkFuse didn't stop cleanly last time: putting the adapters' settings back");
                self.held.extend(found.into_iter().map(|n| (None, n)));
                self.restore();
            }
            Err(e) => tracing::warn!(error = %e, "can't read which adapter settings LinkFuse turned off last time"),
        }
    }

    /// Reads the settings of `adapters` and turns off what is on (or only notes it for the user,
    /// in proxy mode).
    pub fn check(&mut self, adapters: &[Adapter], now: Instant) {
        if self.closed {
            return;
        }
        let mut on: Vec<(Adapter, HostSettings)> = Vec::new();
        for adapter in adapters {
            match (self.read)(&adapter.id) {
                Ok(found) => {
                    let harmful = found.into_iter().filter(|s| s.weak_send || s.forwarding);
                    on.extend(harmful.map(|s| (adapter.clone(), s)));
                }
                Err(e) => tracing::debug!(adapter = %adapter.name, error = %e, "can't read the adapter's settings"),
            }
        }
        if self.run.is_none() {
            // With one adapter there is nothing to pick.
            let text = still_on_text(on.iter().map(|(a, s)| (a.name.as_str(), s)), true);
            self.tell(text.filter(|_| adapters.len() > 1));
            return;
        }
        self.forget_gone();
        let mut stuck = Vec::new();
        for (adapter, settings) in on {
            let tried = self.stuck.iter().find(|s| s.adapter.id == adapter.id && s.settings == settings);
            let left = match tried {
                Some(s) if now < s.retry_at => Some((settings, s.retry_at)),
                _ => self.turn_off(&adapter, &settings).map(|left| (left, now + RETRY_AFTER)),
            };
            stuck.extend(left.map(|(settings, retry_at)| Stuck { adapter, settings, retry_at }));
        }
        self.stuck = stuck;
        let text = self.changed_text();
        self.tell(text);
    }

    /// Whole-system mode stops: puts everything back, and later checks change nothing.
    pub fn close(&mut self) {
        self.closed = true;
        self.restore();
        self.notice.set(None);
    }

    /// Turns off what is on in `settings`, and returns what stayed on. The old values are noted
    /// first, so a crash right after can't lose them.
    fn turn_off(&mut self, adapter: &Adapter, settings: &HostSettings) -> Option<HostSettings> {
        let run = self.run.as_ref()?;
        let v6 = settings.v6;
        let read_again = || Some((self.read)(&adapter.id).ok()?.into_iter().find(|s| s.v6 == v6));
        // Once more right before the change: an interface index can go to another adapter.
        let HostSettings { if_index, weak_send, forwarding, .. } = read_again().flatten()?;
        if !weak_send && !forwarding {
            return None; // turned off meanwhile
        }
        let at = self.held.iter().position(|(_, n)| n.is_for(&adapter.id, v6)).unwrap_or_else(|| {
            let note = Note { adapter_id: adapter.id.clone(), v6, weak_send: false, forwarding: false };
            self.held.push((None, note));
            self.held.len() - 1
        });
        let (name, note) = &mut self.held[at];
        *name = Some(adapter.name.clone());
        note.weak_send |= weak_send;
        note.forwarding |= forwarding;
        save_note(self.notes.as_deref(), note);
        let result = run(&set_args(v6, if_index, weak_send, forwarding, false));
        // netsh doesn't always report a failure. What can't be read now counts as still on.
        let after = match read_again() {
            None => *settings,
            Some(None) => return None, // the adapter is gone
            Some(Some(after)) => {
                // What stayed on is not LinkFuse's to put back.
                note.weak_send &= !after.weak_send;
                note.forwarding &= !after.forwarding;
                after
            }
        };
        if !after.weak_send && !after.forwarding {
            return None;
        }
        let error = result.err().map_or_else(|| "it is still on".to_string(), |e| e.to_string());
        tracing::warn!(adapter = %adapter.name, error, "can't turn off a setting of the adapter");
        if note.weak_send || note.forwarding {
            save_note(self.notes.as_deref(), note);
        } else {
            remove_note(self.notes.as_deref(), note);
            self.held.remove(at);
        }
        Some(after)
    }

    /// Forgets the notes of adapters that are gone: Windows starts them with their own settings.
    fn forget_gone(&mut self) {
        let (read, notes) = (&self.read, &self.notes);
        self.held.retain(|(_, note)| {
            let gone = read(&note.adapter_id).is_ok_and(|found| found.iter().all(|s| s.v6 != note.v6));
            if gone {
                remove_note(notes.as_deref(), note);
            }
            !gone
        });
    }

    /// Whether Windows shares the internet now: then it forwards on another adapter too, such as
    /// the hotspot's own one, which LinkFuse doesn't touch.
    fn is_sharing(&self) -> bool {
        let untouched = |id: &String| self.held.iter().all(|(_, n)| n.adapter_id != *id);
        let forwards = |id: String| (self.read)(&id).is_ok_and(|found| found.iter().any(|s| s.forwarding));
        (self.all)().into_iter().filter(untouched).any(forwards)
    }

    /// Turns on again what LinkFuse turned off, all at once (forwarding: see the module notes).
    /// What fails stays noted, for the next start.
    fn restore(&mut self) {
        let Some(run) = &self.run else { return };
        let shared = self.held.iter().any(|(_, n)| n.forwarding);
        let sharing = shared && self.is_sharing();
        if shared && !sharing {
            tracing::info!("Windows no longer shares the internet, so forwarding stays off");
        }
        let results = all_at_once(&self.held, |(_, note)| {
            // Read now: the interface index may be another one than before.
            let Some(s) = (self.read)(&note.adapter_id)?.into_iter().find(|s| s.v6 == note.v6) else {
                return Ok(()); // the adapter is gone
            };
            let forwarding = note.forwarding && sharing;
            if !note.weak_send && !forwarding {
                return Ok(());
            }
            run(&set_args(note.v6, s.if_index, note.weak_send, forwarding, true))
        });
        let held = std::mem::take(&mut self.held);
        for (kept, result) in held.into_iter().zip(results) {
            match result {
                Ok(()) => remove_note(self.notes.as_deref(), &kept.1),
                Err(e) => {
                    tracing::warn!(error = %e, "can't put an adapter's setting back; a restart of Windows does");
                    self.held.push(kept);
                }
            }
        }
    }

    /// Shows `text` to the user, and logs it when it is new.
    fn tell(&self, text: Option<String>) {
        if self.notice.set(text.clone())
            && let Some(text) = text
        {
            tracing::warn!("{text}");
        }
    }

    /// The text for whole-system mode: what is off, and what could not be turned off.
    fn changed_text(&self) -> Option<String> {
        let off = |pick: fn(&Note) -> bool| {
            names(self.held.iter().filter(|(_, n)| pick(n)).filter_map(|(name, _)| name.as_deref()))
        };
        let mut parts = Vec::new();
        if let Some(names) = off(|n| n.forwarding) {
            parts.push(format!(
                "Sharing the internet of {names} (for example with Mobile Hotspot) is off while whole-system mode runs. \
                 With it on, connections would leave over the wrong adapter."
            ));
        }
        if let Some(names) = off(|n| n.weak_send) {
            parts.push(format!(
                "The Windows setting \"weak host send\" of {names} is off while whole-system mode runs. With it on, \
                 connections would leave over the wrong adapter."
            ));
        }
        parts.extend(still_on_text(self.stuck.iter().map(|s| (s.adapter.name.as_str(), &s.settings)), false));
        (!parts.is_empty()).then(|| parts.join(" "))
    }
}

fn save_note(notes: Option<&dyn HostNotes>, note: &Note) {
    if let Some(notes) = notes
        && let Err(e) = notes.save(note)
    {
        // Still turned off: this process puts it back, and else a restart of Windows does.
        tracing::warn!(error = %e, "can't note the adapter's settings for after a crash");
    }
}

fn remove_note(notes: Option<&dyn HostNotes>, note: &Note) {
    if let Some(notes) = notes
        && let Err(e) = notes.remove(note)
    {
        tracing::warn!(error = %e, "can't remove the note about an adapter's settings");
    }
}

/// `"A"`, `"A and B"`, `"A, B and C"`, each name once; `None` without names.
fn names<'a>(all: impl Iterator<Item = &'a str>) -> Option<String> {
    let mut unique: Vec<&str> = Vec::new();
    for name in all {
        if !unique.contains(&name) {
            unique.push(name);
        }
    }
    let (last, rest) = unique.split_last()?;
    Some(if rest.is_empty() { (*last).to_string() } else { format!("{} and {last}", rest.join(", ")) })
}

/// The text about settings that are on now.
fn still_on_text<'a>(on: impl Iterator<Item = (&'a str, &'a HostSettings)> + Clone, proxy_mode: bool) -> Option<String> {
    let shared = names(on.clone().filter(|(_, s)| s.forwarding).map(|(n, _)| n));
    let weak = names(on.filter(|(_, s)| s.weak_send).map(|(n, _)| n));
    let what = match (shared, weak) {
        (Some(s), Some(w)) => format!("Windows shares the internet of {s}, and \"weak host send\" is on for {w}"),
        (Some(s), None) => format!("Windows shares the internet of {s} (for example with Mobile Hotspot)"),
        (None, Some(w)) => format!("The Windows setting \"weak host send\" is on for {w}"),
        (None, None) => return None,
    };
    let advice = if proxy_mode {
        "Turn it off, or use whole-system mode, which does that while it runs."
    } else {
        "LinkFuse could not turn it off; the log says why."
    };
    Some(format!("{what}, so connections may leave over the wrong adapter. {advice}"))
}

/// The adapters of the links `table` has now; `None` when Windows can't list them.
pub(crate) fn used_interfaces(table: &LinkTable) -> Option<Vec<Interface>> {
    let links = table.links();
    let found = iface::list().ok()?;
    Some(found.into_iter().filter(|i| i.is_usable() && links.iter().any(|l| l.name == i.name)).collect())
}

fn used_adapters(table: &LinkTable) -> Option<Vec<Adapter>> {
    let used = used_interfaces(table)?.into_iter();
    Some(used.filter_map(|i| Some(Adapter { name: i.name, id: i.adapter_id? })).collect())
}

fn lock(host: &Mutex<StrongHost>) -> MutexGuard<'_, StrongHost> {
    host.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One check of the adapters that `table` uses now. Blocks: it may run netsh.
pub fn check_now(table: &LinkTable, host: &Mutex<StrongHost>) {
    if let Some(adapters) = used_adapters(table) {
        lock(host).check(&adapters, Instant::now());
    }
}

/// Checks every [`CHECK_EVERY`], the first time after that long.
pub async fn watch(table: Arc<LinkTable>, host: Arc<Mutex<StrongHost>>) {
    loop {
        tokio::time::sleep(CHECK_EVERY).await;
        let (table, host) = (Arc::clone(&table), Arc::clone(&host));
        // Off the runtime's threads: each netsh run takes about a tenth of a second.
        if tokio::task::spawn_blocking(move || check_now(&table, &host)).await.is_err() {
            return; // it panicked: a bug; the watchdog sees this task stopped
        }
    }
}

/// Closes the [`StrongHost`] when dropped. The watch task may hold it a while longer.
#[derive(Debug)]
pub(crate) struct CloseOnDrop(pub(crate) Arc<Mutex<StrongHost>>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        lock(&self.0).close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const A: &str = "AAAAAAAA-0000-4000-8000-000000000001";
    const B: &str = "BBBBBBBB-0000-4000-8000-000000000002";
    /// The hotspot's own adapter: LinkFuse never uses it.
    const HOTSPOT: &str = "CCCCCCCC-0000-4000-8000-000000000003";

    /// A made-up Windows: adapters with settings, the notes, and everything that was done, in order.
    #[derive(Default)]
    struct Pc {
        settings: BTreeMap<String, Vec<HostSettings>>,
        notes: Vec<Note>,
        log: Vec<String>,
        /// netsh fails.
        refuses: bool,
        /// netsh says it worked, but nothing changes.
        ignores: bool,
        /// Notes can't be saved.
        no_notes: bool,
    }
    type Shared = Arc<Mutex<Pc>>;
    struct Notes(Shared);

    fn pc(shared: &Shared) -> MutexGuard<'_, Pc> {
        shared.lock().expect("lock")
    }

    impl HostNotes for Notes {
        fn load(&self) -> io::Result<Vec<Note>> {
            Ok(pc(&self.0).notes.clone())
        }
        fn save(&self, note: &Note) -> io::Result<()> {
            let mut p = pc(&self.0);
            if p.no_notes {
                return Err(io::Error::other("no"));
            }
            p.notes.retain(|n| !n.is_for(&note.adapter_id, note.v6));
            p.notes.push(note.clone());
            p.log.push("note".into());
            Ok(())
        }
        fn remove(&self, note: &Note) -> io::Result<()> {
            let mut p = pc(&self.0);
            p.notes.retain(|n| !n.is_for(&note.adapter_id, note.v6));
            p.log.push("forget".into());
            Ok(())
        }
    }

    fn v4(if_index: u32, weak_send: bool, forwarding: bool) -> HostSettings {
        HostSettings { v6: false, if_index, weak_send, forwarding }
    }

    fn made_up(adapters: &[(&str, &[HostSettings])]) -> Shared {
        let settings = adapters.iter().map(|(id, s)| (id.to_string(), s.to_vec())).collect();
        Arc::new(Mutex::new(Pc { settings, ..Pc::default() }))
    }

    /// Does what netsh would do to the made-up settings.
    fn netsh(p: &mut Pc, args: &[String]) -> io::Result<()> {
        p.log.push(args.join(" "));
        if p.refuses {
            return Err(io::Error::other("refused"));
        }
        if p.ignores {
            return Ok(());
        }
        let has = |a: &str| args.iter().any(|x| x == a);
        for s in p.settings.values_mut().flatten() {
            if has(&format!("interface={}", s.if_index)) && has(if s.v6 { "ipv6" } else { "ipv4" }) {
                s.weak_send = (s.weak_send || has("weakhostsend=enabled")) && !has("weakhostsend=disabled");
                s.forwarding = (s.forwarding || has("forwarding=enabled")) && !has("forwarding=disabled");
            }
        }
        Ok(())
    }

    fn host(shared: &Shared, changes: bool) -> StrongHost {
        let (r, w) = (Arc::clone(shared), Arc::clone(shared));
        let read: ReadFn = Box::new(move |id| Ok(pc(&r).settings.get(id).cloned().unwrap_or_default()));
        let run: RunFn = Box::new(move |args| netsh(&mut pc(&w), args));
        let a = Arc::clone(shared);
        let all: AllFn = Box::new(move || pc(&a).settings.keys().cloned().collect());
        let notes: Arc<dyn HostNotes> = Arc::new(Notes(Arc::clone(shared)));
        StrongHost::with(read, changes.then_some(run), all, changes.then_some(notes))
    }

    fn adapter(name: &str, id: &str) -> Adapter {
        Adapter { name: name.into(), id: id.into() }
    }
    fn ethernet() -> Vec<Adapter> {
        vec![adapter("Ethernet", A)]
    }

    #[test]
    fn only_harmful_settings_of_used_adapters_are_turned_off() {
        let fine = HostSettings { v6: true, ..v4(5, false, false) };
        let shared = made_up(&[(A, &[v4(5, false, true), fine]), (B, &[v4(9, true, true)])]);
        let mut h = host(&shared, true);
        h.check(&ethernet(), Instant::now());
        // The note comes first, so a crash in between loses nothing.
        let off = "interface ipv4 set interface interface=5 forwarding=disabled store=active";
        assert_eq!(pc(&shared).log, ["note", off]);
        assert_eq!(pc(&shared).settings[B], [v4(9, true, true)], "an adapter LinkFuse doesn't use");
        let text = h.notice().get().expect("a notice");
        assert!(text.contains("Ethernet") && text.contains("Mobile Hotspot"), "{text}");
        // Nothing more to do.
        h.check(&ethernet(), Instant::now());
        assert_eq!(pc(&shared).log.len(), 2);
        assert_eq!(h.notice().get(), Some(text), "still off, so still said");
    }

    #[test]
    fn stopping_puts_back_exactly_the_old_values() {
        let six = HostSettings { v6: true, ..v4(6, false, true) };
        let before = [v4(5, true, false), six];
        let shared = made_up(&[(A, &before), (HOTSPOT, &[v4(20, false, true)])]);
        let mut h = host(&shared, true);
        h.check(&ethernet(), Instant::now());
        assert!(pc(&shared).settings[A].iter().all(|s| !s.weak_send && !s.forwarding));
        h.close();
        assert_eq!(pc(&shared).settings[A], before);
        assert_eq!(pc(&shared).notes, []);
        assert_eq!(h.notice().get(), None);
        // A check that was under way when whole-system mode stopped changes nothing.
        let done = pc(&shared).log.len();
        h.check(&ethernet(), Instant::now());
        h.close();
        assert_eq!(pc(&shared).log.len(), done);
    }

    #[test]
    fn a_setting_turned_on_later_is_found_and_both_are_put_back() {
        let shared = made_up(&[(A, &[v4(5, true, false)])]);
        let mut h = host(&shared, true);
        h.check(&ethernet(), Instant::now());
        pc(&shared).settings.insert(A.into(), vec![v4(5, false, true)]); // Mobile Hotspot
        pc(&shared).settings.insert(HOTSPOT.into(), vec![v4(20, false, true)]);
        h.check(&ethernet(), Instant::now());
        assert_eq!(pc(&shared).settings[A], [v4(5, false, false)]);
        assert_eq!(pc(&shared).notes.len(), 1);
        h.close();
        assert_eq!(pc(&shared).settings[A], [v4(5, true, true)]);
    }

    #[test]
    fn after_a_crash_the_next_start_puts_the_old_values_back() {
        let shared = made_up(&[(A, &[v4(5, false, true)]), (HOTSPOT, &[v4(20, false, true)])]);
        let mut crashed = host(&shared, true);
        crashed.check(&ethernet(), Instant::now());
        drop(crashed); // without `close`
        assert_eq!(pc(&shared).settings[A], [v4(5, false, false)]);
        // The interface index is another one now.
        pc(&shared).settings.insert(A.into(), vec![v4(12, false, false)]);
        host(&shared, true).restore_leftover();
        assert_eq!(pc(&shared).settings[A], [v4(12, false, true)]);
        assert_eq!(pc(&shared).notes, []);
    }

    #[test]
    fn the_note_of_a_gone_adapter_is_dropped() {
        let shared = made_up(&[(A, &[v4(5, false, true)]), (B, &[v4(9, false, false)])]);
        let mut h = host(&shared, true);
        h.check(&ethernet(), Instant::now());
        pc(&shared).settings.remove(A); // unplugged
        pc(&shared).settings.insert(B.into(), vec![v4(5, false, false)]); // its index went to another
        let runs = |s: &Shared| pc(s).log.iter().filter(|l| l.starts_with("interface")).count();
        assert_eq!(runs(&shared), 1);
        h.close();
        assert_eq!(runs(&shared), 1, "no netsh run");
        assert_eq!(pc(&shared).settings[B], [v4(5, false, false)]);
        assert_eq!(pc(&shared).notes, []);
    }

    #[test]
    fn an_adapter_plugged_in_again_keeps_its_new_settings() {
        let shared = made_up(&[(A, &[v4(5, false, true)])]);
        let mut h = host(&shared, true);
        h.check(&ethernet(), Instant::now());
        pc(&shared).settings.remove(A);
        h.check(&[], Instant::now());
        assert_eq!(h.notice().get(), None);
        pc(&shared).settings.insert(A.into(), vec![v4(7, false, false)]);
        h.check(&ethernet(), Instant::now());
        h.close();
        assert_eq!(pc(&shared).settings[A], [v4(7, false, false)]);
    }

    #[test]
    fn a_setting_that_stays_on_is_said_and_tried_again_later() {
        for ignores in [false, true] {
            let shared = made_up(&[(A, &[v4(5, true, false)])]);
            {
                let mut p = pc(&shared);
                (p.refuses, p.ignores) = (!ignores, ignores);
            }
            let mut h = host(&shared, true);
            let start = Instant::now();
            h.check(&ethernet(), start);
            let text = h.notice().get().expect("a notice");
            assert!(text.contains("could not turn it off") && !text.contains("is off while"), "{text}");
            let runs = pc(&shared).log.len();
            h.check(&ethernet(), start + CHECK_EVERY);
            assert_eq!(pc(&shared).log.len(), runs, "not at every check");
            assert_eq!(h.notice().get(), Some(text));
            {
                let mut p = pc(&shared);
                (p.refuses, p.ignores) = (false, false);
            }
            h.check(&ethernet(), start + RETRY_AFTER);
            assert_eq!(pc(&shared).settings[A], [v4(5, false, false)]);
            assert!(!h.notice().get().expect("a notice").contains("could not"));
        }
    }

    #[test]
    fn without_notes_it_still_works_until_the_stop() {
        let shared = made_up(&[(A, &[v4(5, true, false)])]);
        pc(&shared).no_notes = true;
        let mut h = host(&shared, true);
        h.check(&ethernet(), Instant::now());
        assert_eq!(pc(&shared).settings[A], [v4(5, false, false)]);
        h.close();
        assert_eq!(pc(&shared).settings[A], [v4(5, true, false)]);
    }

    /// Otherwise the PC would forward, with nothing on screen to turn off.
    #[test]
    fn forwarding_stays_off_once_sharing_has_ended() {
        for crash in [false, true] {
            let shared = made_up(&[(A, &[v4(5, true, true)]), (HOTSPOT, &[v4(20, false, true)])]);
            let mut h = host(&shared, true);
            h.check(&ethernet(), Instant::now());
            pc(&shared).settings.remove(HOTSPOT); // the user turned the hotspot off
            if crash {
                drop(h);
                host(&shared, true).restore_leftover();
            } else {
                h.close();
            }
            assert_eq!(pc(&shared).settings[A], [v4(5, true, false)]);
            assert_eq!(pc(&shared).notes, []);
        }
    }

    #[test]
    fn what_the_user_turned_off_stays_off() {
        let shared = made_up(&[(A, &[v4(5, true, false)])]);
        pc(&shared).refuses = true;
        let mut h = host(&shared, true);
        h.check(&ethernet(), Instant::now());
        assert_eq!(pc(&shared).notes, [], "LinkFuse changed nothing");
        pc(&shared).refuses = false;
        pc(&shared).settings.insert(A.into(), vec![v4(5, false, false)]); // the user, by hand
        h.check(&ethernet(), Instant::now());
        assert_eq!(h.notice().get(), None);
        h.close();
        assert_eq!(pc(&shared).settings[A], [v4(5, false, false)]);
    }

    #[test]
    fn a_failed_restore_stays_noted_for_the_next_start() {
        let shared = made_up(&[(A, &[v4(5, true, false)])]);
        let mut h = host(&shared, true);
        h.check(&ethernet(), Instant::now());
        pc(&shared).refuses = true;
        h.close();
        assert_eq!(pc(&shared).notes.len(), 1);
        pc(&shared).refuses = false;
        host(&shared, true).restore_leftover();
        assert_eq!(pc(&shared).settings[A], [v4(5, true, false)]);
        assert_eq!(pc(&shared).notes, []);
    }

    #[test]
    fn dropping_the_guard_puts_the_settings_back() {
        let shared = made_up(&[(A, &[v4(5, true, false)])]);
        let h = Arc::new(Mutex::new(host(&shared, true)));
        lock(&h).check(&ethernet(), Instant::now());
        drop(CloseOnDrop(Arc::clone(&h)));
        assert_eq!(pc(&shared).settings[A], [v4(5, true, false)]);
    }

    #[test]
    fn proxy_mode_only_warns() {
        let shared = made_up(&[(A, &[v4(5, false, true)]), (B, &[v4(9, true, false)])]);
        let mut h = host(&shared, false);
        h.check(&[adapter("Ethernet", A), adapter("Wi-Fi", B)], Instant::now());
        let text = h.notice().get().expect("a notice");
        assert!(text.contains("internet of Ethernet") && text.contains("on for Wi-Fi"), "{text}");
        assert!(text.contains("whole-system mode"), "{text}");
        h.check(&ethernet(), Instant::now());
        assert_eq!(h.notice().get(), None, "one adapter: nothing to pick");
        pc(&shared).settings.clear();
        h.check(&[adapter("Ethernet", A), adapter("Wi-Fi", B)], Instant::now());
        assert_eq!(h.notice().get(), None, "turned off: nothing to say");
        h.close();
        assert_eq!(pc(&shared).log, Vec::<String>::new());
    }

    #[test]
    fn names_are_listed_once() {
        assert_eq!(names([].into_iter()), None);
        assert_eq!(names(["A", "A"].into_iter()).as_deref(), Some("A"));
        assert_eq!(names(["A", "B", "A", "C"].into_iter()).as_deref(), Some("A, B and C"));
    }
}
