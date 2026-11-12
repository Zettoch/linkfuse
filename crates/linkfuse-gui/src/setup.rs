//! The first-run setup: the choices the user makes before LinkFuse starts for the first time.
//!
//! The window shows it instead of the tabs while there is no settings file. It has three steps:
//! which connections to use, daily caps, and starting at login. This module holds the choices,
//! finds the connections, and turns the choices into [`Settings`]; the screen is in
//! `app/setup_page.rs`. Nothing is written until Finish.

use crate::autostart;
use linkfuse_core::config::{DataSaver, MAX_DATA_CAP_MIB};
use linkfuse_core::iface::LinkKind;
use linkfuse_core::link::{LinkSnapshot, LinkTable};
use linkfuse_core::metered::CapReason;
use linkfuse_core::{Config, publicip};
use linkfuse_engine::settings::{self, Settings};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

/// How long the setup waits for the public IP lookups, in all.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(15);

/// A step of the setup, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Connections,
    Caps,
    Startup,
}

impl Step {
    /// How many steps there are.
    pub const COUNT: usize = 3;

    /// The step's number, from 1.
    pub fn number(self) -> usize {
        match self {
            Step::Connections => 1,
            Step::Caps => 2,
            Step::Startup => 3,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Step::Connections => "Choose your connections",
            Step::Caps => "Daily data caps",
            Step::Startup => "Start when you log in",
        }
    }

    fn next(self) -> Option<Step> {
        match self {
            Step::Connections => Some(Step::Caps),
            Step::Caps => Some(Step::Startup),
            Step::Startup => None,
        }
    }

    fn back(self) -> Option<Step> {
        match self {
            Step::Connections => None,
            Step::Caps => Some(Step::Connections),
            Step::Startup => Some(Step::Caps),
        }
    }
}

/// How far the look at this computer's connections has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// Looking for the connections.
    Listing,
    /// The connections are listed; their public IPs are being looked up.
    PublicIps,
    /// Finished: a public IP still missing is unknown.
    Done,
}

/// A connection the setup lists. Everything except `off` is what was found on this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupLink {
    /// The adapter's name, e.g. "Wi-Fi" or "Ethernet 3".
    pub name: String,
    pub kind: LinkKind,
    /// The public IP address seen through this connection, once known.
    pub public_ip: Option<IpAddr>,
    /// Other connections with the same public IP (the same internet line).
    pub shared_with: Vec<String>,
    /// Why this connection might need a daily cap. Only shown as text: it never sets a cap.
    pub suggestion: Option<CapReason>,
    /// The user switched it off (it goes to `links.exclude`).
    pub off: bool,
}

impl SetupLink {
    pub fn new(name: impl Into<String>, kind: LinkKind) -> Self {
        Self { name: name.into(), kind, public_ip: None, shared_with: Vec::new(), suggestion: None, off: false }
    }
}

/// The connections in a snapshot that are there now, with the other connections on the same
/// internet line and the cap suggestions (matched by name, ignoring case).
pub fn links_from(snaps: &[LinkSnapshot], suggest: &[(String, CapReason)]) -> Vec<SetupLink> {
    let shared = publicip::shared_lines(snaps);
    snaps
        .iter()
        .filter(|s| s.present)
        .map(|s| SetupLink {
            public_ip: s.public_ip,
            shared_with: shared
                .iter()
                .filter(|(_, names)| names.contains(&s.name))
                .flat_map(|(_, names)| names.iter().filter(|n| **n != s.name).cloned())
                .collect(),
            suggestion: suggest.iter().find(|(n, _)| n.eq_ignore_ascii_case(&s.name)).map(|(_, r)| *r),
            ..SetupLink::new(s.name.clone(), s.kind)
        })
        .collect()
}

/// What the setup shows for a connection's public IP.
pub fn ip_text(ip: Option<IpAddr>, check: Check) -> String {
    match (ip, check) {
        (Some(ip), _) => ip.to_string(),
        (None, Check::Done) => "Unknown".into(),
        (None, _) => "Checking…".into(),
    }
}

/// The connections listed in `links` that share `link`'s internet line and are switched on, while
/// `link` is on too. Empty when there is nothing left to switch off.
pub fn shared_in_use(link: &SetupLink, links: &[SetupLink]) -> Vec<String> {
    if link.off {
        return Vec::new();
    }
    link.shared_with
        .iter()
        .filter(|n| links.iter().any(|l| !l.off && l.name.eq_ignore_ascii_case(n)))
        .cloned()
        .collect()
}

/// The note under a connection that shares its internet line with others.
pub fn shared_note(others: &[String]) -> Option<String> {
    (!others.is_empty()).then(|| format!("Same line as {}: you can switch one off.", others.join(" and ")))
}

/// News from the look at this computer's connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckUpdate {
    /// The connections found, before their public IPs are known.
    Listed(Vec<SetupLink>),
    /// The same with the public IPs found (the look is over).
    Done(Vec<SetupLink>),
}

/// Find the usable connections and look up their public IPs once. Runs on its own thread (it
/// blocks for up to [`LOOKUP_TIMEOUT`]). `send` gets the list first, then the list with the IPs.
/// `suggestions` says which connections might need a cap.
pub fn check_connections(send: impl Fn(CheckUpdate), suggestions: impl FnOnce() -> Vec<(String, CapReason)>) {
    let table = LinkTable::new(Config::default());
    if let Err(e) = table.refresh() {
        tracing::warn!("setup: could not list the network adapters: {e}");
        send(CheckUpdate::Done(Vec::new()));
        return;
    }
    let suggest = suggestions();
    send(CheckUpdate::Listed(links_from(&table.snapshot(), &suggest)));
    match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => {
            rt.block_on(publicip::check_all(&table, LOOKUP_TIMEOUT));
            send(CheckUpdate::Done(links_from(&table.snapshot(), &suggest)));
            // Dropping the runtime would wait for name lookups still stuck in Windows (slow or
            // broken DNS), long after the timeout. Leave them to finish on their own.
            rt.shutdown_background();
        }
        Err(e) => {
            tracing::warn!("setup: could not look up the public IPs: {e}");
            send(CheckUpdate::Done(links_from(&table.snapshot(), &suggest)));
        }
    }
}

/// What the window does after Finish saved the settings, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinishStep {
    /// Switch "Start when I log in" on or off.
    Autostart(bool),
    /// Start LinkFuse.
    Start,
}

/// The change to "Start when I log in" that the setup's choice asks for, if any. Nothing when the
/// option can't be used here, when its state isn't known yet, or when it is already as chosen.
pub fn autostart_change(choice: Option<bool>, status: Option<&autostart::Status>) -> Option<bool> {
    let status = status?;
    let now_on = match status {
        autostart::Status::On => true,
        autostart::Status::Off | autostart::Status::OtherTarget => false,
        autostart::Status::Unavailable(_) => return None,
    };
    let want = choice?;
    // A task that starts another copy is pointed at this one by switching it on.
    (want != now_on || (want && *status == autostart::Status::OtherTarget)).then_some(want)
}

/// The setup's state: the step shown and the choices made so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setup {
    pub step: Step,
    /// How far the look at the connections has got.
    pub check: Check,
    /// The usable connections, sorted by name. Kept private so the last one in use stays on.
    links: Vec<SetupLink>,
    /// The names of connections switched off, in lowercase. Kept when a connection goes away, so
    /// the choice is back if it returns.
    off: BTreeSet<String>,
    /// Daily caps in MiB, by connection name. Like `off`, kept for connections that went away or
    /// were switched off; only listed connections that are on are written.
    caps: BTreeMap<String, u64>,
    /// When links with a cap are used (`links.data_saver`).
    pub data_saver: DataSaver,
    /// Start when I log in: `None` until the user chooses.
    pub autostart: Option<bool>,
    /// Why the last Finish failed.
    pub error: Option<String>,
}

/// The settings LinkFuse uses without a settings file.
pub fn default_settings() -> Settings {
    Settings::from_config(&Config::default())
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            step: Step::Connections,
            check: Check::Listing,
            links: Vec::new(),
            off: BTreeSet::new(),
            caps: BTreeMap::new(),
            data_saver: default_settings().data_saver,
            autostart: None,
            error: None,
        }
    }
}

impl Setup {
    /// Go to the next step. Nothing happens on the last one (Finish is separate).
    pub fn next(&mut self) {
        if let Some(s) = self.step.next() {
            self.step = s;
        }
    }

    /// Go to the step before. Nothing happens on the first one. Choices are kept.
    pub fn back(&mut self) {
        if let Some(s) = self.step.back() {
            self.step = s;
        }
    }

    pub fn is_last(&self) -> bool {
        self.step.next().is_none()
    }

    /// Whether Next can be pressed: the first step needs a connection to use; the last step has
    /// Finish instead.
    pub fn can_next(&self) -> bool {
        match self.step {
            Step::Connections => !self.links.is_empty(),
            Step::Caps => true,
            Step::Startup => false,
        }
    }

    pub fn links(&self) -> &[SetupLink] {
        &self.links
    }

    fn in_use(&self) -> usize {
        self.links.iter().filter(|l| !l.off).count()
    }

    /// Take news from the look at the connections.
    pub fn apply_check(&mut self, update: CheckUpdate) {
        let (links, check) = match update {
            CheckUpdate::Listed(links) => (links, Check::PublicIps),
            CheckUpdate::Done(links) => (links, Check::Done),
        };
        self.set_links(links);
        self.check = check;
    }

    /// Take a fresh list of usable connections. Choices for names seen before (matched ignoring
    /// case) are kept, also for connections that were missing in between; new connections start
    /// switched on. Choices for connections not listed now are kept but not shown or written. If
    /// every listed connection would be off, the first one is switched on.
    pub fn set_links(&mut self, fresh: Vec<SetupLink>) {
        let mut fresh = fresh;
        fresh.sort_by_key(|l| l.name.to_lowercase());
        fresh.dedup_by(|a, b| a.name.eq_ignore_ascii_case(&b.name));
        for l in &mut fresh {
            l.off = self.off.contains(&l.name.to_lowercase());
        }
        self.links = fresh;
        if self.in_use() == 0
            && let Some(first) = self.links.first_mut()
        {
            // Accepted: the one switched on here forgets that the user had switched it off.
            first.off = false;
            self.off.remove(&first.name.to_lowercase());
        }
    }

    /// Whether `name` can be switched off now: not if it is the last connection in use.
    pub fn can_switch_off(&self, name: &str) -> bool {
        self.links.iter().any(|l| l.name.eq_ignore_ascii_case(name) && (l.off || self.in_use() > 1))
    }

    /// Switch a listed connection off or on. Returns false, changing nothing, for a name that
    /// isn't listed or for switching off the last connection in use.
    pub fn set_off(&mut self, name: &str, off: bool) -> bool {
        if off && !self.can_switch_off(name) {
            return false;
        }
        let Some(l) = self.links.iter_mut().find(|l| l.name.eq_ignore_ascii_case(name)) else { return false };
        l.off = off;
        if off {
            self.off.insert(name.to_lowercase());
        } else {
            self.off.remove(&name.to_lowercase());
        }
        true
    }

    /// The daily cap of a listed connection in MiB, if it has one.
    pub fn cap(&self, name: &str) -> Option<u64> {
        if !self.links.iter().any(|l| l.name.eq_ignore_ascii_case(name)) {
            return None;
        }
        self.caps.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| *v)
    }

    /// Set (`Some`, kept between 1 MiB and the largest cap allowed) or remove (`None`) the daily
    /// cap of a listed connection. Returns false, changing nothing, for a name that isn't listed.
    pub fn set_cap(&mut self, name: &str, mib: Option<u64>) -> bool {
        let Some(link) = self.links.iter().find(|l| l.name.eq_ignore_ascii_case(name)) else { return false };
        let name = link.name.clone();
        self.caps.retain(|k, _| !k.eq_ignore_ascii_case(&name));
        if let Some(mib) = mib {
            self.caps.insert(name, mib.clamp(1, MAX_DATA_CAP_MIB));
        }
        true
    }

    /// `base` with the setup's choices for the listed connections on top: connections switched
    /// off go to `excluded`, caps of those switched on to `data_caps` (step 2 shows only those; the
    /// others are kept in case they are switched on again), and Mobile data. Start when I log
    /// in is not a setting in the file.
    pub fn to_settings(&self, base: &Settings) -> Settings {
        let mut s = base.clone();
        s.data_saver = self.data_saver;
        for l in &self.links {
            s.set_excluded(&l.name, l.off);
            if !l.off
                && let Some(mib) = self.cap(&l.name)
            {
                s.data_caps.retain(|k, _| !k.eq_ignore_ascii_case(&l.name));
                s.data_caps.insert(l.name.clone(), mib);
            }
        }
        s
    }

    /// Finish: save the choices with `save` (the app passes [`save_choices`]). Returns what to do
    /// next, in order: change "Start when I log in" if the choice asks for it, then start
    /// LinkFuse. If the save fails, the error is kept for the screen and nothing is returned:
    /// nothing may start.
    pub fn finish(
        &mut self,
        autostart: Option<&autostart::Status>,
        save: impl FnOnce(&Setup) -> anyhow::Result<()>,
    ) -> Option<Vec<FinishStep>> {
        if let Err(e) = save(self) {
            tracing::warn!("setup: the settings could not be saved: {e:#}");
            self.error = Some(format!("Not saved: {e:#}\nLinkFuse has not started. Fix the problem, then press Finish again."));
            return None;
        }
        self.error = None;
        let change = autostart_change(self.autostart, autostart).map(FinishStep::Autostart);
        Some(change.into_iter().chain([FinishStep::Start]).collect())
    }
}

/// Save the setup's choices to the config file at `path`. The setup only opens when there is no
/// file, but one may have been made while it was open (by hand, or by another copy of LinkFuse).
/// Then the settings in that file are the base, so only the setup's own choices change.
/// Otherwise the base is the defaults. A file that can't be read or isn't valid is an error, and
/// is not overwritten.
pub fn save_choices(path: &Path, setup: &Setup) -> anyhow::Result<()> {
    let base = settings::load(path)?.unwrap_or_else(default_settings);
    settings::save(path, &setup.to_settings(&base)).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn link(name: &str) -> SetupLink {
        SetupLink::new(name, LinkKind::Ethernet)
    }

    fn setup(names: &[&str]) -> Setup {
        let mut s = Setup::default();
        s.set_links(names.iter().map(|n| link(n)).collect());
        s
    }

    fn names(s: &Setup) -> Vec<&str> {
        s.links().iter().map(|l| l.name.as_str()).collect()
    }

    fn snap(name: &str, kind: LinkKind, ip: Option<&str>, present: bool) -> LinkSnapshot {
        LinkSnapshot {
            id: 0,
            name: name.into(),
            kind,
            v4: None,
            v6: None,
            weight: 1,
            weight_manual: false,
            present,
            up: false,
            rtt_ms: None,
            latency: None,
            active: 0,
            total: 0,
            bytes_up: 0,
            bytes_down: 0,
            peak_bps: 0,
            public_ip: ip.map(|s| s.parse().expect("ip")),
            used_today: 0,
            data_cap: None,
            capped: false,
            degraded: false,
        }
    }

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().expect("ip"))
    }

    #[test]
    fn rows_come_from_the_snapshot_with_shared_lines_and_suggestions() {
        let snaps = [
            snap("Ethernet 2", LinkKind::Ethernet, Some("203.0.113.7"), true),
            snap("Wi-Fi", LinkKind::Wifi, Some("203.0.113.7"), true),
            snap("Ethernet 4", LinkKind::Usb, Some("198.51.100.9"), true),
            snap("Ethernet 5", LinkKind::Ethernet, None, true),
            snap("Unplugged", LinkKind::Ethernet, Some("203.0.113.7"), false),
        ];
        let suggest = [("ethernet 4".to_string(), CapReason::Phone), ("Wi-Fi".to_string(), CapReason::Metered)];
        let rows = links_from(&snaps, &suggest);
        let got: Vec<_> = rows.iter().map(|l| (l.name.as_str(), l.kind, l.public_ip, l.shared_with.clone(), l.suggestion)).collect();
        assert_eq!(
            got,
            [
                ("Ethernet 2", LinkKind::Ethernet, ip("203.0.113.7"), vec!["Wi-Fi".to_string()], None),
                ("Wi-Fi", LinkKind::Wifi, ip("203.0.113.7"), vec!["Ethernet 2".to_string()], Some(CapReason::Metered)),
                ("Ethernet 4", LinkKind::Usb, ip("198.51.100.9"), vec![], Some(CapReason::Phone)),
                ("Ethernet 5", LinkKind::Ethernet, None, vec![], None),
            ],
            "absent connections are left out"
        );
        assert!(rows.iter().all(|l| !l.off));
        assert_eq!(shared_note(&rows[0].shared_with).as_deref(), Some("Same line as Wi-Fi: you can switch one off."));
        assert_eq!(
            shared_note(&["Wi-Fi".into(), "Ethernet 3".into()]).as_deref(),
            Some("Same line as Wi-Fi and Ethernet 3: you can switch one off.")
        );
        assert_eq!(shared_note(&[]), None);
    }

    #[test]
    fn the_shared_line_note_shows_only_while_both_are_on() {
        let mut rows = links_from(
            &[
                snap("Ethernet 2", LinkKind::Ethernet, Some("203.0.113.7"), true),
                snap("Ethernet 3", LinkKind::Ethernet, Some("203.0.113.7"), true),
                snap("Wi-Fi", LinkKind::Wifi, Some("203.0.113.7"), true),
                snap("Ethernet 4", LinkKind::Usb, Some("198.51.100.9"), true),
            ],
            &[],
        );
        let note = |rows: &[SetupLink], i: usize| shared_note(&shared_in_use(&rows[i], rows));
        assert_eq!(note(&rows, 0).as_deref(), Some("Same line as Ethernet 3 and Wi-Fi: you can switch one off."));
        assert_eq!(note(&rows, 3), None, "a line of its own");
        rows[2].off = true;
        assert_eq!(note(&rows, 0).as_deref(), Some("Same line as Ethernet 3: you can switch one off."), "Wi-Fi is off");
        assert_eq!(note(&rows, 2), None, "switched off itself");
        rows[1].off = true;
        assert_eq!(note(&rows, 0), None, "the only one of the line still on");
        rows[2].off = false;
        assert_eq!(note(&rows, 2).as_deref(), Some("Same line as Ethernet 2: you can switch one off."));
        // A connection of the same line that isn't listed (any more) doesn't count.
        let one = vec![rows[0].clone()];
        assert_eq!(note(&one, 0), None);
    }

    #[test]
    fn a_connection_switched_off_writes_no_cap_but_keeps_it() {
        let mut s = setup(&["Ethernet 2", "Wi-Fi"]);
        s.next();
        assert!(s.set_cap("Wi-Fi", Some(700)));
        s.back();
        assert!(s.set_off("Wi-Fi", true));
        let out = s.to_settings(&default_settings());
        assert!(out.data_caps.is_empty(), "Wi-Fi is off: its cap is not shown, so not written: {out:?}");
        assert!(out.is_excluded("Wi-Fi"));
        assert!(s.set_off("Wi-Fi", false));
        s.next();
        assert_eq!(s.cap("Wi-Fi"), Some(700), "kept while it was off");
        assert_eq!(s.to_settings(&default_settings()).data_caps, BTreeMap::from([("Wi-Fi".to_string(), 700)]));
    }

    #[test]
    fn a_missing_ip_shows_checking_until_the_look_is_over() {
        assert_eq!(ip_text(None, Check::Listing), "Checking…");
        assert_eq!(ip_text(None, Check::PublicIps), "Checking…");
        assert_eq!(ip_text(None, Check::Done), "Unknown", "after the timeout");
        assert_eq!(ip_text(ip("203.0.113.7"), Check::PublicIps), "203.0.113.7");
        assert_eq!(ip_text(ip("2001:db8::1"), Check::Done), "2001:db8::1");

        let mut s = Setup::default();
        assert_eq!(s.check, Check::Listing);
        s.set_off("Wi-Fi", true);
        s.apply_check(CheckUpdate::Listed(vec![link("Ethernet 2"), link("Wi-Fi")]));
        assert_eq!(s.check, Check::PublicIps);
        assert!(s.set_off("Wi-Fi", true));
        let mut found = link("Ethernet 2");
        found.public_ip = ip("203.0.113.7");
        s.apply_check(CheckUpdate::Done(vec![found, link("Wi-Fi")]));
        assert_eq!(s.check, Check::Done);
        assert_eq!(s.links()[0].public_ip, ip("203.0.113.7"));
        assert!(s.links()[1].off, "the choice made while checking is kept");
    }

    #[test]
    fn next_needs_a_connection_on_the_first_step() {
        let mut s = Setup::default();
        assert!(!s.can_next(), "nothing listed yet");
        s.apply_check(CheckUpdate::Done(Vec::new()));
        assert!(!s.can_next(), "no usable connection");
        s.apply_check(CheckUpdate::Listed(vec![link("Wi-Fi")]));
        assert!(s.can_next(), "the public IPs needn't be known");
        s.next();
        assert!(s.can_next());
        s.next();
        assert!(!s.can_next() && s.is_last(), "Finish instead");
    }

    #[test]
    fn choices_go_to_excluded_caps_and_data_saver() {
        let mut s = setup(&["Ethernet 2", "Ethernet 3", "Wi-Fi"]);
        assert!(s.set_off("wi-fi", true));
        assert!(s.set_cap("ethernet 3", Some(2048)));
        s.data_saver = DataSaver::Off;
        s.autostart = Some(true);
        let out = s.to_settings(&default_settings());
        assert_eq!(out.excluded.iter().map(String::as_str).collect::<Vec<_>>(), ["Wi-Fi"]);
        assert_eq!(out.data_caps, BTreeMap::from([("Ethernet 3".to_string(), 2048)]), "the listed spelling is used");
        assert_eq!(out.data_saver, DataSaver::Off);
        let mut rest = out.clone();
        rest.excluded.clear();
        rest.data_caps.clear();
        rest.data_saver = default_settings().data_saver;
        assert_eq!(rest, default_settings(), "nothing else changes");
    }

    #[test]
    fn new_setups_choose_backup_only() {
        let s = setup(&["Ethernet 2", "Ethernet 3"]);
        assert_eq!(s.data_saver, DataSaver::Backup);
        assert_eq!(s.to_settings(&default_settings()).data_saver, DataSaver::Backup);
    }

    #[test]
    fn caps_are_kept_in_range_and_can_be_removed() {
        let mut s = setup(&["Ethernet 3"]);
        assert!(s.set_cap("Ethernet 3", Some(0)));
        assert_eq!(s.cap("ETHERNET 3"), Some(1), "settings refuse a cap of 0");
        assert!(s.set_cap("Ethernet 3", Some(u64::MAX)));
        assert_eq!(s.cap("Ethernet 3"), Some(MAX_DATA_CAP_MIB));
        assert!(s.set_cap("ethernet 3", None));
        assert_eq!(s.cap("Ethernet 3"), None);
        assert!(!s.set_cap("Wi-Fi", Some(100)), "not listed");
        assert_eq!(s.to_settings(&default_settings()), default_settings());
    }

    #[test]
    fn a_suggestion_alone_never_adds_a_cap() {
        let mut phone = SetupLink::new("Ethernet 4", LinkKind::Usb);
        phone.suggestion = Some(CapReason::Phone);
        let mut wifi = SetupLink::new("Wi-Fi", LinkKind::Wifi);
        wifi.suggestion = Some(CapReason::Metered);
        let mut s = Setup::default();
        s.set_links(vec![phone, wifi]);
        assert_eq!(s.cap("Ethernet 4"), None);
        assert!(s.to_settings(&default_settings()).data_caps.is_empty());
    }

    #[test]
    fn back_and_next_keep_choices() {
        let mut s = setup(&["Ethernet 2", "Wi-Fi"]);
        assert_eq!((s.step, s.step.number()), (Step::Connections, 1));
        s.back();
        assert_eq!(s.step, Step::Connections, "nothing before the first step");
        s.set_off("Wi-Fi", true);
        s.next();
        s.set_cap("Ethernet 2", Some(500));
        s.data_saver = DataSaver::Off;
        s.next();
        assert!(s.is_last() && s.step == Step::Startup && s.step.number() == Step::COUNT);
        s.autostart = Some(false);
        s.next();
        assert_eq!(s.step, Step::Startup, "Finish is separate");
        let before = s.clone();
        s.back();
        s.back();
        assert_eq!(s.step, Step::Connections);
        s.next();
        s.next();
        assert_eq!(s, before);
    }

    #[test]
    fn a_fresh_adapter_list_keeps_choices_by_name() {
        let mut s = setup(&["Ethernet 3", "Wi-Fi", "Ethernet 2"]);
        assert_eq!(names(&s), ["Ethernet 2", "Ethernet 3", "Wi-Fi"], "sorted");
        s.set_off("Wi-Fi", true);
        s.set_cap("Ethernet 3", Some(1024));
        s.set_cap("Ethernet 2", Some(300));
        s.set_off("Ethernet 2", true);
        // Ethernet 2 is gone, Ethernet 5 is new, the others come back in other spellings.
        let mut fresh = link("ETHERNET 3");
        fresh.public_ip = ip("203.0.113.7");
        s.set_links(vec![link("wi-fi"), fresh, link("Ethernet 5"), link("Wi-Fi")]);
        assert_eq!(names(&s), ["ETHERNET 3", "Ethernet 5", "wi-fi"], "listed once each");
        assert_eq!(s.links().iter().map(|l| l.off).collect::<Vec<_>>(), [false, false, true]);
        assert_eq!(s.links()[0].public_ip, ip("203.0.113.7"), "fresh facts are taken");
        assert_eq!(s.cap("Ethernet 3"), Some(1024));
        assert_eq!(s.cap("Ethernet 2"), None, "not shown while it is gone");
        assert!(!s.set_cap("Ethernet 2", Some(5)) && !s.set_off("Ethernet 2", false), "nor changed");
        let out = s.to_settings(&default_settings());
        assert!(out.is_excluded("Wi-Fi") && out.excluded.len() == 1, "nor written: {out:?}");
        assert_eq!(out.data_caps, BTreeMap::from([("ETHERNET 3".to_string(), 1024)]));
        // Ethernet 2 comes back: its choices are back too.
        s.set_links(vec![link("Ethernet 2"), link("Ethernet 3"), link("Wi-Fi")]);
        assert_eq!(s.links().iter().map(|l| (l.name.as_str(), l.off)).collect::<Vec<_>>(), [
            ("Ethernet 2", true),
            ("Ethernet 3", false),
            ("Wi-Fi", true)
        ]);
        assert_eq!(s.cap("ethernet 2"), Some(300));
        let out = s.to_settings(&default_settings());
        assert!(out.is_excluded("Ethernet 2") && out.is_excluded("Wi-Fi") && out.excluded.len() == 2);
        assert_eq!(out.data_caps, BTreeMap::from([("Ethernet 3".to_string(), 1024)]), "Ethernet 2 is off: no cap written");
    }

    #[test]
    fn the_last_connection_in_use_stays_on() {
        let mut s = setup(&["Ethernet 2", "Wi-Fi"]);
        assert!(s.can_switch_off("Ethernet 2"));
        assert!(s.set_off("Ethernet 2", true));
        assert!(!s.can_switch_off("Wi-Fi"));
        assert!(!s.set_off("wi-fi", true), "the last one in use");
        assert!(!s.links()[1].off);
        assert!(s.can_switch_off("Ethernet 2"), "already off");
        assert!(s.set_off("Ethernet 2", false));
        assert!(!s.set_off("Ethernet 9", true) && !s.set_off("Ethernet 9", false), "not listed");
        // The one in use goes away: the first of the others is switched back on.
        let mut s = setup(&["Ethernet 2", "Ethernet 3", "Wi-Fi"]);
        assert!(s.set_off("Ethernet 2", true) && s.set_off("Wi-Fi", true));
        s.set_links(vec![link("Wi-Fi"), link("Ethernet 2")]);
        assert_eq!(s.links().iter().map(|l| (l.name.as_str(), l.off)).collect::<Vec<_>>(), [("Ethernet 2", false), ("Wi-Fi", true)]);
        // ... and stays on when the missing one comes back.
        s.set_links(vec![link("Wi-Fi"), link("Ethernet 2"), link("Ethernet 3")]);
        assert_eq!(s.links().iter().map(|l| l.off).collect::<Vec<_>>(), [false, false, true]);
        let mut one = setup(&["Wi-Fi"]);
        assert!(!one.set_off("Wi-Fi", true));
        assert!(Setup::default().links().is_empty() && !Setup::default().can_switch_off("Wi-Fi"));
    }

    #[test]
    fn at_least_one_connection_stays_on_whatever_the_lists_do() {
        // Lists come and go while the setup is open (a cable pulled, a phone unplugged).
        let lists: [&[&str]; 7] = [
            &["A", "B"],
            &["B"],
            &[],
            &["A"],
            &["B", "C"],
            &["A", "B", "C"],
            &["C"],
        ];
        let mut s = setup(&["A", "B"]);
        assert!(s.set_off("B", true));
        for list in lists {
            s.set_links(list.iter().map(|n| link(n)).collect());
            let on = s.links().iter().filter(|l| !l.off).count();
            assert!(list.is_empty() || on >= 1, "{list:?}: never all off, got {:?}", s.links());
            assert!(s.can_next() == !list.is_empty());
            // What would be written never leaves LinkFuse without a connection.
            let out = s.to_settings(&default_settings());
            assert!(list.is_empty() || s.links().iter().any(|l| !out.is_excluded(&l.name)), "{list:?}: {out:?}");
        }
    }

    #[test]
    fn the_only_connection_in_use_goes_away_and_comes_back() {
        let mut s = setup(&["A", "B"]);
        assert!(s.set_off("B", true));
        s.set_cap("A", Some(300));
        // A is unplugged: B is all there is, so it can't stay off.
        s.set_links(vec![link("B")]);
        assert_eq!(s.links().iter().map(|l| (l.name.as_str(), l.off)).collect::<Vec<_>>(), [("B", false)]);
        assert!(!s.set_off("B", true), "the last one in use");
        // An empty list (nothing found for a moment) changes no choices.
        s.set_links(Vec::new());
        assert!(s.links().is_empty() && !s.can_next());
        assert_eq!(s.to_settings(&default_settings()), default_settings(), "nothing listed, nothing written");
        // A is back: its choices (on, 300 MiB) are back and something is in use.
        s.set_links(vec![link("A"), link("B")]);
        assert!(s.links().iter().any(|l| !l.off));
        assert_eq!(s.cap("A"), Some(300));
        assert!(!s.links()[0].off, "A was never switched off");
    }

    #[test]
    fn no_changes_give_the_defaults() {
        assert_eq!(Setup::default().to_settings(&default_settings()), default_settings());
        let s = setup(&["Ethernet 2", "Wi-Fi"]);
        assert_eq!(s.to_settings(&default_settings()), default_settings());
        // Finish without changes writes a file with only its header comment.
        let dir = std::env::temp_dir().join(format!("linkfuse-setup-test-{}", std::process::id()));
        let path = dir.join("linkfuse.toml");
        let _ = std::fs::remove_dir_all(&dir);
        settings::save(&path, &s.to_settings(&default_settings())).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.lines().all(|l| l.starts_with('#') || l.trim().is_empty()), "only the header:\n{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_connection_not_listed_is_left_alone_in_the_base_settings() {
        let mut base = default_settings();
        base.set_excluded("Old Dongle", true);
        base.data_caps.insert("Old Dongle".into(), 99);
        let mut s = setup(&["Ethernet 2", "Wi-Fi"]);
        s.set_off("Wi-Fi", true);
        let out = s.to_settings(&base);
        assert!(out.is_excluded("Old Dongle") && out.is_excluded("Wi-Fi") && out.excluded.len() == 2, "{out:?}");
        assert_eq!(out.data_caps.get("Old Dongle"), Some(&99));
    }

    #[test]
    fn a_save_that_fails_then_works_starts_once() {
        let mut s = setup(&["Ethernet 2"]);
        let starts = |steps: Option<Vec<FinishStep>>| steps.map_or(0, |v| v.iter().filter(|f| **f == FinishStep::Start).count());
        let mut total = starts(s.finish(None, |_| Err(anyhow::anyhow!("disk full"))));
        assert!(s.error.is_some());
        total += starts(s.finish(None, |_| Ok(())));
        assert_eq!((total, s.error.as_ref()), (1, None), "Start only after a save that worked");
    }

    #[test]
    fn start_when_i_log_in_changes_only_when_asked_and_possible() {
        use autostart::Status;
        let unavailable = Status::Unavailable("dev copy".into());
        assert_eq!(autostart_change(Some(true), Some(&unavailable)), None, "skipped");
        assert_eq!(autostart_change(Some(true), None), None, "not known yet");
        assert_eq!(autostart_change(None, Some(&Status::Off)), None, "not chosen");
        assert_eq!(autostart_change(Some(true), Some(&Status::Off)), Some(true));
        assert_eq!(autostart_change(Some(true), Some(&Status::On)), None, "already on");
        assert_eq!(autostart_change(Some(false), Some(&Status::Off)), None);
        assert_eq!(autostart_change(Some(false), Some(&Status::On)), Some(false));
        assert_eq!(autostart_change(Some(true), Some(&Status::OtherTarget)), Some(true), "point it at this copy");
        assert_eq!(autostart_change(Some(false), Some(&Status::OtherTarget)), None);
    }

    #[test]
    fn a_failed_save_starts_nothing_and_keeps_the_setup() {
        let mut s = setup(&["Ethernet 2", "Wi-Fi"]);
        s.next();
        s.next();
        s.autostart = Some(true);
        let before = s.clone();
        let tries = Cell::new(0);
        let steps = s.finish(Some(&autostart::Status::Off), |_| {
            tries.set(tries.get() + 1);
            Err(anyhow::anyhow!("access denied"))
        });
        assert_eq!(steps, None, "no Start, no autostart change");
        assert_eq!(tries.get(), 1);
        assert_eq!(s.step, Step::Startup, "stays on the last step");
        assert!(s.error.as_deref().is_some_and(|e| e.contains("access denied")), "{:?}", s.error);
        s.error = None;
        assert_eq!(s, before, "choices kept");
    }

    #[test]
    fn finish_saves_the_choices_then_starts_once() {
        let mut s = setup(&["Ethernet 2", "Wi-Fi"]);
        s.set_off("Wi-Fi", true);
        s.set_cap("Ethernet 2", Some(2048));
        s.error = Some("Not saved: earlier try".into());
        let saved = std::cell::RefCell::new(Vec::new());
        let save = |st: &Setup| {
            saved.borrow_mut().push(st.to_settings(&default_settings()));
            Ok(())
        };
        s.autostart = Some(true);
        assert_eq!(s.finish(Some(&autostart::Status::Off), save), Some(vec![FinishStep::Autostart(true), FinishStep::Start]));
        assert_eq!(s.error, None);
        let saved = saved.into_inner();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0], s.to_settings(&default_settings()));
        assert!(saved[0].is_excluded("Wi-Fi") && saved[0].data_caps.get("Ethernet 2") == Some(&2048));
        // A dev copy can't start at login: only Start.
        let unavailable = autostart::Status::Unavailable("dev copy".into());
        assert_eq!(s.finish(Some(&unavailable), |_| Ok(())), Some(vec![FinishStep::Start]));
        s.autostart = None;
        assert_eq!(s.finish(Some(&autostart::Status::Off), |_| Ok(())), Some(vec![FinishStep::Start]));
    }

    fn tmp_config(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("linkfuse-setup-save-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        dir.join("linkfuse.toml")
    }

    #[test]
    fn a_config_made_while_the_setup_was_open_is_the_base() {
        let path = tmp_config("existing");
        let made = "# made by hand\n[system]\nipv6 = \"pass\"\n\n[notifications]\nenabled = false\n\n[links]\nexclude = [\"Old Dongle\"]\n\n[links.data_caps]\n\"Old Dongle\" = 99\n";
        std::fs::write(&path, made).expect("write");
        let mut s = setup(&["Ethernet 2", "Wi-Fi"]);
        s.set_off("Wi-Fi", true);
        s.set_cap("Ethernet 2", Some(2048));
        assert!(s.finish(None, |st| save_choices(&path, st)).is_some());

        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.starts_with("# made by hand"), "{text}");
        let out = Settings::from_config(&Config::from_toml(&text).expect("valid"));
        assert_eq!(out.ipv6, linkfuse_core::config::Ipv6Mode::Pass, "kept from the file");
        assert!(!out.notifications, "kept from the file");
        assert!(out.is_excluded("Old Dongle") && out.is_excluded("Wi-Fi") && out.excluded.len() == 2, "{out:?}");
        assert_eq!(out.data_caps, BTreeMap::from([("Old Dongle".to_string(), 99), ("Ethernet 2".to_string(), 2048)]));
        let _ = std::fs::remove_dir_all(path.parent().expect("dir"));
    }

    #[test]
    fn without_a_config_the_defaults_are_the_base_and_a_bad_one_is_kept() {
        let path = tmp_config("none");
        let mut s = setup(&["Ethernet 2"]);
        s.set_cap("Ethernet 2", Some(500));
        save_choices(&path, &s).expect("save");
        let out = Settings::from_config(&Config::from_toml(&std::fs::read_to_string(&path).expect("read")).expect("valid"));
        let mut want = default_settings();
        want.data_caps.insert("Ethernet 2".into(), 500);
        assert_eq!(out, want);

        // A file that isn't a valid config is not overwritten: the setup shows the error.
        std::fs::write(&path, "[links\nbroken").expect("write");
        assert_eq!(s.finish(None, |st| save_choices(&path, st)), None);
        assert!(s.error.is_some());
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "[links\nbroken");
        let _ = std::fs::remove_dir_all(path.parent().expect("dir"));
    }
}
