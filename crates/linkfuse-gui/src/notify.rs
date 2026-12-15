//! Windows notifications: a link stopped working, came back, or reached its daily cap.
//!
//! [`Watcher`] turns the twice-a-second link snapshots into messages. A change must last
//! [`SETTLE`] before it's reported, so a link that blips for a moment doesn't cause pop-ups, and
//! the start-up checks (links are "checking" until their first probe) are never reported.
//! [`TunnelWatch`] does the same for the tunnel to the user's server. [`Toasts`] shows the
//! messages on a background thread.

use linkfuse_core::{LinkSnapshot, names};
use linkfuse_core::backup::{BackupEvent, BackupReason};
use linkfuse_engine::TunnelState;
use linkfuse_engine::format::{human_bytes, human_duration, mib};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// How long a new state must last before it's reported.
pub const SETTLE: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Up,
    /// Up, but over its daily cap.
    Capped,
    /// Present but not working.
    Down,
    /// Unplugged or disabled.
    Gone,
}

fn state_of(s: &LinkSnapshot) -> State {
    match (s.present, s.up, s.capped) {
        (false, _, _) => State::Gone,
        (true, false, _) => State::Down,
        (true, true, true) => State::Capped,
        (true, true, false) => State::Up,
    }
}

#[derive(Debug)]
struct Track {
    /// Last state the user knows about; `None` until the link first works.
    shown: Option<State>,
    /// Latest observed state and since when.
    seen: State,
    since: Instant,
}

/// Turns link snapshots into notification messages.
#[derive(Debug, Default)]
pub struct Watcher {
    links: HashMap<usize, Track>,
    /// The link a backup episode is standing in for right now: the episode's messages
    /// ([`episode_message`]) speak for it, so its own down / working again ones are left out.
    backup_home: Option<String>,
    tunnel: TunnelWatch,
}

impl Watcher {
    /// See the `backup_home` field.
    pub fn set_backup_home(&mut self, home: Option<String>) {
        self.backup_home = home;
    }

    /// Feed the tunnel's state (see [`TunnelWatch`]); returns the message to show, if any.
    pub fn observe_tunnel(&mut self, state: Option<&TunnelState>, now: Instant) -> Option<(String, String)> {
        self.tunnel.observe(state, now)
    }

    /// Feed one snapshot; returns the messages to show (title, text).
    pub fn observe(&mut self, snaps: &[LinkSnapshot], now: Instant) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for s in snaps {
            let state = state_of(s);
            let t = self.links.entry(s.id).or_insert(Track { shown: None, seen: state, since: now });
            if t.seen != state {
                t.seen = state;
                t.since = now;
            }
            let settled = now.saturating_duration_since(t.since) >= SETTLE;
            match t.shown {
                // Not reported before: start reporting once the link works (silently).
                None => {
                    if matches!(state, State::Up | State::Capped) {
                        t.shown = Some(state);
                    }
                }
                Some(shown) if shown != state && settled => {
                    let episode_says_it = self.backup_home.as_deref().is_some_and(|h| names::same(h, &s.name));
                    if let Some(msg) = message(&s.name, shown, state, s.data_cap).filter(|_| !episode_says_it) {
                        out.push(msg);
                    }
                    t.shown = Some(state);
                }
                Some(_) => {}
            }
        }
        out
    }
}

fn message(name: &str, from: State, to: State, cap: Option<u64>) -> Option<(String, String)> {
    let working = |s| matches!(s, State::Up | State::Capped);
    let text = match (working(from), to) {
        (true, State::Down) => format!("{name} stopped working. LinkFuse is using your other connections."),
        (true, State::Gone) => format!("{name} was disconnected. LinkFuse is using your other connections."),
        (false, State::Up | State::Capped) => format!("{name} is working again."),
        (true, State::Capped) => format!(
            "{name} reached its daily data cap ({} MiB). It's now used only if your other connections fail.",
            cap.map(mib).unwrap_or(0)
        ),
        // Capped -> Up is the new day starting; Down <-> Gone isn't news.
        _ => return None,
    };
    Some(("LinkFuse".to_string(), text))
}

/// How long the tunnel must have been unavailable before the user is told. After a wake from
/// sleep the links take a few seconds to come back (about 4 s in tests), and the tunnel then
/// works again at once: an outage that short is not worth a notification. 5 s covers that and a
/// move to another link (about 2 s), and still tells of a real outage soon.
pub const TUNNEL_HOLD: Duration = Duration::from_secs(5);

/// Turns the tunnel's state into notifications: one when the server can't be reached, and one
/// "back" when the tunnel works again, at most one pair per episode. The first Connecting at
/// start says nothing. An episode starts with the first Unavailable and ends once the tunnel
/// has been up for [`SETTLE`], so a tunnel that comes up for a moment and goes again stays one
/// episode. "Unavailable" is told only once the episode has lasted [`TUNNEL_HOLD`]; an episode
/// that ends sooner says nothing, and then no "back" either.
#[derive(Debug, Default)]
pub struct TunnelWatch {
    /// During an episode: since when (the first Unavailable).
    down_since: Option<Instant>,
    /// The user was told the tunnel is unavailable, and not yet that it is back.
    down: bool,
    /// During an episode: since when the tunnel is up again.
    up_since: Option<Instant>,
}

impl TunnelWatch {
    /// Feed the tunnel's state (`None`: no tunnel client runs, for example with the mode Off);
    /// returns the message to show (title, text), if any.
    pub fn observe(&mut self, state: Option<&TunnelState>, now: Instant) -> Option<(String, String)> {
        let text = match state {
            Some(TunnelState::Unavailable { .. }) => {
                self.up_since = None;
                let since = *self.down_since.get_or_insert(now);
                if self.down || now.saturating_duration_since(since) < TUNNEL_HOLD {
                    return None;
                }
                self.down = true;
                "The tunnel to your server is unavailable. New connections use your connections directly until \
                 it is back."
            }
            Some(TunnelState::Up { .. }) if self.down_since.is_some() => {
                let since = *self.up_since.get_or_insert(now);
                if now.saturating_duration_since(since) < SETTLE {
                    return None;
                }
                let told = self.down;
                *self = Self::default();
                if !told {
                    return None;
                }
                "Tunnel is back. New connections use your server again."
            }
            Some(TunnelState::Up { .. }) => return None,
            Some(TunnelState::Connecting) => {
                self.up_since = None;
                return None;
            }
            // The tunnel was switched off: the episode ends without a word.
            None => {
                *self = Self::default();
                return None;
            }
        };
        Some(("LinkFuse".to_string(), text.to_string()))
    }
}

/// The notification for a backup episode starting or ending (title, text).
pub fn episode_message(ev: &BackupEvent) -> (String, String) {
    let text = match ev {
        BackupEvent::Started(e) => {
            let why = match e.reason {
                BackupReason::Down => "down",
                BackupReason::Unreliable => "unreliable",
            };
            format!("Using mobile data: {} is {why}.", e.home)
        }
        BackupEvent::Ended { episode, duration, backup_bytes } => format!(
            "Back on {} after {}. {} used {}.",
            episode.home,
            human_duration(*duration),
            episode.backup,
            human_bytes(*backup_bytes)
        ),
    };
    ("LinkFuse".to_string(), text)
}

/// Shows notifications on a background thread, so the window never waits for Windows.
#[derive(Debug, Clone)]
pub struct Toasts {
    tx: std::sync::mpsc::Sender<(String, String)>,
}

impl Toasts {
    pub fn spawn() -> Self {
        let (tx, rx) = std::sync::mpsc::channel::<(String, String)>();
        std::thread::Builder::new()
            .name("notifications".into())
            .spawn(move || {
                // Register LinkFuse's name and icon before the first notification: Windows keeps
                // the look an app had at its first notification.
                let mut registered = sys::register();
                while let Ok((title, text)) = rx.recv() {
                    if !registered {
                        registered = sys::register();
                        if !registered {
                            tracing::warn!("could not register LinkFuse's name for Windows notifications");
                        }
                    }
                    // Logged where it can be seen: otherwise a refused notification is invisible.
                    match sys::show(&title, &text) {
                        Ok(()) => tracing::info!("notification shown"),
                        Err(e) => tracing::warn!(error = %e, "Windows refused the notification"),
                    }
                }
            })
            .map_err(|e| tracing::warn!(error = %e, "notifications are unavailable"))
            .ok();
        Self { tx }
    }

    pub fn show(&self, title: String, text: String) {
        tracing::info!("{text}");
        let _ = self.tx.send((title, text));
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

/// The notification: a title, a line of text and, when there is one, LinkFuse's logo (`logo` is a
/// `file:///` URI).
fn toast_xml(title: &str, text: &str, logo: Option<&str>) -> String {
    let image = logo
        .map(|uri| format!(r#"<image placement="appLogoOverride" hint-crop="none" src="{}"/>"#, xml_escape(uri)))
        .unwrap_or_default();
    format!(
        r#"<toast><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text>{image}</binding></visual></toast>"#,
        xml_escape(title),
        xml_escape(text)
    )
}

/// A local file as a `file:///` URI, as notifications take images: `C:\Program Files\x.png` becomes
/// `file:///C:/Program%20Files/x.png`.
fn file_uri(path: &std::path::Path) -> String {
    let mut out = String::from("file:///");
    for b in path.to_string_lossy().replace('\\', "/").bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' | b':' => out.push(char::from(b)),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(windows)]
mod sys {
    use super::{file_uri, toast_xml};
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
    use windows::core::HSTRING;

    /// LinkFuse's app id for notifications, registered under the user's own registry hive. Until
    /// LinkFuse had an icon it was `LinkFuse.LinkFuse`; Windows keeps the look an app id had at
    /// its first notification, so the icon needed a new id, registered before its first one.
    const APP_ID: &str = "LinkFuse.App";
    const OLD_APP_ID: &str = "LinkFuse.LinkFuse";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    /// `linkfuse.png` next to the program, when it was installed with it.
    fn icon_file() -> Option<PathBuf> {
        let png = std::env::current_exe().ok()?.parent()?.join("linkfuse.png");
        png.is_file().then_some(png)
    }

    /// The system's own reg.exe (never one found on PATH, or in a folder an environment variable
    /// names), with fixed arguments.
    fn reg(args: &[&str]) -> bool {
        std::process::Command::new(linkfuse_core::hardening::system_dir().join("reg.exe"))
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    /// Register the app id with the name and icon Windows shows on notifications (harmless to
    /// repeat), and remove the old id's registration.
    pub fn register() -> bool {
        let key = format!(r"HKCU\Software\Classes\AppUserModelId\{APP_ID}");
        let named = reg(&["add", &key, "/v", "DisplayName", "/t", "REG_SZ", "/d", "LinkFuse", "/f"]);
        if let Some(png) = icon_file()
            && !reg(&["add", &key, "/v", "IconUri", "/t", "REG_SZ", "/d", &png.display().to_string(), "/f"])
        {
            tracing::warn!("could not register LinkFuse's icon for Windows notifications");
        }
        // Fails harmlessly once it's gone.
        let _ = reg(&["delete", &format!(r"HKCU\Software\Classes\AppUserModelId\{OLD_APP_ID}"), "/f"]);
        named
    }

    pub fn show(title: &str, text: &str) -> windows::core::Result<()> {
        let logo = icon_file().map(|p| file_uri(&p));
        let doc = XmlDocument::new()?;
        doc.LoadXml(&HSTRING::from(toast_xml(title, text, logo.as_deref())))?;
        let toast = ToastNotification::CreateToastNotification(&doc)?;
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_ID))?.Show(&toast)
    }
}

#[cfg(not(windows))]
mod sys {
    pub fn register() -> bool {
        false
    }
    pub fn show(_title: &str, _text: &str) -> Result<(), &'static str> {
        Err("notifications are only available on Windows")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linkfuse_core::LinkKind;

    /// The tunnel up on `path`, without the 0.8 features.
    fn up_on(path: impl Into<String>, rtt_ms: u32) -> TunnelState {
        TunnelState::Up {
            path: path.into(),
            rtt_ms,
            features: Default::default(),
            features_known: false,
            bonding: Vec::new(),
        }
    }

    fn snap(present: bool, up: bool, capped: bool) -> LinkSnapshot {
        LinkSnapshot {
            id: 0,
            name: "Phone".into(),
            kind: LinkKind::Usb,
            v4: None,
            v6: None,
            weight: 1,
            weight_manual: false,
            present,
            up,
            rtt_ms: None,
            latency: None,
            active: 0,
            total: 0,
            bytes_up: 0,
            bytes_down: 0,
            peak_bps: 0,
            public_ip: None,
            used_today: 0,
            data_cap: Some(1024 * 1024 * 1024),
            capped,
            degraded: false,
        }
    }

    fn at(t0: Instant, ms: u64) -> Instant {
        t0 + Duration::from_millis(ms)
    }

    #[test]
    fn startup_checks_and_short_blips_are_not_reported() {
        let mut w = Watcher::default();
        let t0 = Instant::now();
        assert!(w.observe(&[snap(true, false, false)], t0).is_empty(), "checking at start");
        assert!(w.observe(&[snap(true, true, false)], at(t0, 800)).is_empty(), "first time up: silent");
        // Down for 1 s, then back: nothing.
        assert!(w.observe(&[snap(true, false, false)], at(t0, 10_000)).is_empty());
        assert!(w.observe(&[snap(true, true, false)], at(t0, 11_000)).is_empty());
        assert!(w.observe(&[snap(true, true, false)], at(t0, 20_000)).is_empty());
    }

    #[test]
    fn lasting_changes_are_reported_once() {
        let mut w = Watcher::default();
        let t0 = Instant::now();
        w.observe(&[snap(true, true, false)], t0);
        assert!(w.observe(&[snap(true, false, false)], at(t0, 1_000)).is_empty(), "not settled yet");
        let msgs = w.observe(&[snap(true, false, false)], at(t0, 4_500));
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].1.contains("Phone stopped working"));
        assert!(w.observe(&[snap(true, false, false)], at(t0, 9_000)).is_empty(), "reported once");
        // Unplugged while down: not news.
        assert!(w.observe(&[snap(false, false, false)], at(t0, 20_000)).is_empty());
        // Back.
        w.observe(&[snap(true, true, false)], at(t0, 30_000));
        let msgs = w.observe(&[snap(true, true, false)], at(t0, 33_500));
        assert!(msgs.len() == 1 && msgs[0].1.contains("working again"));
        // Cap reached.
        w.observe(&[snap(true, true, true)], at(t0, 40_000));
        let msgs = w.observe(&[snap(true, true, true)], at(t0, 43_500));
        assert!(msgs.len() == 1 && msgs[0].1.contains("daily data cap (1024 MiB)"));
        // New day (cap lifted): silent.
        w.observe(&[snap(true, true, false)], at(t0, 50_000));
        assert!(w.observe(&[snap(true, true, false)], at(t0, 53_500)).is_empty());
        // Unplugged while working.
        w.observe(&[snap(false, false, false)], at(t0, 60_000));
        let msgs = w.observe(&[snap(false, false, false)], at(t0, 63_500));
        assert!(msgs.len() == 1 && msgs[0].1.contains("was disconnected"));
    }

    #[test]
    fn notification_text_is_escaped() {
        let xml = toast_xml("LinkFuse", "Wi-Fi <5GHz> & \"home\"", None);
        assert!(xml.contains("Wi-Fi &lt;5GHz&gt; &amp; &quot;home&quot;"));
        assert!(!xml.contains("<5GHz>"));
        assert!(!xml.contains("<image"), "no logo without the icon file");
    }

    #[test]
    fn the_logo_is_a_file_uri() {
        let uri = file_uri(std::path::Path::new(r"C:\Program Files\LinkFuse\linkfuse.png"));
        assert_eq!(uri, "file:///C:/Program%20Files/LinkFuse/linkfuse.png");
        assert_eq!(file_uri(std::path::Path::new(r"D:\Apps & Tools\x.png")), "file:///D:/Apps%20%26%20Tools/x.png");
        let xml = toast_xml("LinkFuse", "Ethernet 3 is working again.", Some(&uri));
        assert!(xml.contains(r#"<image placement="appLogoOverride" hint-crop="none" src="file:///C:/Program%20Files/LinkFuse/linkfuse.png"/>"#));
    }

    #[test]
    fn episode_toasts_say_why_and_how_much() {
        use linkfuse_core::backup::{BackupEpisode, BackupEvent, BackupReason};
        let episode = |reason| BackupEpisode {
            since: std::time::SystemTime::now(),
            started: Instant::now(),
            reason,
            home: "Ethernet 2".into(),
            backup: "Ethernet 3".into(),
            backup_bytes_at_start: 0,
        };
        let down = episode_message(&BackupEvent::Started(episode(BackupReason::Down))).1;
        assert_eq!(down, "Using mobile data: Ethernet 2 is down.");
        let bad = episode_message(&BackupEvent::Started(episode(BackupReason::Unreliable))).1;
        assert_eq!(bad, "Using mobile data: Ethernet 2 is unreliable.");
        let end = BackupEvent::Ended {
            episode: episode(BackupReason::Down),
            duration: Duration::from_secs(133),
            backup_bytes: 14 * 1024 * 1024,
        };
        assert_eq!(episode_message(&end).1, "Back on Ethernet 2 after 2 min 13 s. Ethernet 3 used 14.0 MiB.");
    }

    #[test]
    fn unavailable_toast_once_per_episode() {
        let t0 = Instant::now();
        let up = up_on("Ethernet 2", 21);
        let down = TunnelState::Unavailable { since: t0 };
        let mut w = TunnelWatch::default();
        // The first Connecting at start, then up: nothing to say.
        assert_eq!(w.observe(Some(&TunnelState::Connecting), t0), None);
        assert_eq!(w.observe(Some(&up), at(t0, 500)), None);
        // Unavailable: one toast once it has lasted TUNNEL_HOLD, however long it lasts, also
        // through reconnect attempts.
        assert_eq!(w.observe(Some(&down), at(t0, 10_000)), None, "not yet");
        let gone = w.observe(Some(&down), at(t0, 15_000)).expect("a toast");
        assert!(gone.1.contains("unavailable"), "{gone:?}");
        for ms in [16_000, 20_000] {
            assert_eq!(w.observe(Some(&down), at(t0, ms)), None, "{ms}");
        }
        assert_eq!(w.observe(Some(&TunnelState::Connecting), at(t0, 21_000)), None);
        // Up for a moment, then down again: still the same episode.
        assert_eq!(w.observe(Some(&up), at(t0, 22_000)), None);
        assert_eq!(w.observe(Some(&down), at(t0, 23_000)), None);
        // Up for good: one "back" toast, once it has lasted.
        assert_eq!(w.observe(Some(&up), at(t0, 30_000)), None);
        let back = w.observe(Some(&up), at(t0, 33_500)).expect("back");
        assert!(back.1.contains("back"), "{back:?}");
        assert_eq!(w.observe(Some(&up), at(t0, 40_000)), None, "said once");
        // A new episode gets its own pair.
        assert_eq!(w.observe(Some(&down), at(t0, 50_000)), None);
        assert!(w.observe(Some(&down), at(t0, 55_000)).is_some());
        // The mode switched off during an episode: it ends without a word.
        assert_eq!(w.observe(None, at(t0, 56_000)), None);
        assert_eq!(w.observe(Some(&up), at(t0, 60_000)), None);
        assert_eq!(w.observe(Some(&up), at(t0, 70_000)), None);

        // A server that can't be reached from the start is reported too.
        let mut w = TunnelWatch::default();
        assert_eq!(w.observe(Some(&TunnelState::Connecting), t0), None);
        assert_eq!(w.observe(Some(&down), at(t0, 5_000)), None);
        assert!(w.observe(Some(&down), at(t0, 10_000)).is_some());
    }

    #[test]
    fn a_short_outage_says_nothing_and_no_back_either() {
        let t0 = Instant::now();
        let (up, down) = (tunnel_up(), tunnel_down(t0));
        // After a wake: unavailable, then up on the phone half a second later, then on the home
        // line (still up). No toast at all.
        let mut w = TunnelWatch::default();
        assert!(feed(&mut w, t0, 0, 5_000, Some(&up)).is_empty());
        assert!(feed(&mut w, t0, 5_500, 5_500, Some(&down)).is_empty());
        assert!(feed(&mut w, t0, 6_000, 60_000, Some(&up)).is_empty(), "no back for an outage never told");
        // Unavailable for just under TUNNEL_HOLD, then up: nothing.
        let hold = TUNNEL_HOLD.as_millis() as u64;
        assert_eq!(w.observe(Some(&down), at(t0, 100_000)), None);
        assert_eq!(w.observe(Some(&down), at(t0, 100_000 + hold - 1)), None, "one millisecond short");
        assert!(feed(&mut w, t0, 100_000 + hold, 130_000, Some(&up)).is_empty());
        // The next outage counts from its own start, not the old one.
        assert_eq!(w.observe(Some(&down), at(t0, 200_000)), None);
        assert_eq!(w.observe(Some(&down), at(t0, 200_000 + hold - 1)), None);
        assert!(w.observe(Some(&down), at(t0, 200_000 + hold)).is_some(), "exactly TUNNEL_HOLD");
    }

    // ---- tester additions (release polish: B6) ----

    #[test]
    fn the_wake_scenario_says_nothing_even_through_connecting_and_flapping() {
        // After sleep: unavailable for ~4 s with reconnect attempts in between, then up.
        let t0 = Instant::now();
        let (up, down) = (tunnel_up(), tunnel_down(t0));
        let mut w = TunnelWatch::default();
        assert!(feed(&mut w, t0, 0, 3_000, Some(&up)).is_empty());
        let mut said = Vec::new();
        for (i, ms) in (3_500..=7_500u64).step_by(500).enumerate() {
            let state = if i % 2 == 0 { &down } else { &TunnelState::Connecting };
            said.extend(w.observe(Some(state), at(t0, ms)));
        }
        assert!(said.is_empty(), "{said:?}");
        // Up on the phone from 8 s (4.5 s of outage), settled by 11 s: silence, no "back".
        assert!(feed(&mut w, t0, 8_000, 60_000, Some(&up)).is_empty());
        // A new outage afterwards is held again, from its own start.
        assert_eq!(w.observe(Some(&down), at(t0, 70_000)), None);
        assert_eq!(w.observe(Some(&down), at(t0, 74_999)), None);
        assert!(w.observe(Some(&down), at(t0, 75_000)).is_some());
    }

    #[test]
    fn flapping_unavailable_and_connecting_for_a_minute_gives_one_toast_then_one_back() {
        let t0 = Instant::now();
        let (up, down) = (tunnel_up(), tunnel_down(t0));
        let mut w = TunnelWatch::default();
        let mut said = Vec::new();
        let mut ms = 0u64;
        while ms <= 60_000 {
            // The state every half second, Connecting every third one; a blip of Up every 7th.
            let state = match (ms / 500) % 7 {
                0 => &up,
                n if n % 3 == 0 => &TunnelState::Connecting,
                _ => &down,
            };
            said.extend(w.observe(Some(state), at(t0, ms)).map(|m| (ms, m.1)));
            ms += 500;
        }
        let said_down: Vec<_> = said.iter().filter(|s| s.1.contains("unavailable")).collect();
        assert_eq!(said_down.len(), 1, "{said:?}");
        // The blips of Up never last SETTLE, so there is no "back" yet.
        assert!(!said.iter().any(|s| s.1.contains("Tunnel is back")), "{said:?}");
        assert!(said_down[0].0 >= TUNNEL_HOLD.as_millis() as u64, "{said:?}");
        let end = feed(&mut w, t0, 60_500, 80_000, Some(&up));
        assert_eq!(end.len(), 1, "{end:?}");
        assert!(end[0].1.contains("back"), "{end:?}");
    }

    #[test]
    fn an_engine_restart_during_the_hold_forgets_the_episode() {
        // The controller makes a new Watcher at each engine start.
        let t0 = Instant::now();
        let down = tunnel_down(t0);
        let mut w = Watcher::default();
        assert_eq!(w.observe_tunnel(Some(&down), t0), None);
        assert_eq!(w.observe_tunnel(Some(&down), at(t0, 4_000)), None);
        let mut w = Watcher::default();
        assert_eq!(w.observe_tunnel(Some(&down), at(t0, 4_500)), None, "a new episode, held again");
        assert_eq!(w.observe_tunnel(Some(&down), at(t0, 9_000)), None, "4.5 s into it");
        assert!(w.observe_tunnel(Some(&down), at(t0, 9_500)).is_some());
    }

    #[test]
    fn a_long_gap_between_observations_still_tells_an_outage_that_lasted() {
        // The ticks stall (a busy PC): the first Unavailable and the next one are 10 s apart.
        let t0 = Instant::now();
        let down = tunnel_down(t0);
        let mut w = TunnelWatch::default();
        assert_eq!(w.observe(Some(&down), t0), None);
        assert!(w.observe(Some(&down), at(t0, 10_000)).is_some());
        assert_eq!(w.observe(Some(&down), at(t0, 10_500)), None, "once");
    }

    #[test]
    fn a_moment_up_during_the_hold_does_not_restart_it() {
        let t0 = Instant::now();
        let (up, down) = (tunnel_up(), tunnel_down(t0));
        let mut w = TunnelWatch::default();
        assert_eq!(w.observe(Some(&down), t0), None);
        // Up for 2 s (less than SETTLE), then unavailable again: the same episode.
        assert!(feed(&mut w, t0, 1_000, 3_000, Some(&up)).is_empty());
        assert_eq!(w.observe(Some(&TunnelState::Connecting), at(t0, 3_500)), None);
        assert_eq!(w.observe(Some(&down), at(t0, 4_000)), None);
        assert!(w.observe(Some(&down), at(t0, 5_000)).is_some(), "5 s since the episode began");
        // Off during the hold ends the episode: the next one starts over.
        let mut w = TunnelWatch::default();
        assert_eq!(w.observe(Some(&down), t0), None);
        assert_eq!(w.observe(None, at(t0, 4_000)), None);
        assert_eq!(w.observe(Some(&down), at(t0, 5_000)), None, "a new episode");
        assert!(w.observe(Some(&down), at(t0, 10_000)).is_some());
    }

    #[test]
    fn only_the_backed_up_link_leaves_its_toasts_to_the_episode() {
        let home = LinkSnapshot { id: 1, name: "Ethernet 2".into(), data_cap: None, ..snap(true, true, false) };
        let gone = LinkSnapshot { present: false, up: false, ..home.clone() };
        let phone = snap(true, true, false);
        // An episode for Ethernet 2: its toast is the episode's. No episode (say Wi-Fi took over),
        // or an episode about another link: Ethernet 2's own toast as before.
        for (episode_home, toasts) in [(Some("ethernet 2"), 0), (None, 1), (Some("Wi-Fi"), 1)] {
            let mut w = Watcher::default();
            w.set_backup_home(episode_home.map(str::to_string));
            let t0 = Instant::now();
            w.observe(&[home.clone(), phone.clone()], t0);
            w.observe(&[gone.clone(), phone.clone()], at(t0, 1_000));
            let msgs = w.observe(&[gone.clone(), phone.clone()], at(t0, 4_500));
            assert_eq!(msgs.len(), toasts, "episode for {episode_home:?}: {msgs:?}");
        }
    }

    // ---- tester additions (Task 15): the tunnel episode tracker ----

    fn tunnel_up() -> TunnelState {
        up_on("Ethernet 2", 21)
    }

    fn tunnel_down(t0: Instant) -> TunnelState {
        TunnelState::Unavailable { since: t0 }
    }

    /// Feed one state per half second (like the controller's tick) and collect the toasts.
    fn feed(w: &mut TunnelWatch, t0: Instant, from_ms: u64, to_ms: u64, state: Option<&TunnelState>) -> Vec<(u64, String)> {
        let mut out = Vec::new();
        let mut ms = from_ms;
        while ms <= to_ms {
            if let Some((_, text)) = w.observe(state, at(t0, ms)) {
                out.push((ms, text));
            }
            ms += 500;
        }
        out
    }

    #[test]
    fn nothing_is_said_for_a_calm_start() {
        let t0 = Instant::now();
        // Connecting for a long while, then up: no toast at all (the first Connecting at start).
        let mut w = TunnelWatch::default();
        assert!(feed(&mut w, t0, 0, 60_000, Some(&TunnelState::Connecting)).is_empty());
        assert!(feed(&mut w, t0, 60_500, 120_000, Some(&tunnel_up())).is_empty(), "up without an episode");
        // No tunnel client at all (mode Off, or proxy mode): never a toast.
        let mut w = TunnelWatch::default();
        assert!(feed(&mut w, t0, 0, 30_000, None).is_empty());
    }

    #[test]
    fn exactly_one_unavailable_and_one_back_per_episode() {
        let t0 = Instant::now();
        let (up, down) = (tunnel_up(), tunnel_down(t0));
        let mut w = TunnelWatch::default();
        assert!(feed(&mut w, t0, 0, 5_000, Some(&up)).is_empty());
        // Unavailable for ten minutes: one toast, TUNNEL_HOLD after the first observation.
        let said = feed(&mut w, t0, 5_500, 605_500, Some(&down));
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, 5_500 + TUNNEL_HOLD.as_millis() as u64);
        assert!(said[0].1.contains("unavailable"), "{said:?}");
        // Up for good: one "back", exactly SETTLE after the first Up observation.
        let said = feed(&mut w, t0, 606_000, 700_000, Some(&up));
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, 606_000 + SETTLE.as_millis() as u64);
        assert!(said[0].1.starts_with("Tunnel is back"), "{said:?}");
        // The next episode has its own pair.
        let said = feed(&mut w, t0, 700_500, 710_000, Some(&down));
        assert_eq!(said.len(), 1, "{said:?}");
        let said = feed(&mut w, t0, 710_500, 720_000, Some(&up));
        assert_eq!(said.len(), 1, "{said:?}");
    }

    /// Unavailable from `start` until the user is told; returns when that was.
    fn tell_unavailable(w: &mut TunnelWatch, start: Instant) -> Instant {
        let down = tunnel_down(start);
        assert_eq!(w.observe(Some(&down), start), None, "held at first");
        let told = start + TUNNEL_HOLD;
        assert!(w.observe(Some(&down), told).is_some(), "told after TUNNEL_HOLD");
        told
    }

    #[test]
    fn back_waits_for_the_settle_time_to_the_millisecond() {
        let up = tunnel_up();
        let mut w = TunnelWatch::default();
        let t0 = tell_unavailable(&mut w, Instant::now());
        assert_eq!(w.observe(Some(&up), at(t0, 1_000)), None);
        let just_short = SETTLE.as_millis() as u64 - 1;
        assert_eq!(w.observe(Some(&up), at(t0, 1_000 + just_short)), None, "one millisecond short");
        assert!(w.observe(Some(&up), at(t0, 1_000 + just_short + 1)).is_some(), "exactly SETTLE");
    }

    #[test]
    fn flapping_stays_one_episode() {
        let t0 = Instant::now();
        let (up, down) = (tunnel_up(), tunnel_down(t0));
        let mut w = TunnelWatch::default();
        let mut toasts = 0;
        let mut ms = 0;
        // Down, up for 1 s, down, connecting, up for 2 s ... forty times: never up for SETTLE.
        for _ in 0..40 {
            for (state, len) in [(&down, 1_000), (&up, 1_000), (&down, 500), (&TunnelState::Connecting, 500), (&up, 2_000)] {
                for _ in 0..(len / 500) {
                    toasts += usize::from(w.observe(Some(state), at(t0, ms)).is_some());
                    ms += 500;
                }
            }
        }
        assert_eq!(toasts, 1, "only the first Unavailable is told");
        // Then it stays up: one "back".
        let said = feed(&mut w, t0, ms, ms + 10_000, Some(&up));
        assert_eq!(said.len(), 1, "{said:?}");
    }

    #[test]
    fn connecting_in_between_restarts_the_settle_time() {
        let up = tunnel_up();
        let mut w = TunnelWatch::default();
        let t0 = tell_unavailable(&mut w, Instant::now());
        assert_eq!(w.observe(Some(&up), at(t0, 1_000)), None);
        assert_eq!(w.observe(Some(&up), at(t0, 3_500)), None, "2.5 s up");
        assert_eq!(w.observe(Some(&TunnelState::Connecting), at(t0, 3_800)), None);
        assert_eq!(w.observe(Some(&up), at(t0, 4_000)), None);
        assert_eq!(w.observe(Some(&up), at(t0, 6_900)), None, "2.9 s since it came up again");
        assert!(w.observe(Some(&up), at(t0, 7_000)).is_some());
    }

    #[test]
    fn switching_the_tunnel_off_ends_an_episode_without_a_word() {
        let up = tunnel_up();
        let mut w = TunnelWatch::default();
        let t0 = tell_unavailable(&mut w, Instant::now());
        assert_eq!(w.observe(None, at(t0, 500)), None);
        // On again and up: no "back" for an episode that ended silently.
        assert!(feed(&mut w, t0, 1_000, 30_000, Some(&up)).is_empty());
        // Unavailable after that is a new episode and is told.
        tell_unavailable(&mut w, at(t0, 31_000));
        // Off while up (the user chose Off): nothing, and nothing pending afterwards.
        let mut w = TunnelWatch::default();
        assert!(feed(&mut w, t0, 0, 10_000, Some(&up)).is_empty());
        assert_eq!(w.observe(None, at(t0, 10_500)), None);
        assert!(feed(&mut w, t0, 11_000, 30_000, Some(&up)).is_empty());
    }

    #[test]
    fn a_new_watcher_after_an_engine_restart_starts_a_clean_episode() {
        // The controller makes a new Watcher at every start, restart and when notifications go on.
        let t0 = Instant::now();
        let (up, down) = (tunnel_up(), tunnel_down(t0));
        let mut w = Watcher::default();
        assert_eq!(w.observe_tunnel(Some(&down), t0), None);
        assert!(w.observe_tunnel(Some(&down), at(t0, 5_000)).is_some());
        assert_eq!(w.observe_tunnel(Some(&down), at(t0, 5_500)), None);
        // Restart in the middle of the episode: the old episode is forgotten, with no stale "back".
        let mut w = Watcher::default();
        assert_eq!(w.observe_tunnel(Some(&TunnelState::Connecting), at(t0, 1_000)), None);
        assert_eq!(w.observe_tunnel(Some(&up), at(t0, 2_000)), None);
        assert_eq!(w.observe_tunnel(Some(&up), at(t0, 20_000)), None, "no back without an episode");
        // The server is still unreachable after the restart: it is told again (a new episode).
        let mut w = Watcher::default();
        assert_eq!(w.observe_tunnel(Some(&TunnelState::Connecting), at(t0, 1_000)), None);
        assert_eq!(w.observe_tunnel(Some(&down), at(t0, 6_000)), None);
        assert!(w.observe_tunnel(Some(&down), at(t0, 11_000)).is_some());
    }

    #[test]
    fn the_tunnel_and_the_links_are_told_apart() {
        let t0 = Instant::now();
        let mut w = Watcher::default();
        // A link going down says nothing about the tunnel, and the other way round.
        w.observe(&[snap(true, true, false)], t0);
        assert_eq!(w.observe_tunnel(Some(&tunnel_down(t0)), at(t0, 500)), None, "held");
        let msgs = w.observe(&[snap(true, false, false)], at(t0, 4_500));
        assert!(msgs.is_empty(), "the link had been up at 0 and is down since 4.5 s: not settled");
        let msgs = w.observe(&[snap(true, false, false)], at(t0, 8_000));
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].1.contains("Phone stopped working"));
        assert_eq!(w.observe_tunnel(Some(&tunnel_down(t0)), at(t0, 5_500)).map(|m| m.0), Some("LinkFuse".to_string()));
        assert_eq!(w.observe_tunnel(Some(&tunnel_down(t0)), at(t0, 9_000)), None, "told once");
    }

    #[test]
    fn a_clock_that_goes_back_does_not_panic_or_toast() {
        let start = Instant::now() + Duration::from_secs(100);
        let (up, down) = (tunnel_up(), tunnel_down(start));
        // Back in time during the hold: still held.
        let mut w = TunnelWatch::default();
        assert_eq!(w.observe(Some(&down), start), None);
        assert_eq!(w.observe(Some(&down), start - Duration::from_secs(50)), None);
        let mut w = TunnelWatch::default();
        let t0 = tell_unavailable(&mut w, start);
        assert_eq!(w.observe(Some(&up), t0), None);
        assert_eq!(w.observe(Some(&up), t0 - Duration::from_secs(50)), None);
    }

    #[test]
    fn the_tunnel_toasts_say_what_to_expect() {
        let t0 = Instant::now();
        let mut w = TunnelWatch::default();
        w.observe(Some(&tunnel_down(t0)), t0);
        let (title, text) = w.observe(Some(&tunnel_down(t0)), at(t0, 5_000)).expect("toast");
        assert_eq!(title, "LinkFuse");
        assert_eq!(
            text,
            "The tunnel to your server is unavailable. New connections use your connections directly until it is back."
        );
        w.observe(Some(&tunnel_up()), at(t0, 5_500));
        let (title, text) = w.observe(Some(&tunnel_up()), at(t0, 9_000)).expect("back");
        assert_eq!((title.as_str(), text.as_str()), ("LinkFuse", "Tunnel is back. New connections use your server again."));
        assert!(!text.contains("  ") && !xml_escape_changes(&text), "{text}");
    }

    fn xml_escape_changes(text: &str) -> bool {
        xml_escape(text) != text
    }
}
