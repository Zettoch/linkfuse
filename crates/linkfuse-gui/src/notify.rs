//! Windows notifications: a link stopped working, came back, or reached its daily cap.
//!
//! [`Watcher`] turns the twice-a-second link snapshots into messages. A change must last
//! [`SETTLE`] before it's reported, so a link that blips for a moment doesn't cause pop-ups, and
//! the start-up checks (links are "checking" until their first probe) are never reported.
//! [`Toasts`] shows the messages on a background thread.

use linkfuse_core::{LinkSnapshot, names};
use linkfuse_core::backup::{BackupEvent, BackupReason};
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
}

impl Watcher {
    /// See the `backup_home` field.
    pub fn set_backup_home(&mut self, home: Option<String>) {
        self.backup_home = home;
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
}
