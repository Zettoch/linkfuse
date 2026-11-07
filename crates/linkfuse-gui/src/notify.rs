//! Windows notifications: a link stopped working, came back, or reached its daily cap.
//!
//! [`Watcher`] turns the twice-a-second link snapshots into messages. A change must last
//! [`SETTLE`] before it's reported, so a link that blips for a moment doesn't cause pop-ups, and
//! the start-up checks (links are "checking" until their first probe) are never reported.
//! [`Toasts`] shows the messages on a background thread.

use linkfuse_core::LinkSnapshot;
use linkfuse_engine::format::mib;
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
}

impl Watcher {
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
                    if let Some(msg) = message(&s.name, shown, state, s.data_cap) {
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
                let mut registered = false;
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

fn toast_xml(title: &str, text: &str) -> String {
    format!(
        r#"<toast><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual></toast>"#,
        xml_escape(title),
        xml_escape(text)
    )
}

#[cfg(windows)]
mod sys {
    use super::toast_xml;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
    use windows::core::HSTRING;

    /// LinkFuse's app id for notifications, registered under the user's own registry hive.
    const APP_ID: &str = "LinkFuse.LinkFuse";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    /// Register the app id with the name (and icon) Windows shows on notifications (once per
    /// run; harmless to repeat). Uses the system's own reg.exe with fixed arguments.
    pub fn register() -> bool {
        let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let reg = root.join("System32").join("reg.exe");
        let key = format!(r"HKCU\Software\Classes\AppUserModelId\{APP_ID}");
        let set = |value: &str, data: &str| {
            std::process::Command::new(&reg)
                .args(["add", &key, "/v", value, "/t", "REG_SZ", "/d", data, "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        let named = set("DisplayName", "LinkFuse");
        // The icon: linkfuse.png next to the program, when it was installed with it.
        let icon = std::env::current_exe().ok().and_then(|exe| Some(exe.parent()?.join("linkfuse.png")));
        if let Some(png) = icon.filter(|p| p.is_file())
            && !set("IconUri", &png.display().to_string())
        {
            tracing::warn!("could not register LinkFuse's icon for Windows notifications");
        }
        named
    }

    pub fn show(title: &str, text: &str) -> windows::core::Result<()> {
        let doc = XmlDocument::new()?;
        doc.LoadXml(&HSTRING::from(toast_xml(title, text)))?;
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
        let xml = toast_xml("LinkFuse", "Wi-Fi <5GHz> & \"home\"");
        assert!(xml.contains("Wi-Fi &lt;5GHz&gt; &amp; &quot;home&quot;"));
        assert!(!xml.contains("<5GHz>"));
    }
}
