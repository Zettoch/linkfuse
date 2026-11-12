//! The Overview screen: the power button with LinkFuse's state and combined speed, then a card
//! per connection.

use super::LinkFuseApp;
use crate::charts::{self, Series};
use crate::controller::{Phase, RunInfo, lock};
use crate::history::Rate;
use crate::theme::{self, *};
use crate::widgets::{self, Power, Tone};
use eframe::egui::{Align, Color32, Id, Layout, Rect, RichText, Sense, Ui, pos2, vec2};
use linkfuse_core::backup::{BackupEpisode, BackupReason};
use linkfuse_core::config::DataSaver;
use linkfuse_core::{LinkSnapshot, clock, names, publicip};
use linkfuse_engine::format::{human_bytes, human_rate, latency_text, mib, state_text};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// What the Overview shows, copied out of the shared state so it isn't locked while drawing.
struct View {
    phase: Phase,
    error: Option<String>,
    info: Option<RunInfo>,
    links: Vec<LinkSnapshot>,
    game_link: Option<usize>,
    /// A cap may belong to a phone that has a new name, but which one isn't clear.
    cap_unclear: Option<String>,
    /// Each link's recent speeds (same order as `links`), oldest first.
    rates: Vec<Vec<Rate>>,
    last_sample: Option<Instant>,
    /// Use of this month's finished days per connection (names as in the history file).
    month_saved: BTreeMap<String, u64>,
    /// "backup" mode: the backup is in use now.
    backup: Option<BackupEpisode>,
}

impl View {
    fn take(app: &LinkFuseApp) -> Self {
        let s = lock(&app.shared);
        let links: Vec<LinkSnapshot> = s.status.as_ref().map(|st| st.links.clone()).unwrap_or_default();
        let rates = links.iter().map(|l| s.history.rates(l.id).collect()).collect();
        Self {
            phase: s.phase,
            error: s.error.clone(),
            info: s.info.clone(),
            game_link: s.status.as_ref().and_then(|st| st.game_link),
            cap_unclear: s.status.as_ref().and_then(|st| st.cap_unclear.clone()),
            links,
            rates,
            last_sample: s.history.last_sample(),
            month_saved: s.status.as_ref().map(|st| st.month_saved.clone()).unwrap_or_default(),
            backup: s.status.as_ref().and_then(|st| st.backup.clone()),
        }
    }

    fn game_mode(&self) -> bool {
        self.info.as_ref().is_some_and(|i| i.system && i.config.game.enabled)
    }

    /// When the connections that have a daily cap are used.
    fn data_saver(&self) -> DataSaver {
        self.info.as_ref().map_or(DataSaver::Off, |i| i.config.links.data_saver)
    }

    /// The newest combined speed.
    fn total(&self) -> Rate {
        self.rates.iter().filter_map(|r| r.last()).fold(Rate::default(), |a, r| Rate { down: a.down + r.down, up: a.up + r.up })
    }
}

/// The big line and the one under it.
fn headline(v: &View) -> (&'static str, String) {
    match v.phase {
        Phase::Running => {
            let present = v.links.iter().filter(|l| l.present).count();
            let up = v.links.iter().filter(|l| l.present && l.up).count();
            let how = if v.info.as_ref().is_some_and(|i| i.system) {
                "every app's traffic goes through LinkFuse".to_string()
            } else {
                let listening = v.info.as_ref().map(|i| i.listening.join(" · ")).unwrap_or_default();
                format!("apps set to use the proxy ({listening})")
            };
            ("LinkFuse is on", format!("{up} of {present} connections up · {how}"))
        }
        Phase::Starting => ("Starting…", "Finding your connections and checking them.".into()),
        Phase::Stopping => ("Stopping…", "Removing LinkFuse's routes and virtual adapter.".into()),
        Phase::Stopped if v.error.is_some() => ("LinkFuse couldn't start", "See why below, then try again.".into()),
        Phase::Stopped => ("LinkFuse is off", "Your connections work separately. Press the button to combine them.".into()),
    }
}

/// A connection's state as a word, its colour, and whether it's still being checked.
fn link_state(s: &LinkSnapshot) -> (&'static str, Color32, bool) {
    match state_text(s) {
        "UP" => ("Up", GREEN, false),
        "CAPPED" => ("Capped", AMBER, false),
        "GONE" => ("Disconnected", TEXT_DIM, false),
        _ if s.rtt_ms.is_none() && s.latency.is_none() => ("Checking", AMBER, true),
        _ => ("Down", RED, false),
    }
}

/// A speed that eases to new values; `down` picks the arrow.
fn speed(ui: &mut Ui, id: Id, bytes_per_sec: f64, down: bool, color: Color32, size: f32) {
    let shown = ui.ctx().animate_value_with_time(id, bytes_per_sec as f32, 0.4);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let (rect, _) = ui.allocate_exact_size(vec2(size * 0.55, size), Sense::hover());
        widgets::arrow(ui.painter(), rect.center(), down, size * 0.5, color);
        ui.label(RichText::new(human_rate(f64::from(shown))).font(semibold(size)).color(TEXT));
    });
}

impl LinkFuseApp {
    pub(super) fn overview_ui(&mut self, ui: &mut Ui, _phase: Phase) {
        let v = View::take(self);
        widgets::centred(ui, MAX_CONTENT, |ui| {
            self.hero(ui, &v);
            ui.add_space(GAP * 1.5);
            if v.links.is_empty() {
                self.resting(ui, &v);
            } else {
                connections(ui, &v, self.screen_since);
            }
        });
        if v.phase == Phase::Running {
            // The graphs scroll smoothly between samples.
            ui.ctx().request_repaint_after(Duration::from_millis(33));
        }
    }

    /// The top card: power button, state, mode, and while running the combined speed and graph.
    fn hero(&mut self, ui: &mut Ui, v: &View) {
        widgets::card(ui, Id::unique("hero"), |ui| {
            ui.horizontal(|ui| {
                let power = match v.phase {
                    Phase::Running => Power::On,
                    Phase::Stopped => Power::Off,
                    Phase::Starting | Phase::Stopping => Power::Busy,
                };
                let label = if v.phase == Phase::Running { "Stop LinkFuse" } else { "Start LinkFuse" };
                let pressed = widgets::power_button(ui, power, label).on_hover_text(label).clicked();
                if pressed {
                    self.start_or_stop(v.phase);
                }
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.add_space(4.0);
                    let (title, detail) = headline(v);
                    ui.label(RichText::new(title).font(semibold(22.0)).color(TEXT));
                    ui.label(RichText::new(detail).color(TEXT_DIM));
                    ui.add_space(6.0);
                    let enabled = v.phase == Phase::Stopped;
                    let mut system = self.system;
                    let modes = [(true, "Whole system"), (false, "Proxy only")];
                    if widgets::segmented(ui, Id::unique("mode"), &modes, &mut system, enabled) {
                        self.system = system;
                    }
                    let hint = match (enabled, system) {
                        (false, _) => "Stop LinkFuse to change the mode.",
                        (true, true) => "Every app, without proxy settings. Needs administrator rights.",
                        (true, false) => "Only apps set to use LinkFuse's local proxy. No administrator rights needed.",
                    };
                    ui.label(RichText::new(hint).small().color(TEXT_FAINT));
                });
            });
            if let Some(err) = &v.error {
                ui.add_space(GAP);
                widgets::banner(ui, Tone::Error, err, 1.0);
            }
            if v.phase == Phase::Running && !v.links.is_empty() {
                ui.add_space(GAP + 4.0);
                self.totals(ui, v);
            }
        });
    }

    /// Combined download and upload, how many links are up, and the fused graph.
    fn totals(&self, ui: &mut Ui, v: &View) {
        let total = v.total();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 28.0;
            ui.vertical(|ui| {
                widgets::section_label(ui, "Download");
                speed(ui, Id::unique("total-down"), total.down, true, CYAN, 24.0);
            });
            ui.vertical(|ui| {
                widgets::section_label(ui, "Upload");
                speed(ui, Id::unique("total-up"), total.up, false, MINT, 24.0);
            });
            if v.game_mode()
                && let Some(game) = v.links.iter().find(|l| Some(l.id) == v.game_link)
            {
                ui.vertical(|ui| {
                    widgets::section_label(ui, "Game traffic");
                    ui.add_space(4.0);
                    ui.label(RichText::new(&game.name).font(semibold(16.0)).color(AMBER));
                });
            }
        });
        ui.add_space(10.0);
        let series: Vec<Series<'_>> =
            v.rates.iter().enumerate().map(|(i, r)| Series { color: theme::series(i), rates: r }).collect();
        charts::fuse_chart(ui, 150.0, &series, charts::scroll(v.last_sample));
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 16.0;
            for (i, l) in v.links.iter().enumerate() {
                widgets::legend(ui, &format!("{} download", l.name), theme::series(i));
            }
            widgets::legend(ui, "Upload (all)", MINT);
        });
    }

    /// The screen's lower half while LinkFuse is off or starting: the mark, quietly.
    fn resting(&self, ui: &mut Ui, v: &View) {
        ui.add_space(24.0);
        ui.vertical_centered(|ui| {
            let breathe = if v.phase == Phase::Starting { 0.5 + 0.5 * (widgets::pulse_phase(ui, 1.6) * std::f32::consts::TAU).sin() } else { 0.0 };
            let (rect, _) = ui.allocate_exact_size(vec2(88.0, 88.0), Sense::hover());
            let tint = theme::mix(LINE_STRONG, CYAN, breathe * 0.6);
            ui.painter().image(self.mark.id(), rect, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), tint);
            ui.add_space(8.0);
            let (line, sub) = match v.phase {
                Phase::Starting => ("Getting ready…", "Your connections will appear here in a moment."),
                _ => ("Ready to combine your connections", "Press the power button to use all of them at once."),
            };
            ui.label(RichText::new(line).font(semibold(16.0)).color(TEXT_DIM));
            ui.label(RichText::new(sub).color(TEXT_FAINT));
        });
    }
}

/// A card per connection, two per row when there's room, and any warnings under them.
fn connections(ui: &mut Ui, v: &View, since: Instant) {
    widgets::section_label(ui, "Connections");
    ui.add_space(2.0);
    let cols = if ui.available_width() >= 720.0 { 2 } else { 1 };
    let shift = charts::scroll(v.last_sample);
    let indices: Vec<usize> = (0..v.links.len()).collect();
    for row in indices.chunks(cols) {
        ui.spacing_mut().item_spacing.x = GAP;
        ui.columns(cols, |columns| {
            for (col, &i) in row.iter().enumerate() {
                link_card(&mut columns[col], v, i, since, shift);
            }
        });
        ui.add_space(GAP - 8.0);
    }
    if let Some(e) = &v.backup {
        let now = clock::now_local();
        widgets::banner(ui, Tone::Warning, &backup_banner(e, (now.hour, now.minute), e.started.elapsed()), 1.0);
        ui.add_space(8.0);
    } else if v.data_saver() == DataSaver::Backup
        && let Some(text) = leftover_text(&v.links)
    {
        widgets::banner(ui, Tone::Info, &text, 1.0);
        ui.add_space(8.0);
    }
    for s in v.links.iter().filter(|s| s.present && s.capped) {
        let text = format!(
            "{} reached its daily cap ({} MiB). It's used only if your other connections go down; the count \
             starts again at midnight.",
            s.name,
            s.data_cap.map(mib).unwrap_or(0)
        );
        widgets::banner(ui, Tone::Warning, &text, 1.0);
        ui.add_space(8.0);
    }
    if let Some(text) = &v.cap_unclear {
        widgets::banner(ui, Tone::Warning, text, 1.0);
        ui.add_space(8.0);
    }
    for w in publicip::shared_line_warnings(&v.links) {
        let text = w.split_whitespace().collect::<Vec<_>>().join(" ");
        widgets::banner(ui, Tone::Info, text.trim_start_matches("Note: "), 1.0);
        ui.add_space(8.0);
    }
}

fn link_card(ui: &mut Ui, v: &View, i: usize, since: Instant, shift: f32) {
    let s = &v.links[i];
    let color = theme::series(i);
    let appear = widgets::appear(ui, since, 0.06 + 0.07 * i as f32, 0.32);
    ui.scope(|ui| {
        ui.multiply_opacity(appear);
        widgets::card(ui, Id::unique(("link", s.id)), |ui| {
            ui.horizontal(|ui| {
                let (dot, _) = ui.allocate_exact_size(vec2(10.0, 22.0), Sense::hover());
                ui.painter().circle_filled(dot.center(), 4.5, color);
                ui.label(RichText::new(&s.name).font(semibold(15.5)).color(TEXT));
                widgets::pill(ui, &s.kind.to_string(), TEXT_DIM, false, false);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let (word, c, checking) = link_state(s);
                    widgets::pill(ui, word, c, true, checking);
                    if v.game_mode() && v.game_link == Some(s.id) {
                        widgets::pill(ui, "Game", AMBER, false, false)
                            .on_hover_text("Game traffic uses this connection: lowest, steadiest latency.");
                    }
                });
            });
            ui.add_space(4.0);
            let now = v.rates[i].last().copied().unwrap_or_default();
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 18.0;
                speed(ui, Id::unique(("down", s.id)), now.down, true, color, 17.0);
                speed(ui, Id::unique(("up", s.id)), now.up, false, TEXT_DIM, 14.0);
            });
            ui.add_space(4.0);
            charts::sparkline(ui, 54.0, color, &v.rates[i], shift);
            ui.add_space(6.0);
            let weight = if s.weight_manual { "fixed" } else { "auto" };
            detail_row(ui, &[
                ("Latency", latency_text(s)),
                ("Weight", format!("{} · {weight}", s.weight)),
                ("Open", s.active.to_string()),
            ]);
            detail_row(ui, &[("Public IP", s.public_ip.map_or_else(|| "checking…".into(), |ip| ip.to_string()))]);
            ui.add_space(4.0);
            let month = ("This month", human_bytes(month_used(&v.month_saved, &s.name, s.used_today)));
            match s.data_cap {
                Some(cap) if cap > 0 => {
                    let frac = (s.used_today as f64 / cap as f64) as f32;
                    let today = format!("{} of {} MiB ({:.0}%)", mib(s.used_today), mib(cap), frac.min(1.0) * 100.0);
                    detail_row(ui, &[("Today", today), month]);
                    widgets::progress(ui, Id::unique(("cap", s.id)), frac, if s.capped { AMBER } else { color });
                    // Says why a working connection may carry nothing.
                    let why = match v.data_saver() {
                        DataSaver::Backup => Some("used only while your other connections are down or unreliable"),
                        DataSaver::WhenFull => Some("used only while your other connections are down, unreliable or busy"),
                        DataSaver::Off => None,
                    };
                    if let Some(why) = why.filter(|_| !s.capped) {
                        detail_row(ui, &[("Mobile data", why.into())]);
                    }
                }
                _ => detail_row(ui, &[("Today", human_bytes(s.used_today)), month]),
            }
        });
    });
}

/// "Using the backup since 21:04: Ethernet 2 is down." `now`: local (hour, minute);
/// `elapsed`: how long ago the episode started.
fn backup_banner(e: &BackupEpisode, now: (u8, u8), elapsed: Duration) -> String {
    let now_min = i64::from(now.0) * 60 + i64::from(now.1);
    let ago = i64::try_from(elapsed.as_secs() / 60).unwrap_or(0);
    let start = (now_min - ago).rem_euclid(24 * 60);
    let why = match e.reason {
        BackupReason::Down => "down",
        BackupReason::Unreliable => "unreliable",
    };
    format!("Using the backup since {:02}:{:02}: {} is {why}.", start / 60, start % 60, e.home)
}

/// After a backup episode: connections opened over a link with a cap stay there until they
/// close. Says so while a link without a cap works again.
fn leftover_text(links: &[LinkSnapshot]) -> Option<String> {
    let home = links.iter().find(|l| l.present && l.up && !l.degraded && l.data_cap.is_none())?;
    let phone = links.iter().find(|l| l.present && l.data_cap.is_some() && l.active > 0)?;
    Some(format!("{} connections still on {}. New ones use {}.", phone.active, phone.name, home.name))
}

/// A connection's use this month: its saved days (`saved`, names matched without regard to case,
/// as the history file may spell them differently) plus today's count.
fn month_used(saved: &BTreeMap<String, u64>, name: &str, used_today: u64) -> u64 {
    saved.iter().filter(|(n, _)| names::same(n, name)).fold(used_today, |sum, (_, b)| sum.saturating_add(*b))
}

/// Small "Label value" pairs on one line.
fn detail_row(ui: &mut Ui, items: &[(&str, String)]) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        for (k, (label, value)) in items.iter().enumerate() {
            if k > 0 {
                ui.label(RichText::new("  ·  ").small().color(LINE_STRONG));
            }
            ui.label(RichText::new(*label).small().color(TEXT_FAINT));
            ui.label(RichText::new(value).small().color(TEXT_DIM));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use linkfuse_core::LinkKind;

    fn snap(present: bool, up: bool, capped: bool, rtt: Option<u32>) -> LinkSnapshot {
        LinkSnapshot {
            id: 0,
            name: "Ethernet 3".into(),
            kind: LinkKind::Usb,
            v4: None,
            v6: None,
            weight: 1,
            weight_manual: false,
            present,
            up,
            rtt_ms: rtt,
            latency: None,
            active: 0,
            total: 0,
            bytes_up: 0,
            bytes_down: 0,
            peak_bps: 0,
            public_ip: None,
            used_today: 0,
            data_cap: None,
            capped,
            degraded: false,
        }
    }

    #[test]
    fn connection_states_read_plainly() {
        assert_eq!(link_state(&snap(true, true, false, Some(20))).0, "Up");
        assert_eq!(link_state(&snap(true, true, true, Some(20))).0, "Capped");
        assert_eq!(link_state(&snap(false, false, false, None)).0, "Disconnected");
        let (word, _, checking) = link_state(&snap(true, false, false, None));
        assert_eq!((word, checking), ("Checking", true), "no answer yet: still checking");
        assert_eq!(link_state(&snap(true, false, false, Some(900))).0, "Down");
    }

    #[test]
    fn headlines() {
        let mut v = View { phase: Phase::Stopped, error: None, info: None, links: vec![], game_link: None, cap_unclear: None, rates: vec![], last_sample: None, month_saved: BTreeMap::new(), backup: None };
        assert_eq!(headline(&v).0, "LinkFuse is off");
        v.error = Some("no usable internet connection found".into());
        assert_eq!(headline(&v).0, "LinkFuse couldn't start");
        v.phase = Phase::Starting;
        assert_eq!(headline(&v).0, "Starting…");
    }

    #[test]
    fn this_month_adds_saved_days_to_today() {
        let saved: BTreeMap<String, u64> =
            [("Ethernet 3".to_string(), 1_000), ("ETHERNET 3".to_string(), 20), ("Wi-Fi".to_string(), 7)].into();
        assert_eq!(month_used(&saved, "ethernet 3", 5), 1_025, "every spelling counts, case ignored");
        assert_eq!(month_used(&saved, "Wi-Fi", 0), 7);
        assert_eq!(month_used(&saved, "Ethernet 4", 300), 300, "nothing saved yet: just today");
        assert_eq!(month_used(&BTreeMap::new(), "Wi-Fi", 0), 0);
        let huge: BTreeMap<String, u64> = [("a".to_string(), u64::MAX)].into();
        assert_eq!(month_used(&huge, "A", 1), u64::MAX, "no overflow");
    }

    #[test]
    fn backup_banner_says_since_when_and_why() {
        use linkfuse_core::backup::{BackupEpisode, BackupReason};
        let e = |reason| BackupEpisode {
            since: std::time::SystemTime::now(),
            started: Instant::now(),
            reason,
            home: "Ethernet 2".into(),
            backup: "Ethernet 3".into(),
            backup_bytes_at_start: 0,
        };
        // It is 21:10 and the episode started 6 minutes ago.
        let six_min = Duration::from_secs(6 * 60);
        assert_eq!(backup_banner(&e(BackupReason::Down), (21, 10), six_min), "Using the backup since 21:04: Ethernet 2 is down.");
        assert_eq!(
            backup_banner(&e(BackupReason::Unreliable), (0, 3), six_min),
            "Using the backup since 23:57: Ethernet 2 is unreliable.",
            "across midnight"
        );
    }

    #[test]
    fn connections_left_on_the_phone_are_mentioned_after_the_backup() {
        let home = LinkSnapshot { name: "Ethernet 2".into(), data_cap: None, ..snap(true, true, false, Some(10)) };
        let phone =
            LinkSnapshot { id: 1, name: "Ethernet 3".into(), data_cap: Some(1 << 30), active: 4, ..snap(true, true, false, Some(40)) };
        let links = [home.clone(), phone.clone()];
        assert_eq!(leftover_text(&links).as_deref(), Some("4 connections still on Ethernet 3. New ones use Ethernet 2."));
        let none_left = [home.clone(), LinkSnapshot { active: 0, ..phone.clone() }];
        assert_eq!(leftover_text(&none_left), None);
        let home_down = [LinkSnapshot { up: false, ..home }, phone];
        assert_eq!(leftover_text(&home_down), None, "the phone is the only way now");
    }
}
