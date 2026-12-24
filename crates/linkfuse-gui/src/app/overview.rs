//! The Overview screen: the power button with LinkFuse's state and combined speed, the tunnel
//! to the user's server (when it is set up), then a card per connection.

use super::LinkFuseApp;
use super::tunnel_card::{problem_text, sentence, server_notice};
use crate::charts::{self, Series};
use crate::controller::{Phase, RunInfo, lock};
use crate::history::Rate;
use crate::theme::{self, *};
use crate::widgets::{self, Power, Tone};
use eframe::egui::{Align, Color32, Id, Layout, Rect, RichText, Sense, Ui, pos2, vec2};
use linkfuse_core::backup::{BackupEpisode, BackupReason};
use linkfuse_core::config::DataSaver;
use linkfuse_core::config::TunnelMode;
use linkfuse_core::{LinkSnapshot, clock, names, publicip};
use linkfuse_engine::format::{human_bytes, human_rate, latency_text, mib, state_text};
use linkfuse_engine::{TunnelState, TunnelStatus};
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
    /// A Windows setting of an adapter sends connections out over the wrong adapter.
    host_notice: Option<String>,
    /// Each link's recent speeds (same order as `links`), oldest first.
    rates: Vec<Vec<Rate>>,
    last_sample: Option<Instant>,
    /// Use of this month's finished days per connection (names as in the history file).
    month_saved: BTreeMap<String, u64>,
    /// "backup" mode: the backup is in use now.
    backup: Option<BackupEpisode>,
    /// The tunnel, while whole-system mode runs with it set up.
    tunnel: Option<TunnelStatus>,
    /// Why the tunnel doesn't run: found at start, or by the last tunnel change.
    tunnel_problem: Option<String>,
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
            host_notice: s.status.as_ref().and_then(|st| st.host_notice.clone()),
            links,
            rates,
            last_sample: s.history.last_sample(),
            month_saved: s.status.as_ref().map(|st| st.month_saved.clone()).unwrap_or_default(),
            backup: s.status.as_ref().and_then(|st| st.backup.clone()),
            tunnel: s.status.as_ref().and_then(|st| st.tunnel.clone()),
            tunnel_problem: s.tunnel_problem.clone(),
        }
    }

    fn game_mode(&self) -> bool {
        self.info.as_ref().is_some_and(|i| i.system && i.config.game.enabled)
    }

    /// When the connections that have a daily cap are used.
    fn data_saver(&self) -> DataSaver {
        self.info.as_ref().map_or(DataSaver::Off, |i| i.config.links.data_saver)
    }

    /// Whole-system mode runs paired with a mode other than Off, but without the tunnel (it
    /// could not start: this PC's key is missing or damaged, or the adapter refused it).
    fn tunnel_missing(&self) -> bool {
        self.phase == Phase::Running && self.tunnel.is_none() && self.tunnel_wanted()
    }

    /// Bonding is on in the running settings.
    fn bonding_on(&self) -> bool {
        self.info.as_ref().is_some_and(|i| i.config.bonding.enabled)
    }

    /// Bonding or send twice is on: the server notice matters (see `tunnel_card::server_notice`).
    fn wants_server_features(&self) -> bool {
        self.info.as_ref().is_some_and(|i| i.config.bonding.enabled || i.config.games.send_twice)
    }

    /// Whole-system mode runs paired with a mode other than Off: the tunnel should run.
    fn tunnel_wanted(&self) -> bool {
        self.info.as_ref().is_some_and(|i| i.system && i.config.tunnel.effective_mode() != TunnelMode::Off)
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

/// The tunnel's line: which link carries it, or why it doesn't run. `None`: no tunnel client
/// runs (the mode is Off).
fn tunnel_text(state: Option<&TunnelState>) -> String {
    match state {
        Some(TunnelState::Up { path, rtt_ms: 0, .. }) => format!("Tunnel: via {path}"),
        Some(TunnelState::Up { path, rtt_ms, .. }) => format!("Tunnel: via {path}, {rtt_ms} ms"),
        Some(TunnelState::Connecting) => "Tunnel: connecting…".into(),
        Some(TunnelState::Unavailable { .. }) => "Tunnel unavailable: using your connections directly".into(),
        None => "Tunnel: off".into(),
    }
}

/// The tunnel's state as a word, its colour, and whether it's still connecting.
fn tunnel_pill(state: Option<&TunnelState>) -> (&'static str, Color32, bool) {
    match state {
        Some(TunnelState::Up { .. }) => ("Up", GREEN, false),
        Some(TunnelState::Connecting) => ("Connecting", AMBER, true),
        Some(TunnelState::Unavailable { .. }) => ("Unavailable", RED, false),
        None => ("Off", TEXT_DIM, false),
    }
}

/// The state the tunnel card shows: the client's, or Unavailable when no client runs although
/// the mode asks for the tunnel (`wanted`): it was stopped (for example, this PC's key can't be
/// used; the log says why).
fn shown_state(state: Option<&TunnelState>, wanted: bool) -> Option<TunnelState> {
    match state {
        Some(s) => Some(s.clone()),
        None if wanted => Some(TunnelState::Unavailable { since: Instant::now() }),
        None => None,
    }
}

/// The banner when the tunnel client was stopped (see [`shown_state`]) and no reason came with
/// the change.
const STOPPED_TEXT: &str = "The tunnel stopped. The Log page says why.";

/// The banner when whole-system mode runs without the tunnel. `problem`: the engine's reason
/// (from the start, or from a change), if known.
fn missing_text(problem: Option<&str>) -> String {
    let why = problem.map_or_else(|| "The Log page says why.".to_string(), sentence);
    format!("Tunnel unavailable: using your connections directly. The tunnel did not start. {why}")
}

/// How much went through the tunnel this month, both ways.
fn tunnel_month_text(bytes: u64) -> String {
    format!("This month: {} through your server", human_bytes(bytes))
}

/// The banner while the server can't be reached.
fn tunnel_banner(state: Option<&TunnelState>) -> Option<&'static str> {
    matches!(state, Some(TunnelState::Unavailable { .. })).then_some(
        "Your server can't be reached. LinkFuse keeps trying. Until it answers, new connections use your connections \
         directly.",
    )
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
            if tunnel_card(ui, &v) {
                ui.add_space(GAP);
            }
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

/// The tunnel card's bonding lines, while bonding is on (`enabled`) and more than one link
/// carries the tunnel's traffic: "Bonding: Ethernet 2 + Ethernet 3", and each link's share,
/// like "Ethernet 2 62% · Ethernet 3 38%".
fn bonding_line(state: Option<&TunnelState>, enabled: bool) -> Option<(String, String)> {
    let Some(TunnelState::Up { bonding, .. }) = state else { return None };
    if !enabled || bonding.len() < 2 {
        return None;
    }
    let names: Vec<&str> = bonding.iter().map(|(n, _)| n.as_str()).collect();
    // Per mille, rounded to whole percent.
    let shares: Vec<String> = bonding.iter().map(|(n, s)| format!("{n} {}%", (u32::from(*s) + 5) / 10)).collect();
    Some((format!("Bonding: {}", names.join(" + ")), shares.join(" · ")))
}

/// The tunnel's card: its state, the link that carries it and this month's total, with a banner
/// while the server can't be reached. Returns whether anything was shown.
fn tunnel_card(ui: &mut Ui, v: &View) -> bool {
    if v.phase != Phase::Running {
        return false;
    }
    let problem = v.tunnel_problem.as_deref().filter(|_| v.info.as_ref().is_some_and(|i| i.system));
    if let Some(t) = &v.tunnel {
        let stopped = t.state.is_none() && v.tunnel_wanted();
        let shown = shown_state(t.state.as_ref(), v.tunnel_wanted());
        let state = shown.as_ref();
        widgets::card(ui, Id::unique("tunnel"), |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(tunnel_text(state)).font(semibold(15.5)).color(TEXT));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let (word, color, busy) = tunnel_pill(state);
                    widgets::pill(ui, word, color, true, busy);
                });
            });
            detail_row(ui, &[("Server", t.server.to_string())]);
            if let Some((line, shares)) = bonding_line(t.state.as_ref(), v.bonding_on()) {
                ui.label(RichText::new(line).color(TEXT));
                ui.label(RichText::new(shares).small().color(TEXT_DIM));
            }
            ui.label(RichText::new(tunnel_month_text(t.month_bytes)).small().color(TEXT_DIM));
            if v.wants_server_features()
                && let Some(notice) = server_notice(t.state.as_ref())
            {
                ui.add_space(6.0);
                widgets::banner(ui, Tone::Warning, notice, 1.0);
            }
            // A stopped client isn't retrying: say why instead of "LinkFuse keeps trying".
            let banner = if stopped { problem.is_none().then_some(STOPPED_TEXT) } else { tunnel_banner(state) };
            if let Some(text) = banner {
                ui.add_space(6.0);
                widgets::banner(ui, Tone::Warning, text, 1.0);
            }
            if let Some(why) = problem {
                ui.add_space(6.0);
                widgets::banner(ui, Tone::Warning, &problem_text(why), 1.0);
            }
        });
        return true;
    }
    if v.tunnel_missing() {
        widgets::banner(ui, Tone::Warning, &missing_text(problem), 1.0);
        return true;
    }
    false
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
    for text in [&v.cap_unclear, &v.host_notice].into_iter().flatten() {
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
        let mut v = View {
            phase: Phase::Stopped,
            error: None,
            info: None,
            links: vec![],
            game_link: None,
            cap_unclear: None,
            host_notice: None,
            rates: vec![],
            last_sample: None,
            month_saved: BTreeMap::new(),
            backup: None,
            tunnel: None,
            tunnel_problem: None,
        };
        assert_eq!(headline(&v).0, "LinkFuse is off");
        v.error = Some("no usable internet connection found".into());
        assert_eq!(headline(&v).0, "LinkFuse couldn't start");
        v.phase = Phase::Starting;
        assert_eq!(headline(&v).0, "Starting…");
    }

    #[test]
    fn tunnel_status_text_per_state() {
        let up = |path: &str, rtt_ms| up_on(path, rtt_ms);
        assert_eq!(tunnel_text(Some(&up("Ethernet 2", 21))), "Tunnel: via Ethernet 2, 21 ms");
        assert_eq!(tunnel_text(Some(&up("Ethernet 3", 0))), "Tunnel: via Ethernet 3", "no round trip measured yet");
        assert_eq!(tunnel_text(Some(&TunnelState::Connecting)), "Tunnel: connecting…");
        assert_eq!(
            tunnel_text(Some(&TunnelState::Unavailable { since: Instant::now() })),
            "Tunnel unavailable: using your connections directly"
        );
        assert_eq!(tunnel_text(None), "Tunnel: off");
        assert_eq!(tunnel_month_text(1_288_490_189), "This month: 1.2 GiB through your server");
        assert_eq!(tunnel_month_text(0), "This month: 0 B through your server");
        // Only Unavailable gets the banner.
        assert!(tunnel_banner(Some(&TunnelState::Unavailable { since: Instant::now() })).is_some());
        for calm in [Some(up("Ethernet 2", 21)), Some(TunnelState::Connecting), None] {
            assert_eq!(tunnel_banner(calm.as_ref()), None, "{calm:?}");
        }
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

    // ---- tester additions (Task 15) ----

    fn blank_view() -> View {
        View {
            phase: Phase::Running,
            error: None,
            info: None,
            links: vec![],
            game_link: None,
            cap_unclear: None,
            host_notice: None,
            rates: vec![],
            last_sample: None,
            month_saved: BTreeMap::new(),
            backup: None,
            tunnel: None,
            tunnel_problem: None,
        }
    }

    fn run_info(system: bool, mode: TunnelMode, paired: bool) -> RunInfo {
        let mut config = linkfuse_core::Config::default();
        config.tunnel.mode = mode;
        if paired {
            config.tunnel.server = Some("203.0.113.9:443".parse().expect("addr"));
            config.tunnel.server_key = Some("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=".into());
        }
        RunInfo { listening: vec![], system, config, tunnel_refused: false }
    }

    fn status(state: Option<TunnelState>) -> TunnelStatus {
        TunnelStatus {
            state,
            server: "203.0.113.9:443".parse().expect("addr"),
            bytes_up: 0,
            bytes_down: 0,
            month_bytes: 0,
        }
    }

    #[test]
    fn tunnel_texts_in_odd_cases() {
        let up = |path: &str, rtt_ms| up_on(path, rtt_ms);
        assert_eq!(tunnel_text(Some(&up("Wi-Fi", 1))), "Tunnel: via Wi-Fi, 1 ms");
        assert_eq!(tunnel_text(Some(&up("Wi-Fi", u32::MAX))), format!("Tunnel: via Wi-Fi, {} ms", u32::MAX));
        // An adapter name goes in as it is (no markup, no truncation, no panic).
        assert_eq!(tunnel_text(Some(&up("Ethernet \u{e9} 2 <x> & y", 5))), "Tunnel: via Ethernet \u{e9} 2 <x> & y, 5 ms");
        assert_eq!(tunnel_text(Some(&up("", 5))), "Tunnel: via , 5 ms");
    }

    #[test]
    fn tunnel_month_text_formats() {
        assert_eq!(tunnel_month_text(1), "This month: 1 B through your server");
        assert_eq!(tunnel_month_text(1023), "This month: 1023 B through your server");
        assert_eq!(tunnel_month_text(1024), "This month: 1.0 KiB through your server");
        assert_eq!(tunnel_month_text(5 * 1024 * 1024 * 1024), "This month: 5.0 GiB through your server");
        let max = tunnel_month_text(u64::MAX);
        assert!(max.starts_with("This month: ") && max.ends_with(" through your server") && !max.contains("NaN"), "{max}");
    }

    #[test]
    fn tunnel_pill_words_and_colours() {
        let up = up_on("Ethernet 2", 3);
        let down = TunnelState::Unavailable { since: Instant::now() };
        assert_eq!(tunnel_pill(Some(&up)), ("Up", GREEN, false));
        assert_eq!(tunnel_pill(Some(&TunnelState::Connecting)), ("Connecting", AMBER, true));
        assert_eq!(tunnel_pill(Some(&down)), ("Unavailable", RED, false));
        assert_eq!(tunnel_pill(None), ("Off", TEXT_DIM, false));
    }

    #[test]
    fn the_tunnel_banner_is_one_clean_sentence_group() {
        let text = tunnel_banner(Some(&TunnelState::Unavailable { since: Instant::now() })).expect("banner");
        assert!(!text.contains("  "), "no run of spaces in the text: {text:?}");
        assert!(!text.contains('\n'), "{text:?}");
        assert!(text.starts_with("Your server can't be reached."), "{text}");
        assert!(text.ends_with('.'), "{text}");
    }

    #[test]
    fn the_tunnel_is_missing_only_in_a_running_paired_whole_system_mode_without_status() {
        let mut v = blank_view();
        assert!(!v.tunnel_missing(), "no info yet");
        v.info = Some(run_info(true, TunnelMode::AllExcept, true));
        assert!(v.tunnel_missing());
        for mode in [TunnelMode::All, TunnelMode::OnlyListed] {
            v.info = Some(run_info(true, mode, true));
            assert!(v.tunnel_missing(), "{mode:?}");
        }
        // Mode Off, unpaired (the mode is ignored), proxy mode, not running, or the tunnel is there.
        v.info = Some(run_info(true, TunnelMode::Off, true));
        assert!(!v.tunnel_missing(), "mode off");
        v.info = Some(run_info(true, TunnelMode::All, false));
        assert!(!v.tunnel_missing(), "not paired: effective mode is off");
        v.info = Some(run_info(false, TunnelMode::All, true));
        assert!(!v.tunnel_missing(), "proxy mode never runs the tunnel");
        v.info = Some(run_info(true, TunnelMode::All, true));
        for phase in [Phase::Stopped, Phase::Starting, Phase::Stopping] {
            v.phase = phase;
            assert!(!v.tunnel_missing(), "{phase:?}");
        }
        v.phase = Phase::Running;
        v.tunnel = Some(status(None));
        assert!(!v.tunnel_missing(), "a status (even with no client) is shown as the tunnel card");
    }

    #[test]
    fn a_client_stopped_while_the_mode_is_on_reads_unavailable() {
        // No client although the mode asks for the tunnel (it stopped; the log says why): not "off".
        let shown = shown_state(None, true);
        assert_eq!(tunnel_text(shown.as_ref()), "Tunnel unavailable: using your connections directly");
        assert_eq!(tunnel_pill(shown.as_ref()).0, "Unavailable");
        // Mode Off: off.
        assert_eq!(shown_state(None, false), None);
        assert_eq!(tunnel_text(shown_state(None, false).as_ref()), "Tunnel: off");
        // A running client is shown as it is.
        let up = up_on("Ethernet 2", 21);
        for wanted in [true, false] {
            assert_eq!(shown_state(Some(&up), wanted), Some(up.clone()));
            assert_eq!(shown_state(Some(&TunnelState::Connecting), wanted), Some(TunnelState::Connecting));
        }
        // The view decides "wanted": whole-system mode, paired, a mode other than Off.
        let mut v = blank_view();
        v.info = Some(run_info(true, TunnelMode::AllExcept, true));
        assert!(v.tunnel_wanted());
        for info in [run_info(true, TunnelMode::Off, true), run_info(true, TunnelMode::All, false), run_info(false, TunnelMode::All, true)] {
            v.info = Some(info);
            assert!(!v.tunnel_wanted());
        }
        // Its banner says the tunnel stopped, not that the server can't be reached.
        assert!(STOPPED_TEXT.starts_with("The tunnel stopped") && !STOPPED_TEXT.contains("can't be reached"));
        // It doesn't guess the reason (a bad key is only one); the log has it.
        assert_eq!(STOPPED_TEXT, "The tunnel stopped. The Log page says why.");
        v.info = Some(run_info(true, TunnelMode::All, true));
        v.tunnel = Some(status(None));
        assert!(draw_tunnel_card(&v));
    }

    #[test]
    fn engine_reasons_start_their_sentence_with_a_capital() {
        assert_eq!(
            missing_text(Some("this PC has no tunnel key. Pair this PC in Settings > Tunnel")),
            "Tunnel unavailable: using your connections directly. The tunnel did not start. This PC has no tunnel \
             key. Pair this PC in Settings > Tunnel."
        );
        assert_eq!(
            missing_text(None),
            "Tunnel unavailable: using your connections directly. The tunnel did not start. The Log page says why."
        );
        assert_eq!(super::super::tunnel_card::problem_text("no tunnel server is set"), "The tunnel can't start: No tunnel server is set.");
    }

    #[test]
    fn the_reason_found_at_start_is_shown_not_the_log_page() {
        // As the controller keeps it after a start without a confirmed pairing.
        let why = crate::controller::tunnel_problem_text(linkfuse_engine::pairing_record::MISSING_TEXT);
        assert_eq!(
            missing_text(Some(&why)),
            "Tunnel unavailable: using your connections directly. The tunnel did not start. The pairing isn't \
             confirmed yet. Confirm it in Settings > Tunnel, or pair again."
        );
        let mut v = blank_view();
        v.info = Some(run_info(true, TunnelMode::All, true));
        v.tunnel_problem = Some(why);
        assert!(v.tunnel_missing());
        assert!(draw_tunnel_card(&v));
    }

    /// Draw `tunnel_card` for a frame or two without a window. Returns whether it showed anything.
    fn draw_tunnel_card(v: &View) -> bool {
        let ctx = eframe::egui::Context::default();
        crate::theme::install(&ctx);
        let mut shown = false;
        for _ in 0..2 {
            let input = eframe::egui::RawInput {
                screen_rect: Some(eframe::egui::Rect::from_min_size(pos2(0.0, 0.0), vec2(900.0, 700.0))),
                ..Default::default()
            };
            ctx.run_ui(input, |ui| shown = tunnel_card(ui, v)).textures_delta.clear();
        }
        shown
    }

    #[test]
    fn the_tunnel_card_draws_in_every_state_without_panic() {
        let mut v = blank_view();
        assert!(!draw_tunnel_card(&v), "no info, no status: nothing to show");
        v.info = Some(run_info(true, TunnelMode::All, true));
        v.tunnel_problem = Some("this PC has no tunnel key".into());
        assert!(draw_tunnel_card(&v), "the missing-tunnel banner");
        v.tunnel_problem = None;
        assert!(draw_tunnel_card(&v));
        for state in [
            None,
            Some(TunnelState::Connecting),
            Some(up_on("Ethernet 2", 0)),
            Some(up_on("x".repeat(500), 7)),
            Some(TunnelState::Unavailable { since: Instant::now() }),
        ] {
            v.tunnel = Some(status(state));
            v.tunnel_problem = Some("the adapter refused it".into());
            assert!(draw_tunnel_card(&v));
            v.tunnel_problem = None;
            assert!(draw_tunnel_card(&v));
        }
        // Proxy mode with a stale problem: the card shows the status but never the problem.
        v.info = Some(run_info(false, TunnelMode::All, true));
        v.tunnel = None;
        v.tunnel_problem = Some("stale".into());
        assert!(!draw_tunnel_card(&v), "proxy mode shows no tunnel at all");
        // Not running: nothing.
        v.phase = Phase::Stopped;
        v.tunnel = Some(status(None));
        assert!(!draw_tunnel_card(&v));
    }

    // ---- 0.8: bonding and the server notice (Task 10) ----

    fn bonded(shares: &[(&str, u16)], features: linkfuse_tun::tunnel::Features, known: bool) -> TunnelState {
        TunnelState::Up {
            path: "Ethernet 2".into(),
            rtt_ms: 12,
            features,
            features_known: known,
            bonding: shares.iter().map(|(n, s)| (n.to_string(), *s)).collect(),
        }
    }

    #[test]
    fn overview_bonding_line() {
        use linkfuse_tun::tunnel::Features;
        let two = bonded(&[("Ethernet 2", 618), ("Ethernet 3", 382)], Features::ALL_08, true);
        let (line, shares) = bonding_line(Some(&two), true).expect("a line");
        assert_eq!(line, "Bonding: Ethernet 2 + Ethernet 3");
        assert_eq!(shares, "Ethernet 2 62% · Ethernet 3 38%");
        let three = bonded(&[("Ethernet 2", 500), ("Wi-Fi", 300), ("Ethernet 3", 200)], Features::ALL_08, true);
        assert_eq!(bonding_line(Some(&three), true).expect("a line").0, "Bonding: Ethernet 2 + Wi-Fi + Ethernet 3");
        // Bonding off, only one link carrying it, nothing flowing, or no tunnel: no line.
        assert_eq!(bonding_line(Some(&two), false), None, "bonding is off");
        assert_eq!(bonding_line(Some(&bonded(&[("Ethernet 2", 1000)], Features::ALL_08, true)), true), None);
        assert_eq!(bonding_line(Some(&bonded(&[], Features::ALL_08, true)), true), None);
        for other in [None, Some(TunnelState::Connecting)] {
            assert_eq!(bonding_line(other.as_ref(), true), None);
        }

        // The view: bonding on in the running settings, and the card draws with the line and
        // with the server notice (send twice on, a 0.7 server).
        let mut v = blank_view();
        let mut info = run_info(true, TunnelMode::All, true);
        info.config.bonding.enabled = true;
        v.info = Some(info.clone());
        assert!(v.bonding_on());
        v.tunnel = Some(status(Some(two.clone())));
        assert!(draw_tunnel_card(&v));
        info.config.bonding.enabled = false;
        info.config.games.send_twice = true;
        v.info = Some(info);
        assert!(!v.bonding_on());
        assert!(v.wants_server_features());
        v.tunnel = Some(status(Some(bonded(&[], Features(0), true))));
        assert!(draw_tunnel_card(&v));
    }
}
