//! The History screen: data use per connection for each of the last 30 days, and per month.
//!
//! It shows the history file (`usage-history.toml`, written at midnight) plus today's live count
//! while LinkFuse runs, so it works with LinkFuse off too. The file is read on a worker thread
//! when the screen opens, when the date changes, when LinkFuse saved a day, and every few minutes
//! while the screen is shown. Nothing is read or redrawn for it while another screen is shown.
//! What it shows is worked out again only when the file was read or today's count changed, not
//! on every frame.

use super::LinkFuseApp;
use crate::charts;
use crate::controller::lock;
use crate::theme::{self, *};
use crate::widgets::{self, Tone};
use eframe::egui::{self, Color32, Id, RichText, Sense, Ui, vec2};
use linkfuse_core::clock::{self, Date};
use linkfuse_core::names;
use linkfuse_core::usage_history::{self, History, LoadError};
use linkfuse_engine::format::human_bytes;
use linkfuse_engine::paths;
use std::collections::{BTreeMap, HashMap};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

/// Bars in the daily chart (the last one is today).
const DAYS: usize = 30;
/// Most months in the monthly table (the file keeps this month and the 12 before it).
const MONTHS: usize = 13;
/// How often the file is read again while the screen is shown.
const REREAD: Duration = Duration::from_secs(300);
/// When to try again after a read that ended without an answer.
const RETRY: Duration = Duration::from_secs(30);
/// Most connections in the legend and the monthly table. The file holds at most this many.
const MAX_SHOWN: usize = usage_history::MAX_NAMES;

const MONTH_NAMES: [&str; 12] =
    ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// The file as last read.
struct Loaded {
    history: History,
    /// Why the file couldn't be shown, if it couldn't.
    problem: Option<String>,
    /// The local date when it was read.
    day: Date,
}

/// What [`Summary`] was built from. It is built again only when this changes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SummaryKey {
    /// Which read of the file (counts the reads that finished).
    read: u64,
    today: Date,
    known: Vec<String>,
    live: Option<Vec<(String, u64)>>,
}

/// The History screen's state, kept while other screens are shown.
#[derive(Default)]
pub(super) struct DataUse {
    job: Option<Receiver<Loaded>>,
    loaded: Option<Loaded>,
    /// Reads that finished; part of the summary's key.
    reads: u64,
    /// What the screen shows, and what it was built from.
    summary: Option<(SummaryKey, Summary)>,
    /// When to read the file again while the screen is shown; `None`: at once.
    next_read: Option<Instant>,
    /// LinkFuse's saved use of this month at the last read: it changes when LinkFuse writes a day.
    seen_saved: Option<BTreeMap<String, u64>>,
    /// The connections LinkFuse reported last, in the Overview's order (so the colours match).
    known: Vec<String>,
    /// The last problem logged, so a damaged file is logged once, not on every read.
    logged: Option<String>,
}

impl DataUse {
    /// Read the file again the next time the screen is drawn (it was just opened).
    pub(super) fn reread(&mut self) {
        self.next_read = None;
    }

    /// Whether to start a read now: none yet, the screen just opened, the date changed, the time
    /// for a fresh look came, or LinkFuse saved a day since the last read.
    fn should_read(&self, now: Instant, today: Date, saved: Option<&BTreeMap<String, u64>>) -> bool {
        if self.job.is_some() {
            return false;
        }
        let due = self.next_read.is_none_or(|t| now >= t);
        // Nothing read yet: as soon as it is due (a read that failed waits a little).
        let Some(loaded) = &self.loaded else { return due };
        loaded.day != today || due || saved.is_some_and(|s| self.seen_saved.as_ref() != Some(s))
    }

    fn start_read(&mut self, ctx: &egui::Context, now: Instant, today: Date, saved: Option<&BTreeMap<String, u64>>) {
        self.next_read = Some(now + REREAD);
        if let Some(s) = saved {
            self.seen_saved = Some(s.clone());
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx = ctx.clone();
        let spawned = std::thread::Builder::new().name("history-read".into()).spawn(move || {
            let _ = tx.send(read_file(today));
            ctx.request_repaint();
        });
        match spawned {
            Ok(_) => self.job = Some(rx),
            Err(e) => tracing::warn!("could not read the data use history: {e}"),
        }
    }

    fn poll(&mut self, now: Instant) {
        let Some(rx) = &self.job else { return };
        let loaded = match rx.try_recv() {
            Ok(done) => done,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => {
                // The read thread ended without an answer. Try again later, not on every frame.
                self.job = None;
                self.next_read = Some(now + RETRY);
                return;
            }
        };
        self.job = None;
        self.reads = self.reads.wrapping_add(1);
        if loaded.problem != self.logged {
            if let Some(p) = &loaded.problem {
                tracing::warn!("data use history: {p}");
            }
            self.logged = loaded.problem.clone();
        }
        self.loaded = Some(loaded);
    }

    /// Build the summary again if the file was read again, or the date, the known connections
    /// or today's live count changed. Nothing is built before the first read.
    fn refresh_summary(&mut self, today: Date, live: Option<&[(String, u64)]>) {
        let Some(loaded) = &self.loaded else { return };
        let fresh = |key: &SummaryKey| {
            key.read == self.reads && key.today == today && key.known == self.known && key.live.as_deref() == live
        };
        if self.summary.as_ref().is_some_and(|(key, _)| fresh(key)) {
            return;
        }
        let key = SummaryKey { read: self.reads, today, known: self.known.clone(), live: live.map(<[_]>::to_vec) };
        let summary = summarize(&loaded.history, today, &self.known, live);
        self.summary = Some((key, summary));
    }

    fn summary(&self) -> Option<&Summary> {
        self.summary.as_ref().map(|(_, s)| s)
    }
}

/// Read the history file (on the worker thread). Never writes it.
fn read_file(today: Date) -> Loaded {
    let (history, problem) = match paths::usage_history_path() {
        None => (History::default(), Some("%APPDATA% is not set, so there is no history file.".to_string())),
        Some(path) => match usage_history::load(&path) {
            // The tunnel's bytes are not a connection (they are counted on the links too).
            Ok(h) => (h.without_tunnel(), None),
            Err(LoadError::Io(e)) => (History::default(), Some(format!("The history file can't be read: {e}"))),
            Err(_) => (
                History::default(),
                Some(
                    "The history file is damaged, so it can't be shown. The next time LinkFuse saves a day, it \
                     renames the file to usage-history.toml.bad and starts a new one."
                        .to_string(),
                ),
            ),
        },
    };
    Loaded { history, problem, day: today }
}

/// Connection names in a fixed order, so each keeps its colour: first the connections LinkFuse
/// knows (in the Overview's order), then the others in the order they are met. Names that differ
/// only in case are one connection; the first spelling met is shown.
struct Names {
    shown: Vec<String>,
    /// Lower-case name → place in `shown`.
    index: HashMap<String, usize>,
}

impl Names {
    fn new(known: &[String]) -> Self {
        let mut names = Names { shown: Vec::new(), index: HashMap::new() };
        for n in known {
            names.slot(n);
        }
        names
    }

    /// The place of `name`, added at the end if new.
    fn slot(&mut self, name: &str) -> usize {
        let next = self.shown.len();
        let i = *self.index.entry(names::key(name)).or_insert(next);
        if i == next {
            self.shown.push(name.to_string());
        }
        i
    }
}

/// One month's use per connection (same order as `Summary::names`).
#[derive(Debug, PartialEq, Eq)]
struct MonthRow {
    year: u16,
    month: u8,
    used: Vec<u64>,
}

/// What the screen shows, worked out from the file and today's live count.
#[derive(Debug, PartialEq, Eq)]
struct Summary {
    /// Connection names; `theme::series(i)` is the colour of name `i`.
    names: Vec<String>,
    /// The last 30 days, oldest first, today last: use per name.
    days: Vec<(Date, Vec<u64>)>,
    /// Months with any use, newest first, at most 13.
    months: Vec<MonthRow>,
}

fn add(row: &mut Vec<u64>, slot: usize, bytes: u64) {
    if row.len() <= slot {
        row.resize(slot + 1, 0);
    }
    row[slot] = row[slot].saturating_add(bytes);
}

fn sum(values: &[u64]) -> u64 {
    values.iter().fold(0, |a, b| a.saturating_add(*b))
}

/// Work out the screen from the file. `known`: the connections LinkFuse reports (or reported
/// last), in the Overview's order. `live`: today's use per connection while LinkFuse runs; it
/// takes the place of anything the file has for today. The tunnel's reserved name is never a
/// connection: it is left out wherever it comes from (an adapter with that name included).
fn summarize(history: &History, today: Date, known: &[String], live: Option<&[(String, u64)]>) -> Summary {
    let known: Vec<String> = known.iter().filter(|n| !usage_history::is_tunnel(n)).cloned().collect();
    let mut names = Names::new(&known);
    let mut per_day: BTreeMap<Date, Vec<u64>> = BTreeMap::new();
    // Newest first, so a connection's newest spelling is the one shown.
    for (date, used) in history.days.iter().rev() {
        if live.is_some() && *date == today {
            continue;
        }
        for (name, bytes) in used.iter().filter(|(n, b)| **b > 0 && !usage_history::is_tunnel(n)) {
            add(per_day.entry(*date).or_default(), names.slot(name), *bytes);
        }
    }
    for (name, bytes) in live.unwrap_or_default().iter().filter(|(n, b)| *b > 0 && !usage_history::is_tunnel(n)) {
        add(per_day.entry(today).or_default(), names.slot(name), *bytes);
    }
    let width = names.shown.len();
    let pad = |mut v: Vec<u64>| {
        v.resize(width, 0);
        v
    };
    // The 30 days ending today; a day without use shows 0. The numbers come from `per_day`, which
    // also has today's live count.
    let days = history
        .last_days(today, DAYS)
        .into_iter()
        .map(|(d, _)| (d, pad(per_day.get(&d).cloned().unwrap_or_default())))
        .collect();
    let mut by_month: BTreeMap<(u16, u8), Vec<u64>> = BTreeMap::new();
    for (date, used) in &per_day {
        let row = by_month.entry((date.year, date.month)).or_default();
        for (slot, bytes) in used.iter().enumerate() {
            add(row, slot, *bytes);
        }
    }
    let months = by_month
        .into_iter()
        .rev()
        .filter(|(_, used)| sum(used) > 0)
        .take(MONTHS)
        .map(|((year, month), used)| MonthRow { year, month, used: pad(used) })
        .collect();
    Summary { names: names.shown, days, months }
}

impl Summary {
    fn is_empty(&self) -> bool {
        self.months.is_empty()
    }

    /// The names with any use in the shown days (for the chart's legend), at most 64.
    fn names_in_days(&self) -> Vec<usize> {
        (0..self.names.len()).filter(|&i| self.days.iter().any(|(_, used)| used[i] > 0)).take(MAX_SHOWN).collect()
    }

    /// The names with any use in the shown months (the table's columns), at most 64. The totals
    /// still count every name.
    fn names_in_months(&self) -> Vec<usize> {
        (0..self.names.len()).filter(|&i| self.months.iter().any(|m| m.used[i] > 0)).take(MAX_SHOWN).collect()
    }

    /// Each name's use over all shown months.
    fn month_totals(&self) -> Vec<u64> {
        (0..self.names.len()).map(|i| self.months.iter().fold(0u64, |a, m| a.saturating_add(m.used[i]))).collect()
    }
}

/// "12 Nov".
fn short_date(d: Date) -> String {
    let month = MONTH_NAMES[usize::from(d.month.clamp(1, 12) - 1)];
    format!("{} {}", d.day, &month[..3])
}

/// "Thu 12 Nov 2026".
fn long_date(d: Date) -> String {
    // 1970-01-01 was a Thursday.
    let weekday = WEEKDAYS[(d.days() + 3).rem_euclid(7) as usize];
    format!("{weekday} {} {}", short_date(d), d.year)
}

/// "November 2026".
fn month_title(year: u16, month: u8) -> String {
    format!("{} {year}", MONTH_NAMES[usize::from(month.clamp(1, 12) - 1)])
}

/// The dates written under the bars: today, and every 7th day before it.
fn day_labels(days: &[(Date, Vec<u64>)]) -> Vec<(usize, String)> {
    let n = days.len();
    (0..n)
        .rev()
        .step_by(7)
        .map(|i| (i, if i + 1 == n { "Today".to_string() } else { short_date(days[i].0) }))
        .collect()
}

impl LinkFuseApp {
    pub(super) fn data_use_ui(&mut self, ui: &mut Ui) {
        let (live, saved, tunnel_month) = {
            let s = lock(&self.shared);
            match &s.status {
                Some(st) => (
                    Some(
                        st.links
                            .iter()
                            .filter(|l| !usage_history::is_tunnel(&l.name))
                            .map(|l| (l.name.clone(), l.used_today))
                            .collect::<Vec<_>>(),
                    ),
                    Some(st.month_saved.clone()),
                    st.tunnel.as_ref().map(|t| t.month_bytes),
                ),
                None => (None, None, None),
            }
        };
        if let Some(live) = &live {
            self.data_use.known = live.iter().map(|(n, _)| n.clone()).collect();
        }
        let page = &mut self.data_use;
        let (now, today) = (Instant::now(), clock::today());
        page.poll(now);
        if page.should_read(now, today, saved.as_ref()) {
            page.start_read(ui.ctx(), now, today, saved.as_ref());
        }
        page.refresh_summary(today, live.as_deref());
        // Notice the next read and a new day while shown (the window wakes often anyway).
        ui.ctx().request_repaint_after(Duration::from_secs(30));

        widgets::centred(ui, MAX_CONTENT, |ui| {
            ui.label(RichText::new("Data use").font(semibold(22.0)).color(TEXT));
            ui.label(
                RichText::new("Per connection. LinkFuse saves each day at midnight and keeps 13 months.").color(TEXT_DIM),
            );
            if let Some(bytes) = tunnel_month {
                ui.label(RichText::new(tunnel_line(bytes)).small().color(TEXT_FAINT));
            }
            ui.add_space(GAP);
            let Some(loaded) = &page.loaded else {
                ui.label(RichText::new("Reading the history…").color(TEXT_FAINT));
                return;
            };
            if let Some(problem) = &loaded.problem {
                widgets::banner(ui, Tone::Warning, problem, 1.0);
                ui.add_space(GAP);
            }
            let Some(summary) = page.summary() else { return };
            if summary.is_empty() {
                empty(ui);
                return;
            }
            days_card(ui, summary, live.is_some());
            ui.add_space(GAP);
            months_card(ui, summary);
        });
    }
}

/// This month's tunnel total. Those bytes are already in the connections that carried them, so
/// they are not added to any total here.
fn tunnel_line(bytes: u64) -> String {
    format!("Through your server this month: {} (already counted in the connections above).", human_bytes(bytes))
}

/// Nothing saved yet (and nothing used today).
fn empty(ui: &mut Ui) {
    widgets::card(ui, Id::unique("history-empty"), |ui| {
        ui.add_space(12.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("No history yet. LinkFuse saves each day's use at midnight.").font(semibold(15.0)).color(TEXT_DIM));
        });
        ui.add_space(12.0);
    });
}

/// A coloured dot before a name.
fn dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(8.0, 14.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}

/// The last 30 days as stacked bars, with the split under the pointer.
fn days_card(ui: &mut Ui, s: &Summary, running: bool) {
    widgets::card(ui, Id::unique("history-days"), |ui| {
        ui.horizontal(|ui| {
            widgets::section_label(ui, "Last 30 days");
            let total = s.days.iter().fold(0u64, |a, (_, used)| a.saturating_add(sum(used)));
            ui.label(RichText::new(format!("·  {} in all", human_bytes(total))).small().color(TEXT_FAINT));
        });
        ui.add_space(4.0);
        let colors: Vec<Color32> = (0..s.names.len()).map(theme::series).collect();
        let values: Vec<Vec<u64>> = s.days.iter().map(|(_, used)| used.clone()).collect();
        let (response, hovered) = charts::day_bars(ui, 170.0, &values, &colors, &day_labels(&s.days));
        if let Some(i) = hovered {
            let (date, used) = &s.days[i];
            let today = i + 1 == s.days.len();
            response.on_hover_ui_at_pointer(|ui| day_split(ui, s, *date, used, today, running));
        }
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 16.0;
            for i in s.names_in_days() {
                widgets::legend(ui, &s.names[i], theme::series(i));
            }
        });
        if !running {
            ui.label(RichText::new("Today's use shows here while LinkFuse is on.").small().color(TEXT_FAINT));
        }
    });
}

/// The tooltip line for a day without use.
fn no_use_text(today: bool, running: bool) -> &'static str {
    match (today, running) {
        (true, false) => "Shows while LinkFuse is on.",
        (true, true) => "No data use yet.",
        (false, _) => "No data use saved.",
    }
}

/// The tooltip of one day: each connection's use (at most 64 rows) and the total.
fn day_split(ui: &mut Ui, s: &Summary, date: Date, used: &[u64], today: bool, running: bool) {
    let title = if today { format!("Today, {}", short_date(date)) } else { long_date(date) };
    ui.label(RichText::new(title).font(semibold(13.0)).color(TEXT));
    let total = sum(used);
    if total == 0 {
        ui.label(RichText::new(no_use_text(today, running)).small().color(TEXT_FAINT));
        return;
    }
    egui::Grid::new("history-day-split").num_columns(2).spacing(vec2(16.0, 2.0)).show(ui, |ui| {
        for (i, bytes) in used.iter().enumerate().filter(|(_, b)| **b > 0).take(MAX_SHOWN) {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                dot(ui, theme::series(i));
                ui.label(RichText::new(&s.names[i]).small().color(TEXT_DIM));
            });
            ui.label(RichText::new(human_bytes(*bytes)).small().color(TEXT));
            ui.end_row();
        }
        ui.label(RichText::new("Total").small().color(TEXT_FAINT));
        ui.label(RichText::new(human_bytes(total)).font(semibold(12.0)).color(TEXT));
        ui.end_row();
    });
}

/// Each month's use per connection, newest first, and the totals.
fn months_card(ui: &mut Ui, s: &Summary) {
    widgets::card(ui, Id::unique("history-months"), |ui| {
        widgets::section_label(ui, "By month");
        ui.add_space(4.0);
        let cols = s.names_in_months();
        let totals = s.month_totals();
        let head = |ui: &mut Ui, text: &str| {
            ui.label(RichText::new(text).small().color(TEXT_FAINT));
        };
        egui::ScrollArea::horizontal().id_salt("history-months-scroll").show(ui, |ui| {
            egui::Grid::new("history-months-grid").num_columns(cols.len() + 2).spacing(vec2(28.0, 6.0)).show(ui, |ui| {
                head(ui, "Month");
                for &i in &cols {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        dot(ui, theme::series(i));
                        head(ui, &s.names[i]);
                    });
                }
                head(ui, "Total");
                ui.end_row();
                for m in &s.months {
                    ui.label(RichText::new(month_title(m.year, m.month)).color(TEXT));
                    for &i in &cols {
                        ui.label(RichText::new(human_bytes(m.used[i])).color(TEXT_DIM));
                    }
                    ui.label(RichText::new(human_bytes(sum(&m.used))).font(semibold(14.0)).color(TEXT));
                    ui.end_row();
                }
                ui.label(RichText::new("All months").font(semibold(14.0)).color(TEXT));
                for &i in &cols {
                    ui.label(RichText::new(human_bytes(totals[i])).font(semibold(14.0)).color(TEXT_DIM));
                }
                ui.label(RichText::new(human_bytes(sum(&totals))).font(semibold(14.0)).color(TEXT));
                ui.end_row();
            });
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(year: u16, month: u8, day: u8) -> Date {
        Date { year, month, day }
    }

    fn history(items: &[(Date, &[(&str, u64)])]) -> History {
        let mut h = History::default();
        for (date, used) in items {
            h.days.insert(*date, used.iter().map(|(n, b)| (n.to_string(), *b)).collect());
        }
        h
    }

    fn names(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn thirty_days_end_today_with_gaps_as_zero() {
        let today = d(2026, 11, 12);
        let h = history(&[
            (d(2026, 10, 13), &[("Wi-Fi", 5)]),
            (d(2026, 10, 12), &[("Wi-Fi", 99)]),
            (d(2026, 11, 11), &[("Ethernet 3", 7), ("Wi-Fi", 1)]),
        ]);
        let s = summarize(&h, today, &[], None);
        assert_eq!(s.days.len(), 30);
        assert_eq!(s.days[0].0, d(2026, 10, 14), "oldest left");
        assert_eq!(s.days[29].0, today, "today right");
        assert!(s.days.iter().all(|(_, used)| used.len() == s.names.len()));
        let wifi = s.names.iter().position(|n| n == "Wi-Fi").expect("wifi");
        let eth = s.names.iter().position(|n| n == "Ethernet 3").expect("eth");
        assert_eq!(s.days[28].1[eth], 7);
        assert_eq!(s.days[28].1[wifi], 1);
        assert_eq!(sum(&s.days[29].1), 0, "nothing for today without LinkFuse running");
        assert_eq!(s.days.iter().map(|(_, u)| sum(u)).sum::<u64>(), 8, "10-12 and 10-13 are outside the window");
    }

    #[test]
    fn todays_bar_is_the_live_count_while_running() {
        let today = d(2026, 11, 12);
        let h = history(&[(today, &[("Wi-Fi", 1_000)]), (d(2026, 11, 11), &[("wi-fi", 3)])]);
        let live = vec![("Wi-Fi".to_string(), 40), ("Ethernet 3".to_string(), 0)];
        let s = summarize(&h, today, &names(&["Wi-Fi", "Ethernet 3"]), Some(&live));
        assert_eq!(s.names, names(&["Wi-Fi", "Ethernet 3"]), "known links first, case-insensitive match");
        assert_eq!(s.days[29].1, vec![40, 0], "live replaces the file's today");
        assert_eq!(s.days[28].1, vec![3, 0]);
        assert_eq!(s.months[0].used, vec![43, 0], "this month includes today's live count");
        let stopped = summarize(&h, today, &names(&["Wi-Fi"]), None);
        assert_eq!(stopped.days[29].1, vec![1_000], "stopped: whatever the file holds");
    }

    #[test]
    fn colours_follow_the_overview_order() {
        let today = d(2026, 11, 12);
        let h = history(&[(d(2026, 11, 10), &[("Phone", 5), ("Ethernet 2", 1)]), (d(2026, 11, 11), &[("PHONE", 2)])]);
        let s = summarize(&h, today, &names(&["Ethernet 2", "Wi-Fi"]), None);
        assert_eq!(s.names[0], "Ethernet 2");
        assert_eq!(s.names[1], "Wi-Fi", "a known link keeps its place even without use");
        assert_eq!(s.names[2], "PHONE", "the newest spelling of an unknown name");
        assert_eq!(s.names.len(), 3);
        assert_eq!(s.names_in_days(), vec![0, 2], "the legend leaves out unused names");
        assert_eq!(s.months[0].used, vec![1, 0, 7]);
    }

    #[test]
    fn months_newest_first_at_most_thirteen_with_totals() {
        let today = d(2026, 11, 12);
        let mut items: Vec<(Date, &[(&str, u64)])> = Vec::new();
        let mut day = d(2025, 6, 1);
        while day < today {
            items.push((day, &[("a", 1)]));
            day = day.add_days(7);
        }
        items.push((d(2026, 11, 2), &[("b", 10)]));
        let s = summarize(&history(&items), today, &[], None);
        assert_eq!(s.months.len(), MONTHS);
        assert_eq!((s.months[0].year, s.months[0].month), (2026, 11), "newest first");
        assert_eq!((s.months[12].year, s.months[12].month), (2025, 11));
        assert!(s.months.windows(2).all(|w| (w[0].year, w[0].month) > (w[1].year, w[1].month)));
        let a = s.names.iter().position(|n| n == "a").expect("a");
        let b = s.names.iter().position(|n| n == "b").expect("b");
        let totals = s.month_totals();
        assert_eq!(totals[b], 10);
        assert_eq!(totals[a], s.months.iter().map(|m| m.used[a]).sum::<u64>());
        assert_eq!(s.names_in_months().len(), 2);
    }

    #[test]
    fn the_window_and_months_cross_a_year_end() {
        let today = d(2027, 1, 5);
        let h = history(&[(d(2026, 12, 31), &[("a", 4)]), (d(2026, 12, 7), &[("a", 100)]), (d(2027, 1, 1), &[("a", 6)])]);
        let s = summarize(&h, today, &[], None);
        assert_eq!(s.days[0].0, d(2026, 12, 7), "30 days back from 5 Jan");
        assert_eq!(s.days[24].0, d(2026, 12, 31));
        assert_eq!(s.days[25].0, d(2027, 1, 1));
        assert_eq!(s.days.iter().map(|(_, u)| sum(u)).sum::<u64>(), 110);
        assert_eq!((s.months[0].year, s.months[0].month), (2027, 1));
        assert_eq!((s.months[1].year, s.months[1].month), (2026, 12));
        assert_eq!(s.months[0].used, vec![6]);
        assert_eq!(s.months[1].used, vec![104]);
    }

    #[test]
    fn a_month_with_only_today_live_still_shows() {
        let today = d(2026, 12, 1);
        let live = vec![("Wi-Fi".to_string(), 5)];
        let s = summarize(&History::default(), today, &names(&["Wi-Fi"]), Some(&live));
        assert!(!s.is_empty());
        assert_eq!(s.months, vec![MonthRow { year: 2026, month: 12, used: vec![5] }]);
    }

    #[test]
    fn nothing_saved_is_empty() {
        let today = d(2026, 11, 12);
        assert!(summarize(&History::default(), today, &[], None).is_empty());
        let idle = vec![("Wi-Fi".to_string(), 0)];
        assert!(summarize(&History::default(), today, &names(&["Wi-Fi"]), Some(&idle)).is_empty(), "running, no use yet");
    }

    #[test]
    fn dates_read_plainly() {
        assert_eq!(short_date(d(2026, 11, 2)), "2 Nov");
        assert_eq!(long_date(d(2026, 11, 12)), "Thu 12 Nov 2026");
        assert_eq!(long_date(d(1970, 1, 1)), "Thu 1 Jan 1970");
        assert_eq!(long_date(d(2026, 11, 16)), "Mon 16 Nov 2026");
        assert_eq!(month_title(2026, 2), "February 2026");
        let days: Vec<(Date, Vec<u64>)> = (0..30).map(|i| (d(2026, 11, 12).add_days(i - 29), vec![])).collect();
        let labels = day_labels(&days);
        assert_eq!(labels[0], (29, "Today".to_string()));
        assert_eq!(labels[1], (22, "5 Nov".to_string()));
        assert_eq!(labels.iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![29, 22, 15, 8, 1]);
    }

    #[test]
    fn reads_when_opened_on_a_new_day_or_after_a_save() {
        let now = Instant::now();
        let today = d(2026, 11, 12);
        let mut page = DataUse::default();
        assert!(page.should_read(now, today, None), "nothing read yet");
        page.loaded = Some(Loaded { history: History::default(), problem: None, day: today });
        page.next_read = Some(now + REREAD);
        let saved: BTreeMap<String, u64> = [("Wi-Fi".to_string(), 5)].into();
        page.seen_saved = Some(saved.clone());
        assert!(!page.should_read(now, today, Some(&saved)), "fresh");
        assert!(!page.should_read(now, today, None), "LinkFuse off: nothing to compare");
        assert!(page.should_read(now, today.add_days(1), Some(&saved)), "a new day");
        assert!(page.should_read(now + REREAD, today, Some(&saved)), "time for a fresh look");
        let more: BTreeMap<String, u64> = [("Wi-Fi".to_string(), 9)].into();
        assert!(page.should_read(now, today, Some(&more)), "LinkFuse saved a day");
        page.reread();
        assert!(page.should_read(now, today, Some(&saved)), "the screen was opened");
        let (_tx, rx) = std::sync::mpsc::channel();
        page.job = Some(rx);
        assert!(!page.should_read(now, today, None), "one read at a time");
    }

    #[test]
    fn a_read_that_dies_is_tried_again_later_not_every_frame() {
        let now = Instant::now();
        let today = d(2026, 11, 12);
        let mut page = DataUse::default();
        assert!(page.should_read(now, today, None));
        // The read thread ended without an answer (it panicked).
        let (tx, rx) = std::sync::mpsc::channel::<Loaded>();
        drop(tx);
        page.job = Some(rx);
        page.poll(now);
        assert!(page.job.is_none() && page.loaded.is_none());
        assert!(!page.should_read(now, today, None), "not at once again");
        assert!(!page.should_read(now + RETRY - Duration::from_secs(1), today, None));
        assert!(page.should_read(now + RETRY, today, None), "after a while");
        page.reread();
        assert!(page.should_read(now, today, None), "opening the screen tries at once");
    }

    #[test]
    fn a_finished_read_is_kept_and_counted() {
        let now = Instant::now();
        let today = d(2026, 11, 12);
        let mut page = DataUse::default();
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Loaded { history: History::default(), problem: None, day: today }).expect("send");
        page.job = Some(rx);
        page.poll(now);
        assert!(page.job.is_none() && page.loaded.is_some());
        assert_eq!(page.reads, 1);
    }

    #[test]
    fn the_summary_is_built_again_only_when_what_it_shows_changes() {
        let today = d(2026, 11, 12);
        let mut page = DataUse::default();
        page.refresh_summary(today, None);
        assert!(page.summary().is_none(), "nothing read yet");

        page.loaded = Some(Loaded { history: history(&[(d(2026, 11, 11), &[("a", 5)])]), problem: None, day: today });
        page.reads = 1;
        page.refresh_summary(today, None);
        assert_eq!(page.summary().expect("summary").days[28].1, vec![5]);

        // Same inputs: the summary is kept, not built again (a change it isn't keyed on stays unseen).
        page.loaded.as_mut().expect("loaded").history = History::default();
        page.refresh_summary(today, None);
        assert_eq!(page.summary().expect("summary").days[28].1, vec![5], "kept");

        // Today's live count changed: built again.
        let live = vec![("a".to_string(), 3)];
        page.refresh_summary(today, Some(&live));
        let s = page.summary().expect("summary");
        assert_eq!((sum(&s.days[28].1), s.days[29].1.clone()), (0, vec![3]));

        // A new read, a new date or new known links: built again.
        page.loaded.as_mut().expect("loaded").history = history(&[(d(2026, 11, 11), &[("a", 9)])]);
        page.refresh_summary(today, Some(&live));
        assert_eq!(sum(&page.summary().expect("summary").days[28].1), 0, "no new read yet");
        page.reads = 2;
        page.refresh_summary(today, Some(&live));
        assert_eq!(page.summary().expect("summary").days[28].1, vec![9]);
        page.refresh_summary(today.add_days(1), Some(&live));
        assert_eq!(page.summary().expect("summary").days[27].1, vec![9], "the window moved");
        page.known = names(&["b", "a"]);
        page.refresh_summary(today.add_days(1), Some(&live));
        assert_eq!(page.summary().expect("summary").names, names(&["b", "a"]));
    }

    #[test]
    fn the_legend_and_columns_stop_at_the_name_limit() {
        let today = d(2026, 11, 12);
        let live: Vec<(String, u64)> = (0..MAX_SHOWN + 10).map(|i| (format!("n{i:03}"), 1)).collect();
        let h = history(&[(d(2026, 11, 11), &[("old", 1)])]);
        let s = summarize(&h, today, &[], Some(&live));
        assert_eq!(s.names.len(), MAX_SHOWN + 11);
        assert_eq!(s.names_in_days().len(), MAX_SHOWN);
        assert_eq!(s.names_in_months().len(), MAX_SHOWN);
        assert_eq!(sum(&s.months[0].used), MAX_SHOWN as u64 + 11, "totals still count every name");
    }

    #[test]
    fn names_differing_in_case_share_a_place() {
        let mut n = Names::new(&names(&["Wi-Fi"]));
        assert_eq!(n.slot("WI-FI"), 0);
        assert_eq!(n.slot("Phone"), 1);
        assert_eq!(n.slot("phone"), 1);
        assert_eq!(n.shown, names(&["Wi-Fi", "Phone"]), "the first spelling is shown");
    }

    #[test]
    fn the_tunnel_line_says_it_is_not_extra() {
        assert_eq!(
            tunnel_line(3 * 1024 * 1024),
            "Through your server this month: 3.0 MiB (already counted in the connections above)."
        );
    }

    #[test]
    fn a_day_without_use_says_why() {
        assert_eq!(no_use_text(true, false), "Shows while LinkFuse is on.");
        assert_eq!(no_use_text(true, true), "No data use yet.");
        assert_eq!(no_use_text(false, true), "No data use saved.");
        assert_eq!(no_use_text(false, false), "No data use saved.");
    }

    // ---- tester additions (Task 15): the reserved tunnel name is not a connection ----

    fn with_tunnel() -> History {
        history(&[
            (d(2026, 11, 3), &[("Ethernet 2", 100), (usage_history::TUNNEL, 40)]),
            (d(2026, 11, 4), &[("Ethernet 2", 50), ("(LINKFUSE TUNNEL)", 7), ("Phone", 20)]),
            (d(2026, 11, 5), &[(usage_history::TUNNEL, 9)]),
        ])
    }

    #[test]
    fn the_tunnel_is_in_no_link_list_or_total_once_the_file_is_read() {
        // read_file hands the screen `without_tunnel()`; build the summary the same way.
        let today = d(2026, 11, 6);
        let s = summarize(&with_tunnel().without_tunnel(), today, &names(&["Ethernet 2"]), None);
        assert_eq!(s.names, names(&["Ethernet 2", "Phone"]), "no tunnel name in the legend");
        let month = s.months.first().expect("november");
        assert_eq!(sum(&month.used), 170, "100 + 50 + 20, nothing from the tunnel");
        assert_eq!(s.month_totals().iter().sum::<u64>(), 170);
        let nov5 = s.days.iter().find(|(date, _)| *date == d(2026, 11, 5)).expect("day");
        assert_eq!(sum(&nov5.1), 0, "a day with only tunnel bytes shows no use");
    }

    #[test]
    fn a_live_link_never_shows_under_the_tunnels_reserved_name() {
        // An adapter that carries the reserved name has its use left unsaved (core/usage.rs). The
        // live count the screen gets from the engine must not show it as a connection either.
        let live = vec![("Ethernet 2".to_string(), 10u64), (usage_history::TUNNEL.to_string(), 5u64)];
        let s = summarize(&History::default(), d(2026, 11, 6), &names(&["Ethernet 2", usage_history::TUNNEL]), Some(&live));
        assert!(!s.names.iter().any(|n| usage_history::is_tunnel(n)), "legend: {:?}", s.names);
        assert_eq!(s.month_totals().iter().sum::<u64>(), 10, "month total");
    }

    #[test]
    fn the_tunnel_line_formats_the_size() {
        assert_eq!(tunnel_line(0), "Through your server this month: 0 B (already counted in the connections above).");
        assert_eq!(
            tunnel_line(1_288_490_189),
            "Through your server this month: 1.2 GiB (already counted in the connections above)."
        );
        assert!(!tunnel_line(u64::MAX).contains("NaN"));
    }
}
