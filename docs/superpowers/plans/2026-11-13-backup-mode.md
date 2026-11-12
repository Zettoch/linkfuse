# Phone as Backup (LinkFuse 0.5) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Keep links with a daily cap (the phone) idle while an uncapped link is healthy, fail over to them when it is down or degraded, and come back when it is clean again, visibly.

**Architecture:** A three-way `DataSaver` mode replaces the bool. A pure, clock-injected state machine (`degraded.rs`) decides "degraded" from probe results, connect failures and latency; `Link` owns one and the health monitor and `dial` feed it. Selection pass 0 gets a `HealthyUncapped` kind, pass 1 skips degraded links, `dial` stops racing onto capped links, UDP flows move back, and a small `backup.rs` tracker turns picks into "backup episodes" that the GUI shows and announces.

**Tech Stack:** Rust 2024 workspace, tokio, serde/toml + toml_edit, eframe/egui 0.37, WinRT toasts.

**Spec:** `docs/superpowers/specs/2026-11-13-backup-mode-design.md`

## Global Constraints

- Config key stays `[links] data_saver`; values `"backup"`, `"when_full"`, `"off"`; `true` → `when_full`, `false` → `off`; missing → `backup`; any other value is an error naming the three values.
- Degraded: within 30 s, ≥3 of last 6 probes failed; or ≥4 connect attempts with ≥50% failed (refused doesn't count); or 3 probes in a row > max(4 × normal, 400 ms), normal = median of non-degraded probe RTTs over the last 10 min, needing ≥5 of them. Cleared after 20 s clean.
- Fast re-probe: after a failed or slow probe the next normal probe is 1 s later, until 3 good probes in a row.
- UDP move-back: checked with the existing 1 s flow check (spec says 2 s or faster); no second move of the same flow within 30 s.
- Backup episode ends when pass 0 picks an uncapped link again and no new connection used a capped link for 10 s.
- UI labels: "Backup only", "When full", "Always". Toasts: "Using mobile data: {home} is down" / "… is unreliable"; "Back on {home} after {duration}. {phone} used {MB}."
- `unsafe` stays denied; no new dependencies; tests never touch the real system; files in `%APPDATA%` only via `safe_write`.
- Comments, docs and UI text: plain, short-sentence English (README style).
- Commits: only when the user has said to commit. Each task ends ready to commit; the final task asks.

## Review Focus

1. **A config written by 0.4 (`data_saver = true`) is saved again from Settings**: the key must become a string, comments kept, no duplicate key. → Task 1 test `settings_rewrites_bool_data_saver_as_string`.
2. **Only one link exists, and it is degraded**: traffic must still flow over it (pass 2/3 allow degraded). → Task 4 test `a_degraded_only_link_still_carries_traffic`.
3. **Both links are capped (two phones)**: Backup mode has nothing uncapped; selection must behave like `when_full`/`off` passes, not fail. → Task 4 test `backup_mode_with_only_capped_links_uses_them`.
4. **The phone hits its daily cap during an episode**: the home line is still down; pass 2 must still use the phone (over-cap) and the episode must not end. → Task 7 test `episode_survives_the_phone_reaching_its_cap`.
5. **A link flaps (down/up every few seconds)**: the episode toasts must not repeat each flap; one pair per episode. → Task 7 test `flapping_home_line_gives_one_episode`.

---

### Task 1: `DataSaver` mode in config and settings

**Files:**
- Modify: `crates/linkfuse-core/src/config.rs` (`LinksConfig.data_saver`, around line 216)
- Modify: `crates/linkfuse-engine/src/settings.rs` (`Settings.data_saver`, lines ~29, 45, 227)
- Modify: every `config.links.data_saver` reader so it compiles (`link.rs` 687/696, `overview.rs` 56, `app.rs` 825/843/1004, `setup.rs` 223/243/365): for now map to `mode != DataSaver::Off` (behaviour unchanged until Task 4)
- Modify: `linkfuse.example.toml`
- Test: in-file `#[cfg(test)]` modules of `config.rs` and `settings.rs`

**Interfaces:**
- Produces: `pub enum DataSaver { Backup, WhenFull, Off }` in `linkfuse_core::config`, re-exported from `linkfuse_core`; `#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]` with `Backup` as default; `impl DataSaver { pub fn as_str(self) -> &'static str }` returning `"backup" | "when_full" | "off"`; custom `Deserialize` accepting bool or string. `LinksConfig.data_saver: DataSaver`. `Settings.data_saver: DataSaver`.

- [ ] **Step 1: Write failing tests** in `config.rs`:

```rust
#[test]
fn data_saver_reads_old_bools_and_the_three_modes() {
    let m = |s: &str| Config::from_toml(&format!("[links]\n{s}")).expect("valid").links.data_saver;
    assert_eq!(Config::from_toml("").expect("valid").links.data_saver, DataSaver::Backup);
    assert_eq!(m("data_saver = true"), DataSaver::WhenFull);
    assert_eq!(m("data_saver = false"), DataSaver::Off);
    assert_eq!(m("data_saver = \"backup\""), DataSaver::Backup);
    assert_eq!(m("data_saver = \"when_full\""), DataSaver::WhenFull);
    assert_eq!(m("data_saver = \"off\""), DataSaver::Off);
}

#[test]
fn a_bad_data_saver_value_names_the_allowed_ones() {
    let err = Config::from_toml("[links]\ndata_saver = \"sometimes\"").unwrap_err().to_string();
    assert!(err.contains("backup") && err.contains("when_full") && err.contains("off"), "{err}");
}
```

and in `settings.rs`:

```rust
#[test]
fn settings_rewrites_bool_data_saver_as_string() {
    let src = "# mine\n[links]\n# keep me\ndata_saver = true\n";
    let mut s = Settings::from_config(&Config::from_toml(src).expect("valid"));
    s.data_saver = DataSaver::Backup;
    let out = apply(src, &s).expect("applies");
    assert!(out.contains("# keep me\ndata_saver = \"backup\"\n"), "{out}");
    assert_eq!(out.matches("data_saver").count(), 1, "{out}");
}
```

`apply(original: &str, s: &Settings) -> Result<String>` is the existing editor in `settings.rs`. Update the existing tests at lines ~515–534 existing tests from `s.data_saver = false` to `DataSaver::Off` and expected text `data_saver = "off"`.

- [ ] **Step 2: Run** `cargo test -p linkfuse-core config` and `cargo test -p linkfuse-engine settings` — expect compile failure (no `DataSaver`).
- [ ] **Step 3: Implement** the enum (serde `untagged`-style visitor: `visit_bool`, `visit_str`; error message `expected "backup", "when_full" or "off"`), switch `LinksConfig` default to `Backup`, `settings.rs` writes `s.data_saver.as_str().into()`. Fix the other readers as listed (compile only, same behaviour). Example config: document the three values in the `data_saver` comment.
- [ ] **Step 4: Run** `cargo test -p linkfuse-core -p linkfuse-engine -p linkfuse-gui` — all pass; `cargo clippy --all-targets -- -D warnings` clean.

---

### Task 2: Degraded state machine (pure)

**Files:**
- Create: `crates/linkfuse-core/src/degraded.rs` (add `pub mod degraded;` in `lib.rs`)
- Test: in-file tests

**Interfaces:**
- Produces:
  - `pub struct Degraded` (`Default`), all timing taken as an `Instant` argument (no clock reads inside).
  - `pub fn probe(&mut self, now: Instant, rtt: Option<Duration>)`
  - `pub fn connect(&mut self, now: Instant, ok: bool)` — callers pass only non-refused outcomes.
  - `pub fn is_degraded(&self) -> bool`
  - `pub fn reason(&self) -> Option<DegradedRule>`; `pub enum DegradedRule { ProbeFailures, ConnectFailures, Latency }` (for the WARN log line).
  - `pub fn wants_fast_probe(&self) -> bool` — true after a failed or slow probe until 3 good probes in a row.
  - `pub fn tick(&mut self, now: Instant) -> Option<bool>` — clears after 20 s clean; returns `Some(new_state)` when `is_degraded` changes (also returned from `probe`/`connect` via the same rule: make those return `Option<bool>` too).
  - `pub fn reset(&mut self)` — for down/new network (baseline and windows forgotten).
  - Constants: `WINDOW = 30 s`, `CLEAR_AFTER = 20 s`, `BASELINE_SPAN = 10 min`, `MIN_BASELINE = 5`, `SLOW_FACTOR = 4.0`, `SLOW_FLOOR = 400 ms`, `SLOW_IN_A_ROW = 3`, `PROBES_LOOKED_AT = 6`, `PROBE_FAILS = 3`, `MIN_CONNECTS = 4`, `FAST_PROBE_GOOD = 3`. Keep at most `PROBES_LOOKED_AT` probes in the window deque and cap the baseline deque at 200 entries.

- [ ] **Step 1: Write failing tests** (all with `let t0 = Instant::now();` and `t0 + secs(n)`):
  - `three_failed_probes_of_six_make_it_degraded` — ok,fail,ok,fail,ok,fail within 30 s → degraded, reason `ProbeFailures`.
  - `failures_older_than_the_window_dont_count` — 2 fails at t0, 1 fail at t0+40 s → not degraded.
  - `half_of_four_connects_failing_makes_it_degraded` — 2 ok + 2 fail → degraded; 3 ok + 1 fail → not; 1 ok + 2 fail (only 3) → not.
  - `latency_rule_waits_for_a_baseline` — 4 probes at 20 ms, then 3 at 900 ms → not degraded (baseline < 5).
  - `three_slow_probes_in_a_row_make_it_degraded` — 5 × 20 ms, then 3 × 500 ms → degraded `Latency`; with 5 × 200 ms baseline, 3 × 500 ms → not (500 < 800).
  - `slow_probes_need_to_be_over_400_ms` — baseline 20 ms, 3 × 300 ms (>80 but <400) → not.
  - `twenty_clean_seconds_clear_it` — degraded at t; `tick(t+19 s)` → still; good probes; `tick(t+20 s)` after last bad event → `Some(false)`.
  - `degraded_probes_dont_move_the_baseline` — while degraded, 900 ms probes aren't added; after clearing, the threshold is still from the 20 ms baseline.
  - `fast_probe_until_three_good` — fail → `wants_fast_probe()`; ok, ok → still true; third ok → false.
- [ ] **Step 2: Run** `cargo test -p linkfuse-core degraded` — fails (module missing).
- [ ] **Step 3: Implement** with three `VecDeque`s (probes `(Instant, Option<Duration>)`, connects `(Instant, bool)`, baseline `(Instant, Duration)`), a slow-in-a-row counter, `last_bad: Option<Instant>`, `degraded: Option<DegradedRule>`. Median by sorting a copy (≤200 items).
- [ ] **Step 4: Run** `cargo test -p linkfuse-core degraded` — pass; clippy clean.

---

### Task 3: Wire degraded into `Link`, health and dial

**Files:**
- Modify: `crates/linkfuse-core/src/link.rs` (`Link` field, `record_probe`, `snapshot`, `LinkSnapshot`, `apply` reset on new network)
- Modify: `crates/linkfuse-core/src/health.rs` (fast re-probe scheduling, tick, WARN/INFO lines)
- Modify: `crates/linkfuse-core/src/dial.rs` (record connect outcomes)
- Test: in-file tests in `link.rs`, `health.rs`, `dial.rs`

**Interfaces:**
- Consumes: Task 2's `Degraded`.
- Produces: `Link::is_degraded(&self) -> bool`; `Link::is_healthy(&self) -> bool` (= up && !pending && !degraded); `Link::wants_fast_probe(&self) -> bool`; `Link::record_connect_outcome(&self, now: Instant, ok: bool) -> Option<bool>`; `Link::tick_degraded(&self, now: Instant) -> Option<bool>`; `LinkSnapshot.degraded: bool`. `record_probe` keeps its signature and also feeds `Degraded::probe(Instant::now(), rtt)`; a transition to down calls `Degraded::reset`.

- [ ] **Step 1: Write failing tests:**
  - `link.rs`: `a_link_with_failing_probes_but_still_up_is_degraded` — `failures_before_down = 10`, probes ok,fail,ok,fail,ok,fail → `is_up() && is_degraded() && !is_healthy()`, snapshot `degraded == true`.
  - `link.rs`: `going_down_forgets_degraded` — degraded link, then enough failures to go down, then one ok → up and not degraded.
  - `dial.rs`: `failed_connects_count_toward_degraded` — fake connector that times out on link A twice and succeeds twice (use the existing fake-connector test setup near `race_table`), then `a.is_degraded()`; refused errors don't count.
  - `health.rs`: `next_probe_is_soon_after_a_bad_one` — unit-test the scheduling function: extract `fn next_due(now, interval, ok: bool, kind, up: bool, fast: bool) -> (Instant, ProbeKind)` from the match at lines ~110–117 and assert that `fast == true` with a success gives `now + 1 s`, otherwise `now + interval`.
- [ ] **Step 2: Run** `cargo test -p linkfuse-core` — new tests fail.
- [ ] **Step 3: Implement.** `Link` gets `degraded: Mutex<Degraded>` (use the file's poison-tolerant lock helpers). In `health.rs`: use `next_due`; once per loop iteration call `link.tick_degraded(now)` for present links; log `tracing::warn!(link, rule = ?r, "link is unreliable: avoided while another link works")` on `Some(true)` and `tracing::info!(link, "link is reliable again")` on `Some(false)` (from any of probe/connect/tick — return the transition to the caller that logs). In `dial.rs` result arm: call `record_connect_outcome(Instant::now(), true)` on success and `(…, false)` on a non-refused error. `apply()`: on `new_network` also reset degraded.
- [ ] **Step 4: Run** `cargo test -p linkfuse-core` — pass; clippy clean.

---

### Task 4: Selection by mode

**Files:**
- Modify: `crates/linkfuse-core/src/link.rs` (`Saver`, `SelectionPass::allows`, `passes`, `saving_data`, `has_usable_v6`, pass doc comment)
- Test: in-file tests in `link.rs` (adapt `data_saver = false` tests to `"off"`)

**Interfaces:**
- Consumes: `DataSaver` (Task 1), `Link::is_degraded`/`is_healthy` (Task 3).
- Produces: `Saver::HealthyUncapped`; `SelectionPass` gets `skip_degraded: bool` (true for pass 0 and pass 1, false for 2 and 3). `pick_kind` and `pick_low_latency` choose the pass-0 saver from the mode: Backup → `HealthyUncapped` for both; WhenFull → `UncappedWithRoom` / `Uncapped` as today; Off → no pass 0. `has_usable_v6` ignores capped links unless mode is `Off`. Task 7 needs to know which pass picked: `pick_kind` and `pick_low_latency` call a private `fn note_pick(&self, link: &Link, pass: usize)` (0 = data saver's pass) right before returning; leave its body empty here.

- [ ] **Step 1: Write failing tests** (helpers `add_static`, `probe_ok` exist in the test module):
  - `backup_mode_keeps_a_busy_home_line_off_the_phone` — home uncapped and busy (drive `note_rate_sample` as the existing `data_saver_keeps_capped_links_for_when_the_others_are_busy` does), phone capped-not-used-up → 20 picks all home. Same setup with `"when_full"` → at least one pick on the phone.
  - `backup_mode_uses_the_phone_when_home_is_down_or_degraded` — home down → phone; home up but degraded → phone; game traffic (`pick_low_latency`) the same.
  - `a_degraded_link_is_skipped_in_every_mode` — mode `"off"`, two uncapped links, one degraded → all picks on the other.
  - `a_degraded_only_link_still_carries_traffic` — single link, degraded → `pick` returns it.
  - `backup_mode_with_only_capped_links_uses_them` — two capped links, mode backup → picks succeed.
  - `ipv6_gate_follows_the_mode` — phone with v6 and a cap: `backup`/`when_full` → `!has_usable_v6()`, `off` → `has_usable_v6()`.
- [ ] **Step 2: Run** `cargo test -p linkfuse-core link` — new tests fail.
- [ ] **Step 3: Implement** per Interfaces; update the pass doc comment above `SelectionPass` to describe the three modes and degraded skipping.
- [ ] **Step 4: Run** `cargo test -p linkfuse-core` — pass (including the old data saver tests); clippy clean.

---

### Task 5: No racing onto the phone in Backup mode

**Files:**
- Modify: `crates/linkfuse-core/src/dial.rs` (`dial_with` race arm, lines ~213–217)
- Test: in-file tests (next to `a_silently_dead_link_is_raced_after_the_delay`)

**Interfaces:**
- Consumes: `DataSaver`, `Link::is_healthy`, `LinkTable::saving_data` (make it `pub(crate)` if needed).
- Produces: `fn LinkTable::race_allowed(&self, first: &Link, next_would_be_capped: bool) -> bool` — false only when mode is Backup, `saving_data()`, `first.is_healthy()`, `first.data_cap().is_none()`, and the next link has a cap. In `dial_with`, the `RACE_DELAY` arm peeks the next pick and skips launching when not allowed. The peek must not count as a pick (no `begin()`, no `note_pick`, no round-robin step): add `pub(crate) fn LinkTable::peek(&self, want_v4: bool, want_v6: bool, exclude: &[usize]) -> Option<Arc<Link>>` sharing the pass logic without those side effects (keep `can_launch` true so a real failure still launches it).

- [ ] **Step 1: Write failing tests:**
  - `backup_mode_does_not_race_a_slow_home_connect_onto_the_phone` — home connector sleeps 2.5 s then succeeds, phone connector instant; mode backup, phone capped → result link is home, took ≥ 2.5 s, phone `total == 0`.
  - `backup_mode_falls_back_to_the_phone_when_home_fails` — home connector returns `TimedOut` after 100 ms → result link is phone.
  - `when_full_still_races_after_the_delay` — same as the first with `"when_full"` → phone wins at ~1.5 s.
- [ ] **Step 2: Run** `cargo test -p linkfuse-core dial` — new tests fail.
- [ ] **Step 3: Implement** per Interfaces.
- [ ] **Step 4: Run** `cargo test -p linkfuse-core` — pass; clippy clean.

---

### Task 6: UDP flows move back

**Files:**
- Modify: `crates/linkfuse-tun/src/flows.rs` (`MoveReason`, the `check.tick()` arm, the move log line)
- Test: in-file tests (next to `udp_flow_moves_to_another_link_when_its_link_goes_down`)

**Interfaces:**
- Consumes: `DataSaver`, `Link::is_healthy`, `pick_for_udp`.
- Produces: `MoveReason::BackHome`. On each check tick, when mode is Backup, `out.link.data_cap().is_some()`, the last move was ≥ 30 s ago (`MOVE_BACK_HOLD = 30 s`; start of flow counts as a move), and `pick_for_udp(ctx, dst, &[out.link.id])` returns a link with no cap → move with log `"moved UDP flow back"` and `why = "home line healthy again"`.

- [ ] **Step 1: Write failing tests** (use `tokio::time::pause()` + `advance` as the neighbouring tests do, or their real-time pattern):
  - `udp_flow_moves_back_when_home_is_healthy_again` — home down at start → flow opens on phone; home comes back up (probe ok) → within 31 s of flow start + 1 s the echo arrives via home (`home.snapshot().total` or `udp_active`), phone `udp_active == 0`.
  - `udp_flow_does_not_move_back_twice_within_30_s` — after moving back, home briefly down (flow moves to phone), up again after 5 s → flow stays on phone until 30 s after the last move.
  - `when_full_mode_never_moves_back` — same as the first in `"when_full"` → stays on phone.
- [ ] **Step 2: Run** `cargo test -p linkfuse-tun flows` — new tests fail.
- [ ] **Step 3: Implement** per Interfaces; a failed `open_outbound` on move-back keeps the old socket (no error).
- [ ] **Step 4: Run** `cargo test -p linkfuse-tun` — pass; clippy clean.

---

### Task 7: Backup episodes

**Files:**
- Create: `crates/linkfuse-core/src/backup.rs` (`pub mod backup;`)
- Modify: `crates/linkfuse-core/src/link.rs` (`note_pick` hook from Task 4 feeds the tracker; `LinkTable::backup_episode()`)
- Modify: `crates/linkfuse-engine/src/lib.rs` (`EngineStatus.backup`, ticking the tracker once a second in the existing rates/status task, INFO log lines)
- Test: in-file tests in `backup.rs` and `link.rs`

**Interfaces:**
- Produces in `backup.rs`:
  - `pub enum BackupReason { Down, Unreliable }`
  - `#[derive(Clone, Debug)] pub struct BackupEpisode { pub since: SystemTime, pub started: Instant, pub reason: BackupReason, pub home: String, pub backup: String, pub backup_bytes_at_start: u64 }`
  - `pub struct BackupTracker` with `fn on_fallback_pick(&mut self, now: Instant, wall: SystemTime, home: &Link /* best uncapped link: down or degraded */, backup: &Link)`, `fn on_saving_pick(&mut self, now: Instant)`, `fn tick(&mut self, now: Instant, backup_bytes_now: u64) -> Option<BackupEvent>`, `fn current(&self) -> Option<BackupEpisode>`.
  - `pub enum BackupEvent { Started(BackupEpisode), Ended { episode: BackupEpisode, duration: Duration, backup_bytes: u64 } }`
  - Rules: `Started` once, on the first fallback pick while none is running; reason `Down` if the best uncapped link is not up (or absent), `Unreliable` if up but degraded. `Ended` when a saving pick happened and no fallback pick for `END_QUIET = 10 s`. Only in Backup mode while `saving_data()`.
- `LinkTable::take_backup_events(&self, now: Instant) -> Vec<BackupEvent>` (ticks); `LinkTable::backup_episode(&self) -> Option<BackupEpisode>`.
- `EngineStatus.backup: Option<BackupEpisode>`; the engine logs `info!(home, backup, reason, "using the backup")` and `info!(home, backup, secs, mb, "back on the home line")`.
- `LinkSnapshot` unchanged; GUI reads `EngineStatus.backup` and the events (Task 8). Events reach the GUI through the status it already polls: add `EngineStatus.backup_events: Vec<BackupEvent>` drained by `Engine::status()`.

- [ ] **Step 1: Write failing tests** (`backup.rs`, fake `Instant`s):
  - `first_fallback_pick_starts_one_episode` — two fallback picks → one `Started`, reason `Down`.
  - `unreliable_home_gives_reason_unreliable`.
  - `episode_ends_ten_quiet_seconds_after_home_is_used_again` — saving pick at t, no fallback → `tick(t+9 s)` none, `tick(t+10 s)` `Ended` with `backup_bytes = now - at_start`.
  - `flapping_home_line_gives_one_episode` — fallback, saving, fallback (within 10 s), saving, … for 60 s → exactly one `Started`, one `Ended` at the end.
  - `episode_survives_the_phone_reaching_its_cap` — in `link.rs`: home down, phone capped & used up → `pick` (pass 2) still returns phone, `note_pick` counts it as fallback, episode still running.
  - `no_episodes_outside_backup_mode` — mode `"when_full"` → no events.
- [ ] **Step 2: Run** `cargo test -p linkfuse-core backup` — fail.
- [ ] **Step 3: Implement.** `note_pick(link, pass)`: pass 0 → `on_saving_pick`; later pass with `link.data_cap().is_some()` → `on_fallback_pick` with the best uncapped link (present one, else the first uncapped link by id). Engine: drain events once a second in the task that already samples rates, log, and push to the status queue (cap it at 16).
- [ ] **Step 4: Run** `cargo test -p linkfuse-core -p linkfuse-engine` — pass; clippy clean.

---

### Task 8: GUI — mode control, banner, toasts, tray

**Files:**
- Modify: `crates/linkfuse-gui/src/app/settings_page.rs` (`data_saver_row` → `data_saver_row(ui, &mut DataSaver) -> bool` using the existing sliding segmented control from `widgets.rs`; explanation line per mode)
- Modify: `crates/linkfuse-gui/src/app/setup_page.rs`, `crates/linkfuse-gui/src/setup.rs` (`data_saver: DataSaver`, default `Backup`)
- Modify: `crates/linkfuse-gui/src/tray.rs`, `crates/linkfuse-gui/src/app.rs` (`TrayAction::ToggleDataSaver` → `TrayAction::DataSaver(DataSaver)`; `Change::DataSaver(DataSaver)`; three radio items under Settings ▸ "Mobile data")
- Modify: `crates/linkfuse-gui/src/app/overview.rs` (banner + "N connections still on {backup}"; line under capped connection per mode)
- Modify: `crates/linkfuse-gui/src/notify.rs` (episode toasts; suppress the home link's "stopped working / was disconnected / working again" toasts while mode is Backup and an episode covers them)
- Test: in-file tests in `notify.rs` and `setup.rs`

**Interfaces:**
- Consumes: `DataSaver`, `EngineStatus.backup`, `EngineStatus.backup_events`, `BackupEvent`, `BackupReason`.
- Produces: `notify::episode_message(e: &BackupEvent) -> (String, String)`; `Watcher::observe` gets the mode and the current episode to decide suppression.

Explanation lines (exact copy):
- Backup only: "Connections with a cap are used only when the others are down or unreliable."
- When full: "Connections with a cap are used when the others are down, unreliable or full."
- Always: "Connections with a cap are used like any other until they reach their cap."

Banner: "Using the backup since {HH:MM}: {home} is down." / "… {home} is unreliable." After the episode, while the backup link still has active connections: "{n} connections still on {backup}. New ones use {home}."

- [ ] **Step 1: Write failing tests:**
  - `notify.rs`: `episode_toasts_say_why_and_how_much` — `Started` Down → body "Using mobile data: Ethernet 2 is down"; Unreliable → "… is unreliable"; `Ended` 133 s, 14 MB → "Back on Ethernet 2 after 2 min 13 s. Ethernet 3 used 14 MB." (use `linkfuse_engine::format` helpers for duration and MB).
  - `notify.rs`: `home_link_toasts_are_left_to_the_episode_in_backup_mode` — Backup mode, episode running for home "Ethernet 2": home Up→Gone gives no toast from `Watcher`; in `"when_full"` it still does.
  - `setup.rs`: `new_setups_choose_backup_only` — default setup → `Settings.data_saver == DataSaver::Backup`; update `choices_go_to_excluded_caps_and_data_saver` to `DataSaver::Off`.
- [ ] **Step 2: Run** `cargo test -p linkfuse-gui` — fail.
- [ ] **Step 3: Implement** per Interfaces and copy.
- [ ] **Step 4: Run** `cargo test -p linkfuse-gui` — pass; clippy clean. Visual check: build release, run a test copy with `--proxy` and a scratch `APPDATA`/`LOCALAPPDATA` (see CLAUDE.md), capture the Settings caps card and Overview with `PrintWindow` (never the screen).

---

### Task 9: Docs, full checks, install, live tests

**Files:**
- Modify: `README.md` (data saver section → three modes, degraded links, backup episodes), `CHANGELOG.md` ("Not released yet" → 0.5.0 Added/Changed; note the new default for configs without the key), `docs/roadmap.md` (add a 0.5 section with Done + Test results), `Cargo.toml` workspace version `0.5.0`, `CLAUDE.md` (add `degraded.rs`, `backup.rs` to the core row)

- [ ] **Step 1:** Update the docs as listed.
- [ ] **Step 2: Run** `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo deny check`, `cargo audit` — all clean (audit: only the 4 Linux-only unmaintained warnings).
- [ ] **Step 3:** `cargo build --release`; check VERSIONINFO 0.5.0; warn the user about UAC, then install with `scripts\install.cmd`; confirm Program Files hashes match `target\release`.
- [ ] **Step 4: Live tests** (user's real config; switch it to Backup only in Settings first and confirm the file keeps its comments):
  1. Heavy download (8 × 39 MB) on home → phone `used_today` unchanged.
  2. Unplug the home USB Ethernet cable ≥ 15 s with a 0.5 s HTTP monitor → new connections OK within 3 s, banner + start toast; replug → back within 15 s, end toast with duration and MB.
  3. One hour of normal use → phone ≤ 1 MB.
  4. Switch modes from the tray; check the log and file.
- [ ] **Step 5:** Record results in `docs/roadmap.md`; ask the user whether to commit, push and open the PR.
