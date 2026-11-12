# LinkFuse 0.5: the phone as a backup

Date: 2026-11-13. Status: approved in chat, waiting for review of this written spec.

## Why

The home line is now about 300 Mbit/s (measured 2026-11-13: 318 MB in 8.4 s), and the phone
gives about 80 Mbit/s with a 1 GiB daily cap. Combining adds little speed; the phone is worth
most as a **backup**: unused while the home line works, used at once when it is down or clearly
broken, and left again when the home line is back.

Today's data saver (0.2) already keeps the phone out of light use, but still uses it when the
home line is full (busy) and when a new connection over the home line takes longer than 1.5 s
(connection racing). It also cannot tell a home line that is up but broken (heavy loss, huge
latency) from a healthy one.

## Goals and success criteria

1. **Backup only**: with the home line healthy, one hour of normal use spends no phone data
   except health probes (at most about 1 MB).
2. **Fast failover**: unplugging the home line's USB cable (at least 15 s) gets new connections
   working within 3 s; a UDP flow (game, call) has a gap under 2 s.
3. **Broken, not just dead**: a home line that is up but losing many connections or probes, or
   whose latency jumps far above its normal, is treated like a dead one until it is clean again.
4. **Back home**: after the home line's cable is plugged back in, new connections and UDP
   flows return to it within 15 s. After a degraded spell it takes 20 s of clean behaviour
   (section 3), so that a flaky line doesn't flap.
5. **Visible**: the user can see when the backup is in use, why, for how long and how much
   phone data it used.

Out of scope: bonding (moving a running TCP connection needs a server), per-app rules, an
outage list on the History screen (the log has it), simulating a broken line live (needs
third-party tools; covered by automatic tests).

## 1. The setting

`[links] data_saver` takes one of three strings:

| Value | Settings label | Links with a daily cap are used… |
|---|---|---|
| `"backup"` | Backup only | only when no link without a cap is healthy (new) |
| `"when_full"` | When full | also when the uncapped links are busy (0.2 behaviour) |
| `"off"` | Always | like any other link |

- Old files keep working: `true` reads as `"when_full"`, `false` as `"off"`. A missing key
  means `"backup"` (the default changes). Any other value is a config error that names the
  three allowed values.
- `Config.links.data_saver` becomes `enum DataSaver { Backup, WhenFull, Off }` (serde accepts a
  bool or a string). `settings.rs` writes the string form, keeping comments as today; the key
  is rewritten only when the user changes it.
- GUI: the "Save mobile data" switch (Settings → Daily data caps, and first-run step 2) becomes
  a three-way segmented control **"Mobile data: Backup only / When full / Always"** with one
  line explaining the chosen mode. New setups default to Backup only.
- Tray: the Settings ▸ item becomes a submenu with the three choices (radio-style check).
- Everything that asked "is data saver on?" now asks "is the mode not Off?": the IPv6 gate
  (`has_usable_v6` ignores capped links), the Overview line under a capped connection.
- `linkfuse.example.toml`, README and CHANGELOG describe the three modes.

"Has something to save" stays as today (`saving_data`): the mode matters only while some up
link has a cap that isn't used up.

## 2. Choosing a link

A link is **healthy** when it is up, not pending, and not degraded (section 3).

The data saver pass 0 (`SelectionPass::saving`) gets a new saver kind:

- `Backup` mode, bulk and game traffic: `Saver::HealthyUncapped`: up links without a cap that
  are not degraded. Busy does not matter.
- `WhenFull` mode: unchanged (`UncappedWithRoom` for bulk, `Uncapped` for game traffic), and
  degraded links are skipped too.
- `Off`: no pass 0.

Passes 1 to 3 are unchanged, except that **pass 1 also skips degraded links** (in every mode):
a broken link is used only when nothing better is up. Passes 2 and 3 still allow degraded links,
so a degraded-only network still works.

When pass 0 finds nothing (the home line is down or degraded), the later passes pick the phone:
this is the failover.

## 3. Degraded links

New per-link state, kept in `Link` next to `up`/`pending` and shown in snapshots. A link that
is up becomes **degraded** when, within the last 30 s, any of these holds:

- **probe failures**: at least 3 of its last 6 health probes failed (without the link being
  marked down; a down link is simply down);
- **connection failures**: at least 4 new outgoing connections were attempted over it and at
  least half failed (refused by the target doesn't count; timeouts and network errors do);
- **latency**: 3 probes in a row took more than both 4× the link's normal latency and 400 ms.
  "Normal" is the median of its probe times over the last 10 minutes while not degraded; until
  there are 5 such probes, the latency rule doesn't apply.

It stops being degraded after **20 s with none of these** (successful probes, no failed
connections, latency back under the limit).

Probing: after a failed or slow probe, the next normal probe comes after 1 s instead of
`health.interval_secs` (5 s), until 3 good probes in a row. This keeps detection within the
30 s window without probing more in normal times.

Only links that the choice can avoid matter, but the state is tracked for every link (it is
cheap and shows up in the UI).

## 4. Connection racing

`dial` races a second link when the first hasn't connected within 1.5 s (`RACE_DELAY`). In
**Backup** mode, while saving data, the race does **not** start a link with a cap if the first
link is healthy and has no cap. The connection then waits for its normal timeout; if it fails
(or the first link's attempts are used up), it is tried over the phone as today, and the
failure counts toward the degraded rule and marks the link suspect (urgent probe) as today.

`WhenFull` and `Off` race as today.

## 5. Going back to the home line

- New connections: as soon as the home line is healthy again (up, passed its check, not
  degraded), pass 0 picks it. A link coming back from down already needs a passing probe; a
  link leaving degraded needs 20 s clean (section 3). Together this gives the 10–20 s settle
  the design asked for without a separate timer.
- UDP flows: today they move only away from a link that went down. New: a flow on a link with a
  cap, in Backup mode, checks every 2 s (with its existing check) whether pass 0 now finds a
  healthy uncapped link; if so it moves there and logs "moved UDP flow back" with the reason.
  A flow that moved back is not moved again for 30 s (no flapping).
- TCP connections already on the phone stay there until they close. The Overview says how many.

## 6. Showing it

A **backup episode** starts when the mode is Backup, a link with a cap carries traffic chosen
by a later pass (pass 0 found nothing), and ends when pass 0 picks a home link again and no new
connection has used the phone for 10 s. The engine tracks it (`EngineStatus.backup:
Option<BackupEpisode { since, reason: Down | Degraded, link, bytes_at_start }>`), so the GUI and
the console app see the same thing.

- **Overview**: a banner while an episode runs: "Using the backup since 21:04: Ethernet 2 is
  down" (or "is unreliable"), plus "N connections still on Ethernet 3" after the home line is
  back and old connections remain.
- **Notifications** (if on): at the start, "Using mobile data: Ethernet 2 is down" (or "is
  unreliable"); at the end, "Back on Ethernet 2 after 2 min 13 s. Ethernet 3 used 14 MB." These
  replace the existing "was disconnected / is working again" toasts for the home link while in
  Backup mode, so the user gets one pair, not two.
- **Log**: INFO lines for episode start/end with link, reason, duration and phone bytes; WARN
  when a link becomes degraded, with which rule fired; INFO when it is clean again.
- **Console** (`linkfuse run`): the same log lines; no new UI.

## 7. Testing

Automatic (no network needed, fake clock where timing matters):

- config: `true`/`false`/the three strings/missing/bad value; settings round trip keeps
  comments and writes the string form.
- selection: Backup mode keeps busy home traffic off the phone; uses the phone when home is
  down, pending or degraded; game traffic follows the same rule; `WhenFull`/`Off` unchanged
  except degraded skipping; IPv6 gate per mode.
- degraded state machine: each of the three rules triggers; clean 20 s clears it; down
  overrides degraded; latency rule waits for 5 baseline probes; fast re-probe schedule.
- dial: in Backup mode a slow healthy home connect is not raced to the phone; a failing one
  falls back to the phone; `WhenFull` still races after 1.5 s.
- UDP: a flow on the phone moves back when home is healthy again, and not twice within 30 s.
- episode tracking: start/end, reason, bytes, the one-pair-of-toasts rule.

Live (installed release build, whole-system mode, home "Ethernet 2" + phone):

1. One hour of normal use in Backup mode → phone usage ≤ 1 MB.
2. Heavy download on home → phone stays at 0 (it used to overflow in When full mode; repeat
   with When full to see the difference).
3. Unplug the home line's USB cable for ≥ 15 s with a ping/HTTP monitor running → new
   connections work within 3 s, UDP gap < 2 s, banner and toast; replug → back home within
   15 s, end toast with duration and MB.
4. Switch the mode in Settings and the tray; check the saved file keeps its comments.

## Files expected to change

- core: `config.rs` (DataSaver enum), `link.rs` (healthy/degraded, passes, saver kinds,
  `has_usable_v6`), `health.rs` (probe history, fast re-probe), `dial.rs` (race rule, failure
  accounting), `rates.rs` or a new `degraded.rs` (the state machine, unit-testable on its own).
- tun: `flows.rs` (move back).
- engine: `lib.rs` (backup episode in status), `settings.rs` (string form).
- gui: `settings_page.rs`, `setup_page.rs`, `setup.rs`, `app.rs` (tray change), `tray.rs`,
  `overview.rs` (banner), `notify.rs` (episode toasts).
- docs: README, CHANGELOG, `linkfuse.example.toml`, `docs/roadmap.md` (add 0.5).
