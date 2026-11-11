# Roadmap: 0.3 and 0.4

0.2.0 is written and waits for its tests (see `release-checklist.md`). Developing and testing
needs Smart App Control off: with it on, newly built programs (and often the compiler's own
helpers) are blocked until Microsoft clears them.

## 0.3: reliability

Goal: LinkFuse runs for days without attention, and when something goes wrong it leaves enough
behind to find out why.

### Crash record

Today there is no panic hook. A panic on the window's thread closes LinkFuse without a trace, and
a panic in a background task (health checks, weights, usage saving, public IPs) ends only that
task, silently: links would stop being checked while traffic still flows.

- A panic hook in both programs writes the message and its source location to the log and to
  `%LOCALAPPDATA%\LinkFuse\crash.log` (the last few crashes only). Release builds are stripped,
  so the location (file and line) is the useful part, not a backtrace.
- An engine watchdog checks once a second that every background task is still running. If one
  has ended while LinkFuse runs, it logs an ERROR with the reason and restarts LinkFuse once; a
  second failure within 10 minutes stops it and says so in the window and in a notification.
- Test: a test-only task that panics, checked to end in a log line, a crash record and one
  restart.

- The same watchdog covers the virtual adapter: if reading from it fails (the adapter was
  disabled or removed), whole-system mode stops with a clear message instead of staying
  "running" with nothing to carry.

### Long runs

- The soak recorder (`target\soak\soak.ps1`: memory, handles, threads, CPU time and log
  warnings every 5 minutes) on 0.2 for 24 hours or more of normal use. Pass: after the first
  hour, memory stays within about ±10% and handles stay flat.
- Fix whatever keeps growing. Candidates: per-flow state, the 2-minute graph history, the
  connection sets (finished entries are dropped only when a new connection arrives).

### Sleep, resume and network changes

Nothing handles sleep explicitly today. After resume, adapters reappear and health checks bring
links back, but open TCP connections are gone, and whether the virtual adapter and routes
survive is untested.

- Live tests first: sleep for 5 minutes in whole-system mode; switch Wi-Fi networks; unplug and
  replug the USB Ethernet; phone tethering off and on.
- Likely fixes: check at every rescan that LinkFuse's routes are still there and add them back if
  Windows dropped them; re-check every link at once after resume, detected as a jump of more than
  30 s between two ticks of the 2-second rescan (no extra Windows API needed).

### Silent link death, live

The 2-second stall check (a link that sends but receives nothing) is so far tested only in unit
tests. Live test: a download running, then the home router's internet cable unplugged (the local
network stays up). Expected: "traffic sent but nothing received for 2 s; checking the link" and
the link down within about 4 s, new connections on the phone.

### Log

- Confirm the 0.2 log has no ipstack noise in daily use.
- Keep the previous run's log (`linkfuse-gui.prev.log`) instead of replacing it at each start, so
  a crash can still be investigated after LinkFuse was opened again.

Estimate: 3 to 5 sessions.

## 0.4: polish

### First-run setup

When there is no `linkfuse.toml`, the window shows three short steps instead of the Overview:

1. The connections found (name, type, public IP once known), with any that share a line
   flagged, using the existing shared-line check, to switch off.
2. Which ones cost money per GB, with a daily cap and *Save mobile data* (see below for the
   suggestion).
3. Start when I log in, yes or no.

It then saves the settings the way the Settings screen does and starts LinkFuse.

### Spotting metered connections

Windows knows when a connection is metered (Settings → Network → *Metered connection*; WinRT
`ConnectionProfile.GetConnectionCost()`). Phone USB tethering usually appears as a "Remote NDIS"
Ethernet adapter and is not marked metered, so LinkFuse also suggests a cap for such adapters.
It only suggests: a cap is never set without the user saying yes.

### Data use history

`usage.toml` keeps today only. A history file gets one line per day per connection (date, name,
bytes), kept for 13 months, a few KB in all. The Overview adds "this month" per connection, and a
small History screen shows the last 30 days as bars plus monthly totals. The day boundary is the
existing rollover at local midnight.

### Update check

Only useful once there is a public download (a GitHub release). While the repository is
private, it is left out. With public releases: a *Check for updates* button that asks only when
clicked and opens the release page. It never downloads or installs anything by itself.

Estimate: 3 to 5 sessions.

## After 0.4

- **1.0**: feature freeze, a full security review, documentation, release.
- **2.0**: bonding mode (one download over several links; needs a server) and distribution to
  other computers (code signing or the Microsoft Store).
