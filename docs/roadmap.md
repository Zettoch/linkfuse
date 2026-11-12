# Roadmap: 0.3 and 0.4

0.3.0 is released. Developing and testing needs Smart App Control off: with it on, newly built
programs (and often the compiler's own helpers) are blocked until Microsoft clears them.

## 0.3: reliability (released 2026-11-12)

Goal: LinkFuse runs for days without attention, and when something goes wrong it leaves enough
behind to find out why.

### Done

- **Crash record**: a panic hook in both programs writes the message and its place in the code
  to the log and to `crash.log` (64 KB, newest crashes kept).
- **Watchdog**: every background task, the proxies and the virtual adapter's tasks are named;
  one that ends is noticed within a second. LinkFuse restarts once; a second failure within 10
  minutes stops it with a message (window, notification, or the console app's error).
- **Previous log kept** as `*.prev.log`.
- **The daily cap follows the phone** to its new adapter name (found in the 0.2.0 tests: the
  phone came back as "Ethernet 4" and its cap, set for "Ethernet 3", silently stopped applying).

### Test results

- **Long run** (7 h 40 min overnight, whole-system mode): handles, threads, working set and CPU
  flat (about 0.3% of one core); no crash; the only WARN was a real outage. The window's private
  memory rose from 164 MB and levelled off at about 230 MB. Follow-up tests on the same day
  showed this is a high-water mark (the memory allocator and the graphics driver keep memory for
  reuse), not a leak: 1,200 new connections added nothing, three rounds of downloads (about
  230 MB) added nothing, and a window drawing 30 frames a second stayed flat. The engine alone
  (`linkfuse.exe`, proxy mode) used about 3 MB.
- **Sleep and wake** in whole-system mode: the virtual adapter and routes survived; both links
  were back 2 to 5 s after wake. No extra handling needed.
- **Silent link death** happened for real during the long run: the home line stopped receiving
  for about 6 s. "Traffic sent but nothing received for 2 s" was logged and the link marked down
  0.6 s later; its UDP flows moved to the phone, and it was used again once it recovered.
- **Cap follows the phone**: Ethernet 3 → Ethernet 4 moved the cap and today's use, saved with
  the config's comments kept. The way back couldn't be tested: Windows no longer has the old
  adapter, and the PC has no other free USB port. Both directions run the same code, which the
  automatic tests cover.
- No ipstack noise in the log in daily use.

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
