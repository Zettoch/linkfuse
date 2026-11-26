# Roadmap: 0.3 to 0.6

0.3.0 to 0.5.0 are released; 0.6.0 waits for its live tests on a real server. Developing and
testing needs Smart App Control off: with it on, newly built programs (and often the compiler's own helpers) are blocked
until Microsoft clears them.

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

## 0.4: polish (released 2026-11-12)

### Done

- **First-run setup**: without a `linkfuse.toml`, the window shows three steps instead of the
  Overview, and LinkFuse doesn't start until *Finish*: the connections found (type, public IP,
  shared lines flagged, to switch one off), daily caps with *Save mobile data* (metered and
  phone connections suggested), and start when I log in. *Finish* saves like the Settings
  screen and starts LinkFuse; a failed save starts nothing.
- **Spotting metered connections**: Windows' *Metered connection* flag (WinRT
  `ConnectionProfile.GetConnectionCost()`) and phone USB tethering (by driver) are pointed out
  in the caps card, the setup and `linkfuse list`. It only suggests: a cap is never set without
  the user switching it on.
- **Data use history**: one line per day per connection in `usage-history.toml`, kept for 13
  months. The Overview shows "this month" per connection; the History screen shows the last 30
  days as bars plus monthly totals.
- **Safer user files**: everything LinkFuse writes in `%APPDATA%` and `%LOCALAPPDATA%` goes
  through a temporary file opened without following links, and is read with a size limit.

### Test results

- **Metered**: switching on Windows' *Metered connection* for the home line showed "metered" in
  `linkfuse list` (the query takes about 40 ms) and the suggestion in the caps card and the setup.
  Windows' Ethernet settings page can open the LinkFuse adapter instead of the real one: pick
  the right adapter there.
- **Phone**: the phone's USB tethering showed "phone" in the same places.
- **First run** from the installed copy (as administrator, empty settings folder): nothing
  started before *Finish*; the saved file held the chosen cap with its header comment first;
  LinkFuse started, and start at login created the scheduled task.
- **File-link tests** run in CI (GitHub's Windows runner can make file links; this PC can't
  without Developer Mode, so they skip here and are made to fail in CI if they can't run).

### Deferred

- **Update check**: only useful once there is a public download (a GitHub release). While the
  repository is private, it is left out. With public releases: a *Check for updates* button
  that asks only when clicked and opens the release page. It never downloads or installs
  anything by itself.

## 0.5: the phone as a backup (released 2026-11-13)

Goal: with a fast home line, keep the phone (mobile data) idle while the home line works, use it
at once when the home line is down or unreliable, and come back when it's fine again. Spec:
`docs/superpowers/specs/2026-11-13-backup-mode-design.md`.

### Done

- *Mobile data*: Backup only (default) / When full / Always (`[links] data_saver`).
- Unreliable (degraded) links: probe failures, connection failures, latency far above normal.
- No 1.5 s racing onto the phone while the home line is healthy (Backup only).
- UDP flows move back to the home line; backup episodes with banner, notifications and log.

### Test results

Installed release build, whole-system mode, home "Ethernet 2" (now about 300 Mbit/s) and the
phone "Ethernet 3" with a 1024 MiB cap:

- **Settings**: switching to *Backup only* saved `data_saver = "backup"` with the file's comments
  kept. The tray's *Mobile data* and *IPv6* choices switch and restart cleanly (the IPv6 choices
  had always been grey: fixed).
- **Busy home line**: 8 × 39 MB downloads, twice (636 MB at about 320 Mbit/s): the phone carried
  nothing, and the home line wasn't taken for unreliable.
- **Dead destination**: 6 connections to a port that never answers (`1.1.1.1:81`): no
  "unreliable", no backup episode. Over the phone, the mobile operator completes the TCP
  handshake for any port, so failed connections can't be trusted to judge a link: they only make
  the health checks come sooner.
- **Unplugging the home line** (about 40 s, a request every 0.5 s): 0 of 135 HTTP requests failed;
  the unplug was noticed in about 1.2 s (adapters are now rescanned every second; with 2 s a UDP
  flow was cut for up to 3 s); a UDP flow was cut for about 1.7 s; "Using mobile data: Ethernet 2
  is down." at once. Plugged back: home in use again within 30 ms, UDP flows back within 1 s, and
  "Back on Ethernet 2 after 49 s. Ethernet 3 used 207.9 KiB."
- **Phone data while the home line works** (51 minutes of normal use, the PC busy with about
  1.8 GB over the home line, LinkFuse restarted several times): about 32 KB on the phone, from
  the health checks; nothing at all in the last 11 minutes. The goal was at most 1 MB an hour.
- A final review found five ways the home line could be taken for broken (one failed site, a dead
  host retried, a full line, a line that keeps dropping out) or announced wrongly; all fixed with
  tests before the live tests above.

## 0.6: a tunnel to your own server (released 2026-11-27)

Goal: connections that are already running survive a line drop. They go through an encrypted
tunnel to the user's own server, so sites see the server's address, and the tunnel moves to
another link within 2 s. Spec: `docs/superpowers/specs/2026-11-13-tunnel-design.md`; plan:
`docs/superpowers/plans/2026-11-13-tunnel.md`.

### Done

- **Protocol** (`linkfuse-wire`): Noise IK (X25519, ChaCha20-Poly1305, BLAKE2s) via `snow`, a
  16-byte header with a version byte and a path id, rekey every 120 s, a replay window of 2,048
  packets, mac1 so the server stays silent to strangers, keys wiped on drop where we hold them.
- **Server** (`linkfuse-server`, Linux): one UDP port, one PC, IPv4 only, never forwards to
  local, private or special addresses; handshakes rate-limited. Install script with nftables
  and iptables rules and a hardened systemd unit (no `CAP_NET_ADMIN`). First security audit
  done; its findings are fixed.
- **Client** (`linkfuse-tun`): one path per link, keep-alives (250 ms on the active path, 5 s
  on a capped standby), a path is dead after 1 s without an answer, failover under 2 s,
  fail-open after 5 s without the server, retries up to every 30 s. The tunnel's link is the
  best healthy link without a cap; a capped link only when none is healthy.
- **Which flows** (splitter): modes Off / All / Only listed / All except listed, apps and sites
  lists (a listed name wins for a shared address), built-in never-tunnelled ranges, live rule
  changes for new flows.
- **DNS**: LinkFuse answers DNS on 198.18.0.2 (UDP and TCP), tunnelled names through the tunnel
  (1.1.1.1, then 8.8.8.8), direct names at the link's own DNS servers; well-known encrypted DNS
  services refused while the Sites list has entries.
- **Keys and pairing**: the PC's key encrypted with DPAPI (`tunnel-key.bin`), `linkfuse server
  pair [--new-key]`, `linkfuse tunnel status`, *Settings → Tunnel*.
- **Window**: tunnel card on the Overview, the month's total through the server, tray
  *Settings ▸ Tunnel*, notifications when the tunnel is unavailable and back.

### Test results

Release build, whole-system mode, mode *All except listed*. The server: an Oracle Cloud A1 VM
(Ubuntu 26.04, arm64), first with 1 OCPU, then with 2. Home "Ethernet 2" (about 450 Mbit/s)
and the phone "Ethernet 3":

- **Install**: `scripts/server-install.sh` worked the first time. The service waits for the
  PC's key, as documented.
- **Unplugging the home line** during a download (one TCP connection): the tunnel moved to the
  phone in the same millisecond, and the download finished intact, with no gap. Plugged back:
  the tunnel was home again 0.35 s after the link came up.
- **Server restart** (`systemctl restart`) during a download: one pause of 2.9 s, and the
  download finished intact.
- **Server stopped**: about 5 s later the tunnel counted as unavailable (with a notification),
  and new connections went direct. A download that was running got a reset at its next send
  after the 30 s wait. Before a fix found in this test, it hung until its own timeout. Server
  started again: the tunnel came back by itself within about 15–20 s (the retries wait up to
  30 s).
- **Latency** (TCP connect, best of 5): the tunnel adds about 1–5 ms.
- **Sites**: listed sites went direct (the home line's address), the others through the
  server. A Save applied it at once.
- **Sleep and wake**: the tunnel was back about 4 s after the wake (first on the phone, then
  home), and DNS on 198.18.0.2 answered.
- **Throughput** (downloads through the tunnel): about 170 Mbit/s with 1 OCPU, about 200 Mbit/s
  with 2 OCPU, while the home line alone gives about 450. The limit is the server's single
  packet loop (it used about 0.75 of a core), not the VM. The goal was at least 150 (target
  about 300).
- Not measured: the phone's keep-alive data over an hour.

### Known limits

Small things found in reviews and in the live tests, left as they are for 0.6:

- Through the tunnel, a download gets about 200 Mbit/s with a 2-OCPU Oracle A1 server (about
  170 with 1 OCPU), even on a faster home line: the server handles each packet on its own, in
  one loop. Batches of packets per system call, or a second worker, are for 0.7. Until then,
  *All except listed* with large-download apps or sites listed keeps those at full speed.
- Right after the server starts, its handshake limit can let a few extra handshakes through in
  the first 100 ms.
- When the PC can't keep up with a fast download through the tunnel, uploads can wait behind
  it.
- A handshake gives up after 1 s and tries again. Over a phone whose upload is full, that can
  be too short a few times in a row.
- While the home line is down, an idle tunnel on the phone costs about 45 MB a day in
  keep-alives (plus about 5 MB for path messages).
- Packets that arrive out of order while the tunnel moves home, to the phone and home again can
  make a path count as confirmed too early. It heals with the next data packet.
- When two links are both unreliable, the tunnel may move back and forth between them. Moving
  is seamless, so connections don't notice.
- After a server restart, the tunnel may use the phone for about a second before it returns
  home.
- Settings: app names are lower-cased letter by letter, so a Greek capital Σ at the end of a
  name doesn't match the final ς. Saving a changed Apps or Sites list rewrites the whole list
  in `linkfuse.toml`, so comments inside the list are lost (comments around it are kept).

## After 0.6

- **0.7**: bonding (one download over several links at once), on the tunnel's packet format;
  a faster server (batches of packets per system call).
- **0.8**: game routes through the server.
- **1.0**: feature freeze, a full security review, documentation, release.
- **2.0**: distribution to other computers (code signing or the Microsoft Store).
- Security, from audit 2 (no version yet):
  - A pairing record that only an administrator can change (in the registry or
    `%ProgramData%`), checked at each start, so a program running as you can't point the
    tunnel at another server (today the server and key are in `linkfuse.toml`, which such a
    program can change).
  - Find `%APPDATA%` and `%LOCALAPPDATA%` through Windows' known-folder lookup instead of the
    environment variables, which a program running as you can set for programs you later
    start as administrator.
