# Roadmap: 0.3 to 1.0

0.3.0 to 0.8.2 are released. Developing and testing needs Smart App Control off: with it on,
newly built programs (and often the compiler's own helpers) are blocked until Microsoft clears
them.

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

- **Update check**: only useful once there is a public download (a GitHub release), so it was
  left out until then. Done in 0.8.2.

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
  one loop. Fixed in 0.7 (see below).
- Right after the server starts, its handshake limit can let a few extra handshakes through in
  the first 100 ms.
- A handshake gives up after 1 s and tries again. Over a phone whose upload is full, that can
  be too short a few times in a row. In 0.7 the wait grows to 2 s and 3 s after failed tries.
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

## 0.7: a faster tunnel and a safer pairing (released 2026-11-29)

Goal: downloads through the tunnel at 300 Mbit/s or more on a 2-OCPU server (0.6: about 200), a
big download that doesn't make pings slower, and an upload that keeps at least half of its
speed during a download. Spec: `docs/superpowers/specs/2026-11-27-v0.7-design.md`; plan:
`docs/superpowers/plans/2026-11-27-v0.7.md`.

### Done

- **Benchmark** (`tests/docker/bench`): the server core on loopback in Docker, packets and
  Mbit/s per direction, to compare versions on one PC.
- **Server in batches**: UDP in batches (`recvmmsg`, UDP GRO and GSO through `nix`, which was
  already in the tree; `quinn-udp` forces a path MTU setting that could lose big datagrams on
  a small-MTU line), the tunnel device read with offload (up to 256 packets per read,
  `gso_max_segs` 256 set by the service), and fixed buffers, so no packet costs an allocation.
- **Two server threads**, one per direction. The send half of a session (`Sealer` in
  `linkfuse-wire`) is shared, so the download thread seals while the upload thread owns the
  receive half and every decision.
- **ChaCha20 NEON on arm64** (`.cargo/config.toml`): the crate uses its slow software code on
  arm64 without it.
- **PC client**: uploads are sealed first, received datagrams are opened in batches of at most
  32, so an upload waits for at most one batch.
- **Direct TCP answered after the dial** (`predial.rs`): a port check shows the real result.
  A dial takes a `max_connections` slot first; at the limit the program gets a reset.
- **Handshake wait** of 1 s, then 2 s and 3 s after failed tries on a path.
- **Pairing record** (`HKLM\SOFTWARE\LinkFuse\Pairing`, only administrators can write): the
  tunnel starts only when it matches `linkfuse.toml`. `linkfuse server confirm` (always asks),
  *Confirm* in the window, the install script asks, the uninstall script removes the records.
- **Install check**: `install.ps1` compares build and source file times (no git), and
  `-CheckOnly` tries it without installing.
- **Parked polish** from 0.6: *Save* writes only what you changed, and other small fixes.

### Test results

The server: an Oracle Cloud A1 VM (Ubuntu 26.04, arm64) with 2 OCPUs. Home "Ethernet 2" and the
phone "Ethernet 3", mode *All*, release build, all on 2026-11-28. That day the home line gave
319 Mbit/s down and 101 up by speedtest.net (Jakarta servers), with a ping of 3 ms idle, 3
during a download and 26 during an upload.

- **Loopback benchmark** (Docker on WSL2, 1,420-byte packets, 10 s each, the same PC): with the
  0.6 code, download 773 Mbit/s, upload 3,636, both at once 490 down plus 981 up. With the 0.7
  code, download about 3.2 to 3.7 Gbit/s, upload about 3.2 to 3.5 (the client's own sending
  rate, so no change there), both at once 3.6 down plus 3.5 up. Runs differ by about 5 percent,
  and the PC's own load drifts during a day.
- **Where 0.6 stood** (one thread, 4 parallel downloads from a test server in Singapore): 247
  Mbit/s, the server's thread at 100 % (73 % of it in the kernel: per-packet send and
  forwarding), the PC at 44 % of one core. The server was the limit.
- **After batching** (one thread): 279 to 290 Mbit/s, the kernel's share down to 55 %.
- **After NEON** (one thread): 277 to 281 Mbit/s, no change: the thread was still full, and the
  VM took 44 % of its time. Pings during a full download were 82 ms (19 ms idle), so the work
  needed a second thread.
- **After two threads**: downloads (4 parallel) 292, 283 and 288 Mbit/s; uploads (4 parallel)
  98 and 95 Mbit/s (direct: 158 on the same test server, 101 by speedtest.net). Pings (a TCP
  connect by address): 19 ms idle, 19 ms during a full download (before: 82), 42 ms during a
  full upload (direct: also 23 ms more). An upload during a full download: 49 Mbit/s, 51 % of
  its 96 alone (before the second thread: 15), while the download kept 243.
- **speedtest.net through the tunnel** (one thread, before the second one): 243 down, 100 up,
  ping 20 idle, 55 during a download, 42 during an upload.
- **A 0.6 PC with the 0.7 server** connected and said "the tunnel is up".
- **A 0.7 PC with a 0.6 server**: not tested live. The packet format is unchanged (a test pins
  the sealed bytes).

Final live test, 2026-11-29, with the installed 0.7.0 (the install script, then the real
profile). That day the home line gave 318 Mbit/s down and 100 up by speedtest.net (Jakarta),
ping 6 ms idle, 4 during a download and 9 during an upload.

- **Install**: the build check passed, the install set the registry permissions (owner
  Administrators, protected, only administrators can write) and asked to confirm the 0.6
  pairing. A program without administrator rights could not open the record for writing.
- **Speed**: downloads (4 parallel) 295, 278 and 293 Mbit/s; uploads 97 and 96.
  speedtest.net through the tunnel (Singapore server): 300 down (94 % of the direct line),
  101 up, ping 18 ms idle, 35 during a download, 42 during an upload. With 4 parallel
  downloads a TCP connect stayed at 19 ms (19 idle). An upload during a full download: 34, 90
  and 34 Mbit/s in three runs.
- **Port check**: through the tunnel an open port showed open and a closed one closed. On the
  direct path the home network itself answered every port (also a documentation address), and
  LinkFuse's own dial connected there too: the program now sees what the network says.
- **Server restart** during a download: the download went on; about a second on the phone.
- **Server stopped**: new connections went direct within 5 s, with a notification; started
  again: the tunnel was back in about 4 s.
- **Home line unplugged** during a download: the tunnel moved to the phone in the same
  millisecond and the download never broke; plugged back: home again 0.9 s after the link came
  up.
- **Sleep and wake**: the right notifications (the home line down while going to sleep, back
  after the wake), no wrong "unavailable" one; the tunnel was back about 2 s after the wake.
- **Another settings file**: a copy of the settings folder pointed at another server.
  `linkfuse server confirm` refused it; the window showed the warning with both paths, no
  *Confirm*, and *Pair again…* started with the confirmed server.

### Known limits

- Speed is limited by the VM: its busiest server thread is full, and about 45 % of that
  thread's time is taken by other VMs (about 290 Mbit/s by curl and 300 by speedtest.net,
  against about 318 direct). The 300 Mbit/s goal was met only just; 1.0 aims higher.
- Under a full load from speedtest.net, the ping through the tunnel rises by about 17 ms during
  a download (direct: no rise). With 4 parallel downloads it doesn't rise.
- An upload during a full download through the tunnel varies a lot: 34 to 90 Mbit/s of about
  96 alone.
- Some home networks answer a connection to any address and port themselves. Then a port check
  on the direct path still says "open".
- At a rekey (every 2 minutes), a batch sealed under the old key can reach the socket after a
  reply under the new key, and the PC drops it. The window is a few microseconds long. Fixed
  in 0.7.1.
- A download alone is about 12 % slower in the loopback benchmark with two threads than with
  one, because the threads wake each other. With both directions busy it is much faster.
- A phone that never answers keeps its 3 s handshake wait on every try.
- Connections being made, and pre-dials that nobody has claimed yet, hold a `max_connections`
  slot. At the limit a port check shows "refused".
- `install.ps1` flags a build when only test code, the server or icongen changed, and a
  rebuild can't clear that. Answer yes to install anyway. Fixed in 0.7.1.

## 0.7.1: clean-up (released 2026-12-04)

Goal: finish the small items that the 0.7 reviews left for later, and find the test that
failed once. Plan: `docs/superpowers/plans/2026-11-29-v0.7.1.md`. The tunnel's protocol is
unchanged.

### Done

- **IPv6 sites without the 200 ms wait** (whole-system mode): *Block* and *Route* give
  LinkFuse's adapter its IPv6 address and routes only while some connection has internet IPv6.
  Before, a PC without IPv6 still got IPv6 addresses for names, apps tried them first, and
  Windows reports a refused connection only after about 2 s, so apps waited their own ~200 ms
  timer before they used IPv4.
- **The test that failed once**: the tunnel key test. Windows sometimes refuses to replace the
  old key file for a moment (a scanner holds it; seen for up to 1.2 s). Replacing the key now
  tries again for up to 3 s, and five more tests no longer depend on the wall clock.
- **Server**: a batch sealed under the old key before a rekey is sealed again under the new
  one; a GSO send that the path's MTU refuses is remembered for that address; AEAD tests with
  known answers (RFC 8439 and OpenSSL), so the arm64 NEON code is checked against fixed bytes.
- **Direct TCP** (whole-system mode): a held connection waits at most 20 s; a timed-out
  connect gets no reset; a full table no longer drops every held connection.
- **Window**: asking Windows who the user is no longer blocks it ("Checking your Windows
  user…"); clearer *Save* texts.
- **Install check**: `install.ps1` compares each program with the files cargo lists in
  `target\release\<program>.d`, so a rebuild always clears its warning.

### Live test (2026-12-04)

- **IPv6**: *Block*, on this PC without internet IPv6. With 0.7.0, `curl https://www.google.com`
  tried IPv6 first and connected in 224 to 234 ms (`-4`: 23 to 29 ms). With 0.7.1 the adapter
  has no IPv6 address or route, curl says `IPv6: (none)`, and it connects in 38 to 67 ms with
  the tunnel on. The log says no connection has internet IPv6. Teredo is off.
- **Install**: 0.7.1 installed over 0.7.0, and the tunnel came up as before.

### Known limits

- With `ipv6 = "block"` on a PC that has internet IPv6, apps that try IPv6 first still wait
  about 200 ms.
- IPv6 that has only a private (ULA) address, as with NAT66, doesn't count as internet IPv6:
  LinkFuse doesn't take IPv6 then, and it can bypass LinkFuse. This is rare.

## 0.8: bonding, games and priority (released 2026-12-20)

Goal: one download over several connections at once, the faster way for each game, and a low
ping during a big download. All of it goes through the user's own server, and works with a 0.7
server as 0.7 does.

### Done

- **Bonding**: off by default, switched on in the window or the tray, for all tunnel traffic or
  only for listed apps. A link with a daily cap takes part only when the user allows it, and only
  while the other links are full, so a phone's cap isn't used up by accident.
- **Games**: a route for each listed game (measured, direct or through the server), and *Send
  twice*: every packet over two links. A note from before still holds: Counter-Strike 2 already
  uses Valve's relays, so the gain there is small.
- **Traffic priority**: small packets and listed games go first, and the server holds a download
  just under the line's speed. The plan had only the order. Live measurements showed why that
  isn't enough: the packets wait in the internet line, not in the server.
- **Server socket buffers** of 4 MiB: with the default size, the server's socket dropped about
  3 % of a fast upload's packets.

### Results in the simulation (2026-12-20)

These are not live results. The simulation (`bash tests/docker/multipath/run.sh`) runs the real
server in Docker and limits the lines' speed and delay. A test client takes the place of the
Windows app. Three rounds, all checks passed:

| Test | Result |
|---|---|
| Line A alone (20 Mbit/s), one download | 18.1 to 18.2 Mbit/s |
| Bonding, 20 + 20 Mbit/s, round trips 10 and 40 ms: one download | 32.6 to 32.8 Mbit/s |
| The same, one upload | 33.1 to 34.6 Mbit/s |
| Bonding, 20 + 5 Mbit/s: one download | 20.2 to 20.3 Mbit/s |
| Bonding, 20 Mbit/s and a phone with a cap and 60 Mbit/s: four downloads | 65.6 to 67.7 Mbit/s |
| *Send twice*, 5 % loss each way on one line: game packets lost | 0 of 1,920 |
| The same without *Send twice* | 9.3 to 9.9 % |
| Ping added by a full download on one 20 Mbit/s line | 8 ms (priority off: 83 ms) |
| Speed of that download | 18.05 Mbit/s (priority off: 18.24) |

Cost of the new work per packet, in the loopback benchmark against 0.7.1 with priority on: a
download alone 0.6 % slower, an upload alone 0.5 % slower. With both at once, the download is
2.8 % slower and the upload 0.3 % faster.

### Results on real lines (2026-12-19 and 2026-12-20)

A fiber line of about 310 Mbit/s, a phone with a daily cap, and the server:

| Test | Result |
|---|---|
| Home line unplugged for 30 s during a download at 8 Mbit/s | the same connection went on over the phone after a pause of 1.6 s |
| Plugged in again | back on the home line, no pause seen |
| New connections meanwhile, one every 0.15 s | 1 of 396 failed, at the moment of the unplug |
| Counter-Strike 2, *Automatic* | measured after about 45 s, then every minute: direct 33 to 34 ms, through the server 38 ms, so it went direct |
| Counter-Strike 2, *Send twice* | the phone carried the same as the home line, about 7 MB a minute |
| Bonding, several downloads at once | about 305 Mbit/s with and without the phone (see *Known limits*) |

Not tested on real lines: an unplug during a bonded download at full speed, and a game whose
measured route changes.

### Known limits

- A listed game's name lookups follow the tunnel's rules, not the game's route.
- On a home line below about 2 Mbit/s, a phone with a cap adds almost nothing: 2 Mbit/s is the
  lowest speed the server holds a download to.
- Traffic on the same line outside the tunnel can't be held back, and makes the ping worse.
- On a fast line that drops what is over its speed (many fiber plans), a phone adds little or
  nothing to bonding. In the live test (about 310 Mbit/s and a phone) the total was no higher than
  the line alone.

## 0.8.1: ready-made downloads (released 2026-12-22)

- A zip for Windows and a server package for Linux (x86_64 and arm64), built by GitHub for each
  tag, with `SHA256SUMS`, attestations and the licence texts of the crates. The server installs
  from its package without Rust.
- Next for the downloads: a code signature for the Windows programs (SignPath's free plan for
  open-source projects), and winget. A check for updates in the app came in 0.8.2.

## 0.8.2: check for updates (released 2026-12-23)

- *Check for updates* in the window's settings: asks GitHub when clicked, and gives the link.
- Copy and paste in the window reach Windows' clipboard.
- Bonded packets stay in order when a connection falls silent.
- The server's install script checks who can change the package and which processor it is for.

## 0.9: a faster tunnel

- Less work per packet, in the app and on the server (see the 2.8 % above).
- A better measure of a line's speed, so that bonding also helps on a fast line that drops what is
  over its speed, and on a line that steadily loses packets.
- Find what stops the tunnel at about 300 Mbit/s. The VM's CPU is one limit. In a later test, a
  direct download from a distant server reached about the same speed, so the way there may be
  another.
- Put plain uploads in order too. Today small packets and games pass only bonded uploads.
- Check a phone with a cap less often while it carries no overflow: 10 checks a second use about
  5 MB an hour.
- A larger log of sent packets, for fast lines to distant servers.
- Ask the server for its features again after 30 seconds when it didn't answer. Today the new
  features then stay off until the next full connect.
- A game's long TCP connection should hold the game's route only while the game also has UDP
  traffic. Today one such connection can keep an *Automatic* game from changing its route.

## 1.0: polish

- Polish, and optimisation from real use.
- A game's name lookups by the game's own route, if real games show they need it.
- More help from a phone with a cap on very slow home lines.
- Feature freeze, a full review and security audit, documentation, release.

## Later

- **2.0**: distribution to other computers (code signing or the Microsoft Store).
- Security, from audit 2:
  - A pairing record that only an administrator can change: done in 0.7.
  - Dropped: finding `%APPDATA%` and `%LOCALAPPDATA%` through Windows' known-folder lookup.
    That lookup reads `HKCU\...\User Shell Folders`, which a program running as you can also
    change, so it would protect little, and it would break the temp-folder setup that tests
    and GUI trials use.
