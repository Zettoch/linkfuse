# Changelog

## 0.9.3 (2027-01-01)

A security update for the Windows app. Please install it soon. Only the PC needs it: the server is the same as
in 0.9.2. If your server is older than that,
[update it](https://github.com/Zettoch/linkfuse/blob/master/docs/server.md#update) first.

### Security

- **LinkFuse uses only the few environment variables it needs.** Where Windows' own folders are, it asks
  Windows itself.
- **The install and uninstall scripts use only Windows' own commands.** As administrator, they no longer change
  anything on your own desktop.
- **The window no longer reads the variable `RUST_LOG`.** The console program still does, and says so in the
  first line of its log.
- *Start when I log in* is set for your Windows account's ID, no longer for its name. This counts from the
  next time you switch it on.

### Changed

- **The desktop icon is now for all Windows users of the PC.** The install removes the old one from your
  desktop, if it is still as LinkFuse made it. Other users delete theirs by hand, and so do you if you start the
  install with *Run as administrator*. The install's first window now stays open until the install is done.
- **To uninstall, use the `uninstall.cmd` of this version or a newer one.** The one of 0.9.2 doesn't know the
  new icon and leaves it there.
- LinkFuse uses `%APPDATA%` and `%LOCALAPPDATA%` only when they are plain full paths, such as `C:\...` or
  `\\server\share\...`. If one is not, LinkFuse has no place for your settings, data use or logs, and the log or the window says so.

### Fixed

- **Pairing works on PCs where Windows' registry transactions are off.** Before, pairing and confirming ended
  with error 6801 there, and the tunnel stayed off.
- **LinkFuse no longer needs Microsoft's Visual C++ runtime.** Before, it could not start on a PC without it.
- **A shortcut that can't be made no longer ends the install half way.** The install goes on and says which one
  is missing.
- When a 32-bit program starts the install or uninstall script, the script goes on in 64-bit PowerShell, or
  stops and says why.

The points under *What is not better* in 0.9.2 still hold.

## 0.9.2 (2026-12-28)

Fixes only: fewer false alarms about an idle phone, uploads through the HTTP proxy that a site refuses, and
weak points found in a security audit. Nothing new to set.

**[Update the server](https://github.com/Zettoch/linkfuse/blob/master/docs/server.md#update)
first, then the PC.** 0.9.2 works with 0.8 and 0.9 on the other end, both ways.

### Fixed

- **An idle phone is no longer reported as a problem** when it only answers a check late. LinkFuse
  waits up to 2.5 seconds for a phone that nothing uses, and still 1 second for a line in use, so a
  switch to another line is as fast as before.
- **The tunnel no longer drops out when Windows is short of network buffers for a moment.** LinkFuse took
  that for broken connections and closed all of them at once. The tunnel was gone for a moment, and new
  connections went out without it. Now only the packets of that moment are lost. If it lasts a second,
  LinkFuse opens the connection again. We saw this once, on a real PC.
- **LinkFuse's memory no longer grows by hundreds of MB a day in whole-system mode.**
  Every 10 seconds LinkFuse started a short task to look for the programs that may go around it. With some
  graphics drivers or tools, each one left about 80 KB behind: some 600 MB a day on one PC. One lasting
  task does it now. This came with 0.9.1.
- **An early answer to an upload arrives** through the HTTP proxy on plain `http://` pages, for example
  "file too large". Before, the program saw a broken connection instead. `https://` pages and the SOCKS5
  proxy are as before.
- **A program that breaks off an upload frees its place at once** in the same case, while the site is
  silent. Before, it could take 5 minutes. Only when the site has stopped taking data can it still take long.
- **When the virtual adapter can't start** and Windows' service `NetSetupSvc` is disabled (some PC
  optimizers do that), the message now says so, and how to allow it again. LinkFuse never changes the
  service itself. We have not seen this on a real PC yet.
- **A big download no longer keeps a long queue on the server** when the server's processor is busy.
  Packets then came late for as long as the download ran.

### Security

- Someone who can see your tunnel's packets could send copies of them again, and so make LinkFuse check
  a phone with a daily cap ten times a second. That used up its data. Now a changed copy
  counts for nothing, and an exact one at most once.
- A paired PC with a changed program could make the server work much more than it should, with gaps in its
  packet numbers or with many reports. We closed both ways. Only a PC with your server's key could use them.

### What is not better

The points under *What is not better* in 0.9.0 still hold, except the last one, which 0.9.1 fixed. Three
of them we looked at again:

- **Several downloads at once over a fast line that loses a few packets, plus a second line,** are still
  slower than over the fast line alone. We tried a fix. It helped there, but in our simulation it made two
  good lines slower together (301 instead of 328 Mbit/s), so it is not in this version.
- **A bad home line with a phone that has a daily cap** stays at about the speed of the home line. 0.8 was
  faster only because it used much of the phone's data, and the cap is there to protect that.
- **Web pages while another device fills the home line:** the slowest ones take longer than in 0.8. We measured
  it again, with 360 pages on each version, in the same simulation as for 0.9.0. The slowest 5 % of the pages
  took 2.8 s or more (0.8: 2.2 s). A typical page took about 1.4 s instead of 1.3, which is still within what
  the test can't tell apart. LinkFuse used about a quarter less of the phone's data meanwhile. With no other
  device on the line, pages are a little faster than in 0.8: 0.50 s instead of 0.54.

One more, new in this list:

- **LinkFuse's memory still grows a little** in whole-system mode: 17 MB in 8 hours on one PC, some 50 to 60 MB
  a day. Before the fix above it was ten times as much. Quitting LinkFuse from the tray and opening it again
  frees it. We don't know the cause yet.

## 0.9.1 (2026-12-25)

Video calls no longer use your phone's data behind LinkFuse's back. Only the PC needs the update: the
server is the same as in 0.9.0.

### Fixed

- **Apps can't go around LinkFuse any more** in whole-system mode. Some apps pick a connection
  themselves, such as browsers in video calls. Such a call used the phone although the home line was
  fine, and the daily cap, *Backup only*, the tunnel and the usage count didn't hold for it. Windows now
  refuses these connections, and the app goes through LinkFuse. Nothing of it stays when LinkFuse stops
  or crashes.
- **If another VPN stops working with this,** add its program under *Settings → Traffic → Programs that
  may go around it*, or turn off *Keep every app on LinkFuse*. In `linkfuse.toml` these are
  `keep_apps_inside` and `outside_apps` under `[system]`. See
  [the guide](https://github.com/Zettoch/linkfuse/blob/master/docs/guide.md#apps-that-go-around-linkfuse).

Tried with video calls in Chrome on one PC with a home line and a phone. Not tried yet: Edge, Firefox,
and other VPNs next to LinkFuse.

## 0.9.0 (2026-12-25)

Calls and streams through the tunnel no longer break up after a short delay, a big upload slows
your ping less, and bonding makes better use of fast lines and of lines that lose packets.

**[Update the server](https://github.com/Zettoch/linkfuse/blob/master/docs/server.md#update)
first, then the PC.** A 0.9 PC and a 0.8 server work together, and the other way round, but most of
this needs 0.9 on both. Of the fixes below, the first is in the server alone and the last two are in
the PC alone. The second is in both: in the PC for downloads, in the server for uploads.

The numbers are from simulations and models of internet lines, not from a live line, unless it says so.

### Fixed

- **Video calls, streams and cloud games through the tunnel survive a short delay.** With *priority*
  on (the default), one short delay on the line could make 0.8 drop half or more of the packets that
  came to the PC, and it did not recover while the call or stream ran. Small packets, such as voice,
  and listed games were not hit. The fix is in the server, so update it. Calls in a browser may not
  go through the tunnel at all: see the last point of *What is not better*.
- **Bonding no longer waits for lost packets.** One packet lost on one line held up all bonded
  traffic for up to 0.1 s. Now LinkFuse sees that it is lost, and goes on.
- **A game's old connection no longer holds its route.** Many games keep a connection to their
  lobby open between matches, and an *Automatic* game then never changed to the faster way.
- **Bonding and the other extras come on later too** when the server's first answers got lost.
  LinkFuse now asks again every 30 seconds. Before, they stayed off until the next full connect.

### Changed

- **A big upload slows your ping less.** On a steady line of 20 Mbit/s, a full upload made a ping
  83 ms slower. Now it is about 10 ms. Big downloads already had this. It needs *priority* on, and
  0.9 on both the PC and the server. On a line with much jitter (weak Wi-Fi, mobile data) this slowly
  stops working during a long upload, as it already did for downloads.
- **Bonding adds more on a fast home line.** With a line of 310 Mbit/s and a second one of 50 without
  a daily cap, 8 downloads at once got about 41 Mbit/s more than the fast line alone (0.8: 32). This
  and the next point are for downloads, and also need *priority* on and 0.9 on both.
- **Bonding works on a line that loses packets.** With two lines of 20 Mbit/s, one of which lost 2 %
  of its packets at random, 16 downloads got 35.6 Mbit/s together (0.8: 18.9).
- **A phone with a daily cap is checked less often** while bonded data flows and the phone carries
  none of it: once a second instead of ten times. That is about 0.5 MB for each such hour instead
  of 5.

### What is not better

- **A bad home line with a phone that has a daily cap** is about a third slower than in 0.8: 29.5
  against 43.8 Mbit/s with 8 downloads, on a line of 50 that lost 2 % of its packets. That is close
  to the home line alone. 0.8 was faster because it used much of the phone's data.
- **Several downloads at once over a fast line that loses a few packets, plus a phone,** are still
  slower than over the fast line alone: 106 against about 177 Mbit/s with 8 downloads and 0.1 % loss.
  0.8 got 91.
- **Web pages while another device fills the home line** took about 7 to 9 % longer than in 0.8, close
  to what the test can tell apart. That was on a home line of 30 Mbit/s, bonded with a phone that has
  a daily cap: a page of 2 MB took about 1.3 s instead of 1.2.
- **An upload in bursts, such as your own video in a call,** can lose a few percent of its packets on
  a line whose delay jumps by up to 20 ms: about 3 % on average in the worst case of a model, and up
  to about 6 % in a single run. This happens only with 0.9 on both. With *priority* off it loses none.
- **One upload to a place very far away** (a round trip of about 180 ms) is slower with *priority* on:
  73 to 83 % of its speed with *priority* off, in a model.
- **A video call next to a big download with many connections** loses more than before. On a line of
  20 Mbit/s with 8 downloads, a call of 2.9 Mbit/s lost 5 to 7 % of its packets (0.8: about 4 %,
  *priority* off: about 2.5 %). The slowest 5 % of its packets took 51 ms or more one way (0.8: 35 ms,
  *priority* off: 106 ms). Small voice packets and listed games are not hit.
- **A full upload and a full download at the same time** still raise your ping, as in 0.8.2, when the
  server is a small shared VM. Live, on a VM with 2 OCPUs, a ping of 20 ms went to between 30 and 75 ms.
  With only one of the two it stayed at 20 ms.
- **Video calls in a browser can go around LinkFuse.** The code behind it is older than 0.9, but we found it only now.
  In a live test, a call in Chrome used the phone directly while the home line was fine, and without the
  phone the home line. The tunnel, the daily cap and *Backup only* don't hold for such a call, and its
  data isn't counted. Unplug the phone before a video call if its data matters. See
  [the guide](https://github.com/Zettoch/linkfuse/blob/master/docs/guide.md#apps-that-go-around-linkfuse).

## 0.8.3 (2026-12-25)

Fixes for cases where LinkFuse picked the wrong link, lost an answer or closed a connection. Only
the PC needs the update: the server is the same as in 0.8.2.

### Changed

- **An idle phone is checked every 2 minutes instead of every 5 seconds**, to spare its battery and
  data. This also goes for other links with a daily cap. It only happens while a link without a cap
  works well. When that one gets trouble, LinkFuse checks the phone at once.
- **Mobile Hotspot and internet sharing don't work while whole-system mode runs.** With them on,
  connections left over the wrong adapter. LinkFuse puts the Windows setting back when it stops,
  if Windows still shares the internet then. The Overview and the console say when this happens.
  Proxy mode changes nothing and only warns you.

### Fixed

- **Connections stay on the link LinkFuse picked** when an adapter has the Windows settings *weak
  host send* or *forwarding* on. LinkFuse turns them off while whole-system mode runs, and checks
  every second.
- **Idle connections no longer make a link look busy.** 30 open connections that did nothing could
  send every new connection to a slower link.
- **A full link is no longer marked down.** While a link receives at least 50 KB per second, up to
  5 failed checks in a row are ignored. A link that receives nothing is judged as before.
- **When a proxy refuses a connection, the program gets the reason.** The SOCKS5 and HTTP proxies
  closed the connection too early, so Windows often threw the answer away.
- **Whole-system mode no longer cuts off an answer** when a program closes its sending side and then
  waits for it, as `nc` and some backup and database tools do. The program got nothing.
- **A connection that breaks off is reset for the program too**, as it would be without LinkFuse. In
  whole-system mode the program was left waiting. In proxy mode the connection ended normally, so a
  download that broke off could look complete. This also goes for downloads that run when LinkFuse
  stops in proxy mode.
- **Quiet connections stay open.** LinkFuse closed every connection after 5 minutes without data,
  for example an SSH window or a chat you left alone. The limit is now 2 hours 4 minutes, and
  LinkFuse keeps such connections alive with small checks: every 30 s, or every 2 minutes on a phone
  or a link with a cap. A dead connection closes within minutes. If your settings file has
  `idle_timeout_secs = 300`, change or remove that line.
- **LinkFuse makes room for programs that use the same address**, such as Clash. Whole-system mode
  didn't check whether its address was free. It now takes another one if needed. The tunnel needs
  the usual address, so it stays off then, and LinkFuse says which adapter is in the way.
- **Windows sees one LinkFuse network** instead of a new one each time whole-system mode starts.

## 0.8.2 (2026-12-23)

Finding out about a new version gets easy, and copy and paste work in the window. A 0.8.2 PC and
an older 0.8 server work together, and the other way round.

### Added

- **Check for updates** under *Settings → App*, next to LinkFuse's version. It asks GitHub for the
  newest version, only when you click, and gives you the link to its download page. It downloads
  and installs nothing.

### Changed

- **The server's install script checks more before it installs.** It stops when other users of the
  machine could change the program or a folder it is in, and says which one. It reads a package's
  processor from the program itself, so the wrong package also stops on a machine that could run
  it with an emulator. And it checks the same copy that it then installs, one only root can
  change.

### Fixed

- **Copy and paste in the window.** The *Copy* buttons (the log, this PC's key) and Ctrl+C never
  reached Windows' clipboard, and Ctrl+V pasted nothing from other programs, so the server's key
  had to be typed. This was so since the first version of the window.
- **Bonded packets stay in order when a connection falls silent.** About a second after one of
  two bonded connections died, a few packets could come out in the wrong order, once. Nothing was
  lost, but a download or upload could slow down for a moment. For uploads the fix is in the
  server, so [update it](https://github.com/Zettoch/linkfuse/blob/master/docs/server.md#update)
  too.

## 0.8.1 (2026-12-22)

LinkFuse comes ready to download: no Rust and no build any more, on Windows and on the server.
Nothing else changes. A 0.8.1 PC and a 0.8.0 server work together, and the other way round.

### Added

- **Downloads** on the [Releases](https://github.com/Zettoch/linkfuse/releases) page: a zip for
  Windows (the two programs, `wintun.dll` and the install scripts) and a server package for Linux
  on x86_64 and on arm64. GitHub's machines build them from the tagged source. `SHA256SUMS` and
  GitHub's attestations (`gh attestation verify`) show that a file is the one built there. See
  [Download](https://github.com/Zettoch/linkfuse/blob/master/README.md#download).
- **The server installs from its package**: unpack it and run `sudo bash server-install.sh`. No
  compiler and no Rust are needed. The script first runs the program once: a package for another
  processor stops with a message, and the installed server keeps running. Installing from the
  source works as before. See
  [docs/server.md](https://github.com/Zettoch/linkfuse/blob/master/docs/server.md#install).
- `linkfuse-server version` prints the server's version.
- Each download holds the licence texts of the Rust crates LinkFuse is built from
  (`THIRD-PARTY-LICENSES.txt`). The install copies it, with LinkFuse's own licences, to
  `C:\Program Files\LinkFuse`.

### Changed

- `install.cmd` and `uninstall.cmd`, started inside the zip (not extracted), say to extract the
  whole zip first, instead of failing.

## 0.8.0 (2026-12-20)

The tunnel can use several connections at once, games get a route of their own, and a big
download slows pings less. All of it goes through your own server: update it too (see
[docs/server.md](docs/server.md#update)). A 0.8 PC works with a 0.7 server and the other way
round, as 0.7 did. You don't pair again. The speed and ping numbers below come from a simulation
and a benchmark in Docker, unless they say otherwise.

### Added

- **Bonding** (off by default): one connection through the tunnel uses several links at once, for
  all tunnel traffic or only for listed apps. Links that are unreliable or much slower to answer
  than the best one are left out. A link with a daily cap takes part only with *Use for bonding*
  on, and carries bonded traffic only while the others are full. One single download seldom uses
  it when the main line can carry that download alone. Lines that drop packets over their speed
  instead of queueing them count as full too. Packets wait to be put in order only while more
  than one link carries bonded data, and small packets never do. Switch it on in *Settings →
  Tunnel* or in the tray menu. In the simulation, one download over two 20 Mbit/s lines ran at
  about 33 Mbit/s; one line alone gave 18.
- **Games**: a list of games, each with a route: *Automatic* (measured while you play),
  *Always direct* or *Always through the server*. Their packets go first in the tunnel (mainly
  downloads, see below). A new route waits until the game has no connection open.
- **Send twice** for listed games (off by default): each packet goes over two links, and the
  first copy counts. It uses double the data. In the simulation, with 5 % loss each way on one of
  the two lines, no game packet was lost; without it, 9 to 10 % were.
- **Traffic priority** (on by default): small packets and listed games go first in the tunnel,
  and the server holds a big download just under the line's speed. It works mainly for downloads:
  uploads that are not bonded leave in the order they arrive. In the simulation, a full
  download on a 20 Mbit/s line added 8 ms to the ping, not 83 ms, and ran 1 % slower. Turn it off
  with `priority = false` under `[tunnel]`.
- The Overview shows which connections bonding uses, and each one's share. The window says when
  the server needs an update for the new features.
- New settings: `[bonding]` (`enabled`, `scope`, `apps`, `capped_links`), `[games]` (`apps`,
  `send_twice`) and `priority` under `[tunnel]`. See `linkfuse.example.toml`.

### Fixed during the live tests

Found on a fiber line of about 310 Mbit/s and a phone, or in a model of them:

- A full line that drops packets instead of queueing them did not count as full, so the phone got
  nothing. Now it takes part of what is over (see *Known limits*).
- A short loss of packets or a short outage no longer keeps a fast line slow for long.
- Pings and other small packets no longer wait for bonded data.
- The delay of mobile data goes up and down by itself. That is no longer taken for a full line,
  which kept the phone slow.

### Changed

- The server asks for 4 MiB socket buffers, and the install script raises the system's limits for
  it when they are lower. With the default size, a fast upload lost packets before the server
  could read them.
- The install script lets the server use ping sockets, to measure the way to a game server.
- The cost of the new work per packet, against 0.7.1 in the loopback benchmark with priority on:
  a download or an upload alone is within 1 %. A download during a full upload is 2.8 % slower.

### Known limits

- A listed game's name lookups (DNS) follow the tunnel's rules, not the game's route. In mode
  *All*, a game that goes direct may be given a game server near your tunnel server.
- While games or bonded apps are listed, LinkFuse looks up the program of each new connection
  first, so a game's first packets can come late or get lost.
- Changing `priority` closes the connections in the tunnel; their apps reconnect.
- With a home line below about 2 Mbit/s, a phone with a cap adds almost nothing to bonding.
- On a fast line that drops what is over its speed (many fiber plans), a phone adds little or
  nothing to bonding, but still uses mobile data. Leave *Use for bonding* off there.
- A line that steadily loses 1 % or more of its packets carries little bonded traffic. A phone
  that may be used for bonding then carries the rest, up to its cap.
- Other downloads on the same line, outside the tunnel, make the ping under load worse again.
- To go back to 0.7, first remove `[bonding]`, `[games]` and `priority` from `linkfuse.toml`: 0.7
  refuses settings it doesn't know.

## 0.7.1 (2026-12-04)

A clean-up release: small fixes and polish from 0.7, and one older delay fixed. The tunnel's
protocol is unchanged: a 0.7.1 PC works with a 0.7.0 server, and the other way round.

### Fixed

- **IPv6 sites now connect at once** (whole-system mode): on a PC without internet IPv6,
  apps that try IPv6 first (curl, for example) waited about 200 ms on every new connection to
  a site with an IPv6 address. Windows reports a refused connection only after about 2 s, so
  they waited for their own timer. Now *Block* and *Route* give LinkFuse's adapter its IPv6
  address and routes only while one of your connections has internet IPv6. Without it, Windows
  has no internet IPv6 and apps use IPv4 at once.
- A new tunnel key (`server pair --new-key`) no longer fails at once when a virus scanner holds
  the old key file for a moment: LinkFuse tries again for up to 3 s.
- The window no longer freezes while it asks Windows who you are. Until the answer comes, the
  Tunnel card says "Checking your Windows user…". *Pair again…* is hidden while your Windows
  user is unknown.
- Tests that sometimes failed on a busy PC now pass every time.

### Changed

- Clearer *Save* texts: with the tunnel's mode Off it says new connections go direct; it says
  when the pairing record can't be read, or when your Windows user can't be found; and a
  setting changed outside the window that needs a restart says it applies at the next start.
- Direct TCP connections in whole-system mode: a program's connection waits at most 20 s for
  LinkFuse's own connect (Windows gives up after about 20 to 30 s anyway). A connect that
  timed out is no longer answered with a reset, only one that was refused. A full table of
  waiting connections no longer forgets all of them at once. A direct connection that never
  got an answer is forgotten after 30 s (it was 24 hours).
- The server: after a key change, packets already sealed with the old key are sealed again
  with the new one, so the PC doesn't drop them. On a path with a small MTU it stops trying
  the big batched send again on every batch. The benchmark exits with clear codes and prints
  the server's own error.
- The tunnel client logs one line for a batch of packets it can't open yet, not one per
  packet.
- `install.ps1` checks a build against the files cargo built it from (the lists in
  `target\release`), not every source file. So an edit to a test, the server or icongen no
  longer flags a build, and a rebuild always clears the warning.
- Updated crates for security advisories: `snow` 0.10.3 (RUSTSEC-2026-0626), `x25519-dalek`
  3, on `curve25519-dalek` 5.1 (RUSTSEC-2026-0620; LinkFuse never built the affected AVX-512
  code), and `pin-project-lite` 0.2.19 (0.2.17 was yanked). The tunnel's keys and encryption
  are unchanged.

### Known limits

- With `ipv6 = "block"` on a PC that has internet IPv6, apps that try IPv6 first still wait
  their ~200 ms. IPv6 that has only a private address (such as NAT66) doesn't count as internet
  IPv6, so it can bypass LinkFuse (rare).

## 0.7.0 (2026-11-29)

A faster tunnel, and a pairing that a program running as you can't change. On an Oracle Cloud
A1 VM with 2 OCPUs: downloads through the tunnel about
290 to 300 Mbit/s (0.6: about 200), 94 % of the home line that day; uploads about 100, the same
as direct. Under a full speedtest the ping through the tunnel still rises by about 17 ms.

The tunnel's protocol is unchanged: a 0.6 PC works with a 0.7 server. After updating from 0.6,
the tunnel stays off until you confirm the pairing (see *Security*).

### Added

- **Pairing record**: the server's address and key are also saved where only an administrator
  can write (`HKEY_LOCAL_MACHINE\SOFTWARE\LinkFuse\Pairing`). The tunnel starts only when
  `linkfuse.toml` and the record agree. A pairing from 0.6 has no record: `linkfuse server
  confirm`, *Settings → Tunnel → Confirm* and the install script show the server and its key's
  fingerprint and ask (the default is no). Nothing confirms a pairing without asking. *Pair
  again…* starts with the pairing you confirmed. The uninstall script removes the records.
  When the tunnel stays off, the Overview and the tray say why ("Tunnel off: pairing not
  confirmed").
- **Install checks the build**: `scripts\install.ps1` compares the programs in `target\release`
  with the source files by file times (no git, no other program) and asks before it installs a
  stale build. `-CheckOnly` runs the check without installing.
- **Benchmark** for the server: packets and Mbit/s of the
  server core in each direction on loopback, to compare two versions on one PC.

### Changed

- **A faster server**: it receives and sends UDP in batches (`recvmmsg`, UDP GRO and GSO), reads
  the tunnel device with offload (one read holds up to 256 packets of one download; the service
  sets `gso_max_segs` 256 on `lf0`), copies packets less, uses two threads (one for each
  direction), and on arm64 uses the NEON code of ChaCha20. In the loopback benchmark, downloads
  went from about 0.8 to about 3.5 Gbit/s.
- **A faster PC side**: the tunnel client seals uploads first and opens received packets in
  batches, so an upload during a big download keeps about half of its speed (about 15 Mbit/s
  of 96 before the server's second thread; 49 after), and a big download no longer slows pings
  (19 ms before and during it; 82 ms before the second thread).
- **Port checks tell the truth** (whole-system mode): a new direct TCP connection is answered
  only after LinkFuse has connected to the destination. `Test-NetConnection 1.1.1.1 -Port 81`
  shows closed or a timeout, as without LinkFuse; before, every port looked open. A connection
  being made counts against `max_connections`; at the limit, new ones are reset.
- A handshake try on a path waits 1 s, then 2 s after a failed try on that path, then 3 s (it
  was 1 s each time), so a phone whose upload is full can still get through. Failover and
  fail-open times are unchanged.
- *Save* writes only the settings you changed, so a mode or pairing changed outside the window
  is kept. Text typed in the Apps or Sites field is added when you save; if it isn't valid,
  nothing is saved and the field says why.

### Security

- The pairing record above: a program running as you can change `linkfuse.toml`, but not the
  record, so it can't point the tunnel at another server without you confirming a pairing as
  administrator. Each record keeps your Windows user: when you confirmed a pairing for another
  settings file (as when such a program makes LinkFuse read a copy of your settings), LinkFuse
  warns, names that file, and offers only *Pair again…*; `linkfuse server confirm` refuses.
- The `chacha20` crate's NEON code is turned on for the arm64 server build
  (`.cargo/config.toml`); it is the same RustCrypto code, not new cryptography.

### Known limits

- Through the tunnel, a download gets about 290 Mbit/s with a 2-OCPU Oracle A1 server, on a home
  line that gave about 320 direct. The VM's shared CPU is the limit: the server's busiest thread
  is full, with about 45 % of the time stolen by other VMs.
- At a key change (every 2 minutes), packets of the old key that are still on their way can be
  lost for a moment. Connections don't notice.
- A phone that never answers the handshake keeps its 3 s wait on every try.
- Connections that are being made, or whose pre-dial nobody has claimed yet, hold a
  `max_connections` slot. At the limit a port check shows "refused".
- A download alone is about 12 % slower in the loopback benchmark than with one thread, because
  the two threads wake each other. With both directions busy it is much faster.
- `install.ps1` also flags a build when only test code, the server or icongen changed. Rebuilding
  doesn't clear it: answer yes to install anyway.

## 0.6.0 (2026-11-27)

Tested live with a server on an Oracle Cloud A1 VM (Ubuntu 26.04, arm64): unplugging the home
line moved the tunnel with no gap, a server restart paused a download for 2.9 s, sleep and wake
took about 4 s, and the tunnel added about 1–5 ms.

To go back to 0.5, remove the `[tunnel]` section from `linkfuse.toml` first (0.5 refuses it).

### Added

- **Tunnel to your own server** (whole-system mode, optional): connections go through an
  encrypted tunnel to a small Linux server of your own, so they keep running when the line they
  use drops. The tunnel runs over the best working link (one without a daily cap while one
  works) and moves to another link within about 2 s. Protocol: Noise IK (X25519,
  ChaCha20-Poly1305, BLAKE2s) from the `snow` library, new keys every 2 minutes, a replay
  window, UDP port 443. IPv4 only.
- **The server** (`linkfuse-server`, Linux): one UDP port, silent to anyone without its public
  key, accepts one PC only, never forwards to local, private or special addresses (such as the
  cloud's metadata service). `scripts/server-install.sh` builds and installs it as a hardened
  systemd service with its firewall rules. See `docs/server.md`.
- **Which connections use it** (`[tunnel] mode`): *Off*, *All*, *Only listed* or *All except
  listed* (the default after pairing), with lists of apps (`discord.exe`) and sites
  (`example.com`, `*.example.com`). For an address shared by several names, a listed name wins.
  Changes apply to new connections at once, without a restart. Private, LAN, loopback and
  link-local addresses never use it. The first pairing keeps a few banking and government sites
  direct.
- **DNS for the tunnel**: LinkFuse answers DNS on its adapter (198.18.0.2) so the Sites list can
  see which name a program looked up; tunnelled names are looked up through the tunnel. While
  the Sites list has entries, well-known encrypted DNS services are refused so browsers use
  Windows' DNS.
- **Fail-open**: when the server can't be reached, new connections go direct, as without the
  tunnel, and LinkFuse keeps trying. The Overview and a notification say so. Connections
  already in the tunnel wait up to 30 s for the server to come back, then they close (LinkFuse
  resets each one as soon as its app sends on it within 30 minutes), and apps reconnect
  directly. Setting the mode to Off, another server, or a new key for this PC, closes them the
  same way, without the wait.
- **Pairing**: `linkfuse server pair` and *Settings → Tunnel* (this PC's public key with *Copy*,
  the server's address and key, the mode and the lists); `linkfuse tunnel status`. This PC's key
  is kept in `%APPDATA%\LinkFuse\tunnel-key.bin`, encrypted for your Windows user (DPAPI);
  `server pair --new-key` replaces a key that can't be used.
- **The window**: a tunnel card on the Overview (the link it uses, latency, this month's total
  through your server), a line on the History screen, *Settings ▸ Tunnel* in the tray menu, and
  notifications when the tunnel becomes unavailable and when it is back (only for an outage
  of 5 s or more, so a short one, as after waking from sleep, says nothing). Save adds a
  site or app that was typed but not added yet.

### Changed

- The tunnel's bytes count on the link that carried them, so a phone's daily cap covers its
  tunnel traffic too. The month's total through your server is kept in the usage history under
  `(LinkFuse tunnel)` and is not added to the connection totals.
- Saving settings keeps a file's CRLF line endings (Notepad's); before, the whole file was
  rewritten with LF, even when nothing changed.

### Security

- Two new small `unsafe` spots in `linkfuse-core`, documented in the README: `procinfo.rs`
  (which program owns a local socket, for the Apps list) and `secret.rs` (DPAPI for the tunnel
  key).
- The uninstall script also removes the tunnel key's temporary files left by a crash.
- Only replies on tunnelled connections, and ICMP errors about them, come out of the tunnel to
  Windows. New connections from outside, IPv6 and malformed packets from the server are
  dropped.
- The server's own address always goes direct, also after a server change or after the mode is
  switched on while LinkFuse runs.
- Encrypted DNS (DNS over HTTPS and TLS) is refused over IPv6 too, like over IPv4, also when
  the packets are split into fragments.
- Names of the local network (one label, `.local`, `.lan`, `.home.arpa`, `.internal`, reverse
  lookups of private, loopback and IPv6 local addresses) are always looked up at the link's own
  DNS, never through the tunnel.
- A listed name is remembered for an hour, whatever its TTL, so programs that keep an address
  for long still get the listed way.
- The server's address is logged at debug level only.
- The README says what a program running as you can do to the tunnel (change its server), and
  that the tunnel is not a privacy guarantee for an address that shares a listed name.

### Known limits

- Through the tunnel, a download gets about 200 Mbit/s with a 2-OCPU Oracle A1 server (about
  170 with 1 OCPU), even on a faster home line: the server handles each packet on its own, in
  one loop. *All except listed*, with large-download apps or sites listed, keeps those at full
  speed.
- After a server restart, the tunnel can use the phone for about a second before it returns
  home.

## 0.5.0 (2026-11-13)

### Added

- **The phone as a backup**: *Save mobile data* is now **Mobile data**, with three choices
  (`[links] data_saver`): *Backup only* (`"backup"`, the new default) uses links with a daily cap
  only while no link without one is healthy; *When full* (`"when_full"`) is the 0.2–0.4
  behaviour; *Always* (`"off"`) shares every connection. `true`/`false` in older files still
  mean *When full*/*Always*. The Settings page, the first-run setup and the tray (*Settings ▸
  Mobile data*) have the three choices.
- **Unreliable links**: a link that is up but fails many health checks, or answers far slower
  than its normal latency (not counted while it's busy), is avoided while another link works,
  and used again after 20 s without problems. Failed connections make the checks come sooner.
  The log says when and why.
- **Backup episodes**: in *Backup only*, the Overview shows since when and why the backup is in
  use, and notifications say when it starts and when the home line is back (how long, and how
  much data the backup took). UDP flows move back to the home line (at most once every 30 s).

### Changed

- A settings file without `data_saver` now means *Backup only* (it meant *When full* before).
- In *Backup only*, a slow but healthy home line is no longer raced onto the phone after 1.5 s.
- Adapters are rescanned every second (was 2 s; `[links] refresh_secs`), so an unplugged line is
  noticed sooner and a game or call moves to another link in under 2 s.
- While the backup stands in for the home line, that line's own "stopped working" / "working
  again" notifications are replaced by the backup's pair.

### Fixed (from earlier versions)

- Tray: the choices under *Settings ▸ IPv6* could not be clicked (they were always grey).

### Fixed

- `linkfuse list` lines its columns up again when an adapter has a long IPv6 address: each
  column is now as wide as its widest entry.

## 0.4.0 (2026-11-12)

### Added

- **Metered connections**: `linkfuse list` notes "metered" for a connection that Windows marks
  as metered, and "phone" for phone USB tethering. These links may need a daily data cap.
  *Settings → Daily data caps* says the same under such a connection while it has no cap
  ("Windows marks this connection as metered." or "Looks like phone USB tethering."). It never
  sets a cap by itself.
- **Data use history**: at midnight, LinkFuse saves each connection's data use for the day in
  `%APPDATA%\LinkFuse\usage-history.toml` (this month and the 12 before it, at most 256 KB). A
  day missed because LinkFuse was off at midnight is saved at the next start, and the history
  follows a cap that moved to a phone's new name. The new **History** screen shows the last 30
  days as bars, stacked per connection (point at one for the split), and each month's totals.
  Each connection card on the Overview shows **This month**. A damaged file is moved to
  `usage-history.toml.bad` and a new one is started; it is never overwritten.
- **First-run setup**: without a settings file, the window shows three short steps instead of
  starting: the connections found with their public IPs (connections on the same internet line
  are pointed out, to switch one off), daily caps and *Save mobile data* (metered and phone
  connections are only suggested), and start when I log in. *Finish* saves the choices like the
  Settings screen, then starts LinkFuse; if the save fails, nothing starts. While the setup is
  open, the tray says "Setup not finished" and only opens the window. The console app is
  unchanged.

### Changed

- *Settings → Daily data caps* lists the connections Windows has now while LinkFuse is off (it
  used to list them only while LinkFuse ran), and looks for metered connections again when the
  running LinkFuse's connections change.

### Fixed

- Stopping LinkFuse just after midnight could save yesterday's data use as today's, so today's
  caps started part used. The old day is now finished properly first.
- A new settings file now starts with its header comment. It used to end up below the settings.
  It also no longer gets an empty `[links]` section above `[links.data_caps]`.

### Security

- The settings, usage and history files in `%APPDATA%\LinkFuse` (and the settings backup
  `linkfuse.toml.bak`) are written without following file links, as are the logs, crash record
  and window lock in `%LOCALAPPDATA%\LinkFuse`; none of them is read through a link. A program
  running as you could put a link at the temporary or backup name and so make LinkFuse, which
  runs as administrator, overwrite another file. Redirection Guard stops junctions, but not file
  links.

## 0.3.0 (2026-11-12)

### Added

- **The daily cap follows the phone.** Windows may give a phone a new adapter name when it's
  plugged into another USB port ("Ethernet 3" became "Ethernet 4"), and its cap then no longer
  applied. Now, when exactly one capped adapter is missing and exactly one phone without a cap
  is connected, the cap and today's data use move to the new name, are saved in
  `linkfuse.toml`, and a notification says so. A phone is told apart from a USB Ethernet adapter
  by its driver. When it isn't clear, nothing moves and the Overview says so.
- **Crash record**: a crash (panic) is written to the log and to
  `%LOCALAPPDATA%\LinkFuse\crash.log`, with the place in the code. It used to leave no trace.
- **Watchdog**: every second, LinkFuse checks that each of its parts still runs (connection
  checks, speeds, data-use saving, the proxies, the virtual adapter). If one has stopped, it
  restarts itself once; a second failure within 10 minutes stops it with a message instead of
  a restart loop. A part that stopped used to fail silently, for example links no longer being
  checked while traffic still flowed.
- **The previous log is kept** as `linkfuse-gui.prev.log` (and `linkfuse.prev.log`), so a
  problem can still be looked into after LinkFuse was opened again.

## 0.2.0 (2026-11-11)

### Added

- **Save mobile data** (`[links] data_saver`, on by default). Links with a daily data cap get
  new connections only while the links without one are down or busy (three seconds at 70% or
  more of their best recent speed). Game traffic and, in IPv6 route mode, IPv6 stay off them
  too. Light use stays off mobile data. A switch in *Settings → Daily data caps* and in the
  tray menu; the Overview says so on the connection's card.
- **One-click install and uninstall**: `scripts\install.cmd` (checks `wintun.dll`, installs into
  `C:\Program Files\LinkFuse`, shortcuts on the desktop and in the Start menu that run as
  administrator) and `scripts\uninstall.cmd` (startup task, shortcuts, program folder; asks
  before deleting your settings).
- **Name and version in both programs**: Explorer's *Details* tab shows them, and Task Manager
  shows "LinkFuse".
- **Redirection Guard**: LinkFuse, which runs as administrator, no longer follows filesystem
  junctions that a non-administrator created.

### Security

- Windows' own tools (netsh, schtasks, whoami, reg) and fonts are found through the system
  folder Windows reports, no longer through the `SystemRoot` environment variable, which a
  program running as you could change for programs you later start as administrator.
- The HTTP proxy accepts a port only as plain digits (`host:+80` is refused).

### Fixed

- If the virtual adapter stopped answering while LinkFuse ran, the TCP/IP stack could spin and
  use a whole processor core. It now waits.

### Changed

- **Automatic weights**: a slower link keeps at least weight 3 of 10, about a quarter of new
  connections, so its real speed gets measured. A home line that does 6 Mbit/s on one connection
  but 24 Mbit/s on four used to get no connections at all next to an 80 Mbit/s phone.
- **Restarts are clean**: when LinkFuse stops or restarts (for example after a setting changes),
  its open connections close at once and apps reconnect. They used to keep running for minutes.
- **Quieter log**: the harmless internal warnings of the TCP/IP stack (ipstack) no longer appear.
  `RUST_LOG=info,ipstack=debug` brings them back.

## 0.1.0 (2026-11-09)

The first version: load-balancing proxy (SOCKS5/HTTP) and whole-system mode (Wintun virtual
adapter, TCP and UDP), automatic weights, game mode, daily data caps, IPv6 Block/Route/Pass,
dead-link detection within seconds, shared-line warning, Windows notifications, the LinkFuse
window and tray icon, start at login. Its last change: no console windows when LinkFuse starts or
stops, and faster start, stop and quit.
