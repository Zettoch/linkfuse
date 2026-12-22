# LinkFuse

Combine several internet connections on one computer: Wi-Fi + Ethernet, two Wi-Fi adapters,
phone USB tethering, and so on.

**This version: load-balancing mode, Windows, desktop window + command line.**
Every new connection goes out through a different network adapter, weighted by link health and
measured speed. Anything that opens many connections at once gets the combined speed: browsers,
download managers with multiple segments, torrent clients, game launchers. Apps can use it two
ways:

- **Proxy mode** (`linkfuse run`): apps that are set to use the local SOCKS5/HTTP proxy.
- **Whole-system mode** (`linkfuse run --system`, needs administrator rights): every app,
  TCP and UDP, with no proxy settings.

Optional, since 0.6: an encrypted [tunnel to your own server](#tunnel-to-your-own-server), so
connections keep running when the line they use drops. New in 0.8, through that tunnel:
[bonding](#bonding) (a single download over several connections at once), a route for each of
your [games](#games), and [traffic priority](#traffic-priority) (a big download slows pings less).
There is no LinkFuse service and no account: everyone who wants the tunnel runs their own server
([docs/server.md](docs/server.md)). Everything else works without one.

> **Known limits:** in proxy mode UDP is not proxied (use whole-system mode for games, calls and
> QUIC), and chunked request uploads over plain `http://` are refused (501). HTTPS is unaffected.
> In whole-system mode, IPv6 is refused by default so apps use IPv4 (`[system] ipv6 = "pass"`
> lets it bypass LinkFuse instead, and `ipv6 = "route"` carries it through LinkFuse over the
> links that have IPv6), and `ping`/`tracert` don't go through it. LinkFuse takes IPv6 only
> while one of your connections has internet IPv6: without it anywhere, Windows has no
> internet IPv6, and apps use IPv4 at once. On a PC that does have IPv6, with the default
> *Block*, apps that try IPv6 first (curl, for example) take about 200 ms longer to connect to
> dual-stack sites, because Windows reports a refused IPv6 attempt only after about 2 seconds,
> so they wait their own timer before they use IPv4. (With `ipv6 = "route"`, a link that has
> IPv6 carries it instead.)
>
> A *single* connection (one plain download, one video stream, a speed test that uses one
> stream) runs at one link's speed, unless you use [bonding](#bonding), which needs a server
> of your own.

## Requirements

- Windows 10/11 on a 64-bit Intel or AMD processor (x64)
- Two or more network connections, each with its own internet gateway
- Only to build it yourself: Rust (stable, MSVC) installed with `rustup` and the Visual Studio
  C++ Build Tools

## Download

Ready-made downloads are on the [Releases](https://github.com/Zettoch/linkfuse/releases) page,
from 0.8.1 on. GitHub's machines build them from the tagged source; nothing in them was built
on somebody's own PC.

- `linkfuse-<version>-windows-x64.zip`: the app for Windows, with `wintun.dll`.
- `linkfuse-server-<version>-linux-x86_64.tar.gz` and `linkfuse-server-<version>-linux-aarch64.tar.gz`:
  the [tunnel server](#tunnel-to-your-own-server) for Linux, on Intel or AMD and on ARM (such as
  Oracle's A1 VMs). See [docs/server.md](docs/server.md#install).
- `SHA256SUMS`: the SHA-256 of each file.

To install the app:

1. Download `linkfuse-<version>-windows-x64.zip` (not *Source code*, which needs a build) and
   extract all of it (right-click it, *Extract All*). Opened inside the zip, `install.cmd` only
   says to extract it first.
2. In the new folder, open the folder inside it and double-click **`install.cmd`** and click Yes. What it does is under
   [Install for everyday use](#install-for-everyday-use).
3. Open **LinkFuse** from the desktop or the Start menu.

To update, quit LinkFuse (tray menu → *Quit LinkFuse*) and do the same with the new zip. Your
settings and your pairing stay.

### Check a download

In PowerShell, in the folder with the download:

```powershell
Get-FileHash linkfuse-0.8.2-windows-x64.zip
```

The hash must be the one for that file in `SHA256SUMS` (upper or lower case doesn't matter).
With the [GitHub CLI](https://cli.github.com), signed in to any GitHub account (`gh auth
login`), you can also check that GitHub built the file from this repository:

```powershell
gh attestation verify linkfuse-0.8.2-windows-x64.zip --repo Zettoch/linkfuse
```

### What Windows may say

LinkFuse has no code signature yet.

- When you open `install.cmd`, SmartScreen may say *Windows protected your PC*, because few
  people have downloaded it yet. Check the file first (above). *More info* shows the file's
  name, and *Run anyway* runs it; the administrator prompt comes after that.
- Smart App Control (Windows 11), when it is on, blocks unsigned programs it doesn't know. It
  can't make an exception for one program, so LinkFuse can't be used on that PC for now. A code
  signature is planned (see the [roadmap](#roadmap)).

## Build

To build LinkFuse yourself instead of downloading it:

```bash
git clone https://github.com/Zettoch/linkfuse
cd linkfuse
cargo build --release
```

This builds two programs in `target/release/`:
- `linkfuse-gui.exe`: the LinkFuse window (for everyday use);
- `linkfuse.exe`: the command-line app (scripts, `list`, `test`, troubleshooting).

## Install for everyday use

A download has everything it needs: run its `install.cmd` (see [Download](#download)). From
the source, LinkFuse needs Wintun, the virtual network adapter driver from the WireGuard project: download
`wintun-0.14.1.zip` from <https://www.wintun.net> and copy `wintun\bin\amd64\wintun.dll` into
`third_party\wintun\` (with the zip's `LICENSE.txt`), or next to `scripts\install.ps1`. After
`cargo build --release`, double-click **`scripts\install.cmd`** and click Yes. It:

- checks that `wintun.dll` is the WireGuard-signed 0.14.1 build;
- when the programs come from `target\release`, checks that they are not a stale build. Their
  version must be the one in `Cargo.toml`. No file a program was built from may be newer than
  the program. Cargo lists those files in `target\release\linkfuse-gui.d` and `linkfuse.d`. So
  an edit to a test, the server or icongen doesn't count, and a rebuild clears the warning.
  `Cargo.toml` and `Cargo.lock` are not in those lists, so a change to them alone isn't
  flagged (the version is still checked). If a list can't be used, it checks every source file
  instead: `Cargo.toml`, `Cargo.lock`, the `.rs` and `Cargo.toml` files under `crates`, and
  `assets\icons`. It says which check ran. If something is off, it shows what and asks
  "Install anyway? (y/N)". The default is no. The check reads only file times and cargo's
  lists, and runs no other program. It always prints the version and build time of what it
  installs. Programs next to the script (a release folder) are not checked. If one program is
  next to the script and the other in `target\release`, it says so;
- copies the two programs, `wintun.dll`, its licence (as `WINTUN-LICENSE.txt`),
  `linkfuse.png` (the icon on LinkFuse's notifications) and the licence files
  (`LICENSE-MIT`, `LICENSE-APACHE`, and in a download `THIRD-PARTY-LICENSES.txt`) into
  `C:\Program Files\LinkFuse`;
- puts a **LinkFuse** shortcut on your desktop and in the Start menu, set to run as
  administrator;
- gives `HKEY_LOCAL_MACHINE\SOFTWARE\LinkFuse` (where the [pairing records](#pairing) are) its
  own permissions: SYSTEM and Administrators can change it, Users can only read it, and so can
  a key's owner. It does this on every install. If that fails, it says so, and the records
  still work. Only the install sets them: a build run from `target\` keeps the permissions of
  `HKEY_LOCAL_MACHINE\SOFTWARE`;
- runs the installed `linkfuse.exe server confirm`. Only if your config file has a tunnel
  pairing without a [pairing record](#pairing) (as after an update from 0.6), it shows the
  server and its key's fingerprint and asks "Confirm? (y/N)". Answer yes only if that is your
  server; the default is no, and then you can confirm later under *Settings → Tunnel*. A record
  that holds another pairing is never replaced: then pair again.

To update, quit LinkFuse and run it again; your settings stay. Program Files on purpose:
LinkFuse runs as administrator, so it must live where only administrators can change it. In a
normal user folder, any program running as you could replace it and get admin rights the next
time you start LinkFuse. (By hand: copy those files into `C:\Program Files\LinkFuse` and make a
shortcut to `linkfuse-gui.exe` with *Advanced → Run as administrator* ticked.)

Open the shortcut and click Yes: the LinkFuse window opens and starts whole-system mode (the
first time, it shows a short [setup](#first-run-setup) first). The window uses LinkFuse's own
dark look (the colours of its icon), with short animations.
- **Overview**: the power button (start or stop LinkFuse) with the mode (*Whole system* or
  *Proxy only*, changeable while LinkFuse is off), the combined download and upload, and a
  2-minute graph where each connection's download is stacked in its own colour, so you can see
  them add up. Below it, a card per connection: its state, speed with a small graph, latency,
  weight, public IP, and data use today (against its cap, if it has one) and this month;
  *Game* marks the connection used for game traffic. When the PC is paired with your own tunnel
  server (whole-system mode), a tunnel card above them shows where it goes ("Tunnel: via
  Ethernet 2, 21 ms", "Tunnel: connecting…", "Tunnel: off") and how much went through your
  server this month. While the server can't be reached it says "Tunnel unavailable: using your
  connections directly", with a banner, and a notification says so once it has lasted 5
  seconds (and once more when the tunnel is back). While [bonding](#bonding) uses more than one
  connection, the card names them and shows each one's share.
- **History**: data use per connection for each of the last 30 days, and per month (see
  [Data use history](#data-use-history)). While the tunnel runs, a line gives this month's
  total through your server; it is not added to the totals (the connections that carried it
  already count it).
- **Settings**: which connections LinkFuse may use (switch one off, for example Wi-Fi that
  shares a line with your Ethernet), IPv6 (Block / Route / Pass), game mode, automatic weights,
  daily data caps and *Mobile data* (Backup only / When full / Always), the tunnel,
  [bonding](#bonding), [games](#games), notifications and start when I log in. Changes collect
  in a bar at the bottom: *Save* writes only those settings to
  `%APPDATA%\LinkFuse\linkfuse.toml`, keeping your comments and every other setting, after
  checking the result is valid (the previous file is kept as `linkfuse.toml.bak`); *Save and
  restart* applies them at once; *Discard* undoes them.
  The **Tunnel** card pairs this PC with your own server: it shows this PC's public key (with
  *Copy*) and takes the server's address and key, checked like `linkfuse server pair` checks
  them. Pairing is saved at once, in the settings file and in the [pairing record](#pairing),
  so it needs LinkFuse running as administrator (without that, *Pair* is greyed out). A pairing
  without a record (as after an update from 0.6) shows the server and its key's fingerprint
  with *Confirm*; one that differs from its record offers *Pair again…*. Then the mode
  (*Off / All / Only listed / All except listed*) and the lists of apps (by file name, like
  `discord.exe`) and sites (`example.com`, `*.example.com`) can be changed; they are saved
  with *Save* and apply to new connections without a restart. If this PC's key file can't be
  used, the card says so and offers *Make a new key*.
- **Log**: the latest log lines in your local time, coloured by level, with a *Copy* button
  (full log: `%LOCALAPPDATA%\LinkFuse\linkfuse-gui.log`, new at each start and kept under
  5 MiB; the previous run's log is kept as `linkfuse-gui.prev.log`).

**If something goes wrong:** a crash is written to the log and to
`%LOCALAPPDATA%\LinkFuse\crash.log` (the latest crashes only, at most 64 KB), with the place in
the code where it happened. A watchdog checks every second that each part of LinkFuse still runs
(connection checks, speed measuring, data-use saving, the proxies and, in whole-system mode, the
virtual adapter). If one has stopped, LinkFuse restarts itself once and tells you. If a part
stops again within 10 minutes, LinkFuse stops instead of restarting over and over, and says so
in the window and in a notification.

**Notifications:** Windows tells you when a connection stops working (for 3 seconds or more),
comes back, or reaches its daily data cap, and when the tunnel to your server becomes
unavailable (for 5 seconds or more) or is back. Short blips and the checks at start-up are not
reported. Turn them off under *Settings → App* or in the tray menu (at once, no restart);
switching them back on shows one notification to confirm. With `linkfuse.png` installed, they
carry the LinkFuse icon.

**Check for updates**, under *Settings → App*, next to LinkFuse's version, asks GitHub which
version is the newest. When there is a newer one, *Copy link* copies the address of its download
page for your browser. LinkFuse doesn't open the browser itself: it runs as administrator, and so
might the browser. It never checks by itself, and never downloads or installs anything. The check
is one HTTPS request to github.com, made by Windows' own `curl.exe`. It holds nothing about you or
your PC; like any website, GitHub sees your public IP address.

**LinkFuse lives next to the clock.** Closing the window (X) only hides it; LinkFuse keeps
running. The tray icon is the LinkFuse mark: green while LinkFuse runs, amber while it starts or
stops, and white (dark taskbar) or grey (light taskbar) when it's stopped; it follows the
taskbar's theme and display scale by itself. Hover it for the status; click it to bring the
window back. Right-click it for the menu:
- **Start** and **Stop**, and **Whole-system mode** (changeable while stopped). Untick it, or
  start with `linkfuse-gui.exe --proxy`, to use proxy mode only, which needs no administrator
  rights.
- **Settings**: notifications, start when I log in, the tunnel's mode, bonding, game mode,
  automatic weights, mobile data, IPv6 (Block / Route / Pass) and which connections to use, one
  click each. They are saved like the Settings screen saves them. While LinkFuse runs, changing
  any of them except notifications, the tunnel's mode and bonding restarts it (a second or two;
  open connections are closed and apps reconnect), and the menu says so. *Tunnel* and *Bonding*
  are greyed out until the PC is paired, and in proxy mode.
  *All settings…* opens the Settings screen.
- **Quit LinkFuse**: stops LinkFuse, saving today's data usage and removing its routes and
  adapter (well under 1 s).

The menu always shows the current state, including changes made in the window or in the
settings file. Only one LinkFuse window runs at a time: opening it again (for example from the
desktop shortcut while it sits in the tray) brings the running one to the front.

**Start when you log in:** switch it on under *Settings → App* (or in the tray menu). LinkFuse
then starts in the tray (no window) in whole-system mode after you log in, without a UAC
prompt; if the network isn't ready yet it keeps trying for 3 minutes. This creates a Windows
scheduled task named `LinkFuse` that runs `linkfuse-gui.exe --tray` with the highest
privileges, for your account only. Because that task runs LinkFuse as administrator, the
option is offered only for a copy in Program Files (admin-only); for a copy anywhere else, a
program running as you could replace it and gain administrator rights at your next login.
Switch it off to remove the task.

Settings are read from `%APPDATA%\LinkFuse\linkfuse.toml`. Use the Settings screen, or a normal
editor such as Notepad for the rest. Files written by programs started from a *packaged*
(Microsoft Store / MSIX) app may be redirected by Windows into that app's private folder, where
LinkFuse won't see them.

**The icon:** two strands, two internet links, come together into one band twice as thick,
the combined connection. It is drawn in code (`crates/linkfuse-icon`), and the files in
`assets/icons` (SVG, PNG from 16 to 512 px, the ICO built into both .exe files, and the tray
variants) are generated from it; see `assets/icons/README.md` for the colours. Both .exe files
also carry their name and version (Explorer's *Details* tab; Task Manager shows "LinkFuse").

### First-run setup

The first time (while there is no `%APPDATA%\LinkFuse\linkfuse.toml`), the window shows three
short steps instead of the screens. LinkFuse doesn't start until you press *Finish*.

1. **Choose your connections**: each connection found, with its type and public IP. Two
   connections with the same public IP are one internet line, so using both adds no speed; the
   setup says so, and you can switch one off. *Check again* looks once more, for example after
   you plug in a phone.
2. **Daily data caps**: *Mobile data* (Backup only by default), and a cap for each connection
   you kept on. Connections that Windows marks as metered, or that look like phone USB
   tethering, are pointed out. LinkFuse only suggests: nothing gets a cap unless you switch it
   on (see [Mobile data](#mobile-data-daily-caps-and-data-saver)).
3. **Start when you log in**: yes or no. It is offered only for a copy in Program Files that runs
   as administrator (see *Start when you log in* above); otherwise the setup says why and skips
   it.

*Finish* saves your choices the way the Settings screen does (with no changes, it saves the
defaults), starts LinkFuse and opens the Overview. If the file can't be saved, the setup says
why and nothing starts. While the setup is open, the tray menu only opens the window. You can
change everything later under *Settings*.

## Uninstall

Quit LinkFuse (tray menu → *Quit LinkFuse*), then double-click **`scripts\uninstall.cmd`** and
click Yes. It removes the *Start when I log in* task, the shortcuts,
`C:\Program Files\LinkFuse` and the pairing records (`HKEY_LOCAL_MACHINE\SOFTWARE\LinkFuse`),
and asks before deleting your settings, data use, tunnel key, learned game routes, logs
and crash record (`%APPDATA%\LinkFuse`, `%LOCALAPPDATA%\LinkFuse` and the notification
registration). To remove the tunnel server too, see [docs/server.md](docs/server.md#uninstall).

The pairing records go for every Windows user on this PC. If you install again, the install
asks you to confirm your own pairing. Other Windows users who use the tunnel confirm theirs
again in the window: *Settings → Tunnel*, *Confirm*.

LinkFuse removes its routes and virtual adapter whenever it stops. Windows keeps the Wintun
driver it used, which other VPN apps (such as WireGuard) use too. If none of them needs it: in
an administrator terminal, `pnputil /enum-drivers` lists it with *Original Name* `wintun.inf`,
and `pnputil /delete-driver oemNN.inf` (its *Published Name*) removes it.

## Usage (console app)

The window is the everyday way to use LinkFuse. The console app is for checks and
troubleshooting:

```bash
linkfuse list            # usable adapters (add --all to see every adapter and why it's skipped)
linkfuse test            # connect through each link and show its public IP
linkfuse run             # start LinkFuse in the console (logs only; the window shows live speeds)
linkfuse server pair     # pair this PC with your own tunnel server (as administrator)
linkfuse server confirm  # confirm a pairing that has no pairing record yet (as administrator)
linkfuse tunnel status   # the tunnel's settings, its pairing record and this PC's public key
```

`server pair` makes this PC's tunnel key the first time and prints its public key. Give that
key to the server with `sudo linkfuse-server set-client <key>`, then `sudo systemctl restart
linkfuse-server` (see [docs/server.md](docs/server.md#pair-the-pc)). Then type the server's
address (`ip` or `ip:port`; the port is 443 if left out) and paste the server's public key.
LinkFuse checks both and saves them in the config file and in the [pairing record](#pairing).
The first pairing also sets the tunnel mode to `all_except`, with the suggested banking and
government domains going direct. The tunnel starts with the next whole-system run. Ctrl+C
stops pairing with nothing saved in the config file (the PC's key file may already be made).
`server pair` needs a console started as administrator; without one it says so and does
nothing.

`server confirm` shows the config file's full path, the server and its key's fingerprint, and
asks before it saves them in the pairing record; Enter means no. It only confirms a pairing
that has no record yet. If the record holds another server or key, it says so and saves
nothing: pair again. It also refuses when you confirmed a pairing for another config file
(see [the pairing record](#pairing)).

The PC's private key is kept in `%APPDATA%\LinkFuse\tunnel-key.bin`, encrypted by Windows for
your user account (see [The key](#the-key)). If the file can't be read, LinkFuse says so and
doesn't replace it: `linkfuse server pair --new-key` makes a new key (the old file is kept as
`tunnel-key.bin.old`), and the server then needs the new public key.

`list` adds "metered" after the status of a usable link when Windows marks a connection as
metered, or "phone" for phone USB tethering. Such links may need a daily data cap.

`run` also takes `--system` (whole-system mode, as administrator), `--socks` / `--http` (other
proxy addresses on this computer), `--log` (write logs to `%LOCALAPPDATA%\LinkFuse\linkfuse.log`,
kept under 5 MiB, the previous run's as `linkfuse.prev.log`) and `--pause-on-error` (keep the
console open if LinkFuse can't start). The console app has the same crash record and watchdog
as the window; when it gives up, it stops with an error.

By default the proxies listen on:

| Proxy  | Address          | Use for |
|--------|------------------|---------|
| SOCKS5 | `127.0.0.1:1080` | Browsers (Firefox has built-in SOCKS settings), torrent clients, `curl --socks5-hostname` |
| HTTP   | `127.0.0.1:8080` | Windows system proxy, download managers, `curl -x` |

### Whole-system mode (every app, no proxy settings)

One-time setup: Wintun is the virtual network adapter driver from the WireGuard project.
1. Download `wintun-0.14.1.zip` from <https://www.wintun.net>.
2. Copy `wintun/bin/amd64/wintun.dll` next to `linkfuse.exe`.

LinkFuse only loads the DLL from that exact folder, and only if its SHA-256 matches the official,
WireGuard-LLC-signed 0.14.1 build. Any other file is refused.

Then, in a terminal **run as administrator**:

```bash
linkfuse run --system
```

What happens:
- LinkFuse creates a `LinkFuse` virtual adapter (198.18.0.1) and adds two temporary routes
  (`0.0.0.0/1`, `128.0.0.0/1`) that send IPv4 internet traffic to it. Your LAN (router, printers)
  is not affected.
- Each captured TCP connection and UDP flow is sent out over a real link, using the same
  scheduler, automatic weights, destination rules and stats as proxy mode.
- A new TCP connection is answered only once LinkFuse has connected to the destination. So a
  port check (for example `Test-NetConnection 1.1.1.1 -Port 81`) shows the real result: open,
  refused, or a timeout. LinkFuse waits at most 20 s for its own connect, and a connect that
  times out stays a time-out for the program (it is not reset). Before 0.7 every port looked
  open. Some home networks answer every port themselves; then a port check on the direct path
  still says open. Windows' repeated connection attempts while LinkFuse connects don't start
  another connection. A connection that is still
  being made counts against `max_connections`; at that limit, new ones are reset, so a port
  check shows "refused" then.
- **Game mode** (on by default): game UDP traffic goes to the link with the lowest and most
  stable latency (`srtt + 2 × jitter` from the health probes), not the fastest one. A game keeps
  its link for the whole session. It moves only if that link goes down, because changing links
  mid-match changes your IP and could disconnect you. Bulk UDP (QUIC on port 443) is still spread
  by speed. The window marks the game link with `GAME`. This can't make your best ping lower,
  but it keeps games off a slow or spiky link. It covers game traffic that goes direct. With a
  tunnel, you can also give a game its own route (see [Games](#games)).
- When LinkFuse stops (Quit in the tray, or Ctrl+C in the console), the routes and the adapter
  are removed. They are never saved, so they are also gone after a crash or a reboot.

### Proxy mode for apps that follow the Windows proxy setting

Instead of whole-system mode, you can go to **Settings → Network & internet → Proxy → Manual
proxy setup**, and set the address to `127.0.0.1` and the port to `8080`. Apps that follow the
Windows proxy setting (Edge, Chrome, many others) will then use LinkFuse. Turn the setting off
when you stop LinkFuse.

### Quick check

With two links connected, run this several times. You should see different public IPs:

```bash
curl --socks5-hostname 127.0.0.1:1080 https://api.ipify.org
```

## Configuration

Copy `linkfuse.example.toml` to `%APPDATA%\LinkFuse\linkfuse.toml`, or pass `--config <file>`.
`linkfuse list` shows which config is in use. A `linkfuse.toml` in the current folder is
deliberately **ignored**, so a file planted in a folder like Downloads can't change your settings.

You can include or exclude adapters, set per-link weights (for example, give the faster link a
weight of 3), and change listen addresses (on this computer), timeouts and health-check targets.
Older config files that still list `allow_non_local`, `username` or `password` (the removed
LAN-sharing feature) keep loading as long as those are off or empty.

## How it works

- **Discovery**: Windows `GetAdaptersAddresses`. An adapter is usable when it is up, isn't a
  virtual/VPN/hypervisor adapter, and has an address plus a default gateway.
- **Pinning**: each outbound socket is bound to the chosen adapter's IP. Windows' strong-host
  model then sends it through that adapter. No admin rights or drivers are needed.
- **Health**: LinkFuse aims to notice a dead link within seconds while using little data.
  - Every 5 s each link opens one test TCP connection (a handshake, no data) to 1.1.1.1 or
    8.8.8.8, rotating between them. If it fails, a confirmation check 1 s later tries all test
    servers at once, and a second failure marks the link DOWN.
  - If traffic shows trouble, the link is checked **immediately**, and one failed check marks it
    down. Trouble means a connection on the link fails, or the link has been sending for 2 s
    without receiving anything, which is what a silently dead link looks like.
  - Adapters are rescanned every second, and immediately when a socket reports that its address
    is gone, so an unplugged cable or phone is noticed in about 0–1 s.
  - New and reconnected links get traffic only after their first check passes.
- **Scheduling**: weighted least-connections. TCP connections and UDP flows are balanced
  separately. A new connection starts on the best link. If it hasn't connected within 1.5 s,
  the next link is tried in parallel and the first to connect wins. A failed attempt moves to
  the next link at once.
- **Failover**: UDP flows (games, calls, DNS) move to another link as soon as theirs goes down
  or their socket breaks. Direct TCP connections already open on a dead link can't move; apps
  reconnect, and the new connection uses a working link. Connections in the
  [tunnel](#tunnel-to-your-own-server) do move.
- **Automatic weights**: every second LinkFuse measures how much each link actually delivers
  and keeps a slowly fading peak (half-life 5 minutes). The fastest link gets weight 10, slower
  links proportionally less, but never below 3: a link only shows the speed of the connections
  it is given, and some lines are slow per connection but fast in total (one home line here: 6
  Mbit/s on one connection, 24 Mbit/s on four), so it keeps about a quarter of new connections
  to show what it can do. There are no speed tests and no extra data use, so it learns while you
  use it. A link that hasn't carried real traffic yet (at least 4 MB) counts as untried, not
  slow, and gets a full share until it has shown its speed. Fixed weights in the config override
  this per link.
- **Shared-line warning**: LinkFuse asks `api.ipify.org` for each link's public IP as soon as
  the link is up (within about a second of starting, and again when its network changes), then
  every 10 minutes. Links with the **same public IP share one internet line**, for example
  Wi-Fi from a router plugged into the same modem as your Ethernet. Combining those can't add
  speed, so the window, `test` and `run` warn about it. Turn the check off with
  `health.public_ip_check = false`. The [first-run setup](#first-run-setup) asks once for each
  connection (at most 15 s), before there is a settings file.
- **IPv6 addresses**: when an adapter has several, LinkFuse uses the stable one rather than a
  temporary privacy address, which Windows replaces about daily. A link whose IPv6 address
  changes is re-checked but keeps what it has learned; a new IPv4 address means it may be a
  different network, so its speed and latency are learned again.

### Will combining help me?

Only if the links are **different internet connections**: a different ISP, a second
subscription, or mobile data via phone tethering. Run `linkfuse test`: if the links show
different public IPs, combining adds speed. If they show the same IP, they share one line, and
the total can't go above that line's speed.

### Mobile data: daily caps and data saver

A phone on mobile data is often the *faster* link, so automatic weights would send most traffic
to it. Give it a daily cap under *Settings → Daily data caps*, or in
`%APPDATA%\LinkFuse\linkfuse.toml`:

```toml
[links.data_caps]
"Ethernet 3" = 1024   # MiB per day; the name comes from `linkfuse list`
```

The *Daily data caps* card points out connections without a cap that Windows marks as metered
or that look like phone USB tethering. It never sets a cap by itself: switch the cap on to use one.

With a cap set, **Mobile data** (`[links] data_saver`) decides when the phone is used:

| Setting | File value | Links with a cap get new connections… |
|---|---|---|
| **Backup only** (default) | `"backup"` | only while no link without a cap is healthy: all are down or **unreliable** |
| **When full** | `"when_full"` | also while those links are **busy** |
| **Always** | `"off"` | like any other link, until the cap is reached |

Files from 0.2–0.4 keep working: `true` means *When full* and `false` means *Always*.

- **Unreliable**: a link that is up but, within the last 30 s, failed 3 of its last 6 health
  checks, or answered 3 checks in a row more than 4 times slower than its normal latency and
  over 400 ms (not while the link is busy: a full line answers slowly). It is used again after
  20 s without problems, so a line that keeps dropping out isn't trusted the moment it answers
  again. Unreliable links are avoided in every mode while another link works. A failed new
  connection only makes the next checks come sooner: a site can fail over one link and seem to
  connect over another (mobile operators' proxies accept any port), so connections alone never
  decide. If a link's normal latency goes up for good (a new route), it can count as unreliable
  for up to 10 minutes.
- **Busy** (*When full*): each of the last three seconds at 70% or more of the best speed the
  link has shown lately. A page loading doesn't make a link busy; a download does, from its
  third second. LinkFuse learns each link's best speed as you use it (no speed tests).
- Game traffic (game mode; calls included) follows the same rule, even if the phone has the
  better latency.
- With `ipv6 = "route"`, links that have a cap don't carry IPv6 (except with *Always*). Otherwise
  every site that has IPv6 would go over the phone, often the only link with IPv6; apps use
  IPv4 instead.
- A new connection that your other links haven't set up within 1.5 s is also tried over the
  phone, except with *Backup only* while the home line is healthy: then it gets its full time,
  and the phone is tried only if it fails.

**Using the backup** (*Backup only*): when the home line goes down or becomes unreliable, new
connections go to the phone, the Overview shows *Using the backup since 21:04: Ethernet 2 is
down*, and a notification says *Using mobile data*. Once the home line works again, new
connections and UDP flows (games, calls) go back to it, and a second notification says how long
the backup was used and how much data it took. A UDP flow that moved back doesn't move back
again for 30 s. While the backup stands in for a line, that line's own "stopped working" and
"working again" notifications are left out; other connections keep theirs. TCP connections
already open over the phone stay there until they close (only those in the tunnel can move); the
Overview says how many are left.

- Upload and download both count, per local calendar day. The count is kept across restarts in
  `%APPDATA%\LinkFuse\usage.toml`.
- Once the cap is reached the window shows **CAPPED**, and the link gets no new connections
  unless every other link is down. Connections already running on it finish, so the total can
  go a little over.
- Only traffic LinkFuse carries is counted. Its own health checks add a few MB per day.
- Outside whole-system mode, Windows itself may still send other apps' traffic over the phone,
  because it often prefers it as the default route. LinkFuse can't count or cap that.
- **The cap follows the phone.** Windows may give the phone a new adapter, with a new name
  ("Ethernet 3" becomes "Ethernet 4"), when you plug it into a different USB port. While
  LinkFuse runs, if exactly one adapter with a cap is missing and exactly one phone without a
  cap is connected, the cap and today's data use move to the phone's new name. LinkFuse saves
  that in `linkfuse.toml` and tells you in a notification. A phone is recognised by its driver
  (Android's "Remote NDIS" or an iPhone's "Apple Mobile Device"); a USB Ethernet adapter never
  gets a phone's cap. When it isn't clear (for example two caps are missing), nothing moves and
  the Overview says so; set the cap in *Settings* then. Remove caps for names you no longer
  use, so it stays clear.
- `linkfuse list` shows whether each cap matches an adapter.
- *Mobile data* doesn't decide about bonding and *Send twice*. They use a link with a cap only
  when you switch on *Use for bonding* under its cap (see [Bonding](#bonding)).

### Data use history

LinkFuse keeps how much each connection carried per day, so you can look back.

- The **History** screen shows a bar per day for the last 30 days, today on the right. Each
  connection is stacked in its colour from the Overview; point at a bar for that day's split.
  Below it are each month's totals per connection (up to 13 months) and their sum. It works
  while LinkFuse is off too; today's bar fills only while LinkFuse is on.
- Each connection card on the Overview shows **This month**: the saved days of this month plus
  today.
- At midnight, LinkFuse adds the finished day to `%APPDATA%\LinkFuse\usage-history.toml` (one
  line per connection and day, in bytes). If LinkFuse was off at midnight, it adds that day at
  its next start. The file keeps this month and the 12 before it. It stays small (about 40 KB
  for a year of three connections) and never grows past 256 KB or 64 connections.
- When a cap follows the phone to a new adapter name, its history moves with it.
- A damaged file (one that doesn't parse or breaks a limit) is never overwritten. The History
  screen says so, and the next time LinkFuse saves a day it renames the file to
  `usage-history.toml.bad` and starts a new one.
- As with caps, only traffic LinkFuse carries is counted.

## Tunnel to your own server

In whole-system mode, LinkFuse can send connections through an encrypted tunnel to a small
Linux server of your own (for example a free Oracle Cloud VM). The server sends them on to the
internet and sends the answers back.

**Why a server?** Without the tunnel, each connection goes out over one link with that link's
public IP address. When the link drops, the connection dies, and the app has to reconnect.
Through the tunnel, every site sees the server's address instead. The tunnel runs over your best
working link (one without a daily cap, if one works) and moves to another link within about 2
seconds when that one fails. Connections inside it keep going: a download, a call or a game
carries on over the phone while the home line is down. If no link reaches the server at all,
they wait up to 30 seconds for it (see *When the server can't be reached* below).

To set up the server, see [docs/server.md](docs/server.md). The tunnel carries IPv4 only, and
proxy mode never uses it.

**Speed.** The tunnel can be slower than a fast home line. In tests of 0.7, a server on a free
Oracle Cloud A1 VM with 2 OCPUs carried about 290 to 300 Mbit/s of downloads (0.6 gave about
200) and about 100 Mbit/s of uploads, while that day's home line alone gave about 318 down and
100 up. What limits it is the VM: its CPU is shared, and the server's busiest thread is full.
In those tests a full speed test added about 17 ms to the ping, and an upload during a big
download got a third to most of its speed. 0.8 adds [traffic priority](#traffic-priority) for
that; these tests have not been repeated with it yet. The numbers are in
[docs/roadmap.md](docs/roadmap.md). With *All except listed*, list the apps or sites of large
downloads (a game store, for example): they go direct, at full speed.

**Server version.** Bonding, *Send twice*, measuring a game's routes and traffic priority need a
0.8 server. A 0.7 server keeps working as before, without them. The window then says "Update your
server to use bonding and send twice." under *Settings*, and on the Overview while bonding or
*Send twice* is on. To update it, see [docs/server.md](docs/server.md#update).

### Pairing

The PC and the server each make a key pair and keep only the other's public key. Pair once,
under *Settings → Tunnel* or with `linkfuse server pair` (see [Usage](#usage-console-app)):
give the server this PC's public key (`sudo linkfuse-server set-client <key>`, then `sudo
systemctl restart linkfuse-server`; see [docs/server.md](docs/server.md#pair-the-pc)), then
enter the server's address and paste its public key here. The first pairing sets the mode to
*All except listed*, with the suggested banking and government sites going direct.

**The pairing record.** Pairing saves the server's address and key twice: in `linkfuse.toml`
and in `HKEY_LOCAL_MACHINE\SOFTWARE\LinkFuse\Pairing`, where only administrators can write.
There is one record per config file. Each start of the tunnel compares the two. If they
differ, or there is no record, the tunnel stays off and new connections go direct (the
window, the tray and the log say why): a program running as you can change `linkfuse.toml`,
but not the record, so it can't point the tunnel at another server without you confirming a
pairing as administrator. A pairing made with 0.6 has no record. Check the settings file's
path, the server and the key fingerprint shown, then confirm it: the install script asks, or
press *Confirm* under *Settings → Tunnel*, or run `linkfuse server confirm`. Nothing confirms
a pairing without asking you.
Each record also keeps your Windows user. Such a program could copy your settings to another
folder and make LinkFuse read the copy (by changing `APPDATA`). The copy has no record. When
you confirmed a pairing for another settings file, LinkFuse says so, names that file, and
offers only *Pair again…*, no *Confirm*: don't pair the copy unless you moved your settings.
The warning stays while you pair. If the settings file was changed outside LinkFuse, or is
another one than you confirmed, *Pair again…* starts with the pairing you confirmed (or empty,
if that record can't be read or used), never with the one in the file. If Windows can't say
which user you are (`whoami` fails, or doesn't answer within 5 seconds), LinkFuse can't check
this: the tunnel stays off, and pairing saves no record until it can. LinkFuse then says it
couldn't find your Windows user, and offers no *Pair again…*: try again later (the window asks
again when you open Settings) or restart LinkFuse. Proxy mode doesn't use the tunnel, so it
doesn't need the record.

### Which connections use it

| Mode | File value | New connections through the tunnel |
|---|---|---|
| **Off** | `"off"` | none |
| **All** | `"all"` | all of them |
| **Only listed** | `"only_listed"` | only those of the listed apps or to the listed sites |
| **All except listed** (after pairing) | `"all_except"` | all except those of the listed apps or to the listed sites |

- **Apps** are listed by program file name, ending in `.exe`, like `discord.exe`. A file name
  only: a folder is refused (`\`, `/` and `:` can't be used). Case doesn't matter. Text typed
  in the field but not added yet is added when you save. If it isn't valid, nothing is saved,
  and the field says why.
- **Sites** are domain names: `example.com` matches that name only, and `*.example.com` matches
  every name below it (not `example.com` itself). To cover a site and its subdomains, list both,
  as the suggestions do for each bank (`klikbca.com` and `*.klikbca.com`); `*.go.id` alone
  covers the government sites below `go.id`. At most 256 apps and 256 sites. Text typed in the
  field but not added yet is added when you save. If it isn't valid, nothing is saved, and the
  field says why.
- Some sites block the addresses of cloud servers. SteamDB, for example, says "your network has
  been flagged". With *All except listed*, add such a site to Sites, both `steamdb.info` and
  `*.steamdb.info`: it then goes direct.
- One address can serve several names (a shared CDN address). If any of the names it was looked
  up as is listed, **the listed name wins**: *Only listed* sends the connection through the
  tunnel, *All except listed* sends it direct.
- Changing the mode or the lists applies to new connections at once, without a restart.
  Connections already open keep their way, with one exception: setting the mode to **Off**
  closes the connections in the tunnel (each one as soon as its app sends on it within 30
  minutes), and their apps reconnect directly. An app that stays silent longer finds out by its
  own timeout. Pairing with another server, or a new key for this PC, does the same. Pairing
  again with the same server and key keeps them, unless the tunnel is unavailable: then it
  starts again at once.
- **Never tunnelled**, whatever the mode: private and LAN ranges (10.0.0.0/8, 172.16.0.0/12,
  192.168.0.0/16, carrier-grade NAT 100.64.0.0/10), loopback, link-local (169.254.0.0/16),
  `0.0.0.0/8`, `192.0.0.0/24`, `198.18.0.0/15` (the LinkFuse adapter's own range is in it),
  multicast and the reserved ranges above `224.0.0.0`, the server's own address (kept up
  to date when you change the server or switch the mode on), and LinkFuse's own connections
  (health checks, the tunnel itself). The server refuses the same ranges.

**DNS.** While the tunnel is set up, LinkFuse answers DNS for its adapter itself, so it knows
which name each address was looked up as. Names that go through the tunnel are looked up at
1.1.1.1 (then 8.8.8.8) through the tunnel; names that go direct are looked up at the DNS
servers of the link that carries them. Most programs look names up through Windows, and then
LinkFuse can't tell which program asked: those lookups follow the Sites list only. So when you
list an app, also list the sites it uses, or its lookups may go the other way. While the mode
isn't Off and the Sites list has entries, the names and addresses (IPv4, and IPv6 unless
`ipv6 = "pass"`) of well-known encrypted DNS services (DNS over HTTPS and TLS) are
refused, so browsers fall back to Windows' DNS and the Sites list keeps working. Names of
the local network (a printer's one-label name, `.local`, `.lan`, `.home.arpa`, `.internal`,
reverse lookups of private, loopback and IPv6 local addresses) are always looked up at the
link's own DNS servers. A listed name is remembered for an hour after each lookup, so
programs that keep using an address for a long time still get the listed way.

**When the server can't be reached** (no answer for 5 seconds on every link, or the handshake
fails), new connections go direct, exactly as without the tunnel. Connections already in the
tunnel wait up to 30 seconds for the server to come back, and then carry on. After that they
close: LinkFuse resets each one as soon as its app sends on it within 30 minutes, and the app
reconnects directly. An app that stays silent longer finds out by its own timeout. LinkFuse
keeps trying in the background (at least every 30 seconds) and uses the tunnel again once the
server answers. To make it try at once (after you fixed the server), pair again with the same
server and key under *Settings → Tunnel*. The Overview says "Tunnel unavailable: using your
connections directly". A notification says so once, when it has lasted 5 seconds, so a short
outage (as when the PC wakes from sleep) says nothing. DNS keeps working too.

**Data use.** The tunnel's bytes count on the link that carried them, including its keep-alives,
so a phone's daily cap covers its tunnel traffic too. The tunnel card on the Overview and the
History screen also show this month's total *through your server* (not added to the totals).
The usage history keeps that total under the name `(LinkFuse tunnel)`.

### Bonding

Bonding sends the packets of one connection over several of your links at once. The server puts
them together again for uploads, and LinkFuse does so for downloads. So one download can be
faster than any single link. It needs the tunnel, a [0.8 server](docs/server.md#update) and at
least two [different internet connections](#will-combining-help-me). It is **off by default**.

Switch it on under *Settings → Tunnel → Bonding*, or in the tray menu. Then choose what is
bonded: *All tunnel traffic*, or *Only listed apps* (program file names, at most 256). Changes
apply to new connections at once. Only connections that go through the tunnel can be bonded: a
listed app that goes direct is not.

**Which links take part.** Every working link without a daily cap, each by its measured speed.
These are left out until they recover:

- a link that is [unreliable](#mobile-data-daily-caps-and-data-saver);
- a link that answers much slower than the best one: more than twice the best round-trip time
  plus 20 ms (the lowest times of the last 10 seconds count). Its packets would hold up all the
  others. A link that already takes part leaves only a quarter above that limit, so one near it
  doesn't come and go.

**A phone with a daily cap** takes part only if you switch on *Use for bonding* under its cap in
*Settings → Daily data caps* (off by default). Even then it carries bonded traffic only while the
links without a cap are full, and it stops when its cap is used up. A web page doesn't count as
full. One single download seldom uses the phone: on a fast main line, that line can carry it
alone. The phone helps when the main line is full, for example with several big downloads at once,
or with one download on a slow line. While bonded traffic flows, the tunnel also checks
such a phone 10 times a second with very small packets. They count toward the cap: about 5 MB for
each hour of bonded traffic, also when the phone carries nothing else. Without a
usable link that has no cap there is no bonding: the tunnel then works as it does without it.

**Limits:**

- The total can't go above what your server can carry (see *Speed* above).
- While more than one link carries bonded data, packets that arrive early wait for the ones before
  them, at most 0.1 seconds. Small packets (up to 160 bytes, such as a ping) never wait. That
  suits downloads and uploads better than calls: for calls, use *Only listed apps*. Listed
  [games](#games) are never bonded.
- With *Only listed apps*, other big downloads through the tunnel may wait behind the bonded
  ones, up to about 0.3 seconds.
- If your only line without a cap is slower than about 2 Mbit/s, a phone with a cap adds almost
  nothing.
- A line that steadily loses 1 % or more of its packets carries little bonded traffic. A phone
  that may be used for bonding then carries the rest, up to its cap.
- Some fast lines, such as many fiber plans, don't queue what is over their speed, but drop it
  (measured on one line, at about 310 Mbit/s). There a phone adds little or nothing, but still
  uses mobile data: leave *Use for bonding* off. Bonding helps most when the main line is slow.
- IPv4 and whole-system mode only, like the tunnel.

### Games

*Settings → Games* lists games by program file name, like `cs2.exe` (at most 64). Each one has a
route:

| Route | File value | The game's connections |
|---|---|---|
| **Automatic** (default) | `"auto"` | take the faster way, direct or through your server, as measured |
| **Always direct** | `"direct"` | go direct |
| **Always through the server** | `"server"` | go through the tunnel |

The list works while the tunnel is on and its mode isn't *Off*; otherwise games go direct. A
listed game follows its route, not the tunnel's mode and lists. Its packets go first in the
tunnel (see [Traffic priority](#traffic-priority)).

**Automatic** goes direct until there is a measurement. While the game runs, LinkFuse pings up to
three of the addresses it talks to, once a minute: from this PC, and from your server. The other
route must be at least 3 ms faster to replace the current one. The window shows the result, like
"through the server: 12 ms faster", or "not measured yet, going direct" for a game that hasn't
run. Many game servers don't answer ping. Then it says "can't measure, going direct". A new
route never applies in the middle of a match: while the game has a connection open, its new ones
take the same route. The new route comes once all of them have ended (one without traffic counts
as ended after a while), at the latest when you close the game. If the tunnel goes down, new
connections go direct at once. LinkFuse remembers the routes in `%APPDATA%\LinkFuse\game-routes.toml`.

**Send twice** (one switch for all listed games, **off by default**) sends each packet of a game
over two links at once, and the first copy to arrive is used. So a packet lost on one link
doesn't cause lag.

- It **uses double the data**.
- It always goes through your server, whatever the game's route says: the game must see one
  address. Nothing is measured while it is on.
- It uses the two reliable links with the lowest round-trip times. With only one, packets go
  once.
- A link with a daily cap is used only with *Use for bonding* on. Unlike bonding, it then carries
  copies all the time you play, not only while the other links are full. They count toward the
  cap.

**Good to know:**

- **Server region.** A listed game's name lookups (DNS) follow the tunnel's rules, not the game's
  route, because Windows makes them for the game. In mode *All*, they go out from your server. So
  a game that goes direct may be given a game server near your tunnel server, not near you. If
  that matters, use *Only listed*, or *All except listed* with the game's sites in the Sites list.
- **First packets.** While games are listed, or bonding is on for listed apps, LinkFuse looks up
  the program of each new connection before it sends anything. That takes at most a second. If
  no answer comes, as when very many connections start at once, the connection is treated like one
  of an unlisted program until it closes. So a game's first packets can come late or get lost.

### Traffic priority

A big download fills the queue in your internet line, and everything else waits in it: pings go
up. With traffic priority, **on by default**, small packets (160 bytes or less: calls, name
lookups, most game packets) and the packets of listed [games](#games) go before the rest in the
tunnel. While a big download comes through it, LinkFuse also tells the server how much the delay
rose. The server then sends the download just under the line's speed, so the queue stays short.
On a line whose delay jumps by itself (jitter, as on Wi-Fi or mobile data), the server learns the
jitter and doesn't take it for a queue. That takes a while, and with much jitter (about 20 ms or
more) the server often stops holding the download back, for up to 30 seconds at a time. The
download then keeps its speed, but pings rise.
This needs a [0.8 server](docs/server.md#update).

**Limits:**

- It works only on traffic in the tunnel. Another download on the same line that goes direct, or
  comes from another device, fills the same queue. Then the server may slow the tunnel's
  download for nothing, or stop holding it back, and pings rise again.
- It is mainly for downloads. Uploads are never held back. Only bonded uploads are put in order,
  as they wait in LinkFuse itself; other uploads leave in the order they arrive. A full upload can
  still make pings slower.
- The server never holds a download below 2 Mbit/s. On a slower line, it can't keep the queue
  short.
- While a phone with a cap only helps out in [bonding](#bonding), the server doesn't keep the
  queue on it short. Traffic that isn't bonded doesn't go there. Small packets of bonded apps can,
  and then their pings rise.

To turn it off, for example to find a problem, set `priority = false` under `[tunnel]` in
`linkfuse.toml` and restart LinkFuse. There is no switch in the window. Until you restart, a
change to the tunnel's mode or lists may already apply it. The connections in the tunnel then
close, and their apps reconnect.

### The key

This PC's private key is kept in `%APPDATA%\LinkFuse\tunnel-key.bin`, encrypted by Windows
(DPAPI) for your Windows user account. It is never in the config file. Other standard accounts
can't decrypt it; an administrator on this PC can act as you while you're logged on. A copy on
another PC can't be decrypted either (with a roaming profile, your account may also read it on
other PCs). But any program that runs as you can ask Windows to decrypt it: DPAPI doesn't
protect against malware running under your account. If the file can't be read, `linkfuse
server pair --new-key` makes a new key (see [Usage](#usage-console-app)).

The key file is saved with a hard link, so a key that is already there is never overwritten.
That needs `%APPDATA%` on an NTFS drive: on FAT32, exFAT and some network drives, saving the
key fails with a message that says so.

LinkFuse runs as administrator. If you start it with *another* administrator account (a
standard user typing an admin's password), it uses that account's `%APPDATA%`: its own settings
and its own key. Pair that account too, by running `linkfuse server pair` elevated the same
way. Its config file has its own pairing record.

## Security

Found a security problem? Please report it privately: see [SECURITY.md](SECURITY.md).

- **This computer only.** The proxies listen on loopback (the config refuses any other address)
  and also reject any client that isn't on this computer. A proxy login a client sends is never
  passed on to websites.
- **Destination rules**, checked on every address after DNS:
  - Always blocked: loopback, link-local (including 169.254.169.254), multicast, broadcast and
    reserved ranges, including when disguised as IPv4-mapped or NAT64 IPv6 addresses.
  - Private/LAN ranges are allowed when you type the IP, but blocked when a domain name resolves
    to them (DNS rebinding protection).
- **Plain HTTP forwards exactly one request per connection.** The `Host` header always comes
  from the URL, hop-by-hop headers are removed, and only `Content-Length` bytes of body are sent.
  A pipelined second request can never reach the first site.
- **Redirection Guard.** Both programs switch on Windows' Redirection Guard first thing, so
  LinkFuse, which runs as administrator, doesn't follow filesystem junctions that a
  non-administrator created. Without it, a program running as you could put a junction in
  `%APPDATA%\LinkFuse` and make LinkFuse write somewhere it shouldn't. (Needs Windows 10 21H2,
  Windows 11 or later; the log says if it isn't available.) Redirection Guard doesn't stop file
  links, so the settings, usage, history and game route files (and the settings backup and crash
  record) are written to a new temporary file that is opened without following links, then renamed into
  place; the logs also start as new files that way, and no file is read through a link. LinkFuse
  doesn't write there at all if its folder in `%APPDATA%` or `%LOCALAPPDATA%` is itself a link.
- `unsafe` is denied across the workspace, with six small, documented exceptions:
  - the adapter-listing module (`crates/linkfuse-core/src/iface/windows.rs`), which uses
    bounded, unaligned reads. It also reads each adapter's id (a GUID, at most 64 bytes). The
    same module sends the ICMP ping that measures a game's direct route (`IcmpSendEcho2Ex`,
    synchronous, from a link's address): 32 bytes of fixed data, a reply buffer of the size
    Windows documents, a reply believed only when it is an echo reply from the pinged address,
    and the ICMP handle always closed;
  - one call to `GetLocalTime` in `crates/linkfuse-core/src/clock.rs`, which takes no pointers;
  - one read-only registry call in `crates/linkfuse-core/src/desktop.rs` (whether the taskbar
    is light or dark, for the tray icon's colour), into a 4-byte value of fixed size;
  - two calls in `crates/linkfuse-core/src/hardening.rs`: `SetProcessMitigationPolicy`
    (Redirection Guard), which Windows reads a fixed-size struct from, and
    `GetSystemDirectoryW`, which writes into a fixed-size buffer;
  - the app lookup for the tunnel (`crates/linkfuse-core/src/procinfo.rs`): it reads Windows'
    TCP and UDP tables (`GetExtendedTcpTable`, `GetExtendedUdpTable`) into a buffer of at most
    16 MiB, reads rows only within the row count and the buffer, and asks for the owning
    program's path (`OpenProcess` with limited query rights, `QueryFullProcessImageNameW` into
    a fixed-size buffer; the handle is always closed);
  - the tunnel key's encryption (`crates/linkfuse-core/src/secret.rs`): `CryptProtectData` and
    `CryptUnprotectData` (Windows DPAPI, current user, no prompts) on our own data: at most
    1 KiB to encrypt, at most 4 KiB to decrypt. Windows' output is always freed with
    `LocalFree`, and the decrypted copy is wiped first.

  Adapter names are stripped of control and bidi characters before they are displayed.
- **IPv6 in whole-system mode** (`[system] ipv6`):
  - `"block"` (default): refused by LinkFuse itself (TCP reset / ICMPv6 "prohibited", never in
    reply to multicast, resets or ICMP errors), so apps use IPv4 and no app traffic bypasses
    LinkFuse's balancing, caps and destination rules.
  - `"route"`: IPv6 goes through LinkFuse too, but only over links that have an IPv6 address
    (for example a phone on mobile data), and it counts toward their daily data caps. While no
    such link is up and under its cap, new IPv6 TCP connections get a reset and new IPv6 UDP
    flows are dropped, so apps fall back to IPv4; connections already open are never cut.
    Unless *Mobile data* is *Always*, links that have a cap don't count as such a link.
  - `"pass"`: IPv6 keeps Windows' normal route and bypasses LinkFuse (no balancing, caps or
    destination rules for it).

  `"block"` and `"route"` take IPv6 only while some connection has internet IPv6 (an IPv6
  address that is not local; a gateway is not needed). Every adapter counts, also ones
  LinkFuse doesn't use, such as a VPN. Only then does LinkFuse's adapter get its IPv6 address
  (`fd4c:696e:6b46::1`, a private one) and the routes `::/1` and `8000::/1`. Without them
  Windows has no internet IPv6, so apps use IPv4 at once, and no IPv6 can bypass LinkFuse,
  except IPv6 that has only a private (ULA) address, as with NAT66 (rare): that doesn't count
  as internet IPv6. Why: Windows reports a refused connection only after about 2 seconds (it
  tries again after the reset), so with the address and routes always there, apps that try
  IPv6 first waited about 200 ms on each new connection. LinkFuse sees a change at its next
  adapter scan (`links.refresh_secs`), so when a connection gets IPv6 while LinkFuse runs,
  LinkFuse refuses or carries it within a second or two. IPv6 connections opened in that
  moment go direct and stay direct until they close. IPv6 also goes direct while LinkFuse
  can't add its address or routes; it says so in a warning and tries again after 5 seconds,
  then less often, at most a minute apart. When IPv6 goes
  away, LinkFuse waits about 10 seconds before it removes them, so a connection that drops
  IPv6 for a moment doesn't make it switch back and forth. On a PC that has IPv6, apps that
  try IPv6 first still wait their ~200 ms in block mode.
- **DNS while the tunnel is set up** (whole-system mode): LinkFuse makes 198.18.0.2 the DNS
  server of its own adapter and answers DNS itself, so the tunnel's domain rules can see which
  name a program looked up. It also gives its adapter the lowest interface metric, so Windows
  asks that DNS server first. The DNS setting is removed when LinkFuse stops (and goes with the
  adapter); one left behind by a crash is cleared at the next start of whole-system mode. The
  metric goes with the adapter. While the tunnel's mode isn't off and its rules list domains,
  LinkFuse also refuses connections to well-known encrypted DNS services (DNS over HTTPS and
  TLS), over IPv4 and over IPv6 (IPv6 only when `ipv6` is `"block"` or `"route"`: with
  `"pass"` IPv6 doesn't go through LinkFuse), so browsers fall back to the system's DNS.
  Names of the local network (one-label names, `.local`, `.lan`, `.home.arpa`, `.internal`,
  and reverse lookups of private and loopback addresses: 10/8, 127/8, 172.16/12,
  192.168/16, 169.254/16, 100.64/10, and IPv6 ::1, fe80::/10, fc00::/7) are always asked of
  the connection's own DNS server, never through the tunnel, so the server doesn't learn
  them. Encrypted DNS split into IPv6 fragments is refused too.
- **The tunnel** uses Noise IK (X25519, ChaCha20-Poly1305, BLAKE2s, as WireGuard does) from the
  `snow` library, with new keys every 2 minutes and a check against replayed packets. No
  cryptography of our own. Each side keeps only the other's public key; the PC's private key is
  encrypted for your Windows user (see [The key](#the-key)).
- **What someone on the way can see.** Each tunnel packet starts with a small header. It is
  authenticated, so nobody can change it, but not encrypted. It says if a packet is bonded, sent
  twice or goes first. So someone on the way (your ISP, for example) can see that a packet belongs
  to a listed game, as well as its size and time, but not its content or where it goes.
- **What the server can send to this PC.** Only replies on connections that went through the
  tunnel reach Windows, and ICMP errors about them (such as "fragmentation needed"). LinkFuse
  drops everything else that comes out of the tunnel: new connections from outside, IPv6,
  malformed packets, packets with IP options. So even a server in the wrong hands can't reach
  this PC's services, as your home router keeps the internet out.
- **Who decides where the tunnel goes.** The server's address and key are in
  `linkfuse.toml`, which any program running as you can change. So they are also kept in a
  [pairing record](#pairing) that only an administrator can write, and the tunnel doesn't start
  when the two differ. Pairing, and confirming a pairing, need LinkFuse running as
  administrator, so such a program can't move the tunnel to another server without you
  confirming a pairing as administrator. LinkFuse warns when you confirmed a pairing for
  another settings file, and doesn't offer to confirm the one it reads, or fill in its server.
  The install script sets the record key's permissions itself (only SYSTEM and Administrators
  can change it), so they don't depend on those of `HKEY_LOCAL_MACHINE\SOFTWARE`. Such a
  program can still read or replace this PC's key file (DPAPI doesn't stop it, see
  [The key](#the-key)),
  which breaks the tunnel but doesn't move it to another server. Keep programs you don't trust
  off your account.
- **The tunnel is not a privacy guarantee for every address.** One address can serve several
  names, and a listed name wins (see [Which connections use it](#which-connections-use-it)).
  In *All except listed*, a connection to an address that was also looked up as a listed name
  goes direct, with your own IP address. Whoever controls the DNS of a name under a listed
  domain (for example `*.go.id`) can point it at any address and so pull connections to that
  address out of the tunnel.
- **The server's exposure**: one UDP port (443), and nothing else. It stays silent to any packet
  that doesn't carry a valid check made with its public key (`mac1`, as in WireGuard), so a port
  scan sees nothing, and only the one paired PC can finish a handshake. It never forwards to
  local, private or special addresses (such as the cloud's metadata service), and runs as its
  own user with only the right to use that port. Its only traffic of its own is the ping to a
  listed game's server, when the paired PC asks: at most 4 measurements a second, three pings
  each, and never to those addresses. See [docs/server.md](docs/server.md).
- Strict input limits: 16 KiB HTTP headers, at most 100 headers, header names must be valid
  tokens, bare CR/LF is rejected (header injection), conflicting `Content-Length` is rejected
  (request smuggling), SOCKS5 fields are length-checked, and there are handshake, connect,
  overall-dial and idle timeouts plus a connection cap.
- **The window runs as administrator** (for whole-system mode), so it is kept simple: egui draws
  everything itself, with no web engine, scripting or plugins. Its own network use is one
  public-IP lookup per connection in the [first-run setup](#first-run-setup), the same one
  LinkFuse makes for its [shared-line warning](#how-it-works), and one request to github.com
  each time you click *Check for updates*. From GitHub's answer it takes only a version number,
  and only when the answer is exactly the address of a LinkFuse release. It reads and writes only
  `%APPDATA%\LinkFuse\` (settings, usage and its history, the tunnel key, the routes learned for
  games) and `%LOCALAPPDATA%\LinkFuse\` (its log,
  a lock file that keeps it to one window), never a file in the current folder, and writes the
  [pairing record](#pairing) under `HKEY_LOCAL_MACHINE\SOFTWARE\LinkFuse` when you pair. For
  notifications it registers the name "LinkFuse" and its icon under
  `HKCU\Software\Classes\AppUserModelId\LinkFuse.App` (and removes the older
  `LinkFuse.LinkFuse`, which had no icon). The Windows tools it runs (netsh,
  schtasks, whoami, reg, curl) are started by full path, with fixed arguments, from the system folder
  that Windows itself reports. The `SystemRoot` environment variable isn't trusted for that: a
  program running as you can change it for programs you later start as administrator. whoami
  runs on a thread of its own, never the window's, and is stopped if it doesn't answer within
  5 seconds; the answer then counts as unknown (not administrator, no user). curl, which asks
  GitHub for the newest version, gets none of your environment variables and reads no settings
  file, so a program running as you can't give it a proxy or a certificate of its own that way.
- Logs never contain URLs. Only host:port appears, and only at debug level.
- Dependencies are few, come only from crates.io, and are pinned in `Cargo.lock`. Before each
  release, run:

```bash
cargo clippy --all-targets -- -D warnings
cargo test
cargo audit
cargo deny check
cargo deny --manifest-path crates/linkfuse-server/Cargo.toml --target aarch64-unknown-linux-gnu --exclude-dev check
```

  The last one checks the server's own dependencies as built for Linux, which the plain
  `cargo deny check` (Windows only) doesn't see. GitHub Actions runs the first four checks on a
  clean Windows machine for every pull request and every push to `master`
  (`.github/workflows/ci.yml`). A second job does the server's checks on Linux: clippy and the
  tests of the server (its examples too) and the tunnel protocol, clippy for 64-bit ARM, the last
  `cargo deny` line, and checks of the install script and the Docker tests' scripts. It doesn't
  run the Docker tests. The workflow can only read the repository, and each action it uses is
  pinned to an exact commit.

## Roadmap

Done:

1. ✅ Load-balancing proxy (Windows, CLI)
2. ✅ Whole-system mode (Wintun virtual adapter, TCP + UDP)
3. ✅ Desktop window with tray icon and start at login (Windows)
4. ✅ Encrypted tunnel to your own server, with seamless failover between links (0.6)
5. ✅ A faster tunnel and a pairing record only an administrator can change (0.7)
6. ✅ Clean-up: IPv6 sites connect at once, and small fixes from the 0.7 reviews (0.7.1)
7. ✅ Bonding, game routes and traffic priority, through the same server (0.8)
8. ✅ Ready-made downloads for Windows and the server (0.8.1)
9. ✅ A check for updates, only when you click (0.8.2)

Planned:

- A code signature for the Windows programs, and winget
- 0.9: a faster tunnel
- 1.0: polish, optimisation from real use, and a full review and security audit
- Android app (VpnService + Wi-Fi + cellular)

Without a server of your own, use a download manager with multi-part downloads to get the
combined speed for big files.

More detail on what comes next, and the results of the live tests, is in
[docs/roadmap.md](docs/roadmap.md).

## Contributing

Bug reports, ideas and changes are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

LinkFuse is licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion
in LinkFuse by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.

Wintun's `wintun.dll`, which whole-system mode needs, is not part of LinkFuse. It comes under
its own licence (`WINTUN-LICENSE.txt`). The Windows zip holds the unchanged, WireGuard-signed
0.14.1 build from <https://www.wintun.net>; to build from the source, you download it yourself.
`THIRD-PARTY-LICENSES.txt` in each download lists the Rust crates in it and their licences.
