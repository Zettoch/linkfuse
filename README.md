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

> **Known limits:** in proxy mode UDP is not proxied (use whole-system mode for games, calls and
> QUIC), and chunked request uploads over plain `http://` are refused (501). HTTPS is unaffected.
> In whole-system mode, IPv6 is refused by default so apps use IPv4 (`[system] ipv6 = "pass"`
> lets it bypass LinkFuse instead, and `ipv6 = "route"` carries it through LinkFuse over the
> links that have IPv6), and `ping`/`tracert` don't go through it. Apps that insist
> on trying IPv6 first (curl, for example) take about 200 ms longer to connect to dual-stack
> sites, because Windows retries a refused IPv6 attempt before they give up on it. Apps using
> Windows' normal resolver weren't offered IPv6 for these sites in testing, so they connect as
> fast as without LinkFuse.
>
> A *single* connection (one plain download, one video stream, a speed test that
> uses one stream) still runs at one link's speed. Merging a single connection needs a bonding
> server, which comes in a later phase.

## Requirements

- Windows 10/11
- Rust (stable, MSVC) installed with `rustup` and the Visual Studio C++ Build Tools
- Two or more network connections, each with its own internet gateway

## Build

```bash
cargo build --release
```

This builds two programs in `target/release/`:
- `linkfuse-gui.exe`: the LinkFuse window (for everyday use);
- `linkfuse.exe`: the command-line app (scripts, `list`, `test`, troubleshooting).

## Install for everyday use (desktop shortcut)

1. Copy `linkfuse-gui.exe`, `linkfuse.exe`, `wintun.dll` and Wintun's `LICENSE.txt` into
   `C:\Program Files\LinkFuse` (needs administrator), and `assets\icons\linkfuse-256.png` as
   `linkfuse.png` (optional: the icon Windows shows on LinkFuse's notifications).

   Use Program Files on purpose: LinkFuse runs as administrator, so it must live where only
   administrators can change it. In a normal user folder, any program running as you could
   replace it and get admin rights the next time you start LinkFuse.
2. Create a desktop shortcut to `C:\Program Files\LinkFuse\linkfuse-gui.exe`, and under
   *Advanced* tick **Run as administrator**.

Double-click it and click Yes: the LinkFuse window opens and starts whole-system mode. The
window uses LinkFuse's own dark look (the colours of its icon), with short animations.
- **Overview**: the power button (start or stop LinkFuse) with the mode (*Whole system* or
  *Proxy only*, changeable while LinkFuse is off), the combined download and upload, and a
  2-minute graph where each connection's download is stacked in its own colour, so you can see
  them add up. Below it, a card per connection: its state, speed with a small graph, latency,
  weight, public IP and today's data use (against its cap, if it has one); *Game* marks the
  connection used for game traffic.
- **Settings**: which connections LinkFuse may use (switch one off, for example Wi-Fi that
  shares a line with your Ethernet), IPv6 (Block / Route / Pass), game mode, automatic weights,
  daily data caps, notifications and start when I log in. Changes collect in a bar at the
  bottom: *Save* writes only those settings to `%APPDATA%\LinkFuse\linkfuse.toml`, keeping
  your comments and every other setting, after checking the result is valid (the previous file
  is kept as `linkfuse.toml.bak`); *Save and restart* applies them at once; *Discard* undoes
  them.
- **Log**: the latest log lines in your local time, coloured by level, with a *Copy* button
  (full log: `%LOCALAPPDATA%\LinkFuse\linkfuse-gui.log`, replaced on each start and kept under
  5 MiB).

**Notifications:** Windows tells you when a connection stops working (for 3 seconds or more),
comes back, or reaches its daily data cap. Short blips and the checks at start-up are not
reported. Turn them off under *Settings → App* or in the tray menu (at once, no
restart); switching them back on shows one notification to confirm. With `linkfuse.png`
installed, they carry the LinkFuse icon.

**LinkFuse lives next to the clock.** Closing the window (X) only hides it; LinkFuse keeps
running. The tray icon is the LinkFuse mark: green while LinkFuse runs, amber while it starts or
stops, and white (dark taskbar) or grey (light taskbar) when it's stopped; it follows the
taskbar's theme and display scale by itself. Hover it for the status; click it to bring the
window back. Right-click it for the menu:
- **Start** and **Stop**, and **Whole-system mode** (changeable while stopped). Untick it, or
  start with `linkfuse-gui.exe --proxy`, to use proxy mode only, which needs no administrator
  rights.
- **Settings**: notifications, start when I log in, game mode, automatic weights, IPv6 (Block /
  Route / Pass) and which connections to use, one click each. They are saved like the Settings
  screen saves them. While LinkFuse runs, changing game mode, weights, IPv6 or the connections
  restarts it (a second or two; open connections reconnect), and the menu says so.
  *All settings…* opens the Settings screen.
- **Quit LinkFuse**: stops LinkFuse, saving today's data usage and removing its routes and
  adapter (well under 1 s).

The menu always shows the current state, including changes made in the window or in the
settings file. Only one LinkFuse window runs at a time: opening it again (for example from the
desktop shortcut while it sits in the tray) brings the running one to the front.

**Start when you log in:** switch it on under *Settings → App* (or in the tray menu). LinkFuse then starts in the
tray (no window) in whole-system mode after you log in, without a UAC prompt; if the network
isn't ready yet it keeps trying for 3 minutes. This creates a Windows scheduled task named
`LinkFuse` that runs `linkfuse-gui.exe --tray` with the highest privileges, for your account
only. Because that task runs LinkFuse as administrator, the option is offered only for a copy
in Program Files (admin-only); for a copy anywhere else, a program running as you could replace
it and gain administrator rights at your next login. Switch it off to remove the task.

Settings are read from `%APPDATA%\LinkFuse\linkfuse.toml`. Use the Settings screen, or a normal
editor such as Notepad for the rest. Files written by programs started from a *packaged*
(Microsoft Store / MSIX) app may be redirected by Windows into that app's private folder, where
LinkFuse won't see them.

**The icon:** two strands, two internet links, come together into one band twice as thick,
the combined connection. It is drawn in code (`crates/linkfuse-icon`), and the files in
`assets/icons` (SVG, PNG from 16 to 512 px, the ICO built into both .exe files, and the tray
variants) are generated from it; see `assets/icons/README.md` for the colours.

## Usage (console app)

The window is the everyday way to use LinkFuse. The console app is for checks and
troubleshooting:

```bash
linkfuse list            # usable adapters (add --all to see every adapter and why it's skipped)
linkfuse test            # connect through each link and show its public IP
linkfuse run             # start LinkFuse in the console (logs only; the window shows live speeds)
```

`run` also takes `--system` (whole-system mode, as administrator), `--socks` / `--http` (other
proxy addresses on this computer), `--log` (write logs to `%LOCALAPPDATA%\LinkFuse\linkfuse.log`,
kept under 5 MiB) and `--pause-on-error` (keep the console open if LinkFuse can't start).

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
- **Game mode** (on by default): game UDP traffic goes to the link with the lowest and most
  stable latency (`srtt + 2 × jitter` from the health probes), not the fastest one. A game keeps
  its link for the whole session. It moves only if that link goes down, because changing links
  mid-match changes your IP and could disconnect you. Bulk UDP (QUIC on port 443) is still spread
  by speed. The window marks the game link with `GAME`. This can't make your best ping lower,
  but it keeps games off a slow or spiky link.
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
  - Adapters are rescanned every 2 s, and immediately when a socket reports that its address is
    gone, so an unplugged phone is noticed in about 0–2 s.
  - New and reconnected links get traffic only after their first check passes.
- **Scheduling**: weighted least-connections. TCP connections and UDP flows are balanced
  separately. A new connection starts on the best link. If it hasn't connected within 1.5 s,
  the next link is tried in parallel and the first to connect wins. A failed attempt moves to
  the next link at once.
- **Failover**: UDP flows (games, calls, DNS) move to another link as soon as theirs goes down
  or their socket breaks. TCP connections already open on a dead link can't move (that needs a
  bonding server); apps reconnect, and the new connection uses a working link.
- **Automatic weights**: every second LinkFuse measures how much each link actually delivers
  and keeps a slowly fading peak (half-life 5 minutes). The fastest link gets weight 10, slower
  links proportionally less (minimum 1). There are no speed tests and no extra data use, so it
  learns while you use it. A link that hasn't carried real traffic yet (at least 4 MB) counts as
  untried, not slow, and gets a full share until it has shown its speed. Fixed weights in the
  config override this per link.
- **Shared-line warning**: LinkFuse asks `api.ipify.org` for each link's public IP as soon as
  the link is up (within about a second of starting, and again when its network changes), then
  every 10 minutes. Links with the **same public IP share one internet line**, for example
  Wi-Fi from a router plugged into the same modem as your Ethernet. Combining those can't add
  speed, so the window, `test` and `run` warn about it. Turn the check off with
  `health.public_ip_check = false`.
- **IPv6 addresses**: when an adapter has several, LinkFuse uses the stable one rather than a
  temporary privacy address, which Windows replaces about daily. A link whose IPv6 address
  changes is re-checked but keeps what it has learned; a new IPv4 address means it may be a
  different network, so its speed and latency are learned again.

### Will combining help me?

Only if the links are **different internet connections**: a different ISP, a second
subscription, or mobile data via phone tethering. Run `linkfuse test`: if the links show
different public IPs, combining adds speed. If they show the same IP, they share one line, and
the total can't go above that line's speed.

### Mobile data: daily caps

A phone on mobile data is often the *faster* link, so automatic weights will send a lot of
traffic to it. Set a daily cap in `%APPDATA%\LinkFuse\linkfuse.toml`:

```toml
[links.data_caps]
"Ethernet 3" = 1024   # MiB per day; the name comes from `linkfuse list`
```

- Upload and download both count, per local calendar day. The count is kept across restarts in
  `%APPDATA%\LinkFuse\usage.toml`.
- Once the cap is reached the window shows **CAPPED**, and the link gets no new connections
  unless every other link is down. Connections already running on it finish, so the total can
  go a little over.
- Only traffic LinkFuse carries is counted. Its own health checks add a few MB per day.
- Outside whole-system mode, Windows itself may still send other apps' traffic over the phone,
  because it often prefers it as the default route. LinkFuse can't count or cap that.
- `linkfuse list` shows whether each cap matches an adapter. Windows may rename the phone's
  adapter if you plug it into a different USB port.

## Security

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
- `unsafe` is denied across the workspace, with three small, documented exceptions:
  - the adapter-listing module (`crates/linkfuse-core/src/iface/windows.rs`), which uses
    bounded, unaligned reads;
  - one call to `GetLocalTime` in `crates/linkfuse-core/src/clock.rs`, which takes no pointers;
  - one read-only registry call in `crates/linkfuse-core/src/desktop.rs` (whether the taskbar
    is light or dark, for the tray icon's colour), into a 4-byte value of fixed size.

  Adapter names are stripped of control and bidi characters before they are displayed.
- **IPv6 in whole-system mode** (`[system] ipv6`):
  - `"block"` (default): refused by LinkFuse itself (TCP reset / ICMPv6 "prohibited", never in
    reply to multicast, resets or ICMP errors), so apps use IPv4 and no app traffic bypasses
    LinkFuse's balancing, caps and destination rules.
  - `"route"`: IPv6 goes through LinkFuse too, but only over links that have an IPv6 address
    (for example a phone on mobile data), and it counts toward their daily data caps. While no
    such link is up and under its cap, new IPv6 TCP connections get a reset and new IPv6 UDP
    flows are dropped, so apps fall back to IPv4; connections already open are never cut.
  - `"pass"`: IPv6 keeps Windows' normal route and bypasses LinkFuse (no balancing, caps or
    destination rules for it).
- Strict input limits: 16 KiB HTTP headers, at most 100 headers, header names must be valid
  tokens, bare CR/LF is rejected (header injection), conflicting `Content-Length` is rejected
  (request smuggling), SOCKS5 fields are length-checked, and there are handshake, connect,
  overall-dial and idle timeouts plus a connection cap.
- **The window runs as administrator** (for whole-system mode), so it is kept simple: egui draws
  everything itself, with no web engine, scripting, plugins or network access of its own. It
  reads and writes only `%APPDATA%\LinkFuse\` (settings, usage) and `%LOCALAPPDATA%\LinkFuse\`
  (its log, a lock file that keeps it to one window), never a file in the current folder. For
  notifications it registers the name "LinkFuse" and its icon under
  `HKCU\Software\Classes\AppUserModelId\LinkFuse.App` (and removes the older
  `LinkFuse.LinkFuse`, which had no icon). The Windows tools it runs (netsh,
  schtasks, whoami, reg) are started by full path from System32 with fixed arguments.
- Logs never contain URLs. Only host:port appears, and only at debug level.
- Dependencies are few, come only from crates.io, and are pinned in `Cargo.lock`. Before each
  release, run:

```bash
cargo clippy --all-targets -- -D warnings
cargo test
cargo audit
cargo deny check
```

## Roadmap

Done:

1. ✅ Load-balancing proxy (Windows, CLI)
2. ✅ Whole-system mode (Wintun virtual adapter, TCP + UDP)
3. ✅ Desktop window with tray icon and start at login (Windows)

Planned:

- **Bonding mode (coming in a future version):** a multipath encrypted tunnel (QUIC/TLS 1.3)
  to your own server, so even a single download or video stream gets the combined speed, with
  seamless failover. It needs a small always-on server outside your home: a VPS, or a free
  cloud tier such as Oracle Cloud Always Free (sign-up needs a credit card or a debit card that
  works like one). Until then, use a download manager with multi-part downloads to get the
  combined speed for big files.
- Android app (VpnService + Wi-Fi + cellular)
