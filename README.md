# LinkFuse

Combine several internet connections on one computer: Wi-Fi + Ethernet, two Wi-Fi adapters,
phone USB tethering, and so on.

**This version: load-balancing mode, Windows, command line.**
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
> lets it bypass LinkFuse instead), and `ping`/`tracert` don't go through it. Apps that insist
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

The binary is `target/release/linkfuse.exe`.

## Install for everyday use (desktop shortcut)

1. Copy `linkfuse.exe`, `wintun.dll` and Wintun's `LICENSE.txt` into
   `C:\Program Files\LinkFuse` (needs administrator).

   Use Program Files on purpose: LinkFuse runs as administrator, so it must live where only
   administrators can change it. In a normal user folder, any program running as you could
   replace it and get admin rights the next time you start LinkFuse.
2. Create a desktop shortcut to `C:\Program Files\LinkFuse\linkfuse.exe` with the arguments
   `--log --pause-on-error run --system`, and under *Advanced* tick **Run as administrator**.

Double-click it and click Yes: the live table opens. **Close the window to stop.** LinkFuse
then saves today's data usage and removes its routes and adapter (Windows allows about 5 s for
this, and it takes well under 1 s).
- `--log` writes logs to `%LOCALAPPDATA%\LinkFuse\linkfuse.log` (replaced on each start).
- `--pause-on-error` keeps the window open if something goes wrong, so you can read the error.

Settings are read from `%APPDATA%\LinkFuse\linkfuse.toml`. Write that file with a normal
editor such as Notepad. Files written by programs started from a *packaged* (Microsoft Store /
MSIX) app may be redirected by Windows into that app's private folder, where LinkFuse won't see
them.

## Usage

```bash
linkfuse list            # usable adapters (add --all to see every adapter and why it's skipped)
linkfuse test            # connect through each link and show its public IP
linkfuse run             # start the proxy with a live per-link table
linkfuse run --no-ui     # same, but print logs instead
```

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
  by speed. The live table marks the game link with `*`. This can't make your best ping lower,
  but it keeps games off a slow or spiky link.
- Press **Ctrl+C** to stop. The routes and the adapter are removed. They are never saved, so they
  are also gone after a crash or a reboot.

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
weight of 3), set a proxy login, and change listen addresses, timeouts and health-check targets.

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
- **Shared-line warning**: LinkFuse asks `api.ipify.org` for each link's public IP (at startup,
  then every 10 minutes). Links with the **same public IP share one internet line**, for example
  Wi-Fi from a router plugged into the same modem as your Ethernet. Combining those can't add
  speed, so `test` and `run` warn about it. Turn the check off with
  `health.public_ip_check = false`.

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
- Once the cap is reached the table shows **CAPPED**, and the link gets no new connections
  unless every other link is down. Connections already running on it finish, so the total can
  go a little over.
- Only traffic LinkFuse carries is counted. Its own health checks add a few MB per day.
- Outside whole-system mode, Windows itself may still send other apps' traffic over the phone,
  because it often prefers it as the default route. LinkFuse can't count or cap that.
- `linkfuse list` shows whether each cap matches an adapter. Windows may rename the phone's
  adapter if you plug it into a different USB port.

## Security

- **Local only by default.** The proxy listens on loopback and rejects non-local clients.
  Exposing it to your LAN needs `allow_non_local = true` **and** a username and password, and
  LinkFuse then shows a warning while it runs.
- **Login.** When a login is set, it is enforced for every client: SOCKS5 username/password
  (RFC 1929) and HTTP `Proxy-Authorization: Basic`. Passwords are compared in constant time,
  failed logins are delayed by 1 s, and the password never appears in debug output or logs.
  (HTTP Basic is not encrypted. On a LAN, use SOCKS5 from trusted devices only.)
- **Destination rules**, checked on every address after DNS:
  - Always blocked: loopback, link-local (including 169.254.169.254), multicast, broadcast and
    reserved ranges, including when disguised as IPv4-mapped or NAT64 IPv6 addresses.
  - Private/LAN ranges are allowed when you type the IP, but blocked when a domain name resolves
    to them (DNS rebinding protection).
- **Plain HTTP forwards exactly one request per connection.** The `Host` header always comes
  from the URL, hop-by-hop headers are removed, and only `Content-Length` bytes of body are sent.
  A pipelined second request can never reach the first site.
- `unsafe` is denied across the workspace, with two small, documented exceptions:
  - the adapter-listing module (`crates/linkfuse-core/src/iface/windows.rs`), which uses
    bounded, unaligned reads;
  - one call to `GetLocalTime` in `crates/linkfuse-core/src/clock.rs`, which takes no pointers.

  Adapter names are stripped of control and bidi characters before they are displayed.
- **IPv6 in whole-system mode** is refused by LinkFuse itself (TCP reset / ICMPv6
  "prohibited", never in reply to multicast, resets or ICMP errors), so no app traffic bypasses
  LinkFuse's balancing, caps and destination rules.
- Strict input limits: 16 KiB HTTP headers, at most 100 headers, header names must be valid
  tokens, bare CR/LF is rejected (header injection), conflicting `Content-Length` is rejected
  (request smuggling), SOCKS5 fields are length-checked, and there are handshake, connect,
  overall-dial and idle timeouts plus a connection cap.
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

1. ✅ Load-balancing proxy (Windows, CLI)
2. ✅ Whole-system mode (Wintun virtual adapter, TCP + UDP)
3. Bonding mode: multipath encrypted tunnel (QUIC/TLS 1.3) to your own server, so even one
   connection gets the combined speed, with seamless failover
4. Android app (VpnService + Wi-Fi + cellular)
5. Desktop GUI
