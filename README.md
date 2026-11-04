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
> Whole-system mode captures IPv4 only (IPv6 keeps its normal route), and `ping`/`tracert` don't
> go through it.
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
- **Health**: every 5 s each link opens a test TCP connection (no data is sent) to 1.1.1.1 /
  8.8.8.8. After 2 failures in a row the link is marked DOWN and skipped. Adapters are rescanned
  every 10 s, so plugging and unplugging is picked up automatically.
- **Scheduling**: weighted least-connections. If a connection fails on one link, it is retried on
  up to two other links.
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
- `unsafe` is denied across the workspace. The only exception is the small, documented adapter
  listing module (`crates/linkfuse-core/src/iface/windows.rs`), which uses bounded, unaligned
  reads. Adapter names are stripped of control and bidi characters before they are displayed.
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
