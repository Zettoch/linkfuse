# LinkFuse 0.6: an encrypted tunnel to your own server

Date: 2026-11-13. Status: draft after the builder check; for the user's review.

## Why

The user wants LinkFuse to become an all-in-one tool: per-connection load balancing (done),
bonding like Speedify (0.7), and game route optimisation like ExitLag (0.8), all on a server
they own (an Oracle Cloud Always Free VM, Singapore), free and private.

All three need the same foundation: **an encrypted tunnel from the PC to the user's server**.
0.6 builds that foundation and delivers its first benefit on its own:

> When the home line drops, **connections that are already running don't break**: downloads,
> calls and games carry on over the phone, because every site sees the server's IP address,
> not the home line's.

0.5 can't do this. Whole-system mode ends each connection inside the PC (`ipstack`) and dials a
new one over a real link, so a running connection is tied to that link's public IP. When the
link dies, the connection dies.

## Goals

1. **Seamless failover**: with the home line unplugged or dead, traffic in the tunnel moves to
   the phone within **2 s**; running TCP connections and UDP flows survive (no reconnect, no
   "connection reset").
2. **Choosable**: a setting **Tunnel: Off / All / Only listed / All except listed** (default
   *All except listed*), switchable at any time from Settings and the tray, like the IPv6 mode.
   One list serves both list modes; it holds **apps** (e.g. `Discord.exe`) **and domains**
   (e.g. `klikbca.com`, `*.go.id`).
3. **Fail-open**: if the server can't be reached, LinkFuse works exactly as 0.5 (direct over
   home, phone as backup). Internet never stops because of the server. Flows that would use the
   tunnel go direct (their public IP changes once).
4. **Only the user's PC can use the server.** Mutual authentication with key pairs.
5. **Proven crypto, own protocol**: our own tunnel protocol, designed for several paths from day
   one (bonding and duplicate game packets later), with **no home-made cryptography**: the
   Noise framework (the same construction WireGuard uses) from a mature Noise library (`snow`)
   on audited primitives (RustCrypto `chacha20poly1305`, `curve25519-dalek` /
   `x25519-dalek`).
6. **Phone stays a backup** (0.5 data saver rules): the tunnel runs over the home line; the phone
   carries it only while the home line is down or unreliable, then the tunnel returns home.
7. **Thoroughly tested** (the user's explicit condition): unit, property and integration tests,
   simulated path failures, a live test on the real server, and a security audit as a gate.

## Non-goals (0.6)

- Bonding (one flow over both links at once): 0.7.
- Game route optimisation / duplicate packets: 0.8.
- Tunnel in **proxy mode** (SOCKS/HTTP). 0.6 is whole-system mode only; proxy mode keeps 0.5
  behaviour.
- IPv6 inside the tunnel. The server has no IPv6; the tunnel carries IPv4. The IPv6 setting
  (Block / Route / Pass) keeps working as in 0.5 for IPv6 traffic.
- More than one server, or more than one client per server.
- Running the server anywhere but Linux.

## Anti-goals (would make 0.6 a failure even if it works)

- The internet stopping because the server or the tunnel has a problem.
- Mobile data spent while the home line works (beyond small keep-alives; see budget below).
- Anyone but the user being able to use the server (open proxy/relay).
- Any traffic leaking a decrypted packet, a key, or the user's real IP in a way the user didn't
  choose.
- Home-made cryptography.

## Approaches considered

| | What | Trade-off |
|---|---|---|
| A | Plain WireGuard (kernel on the server, library on the PC) | Fastest and proven, has roaming, but answers over **one path at a time**: bonding and duplicate game packets impossible, 0.7 would rebuild it |
| **B (chosen)** | **Own tunnel protocol on Noise (a mature Noise library, `snow`, on audited primitives)**, own server program | Most work and the protocol's security is ours (audit mandatory), but multi-path from the start; 0.7 and 0.8 build on it |
| C | QUIC (TLS 1.3, connection migration) | Multipath support in Rust libraries is experimental; stream-oriented and heavier, adds latency for raw IP/game packets |

The user picked **B**: "most work is fine, as long as it is tested and the best".

## Decided by the user

- Tunnel modes Off / All / Only listed / All except listed, switchable; default All except
  listed.
- Lists hold apps and domains.
- Fail-open.
- Approach B.
- **One active tunnel path in 0.6** (answer to the builder check): the tunnel runs over one link
  at a time, chosen by the rules below; per-flow spreading of tunnelled traffic over several
  links is 0.7. Direct (excluded) traffic keeps 0.5's per-connection balancing. Accepted: with
  the tunnel on, tunnelled traffic is no longer balanced per connection until 0.7.
- **Mode and list changes apply live** (answer to the builder check): changing the Tunnel mode or
  editing the app/domain list takes effect for **new** flows at once, without restarting
  LinkFuse; running flows keep their decision. Changing the server address or keys restarts only
  the tunnel (tunnelled flows drop once). Other settings keep today's restart behaviour.
- **Live test on the real server is a release gate** (answer to the builder check): code and
  in-process tests proceed now; merge to master and the v0.6.0 tag wait for the live tests on the
  VM. Tunnel throughput target about 300 Mbit/s (the home line); **below 150 Mbit/s fails** and
  gets fixed before release; between the two is recorded, not blocking.
- Server: Oracle Cloud Always Free, VM.Standard.A1.Flex 1 OCPU / 6 GB, Ubuntu 26.04 (arm64),
  Singapore. (Not created yet: Oracle had no A1 capacity on 2026-11-13; a Resource Manager stack
  `linkfuse-vm` is saved and its network already exists.)

## Design (proposals; marked where the call is mine)

### Parts

1. **`linkfuse-server`** (new crate, Linux only): a small daemon. Listens on one UDP port,
   authenticates the one client, decrypts tunnel packets and writes them to a Linux TUN device;
   the kernel forwards and NATs them (nftables masquerade) to the internet; replies come back
   through the TUN device, get encrypted, and go back to the client. systemd service, config
   file, logs to journald.
2. **`linkfuse-wire`** (new crate, platform-neutral, `#![forbid(unsafe_code)]`): the protocol:
   packet formats, Noise handshake, session keys, rekeying, anti-replay, path IDs, keep-alives.
   Shared by client and server; no I/O, so it can be tested exhaustively.
3. **Client side** (in `linkfuse-tun` / `linkfuse-core`): the per-flow **splitter** after the
   adapter reader (where `classify` sits today), the **tunnel client** (paths over each link,
   health, failover), the **app/domain classifier**, and DNS handling.
4. **Settings, GUI, tray, CLI**: the Tunnel mode, the list, server address and key pairing, and
   status (which path, server reachable, bytes).

### Packet flow

- **Tunnel**: app → Wintun → splitter decides *tunnel* for this flow → the raw IPv4 packet is
  encrypted and sent in one UDP datagram from a socket pinned to the chosen link (as `dial` pins
  today) → server decrypts → TUN → NAT → internet. Replies take the reverse path to the adapter.
  The connection is end-to-end between the app and the site; LinkFuse never terminates it, so
  changing the link underneath changes nothing for the app.
- **Direct**: as 0.5: `ipstack` + per-flow dialing over home/phone with all 0.5 rules.

The splitter decides **once per flow** (5-tuple, at its first packet) and the decision sticks for
the flow's life, so a flow never moves between tunnel and direct mid-way (that would break it).
Exceptions: if the tunnel becomes unreachable (fail-open), new flows go direct; flows already in
the tunnel stay there until the server is back or they time out (they have no direct
equivalent).

The client's inner address is the adapter's own address (198.18.0.1); the server routes it back
into its TUN device and masquerades it. Traffic to the server itself always goes direct (pinned
sockets), never into the tunnel (no loops).

### Choosing the flows: apps and domains

- **Apps**: on a flow's first packet, find the owning process from the local port
  (`GetExtendedTcpTable` / `GetExtendedUdpTable`) and its executable name. Matching by file name,
  case-insensitive (`discord.exe`). This needs Windows API calls with `unsafe`: a **new unsafe
  spot**, documented like the existing four (README Security section + root `Cargo.toml`).
- **Domains**: LinkFuse becomes the system's DNS resolver while the tunnel is on, and keeps a
  short-lived table *IP → domain* from the answers, so a flow to an IP is matched to the domain
  the app looked up. Patterns: exact (`klikbca.com`) and wildcard (`*.go.id`).
  - **How DNS reaches LinkFuse** (my call, from the builder check): Windows normally sends DNS to
    the home router, which is on the LAN and never reaches the adapter. So while the tunnel is
    on, LinkFuse gives its adapter a DNS server address inside its own /30 (e.g. 198.18.0.2,
    answered by LinkFuse itself) and makes Windows prefer the adapter for DNS (adapter metric /
    netsh, run like the existing route commands: full path from `hardening::system_dir()`,
    `CREATE_NO_WINDOW`, fixed arguments). The adapter is removed when LinkFuse stops, which
    removes the setting with it; a start after a crash removes any leftover adapter first (as
    today). This is a system network change: README and Security section say so.
  - **Upstream resolvers** (my call): names resolved **through the tunnel** go to public resolvers
    (Cloudflare 1.1.1.1, then Google 8.8.8.8) reached via the tunnel, so answers fit the
    server's location; no resolver is installed on the server. Names that go **direct** (listed
    as direct, or tunnel off/unavailable) use the **DNS servers of the link that carries the
    query** (the router/ISP, as Windows would), so Indonesian CDNs answer, even if the ISP
    intercepts port 53. Answers are cached for their TTL (capped, bounded size).
  - DNS for **listed-as-direct** domains is resolved **directly** (so CDNs give Indonesian
    servers); DNS for the rest goes **through the tunnel** in All / All except listed.
  - Known limitation: apps that use **encrypted DNS** (browsers' "Secure DNS"/DoH) bypass this.
    My call: while the list contains domains, LinkFuse refuses connections to the well-known
    public DoH endpoints so browsers fall back to system DNS (Chrome and Edge do this
    automatically); documented in README. App rules remain the reliable way for a whole app.
- **Built-in direct list** (my call): private/LAN ranges, link-local, the server's own address,
  and LinkFuse's own sockets always go direct, whatever the mode.
- **Suggested defaults** for *All except listed* (my call, editable): major Indonesian banks
  (`klikbca.com`, `bca.co.id`, `bri.co.id`, `bankmandiri.co.id`, `bni.co.id`, each also as
  `*.name` so their subdomains match), `*.go.id`. The
  user can clear them.

### The protocol (`linkfuse-wire`)

- **Handshake**: Noise **IK** (client knows the server's static key; server knows exactly one
  client static key), X25519, ChaCha20-Poly1305, BLAKE2s: WireGuard's suite. Implemented with a
  mature Noise library, `snow` (the user's decision, 2026-11-13: snow has no formal audit of
  its own; its primitives, RustCrypto `chacha20poly1305` and `curve25519-dalek` /
  `x25519-dalek`, have been audited). Compensating checks: tests against the official Noise test vectors (cacophony) and a
  cross-check with a second Noise implementation, plus the security audit of how we use it. A
  pre-shared key layer is optional (builder's call).
  Accepted residual: snow does not wipe its handshake state. Its chaining key, handshake hash,
  HKDF output and the temporary key copies inside `dangerously_get_raw_split` stay in freed
  memory after the handshake. Our own DH private keys, cipher keys and the split's output are
  wiped (see the doc on `builder()` in `linkfuse-wire`'s `session.rs`).
- **Sessions**: rekey every 2 minutes or 2^60 messages, whichever first (WireGuard's timers);
  keys zeroised on drop; a 64-bit counter nonce per direction; a sliding **anti-replay window**
  (at least 2,048 packets, so reordering across two paths is tolerated).
- **Paths**: each datagram carries a session index and a **path id**. The client opens one UDP
  socket per usable link (home, phone, …). Any path may carry any packet; the server answers on
  the path the client marks active (control message), falling back to the last path a valid
  packet came from. 0.7 adds scheduling over several active paths on the same format.
- **Keep-alives and health**: encrypted keep-alive/echo messages per path. Active path: every
  **250 ms** while idle (home line is uncapped). Standby path with a cap (the phone): every **5 s**
  (keeps the carrier's NAT mapping open; budget about **3 MB/day** both directions; to confirm in
  the live test). A path is dead after **1 s** without any valid packet while traffic or
  keep-alives were sent; the tunnel then switches active path at once and tells the server.
  Together with 0.5's adapter rescan (1 s) and degraded detection, switching stays under 2 s.
- **Which path is active** (one at a time in 0.6): the best **healthy link without a cap**,
  preferring the one with the highest weight and lowest latency (with Ethernet and Wi-Fi both
  uncapped, the better one; it changes only when the active one becomes unhealthy, never to chase
  small differences). A link with a cap (the phone) becomes active only when no uncapped link is
  healthy, **in every Mobile data mode** (When full and Always can't share a single path; the
  0.5 rules for those modes keep applying to direct traffic). Back to the uncapped link once it's
  healthy again (0.5's degraded/clean rules decide). Backup episodes (banner, toasts) work as in
  0.5, now also for the tunnel.
- **MTU**: tunnel overhead is subtracted from the adapter MTU (proposal: adapter MTU **1420** when
  the tunnel is on, like WireGuard), so tunnelled packets never fragment. The server clamps TCP
  MSS as a second safety net.
- **Denial of service**: the server answers nothing to packets that don't authenticate (no
  reflection, no amplification); handshakes are rate-limited; the port is otherwise silent.
- **Versioning**: a protocol version byte; client and server refuse mismatches with a clear
  message (old server ↔ new client).
- **Port**: UDP, configurable. Proposal: **443/udp** by default (mobile carriers sometimes
  throttle unusual UDP ports; 443/udp looks like QUIC). Builder may pick otherwise with a reason.

### Fail-open

- Server unreachable (handshake fails, or no valid packet for 5 s on every path): new flows go
  direct; the Overview says "Tunnel unavailable: using your connections directly"; a toast if
  notifications are on. LinkFuse keeps trying in the background (backoff up to 30 s) and moves
  new flows back to the tunnel once it answers.
- A dead tunnel never blocks DNS: DNS falls back to direct as well.

### Keys and pairing

- The PC creates its key pair; the server creates its key pair. Each side stores **only the
  other's public key**. Private keys never leave their machine.
- PC private key storage (my call): encrypted with Windows **DPAPI** for the current user, never in
  `linkfuse.toml`; written with `safe_write`. (DPAPI is another Windows call with `unsafe`;
  same documentation rule.)
- Pairing flow (my call): `linkfuse server pair` prints the PC's public key and asks for the
  server's; the server's install script prints its public key and asks for the PC's. Copy-paste
  both ways. A smoother "pair over SSH" can come later.

### Server install and operation

- `scripts/server-install.sh` (run over SSH on the VM): installs the daemon as a systemd
  service, creates its key pair and config, enables IP forwarding and the nftables NAT + MSS
  clamp rules, opens the UDP port in the VM's **iptables** (Oracle's Ubuntu images block
  everything but SSH), and prints the public key. The Oracle **Security List** also needs the
  UDP port open (console or documented steps).
- Building for arm64 (builder's call): on the VM itself (`cargo build --release`; 6 GB RAM is
  enough) or cross-compiled on the PC. Updates: re-run the script.
- The daemon runs as an unprivileged user with only the capabilities it needs (`CAP_NET_ADMIN`
  for the TUN device), hardened systemd unit.

### Settings, UI, CLI

- `[tunnel]` in `linkfuse.toml`: `mode = "off" | "all" | "only_listed" | "all_except"`,
  `server = "ip:port"`, `server_key = "<base64 public key>"`, `apps = [...]`, `domains = [...]`.
  Default `mode = "off"` until a server is paired, then `"all_except"` (the user's default).
- The engine keeps the tunnel client and the splitter's rules outside the restart cycle so mode
  and list edits apply live (see "Decided by the user"); the builder decides how (e.g. a shared,
  swappable rule set read per new flow).
- Settings page: a **Tunnel** card (mode as a segmented control, server, pairing, the list
  editor with apps and domains). Tray: *Settings ▸ Tunnel* with the modes.
- Overview: tunnel state (connected via Ethernet 2 / via phone / unavailable), server ping,
  bytes through the tunnel.
- CLI: `linkfuse server pair`, `linkfuse tunnel status`.

### Data use and caps

Tunnelled bytes count toward the link that carried them (the phone's daily cap includes tunnel
traffic, keep-alives included). The server's own outbound traffic counts toward Oracle's
10 TB/month; LinkFuse shows the month's tunnel total so the user can see it's far below.

## Testing (the user's condition: "really tested")

- `linkfuse-wire`: unit tests for every message type; property tests (random packets, random
  reordering/duplication/loss across paths) for the anti-replay window and session state;
  malformed-input tests for every parser (no panics, bounded work); handshake tests against the
  library's own vectors; rekey and key-zeroising tests.
- Integration (in-process, no admin, no real network): client and server over loopback UDP with
  fake TUN devices; scripted path death, recovery and switching; fail-open; version mismatch;
  an unauthorised client gets no answer.
- Splitter: per-mode decisions, app and domain matching, DNS answer parsing, DoH refusal,
  stickiness per flow.
- Live (real VM): the 0.5 unplug test with a running download and a call/game-like UDP flow:
  must survive with < 2 s gap; idle phone keep-alive budget over 1 hour; throughput at least the
  home line's (about 300 Mbit/s) through the tunnel; server ping vs direct (the pending ping
  test); fail-open by stopping the server.
- Security: the `security-auditor` agent as the final gate (protocol, key handling, server
  hardening, new unsafe spots), as in 0.4. Findings fixed before release.

## Risks and open points

- **Oracle reclaims idle Always Free VMs** (7 days with CPU p95, network and memory all under
  20%). A personal tunnel may well look idle. Mitigation to decide with the user later
  (e.g. accept the risk and recreate from the saved stack; or upgrade to Pay As You Go, which
  isn't reclaimed). Not a code item.
- **VM not created yet** (A1 capacity). Code and in-process tests don't need it; live tests do.
- Domain rules depend on seeing DNS; encrypted DNS limits them (see above).
- Sites see a Singapore IP for tunnelled traffic (by design; exceptions list exists for this).

## Left to the builder

Crate choices besides the Noise library (TUN on Linux, nftables vs iptables-nft), exact wire
layout, internal task structure, the exact DoH endpoint list, arm64 build method, and how to
split 0.6 into reviewable steps, all within the decisions and limits above.
