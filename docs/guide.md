# LinkFuse guide

How to use LinkFuse, and what it does on your PC. For a first look, see the
[README](../README.md). For the tunnel server, see [server.md](server.md).

- [Check a download](#check-a-download)
- [Install, update, uninstall](#install-update-uninstall)
- [The window](#the-window)
- [How connections are shared](#how-connections-are-shared)
- [Mobile data](#mobile-data)
- [The tunnel](#the-tunnel): [pairing](#pairing), [what goes through it](#what-goes-through-it), [bonding](#bonding), [games](#games), [traffic priority](#traffic-priority)
- [Proxy mode](#proxy-mode)
- [The command line](#the-command-line)
- [Settings file and other files](#settings-file-and-other-files)
- [When something goes wrong](#when-something-goes-wrong)
- [Security](#security)

## Check a download

In PowerShell, in the folder with the download:

```powershell
Get-FileHash linkfuse-0.9.2-windows-x64.zip
```

The hash must be the one for that file in `SHA256SUMS` on the release page (upper or lower case
doesn't matter). With the [GitHub CLI](https://cli.github.com), signed in to any GitHub account,
you can also check that GitHub built the file from this repository:

```powershell
gh attestation verify linkfuse-0.9.2-windows-x64.zip --repo Zettoch/linkfuse
```

**What Windows may say.** LinkFuse has no code signature yet. SmartScreen may say *Windows
protected your PC*, because few people have downloaded it: check the file, then *More info* and
*Run anyway* go on. Smart App Control (Windows 11), when it is on, blocks unsigned programs it
doesn't know. It can't make an exception for one program, so LinkFuse can't be used on that PC
for now.

## Install, update, uninstall

**Install:** extract the whole zip, double-click `install.cmd` and click *Yes*. It checks
`wintun.dll`, copies LinkFuse to `C:\Program Files\LinkFuse`, and makes shortcuts that start it
as administrator. Program Files on purpose: only administrators can change files there, so no
other program can replace LinkFuse and get its rights.
The shortcuts are for all Windows users of the PC. The install removes the old one on your own
desktop (another Windows user deletes theirs by hand), and its first window stays open until the
install is done. Started with *Run as administrator*, it only names the old one: delete it by hand.

**Update:** quit LinkFuse (right-click its icon next to the clock, *Quit LinkFuse*) and run
`install.cmd` of the new version. Your settings and pairing stay.

**Uninstall:** quit LinkFuse and double-click `uninstall.cmd` (in the source, it is in
`scripts`). Use the one of the installed version or a newer one.
It asks before it deletes your settings, data use, tunnel key and logs. The pairing
records go for every Windows user of the PC. Windows keeps the Wintun driver, because other VPN
apps may use it. If none does, an administrator can remove it: `pnputil /enum-drivers` lists it
with *Original Name* `wintun.inf`, and `pnputil /delete-driver oemNN.inf` (its *Published Name*)
removes it.

## The window

The first time, three short steps ask which connections to use, whether one needs a daily cap,
and whether to start when you log in. LinkFuse starts when you press *Finish*.

- **Overview**: the power button, the mode (*Whole system* or *Proxy only*), the speeds added
  up, and a card for each connection.
- **History**: data use per connection, for the last 30 days and per month.
- **Settings**: everything below. *Save* keeps your changes. The bar says when a restart is needed.
- **Log**: the latest log lines. Before you share them, replace your public IP addresses.

Closing the window only hides it. LinkFuse keeps running next to the clock: green means running,
amber starting or stopping, white or grey stopped. Right-click the icon for the most used
settings and *Quit LinkFuse*.

**Start when I log in** makes a Windows task that starts LinkFuse in the tray, without a prompt.
It is offered only for the copy in Program Files.

**Check for updates** asks GitHub for the newest version, only when you click. It downloads and
installs nothing.

## How connections are shared

- **A new connection** goes to the link with the most room, by its measured speed. If it hasn't
  connected within 1.5 s, the next link is tried too, and the first one wins. LinkFuse learns the
  speeds while you use it. There are no speed tests.
- **One direct connection never uses two links.** A single download runs at one link's speed,
  unless you use [bonding](#bonding).
- **A dead link** is usually noticed within seconds. Calls and games (UDP) move to another link.
  Other direct connections on the dead link end, and apps reconnect.
- **Game mode** (on by default) sends game traffic over the link with the lowest and steadiest
  latency. A game keeps its link until that link goes down. It can't make your best ping lower.
- **Idle connections don't count.** Many programs keep connections open that do nothing. Only
  those that moved data in the last 2 seconds make a link busier.
- **Quiet connections stay open**, up to 2 hours 4 minutes without data. LinkFuse checks them with
  tiny packets, so routers don't drop them. `idle_timeout_secs` in the settings file changes the
  limit. A connection with one side already closed ends after 5 quiet minutes. When more
  than three quarters of the connection slots are taken, so does every quiet connection.
- **A full link isn't a dead one.** While a link receives data, a few failed checks in a row are
  ignored. A link that only sends, such as during a large upload, can still be marked down.
- **One line, two links.** Links with the same public IP share one internet line, for example
  Wi-Fi and Ethernet from the same router. They add no speed, and the window says so.

In whole-system mode, LinkFuse makes a virtual network adapter and two temporary routes. Your
local network (router, printers) isn't affected. When LinkFuse stops, both are removed. `ping` and
`tracert` don't go through LinkFuse.

**Mobile Hotspot and internet sharing don't work while whole-system mode runs.** Windows turns on
*forwarding* to share an adapter's internet. Connections then leave over the wrong adapter, and
the setting *weak host send* does the same. LinkFuse turns both off on the adapters it uses and
says so on the Overview. When it stops, it puts the old settings back, but forwarding only if
Windows still shares the internet through another adapter. After a crash, the next start of
whole-system mode or a restart of Windows does. If the hotspot doesn't work afterwards, turn it
off and on again. Proxy mode changes nothing. It only warns you.

**IPv6** (*Settings → Traffic*):

| Choice | What happens |
|---|---|
| **Block** (default) | LinkFuse refuses IPv6, so apps use IPv4. On a PC with IPv6, some apps then need about 200 ms longer to connect. |
| **Route** | IPv6 goes through LinkFuse, over the links that have it. |
| **Pass** | IPv6 bypasses LinkFuse: no sharing and no caps for it. |

### Apps that go around LinkFuse

An app can choose a connection by itself, and its data would then leave without passing LinkFuse.
Browsers do that in video calls. Your daily cap, *Backup only*, *Block* for IPv6, the tunnel and the
usage count would not hold for it. So in whole-system mode, Windows refuses such connections, and the
app goes through LinkFuse instead. When LinkFuse stops, or even crashes, this ends at once.

These still go out directly:

- your local network, such as the router, printers and other PCs;
- the programs you list yourself;
- some name lookups: Windows itself asks each connection's DNS servers;
- `ping`, and with *Pass*, all IPv6;
- connections that others open to your PC, such as to a game server or a torrent program;
- traffic that Windows forwards for others, such as virtual machines and WSL;
- anything over a connection that you switched off in LinkFuse.

A connection that an app opened directly before LinkFuse started is cut once, and the app connects
again.

**Another VPN, or a program that must use one connection itself**, may stop working with this. Add
its full path under *Settings → Traffic → Programs that may go around it*, for example
`C:\Program Files\WireGuard\wireguard.exe`. List the program that makes the
connection, which is often a service: `openvpn.exe`, not `openvpn-gui.exe`. It must be on a drive of
this PC. What it sends that way isn't shared, counted or capped. For the VPN built into Windows, turn
off *Keep every app on LinkFuse* instead. Both apply at once. Proxy mode can't do any of this.

The same helps when a company or provider network has its own route to public addresses, which only
work over that connection: Windows sends those past LinkFuse, so they are refused.

## Mobile data

Give the phone a daily cap under *Settings → Daily data caps*. LinkFuse points out connections
that Windows marks as metered and phones on USB, but never sets a cap by itself. *Mobile data*
then decides when connections with a cap are used:

| Choice | Connections with a cap are used |
|---|---|
| **Backup only** (default) | only while the others are down or unreliable |
| **When full** | also while the others are busy |
| **Always** | like any other, until the cap is reached |

- Upload and download both count, per calendar day. At the cap, a link gets no new connections
  unless every other link is down. Open connections finish, so the total can go a little over.
- Only traffic that LinkFuse carries is counted. Its own checks add a few MB a day. In whole-system
  mode, [almost everything](#apps-that-go-around-linkfuse) passes LinkFuse.
- When Windows gives the phone a new name on another USB port, the cap and the history move with
  it, if it is clear which phone it is.
- In proxy mode, Windows itself may still send other apps over the phone. LinkFuse can't count
  or cap that.

## The tunnel

In whole-system mode, LinkFuse can send connections through an encrypted tunnel to a Linux server
of your own. Sites then see the server's address, so a connection survives when a line drops: the
tunnel moves to another link within about 2 seconds. To set up the server, see
[server.md](server.md).

The tunnel carries IPv4 only. It can be slower than a fast home line: with a free Oracle Cloud A1
server, we measured about 290 to 300 Mbit/s down and 100 Mbit/s up. Let large downloads go direct
by listing their apps or sites.

### Pairing

1. Install the server. It prints its public key.
2. Open *Settings → Tunnel → Pair with a server…* and copy this PC's public key.
3. On the server: `sudo linkfuse-server set-client <key>`, then
   `sudo systemctl restart linkfuse-server`.
4. In LinkFuse, enter the server's address (`ip` or `ip:port`) and its public key, and press *Pair*.

LinkFuse also keeps the pairing in a part of the registry that only administrators can change. If
the settings file names another server than that record, the tunnel stays off until you confirm or
pair again. So a program running as you can't move the tunnel to another server. Confirm only a
server and a settings file that you know.

### What goes through it

| Mode | New connections through the tunnel |
|---|---|
| **Off** | none |
| **All** | all of them |
| **Only listed** | those of the listed apps, or to the listed sites |
| **All except listed** (after pairing) | all but those |

- Apps are file names such as `discord.exe`. Sites are names: `example.com` is that name only,
  and `*.example.com` is every name below it. List both to cover a site.
- After pairing, some banks and government sites are listed, so they go direct. Add other
  sites that block the addresses of cloud servers.
- One address can serve several sites. If any of them is listed, the listed name wins.
- When you list an app, list its sites too: Windows looks up names for it, and LinkFuse can't tell
  which app asked.
- Your local network never goes through the tunnel. What belongs to it, the network itself says, so
  on a strange Wi-Fi don't rely on the tunnel for every address.
- While sites are listed, LinkFuse refuses well-known encrypted DNS services, so that browsers use
  Windows' DNS and the list works.

**When the server can't be reached**, new connections go direct, and the window says so.
Connections in the tunnel wait up to 30 seconds for it.

### Bonding

Bonding sends one connection over several links at once, so a single download can be faster than
any one link. It is off by default: *Settings → Tunnel → Bonding*. It needs a server of 0.8 or newer
and at least two different internet lines. LinkFuse 0.8 and 0.9 work together, but most of
what is new in 0.9 needs 0.9 on both the PC and the server.

- Every working link without a cap takes part, by its speed. A link that is unreliable or answers
  much slower than the best one is left out.
- A phone with a cap takes part only with *Use for bonding* on, and only while the other links are
  full. The checks for it use about 0.5 MB for each hour of bonded traffic while the phone is idle,
  and about 5 MB while it helps.
- It suits downloads and uploads better than calls: packets may wait up to 0.1 s for each other.
  For calls, choose *Only listed apps*. Listed games are never bonded.
- **Fast lines, and lines that lose packets.** From 0.9, downloads go over each line at the speed it
  really delivers (with [traffic priority](#traffic-priority) on). In our simulation, with
  8 downloads at once, a second line of 50 Mbit/s without a cap added about 41 Mbit/s to a line of
  310. With 16 downloads, a line that lost 2 % of its packets still carried most of its speed. Uploads
  are shared as in 0.8: a line that loses 1 % or more of its packets carries little of them.
- **When it doesn't help.** A phone with a cap adds little to a fast home line. On a bad home line,
  such a phone mostly stays unused, and you get about the speed of the home line alone. 0.8 was
  faster there, but only by using much of the phone's data, which the cap is there to save. Several
  downloads at once over a fast line that loses a few packets can be slower than without bonding:
  then turn it off, or choose *Only listed apps*.

### Games

List a game by its file name, such as `cs2.exe`, under *Settings → Games*, and choose its route:

| Route | The game's connections |
|---|---|
| **Automatic** (default) | take the faster way, direct or through your server |
| **Always direct** | go direct |
| **Always through the server** | go through the tunnel |

- *Automatic* measures while the game runs. A new route must be at least 3 ms faster, and never
  starts in the middle of a match. Many game servers don't answer; then the game goes direct.
- **Send twice** sends each game packet over two links, so a lost packet causes no lag. It uses
  double the data and always goes through your server.
- A game's name lookups follow the tunnel's mode. In mode *All*, a game may be given a game server
  near your server, not near you.

### Traffic priority

On by default. Small packets (calls, name lookups, most games) and listed games go first in the
tunnel. During a big download, the server sends just under your line's speed, so pings rise less.
From 0.9 the PC does the same with big uploads. That needs 0.9 on the server too: with an older one,
only downloads are held. It works only for traffic in the tunnel.

- On a line with much jitter (weak Wi-Fi, mobile data), this slowly stops working during a long
  download or upload, and the ping rises again.
- One upload to a place very far away (a round trip of about 180 ms) is slower with priority on.
- A video call next to a big download with many connections can lose more of its packets than with
  priority off. Small voice packets and listed games are not hit.

To turn it off, set `priority = false` under `[tunnel]` in the settings file and restart LinkFuse.

## Proxy mode

Proxy mode needs no administrator rights: apps use LinkFuse only when you set them to.

| Proxy | Address | For |
|---|---|---|
| SOCKS5 | `127.0.0.1:1080` | browsers, torrent apps |
| HTTP | `127.0.0.1:8080` | the Windows proxy setting, download managers |

For apps that follow Windows: *Settings → Network & internet → Proxy → Manual proxy setup*,
address `127.0.0.1`, port `8080`. Turn it off again when you stop LinkFuse. Proxy mode carries no
UDP, so use whole-system mode for games and calls. The proxies run in whole-system mode too.

## The command line

`linkfuse.exe` is for checks and troubleshooting:

```text
linkfuse list            the adapters LinkFuse can use (--all: every adapter, and why not)
linkfuse test            connect through each link and show its public IP
linkfuse run             start LinkFuse in the console (--system: whole-system mode)
linkfuse server pair     pair with your server (as administrator; --new-key: make a new key)
linkfuse server confirm  confirm a pairing that has no record yet (as administrator)
linkfuse tunnel status   the tunnel's settings and this PC's public key
```

## Settings file and other files

The Settings screen writes `%APPDATA%\LinkFuse\linkfuse.toml` and keeps your comments.
[linkfuse.example.toml](../linkfuse.example.toml) explains every setting, also those that aren't
in the window, such as fixed weights, ports and timeouts. A `linkfuse.toml` in the current folder
is ignored on purpose.

| File | What it holds |
|---|---|
| `%APPDATA%\LinkFuse\linkfuse.toml` | settings (`.bak`: the version before) |
| `%APPDATA%\LinkFuse\usage.toml`, `usage-history.toml` | data use: today, and 13 months |
| `%APPDATA%\LinkFuse\tunnel-key.bin` | this PC's tunnel key, encrypted by Windows |
| `%APPDATA%\LinkFuse\game-routes.toml` | the routes learned for games |
| `%LOCALAPPDATA%\LinkFuse\` | the log (also of the run before) and `crash.log` |

## When something goes wrong

- **Nothing gets faster.** Run `linkfuse test`. The links must show different public IPs, and a
  single download needs [bonding](#bonding).
- **A site refuses you through the tunnel.** Some sites block cloud servers. Use *All except
  listed* and add the site, both `example.com` and `*.example.com`.
- **"Tunnel unavailable".** Check that the server runs (`systemctl status linkfuse-server`) and
  that UDP port 443 is open at its provider. Everything goes direct meanwhile.
- **"LinkFuse's routes in Windows are gone".** Something removed them, such as another VPN that
  disconnected. Apps have internet, but directly. Restart LinkFuse.
- **"The tunnel needs the address 198.18.0.1".** Another program with a virtual adapter, such as
  Clash, uses it. Close that program and restart LinkFuse. Without the tunnel both can run.
- **"cannot create the LinkFuse virtual adapter".** If the message names the Windows service
  `NetSetupSvc`, that service is disabled, which some PC optimizers do. The message has the command
  that allows it again. LinkFuse doesn't change it itself.
- **"Update your server to use bonding and send twice."** The server is older than 0.8: see
  [Update](server.md#update).
- **A part of LinkFuse stops.** LinkFuse restarts itself once. If that happens again within 10
  minutes, it stops and tells you. The log and `crash.log` say why.
- **The tunnel key can't be read.** `linkfuse server pair --new-key`, as administrator, makes a new
  one. The server then needs the new public key.

Still stuck? Open an [issue](https://github.com/Zettoch/linkfuse/issues).

## Security

Found a security problem? Please report it privately: see [SECURITY.md](../SECURITY.md).

**What LinkFuse asks the internet for by itself**
- A test connection to 1.1.1.1 or 8.8.8.8 on each link, about every 5 seconds, without data. An
  idle phone or other link with a cap gets one every 2 minutes while another link works well.
- In whole-system mode, a test connection to 1.1.1.1, without data, at the start and whenever the
  filter that keeps apps on LinkFuse changes, to see that it lets LinkFuse itself through.
- Each link's public IP from `api.ipify.org`, at the start and every 10 minutes. To turn it off,
  set `public_ip_check = false` under `[health]`. The first-run setup asks once.
- With the tunnel: your server, and pings to a listed game's servers to measure its route.
- GitHub, only when you click *Check for updates*.

**On your PC**
- The proxies listen only on this computer. They refuse loopback, link-local and reserved
  addresses, and names that point into your local network (DNS rebinding).
- LinkFuse runs as administrator, so it doesn't follow links that other programs plant in its
  folders, and it runs Windows' own tools only by their full path. The window has no web engine
  and no plugins.
- In whole-system mode it changes two settings of the adapters it uses, *weak host send* and
  *forwarding*, until it stops. The old values are kept in the registry, under
  `HKEY_LOCAL_MACHINE\SOFTWARE\LinkFuse`, where only administrators can write.
- In whole-system mode it also asks Windows' own filter (the Windows Filtering Platform) to refuse
  connections that go around LinkFuse. The filters belong to the running program: Windows removes them
  when it ends, however it ends. This keeps apps on LinkFuse, but it doesn't stop malware: a program
  that runs under your account can change LinkFuse's settings, and an administrator the filters.
- `wintun.dll` is loaded only when it is the exact 0.14.1 build signed by WireGuard LLC.
- The log has no web addresses, as long as the variable `RUST_LOG` isn't set for the console program.
  It does have your public IP addresses, connection names, and paths of files and
  programs, which can contain your Windows user name.
- The tunnel key is encrypted for your Windows account. That doesn't stop malware that runs under
  your account.

**The tunnel**
- It uses the Noise IK handshake with X25519, ChaCha20-Poly1305 and BLAKE2s, like WireGuard, from
  the `snow` library. The keys change every 2 minutes.
- Someone on the way sees that packets go to your server, their size and time, and whether one
  goes first, is bonded or is sent twice. They don't see the content or where it goes.
- Only replies to your own connections come back out of the tunnel to Windows, so not even the
  server can reach your PC's services.
- The server uses one UDP port, stays silent to strangers, serves one paired PC, and never
  forwards to local or private addresses.
- It is not an anonymity tool. In *All except listed*, an address that also serves a listed name
  is reached directly, with your own IP address.

**In the code**
- `unsafe` is denied, except in six small files of `crates/linkfuse-core/src` that call Windows:
  - `iface/windows.rs`: lists the adapters, reads their networks, two of their settings and their number
    for the Windows filter, and pings from one link;
  - `clock.rs`: reads the local time;
  - `desktop.rs`: reads whether the taskbar is light or dark;
  - `hardening.rs`: turns on Redirection Guard, keeps only the environment variables it needs, takes
    the current folder out of the places Windows looks for DLLs in, and finds the system folder and
    Program Files;
  - `procinfo.rs`: finds which program owns a connection;
  - `secret.rs`: encrypts and decrypts the tunnel key (DPAPI).
- Dependencies come only from crates.io, are pinned in `Cargo.lock`, and are checked for known
  problems on every change.
