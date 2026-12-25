<div align="center">

<img src="assets/icons/linkfuse-128.png" width="96" alt="">

# LinkFuse

**Use your Wi-Fi, Ethernet and phone at the same time, on one Windows PC.**

[![Release](https://img.shields.io/github/v/release/Zettoch/linkfuse?color=2dd4f5&label=release)](https://github.com/Zettoch/linkfuse/releases/latest)
[![CI](https://github.com/Zettoch/linkfuse/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/Zettoch/linkfuse/actions/workflows/ci.yml)
![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20%7C%2011-3ee68a)
[![License](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-a78bfa)](#license)

[**Download**](https://github.com/Zettoch/linkfuse/releases/latest) ·
[Guide](docs/guide.md) ·
[Your own server](docs/server.md) ·
[Changelog](CHANGELOG.md)

<img src="assets/screenshots/overview.png" width="820" alt="The LinkFuse window: two connections add up to one speed graph">

<sub>The screenshots show example data.</sub>

</div>

## What it does

- **Adds up your connections.** Each new connection goes out over the best link, so browsers,
  game launchers, torrents and download managers get the combined speed.
- **Keeps you online.** When a line drops, LinkFuse notices within seconds and uses another.
- **Saves mobile data.** Keep the phone as a backup, with a daily cap.
- **Looks after games.** Game traffic takes the link with the lowest, steadiest latency.
- **Covers almost every app.** No proxy settings needed. A proxy-only mode works without
  administrator rights.
- **Shows what happens.** Live speeds, and data use per connection for 13 months.

No account and no LinkFuse service. It is free and open source.

<table>
  <tr>
    <td width="50%"><img src="assets/screenshots/history.png" alt="Data use per day and per month"></td>
    <td width="50%"><img src="assets/screenshots/data-caps.png" alt="Daily data caps, and the phone as a backup"></td>
  </tr>
  <tr>
    <td align="center"><sub>Data use per connection</sub></td>
    <td align="center"><sub>Daily caps, and the phone as a backup</sub></td>
  </tr>
</table>

<a id="download"></a>

## Install

You need Windows 10 or 11 (64-bit Intel or AMD), and two or more internet connections.

1. Download `linkfuse-<version>-windows-x64.zip` from the
   [newest release](https://github.com/Zettoch/linkfuse/releases/latest) and extract all of it.
2. Double-click **`install.cmd`** and click *Yes*.
3. Open **LinkFuse** from the desktop. A short setup helps you choose your connections.

To update, quit LinkFuse from its icon next to the clock, then do the same with the new zip.

> [!NOTE]
> LinkFuse has no code signature yet, so SmartScreen may say *Windows protected your PC*.
> [Check your download](docs/guide.md#check-a-download) first; then *More info* and *Run anyway*
> go on. Where Smart App Control is on, Windows may block LinkFuse.

## Will it help me?

| You want | LinkFuse alone | With your own server |
|---|:---:|:---:|
| Many downloads at once, faster | ✅ | ✅ |
| Another line takes over when one drops | ✅ apps reconnect | ✅ connections keep running |
| One single download over several lines | – | ✅ |
| Lower ping during a big download | – | ✅ |

- The connections must be **different internet lines**. Wi-Fi and Ethernet from the same router
  share one line, and add no speed. LinkFuse tells you when that is the case.
- Bonding helps most on slower lines. On a fast one (about 310 Mbit/s in our tests), a phone with a
  daily cap adds little or nothing.
- Mobile Hotspot doesn't work while whole-system mode runs.
- Video calls in a browser can go around LinkFuse and use a phone's data uncounted. See
  [the guide](docs/guide.md#apps-that-go-around-linkfuse).

## Your own server (optional)

With a small Linux server of your own, such as a free cloud VM, LinkFuse sends your traffic
through an encrypted tunnel. That adds:

- **Seamless failover**: downloads, calls and games carry on when a line drops.
- **Bonding**: a single download uses several connections at once.
- **Game routes**: each game takes the faster way, direct or through your server.
- **Traffic priority**: a big download slows your ping less.

<div align="center">
<img src="assets/screenshots/tunnel.png" width="620" alt="The tunnel settings: mode, server, apps, sites and bonding">
</div>

The [server guide](docs/server.md) takes you through it. You need no compiler: there is a package
for x86_64 and one for ARM.

## Security

- The proxies answer only this computer. The tunnel uses the Noise protocol, with the same
  encryption as WireGuard.
- GitHub builds every download from the source in this repository, and you can
  [check that](docs/guide.md#check-a-download).
- LinkFuse sends no usage data. It checks for updates only when you click.

More is in the [guide](docs/guide.md#security). Please report problems
[privately](SECURITY.md).

## What comes next

- A code signature for Windows, and winget
- **1.0**: polish, and a full security review

## Build and contribute

```bash
git clone https://github.com/Zettoch/linkfuse
cd linkfuse
cargo build --release
```

[CONTRIBUTING.md](CONTRIBUTING.md) has the rest. Bug reports and ideas are welcome in
[Issues](https://github.com/Zettoch/linkfuse/issues).

## License

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), as you like. Whole-system mode uses
[Wintun](https://www.wintun.net) by WireGuard LLC, which has its own licence.
