# Changelog

## 0.3.0 (not released yet)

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
