# CLAUDE.md

Guidance for Claude Code working in this repository. User-facing behaviour is documented in
[README.md](README.md); read it before changing features. This file covers what a developer needs.

## What LinkFuse is

A Windows app (Rust, edition 2024) that combines several internet connections (Ethernet, Wi-Fi,
phone USB tethering) by load-balancing **each new connection** across network adapters. Two modes:

- **Proxy mode**: local SOCKS5 (`127.0.0.1:1080`) and HTTP (`127.0.0.1:8080`) proxies; no admin.
- **Whole-system mode** (`--system`, admin): a Wintun virtual adapter + routes `0.0.0.0/1` and
  `128.0.0.0/1`, a userspace TCP/IP stack (`ipstack`), then each TCP connection / UDP flow is
  dialed out over a real link.

Outbound sockets are pinned to a link by binding to the adapter's IP (Windows strong-host model).
A direct connection is never split. Only the tunnel can split one (bonding, 0.8), because the
user's own server puts it together again.

## Commands

```bash
cargo build --release                          # target/release/linkfuse-gui.exe + linkfuse.exe
cargo test                                     # whole workspace
cargo test -p linkfuse-core                    # one crate
cargo test -p linkfuse-core scheduler          # tests whose name matches
cargo test -p linkfuse-engine -- --ignored public_ips   # the one test that needs the internet
cargo clippy --all-targets -- -D warnings      # must be clean
cargo deny check                               # licences/advisories/sources (deny.toml)
cargo deny --manifest-path crates/linkfuse-server/Cargo.toml --target aarch64-unknown-linux-gnu --exclude-dev check   # the server's Linux tree
cargo clippy -p linkfuse-server --all-targets --target aarch64-unknown-linux-gnu -- -D warnings   # the server's Linux code
bash tests/docker/server-smoke/run.sh          # Docker smoke test: server install + a real tunnel (needs Docker Desktop; see its README)
bash tests/docker/bench/run.sh                 # server throughput benchmark on loopback in Docker (not a test; compare before/after a change; see its README)
bash tests/docker/server-smoke/buffers.sh      # the install script's ping range and socket buffer steps, with a fake sysctl (no Docker, no root; CI runs it too)
bash tests/docker/server-smoke/package-checks.sh   # the install script's checks of the program (processor, who can change it); no root, but needs Linux; CI runs it too
bash tests/docker/multipath/run.sh             # simulation of two lines in Docker: bonding, send twice, priority (3 rounds, about 7 min each; --only <case> runs one; see its README)
cargo test -p linkfuse-server --examples       # tests of the benchmark and the Docker tests' clients (a plain cargo test only builds them)
cargo audit
cargo run -p linkfuse-icongen                  # regenerate assets/icons after changing the icon code
bash scripts/package-server.sh <program> <x86_64|aarch64> <licence texts> <out>   # the server download (any Linux with binutils)
powershell -File scripts\package-windows.ps1 -Programs target\release -Wintun <dir> -Licenses <file> -Out <dir> -Trial   # the Windows zip; -Trial for a PC build, never to give away
RELEASE_TAG=vX.Y.Z bash scripts/release-check.sh notes.md   # the release workflow's tag check
```

Downloads are built only by `.github/workflows/release.yml` (tag `v*` or by hand). Builds on our
PCs hold the Windows user's name, and `package-windows.ps1` refuses them without `-Trial`. The
licence texts come from `cargo about` (0.9.3, `about.toml`; its `accepted` list must match
`allow` in `deny.toml`). `server-install.sh` works from an unpacked package (the program next to
it) or from the source.

Release checklist (from README): clippy `-D warnings`, `cargo test`, `cargo audit`,
`cargo deny check`, and the server-only `cargo deny` run above (`deny.toml` lists Windows
targets only, so the plain run never sees the server's Linux dependencies). GitHub Actions
(`.github/workflows/ci.yml`, Rust pinned to 1.99.1 in its `RUST_VERSION`; raise it there when
the local toolchain moves on) runs on every pull request and push to `master`. Two jobs:
`checks` (Windows) runs the first four checks; `server-linux` (Ubuntu) runs clippy and the
tests of `linkfuse-server` (its examples too) and `linkfuse-wire` on Linux (their Linux-only
code and tests run nowhere else), the server's aarch64 clippy, the server-only `cargo deny` run,
`bash -n` and `shellcheck` on `scripts/server-install.sh` (shellcheck also on the scripts of
the smoke test and the multipath simulation), `buffers.sh` and `package-checks.sh`. CI never runs the Docker tests themselves.
The `server-linux` job runs as a normal user, so its tests must pass without root. Actions are
pinned to commit SHAs and the jobs have read-only permissions. Keep it that way: anyone can open a
pull request, and CI then builds and runs their code. Never add secrets, write access or
`pull_request_target`. Keep the triggers narrow. The one exception is `release.yml`'s job
`publish`: write access only for a pushed tag, and it runs no code from the repository.

Install with `scripts\install.cmd`; remove with `scripts\uninstall.cmd`. The install
self-elevates and checks the wintun.dll SHA-256. It checks a `target\release` build against the
times of the files that cargo's dep-info `target\release\<exe>.d` lists, so test, server and
icongen edits don't flag it. The dep-info is parsed strictly: one line, bounded, paths under
the source folder, no links. If it can't be used, the old scan of every source file runs
instead, capped at 20,000 entries. The script says which check ran, and uses no git.
`install.ps1 -CheckOnly` tries the check without installing. The install copies to
`C:\Program Files\LinkFuse` and makes run-as-admin shortcuts. On every install it sets a
protected DACL on `HKLM\SOFTWARE\LinkFuse`:
`O:BAD:P(A;CI;KR;;;OW)(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)`. Only the install sets it, so
a build run from `target\` keeps the inherited ACL.

Running whole-system mode needs `wintun.dll` 0.14.1 amd64 next to the exe (its SHA-256 is pinned
in `crates/linkfuse-tun/src/dll.rs`). For development it lives in `third_party/wintun/`
(git-ignored) and must be copied into `target\debug\` / `target\release\`.

## Workspace layout

Dependency direction: `core` ← `proxy` ← `tun` ← `engine` ← `cli` / `gui`; `icon` ← `icongen`,
and `icon` is also a build-dependency of `cli` and `gui`. `wire` (the tunnel protocol, no
platform code) ← `tun`, `engine`, `cli` and `server`; `server` is the Linux tunnel server and
depends only on `wire` (`tun` uses it in tests; `core` uses `wire` in tests).

| Crate | Role |
|---|---|
| `linkfuse-core` | Adapter discovery (`iface/`, `GetAdaptersAddresses`; also the ping from one link, `IcmpSendEcho2Ex`), `LinkTable`/`Link` live state (`link.rs`, the biggest file), weighted least-connections `scheduler`, `dial` (pinned connects, 1.5 s link racing), `health` checks, `latency`, automatic weights (`rates`), `degraded` (when an up link counts as unreliable), `backup` (backup episodes for "backup" data saver mode), `policy` (destination rules / DNS-rebinding protection), `publicip` (the periodic checker; `check_all` is one round, for the setup), daily `usage` caps (+ the midnight `Tracker`), `usage_history` (per-day history file, 13 months, strict limits), `metered` (cap suggestions: Windows metered connections, phones), `safe_write` (atomic writes and bounded reads that never follow a link), `names` (case-insensitive name keys), `config` (TOML), `clock`, `desktop` (taskbar theme), `hardening` (Redirection Guard, `system_dir`, `run_system_tool` for Windows' own tools with a timeout, `is_elevated` and `current_user_sid` via `whoami.exe`), `procinfo` (which program owns a local socket), `secret` (DPAPI encryption for the current user, for the tunnel key), `tunnel_rules` (the tunnel's modes and apps/sites lists: `TunnelRules`, swapped live through `LiveRules`; a listed name wins; 0.8: bonding and games give each tunnel flow its `Treatment`), `game_routes` (the routes learned for games set to "auto": `GameRoutes`, `game-routes.toml`). |
| `linkfuse-proxy` | SOCKS5 + HTTP proxy servers (`socks5.rs`, `http.rs`, `relay.rs`), loopback-only; `tests/e2e.rs`. |
| `linkfuse-tun` | Whole-system mode: Wintun load + hash check (`dll.rs`), routes via netsh (`routes.rs`, `RouteGuard`), packet pipe, ipstack flows (`flows.rs`), IPv6 block (`v6block.rs`), `v6capture.rs` (the adapter's IPv6 address and routes, only while a connection has internet IPv6), `system.rs` start/stop. The tunnel side: `tunnel/` (the client, one path per link, and `TunnelSlot` for live restarts; `multipath.rs` is the PC's side of bonding without I/O: reorder, path reports, shares; `extra_ok` in `client.rs` decides which links may join; `priority` is fixed per client, so a change starts a new one), `splitter/` (tunnel or direct per new flow, and its `Treatment`; a listed game's route comes before the mode's lists, and an "auto" game's new flows take the route of its live ones), `dns/` (the resolver on 198.18.0.2, DoH refusal), `datapath/` (wiring between the adapter, the splitter, DNS and the tunnel), `predial.rs` (a direct TCP connection is answered only after the dial: the SYN is held, the dial takes a `max_connections` slot first, refused → reset, timeout → silence). The tunnel client seals uploads first and opens received datagrams in batches of at most 32; one handshake try on a path waits 1, 2, then 3 s (`handshake_wait`). |
| `linkfuse-engine` | `Engine::start`/`stop` shared by CLI and GUI (restartable in-process), named background tasks + `Engine::stopped_task` and the `Watchdog` (restart once, give up on a 2nd failure within 10 min), the task that saves caps that followed a phone (`settings::move_cap`) and renames their usage history (`Tracker::rename`), `tunnel` (key + rules at start, fail-open on a bad key; live `set_tunnel_rules` / `restart_tunnel` through `linkfuse_tun::tunnel::TunnelSlot`; `RestartNeeded` only when paired while running without it, the mode is not Off, whole-system mode didn't refuse it at start, and the key loads; else `Unavailable(why)` or `Applied`; `set_bonding_and_games` applies to new flows at once), `game_routes` (the "measuring game routes" task: through the server and direct, once a minute while a game set to "auto" runs), `pairing` (pairing checks shared by CLI and GUI: server address and key), `pairing_record` (the administrator-only copy of the pairing, checked at each tunnel start: `PairingStore` with `RegistryStore` and `MemoryStore` for tests, one record per config file by `record_name`; a missing or different record keeps the tunnel off; written by `server pair`, `server confirm`, the window's Pair and Confirm, and the install script through `server confirm`, which always asks (no `--yes`: nothing confirms a pairing without the user), always for the path the engine gets, `ConfigSource.path`), `tunnel_key` (this PC's DPAPI-encrypted key file), `settings` (toml_edit editor that keeps comments and a file's CRLF line endings, writes `.bak`, atomic write), `crash` (panic hook → log + `crash.log`, 64 KB), `paths`, `format`, `logfile` (5 MiB cap, keeps `.prev.log`), `DEFAULT_LOG_FILTER`. |
| `linkfuse-cli` | `linkfuse list` / `test` / `run [--system] [--log] [--pause-on-error]` / `server pair [--new-key]` / `server confirm` / `tunnel status`. Pairing and confirming need an elevated console (`hardening::is_elevated`, injected in tests). |
| `linkfuse-gui` | eframe/egui 0.37 window. `controller.rs` (one tokio task owns the `Engine`; window sends `Command`s), `app.rs` + `app/{overview,data_use_page,settings_page,log_page,setup_page,tunnel_card}.rs` (`data_use_page` is the History screen; `tunnel_card` is the Settings page's Tunnel card (pairing, mode, lists, bonding) and Games card; *Use for bonding* is in the Daily data caps card; `history.rs` is the speed graphs' samples), `setup.rs` (first-run setup model: choices → `Settings`, connection + public-IP check on its own thread, `finish` with an injected save; shown by `app/setup_page.rs` while there is no `linkfuse.toml`, and the engine isn't started until Finish), `tray.rs`, `notify.rs` (WinRT toasts, AUMID `LinkFuse.App`), `autostart.rs` (scheduled task), `instance.rs` (single-instance lock + show-window request), `update.rs` (*Check for updates*: asks GitHub through Windows' `curl.exe`, only on a click), `theme.rs`, `widgets.rs`, `charts.rs`. |
| `linkfuse-icon` | Icon geometry drawn as SVG and as pixels (SDF), ICO writer, `.res` writer incl. VERSIONINFO (`res::program`). |
| `linkfuse-icongen` | Writes `assets/icons/*`. |
| `linkfuse-wire` | The tunnel protocol, shared by the Windows app and the server, no I/O: `frame` (16-byte header: version, kind, path id, flags (0.8), session index, counter; also the AEAD's associated data), `keys` (X25519 key pairs, base64), `session` (Noise IK via `snow`, mac1, sessions with rekey and `Rotating`; `Sealer` is the send half, shareable between threads through an `Arc`, so the server's download thread can seal while the upload thread owns the receive half), `replay` (the anti-replay window), `control` (0.8: `Hello` with each side's features, path plans and reports, measure requests; a 0.7 peer never answers `Hello`, so everything new stays off), `keepalive` (time stamps in keep-alives), `multipath/` (used by both ends: `scheduler` picks each packet's path, `rate` estimates a path's speed, `limit` is the delay limit that holds downloads (it learns the line's jitter, and lets go for 1 to 30 s when its cuts don't help), `reorder`, `sent`), `NEVER_TUNNELLED` (ranges the PC never tunnels and the server never forwards to). |
| `linkfuse-server` | The tunnel server, **Linux only** (on other systems the binary only says so and exits 2). Platform-neutral `core.rs` (one client, paths, rate limits, inner source/destination checks; tests in `core_tests.rs` with the fake device in `testing.rs`), `config.rs` (`/etc/linkfuse/server.toml`, refuses a config others could change or a link), `batch.rs` (the UDP socket in batches: `nix` `recvmmsg`, UDP GRO and GSO; other systems send one datagram per call; asks for 4 MiB socket buffers), `flows.rs` (how the PC wants each flow's replies treated), `measure.rs` (pings a game server when the PC asks, over a Linux ping socket; bounded), `keyfile.rs`, `cli.rs`; `linux.rs` is the daemon (attaches to the TUN device systemd made, with TUN offload so one read can hold up to 256 packets of one download; exit 78 for config errors). The server has two loops, one per direction, each on its own thread with a current-thread runtime (`run_threads`; `run` is the one-runtime form for tests): the upload loop owns the sessions, the download loop seals with a published `Sealer`. `examples/bench.rs` is the benchmark behind `tests/docker/bench`, `smoke_client.rs` the smoke test's client, `sim_client.rs` the multipath simulation's. **`sim_client.rs` copies logic of the tunnel client** (`linkfuse-tun/src/tunnel/{client,multipath,paths}.rs`): change both together, or the simulation no longer tests what the app does. On arm64 `.cargo/config.toml` turns on ChaCha20's NEON code. Installed by `scripts/server-install.sh` with `scripts/linkfuse-server.service`; see `docs/server.md`. |

Runtime files: config `%APPDATA%\LinkFuse\linkfuse.toml` (a `linkfuse.toml` in the current folder
is deliberately ignored), usage `%APPDATA%\LinkFuse\usage.toml`, usage history
`%APPDATA%\LinkFuse\usage-history.toml` (`.tmp` while written, `.bad` when found damaged; the reserved name `(LinkFuse tunnel)` holds the
tunnel's bytes, not a connection: left out of link totals and the History screen; an adapter
with that name has its use left unsaved, with a warning), the
PC's tunnel key `%APPDATA%\LinkFuse\tunnel-key.bin` (DPAPI-encrypted; `engine::tunnel_key`;
`.old` after `server pair --new-key`; temp names `.tmp` while a new key replaces it and
`.<pid>.tmp` while the first key is made, then hard-linked into place, which needs NTFS), the
routes learned for games set to "auto" `%APPDATA%\LinkFuse\game-routes.toml` (`core::game_routes`;
16 KB at most, 64 games; `.tmp` while written; damaged counts as empty), logs
(and `*.prev.log`), `crash.log` and lock file in `%LOCALAPPDATA%\LinkFuse\`
(`scripts\uninstall.ps1` deletes user files by name: add new ones to its list; the key's
`.<pid>.tmp` names go by an exact pattern, in that folder only). The pairing records live in
the registry, `HKEY_LOCAL_MACHINE\SOFTWARE\LinkFuse\Pairing\<record_name>` (values `Config`,
`Server`, `ServerKey`, `User` = the Windows user's SID from `hardening::current_user_sid`, read
lazily; 64-bit view; only administrators can write). A config file without a record while the
same SID has one for another config file is `PairingCheck::OtherFile`: never confirmed, only
paired again (a record without `User` is no one's). `scripts\install.ps1` runs
the installed `linkfuse.exe server confirm` (it asks, default no) for a 0.6 pairing without a record;
`scripts\uninstall.ps1` removes `HKLM\SOFTWARE\LinkFuse` always (not only with the user files).
Tests never touch the registry: they pass a `MemoryStore`.

Daily caps are keyed by adapter name, which Windows changes when a phone moves to another USB
port. `LinkTable::follow_phone` moves a missing adapter's cap and today's usage to the one
connected phone without a cap (phone = `Interface::is_phone_tethering`, by driver description),
only when that is unambiguous; the engine then renames the key in `linkfuse.toml` and in the
usage history. `linkfuse.example.toml` documents every key; keep it in sync when adding config
keys (and the `settings.rs` editor, Settings page and tray menu if user-facing).

## Rules and conventions

- **`unsafe` is denied workspace-wide.** The only allowed spots are `core/src/iface/windows.rs`,
  `clock.rs`, `desktop.rs`, `hardening.rs`, `procinfo.rs` and `secret.rs`, each listed in README's Security section and in the
  comment in the root `Cargo.toml`. Adding another needs the same documentation in both places.
  Every other crate except `linkfuse-proxy` also has `#![forbid(unsafe_code)]` (proxy relies on
  the workspace `deny`).
- Clippy: `unwrap_used`, `todo`, `dbg_macro` warn; CI-style check uses `-D warnings`.
- Security posture matters (the GUI runs as admin): proxies loopback-only, destination policy on
  every resolved address, strict HTTP/SOCKS parsing limits, no URLs in logs (host:port at debug
  only), Windows tools run by full path from `hardening::system_dir()` (never from an
  environment variable such as `SystemRoot`: user-set variables reach elevated programs) with
  fixed args, and spawned with
  `CREATE_NO_WINDOW` (otherwise the windowless GUI flashes console windows).
- Dependencies only from crates.io (`deny.toml`); new licences must be in its allow-list.
- Tests must never touch the real system: e.g. `RouteGuard` takes a runner fn so tests don't call
  netsh, and engine tests pass temp paths (or none) in `EngineOptions`, never the real `%APPDATA%`.
- Files in `%APPDATA%`/`%LOCALAPPDATA%` are writable by non-elevated programs: write them only with
  `safe_write::write_atomic` (never follows a planted link) and read them with
  `safe_write::read_bounded` (size bound, refuses a link). Files kept open are the exceptions: the
  log (renamed to `.prev.log`, then `safe_write::create_new`) and the GUI lock
  (`safe_write::open_no_follow`). Renaming or deleting a fixed name is fine after
  `safe_write::check_folder` (the history `.bad` rename, the log rotation, the show request).
- Comments, docs and UI text are plain, short-sentence English; match README's style.
- After changing user-visible behaviour, update README.md.

## Agent team

`.claude/agents/` defines a team for features: `orchestrator` (coordinates, decides when done),
`researcher` (reads code and docs; sonnet), `planner`, `coder`, `reviewer` (opus), `tester`
(sonnet), `security-auditor` (final gate; opus, xhigh effort). Flow: researcher → planner → coder ⇄ tester →
reviewer → security-auditor. The main session usually plays orchestrator itself, so it can talk
to the user; the `orchestrator` agent is for running the flow without the user in between.
Read-only roles have no Edit/Write. No agent commits, pushes or changes system settings, and two
agents that edit files never work on the same files at once.

## Gotchas

- **Generated icon assets are tested byte-for-byte** against the code. `.gitattributes` keeps
  `assets/icons/*.svg` LF and `*.res` binary; `*.cmd`/`*.ps1` are CRLF. Don't let editors or
  `core.autocrlf` change them; regenerate with `cargo run -p linkfuse-icongen`.
- `crates/linkfuse-icon/testdata/version.{rc,res}` is a golden `rc.exe` output for the
  VERSIONINFO writer.
- `linkfuse-icon` builds with `opt-level = 3` even in dev (pixel drawing).
- egui 0.37: `Id::new` is deprecated (use `Id::unique`); galley colour is fixed at layout (use
  `Color32::PLACEHOLDER` and colour at draw time); `ui.horizontal` inside a right-to-left layout
  runs RTL (use `allocate_ui_with_layout` with LTR). egui's default font lacks ▶ ■ ● ↓ ↑ ★.
- eframe force-shows the window after the first frame, so `--tray` start hides it again in a loop.
- Windows PowerShell 5.1 garbles non-ASCII UTF-8 on `Get-Content`/`Set-Content` round trips
  (several files contain `…`, `©`, `→`). Edit files with the Edit tool, not PowerShell.
- Commit messages with double quotes break via `git commit -m` in PowerShell 5.1; write the
  message to a file and use `git commit -F <file>`.
- Smart App Control on this PC may block freshly built unsigned binaries (build scripts, test
  exes, cargo-deny) with "os error 4551". Don't retry in a loop; tell the user.
- File-link tests skip locally without Developer Mode, but in CI (`GITHUB_ACTIONS` set) they must
  run and fail if they can't make a link (`skip_or_fail` in the test code).
- To try the GUI without touching the real install: run `linkfuse-gui.exe --proxy` (no admin)
  with `APPDATA`/`LOCALAPPDATA` pointed at temp folders and a test config on other ports.
  It still reads the real pairing records in `HKLM\SOFTWARE\LinkFuse\Pairing` (and writes them
  when run as administrator), so a paired test profile shows "another settings file". Remove
  test records afterwards with `reg delete HKLM\SOFTWARE\LinkFuse\Pairing\<name>` (as
  administrator) or by uninstalling.
- `ipstack` logs harmless races as WARN/ERROR; the default log filter turns it off
  (`RUST_LOG=info,ipstack=debug` to see them).
- `.cargo/config.toml` sets `--cfg chacha20_force_neon` for `aarch64-unknown-linux-gnu` only:
  chacha20 0.9 uses its slow software backend on arm64 without it. Don't set `RUSTFLAGS` for
  that target (it replaces the config's flags). Check with `cargo check -p linkfuse-wire
  --target aarch64-unknown-linux-gnu -v`.
