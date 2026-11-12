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
A single connection is never split; that needs a bonding server (future roadmap item).

## Commands

```bash
cargo build --release                          # target/release/linkfuse-gui.exe + linkfuse.exe
cargo test                                     # whole workspace
cargo test -p linkfuse-core                    # one crate
cargo test -p linkfuse-core scheduler          # tests whose name matches
cargo test -p linkfuse-engine -- --ignored public_ips   # the one test that needs the internet
cargo clippy --all-targets -- -D warnings      # must be clean
cargo deny check                               # licences/advisories/sources (deny.toml)
cargo audit
cargo run -p linkfuse-icongen                  # regenerate assets/icons after changing the icon code
```

Release checklist (from README): clippy `-D warnings`, `cargo test`, `cargo audit`,
`cargo deny check`. GitHub Actions (`.github/workflows/ci.yml`, Windows, Rust pinned to 1.99.1 in
its `RUST_VERSION`; raise it there when the local toolchain moves on) runs the same four checks on every pull request and push to `master`; actions are
pinned to commit SHAs and the job has read-only permissions. The repo is private, so Actions
minutes are limited (budgets are $0, so going over stops CI instead of costing money): keep the
triggers narrow. Install with `scripts\install.cmd` (self-elevates, checks the wintun.dll
SHA-256, copies to `C:\Program Files\LinkFuse`, makes run-as-admin shortcuts); remove with
`scripts\uninstall.cmd`.

Running whole-system mode needs `wintun.dll` 0.14.1 amd64 next to the exe (its SHA-256 is pinned
in `crates/linkfuse-tun/src/dll.rs`). For development it lives in `third_party/wintun/`
(git-ignored) and must be copied into `target\debug\` / `target\release\`.

## Workspace layout

Dependency direction: `core` ← `proxy` ← `tun` ← `engine` ← `cli` / `gui`; `icon` ← `icongen`,
and `icon` is also a build-dependency of `cli` and `gui`.

| Crate | Role |
|---|---|
| `linkfuse-core` | Adapter discovery (`iface/`, `GetAdaptersAddresses`), `LinkTable`/`Link` live state (`link.rs`, the biggest file), weighted least-connections `scheduler`, `dial` (pinned connects, 1.5 s link racing), `health` checks, `latency`, automatic weights (`rates`), `policy` (destination rules / DNS-rebinding protection), `publicip`, daily `usage` caps, `config` (TOML), `clock`, `desktop` (taskbar theme), `hardening` (Redirection Guard). |
| `linkfuse-proxy` | SOCKS5 + HTTP proxy servers (`socks5.rs`, `http.rs`, `relay.rs`), loopback-only; `tests/e2e.rs`. |
| `linkfuse-tun` | Whole-system mode: Wintun load + hash check (`dll.rs`), routes via netsh (`routes.rs`, `RouteGuard`), packet pipe, ipstack flows (`flows.rs`), IPv6 block (`v6block.rs`), `system.rs` start/stop. |
| `linkfuse-engine` | `Engine::start`/`stop` shared by CLI and GUI (restartable in-process), named background tasks + `Engine::stopped_task` and the `Watchdog` (restart once, give up on a 2nd failure within 10 min), the task that saves caps that followed a phone (`settings::move_cap`), `settings` (toml_edit editor that keeps comments, writes `.bak`, atomic write), `crash` (panic hook → log + `crash.log`, 64 KB), `paths`, `format`, `logfile` (5 MiB cap, keeps `.prev.log`), `DEFAULT_LOG_FILTER`. |
| `linkfuse-cli` | `linkfuse list` / `test` / `run [--system] [--log] [--pause-on-error]`. |
| `linkfuse-gui` | eframe/egui 0.37 window. `controller.rs` (one tokio task owns the `Engine`; window sends `Command`s), `app.rs` + `app/{overview,settings_page,log_page}.rs`, `tray.rs`, `notify.rs` (WinRT toasts, AUMID `LinkFuse.App`), `autostart.rs` (scheduled task), `instance.rs` (single-instance lock + show-window request), `theme.rs`, `widgets.rs`, `charts.rs`. |
| `linkfuse-icon` | Icon geometry drawn as SVG and as pixels (SDF), ICO writer, `.res` writer incl. VERSIONINFO (`res::program`). |
| `linkfuse-icongen` | Writes `assets/icons/*`. |

Runtime files: config `%APPDATA%\LinkFuse\linkfuse.toml` (a `linkfuse.toml` in the current folder
is deliberately ignored), usage `%APPDATA%\LinkFuse\usage.toml`, logs (and `*.prev.log`),
`crash.log` and lock file in `%LOCALAPPDATA%\LinkFuse\` (`scripts\uninstall.ps1` deletes user
files by name: add new ones to its list).

Daily caps are keyed by adapter name, which Windows changes when a phone moves to another USB
port. `LinkTable::follow_phone` moves a missing adapter's cap and today's usage to the one
connected phone without a cap (phone = `Interface::is_phone_tethering`, by driver description),
only when that is unambiguous; the engine then renames the key in `linkfuse.toml`. `linkfuse.example.toml` documents every key; keep it in sync when
adding config keys (and the `settings.rs` editor, Settings page and tray menu if user-facing).

## Rules and conventions

- **`unsafe` is denied workspace-wide.** The only allowed spots are `core/src/iface/windows.rs`,
  `clock.rs`, `desktop.rs` and `hardening.rs`, each listed in README's Security section and in the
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
  netsh.
- Comments, docs and UI text are plain, short-sentence English; match README's style.
- After changing user-visible behaviour, update README.md.

## Agent team

`.claude/agents/` defines a team for features: `orchestrator` (coordinates, decides when done),
`researcher` (reads code and docs; sonnet), `planner`, `coder`, `reviewer` (opus), `tester`
(sonnet), `security-auditor` (final gate; fable). Flow: researcher → planner → coder ⇄ tester →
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
- To try the GUI without touching the real install: run `linkfuse-gui.exe --proxy` (no admin)
  with `APPDATA`/`LOCALAPPDATA` pointed at temp folders and a test config on other ports.
- `ipstack` logs harmless races as WARN/ERROR; the default log filter turns it off
  (`RUST_LOG=info,ipstack=debug` to see them).
