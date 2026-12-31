# Contributing

Bug reports, ideas and changes are welcome. For a security problem, see
[SECURITY.md](SECURITY.md) instead.

## Report a bug

Open an issue with:

- the version of LinkFuse and of Windows;
- what you did, what you expected, and what happened;
- the part of the log around that time (*Log* in the window, or
  `%LOCALAPPDATA%\LinkFuse\linkfuse-gui.log`).

Read the log before you post it. It has no web addresses, but it does have your public IP
addresses and the names of your connections. Replace them. Never post your `linkfuse.toml` or
`tunnel-key.bin`.

## Change the code

For anything bigger than a small fix, open an issue first, so we can agree on it before you
spend time on it.

1. Install Rust, and build with `cargo build --release`. The programs are then in
   `target\release`. Whole-system mode also needs `wintun.dll` 0.14.1 (amd64, from
   [wintun.net](https://www.wintun.net)) next to them.
2. Find the right crate in [the list below](#the-crates).
3. Make the change, with a test for it. Tests must not touch the real system: no real
   `%APPDATA%`, registry or routes.
4. Update [the guide](docs/guide.md) when something changes that users see.
5. Run the checks. All of them must pass:

   ```bash
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo deny check
   ```

   CI runs them again on the pull request, together with the server's checks on Linux.

Some rules that often matter:

- `unsafe` code is denied, except in six small files [listed in the guide](docs/guide.md#security).
- LinkFuse runs as administrator, but `%APPDATA%` and `%LOCALAPPDATA%` can be changed by any
  program. Read and write files there only through `safe_write` in `linkfuse-core`.
- Start Windows' own tools by their full path from `hardening::system_dir()`.
- Don't set a `RUSTFLAGS` variable of your own: it replaces the flags LinkFuse needs (`.cargo/config.toml`).
- `assets/icons` is generated, and a test compares it: `cargo run -p linkfuse-icongen`.
- Never add secrets, write access or `pull_request_target` to `ci.yml`: it runs code from anyone.
- Dependencies come only from crates.io, with a licence that `deny.toml` allows. Fewer is better.
- The text in the window and the documents is plain English in short sentences.

## The crates

| Crate | What it does |
|---|---|
| `linkfuse-core` | adapters, the choice of a link, health checks, data caps, settings, Windows calls |
| `linkfuse-proxy` | the SOCKS5 and HTTP proxies |
| `linkfuse-tun` | whole-system mode: Wintun, routes, DNS, and the PC's side of the tunnel |
| `linkfuse-engine` | starts and stops all of it; shared by the window and the command line |
| `linkfuse-gui`, `linkfuse-cli` | the window, and `linkfuse.exe` |
| `linkfuse-wire` | the tunnel protocol, shared by the PC and the server |
| `linkfuse-server` | the tunnel server (Linux only) |
| `linkfuse-icon`, `linkfuse-icongen` | draw the icons |

## Licence of your changes

Unless you say otherwise, anything you send in for LinkFuse is licensed under both the MIT
license and the Apache License 2.0, as the project is, without other conditions.
