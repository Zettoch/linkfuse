# Release checklist

Everything to do before a version goes into everyday use. The downloads are built only by
GitHub (`.github/workflows/release.yml`), never on a PC of ours: a program built here holds the
Windows user's folder name hundreds of times. While Smart App Control is on, a newly
built program can't run (and builds often fail) until Microsoft has cleared it, so steps 1–4 need
Smart App Control off.

## 1. Checks

```powershell
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo audit
# The server's own dependencies as built for Linux (the line above checks Windows only).
cargo deny --manifest-path crates/linkfuse-server/Cargo.toml --target aarch64-unknown-linux-gnu --exclude-dev check
```

If the server changed: `cargo clippy -p linkfuse-server --all-targets --target
aarch64-unknown-linux-gnu -- -D warnings` (needs `rustup target add aarch64-unknown-linux-gnu`).

Scan `git diff` for personal data (public IP addresses, names, e-mail addresses) before
committing.

## 2. Build

```powershell
cargo build --release
(Get-Item target\release\linkfuse-gui.exe).VersionInfo | Format-List ProductName, ProductVersion, FileDescription
(Get-Item target\release\linkfuse.exe).VersionInfo | Format-List ProductName, ProductVersion, FileDescription
```

Expected: ProductName `LinkFuse`, ProductVersion the version in `Cargo.toml`, FileDescription
`LinkFuse` and `LinkFuse command line`.

## 3. Install

Quit LinkFuse, double-click `scripts\install.cmd`, click Yes. The shortcuts on the desktop and in
the Start menu open LinkFuse with a UAC prompt.

## 4. Live tests

Both links connected (for example the home line and a phone with a daily cap). Read the log at
`%LOCALAPPDATA%\LinkFuse\linkfuse-gui.log`.

Every release:

- [ ] Start: both links UP, routes added in under 300 ms, the two public IPs differ.
- [ ] Quit: "LinkFuse stopped cleanly" in under 300 ms; no console window at start or quit.
- [ ] Phone unplugged for 15 s or more: noticed at once, a notification after about 3 s, the
      internet keeps working (a check every 0.5 s loses at most the request in flight), and a
      notification when it's back.
- [ ] No WARN or ERROR lines in the log that the test didn't cause on purpose.
- [ ] CPU, handles and threads stay flat over a few hours of normal use, and memory levels off
      (the window's private memory rises at first and settles, about 230 MB in the 0.3.0 test).
      To tell a leak from a high-water mark, repeat a load (many short connections, or a few
      big downloads) and check that each round adds nothing.

0.2.0:

- [ ] Fair weights (automatic weights on, *Save mobile data* off): 8 downloads at once over IPv4
      (`curl -4`), the home line gets at least 2 of the 8.
- [ ] *Save mobile data* on: 10 minutes of browsing and video leave the phone's count in
      `%APPDATA%\LinkFuse\usage.toml` almost unchanged; 8 downloads started at once all go over
      the home line; while a big download has filled the home line for 3 s or more, new
      connections go to the phone; they return to the home line when the download ends.
- [ ] Game mode with *Save mobile data* on: the *Game* mark stays on the home line, also during
      a download. The phone's card says "Data saver: used only while…".
- [ ] `linkfuse.exe list` and the routes still work (netsh is found through the system folder).
- [ ] Clean restart: change a setting in the tray while browsing; no "Failed to send session
      removal" afterwards, and no `ipstack` lines at all.
- [ ] The *Save mobile data* switch (Settings → Daily data caps, and the tray) is saved to
      `linkfuse.toml` with comments kept, and applied by the restart.
- [ ] Task Manager shows "LinkFuse"; Explorer's *Details* tab shows the version.
- [ ] No "Redirection Guard is not available" warning in the log.
- [ ] `scripts\uninstall.cmd`: removes the startup task, both shortcuts and the program folder;
      answering N keeps `%APPDATA%\LinkFuse`. Install again afterwards.

0.3.0:

- [ ] Cap follows the phone: with a cap set for the phone, quit LinkFuse, move the phone to
      another USB port (until Windows gives it a new name), start LinkFuse. The log says the cap
      moved, a notification says so, `linkfuse.toml` has the new name, the phone's card shows
      the cap with today's data use carried over, and the USB Ethernet adapter has no cap.
- [ ] And back: plug the phone into its first port again (its old name comes back). The cap
      and today's data use move back, the notification shows, and the day's total is not
      counted twice (compare the phone's card before and after).
- [ ] Unclear case: two caps for names that aren't connected and the phone without one: nothing
      moves, the Overview shows the warning.
- [ ] Previous log: after a restart of the window, `linkfuse-gui.prev.log` holds the last run.
- [ ] No `crash.log` after normal use.
- [ ] Watchdog (needs a test build, not part of a release): covered by the automatic tests
      `a_part_that_stops_is_noticed` and `the_watchdog_restarts_once_then_gives_up`.

## 5. Smart App Control

Submit both programs at <https://www.microsoft.com/en-us/wdsi/filesubmission> (Software
developer, product *Smart App Control*, *Incorrectly detected as malware/malicious*). Keep Smart
App Control off until Microsoft has cleared both; then switch it on and check that LinkFuse
still opens.

## 6. Trial run of the release workflow

After the merge into `master` (it runs only from there), with the version's section in
`CHANGELOG.md` still "(not released yet)":

```powershell
gh workflow run release.yml --ref master
gh run watch
gh run download --dir $env:TEMP\linkfuse-trial
```

Expected: every job green; the three archives in the artifacts. A trial run makes no release.
The Windows programs name no user folder but GitHub's (`runneradmin`;
`scripts\package-windows.ps1` refuses anything else). The x86_64 server package passes
`bash tests/docker/server-smoke/run.sh --package <file>`.

## 7. Tag, check the draft, publish

1. Add the date to the version's heading in `CHANGELOG.md`, commit, merge into `master`.
2. Tag `vX.Y.Z` on that commit and push the tag. The workflow stops if the tag isn't the version
   in `Cargo.toml`, isn't on `master`, or the changelog's section has no date. For the tag it
   makes a **draft** release with the three archives and `SHA256SUMS`.
3. Download each file of the draft and check it:

   ```powershell
   Get-FileHash <file>                                    # the same as in SHA256SUMS
   gh attestation verify <file> --repo Zettoch/linkfuse
   ```

4. Install the zip from the draft over the last version, and update a server with its package.
   Note what Windows asks, and fix the README where it says otherwise.
5. Publish the draft. Check that the files download without a login.

If a job fails on the tag: delete the draft (if there is one) and the tag, on GitHub and here
(`git push origin :refs/tags/vX.Y.Z`, `git tag -d vX.Y.Z`), fix it on `master`, and tag again.
