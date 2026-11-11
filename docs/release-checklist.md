# Release checklist

Everything to do before a version goes into everyday use. While Smart App Control is on, a newly
built program can't run (and builds often fail) until Microsoft has cleared it, so steps 1–4 need
Smart App Control off.

## 1. Checks

```powershell
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo audit
```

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
- [ ] CPU and memory stay flat over a few hours of normal use.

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

## 5. Smart App Control

Submit both programs at <https://www.microsoft.com/en-us/wdsi/filesubmission> (Software
developer, product *Smart App Control*, *Incorrectly detected as malware/malicious*). Keep Smart
App Control off until Microsoft has cleared both; then switch it on and check that LinkFuse
still opens.

## 6. Commit and tag

Add the date to `CHANGELOG.md`, commit, merge into `master`, tag `vX.Y.Z` and push.
