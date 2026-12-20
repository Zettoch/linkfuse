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

1. Build it as the [README](README.md#build) says.
2. Read [CLAUDE.md](CLAUDE.md). It was written for a coding assistant, but it is also the
   developer guide: the crates, the rules and the known traps.
3. Make the change, with a test for it. Tests must not touch the real system: no real
   `%APPDATA%`, registry or routes.
4. Update the README when something changes that users see.
5. Run the checks. All of them must pass:

   ```bash
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo deny check
   ```

   CI runs them again on the pull request, together with the server's checks on Linux.

Some rules that often matter:

- `unsafe` code is denied, except in a few small files listed in the README.
- Dependencies come only from crates.io, with a licence that `deny.toml` allows. Fewer is better.
- The text in the window and the documents is plain English in short sentences.

## Licence of your changes

Unless you say otherwise, anything you send in for LinkFuse is licensed under both the MIT
license and the Apache License 2.0, as the project is, without other conditions.
