//! `linkfuse` command-line app.
#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use linkfuse_core::hardening::is_elevated;
use linkfuse_core::metered::{self, CapReason};
use linkfuse_core::{Config, LinkTable, TunnelConfig, TunnelMode, iface, publicip};
use linkfuse_engine::logfile::{LogFile, LogWriter};
use linkfuse_engine::pairing::{check_server_address, check_server_key, fingerprint};
use linkfuse_engine::pairing_record::{self, PairingCheck, PairingRecord, PairingStore};
use linkfuse_engine::{
    ConfigSource, DEFAULT_LOG_FILTER, Engine, EngineOptions, Problem, Verdict, Watchdog, load_config, mode_text, paths, problem, settings,
    tunnel_key,
};
use linkfuse_wire::keys::PublicKey;
use std::io::{BufRead, Read as _, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "linkfuse", version, about = "Combine several internet connections (load-balancing proxy)")]
struct Cli {
    /// Config file (default: %APPDATA%\LinkFuse\linkfuse.toml if it exists)
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,
    /// If LinkFuse stops with an error, keep the window open until Enter is pressed
    /// (used by the desktop shortcut, so errors can be read)
    #[arg(long, global = true)]
    pause_on_error: bool,
    /// Write logs to %LOCALAPPDATA%\LinkFuse\linkfuse.log (new at each start, the previous one
    /// kept as linkfuse.prev.log; kept under 5 MiB) instead of the console
    #[arg(long, global = true)]
    log: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

/// Ways LinkFuse is asked to stop. On Windows this includes the console window being closed,
/// logging off and shutting down: Windows then gives the process about 5 seconds, which is
/// enough to save usage and remove the routes and adapter cleanly.
struct StopSignals {
    #[cfg(windows)]
    inner: (
        tokio::signal::windows::CtrlC,
        tokio::signal::windows::CtrlBreak,
        tokio::signal::windows::CtrlClose,
        tokio::signal::windows::CtrlLogoff,
        tokio::signal::windows::CtrlShutdown,
    ),
}

impl StopSignals {
    /// Register now, so a stop request that arrives early isn't missed.
    fn new() -> std::io::Result<Self> {
        #[cfg(windows)]
        {
            use tokio::signal::windows as w;
            Ok(Self { inner: (w::ctrl_c()?, w::ctrl_break()?, w::ctrl_close()?, w::ctrl_logoff()?, w::ctrl_shutdown()?) })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {})
        }
    }

    /// Wait for a stop request; returns what it was.
    async fn recv(&mut self) -> &'static str {
        #[cfg(windows)]
        {
            let (c, b, close, logoff, shutdown) = &mut self.inner;
            tokio::select! {
                _ = c.recv() => "Ctrl+C",
                _ = b.recv() => "Ctrl+Break",
                _ = close.recv() => "window closed",
                _ = logoff.recv() => "logging off",
                _ = shutdown.recv() => "shutting down",
            }
        }
        #[cfg(not(windows))]
        {
            let _ = tokio::signal::ctrl_c().await;
            "Ctrl+C"
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Show network adapters and which ones LinkFuse can use
    List {
        /// Also show adapters that are down or virtual
        #[arg(long)]
        all: bool,
    },
    /// Check each usable link: connect through it and show its public IP
    Test {
        /// Only test this adapter (name from `linkfuse list`)
        #[arg(long)]
        iface: Option<String>,
    },
    /// Start LinkFuse (logs to the console; the LinkFuse window shows live speeds)
    Run {
        /// SOCKS5 listen address on this computer (overrides config)
        #[arg(long)]
        socks: Option<SocketAddr>,
        /// HTTP proxy listen address on this computer (overrides config)
        #[arg(long)]
        http: Option<SocketAddr>,
        /// Whole-system mode: send every app's IPv4 internet traffic through LinkFuse via a
        /// virtual adapter (needs administrator rights and wintun.dll next to linkfuse.exe)
        #[arg(long)]
        system: bool,
    },
    /// Your tunnel server (an encrypted tunnel to a server of your own; whole-system mode only)
    Server {
        #[command(subcommand)]
        cmd: ServerCmd,
    },
    /// The tunnel to your server
    Tunnel {
        #[command(subcommand)]
        cmd: TunnelCmd,
    },
}

#[derive(Subcommand)]
enum ServerCmd {
    /// Pair this PC with your server: shows this PC's public key, then asks for the server's
    /// address and public key and saves them in the config file and the pairing record (needs
    /// a console started as administrator)
    Pair {
        /// Make a new key for this PC, also when the key file can't be read (the old file is
        /// kept as tunnel-key.bin.old). Give the server the new public key afterwards.
        #[arg(long)]
        new_key: bool,
    },
    /// Confirm the pairing in the config file (as after an update from 0.6): shows the server
    /// and its key's fingerprint and asks, then saves them in the pairing record (needs a
    /// console started as administrator)
    Confirm,
}

#[derive(Subcommand)]
enum TunnelCmd {
    /// Show the tunnel's settings and this PC's public key
    Status,
}


fn main() -> Result<()> {
    // First, before the runtime starts its threads: LinkFuse uses only the environment variables
    // it needs.
    let current_folder = linkfuse_core::hardening::clean_environment();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?
        .block_on(start(current_folder))
}

/// What goes into the log, and the line it starts with, if any. `rust_log` is the variable
/// `RUST_LOG`.
fn log_filter(rust_log: Option<&str>) -> (EnvFilter, Option<&'static str>) {
    let filter = rust_log.and_then(|text| EnvFilter::try_new(text).ok()).unwrap_or_else(|| DEFAULT_LOG_FILTER.into());
    (filter, rust_log.map(|_| "RUST_LOG is set: this log may name the addresses programs connect to"))
}

/// The program itself. `current_folder` says whether that folder is out of the DLL search; an error
/// goes to the log.
async fn start(current_folder: Result<(), String>) -> Result<()> {
    // Before touching any file: don't follow junctions that a non-administrator planted
    // (see `hardening`). Logged once the log is set up.
    let redirection_guard = linkfuse_core::hardening::enable_redirection_guard();
    let cli = Cli::parse();
    let (filter, first_line) = log_filter(std::env::var("RUST_LOG").ok().as_deref());
    // With --log, all logs go to the log file and the console stays clean.
    let log_file = if cli.log {
        paths::log_path().and_then(|p| {
            LogFile::create(&p).map_err(|e| eprintln!("warning: cannot write log file {}: {e}", p.display())).ok()
        })
    } else {
        None
    };
    // Written past the filter, which may leave out warnings.
    if let Some(line) = first_line {
        match &log_file {
            Some(file) => file.write(format!("{line}\n").as_bytes()),
            None => eprintln!("{line}"),
        }
    }
    match log_file {
        Some(file) => tracing_subscriber::fmt()
            .with_writer(move || LogWriter(std::sync::Arc::clone(&file)))
            .with_ansi(false)
            .with_env_filter(filter)
            .init(),
        None => tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            // Colour codes only on a real terminal, not in redirected log files.
            .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
            .with_env_filter(filter)
            .init(),
    }
    if let Err(e) = current_folder {
        tracing::warn!(error = %e, "Windows still looks for DLLs in the current folder too");
    }
    if let Err(e) = redirection_guard {
        tracing::warn!(error = %e, "Redirection Guard is not available on this version of Windows");
    }
    for problem in paths::problems() {
        tracing::warn!("{problem}");
    }
    // Crashes also go to crash.log, so they can be looked into after the window is closed.
    linkfuse_engine::crash::install(paths::crash_log_path(), "linkfuse");

    let pause_on_error = cli.pause_on_error;
    let result = async {
        let (cfg, source, note) = load_config(cli.config)?;
        if let Some(n) = note {
            eprintln!("{n}");
        }
        match cli.cmd {
            Cmd::List { all } => list(&cfg, all, &source),
            Cmd::Test { iface } => test(cfg, iface).await,
            Cmd::Run { socks, http, system } => run(cfg, &source, socks, http, system).await,
            Cmd::Server { cmd: ServerCmd::Pair { new_key } } => pair(source.path.clone(), new_key),
            Cmd::Server { cmd: ServerCmd::Confirm } => {
                let store = pairing_store()?;
                let stdin = std::io::stdin();
                let mut input = stdin.lock();
                // The record is kept for the file the engine reads: `source.path`.
                confirm(&cfg, source.path.as_deref(), &*store, &is_elevated, &mut input, &mut std::io::stdout())
            }
            Cmd::Tunnel { cmd: TunnelCmd::Status } => {
                tunnel_status(&cfg, source.path.as_deref());
                Ok(())
            }
        }
    }
    .await;
    if let Err(e) = &result
        && pause_on_error
    {
        eprintln!("\nError: {e:#}\n\nPress Enter to close this window.");
        let _ = std::io::stdin().read_line(&mut String::new());
    }
    result
}

fn opt<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map_or_else(|| "-".into(), |x| x.to_string())
}

fn list(cfg: &Config, all: bool, source: &ConfigSource) -> Result<()> {
    println!("Config: {source}\n");
    let ifaces = iface::list().context("listing network adapters")?;
    // Metered (from Windows) or phone tethering: a hint that the link may need a data cap.
    let (costs, costs_error) = match metered::costs() {
        Ok(c) => (c, None),
        Err(e) => (Default::default(), Some(e)),
    };
    let mut rows = vec![["NAME", "TYPE", "IPv4", "IPv6", "GATEWAY", "STATUS"].map(String::from)];
    for i in &ifaces {
        let status = if !i.is_usable() {
            if i.up { "no internet route" } else { "down" }
        } else if !cfg.links.allows(&i.name) {
            "excluded by config"
        } else {
            "USABLE"
        };
        if !all && status != "USABLE" {
            continue;
        }
        let gw = i.gateways.iter().find(|g| g.is_ipv4()).or(i.gateways.first());
        let note = match metered::reason(i, &costs).filter(|_| i.is_usable()) {
            Some(CapReason::Metered) => ", metered",
            Some(CapReason::Phone) => ", phone",
            None => "",
        };
        rows.push([
            truncate(&i.name, MAX_NAME_CHARS),
            i.kind.to_string(),
            opt(i.usable_v4()),
            opt(i.usable_v6()),
            opt(gw),
            format!("{status}{note}"),
        ]);
    }
    for line in columns(&rows) {
        println!("{line}");
    }
    if let Some(e) = costs_error {
        println!("Could not read Windows' metered flag: {e}");
    }
    let usable = ifaces.iter().filter(|i| i.is_usable() && cfg.links.allows(&i.name)).count();
    println!("\n{usable} usable link(s).{}", if all { "" } else { " Use --all to show every adapter." });
    if usable < 2 {
        println!("Tip: connect a second network (Ethernet, phone USB tethering, a USB Wi-Fi adapter) to combine links.");
    }
    // A cap only works if its name matches the adapter (Windows may rename an adapter when a
    // phone is plugged into a different USB port), so say clearly whether each one matched. While
    // LinkFuse runs, a missing phone's cap follows it to its new name when that's clear.
    let mut caps: Vec<_> = cfg.links.data_caps.iter().collect();
    caps.sort();
    for (name, mib_per_day) in caps {
        let found = ifaces.iter().any(|i| i.name.eq_ignore_ascii_case(name));
        println!(
            "Data cap: {name:?} = {mib_per_day} MiB/day{}",
            if found {
                ""
            } else {
                "  (NO adapter with this name right now. If it was your phone and only one phone without a cap \
                 is connected, LinkFuse moves the cap to it when it runs.)"
            }
        );
    }
    Ok(())
}

/// Longer adapter names are cut in `list`.
const MAX_NAME_CHARS: usize = 28;

/// Lines of a table whose columns are as wide as their widest cell (an IPv6 address can be up
/// to 39 characters), with two spaces between columns. The last column isn't padded.
fn columns<const N: usize>(rows: &[[String; N]]) -> Vec<String> {
    let mut widths = [0usize; N];
    for row in rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    rows.iter()
        .map(|row| {
            let mut line = String::new();
            for (col, (cell, w)) in row.iter().zip(widths).enumerate() {
                line.push_str(cell);
                if col + 1 < N {
                    line.extend(std::iter::repeat_n(' ', w - cell.chars().count() + 2));
                }
            }
            line
        })
        .collect()
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { s.chars().take(n - 1).chain(['…']).collect() }
}

async fn test(cfg: Config, only: Option<String>) -> Result<()> {
    let table = LinkTable::new(cfg);
    table.refresh().context("listing network adapters")?;
    let links: Vec<_> = table
        .links()
        .into_iter()
        .filter(|l| only.as_ref().is_none_or(|n| l.name.eq_ignore_ascii_case(n)))
        .collect();
    if links.is_empty() {
        bail!("no matching usable link. Run `linkfuse list --all` to see adapter names.");
    }
    let mut ok = 0;
    for link in &links {
        match publicip::lookup(link).await {
            Ok((ip, t)) => {
                ok += 1;
                link.set_public_ip(Some(ip));
                println!("{:<28} OK    public IP {ip:<16} connect {} ms", link.name, t.as_millis());
            }
            Err(e) => println!("{:<28} FAIL  {e}", link.name),
        }
    }
    println!("\n{ok}/{} link(s) working.", links.len());
    for w in publicip::shared_line_warnings(&table.snapshot()) {
        println!("\n{w}");
    }
    Ok(())
}

/// What to tell the user when LinkFuse can't start for a known reason.
fn hint(problem: &Problem) -> Option<String> {
    match problem {
        Problem::AlreadyRunning => {
            Some("LinkFuse is already running (look for its icon next to the clock). Quit it first.".into())
        }
        Problem::NeedsAdmin => Some("Run the terminal as administrator and try again.".into()),
        Problem::PortInUse(addr) => Some(format!(
            "Something else is using {addr}: another LinkFuse, or another program. Quit it, or choose other \
             ports with --socks / --http."
        )),
        Problem::Other => None,
    }
}

async fn run(
    mut cfg: Config,
    source: &ConfigSource,
    socks: Option<SocketAddr>,
    http: Option<SocketAddr>,
    system: bool,
) -> Result<()> {
    if let Some(a) = socks {
        cfg.proxy.socks_listen = a.to_string();
    }
    if let Some(a) = http {
        cfg.proxy.http_listen = a.to_string();
    }
    // Registered first, so closing the window even during startup is handled cleanly.
    let mut stop = StopSignals::new().context("listening for stop requests")?;
    let opts = EngineOptions::with_user_files(system, source);
    let mut engine = match Engine::start(cfg.clone(), source.to_string(), opts.clone()).await {
        Ok(e) => e,
        Err(e) => {
            return Err(match hint(&problem(&e)) {
                Some(h) => anyhow::anyhow!("{e:#}\n\n{h}"),
                None => e,
            });
        }
    };
    println!(
        "LinkFuse is running   ({})\nConfig: {source}\n{}{}\nPress Ctrl+C or close this window to stop. \
         The LinkFuse window (linkfuse-gui.exe) shows live speeds.\n",
        engine.listening().join(", "),
        mode_text(&cfg, system),
        if system && cfg.game.enabled { "\nGame mode: ON - game traffic uses the lowest-latency link" } else { "" },
    );
    // Watchdog: if a part of LinkFuse stops, restart it once; a second failure soon after stops it.
    let mut watchdog = Watchdog::default();
    let mut check = tokio::time::interval(Duration::from_secs(1));
    let mut host_notice = None;
    let reason = loop {
        tokio::select! {
            reason = stop.recv() => break reason,
            _ = check.tick() => {
                let notice = engine.host_notice();
                if notice != host_notice {
                    if let Some(text) = &notice {
                        println!("Note: {text}\n");
                    }
                    host_notice = notice;
                }
                let Some(part) = engine.stopped_task() else { continue };
                tracing::error!(part, "a part of LinkFuse stopped working");
                match watchdog.failed(Instant::now()) {
                    Verdict::Restart => {
                        engine.stop("a part of it stopped working");
                        engine = Engine::start(cfg.clone(), source.to_string(), opts.clone()).await.context("restarting LinkFuse")?;
                        eprintln!("LinkFuse restarted itself: a part of it ({part}) stopped working. The log has the details.");
                    }
                    Verdict::GiveUp => {
                        engine.stop("a part of it stopped working again");
                        bail!(
                            "a part of LinkFuse ({part}) stopped working again soon after it restarted itself. The log \
                             and crash.log (in %LOCALAPPDATA%\\LinkFuse) have the details."
                        );
                    }
                }
            }
        }
    };
    // Orderly shutdown (also when the window is closed: Windows allows ~5 s for this): saves
    // usage, removes routes and adapter. Only logged from here on: the console may be gone.
    engine.stop(reason);
    Ok(())
}

/// The longest answer `server pair` reads from one line.
const MAX_ANSWER: usize = 512;

/// What `server pair` and `server confirm` say without administrator rights.
const NEEDS_ADMIN_TEXT: &str = "Run this in a console started as administrator. Only an administrator can pair this PC, \
                                so other programs can't change the tunnel's server. Nothing was saved.";

/// Where the pairing records are kept.
fn pairing_store() -> Result<std::sync::Arc<dyn PairingStore>> {
    linkfuse_engine::user_pairing_store().context("there is no place for the pairing record on this system")
}

/// `linkfuse server pair`: makes this PC's key if needed, shows its public key, asks for the
/// server's address and key, and saves them in the config file and the pairing record.
fn pair(cfg_path: Option<PathBuf>, new_key: bool) -> Result<()> {
    let key_path = paths::tunnel_key_path().context("APPDATA is not set to a plain full path, so there is no place for the key")?;
    // The file the engine reads at the next start: the one given, or the default one.
    let cfg_path = cfg_path.or_else(paths::config_path).context("APPDATA is not set to a plain full path, so there is no config file")?;
    let store = pairing_store()?;
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    pair_with(&cfg_path, &key_path, new_key, &*store, &is_elevated, &mut input, &mut std::io::stdout())
}

/// [`pair`] with its files, the record store, the administrator check, and the console given.
/// Nothing is made or saved without administrator rights. The config file is saved first,
/// then the record.
fn pair_with(
    cfg_path: &Path,
    key_path: &Path,
    new_key: bool,
    store: &dyn PairingStore,
    elevated: &dyn Fn() -> bool,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<()> {
    if !elevated() {
        bail!(NEEDS_ADMIN_TEXT);
    }
    let had_file = std::fs::symlink_metadata(key_path).is_ok();
    let pair = if new_key { tunnel_key::replace_key(key_path) } else { tunnel_key::load_or_create_key(key_path) }?;
    if new_key && had_file {
        writeln!(out, "Made a new key for this PC. The old key file is kept as {}.", tunnel_key::old_path(key_path).display())?;
    }
    writeln!(out, "{}", give_key_text(&pair.public))?;
    let own = pair.public;
    drop(pair);
    let server = ask(input, out, "Server address (ip or ip:port, port 443 if left out): ", check_server_address)?;
    let server_key = ask(input, out, "Server's public key (from its install script): ", |t| check_server_key(t, &own))?;
    let cfg = save_pair(cfg_path, server, &server_key)?;
    store
        .write(cfg_path, &PairingRecord { server, server_key })
        .map_err(|e| record_not_saved(e, &format!("saved in {}, but ", cfg_path.display())))?;
    writeln!(out, "\n{}", paired_text(&cfg, cfg_path))?;
    Ok(())
}

/// The error when the pairing record can't be saved, with what helps. `lead`: what goes before it.
fn record_not_saved(e: std::io::Error, lead: &str) -> anyhow::Error {
    // Pairing again can't work until the Windows user is found. For every other error it is
    // right; confirming isn't, when the record is damaged or holds another server.
    let next = pairing_record::unknown_user_advice(&e.to_string())
        .unwrap_or("Pair again with `linkfuse server pair` in a console started as administrator");
    anyhow::Error::new(e)
        .context(format!("{lead}the pairing record could not be saved, so the tunnel stays off. {next}"))
}

/// The pairing as `server pair` and `server confirm` show it: the address and a short
/// fingerprint of the key.
fn record_text(record: &PairingRecord) -> String {
    format!("  Server:      {}\n  Server key:  {}", record.server, fingerprint(&record.server_key))
}

/// `linkfuse server confirm`: shows the pairing in the config file at `cfg_path` (the one
/// the engine reads, by its full path) and, once the user agrees, saves it in the pairing
/// record. It always asks: Enter, any other answer or closed input is no. Only a pairing
/// without a record is confirmed, so it only asks then: a record with another server or key
/// means the pairing was changed outside LinkFuse, and needs pairing again. So does a config
/// file without a record when this Windows user confirmed another one (the settings may have
/// been copied by another program).
fn confirm(
    cfg: &Config,
    cfg_path: Option<&Path>,
    store: &dyn PairingStore,
    elevated: &dyn Fn() -> bool,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<()> {
    let Some(path) = cfg_path else {
        writeln!(out, "There is no config file, so there is no pairing to confirm.")?;
        return Ok(());
    };
    let full = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let path = full.as_path();
    let t = &cfg.tunnel;
    if t.server.is_none() && t.server_key.is_none() {
        writeln!(out, "{} has no tunnel pairing, so there is nothing to confirm.", path.display())?;
        return Ok(());
    }
    let Some(own) = PairingRecord::from_config(t) else {
        bail!(
            "the pairing in {} isn't complete, or its server key isn't valid. Pair again with `linkfuse server pair`",
            path.display()
        );
    };
    let looked_up = pairing_record::look_up(store, path, t).context("reading the pairing record")?;
    match looked_up {
        (PairingCheck::Confirmed, _) => {
            writeln!(out, "The pairing in {} is already confirmed:\n{}", path.display(), record_text(&own))?;
            return Ok(());
        }
        (PairingCheck::Changed, Some(record)) => bail!(
            "the pairing in {} is not the one in the pairing record: it was changed outside LinkFuse.\n\
             In the config file:\n{}\nIn the record:\n{}\nNothing was saved. If the config file is right, pair \
             again with `linkfuse server pair`",
            path.display(),
            record_text(&own),
            record_text(&record),
        ),
        (PairingCheck::OtherFile { path: other }, _) => bail!(
            "{} ({}), not for {}. Don't confirm this one unless you moved your settings. Nothing was saved. If you \
             moved them, pair again with `linkfuse server pair`",
            pairing_record::OTHER_FILE_LEAD,
            other.display(),
            path.display(),
        ),
        _ => {}
    }
    if !elevated() {
        bail!(NEEDS_ADMIN_TEXT);
    }
    writeln!(out, "The pairing in {}:\n{}", path.display(), record_text(&own))?;
    write!(out, "Only confirm a pairing you made yourself. Confirm? (y/N): ")?;
    out.flush()?;
    let answer = read_answer(input).context("reading the answer; nothing was saved")?;
    if !answer.is_some_and(|a| a.eq_ignore_ascii_case("y") || a.eq_ignore_ascii_case("yes")) {
        bail!("not confirmed: nothing was saved");
    }
    store.write(path, &own).map_err(|e| record_not_saved(e, ""))?;
    writeln!(
        out,
        "Confirmed. The tunnel starts with the next whole-system run (linkfuse run --system, or the LinkFuse window)."
    )?;
    Ok(())
}

/// `linkfuse tunnel status`. `cfg_path`: the config file `cfg` came from.
fn tunnel_status(cfg: &Config, cfg_path: Option<&Path>) {
    let key = match paths::tunnel_key_path() {
        None => KeyState::Unusable("APPDATA is not set to a plain full path".into()),
        Some(p) => match tunnel_key::load_key(&p) {
            Ok(None) => KeyState::Missing,
            Ok(Some(pair)) => KeyState::Loaded(pair.public),
            Err(e) => KeyState::Unusable(e.to_string()),
        },
    };
    let store = linkfuse_engine::user_pairing_store();
    println!("{}", status_text(&cfg.tunnel, &key, &record_state(&cfg.tunnel, cfg_path, store.as_deref())));
}

/// What `tunnel status` says about the pairing record.
fn record_state(t: &TunnelConfig, cfg_path: Option<&Path>, store: Option<&dyn PairingStore>) -> String {
    if !t.is_paired() {
        return "-".into();
    }
    let (Some(path), Some(store)) = (cfg_path, store) else {
        return "missing (there is no place for it)".into();
    };
    match pairing_record::look_up(store, path, t) {
        Err(e) => format!("can't be read: {e}"),
        Ok((found, _)) => match found {
            PairingCheck::Confirmed => "confirmed".into(),
            PairingCheck::Missing => {
                "missing: the tunnel stays off. Run `linkfuse server confirm` as administrator".into()
            }
            PairingCheck::Changed => {
                "doesn't match: the pairing was changed outside LinkFuse, so the tunnel stays off. Pair again".into()
            }
            PairingCheck::OtherFile { path } => format!(
                "missing: the tunnel stays off. {} ({}). Don't confirm this one unless you moved your settings",
                pairing_record::OTHER_FILE_LEAD,
                path.display()
            ),
        },
    }
}

/// One answer from `input`, trimmed. `None` at the end of input. A line longer than
/// [`MAX_ANSWER`] bytes is an error.
fn read_answer(input: &mut impl BufRead) -> std::io::Result<Option<String>> {
    let mut line = String::new();
    // Room for the answer, a CR LF line end, and one byte more to notice a longer line.
    let n = input.by_ref().take(MAX_ANSWER as u64 + 3).read_line(&mut line)?;
    if n == 0 {
        return Ok(None);
    }
    if line.trim_end_matches(['\r', '\n']).len() > MAX_ANSWER {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("the answer is longer than {MAX_ANSWER} characters"),
        ));
    }
    Ok(Some(line.trim().to_string()))
}

/// Shows `prompt` and reads answers until `check` takes one. The end of input (or Ctrl+C,
/// which ends the program) stops with nothing saved.
fn ask<T>(
    input: &mut impl BufRead,
    out: &mut impl Write,
    prompt: &str,
    check: impl Fn(&str) -> Result<T, String>,
) -> Result<T> {
    loop {
        write!(out, "{prompt}")?;
        out.flush()?;
        let Some(answer) = read_answer(input).context("reading the answer; nothing was saved")? else {
            bail!("no answer: stopped, nothing was saved");
        };
        match check(&answer) {
            Ok(v) => return Ok(v),
            Err(why) => writeln!(out, "  {why}. Try again, or press Ctrl+C to stop.")?,
        }
    }
}

/// Saves the server's address and key in the config file at `path` (created if missing). The
/// first pairing also sets mode `all_except` and the suggested direct domains.
fn save_pair(path: &Path, server: SocketAddr, server_key: &PublicKey) -> Result<Config> {
    settings::save_pairing(path, server, &server_key.to_base64()).with_context(|| format!("saving {}", path.display()))
}

/// What `server pair` shows first: this PC's public key and the commands that give it to the
/// server.
fn give_key_text(public: &PublicKey) -> String {
    let key = public.to_base64();
    format!(
        "This PC's public key:\n\n    {key}\n\nOn the server, run:\n\n    sudo linkfuse-server set-client {key}\n    \
         sudo systemctl restart linkfuse-server\n"
    )
}

/// What `server pair` tells the user after saving.
fn paired_text(cfg: &Config, path: &Path) -> String {
    let t = &cfg.tunnel;
    let key = t.server_key.as_deref().and_then(|k| PublicKey::from_base64(k).ok());
    format!(
        "Saved in {} and in the pairing record:\n  Server:      {}\n  Server key:  {}\n  Mode:        {}\nThe \
         tunnel starts with the next whole-system run (linkfuse run --system, or the LinkFuse window). Proxy mode \
         doesn't use it.",
        path.display(),
        opt(t.server),
        key.map_or_else(|| "-".into(), |k| fingerprint(&k)),
        t.mode.as_str(),
    )
}

/// What `tunnel status` knows about this PC's key.
enum KeyState {
    /// No key file yet.
    Missing,
    /// The key file loads; its public key.
    Loaded(PublicKey),
    /// The key file can't be used; why.
    Unusable(String),
}

/// The text of `linkfuse tunnel status`. `record`: what [`record_state`] says. Never contains
/// the private key (it isn't given).
fn status_text(t: &TunnelConfig, key: &KeyState, record: &str) -> String {
    let mode = if t.mode != TunnelMode::Off && !t.is_paired() {
        format!("{} (off until a server and its key are set)", t.mode.as_str())
    } else {
        t.mode.as_str().to_string()
    };
    let server_key = match &t.server_key {
        Some(k) => PublicKey::from_base64(k).map_or_else(|_| "not valid".into(), |k| fingerprint(&k)),
        None => "not set".into(),
    };
    let (pc_key, pc_public) = match key {
        KeyState::Missing => ("missing (`linkfuse server pair` makes it)".to_string(), "-".to_string()),
        KeyState::Loaded(public) => ("found, loads".to_string(), public.to_base64()),
        KeyState::Unusable(why) => (format!("can't be used: {why}"), "-".to_string()),
    };
    let server = t.server.map_or_else(|| "not set".into(), |a| a.to_string());
    let mut text = format!(
        "Mode:                  {mode}\nServer:                {server}\nServer key:            {server_key}\n\
         Pairing record:        {record}\nThis PC's key:         {pc_key}\nThis PC's public key:  {pc_public}\n\
         The tunnel runs only in whole-system mode."
    );
    if !t.is_paired() {
        text.push_str("\nTo pair with your server, run `linkfuse server pair`.");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(cells: [&str; 3]) -> [String; 3] {
        cells.map(String::from)
    }

    #[test]
    fn rust_log_is_used_and_said() {
        let default = EnvFilter::from(DEFAULT_LOG_FILTER).to_string();
        let shown = |rust_log| {
            let (filter, line) = log_filter(rust_log);
            (filter.to_string(), line)
        };
        const LINE: &str = "RUST_LOG is set: this log may name the addresses programs connect to";
        assert_eq!(shown(None), (default.clone(), None));
        assert_eq!(shown(Some("debug")), ("debug".into(), Some(LINE)));
        // One that can't be read changes nothing, but it is set.
        assert_eq!(shown(Some("=nonsense=")), (default, Some(LINE)));
    }

    #[test]
    fn columns_fit_the_widest_cell() {
        let v6 = "2001:db8:1234:5678:9abc:def0:1234:5678";
        let lines = columns(&[row(["NAME", "IPv6", "STATUS"]), row(["Ethernet 4", v6, "USABLE"]), row(["Wi-Fi", "-", "down"])]);
        assert_eq!(lines[0], format!("NAME        IPv6{}  STATUS", " ".repeat(v6.len() - 4)));
        assert_eq!(lines[1], format!("Ethernet 4  {v6}  USABLE"));
        assert_eq!(lines[2], format!("Wi-Fi       -{}  down", " ".repeat(v6.len() - 1)));
    }

    #[test]
    fn the_last_column_is_not_padded_and_names_are_cut() {
        let lines = columns(&[row(["a", "b", "STATUS"]), row(["aaa", "b", "USABLE, metered"])]);
        assert_eq!(lines, ["a    b  STATUS", "aaa  b  USABLE, metered"]);
        let name = truncate("A very long adapter name that goes on and on", MAX_NAME_CHARS);
        assert_eq!(name.chars().count(), MAX_NAME_CHARS);
        assert!(name.ends_with('…'));
    }

    use linkfuse_core::TunnelMode;
    use linkfuse_wire::keys::StaticKeypair;
    use std::io::Cursor;

    fn tmp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("linkfuse-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn pair_validates_server_key_and_address() {
        // Addresses: ip, ip:port, whitespace around; the port defaults to 443.
        assert_eq!(check_server_address("203.0.113.7"), Ok("203.0.113.7:443".parse().expect("addr")));
        assert_eq!(check_server_address("  203.0.113.7:51820 \r"), Ok("203.0.113.7:51820".parse().expect("addr")));
        for bad in ["", "   ", "server.example.com", "2001:db8::1", "[2001:db8::1]:443", "203.0.113.7:0", "0.0.0.0",
            "203.0.113.7:99999", "1.2.3"]
        {
            assert!(check_server_address(bad).is_err(), "accepted {bad:?}");
        }
        assert!(check_server_address("2001:db8::1").expect_err("v6").contains("IPv4"));

        let own = StaticKeypair::from_private([3; 32]).public;
        let server = StaticKeypair::from_private([4; 32]).public;
        let text = server.to_base64();
        assert_eq!(check_server_key(&text, &own), Ok(server));
        assert_eq!(check_server_key(&format!("  {text}\r\n"), &own), Ok(server));
        let short = &text[..40];
        assert!(check_server_key(short, &own).expect_err("short").contains("44 characters"));
        assert!(check_server_key("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw==", &own).is_err());
        assert!(check_server_key(&format!("!{}", &text[1..]), &own).expect_err("not base64").contains("base64"));
        assert!(check_server_key("", &own).expect_err("empty").contains("no key"));
        assert!(check_server_key("not a key at all", &own).is_err());
        let inner = format!("{} {}", &text[..20], &text[20..]);
        assert!(check_server_key(&inner, &own).is_err());
        // Pasting this PC's own key by mistake.
        assert!(check_server_key(&own.to_base64(), &own).expect_err("own").contains("this PC's own"));
    }

    #[test]
    fn answers_are_bounded_and_eof_aborts() {
        let mut input = Cursor::new(b"  first \r\nsecond\n".to_vec());
        assert_eq!(read_answer(&mut input).expect("read").as_deref(), Some("first"));
        assert_eq!(read_answer(&mut input).expect("read").as_deref(), Some("second"));
        assert_eq!(read_answer(&mut input).expect("read"), None);
        let long = format!("{}\nnext\n", "x".repeat(MAX_ANSWER + 1));
        let mut input = Cursor::new(long.into_bytes());
        assert!(read_answer(&mut input).is_err());
        let longest = format!("{}\r\nnext\n", "x".repeat(MAX_ANSWER));
        let mut input = Cursor::new(longest.into_bytes());
        assert_eq!(read_answer(&mut input).expect("fits").map(|a| a.len()), Some(MAX_ANSWER));
        assert_eq!(read_answer(&mut input).expect("read").as_deref(), Some("next"));
        // An answer without a final newline still counts.
        assert_eq!(read_answer(&mut Cursor::new(b"last".to_vec())).expect("read").as_deref(), Some("last"));

        // `ask` asks again after a bad answer, and EOF aborts.
        let mut out = Vec::new();
        let mut input = Cursor::new(b"nope\n203.0.113.7\n".to_vec());
        let addr = ask(&mut input, &mut out, "Server address: ", check_server_address).expect("asked");
        assert_eq!(addr, "203.0.113.7:443".parse().expect("addr"));
        let shown = String::from_utf8(out).expect("utf-8");
        assert_eq!(shown.matches("Server address: ").count(), 2, "{shown}");
        let mut input = Cursor::new(b"nope\n".to_vec());
        let err = ask(&mut input, &mut Vec::new(), "Server address: ", check_server_address).expect_err("eof");
        assert!(err.to_string().contains("nothing was saved"), "{err}");
    }

    #[test]
    fn pair_plan_writes_config() {
        let dir = tmp_dir("pair");
        let path = dir.join("linkfuse.toml");
        let pc = StaticKeypair::generate();
        let server_key = StaticKeypair::from_private([4; 32]).public;
        let addr: SocketAddr = "203.0.113.7:443".parse().expect("addr");
        let cfg = save_pair(&path, addr, &server_key).expect("saved");
        assert_eq!(cfg.tunnel.server, Some(addr));
        assert_eq!(cfg.tunnel.server_key.as_deref(), Some(server_key.to_base64().as_str()));
        // First pairing: all_except and the suggested direct domains.
        assert_eq!(cfg.tunnel.mode, TunnelMode::AllExcept);
        assert!(cfg.tunnel.domains.iter().any(|d| d == "klikbca.com"));
        let file = std::fs::read_to_string(&path).expect("file");
        assert!(!file.contains(pc.private_to_base64().as_str()));
        assert_eq!(Config::load(&path).expect("loads").tunnel, cfg.tunnel);

        let text = paired_text(&cfg, &path);
        assert!(text.contains("203.0.113.7:443"), "{text}");
        assert!(text.contains("all_except"), "{text}");
        assert!(text.contains("whole-system"), "{text}");
        assert!(text.contains(&path.display().to_string()), "{text}");

        // Pairing again keeps the mode the user chose.
        std::fs::write(&path, file.replace("mode = \"all_except\"", "mode = \"only_listed\"")).expect("write");
        let other = StaticKeypair::from_private([5; 32]).public;
        let cfg = save_pair(&path, "203.0.113.8:5000".parse().expect("addr"), &other).expect("saved");
        assert_eq!(cfg.tunnel.mode, TunnelMode::OnlyListed);
        assert_eq!(cfg.tunnel.server_key.as_deref(), Some(other.to_base64().as_str()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_text_lists_the_fields() {
        let pc = StaticKeypair::from_private([0x42; 32]);
        let server = StaticKeypair::from_private([4; 32]).public;
        let mut cfg = Config::default();
        let unpaired = status_text(&cfg.tunnel, &KeyState::Missing, "-");
        assert!(unpaired.contains("Mode:") && unpaired.contains("off"), "{unpaired}");
        assert!(unpaired.contains("Server:") && unpaired.contains("not set"), "{unpaired}");
        assert!(unpaired.contains("linkfuse server pair"), "{unpaired}");

        cfg.tunnel.mode = TunnelMode::AllExcept;
        cfg.tunnel.server = Some("203.0.113.7:443".parse().expect("addr"));
        cfg.tunnel.server_key = Some(server.to_base64());
        let text = status_text(&cfg.tunnel, &KeyState::Loaded(pc.public), "-");
        for want in ["Mode:", "all_except", "Server:", "203.0.113.7:443", "Server key:", &fingerprint(&server),
            "This PC's key:", "This PC's public key:", &pc.public.to_base64()]
        {
            assert!(text.contains(want), "{want:?} missing in {text}");
        }
        // Only a short fingerprint of the server's key.
        assert!(!text.contains(&server.to_base64()), "{text}");
        // Never the private key, in any form.
        let private = pc.private_to_bytes();
        let hex: String = private.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!text.contains(pc.private_to_base64().as_str()), "{text}");
        assert!(!text.contains(&hex), "{text}");

        let bad = status_text(&cfg.tunnel, &KeyState::Unusable("the file is damaged".into()), "-");
        assert!(bad.contains("the file is damaged"), "{bad}");
        // Paired, but mode off.
        cfg.tunnel.mode = TunnelMode::Off;
        assert!(status_text(&cfg.tunnel, &KeyState::Loaded(pc.public), "-").contains("off"));
        // A mode without a server: says it stays off.
        cfg.tunnel.mode = TunnelMode::All;
        cfg.tunnel.server = None;
        let half = status_text(&cfg.tunnel, &KeyState::Loaded(pc.public), "-");
        assert!(half.contains("off until"), "{half}");
    }
}

#[cfg(test)]
mod extra_tests {
    use super::*;
    use linkfuse_wire::keys::StaticKeypair;
    use std::io::Cursor;

    fn tmp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("linkfuse-cli-x-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn server_address_forms() {
        let ok = |t: &str| check_server_address(t).map(|a| a.to_string());
        assert_eq!(ok("203.0.113.4").as_deref(), Ok("203.0.113.4:443"));
        assert_eq!(ok("203.0.113.4:1").as_deref(), Ok("203.0.113.4:1"));
        assert_eq!(ok("203.0.113.4:65535").as_deref(), Ok("203.0.113.4:65535"));
        assert_eq!(ok("\t203.0.113.4:8443\n").as_deref(), Ok("203.0.113.4:8443"));
        for bad in [
            "203.0.113.4:0", "203.0.113.4:65536", "203.0.113.4:", "203.0.113.4:-1", "203.0.113.4:+80",
            "203.0.113.4:80:80", ":443", "203.0.113.4 junk", "203.0.113.4:80 junk", "203.0.113.4 80",
            "203.0.113.4 : 80", "203.0.113.4,", "203.0.113.4;", "203.0.113.4/32",
            "http://203.0.113.4", "203.0.113.4\0", "::1", "[::1]:443", "::ffff:203.0.113.4", "[::ffff:203.0.113.4]:443",
            "localhost", "localhost:443", "example.com:443", "203.0.113", "203.0.113.4.5", "256.1.1.1",
            "0.0.0.0", "0.0.0.0:443", "224.0.0.1", "255.255.255.255", "\u{ff12}03.0.113.4", "203.0.113.4\u{a0}x",
        ] {
            assert!(check_server_address(bad).is_err(), "accepted {bad:?}");
        }
        for odd in ["\u{feff}203.0.113.4", "203.0.113.4\u{200b}", &"9".repeat(10_000)] {
            let _ = check_server_address(odd);
        }
    }

    #[test]
    fn server_key_forms() {
        let own = StaticKeypair::from_private([3; 32]).public;
        let server = StaticKeypair::from_private([4; 32]).public;
        let text = server.to_base64();
        assert_eq!(text.len(), 44);
        assert_eq!(check_server_key(&format!("\t{text}  "), &own), Ok(server));
        for n in [1usize, 10, 43] {
            let e = check_server_key(&text[..n], &own).expect_err("short");
            assert!(e.contains("44"), "{e}");
        }
        let long = format!("{text}A");
        assert!(check_server_key(&long, &own).expect_err("long").contains("44"));
        assert!(check_server_key(&"A".repeat(100_000), &own).is_err());
        for c in ['!', ' ', '\n', '-', '_', '*', '\u{e9}', '\0'] {
            let mut chars: Vec<char> = text.chars().collect();
            chars[5] = c;
            let bad: String = chars.into_iter().collect();
            assert!(check_server_key(&bad, &own).is_err(), "accepted {c:?}");
        }
        let wrapped = format!("{}\n{}", &text[..22], &text[22..]);
        assert!(check_server_key(&wrapped, &own).is_err());
        assert!(check_server_key(text.trim_end_matches('='), &own).is_err());
        let wide = "\u{e9}".repeat(44);
        assert!(check_server_key(&wide, &own).is_err());
        let wide = "\u{e9}".repeat(30);
        assert!(!check_server_key(&wide, &own).expect_err("wide").is_empty());
        assert!(check_server_key(&format!(" {}\r\n", own.to_base64()), &own).expect_err("own").contains("own"));
    }

    #[test]
    fn answer_longer_than_the_limit_is_an_error_at_each_prompt() {
        for len in [MAX_ANSWER + 1, MAX_ANSWER + 2, MAX_ANSWER + 3, MAX_ANSWER + 4, 100_000] {
            let mut out = Vec::new();
            let mut input = Cursor::new(format!("{}\n", "a".repeat(len)).into_bytes());
            let err = ask(&mut input, &mut out, "Q: ", |t| Ok::<_, String>(t.to_string())).expect_err("too long");
            assert!(err.to_string().contains("nothing was saved"), "{len}: {err:#}");
        }
        let mut input = Cursor::new(format!("{}x\n", " ".repeat(MAX_ANSWER + 10)).into_bytes());
        assert!(read_answer(&mut input).is_err());
        let mut input = Cursor::new(format!("{}\r\n", "a".repeat(MAX_ANSWER)).into_bytes());
        assert_eq!(read_answer(&mut input).expect("ok").map(|a| a.len()), Some(MAX_ANSWER));
        let mut input = Cursor::new(vec![0xFF, 0xFE, b'\n']);
        assert!(read_answer(&mut input).is_err());
        let mut input = Cursor::new(format!("{}\n", "\u{e9}".repeat(MAX_ANSWER)).into_bytes());
        assert!(read_answer(&mut input).is_err());
    }

    #[test]
    fn eof_at_each_prompt_saves_nothing() {
        let dir = tmp_dir("eof");
        let path = dir.join("linkfuse.toml");
        let own = StaticKeypair::from_private([3; 32]).public;
        let server_key = StaticKeypair::from_private([4; 32]).public.to_base64();
        for script in ["", "   ", "203.0.113.4", "bad\n", "203.0.113.4\n", "203.0.113.4\nbad\n", "203.0.113.4\n\n"] {
            let mut input = Cursor::new(script.as_bytes().to_vec());
            let mut out = Vec::new();
            let flow = (|| -> Result<()> {
                let server = ask(&mut input, &mut out, "A: ", check_server_address)?;
                let key = ask(&mut input, &mut out, "K: ", |t| check_server_key(t, &own))?;
                save_pair(&path, server, &key)?;
                Ok(())
            })();
            let err = flow.expect_err(script);
            assert!(err.to_string().contains("nothing was saved"), "{script:?}: {err:#}");
            assert!(!path.exists(), "{script:?}: wrote the config");
        }
        let mut input = Cursor::new(format!("203.0.113.4\n{server_key}\n").into_bytes());
        let mut out = Vec::new();
        let server = ask(&mut input, &mut out, "A: ", check_server_address).expect("a");
        let key = ask(&mut input, &mut out, "K: ", |t| check_server_key(t, &own)).expect("k");
        save_pair(&path, server, &key).expect("saved");
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repeated_bad_answers_repeat_the_prompt() {
        let mut input = Cursor::new(b"a\nb\nc\n203.0.113.4:80\n".to_vec());
        let mut out = Vec::new();
        let addr = ask(&mut input, &mut out, "A: ", check_server_address).expect("a");
        assert_eq!(addr.port(), 80);
        let shown = String::from_utf8(out).expect("utf-8");
        assert_eq!(shown.matches("A: ").count(), 4);
        assert_eq!(shown.matches("Try again").count(), 3);
    }

    #[test]
    fn pairing_keeps_the_mode_list_and_comments() {
        let dir = tmp_dir("keep");
        let path = dir.join("linkfuse.toml");
        let k1 = StaticKeypair::from_private([4; 32]).public;
        let k2 = StaticKeypair::from_private([5; 32]).public;
        std::fs::write(&path, "# my notes\n[tunnel]\nmode = \"only_listed\"\ndomains = [\"example.org\"]\n")
            .expect("write");
        let cfg = save_pair(&path, "203.0.113.4:443".parse().expect("a"), &k1).expect("saved");
        assert_eq!(cfg.tunnel.mode, TunnelMode::OnlyListed);
        assert_eq!(cfg.tunnel.domains, vec!["example.org".to_string()]);
        let text = std::fs::read_to_string(&path).expect("file");
        assert!(text.contains("# my notes"), "{text}");
        assert!(path.with_extension("toml.bak").exists());
        let cfg = save_pair(&path, "198.51.100.8:9".parse().expect("a"), &k2).expect("saved");
        assert_eq!(cfg.tunnel.mode, TunnelMode::OnlyListed);
        assert_eq!(cfg.tunnel.domains, vec!["example.org".to_string()]);
        assert_eq!(cfg.tunnel.server, Some("198.51.100.8:9".parse().expect("a")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pairing_into_an_unreadable_config_fails_and_keeps_the_file() {
        let dir = tmp_dir("badcfg");
        let path = dir.join("linkfuse.toml");
        std::fs::write(&path, "this is [not toml").expect("write");
        let k = StaticKeypair::from_private([4; 32]).public;
        assert!(save_pair(&path, "203.0.113.4:443".parse().expect("a"), &k).is_err());
        assert_eq!(std::fs::read_to_string(&path).expect("file"), "this is [not toml");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_and_paired_text_show_only_a_short_fingerprint() {
        let pc = StaticKeypair::from_private([0x42; 32]);
        let server = StaticKeypair::from_private([4; 32]).public;
        let fp = fingerprint(&server);
        assert_eq!(fp.chars().count(), 9, "{fp}");
        assert!(server.to_base64().starts_with(fp.trim_end_matches('\u{2026}')));

        let dir = tmp_dir("paired-text");
        let path = dir.join("linkfuse.toml");
        let cfg = save_pair(&path, "203.0.113.4:443".parse().expect("a"), &server).expect("saved");
        let text = paired_text(&cfg, &path);
        assert!(text.contains(&fp), "{text}");
        assert!(!text.contains(&server.to_base64()), "{text}");
        assert!(!text.contains(pc.private_to_base64().as_str()), "{text}");

        let mut t = cfg.tunnel.clone();
        t.server_key = Some("SECRET-NOT-A-KEY".into());
        let s = status_text(&t, &KeyState::Missing, "-");
        assert!(s.contains("not valid") && !s.contains("SECRET-NOT-A-KEY"), "{s}");
        assert!(s.contains("missing"), "{s}");
        let paired = status_text(&cfg.tunnel, &KeyState::Loaded(pc.public), "-");
        assert!(!paired.contains("linkfuse server pair"), "{paired}");
        let hex: String = pc.private_to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        let bad = status_text(&cfg.tunnel, &KeyState::Unusable("damaged".into()), "-");
        assert!(!bad.contains(&hex) && !bad.contains(pc.private_to_base64().as_str()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn give_key_text_shows_the_server_commands() {
        let pc = StaticKeypair::from_private([0x42; 32]).public;
        let text = give_key_text(&pc);
        let key = pc.to_base64();
        assert!(text.contains(&format!("sudo linkfuse-server set-client {key}\n")), "{text}");
        assert!(text.contains("sudo systemctl restart linkfuse-server"), "{text}");
        assert!(!text.contains("install script"), "{text}");
    }

    #[test]
    fn uninstall_script_lists_the_key_files() {
        let script = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/uninstall.ps1"))
            .expect("script");
        for name in ["tunnel-key.bin", "tunnel-key.bin.tmp", "tunnel-key.bin.old"] {
            assert!(script.contains(&format!("'{name}'")), "uninstall.ps1 does not list {name}");
        }
        let roaming = script.lines().find(|l| l.contains("$roaming 'LinkFuse'")).expect("roaming line");
        assert!(roaming.contains("'tunnel-key.bin.old'"), "{roaming}");
    }
}

#[cfg(test)]
mod record_tests {
    use super::*;
    use linkfuse_engine::pairing_record::MemoryStore;
    use linkfuse_wire::keys::StaticKeypair;
    use std::io::Cursor;

    fn tmp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("linkfuse-cli-rec-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn yes() -> bool {
        true
    }

    fn no() -> bool {
        false
    }

    fn record(server: &str, key: PublicKey) -> PairingRecord {
        PairingRecord { server: server.parse().expect("addr"), server_key: key }
    }

    #[test]
    fn pair_writes_the_record() {
        let dir = tmp_dir("pair");
        let (cfg_path, key_path) = (dir.join("linkfuse.toml"), dir.join("tunnel-key.bin"));
        let store = MemoryStore::new();
        let server = StaticKeypair::from_private([4; 32]).public;
        let mut input = Cursor::new(format!("203.0.113.7\n{}\n", server.to_base64()).into_bytes());
        let mut out = Vec::new();
        pair_with(&cfg_path, &key_path, false, &store, &yes, &mut input, &mut out).expect("paired");

        // The record holds what the config file now has, for that file.
        let kept = store.read(&cfg_path).expect("read").expect("a record");
        assert_eq!(kept, record("203.0.113.7:443", server));
        let cfg = Config::load(&cfg_path).expect("saved");
        assert_eq!(pairing_record::check(&cfg.tunnel, Some(&kept)), PairingCheck::Confirmed);
        // The console shows the server and a fingerprint, never the whole server key.
        let shown = String::from_utf8(out).expect("utf-8");
        assert!(shown.contains("203.0.113.7:443") && shown.contains(&fingerprint(&server)), "{shown}");
        assert!(shown.contains("pairing record"), "{shown}");
        assert!(!shown.contains(&server.to_base64()), "{shown}");

        // Pairing again with another server replaces the record.
        let other = StaticKeypair::from_private([5; 32]).public;
        let mut input = Cursor::new(format!("198.51.100.8:8443\n{}\n", other.to_base64()).into_bytes());
        pair_with(&cfg_path, &key_path, false, &store, &yes, &mut input, &mut Vec::new()).expect("paired again");
        assert_eq!(store.read(&cfg_path).expect("read"), Some(record("198.51.100.8:8443", other)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pair_without_admin_says_so() {
        let dir = tmp_dir("noadmin");
        let (cfg_path, key_path) = (dir.join("linkfuse.toml"), dir.join("tunnel-key.bin"));
        let store = MemoryStore::new();
        let server = StaticKeypair::from_private([4; 32]).public;
        for new_key in [false, true] {
            let mut input = Cursor::new(format!("203.0.113.7\n{}\n", server.to_base64()).into_bytes());
            let mut out = Vec::new();
            let err = pair_with(&cfg_path, &key_path, new_key, &store, &no, &mut input, &mut out).expect_err("refused");
            assert!(err.to_string().contains("Run this in a console started as administrator"), "{err:#}");
            // Nothing was made, asked or saved.
            assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
            assert!(!cfg_path.exists() && !key_path.exists());
            assert_eq!(store.read(&cfg_path).expect("read"), None);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn confirm_writes_the_record_for_the_configured_pairing() {
        let dir = tmp_dir("confirm");
        let path = dir.join("linkfuse.toml");
        let server = StaticKeypair::from_private([4; 32]).public;
        let cfg = save_pair(&path, "203.0.113.7:443".parse().expect("addr"), &server).expect("saved");
        let want = record("203.0.113.7:443", server);
        let store = MemoryStore::new();
        let run = |answer: &str, elevated: &dyn Fn() -> bool| {
            let mut out = Vec::new();
            let mut input = Cursor::new(answer.as_bytes().to_vec());
            let r = confirm(&cfg, Some(&path), &store, elevated, &mut input, &mut out);
            (r, String::from_utf8(out).expect("utf-8"))
        };

        // Not agreed (no, Enter, closed input, anything else): nothing is saved. It always
        // shows the server and the fingerprint, then asks, with no as the default.
        for answer in ["n\n", "no\n", "\n", "", "maybe\n", "yess\n"] {
            let (r, shown) = run(answer, &yes);
            assert!(r.expect_err(answer).to_string().contains("nothing was saved"), "{answer:?}");
            assert!(shown.contains("203.0.113.7:443") && shown.contains(&fingerprint(&server)), "{shown}");
            assert!(shown.ends_with("Confirm? (y/N): "), "{shown}");
            assert_eq!(store.read(&path).expect("read"), None, "{answer:?}");
        }
        // Without administrator rights: refused before asking.
        let (r, shown) = run("yes\n", &no);
        assert!(r.expect_err("no admin").to_string().contains("Run this in a console started as administrator"));
        assert!(!shown.contains("(y/N)"), "{shown}");
        assert_eq!(store.read(&path).expect("read"), None);

        // Agreed: the record holds the config's pairing, for the config's file.
        let (r, shown) = run(" Yes \r\n", &yes);
        r.expect("confirmed");
        assert_eq!(store.read(&path).expect("read"), Some(want));
        assert!(shown.contains("Confirmed"), "{shown}");
        assert!(!shown.contains(&server.to_base64()), "only the fingerprint: {shown}");
        // Again: already confirmed, nothing asked.
        let (r, shown) = run("", &yes);
        r.expect("already");
        assert!(shown.contains("already confirmed"), "{shown}");

        // "y" works too, on a fresh store.
        let fresh = MemoryStore::new();
        confirm(&cfg, Some(&path), &fresh, &yes, &mut Cursor::new(b"y\n".to_vec()), &mut Vec::new())
            .expect("confirmed");
        assert_eq!(fresh.read(&path).expect("read"), Some(want));

        // A record with another server is never replaced, and nothing is asked.
        let other = record("198.51.100.8:443", StaticKeypair::from_private([5; 32]).public);
        let changed = MemoryStore::new();
        changed.write(&path, &other).expect("write");
        {
            let mut out = Vec::new();
            let err = confirm(&cfg, Some(&path), &changed, &yes, &mut Cursor::new(b"yes\n".to_vec()), &mut out)
                .expect_err("changed");
            assert!(!String::from_utf8_lossy(&out).contains("(y/N)"), "nothing asked");
            let text = format!("{err:#}");
            assert!(text.contains("changed outside LinkFuse") && text.contains("198.51.100.8:443"), "{text}");
            assert_eq!(changed.read(&path).expect("read"), Some(other));
        }

        // No pairing, or no config file: nothing to confirm, nothing written.
        let empty = MemoryStore::new();
        let mut out = Vec::new();
        confirm(&Config::default(), Some(&path), &empty, &yes, &mut Cursor::new(Vec::new()), &mut out)
            .expect("nothing");
        assert!(String::from_utf8(out).expect("utf-8").contains("nothing to confirm"));
        confirm(&cfg, None, &empty, &yes, &mut Cursor::new(Vec::new()), &mut Vec::new()).expect("no file");
        assert_eq!(empty.read(&path).expect("read"), None);
        // A pairing with a key that isn't valid can't be confirmed.
        let mut bad = cfg.clone();
        bad.tunnel.server_key = Some("not a key".into());
        assert!(confirm(&bad, Some(&path), &empty, &yes, &mut Cursor::new(Vec::new()), &mut Vec::new()).is_err());
        assert_eq!(empty.read(&path).expect("read"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    const ME: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";

    #[test]
    fn confirm_refuses_when_this_user_confirmed_another_settings_file() {
        // The user's own file has a record; another program copied the settings elsewhere and
        // pointed APPDATA there. The copy has no record: confirming it is refused.
        let dir = tmp_dir("other-file");
        let (own, copy) = (dir.join("own").join("linkfuse.toml"), dir.join("copy").join("linkfuse.toml"));
        let server = StaticKeypair::from_private([4; 32]).public;
        let store = MemoryStore::for_user(ME);
        store.write(&own, &record("203.0.113.7:443", server)).expect("write");
        let mut cfg = Config::default();
        cfg.tunnel.server = Some("198.51.100.66:443".parse().expect("addr"));
        cfg.tunnel.server_key = Some(server.to_base64());
        let mut out = Vec::new();
        let err = confirm(&cfg, Some(&copy), &store, &yes, &mut Cursor::new(b"yes\n".to_vec()), &mut out)
            .expect_err("refused");
        let text = format!("{err:#}");
        assert!(text.contains(pairing_record::OTHER_FILE_LEAD), "{text}");
        assert!(text.contains(&own.display().to_string()), "names the confirmed file: {text}");
        assert!(text.contains("Don't confirm this one unless you moved your settings"), "{text}");
        assert!(text.contains("Nothing was saved"), "{text}");
        assert!(!String::from_utf8_lossy(&out).contains("(y/N)"), "nothing asked");
        assert_eq!(store.read(&copy).expect("read"), None, "nothing written");
        // `tunnel status` says the same.
        let state = record_state(&cfg.tunnel, Some(&copy), Some(&store));
        assert!(state.contains(pairing_record::OTHER_FILE_LEAD), "{state}");
        assert!(state.contains(&own.display().to_string()), "{state}");

        // Another Windows user's record, or one without a user (an early 0.7 build): it asks.
        for user in [Some("S-1-5-21-1004336348-1177238915-682003330-1002"), None] {
            let store = MemoryStore::for_user(ME);
            store.write_as(&own, &record("203.0.113.7:443", server), user);
            let mut out = Vec::new();
            confirm(&cfg, Some(&copy), &store, &yes, &mut Cursor::new(b"y\n".to_vec()), &mut out).expect("confirmed");
            assert!(String::from_utf8_lossy(&out).contains("(y/N)"), "{user:?}");
            assert_eq!(store.read(&copy).expect("read"), Some(record("198.51.100.66:443", server)), "{user:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unknown_windows_user_saves_no_record_and_says_why() {
        // `whoami` failed: LinkFuse can't tell whether the settings were copied (audit 4, L1).
        let dir = tmp_dir("unknown-user");
        let (cfg_path, key_path) = (dir.join("linkfuse.toml"), dir.join("tunnel-key.bin"));
        let store = MemoryStore::unknown_user();
        let server = StaticKeypair::from_private([4; 32]).public;
        // Pair: the config file is saved, the record isn't, and the error says why.
        let mut input = Cursor::new(format!("203.0.113.7\n{}\n", server.to_base64()).into_bytes());
        let err = pair_with(&cfg_path, &key_path, false, &store, &yes, &mut input, &mut Vec::new())
            .expect_err("no record");
        let text = format!("{err:#}");
        assert!(text.contains("the pairing record could not be saved"), "{text}");
        assert!(text.contains(pairing_record::UNKNOWN_USER_TEXT), "{text}");
        // It says what helps: confirming or pairing again can't work until the user is found.
        assert!(text.contains(pairing_record::UNKNOWN_USER_ADVICE), "{text}");
        assert!(!text.contains("server confirm") && !text.contains("server pair"), "{text}");
        assert_eq!(store.read(&cfg_path).expect("read"), None);
        // Confirm: refused before asking, nothing saved.
        let cfg = Config::load(&cfg_path).expect("saved");
        let mut out = Vec::new();
        let err = confirm(&cfg, Some(&cfg_path), &store, &yes, &mut Cursor::new(b"yes\n".to_vec()), &mut out)
            .expect_err("refused");
        assert!(format!("{err:#}").contains(pairing_record::UNKNOWN_USER_TEXT), "{err:#}");
        assert!(!String::from_utf8_lossy(&out).contains("(y/N)"), "nothing asked");
        assert_eq!(store.read(&cfg_path).expect("read"), None);
        // `tunnel status` says the same.
        let state = record_state(&cfg.tunnel, Some(&cfg_path), Some(&store));
        assert!(state.contains(pairing_record::UNKNOWN_USER_TEXT), "{state}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store whose record is damaged until one is written, as after a write that broke off.
    struct Damaged(MemoryStore, std::sync::atomic::AtomicBool);

    const DAMAGED: &str = "damaged: the way out";

    impl PairingStore for Damaged {
        fn read(&self, config: &Path) -> std::io::Result<Option<PairingRecord>> {
            if self.1.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, DAMAGED));
            }
            self.0.read(config)
        }
        fn write(&self, config: &Path, record: &PairingRecord) -> std::io::Result<()> {
            self.0.write(config, record)?;
            self.1.store(false, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn other_file(&self, config: &Path) -> std::io::Result<Option<PathBuf>> {
            self.0.other_file(config)
        }
    }

    #[test]
    fn pairing_again_gets_past_a_damaged_record() {
        let dir = tmp_dir("damaged");
        let (cfg_path, key_path) = (dir.join("linkfuse.toml"), dir.join("tunnel-key.bin"));
        let server = StaticKeypair::from_private([4; 32]).public;
        let cfg = save_pair(&cfg_path, "203.0.113.7:443".parse().expect("addr"), &server).expect("saved");
        let store = Damaged(MemoryStore::new(), true.into());
        // Confirm and `tunnel status` say what the store says (the way out is in its text), and
        // confirm asks and writes nothing.
        let mut out = Vec::new();
        let err = confirm(&cfg, Some(&cfg_path), &store, &yes, &mut Cursor::new(b"yes\n".to_vec()), &mut out)
            .expect_err("damaged");
        assert!(format!("{err:#}").contains(DAMAGED), "{err:#}");
        assert!(out.is_empty(), "nothing asked");
        assert!(store.read(&cfg_path).is_err(), "nothing written");
        let state = record_state(&cfg.tunnel, Some(&cfg_path), Some(&store));
        assert!(state.contains(DAMAGED), "{state}");
        // Pairing again, also with the same server, writes a whole record.
        let mut input = Cursor::new(format!("203.0.113.7\n{}\n", server.to_base64()).into_bytes());
        pair_with(&cfg_path, &key_path, false, &store, &yes, &mut input, &mut Vec::new()).expect("paired again");
        assert_eq!(record_state(&cfg.tunnel, Some(&cfg_path), Some(&store)), "confirmed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store that can't save a record; why.
    struct CantSave(&'static str);

    impl PairingStore for CantSave {
        fn read(&self, _: &Path) -> std::io::Result<Option<PairingRecord>> {
            Ok(None)
        }
        fn write(&self, _: &Path, _: &PairingRecord) -> std::io::Result<()> {
            Err(std::io::Error::other(self.0))
        }
        fn other_file(&self, _: &Path) -> std::io::Result<Option<PathBuf>> {
            Ok(None)
        }
    }

    #[test]
    fn a_record_that_cant_be_saved_says_to_pair_again() {
        // Confirming doesn't help when the write broke off halfway, or the record has another
        // server. Pairing again always does.
        let dir = tmp_dir("cant-save");
        let (cfg_path, key_path) = (dir.join("linkfuse.toml"), dir.join("tunnel-key.bin"));
        let server = StaticKeypair::from_private([4; 32]).public;
        let again = "Pair again with `linkfuse server pair` in a console started as administrator";
        // Until the Windows user is found, pairing again doesn't help either.
        for (why, advice) in
            [("access denied", again), (pairing_record::UNKNOWN_USER_TEXT, pairing_record::UNKNOWN_USER_ADVICE)]
        {
            let store = CantSave(why);
            let mut input = Cursor::new(format!("203.0.113.7\n{}\n", server.to_base64()).into_bytes());
            let paired = pair_with(&cfg_path, &key_path, false, &store, &yes, &mut input, &mut Vec::new());
            let cfg = Config::load(&cfg_path).expect("saved");
            let mut input = Cursor::new(b"y\n".to_vec());
            let confirmed = confirm(&cfg, Some(&cfg_path), &store, &yes, &mut input, &mut Vec::new());
            for (what, done) in [("pair", paired), ("confirm", confirmed)] {
                let text = format!("{:#}", done.expect_err("no record"));
                assert!(text.contains("the pairing record could not be saved, so the tunnel stays off"), "{what}: {text}");
                assert!(text.contains(advice) && text.contains(why), "{what}: {text}");
                assert_eq!(text.contains(again), advice == again, "{what}: {text}");
                assert!(!text.contains("server confirm"), "{what}: {text}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn confirm_shows_the_settings_files_full_path() {
        let server = StaticKeypair::from_private([4; 32]).public;
        let mut cfg = Config::default();
        cfg.tunnel.server = Some("203.0.113.7:443".parse().expect("addr"));
        cfg.tunnel.server_key = Some(server.to_base64());
        // As with `--config linkfuse-test\linkfuse.toml`: a relative path (never read here).
        let relative = Path::new(r"linkfuse-test-relative\linkfuse.toml");
        let full = std::path::absolute(relative).expect("absolute");
        let mut out = Vec::new();
        let store = MemoryStore::new();
        assert!(confirm(&cfg, Some(relative), &store, &yes, &mut Cursor::new(b"n\n".to_vec()), &mut out).is_err());
        let shown = String::from_utf8(out).expect("utf-8");
        assert!(shown.contains(&format!("The pairing in {}:", full.display())), "{shown}");
    }

    #[test]
    fn tunnel_status_says_whether_the_pairing_is_confirmed() {
        let path = Path::new(r"C:\Temp\lf\linkfuse.toml");
        let server = StaticKeypair::from_private([4; 32]).public;
        let mut cfg = Config::default();
        assert_eq!(record_state(&cfg.tunnel, Some(path), Some(&MemoryStore::new())), "-", "not paired");
        cfg.tunnel.server = Some("203.0.113.7:443".parse().expect("addr"));
        cfg.tunnel.server_key = Some(server.to_base64());
        let store = MemoryStore::new();
        assert!(record_state(&cfg.tunnel, Some(path), Some(&store)).contains("linkfuse server confirm"));
        store.write(path, &record("203.0.113.7:443", server)).expect("write");
        assert_eq!(record_state(&cfg.tunnel, Some(path), Some(&store)), "confirmed");
        store.write(path, &record("198.51.100.8:443", server)).expect("write");
        assert!(record_state(&cfg.tunnel, Some(path), Some(&store)).contains("changed outside LinkFuse"));
        let text = status_text(&cfg.tunnel, &KeyState::Missing, "confirmed");
        assert!(text.contains("Pairing record:        confirmed"), "{text}");
    }

    #[test]
    fn uninstall_script_removes_the_pairing_record() {
        let script = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/uninstall.ps1"))
            .expect("script");
        assert!(script.contains(r"SOFTWARE\LinkFuse"), "uninstall.ps1 does not remove the pairing record");
        let install = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/install.ps1"))
            .expect("script");
        // The install asks: no `--yes`, and its output isn't captured (the question must show).
        assert!(install.contains("& $cli server confirm\r\n"), "install.ps1 does not ask to confirm a 0.6 pairing");
        assert!(
            !install.contains("--yes") && !install.contains("server confirm 2>&1"),
            "install.ps1 must not answer for the user"
        );
    }
}
