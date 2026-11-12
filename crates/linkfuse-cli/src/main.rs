//! `linkfuse` command-line app.
#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use linkfuse_core::metered::{self, CapReason};
use linkfuse_core::{Config, LinkTable, iface, publicip};
use linkfuse_engine::logfile::{LogFile, LogWriter};
use linkfuse_engine::{ConfigSource, Engine, EngineOptions, Problem, Verdict, Watchdog, load_config, mode_text, paths, problem};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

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
}


#[tokio::main]
async fn main() -> Result<()> {
    // First, before touching any file: don't follow junctions that a non-administrator planted
    // (see `hardening`). Logged once the log is set up.
    let redirection_guard = linkfuse_core::hardening::enable_redirection_guard();
    let cli = Cli::parse();
    let filter = || tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| linkfuse_engine::DEFAULT_LOG_FILTER.into());
    // With --log, all logs go to the log file and the console stays clean.
    let log_file = if cli.log {
        paths::log_path().and_then(|p| {
            LogFile::create(&p).map_err(|e| eprintln!("warning: cannot write log file {}: {e}", p.display())).ok()
        })
    } else {
        None
    };
    match log_file {
        Some(file) => tracing_subscriber::fmt()
            .with_writer(move || LogWriter(std::sync::Arc::clone(&file)))
            .with_ansi(false)
            .with_env_filter(filter())
            .init(),
        None => tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            // Colour codes only on a real terminal, not in redirected log files.
            .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
            .with_env_filter(filter())
            .init(),
    }
    if let Err(e) = redirection_guard {
        tracing::warn!(error = %e, "Redirection Guard is not available on this version of Windows");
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
    let reason = loop {
        tokio::select! {
            reason = stop.recv() => break reason,
            _ = check.tick() => {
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


#[cfg(test)]
mod tests {
    use super::*;

    fn row(cells: [&str; 3]) -> [String; 3] {
        cells.map(String::from)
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
}
