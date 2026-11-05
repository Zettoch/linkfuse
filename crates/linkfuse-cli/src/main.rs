//! `linkfuse` command-line app.
#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use linkfuse_core::{Config, LinkSnapshot, LinkTable, iface, publicip};
use linkfuse_engine::format::{human_bytes, human_rate, latency_text, mib, state_text};
use linkfuse_engine::{Engine, EngineOptions, exposure_warning, load_config, mode_text, paths};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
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
    /// Write logs to %LOCALAPPDATA%\LinkFuse\linkfuse.log (replaced each start) instead of
    /// the console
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
    /// Start the proxy and show live per-link stats
    Run {
        /// SOCKS5 listen address (overrides config)
        #[arg(long)]
        socks: Option<SocketAddr>,
        /// HTTP proxy listen address (overrides config)
        #[arg(long)]
        http: Option<SocketAddr>,
        /// Print logs instead of the live table
        #[arg(long)]
        no_ui: bool,
        /// Whole-system mode: send every app's IPv4 internet traffic through LinkFuse via a
        /// virtual adapter (needs administrator rights and wintun.dll next to linkfuse.exe)
        #[arg(long)]
        system: bool,
    },
}


#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let quiet_ui = matches!(cli.cmd, Cmd::Run { no_ui: false, .. });
    let filter = |default: &str| {
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| default.into())
    };
    // With --log, all logs go to the log file (info level) and the console stays clean.
    let log_file = if cli.log {
        paths::log_path().and_then(|p| {
            paths::open_log(&p).map_err(|e| eprintln!("warning: cannot write log file {}: {e}", p.display())).ok()
        })
    } else {
        None
    };
    match log_file {
        Some(file) => tracing_subscriber::fmt()
            .with_writer(std::sync::Mutex::new(file))
            .with_ansi(false)
            .with_env_filter(filter("info"))
            .init(),
        None => tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            // Colour codes only on a real terminal, not in redirected log files.
            .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
            .with_env_filter(filter(if quiet_ui { "warn" } else { "info" }))
            .init(),
    }

    let pause_on_error = cli.pause_on_error;
    let result = async {
        let (cfg, source, note) = load_config(cli.config)?;
        if let Some(n) = note {
            eprintln!("{n}");
        }
        match cli.cmd {
            Cmd::List { all } => list(&cfg, all, &source),
            Cmd::Test { iface } => test(cfg, iface).await,
            Cmd::Run { socks, http, no_ui, system } => run(cfg, &source, socks, http, no_ui, system).await,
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

fn list(cfg: &Config, all: bool, source: &str) -> Result<()> {
    println!("Config: {source}\n");
    let ifaces = iface::list().context("listing network adapters")?;
    println!("{:<28} {:<9} {:<16} {:<26} {:<16} STATUS", "NAME", "TYPE", "IPv4", "IPv6", "GATEWAY");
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
        println!(
            "{:<28} {:<9} {:<16} {:<26} {:<16} {status}",
            truncate(&i.name, 28),
            i.kind.to_string(),
            opt(i.usable_v4()),
            opt(i.usable_v6()),
            opt(gw),
        );
    }
    let usable = ifaces.iter().filter(|i| i.is_usable() && cfg.links.allows(&i.name)).count();
    println!("\n{usable} usable link(s).{}", if all { "" } else { " Use --all to show every adapter." });
    if usable < 2 {
        println!("Tip: connect a second network (Ethernet, phone USB tethering, a USB Wi-Fi adapter) to combine links.");
    }
    // A cap only works if its name matches the adapter (Windows may rename an adapter when a
    // phone is plugged into a different USB port), so say clearly whether each one matched.
    let mut caps: Vec<_> = cfg.links.data_caps.iter().collect();
    caps.sort();
    for (name, mib_per_day) in caps {
        let found = ifaces.iter().any(|i| i.name.eq_ignore_ascii_case(name));
        println!(
            "Data cap: {name:?} = {mib_per_day} MiB/day{}",
            if found { "" } else { "  (NO adapter with this name right now: check the name above)" }
        );
    }
    Ok(())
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

/// Write to the console, ignoring errors: `print!` panics if the console has gone away (window
/// closed), which would abort the clean shutdown that is about to run.
fn console(text: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

fn draw(snaps: &[LinkSnapshot], prev: &HashMap<usize, (u64, u64)>, secs: f64, header: &str, game_link: Option<usize>) {
    console(&format!("\x1b[2J\x1b[H{}", render(snaps, prev, secs, header, game_link)));
}

fn render(
    snaps: &[LinkSnapshot],
    prev: &HashMap<usize, (u64, u64)>,
    secs: f64,
    header: &str,
    game_link: Option<usize>,
) -> String {
    let mut out = String::new();
    out.push_str(header);
    out.push_str("Ctrl+C to stop\n\n");
    // Kept under 120 columns so it fits a standard terminal window without wrapping.
    out.push_str(&format!(
        "  {:<15} {:<8} {:<6} {:>11} {:>9} {:>6} {:>12} {:>12} {:>13}  {}\n",
        "LINK", "TYPE", "STATE", "LATENCY", "WEIGHT", "ACTIVE", "DOWN/s", "UP/s", "TODAY", "PUBLIC IP"
    ));
    let (mut td, mut tu) = (0.0, 0.0);
    for s in snaps {
        let (pd, pu) = prev.get(&s.id).copied().unwrap_or((s.bytes_down, s.bytes_up));
        let rd = s.bytes_down.saturating_sub(pd) as f64 / secs;
        let ru = s.bytes_up.saturating_sub(pu) as f64 / secs;
        td += rd;
        tu += ru;
        let state = state_text(s);
        let today = match s.data_cap {
            Some(cap) => format!("{}/{} MiB", mib(s.used_today), mib(cap)),
            None => human_bytes(s.used_today),
        };
        out.push_str(&format!(
            "{} {:<15} {:<8} {:<6} {:>11} {:>9} {:>6} {:>12} {:>12} {:>13}  {}\n",
            if game_link == Some(s.id) { "*" } else { " " },
            truncate(&s.name, 15),
            s.kind.to_string(),
            state,
            latency_text(s),
            format!("{} {}", s.weight, if s.weight_manual { "fixed" } else { "auto" }),
            s.active,
            human_rate(rd),
            human_rate(ru),
            today,
            s.public_ip.map_or_else(|| "checking…".into(), |ip| ip.to_string()),
        ));
    }
    out.push_str(&format!("\nCombined: down {}  up {}\n", human_rate(td), human_rate(tu)));
    if game_link.is_some() {
        out.push_str("* = link used for game traffic (lowest, most stable latency)\n");
    }
    for s in snaps.iter().filter(|s| s.present && s.capped) {
        out.push_str(&format!(
            "{} reached its daily cap ({} MiB).\n  It's used only if other links go down; the count resets at midnight.\n",
            truncate(&s.name, 40),
            s.data_cap.map(mib).unwrap_or(0)
        ));
    }
    for w in publicip::shared_line_warnings(snaps) {
        out.push_str(&format!("\n{w}\n"));
    }
    out
}

async fn run(
    mut cfg: Config,
    source: &str,
    socks: Option<SocketAddr>,
    http: Option<SocketAddr>,
    no_ui: bool,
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
    let engine = Engine::start(cfg, source.to_string(), EngineOptions { system }).await?;
    let cfg = engine.config();
    let table = Arc::clone(engine.table());

    let warning = exposure_warning(cfg);
    if let Some(w) = &warning {
        eprintln!("{w}");
    }
    let header = format!(
        "LinkFuse — load-balancing proxy   ({})\nConfig: {source}{}{}{}{}\n",
        engine.listening().join(", "),
        if cfg.proxy.credentials().is_some() { "   login: on" } else { "" },
        if system { format!("\n{}", mode_text(cfg, true)) } else { String::new() },
        if system && cfg.game.enabled { "\nGame mode: ON - game traffic uses the lowest-latency link (marked *)" } else { "" },
        warning.map(|w| format!("\n{w}")).unwrap_or_default(),
    );

    let reason = if no_ui {
        stop.recv().await
    } else {
        console("\x1b]0;LinkFuse\x07"); // window title
        let mut prev: HashMap<usize, (u64, u64)> = HashMap::new();
        let mut last = Instant::now();
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let snaps = table.snapshot();
                    let secs = last.elapsed().as_secs_f64().max(0.001);
                    draw(&snaps, &prev, secs, &header, table.game_link());
                    prev = snaps.iter().map(|s| (s.id, (s.bytes_down, s.bytes_up))).collect();
                    last = Instant::now();
                }
                r = stop.recv() => break r,
            }
        }
    };

    // Orderly shutdown (also when the window is closed: Windows allows ~5 s for this): saves
    // usage (logged, not printed: the console may already be gone), removes routes and adapter.
    engine.stop(reason);
    if !no_ui {
        console(&format!("\nLinkFuse stopped ({reason}).\n"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use linkfuse_core::LinkKind;
    use linkfuse_core::latency::Latency;

    /// Width the live table must fit in (a standard terminal window is 120 columns; one is
    /// left spare so a full line doesn't wrap).
    const TABLE_WIDTH: usize = 119;

    /// The widest realistic row: long name, every column at its maximum width.
    fn worst_case() -> LinkSnapshot {
        LinkSnapshot {
            id: 0,
            name: "Local Area Connection* 10 (very long name)".into(),
            kind: LinkKind::Ethernet,
            v4: None,
            v6: None,
            weight: 100,
            weight_manual: true,
            present: true,
            up: true,
            rtt_ms: Some(9999),
            latency: Some(Latency { srtt_ms: 3000.0, jitter_ms: 3000.0 }),
            active: 65_536,
            total: u64::MAX,
            bytes_up: 0,
            bytes_down: 0,
            rate_bps: 0,
            peak_bps: 0,
            public_ip: Some("255.255.255.255".parse().expect("ip")),
            used_today: 9_999 * 1024 * 1024,
            data_cap: Some(9_999 * 1024 * 1024),
            capped: true,
        }
    }

    #[test]
    fn live_table_fits_a_standard_terminal() {
        let s = worst_case();
        // Previous counters at zero and current at 999.9 Mbit/s over 1 s.
        let mut now = s.clone();
        now.bytes_down = 124_987_500;
        now.bytes_up = 124_987_500;
        let prev = HashMap::from([(0, (0, 0))]);
        let out = render(&[now], &prev, 1.0, "", Some(0));
        for line in out.lines() {
            assert!(line.chars().count() <= TABLE_WIDTH, "{} chars: {line:?}", line.chars().count());
        }
        assert!(out.contains("CAPPED") && out.contains("100 fixed") && out.contains("3000±3000ms"));
    }

    #[test]
    fn rate_and_latency_text_stay_short() {
        for (bps, want) in [
            (0.0, "0 kbit/s"),
            (124_000.0, "992 kbit/s"),
            (124_990.0, "1.0 Mbit/s"),
            (124_987_500.0, "999.9 Mbit/s"),
            (125_000_000.0, "1.0 Gbit/s"),
        ] {
            let got = human_rate(bps);
            assert_eq!(got, want);
            assert!(got.chars().count() <= 12);
        }
        let mut s = worst_case();
        s.latency = Some(Latency { srtt_ms: 15_000.0, jitter_ms: 20.0 });
        assert_eq!(latency_text(&s), ">9999ms");
        s.latency = None;
        s.rtt_ms = Some(25_000);
        assert_eq!(latency_text(&s), ">9999ms");
    }
}
