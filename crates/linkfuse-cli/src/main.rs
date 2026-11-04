//! `linkfuse` command-line app.
#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use linkfuse_core::dial::{connect_from, resolve};
use linkfuse_core::{Config, Link, LinkSnapshot, LinkTable, Target, health, iface};
use linkfuse_proxy::{Protocol, ProxyCtx, bind_and_serve};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Parser)]
#[command(name = "linkfuse", version, about = "Combine several internet connections (load-balancing proxy)")]
struct Cli {
    /// Config file (default: %APPDATA%\LinkFuse\linkfuse.toml if it exists)
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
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
    },
}

/// Per-user config location. Never the current folder: a config file planted in a folder you
/// happen to run LinkFuse from (Downloads, a cloned repo) must not be able to change settings.
fn default_config_path() -> Option<PathBuf> {
    let appdata = std::env::var_os("APPDATA")?;
    Some(PathBuf::from(appdata).join("LinkFuse").join("linkfuse.toml"))
}

/// Load the config. Returns it with a description of where it came from.
fn load_config(explicit: Option<PathBuf>) -> Result<(Config, String)> {
    let path = explicit.or_else(|| default_config_path().filter(|p| p.is_file()));
    if PathBuf::from("linkfuse.toml").is_file() && path.as_deref() != Some(std::path::Path::new("linkfuse.toml")) {
        eprintln!(
            "note: ignoring ./linkfuse.toml in the current folder. Move it to {} or pass --config.",
            default_config_path().map_or_else(|| "%APPDATA%\\LinkFuse\\".into(), |p| p.display().to_string())
        );
    }
    match path {
        Some(p) => {
            let cfg = Config::load(&p).with_context(|| format!("loading {}", p.display()))?;
            Ok((cfg, p.display().to_string()))
        }
        None => Ok((Config::default(), "built-in defaults".into())),
    }
}

fn exposure_warning(cfg: &Config) -> Option<String> {
    cfg.proxy.listens_non_local().ok()?.then(|| {
        "WARNING: the proxy is reachable from other devices on your network (login required).".to_string()
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let quiet_ui = matches!(cli.cmd, Cmd::Run { no_ui: false, .. });
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| if quiet_ui { "warn".into() } else { "info".into() }),
        )
        .init();

    let (cfg, source) = load_config(cli.config)?;
    match cli.cmd {
        Cmd::List { all } => list(&cfg, all, &source),
        Cmd::Test { iface } => test(cfg, iface).await,
        Cmd::Run { socks, http, no_ui } => run(cfg, &source, socks, http, no_ui).await,
    }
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
    Ok(())
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { s.chars().take(n - 1).chain(['…']).collect() }
}

/// Ask a public "what is my IP" service through one link, over plain HTTP (only the IP is returned).
async fn public_ip_via(link: &Link) -> Result<(IpAddr, Duration)> {
    const HOST: &str = "api.ipify.org";
    let timeout = Duration::from_secs(8);
    let addrs = resolve(&Target::Domain(HOST.into(), 80), timeout).await?;
    let (local, remote) = addrs
        .iter()
        .find_map(|a| link.local_addr_for(a.ip()).map(|l| (l, *a)))
        .context("link has no address family the test server supports")?;

    let start = Instant::now();
    let mut s = connect_from(local, remote, timeout).await?;
    let connect_time = start.elapsed();
    s.write_all(format!("GET / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\nUser-Agent: linkfuse\r\n\r\n").as_bytes())
        .await?;
    let mut body = Vec::new();
    tokio::time::timeout(timeout, (&mut s).take(8 * 1024).read_to_end(&mut body)).await??;
    let text = String::from_utf8_lossy(&body);
    let ip = text
        .split("\r\n\r\n")
        .nth(1)
        .and_then(|b| b.trim().parse::<IpAddr>().ok())
        .context("unexpected response from test server")?;
    Ok((ip, connect_time))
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
        match public_ip_via(link).await {
            Ok((ip, t)) => {
                ok += 1;
                println!("{:<28} OK    public IP {ip:<16} connect {} ms", link.name, t.as_millis());
            }
            Err(e) => println!("{:<28} FAIL  {e:#}", link.name),
        }
    }
    println!("\n{ok}/{} link(s) working.", links.len());
    Ok(())
}

fn human_bytes(b: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{b} B") } else { format!("{v:.1} {}", U[i]) }
}

fn human_rate(bytes_per_sec: f64) -> String {
    let bits = bytes_per_sec * 8.0;
    if bits >= 1e6 {
        format!("{:.1} Mbit/s", bits / 1e6)
    } else {
        format!("{:.0} kbit/s", bits / 1e3)
    }
}

fn draw(snaps: &[LinkSnapshot], prev: &HashMap<usize, (u64, u64)>, secs: f64, header: &str) {
    let mut out = String::from("\x1b[2J\x1b[H");
    out.push_str(header);
    out.push_str("Ctrl+C to stop\n\n");
    out.push_str(&format!(
        "{:<24} {:<9} {:<6} {:>7} {:>6} {:>7} {:>13} {:>13} {:>10} {:>10}\n",
        "LINK", "TYPE", "STATE", "RTT", "ACTIVE", "TOTAL", "DOWN/s", "UP/s", "DOWN", "UP"
    ));
    let (mut td, mut tu) = (0.0, 0.0);
    for s in snaps {
        let (pd, pu) = prev.get(&s.id).copied().unwrap_or((s.bytes_down, s.bytes_up));
        let rd = s.bytes_down.saturating_sub(pd) as f64 / secs;
        let ru = s.bytes_up.saturating_sub(pu) as f64 / secs;
        td += rd;
        tu += ru;
        let state = if !s.present { "GONE" } else if s.up { "UP" } else { "DOWN" };
        out.push_str(&format!(
            "{:<24} {:<9} {:<6} {:>7} {:>6} {:>7} {:>13} {:>13} {:>10} {:>10}\n",
            truncate(&s.name, 24),
            s.kind.to_string(),
            state,
            s.rtt_ms.map_or_else(|| "-".into(), |r| format!("{r} ms")),
            s.active,
            s.total,
            human_rate(rd),
            human_rate(ru),
            human_bytes(s.bytes_down),
            human_bytes(s.bytes_up),
        ));
    }
    out.push_str(&format!("\nCombined: down {}  up {}\n", human_rate(td), human_rate(tu)));
    print!("{out}");
}

async fn run(
    mut cfg: Config,
    source: &str,
    socks: Option<SocketAddr>,
    http: Option<SocketAddr>,
    no_ui: bool,
) -> Result<()> {
    if let Some(a) = socks {
        cfg.proxy.socks_listen = a.to_string();
    }
    if let Some(a) = http {
        cfg.proxy.http_listen = a.to_string();
    }
    cfg.validate()?;

    let table = Arc::new(LinkTable::new(cfg.clone()));
    table.refresh().context("listing network adapters")?;
    if table.links().is_empty() {
        bail!("no usable internet connection found. Run `linkfuse list --all` to see why.");
    }
    let _health = health::spawn(Arc::clone(&table));
    let ctx = Arc::new(ProxyCtx::from_table(Arc::clone(&table)));

    let mut listening = Vec::new();
    if let Some(addr) = cfg.proxy.socks_addr()? {
        let a = bind_and_serve(addr, Protocol::Socks5, Arc::clone(&ctx))
            .await
            .with_context(|| format!("starting SOCKS5 proxy on {addr}"))?;
        listening.push(format!("SOCKS5 {a}"));
    }
    if let Some(addr) = cfg.proxy.http_addr()? {
        let a = bind_and_serve(addr, Protocol::Http, Arc::clone(&ctx))
            .await
            .with_context(|| format!("starting HTTP proxy on {addr}"))?;
        listening.push(format!("HTTP {a}"));
    }
    tracing::info!(listening = ?listening, links = table.links().len(), config = source, "LinkFuse running");
    let warning = exposure_warning(&cfg);
    if let Some(w) = &warning {
        eprintln!("{w}");
    }
    let header = format!(
        "LinkFuse — load-balancing proxy   ({})\nConfig: {source}{}{}\n",
        listening.join(", "),
        if cfg.proxy.credentials().is_some() { "   login: on" } else { "" },
        warning.map(|w| format!("\n{w}")).unwrap_or_default(),
    );

    if no_ui {
        tokio::signal::ctrl_c().await?;
        return Ok(());
    }

    let mut prev: HashMap<usize, (u64, u64)> = HashMap::new();
    let mut last = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        tokio::select! {
            _ = tick.tick() => {
                let snaps = table.snapshot();
                let secs = last.elapsed().as_secs_f64().max(0.001);
                draw(&snaps, &prev, secs, &header);
                prev = snaps.iter().map(|s| (s.id, (s.bytes_down, s.bytes_up))).collect();
                last = Instant::now();
            }
            r = tokio::signal::ctrl_c() => {
                r?;
                println!("\nStopping LinkFuse.");
                return Ok(());
            }
        }
    }
}
