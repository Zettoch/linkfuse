//! The Linux daemon: commands, the TUN device and the route to the PC's addresses.
//!
//! Exit codes: 0 done, 1 runtime error, 2 bad command line, 78 config error. systemd does not
//! restart the server after 78 (`RestartPreventExitStatus=78`), so a missing PC key does not
//! make a restart loop.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::{Command as Process, ExitCode, Stdio};
use std::sync::Arc;

use linkfuse_server::cli::{self, Command, USAGE};
use linkfuse_server::config::{self, Config, DEFAULT_CONFIG_TEXT};
use linkfuse_server::keyfile;
use linkfuse_server::{DEFAULT_CLIENT_INNER, PacketDevice, ServerConfig, checked_read_len};
use linkfuse_wire::keys::{PublicKey, StaticKeypair};
use linkfuse_wire::session::MAX_INNER;
use tokio::net::UdpSocket;
use tracing::{error, info};

/// The config is wrong or incomplete (sysexits.h EX_CONFIG).
const EXIT_CONFIG: u8 = 78;

/// `ip` from iproute2, by full path. It inherits the service's network capability.
const IP_TOOL: &str = "/usr/sbin/ip";

/// Why a command failed, and the exit code.
struct Failure {
    message: String,
    code: u8,
}

impl Failure {
    fn config(message: impl ToString) -> Failure {
        Failure {
            message: message.to_string(),
            code: EXIT_CONFIG,
        }
    }

    fn runtime(message: impl ToString) -> Failure {
        Failure {
            message: message.to_string(),
            code: 1,
        }
    }
}

pub fn main() -> ExitCode {
    let command = match cli::parse(std::env::args().skip(1)) {
        Ok(command) => command,
        Err(e) => {
            eprintln!("{e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let result = match command {
        Command::Help => {
            println!("{USAGE}");
            Ok(())
        }
        Command::Init { config, force } => init(&config, force),
        Command::PublicKey { config } => public_key(&config),
        Command::SetClient { config, key } => set_client(&config, &key),
        Command::Run { config, debug } => run(&config, debug),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("linkfuse-server: {}", failure.message);
            ExitCode::from(failure.code)
        }
    }
}

fn init(path: &Path, force: bool) -> Result<(), Failure> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            config::write_new(path, DEFAULT_CONFIG_TEXT).map_err(|e| {
                Failure::runtime(format!("could not write {}: {e}", path.display()))
            })?;
            println!("Wrote the config file {}.", path.display());
        }
        Err(e) => {
            return Err(Failure::runtime(format!(
                "could not check {}: {e}",
                path.display()
            )));
        }
    }
    let cfg = config::read(path).map_err(Failure::config)?;
    let keypair = keyfile::create(&cfg.key_file, force).map_err(Failure::runtime)?;
    println!("Wrote the server's key to {}.", cfg.key_file.display());
    print_public_key(&keypair.public);
    Ok(())
}

fn public_key(path: &Path) -> Result<(), Failure> {
    let cfg = config::read(path).map_err(Failure::config)?;
    let keypair = keyfile::read(&cfg.key_file).map_err(Failure::config)?;
    print_public_key(&keypair.public);
    Ok(())
}

fn print_public_key(key: &PublicKey) {
    println!("The server's public key (enter it in LinkFuse on the PC):");
    println!("{}", key.to_base64());
}

fn set_client(path: &Path, key: &PublicKey) -> Result<(), Failure> {
    let text = config::read_text(path).map_err(Failure::config)?;
    let cfg = config::parse(&text).map_err(Failure::config)?;
    // A common mistake: pasting the server's own key.
    if let Ok(own) = keyfile::read(&cfg.key_file)
        && own.public == *key
    {
        return Err(Failure::config(
            "that is the server's own key. Use the key that LinkFuse shows on the PC",
        ));
    }
    let new = config::with_client_key(&text, key).map_err(Failure::config)?;
    config::replace(path, &new)
        .map_err(|e| Failure::runtime(format!("could not write {}: {e}", path.display())))?;
    println!("The PC's key is set. Restart the server:");
    println!("  sudo systemctl restart linkfuse-server");
    Ok(())
}

fn run(path: &Path, debug: bool) -> Result<(), Failure> {
    let level = if debug {
        tracing::Level::DEBUG
    } else {
        tracing::Level::INFO
    };
    // journald adds the time.
    tracing_subscriber::fmt()
        .without_time()
        .with_target(false)
        .with_max_level(level)
        .with_writer(io::stderr)
        .init();

    let cfg = config::read(path).map_err(Failure::config)?;
    let client = cfg.client_key.ok_or_else(|| {
        Failure::config(
            "no PC key is set yet. Run: sudo linkfuse-server set-client <the PC's public key>",
        )
    })?;
    let keypair = keyfile::read(&cfg.key_file).map_err(Failure::config)?;
    if keypair.public == client {
        return Err(Failure::config(
            "client_key is the server's own key. Set the PC's key with set-client",
        ));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Failure::runtime(format!("could not start: {e}")))?;
    runtime
        .block_on(serve(cfg, keypair, client))
        .map_err(|e| {
            error!(error = %e, "the server stopped");
            Failure::runtime(format!("the server stopped: {e}"))
        })
}

async fn serve(cfg: Config, keypair: StaticKeypair, client: PublicKey) -> io::Result<()> {
    let mtu = u16::try_from(MAX_INNER).unwrap_or(1420);
    let device = tun_rs::DeviceBuilder::new()
        .name(cfg.tun_name.as_str())
        .ipv4(cfg.tun_address, cfg.tun_prefix, None::<Ipv4Addr>)
        .mtu(mtu)
        .enable(true)
        .build_async()
        .map_err(|e| io::Error::new(e.kind(), format!("could not make the TUN device: {e}")))?;
    add_client_route(&cfg.tun_name)?;
    let socket = UdpSocket::bind(SocketAddr::V4(cfg.listen))
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("could not listen on {}: {e}", cfg.listen)))?;
    info!(
        listen = %cfg.listen,
        device = %cfg.tun_name,
        "the server is running"
    );
    let server_cfg = ServerConfig {
        listen: SocketAddr::V4(cfg.listen),
        keypair,
        client,
        client_inner: DEFAULT_CLIENT_INNER,
    };
    linkfuse_server::run(server_cfg, socket, Arc::new(Tun(device))).await
}

/// Routes the PC's tunnel addresses (198.18.0.0/30) to the TUN device. The route goes away
/// with the device when the server stops.
fn add_client_route(tun_name: &str) -> io::Result<()> {
    let net = format!(
        "{}/{}",
        DEFAULT_CLIENT_INNER.addr(),
        DEFAULT_CLIENT_INNER.prefix()
    );
    let status = Process::new(IP_TOOL)
        .args(["-4", "route", "replace", net.as_str(), "dev", tun_name])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .map_err(|e| io::Error::new(e.kind(), format!("could not run {IP_TOOL}: {e}")))?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "could not add the route to {net} ({IP_TOOL} {status})"
        )));
    }
    Ok(())
}

/// The Linux TUN device as the server's packet device.
struct Tun(tun_rs::AsyncDevice);

impl PacketDevice for Tun {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        // 0 bytes is an error: the server stops and systemd restarts it, no busy loop.
        checked_read_len(self.0.recv(buf).await?)
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        let n = self.0.send(packet).await?;
        if n != packet.len() {
            return Err(io::Error::other("the TUN device took only part of a packet"));
        }
        Ok(())
    }
}
