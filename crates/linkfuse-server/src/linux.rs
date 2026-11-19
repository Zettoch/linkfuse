//! The Linux daemon: commands, and attaching to the TUN device.
//!
//! The daemon does not need CAP_NET_ADMIN. systemd makes the TUN device before the server
//! starts (`ExecStartPre=+`, as root): a persistent device owned by the `linkfuse` user, with
//! its address, MTU and the route to the PC's addresses. The server only attaches to it.
//!
//! Exit codes: 0 done, 1 runtime error, 2 bad command line, 78 config error. systemd does not
//! restart the server after 78 (`RestartPreventExitStatus=78`), so a missing PC key does not
//! make a restart loop.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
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
        Command::CheckConfig { config } => check_config(&config),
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
    owner_hint(&cfg.key_file);
    print_public_key(&keypair.public);
    Ok(())
}

/// The service runs as `linkfuse` and must be able to read the key. A key made by root for the
/// first time belongs to root. The install script gives it to `linkfuse` right after `init`,
/// so the hint says that, and what to do after an `init` by hand.
fn owner_hint(key_file: &Path) {
    use std::os::unix::fs::MetadataExt;
    if std::fs::symlink_metadata(key_file).is_ok_and(|m| m.uid() == 0) {
        println!(
            "The key belongs to root for now. The install script gives it to the linkfuse user. \
             If you ran init yourself, run: chown linkfuse:linkfuse {}",
            key_file.display()
        );
    }
}

/// Checks the config and prints the settings in effect, one `name=value` per line.
fn check_config(path: &Path) -> Result<(), Failure> {
    let cfg = config::read(path).map_err(Failure::config)?;
    println!("{}", cfg.summary());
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

    // The config decides which PC may connect: refuse one that others could change.
    config::check_safe_location(path).map_err(Failure::config)?;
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
    runtime.block_on(serve(cfg, keypair, client))
}

/// An error that stopped the running server, logged. systemd starts it again.
fn stopped(e: io::Error) -> Failure {
    error!(error = %e, "the server stopped");
    Failure::runtime(format!("the server stopped: {e}"))
}

/// Packets longer than MAX_INNER cannot go through the tunnel and would be dropped. A device
/// with a bigger MTU is a setup error (exit 78): starting again would not help.
fn check_mtu(device: &str, mtu: u16) -> Result<(), Failure> {
    if usize::from(mtu) > MAX_INNER {
        return Err(Failure::config(format!(
            "the TUN device {device} has MTU {mtu}; it must be at most {MAX_INNER}. The service \
             sets it: run scripts/server-install.sh again to restore the service file"
        )));
    }
    Ok(())
}

async fn serve(cfg: Config, keypair: StaticKeypair, client: PublicKey) -> Result<(), Failure> {
    // Attach only: no address, MTU or up/down change, so no CAP_NET_ADMIN is needed. Attaching
    // to a persistent device works for its owner (`ip tuntap add ... user linkfuse`).
    let device = tun_rs::DeviceBuilder::new()
        .name(cfg.tun_name.as_str())
        .inherit_enable_state()
        .build_async()
        .map_err(|e| {
            stopped(io::Error::new(
                e.kind(),
                format!(
                    "could not open the TUN device {} ({e}). systemd makes it before the server starts: start the server with systemctl",
                    cfg.tun_name
                ),
            ))
        })?;
    check_mtu(&cfg.tun_name, device.mtu().map_err(stopped)?)?;
    let socket = UdpSocket::bind(SocketAddr::V4(cfg.listen))
        .await
        .map_err(|e| {
            stopped(io::Error::new(
                e.kind(),
                format!("could not listen on {}: {e}", cfg.listen),
            ))
        })?;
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
    linkfuse_server::run(server_cfg, socket, Arc::new(Tun(device)))
        .await
        .map_err(stopped)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_mtu_above_the_tunnel_limit_is_a_config_error() {
        assert!(check_mtu("lf0", 1420).is_ok());
        assert!(check_mtu("lf0", 576).is_ok());
        let Err(failure) = check_mtu("lf0", 1500) else {
            panic!("MTU 1500 is refused");
        };
        // 78: systemd does not restart the server over and over.
        assert_eq!(failure.code, EXIT_CONFIG);
        assert!(failure.message.contains("lf0") && failure.message.contains("1420"));
    }

    #[test]
    fn the_mtu_limit_is_exactly_the_tunnels_inner_limit() {
        // One more than the limit is refused with exit 78; the extremes behave too.
        assert_eq!(usize::from(u16::try_from(MAX_INNER).expect("fits")), MAX_INNER);
        assert!(check_mtu("lf0", u16::try_from(MAX_INNER).expect("fits")).is_ok());
        for mtu in [u16::try_from(MAX_INNER + 1).expect("fits"), u16::MAX] {
            let Err(failure) = check_mtu("lf0", mtu) else { panic!("MTU {mtu} is refused") };
            assert_eq!(failure.code, EXIT_CONFIG);
            assert!(failure.message.contains(&mtu.to_string()), "{}", failure.message);
        }
        assert!(check_mtu("lf0", 0).is_ok());
    }
}
