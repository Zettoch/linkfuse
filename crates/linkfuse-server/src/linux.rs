//! The Linux daemon: commands, and attaching to the TUN device.
//!
//! The daemon does not need CAP_NET_ADMIN. systemd makes the TUN device before the server
//! starts (`ExecStartPre=+`, as root): a persistent device owned by the `linkfuse` user, with
//! its address, MTU and the route to the PC's addresses. The server only attaches to it.
//!
//! Exit codes: 0 done, 1 runtime error, 2 bad command line, 78 config error. systemd does not
//! restart the server after 78 (`RestartPreventExitStatus=78`), so a missing PC key does not
//! make a restart loop.

use std::io::{self, IoSlice};
use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use linkfuse_server::cli::{self, Command, USAGE};
use linkfuse_server::config::{self, Config, DEFAULT_CONFIG_TEXT};
use linkfuse_server::keyfile;
use linkfuse_server::measure::{IcmpPinger, SharedPinger};
use linkfuse_server::{
    DEFAULT_CLIENT_INNER, MAX_READ_BATCH, PacketDevice, ServerConfig, checked_read_len,
};
use linkfuse_wire::keys::{PublicKey, StaticKeypair};
use linkfuse_wire::session::MAX_INNER;
use tracing::{debug, error, info, warn};
// The offload parts of tun-rs are public but hidden from its docs. If an update moves them,
// the build fails; nothing changes quietly.
use tun_rs::{
    VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_UDP_L4, VIRTIO_NET_HDR_LEN, VirtioNetHdr,
    gso_split,
};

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
        Command::Version => {
            println!("linkfuse-server {}", env!("CARGO_PKG_VERSION"));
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
    // The download thread's runtime. The upload thread's is made by `run_threads`.
    let download = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Failure::runtime(format!("could not start: {e}")))?;
    serve(cfg, keypair, client, download)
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

/// Runs the server on two threads, one per direction (`linkfuse_server::run_threads`).
///
/// The device is one file handle, shared by both threads. It is opened in the download
/// thread's runtime, as that thread waits for its reads. The upload thread only writes to it,
/// and a write to a TUN device does not wait: the kernel takes the packet at once. So there is
/// one queue, as before (no multi-queue device), and offload keeps working. The socket is
/// shared the other way round: one handle in the upload thread's runtime, which waits for its
/// datagrams, and the download thread sends on it too.
fn serve(
    cfg: Config,
    keypair: StaticKeypair,
    client: PublicKey,
    download: tokio::runtime::Runtime,
) -> Result<(), Failure> {
    let opened = {
        let _download_runtime = download.enter();
        Tun::open(&cfg.tun_name)
    };
    let device = opened.map_err(|e| {
        stopped(io::Error::new(
            e.kind(),
            format!(
                "could not open the TUN device {} ({e}). systemd makes it before the server \
                 starts: start the server with systemctl",
                cfg.tun_name
            ),
        ))
    })?;
    check_mtu(&cfg.tun_name, device.dev.mtu().map_err(stopped)?)?;
    let socket = UdpSocket::bind(SocketAddr::V4(cfg.listen))
        .map_err(|e| {
            stopped(io::Error::new(
                e.kind(),
                format!("could not listen on {}: {e}", cfg.listen),
            ))
        })?;
    info!(
        listen = %cfg.listen,
        device = %cfg.tun_name,
        offload = device.offload.is_some(),
        "the server is running"
    );
    let server_cfg = ServerConfig {
        listen: SocketAddr::V4(cfg.listen),
        keypair,
        client,
        client_inner: DEFAULT_CLIENT_INNER,
        pinger: Some(SharedPinger::new(IcmpPinger::new())),
    };
    linkfuse_server::run_threads(server_cfg, socket, Arc::new(device), download).map_err(stopped)
}

/// The most packets one offload read may hold. The service sets the device's `gso_max_segs`
/// to this, so the kernel makes no longer run; a longer one would be dropped whole.
const OFFLOAD_SEGMENTS: usize = MAX_READ_BATCH;

/// The read buffer with offload: a virtio-net header and the biggest IPv4 packet.
const OFFLOAD_READ: usize = VIRTIO_NET_HDR_LEN + 65_535;

/// The warning about runs too long for the reader is logged at most this often.
const LONG_RUN_WARN_EVERY: Duration = Duration::from_secs(60);

/// virtio_net.h: the header's flag for a checksum still to be done, and its GSO types.
const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

/// The Linux TUN device as the server's packet device.
///
/// With offload (`IFF_VNET_HDR`, TCP and UDP segmentation offload), the kernel may hand over a
/// run of TCP or UDP segments of one flow as one big packet with a virtio-net header. It is
/// split here into plain packets, each with its own IP and transport header and checksums,
/// before the server sees them. So each real packet still goes through the server's checks on
/// its own (its length among them). Packets written to the device stay plain: each write has
/// a header that says "no offload".
struct Tun {
    dev: tun_rs::AsyncDevice,
    /// The device's name, for the logs.
    name: String,
    /// With offload: the buffer for one read.
    offload: Option<tokio::sync::Mutex<OffloadRead>>,
}

/// What an offload read needs: its buffer, and when a run too long for the reader was last
/// warned about.
struct OffloadRead {
    raw: Vec<u8>,
    long_run_warned: Option<Instant>,
}

/// True when a warning last given at `last` may be given again at `now`.
fn warn_due(last: Option<Instant>, now: Instant) -> bool {
    last.is_none_or(|t| now.saturating_duration_since(t) >= LONG_RUN_WARN_EVERY)
}

/// Why an offload read was dropped.
#[derive(Debug)]
enum Dropped {
    /// A run of more segments than the reader has buffers. The kernel makes none when the
    /// device's `gso_max_segs` is at most `OFFLOAD_SEGMENTS`.
    TooLong { segments: usize },
    /// A read that is not well formed.
    Bad(io::Error),
}

impl From<io::Error> for Dropped {
    fn from(e: io::Error) -> Dropped {
        Dropped::Bad(e)
    }
}

/// The length of the one packet that `Tun::recv` read with offload: `n` packets, their lengths
/// in `lens`. A read that is not one packet (dropped, or a run) is an error, not 0: 0 bytes
/// means the device is gone.
fn one_packet(n: usize, lens: [usize; 1]) -> io::Result<usize> {
    match n {
        1 => Ok(lens[0]),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the TUN read was not one packet",
        )),
    }
}

impl Tun {
    /// Attaches to the device. Attach only: no address, MTU or up/down change, so no
    /// CAP_NET_ADMIN is needed. Attaching to a persistent device works for its owner
    /// (`ip tuntap add ... user linkfuse`), and so does turning on offload for this attach.
    /// Without offload the server still works, one packet per read.
    fn open(name: &str) -> io::Result<Tun> {
        let builder = || {
            tun_rs::DeviceBuilder::new()
                .name(name)
                .inherit_enable_state()
        };
        match builder().offload(true).build_async() {
            Ok(dev) if dev.tcp_gso() => {
                return Ok(Tun {
                    dev,
                    name: name.to_string(),
                    offload: Some(tokio::sync::Mutex::new(OffloadRead {
                        raw: vec![0u8; OFFLOAD_READ],
                        long_run_warned: None,
                    })),
                });
            }
            Ok(_) => info!("TUN offload is not available; one packet per read"),
            Err(e) => info!(error = %e, "TUN offload is not available; one packet per read"),
        }
        Ok(Tun {
            dev: builder().build_async()?,
            name: name.to_string(),
            offload: None,
        })
    }

    /// One offload read, split into `bufs`. Returns how many packets; 0 when the read held
    /// nothing usable (it is dropped).
    async fn recv_offload<B: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        state: &tokio::sync::Mutex<OffloadRead>,
        bufs: &mut [B],
        lens: &mut [usize],
    ) -> io::Result<usize> {
        let mut state = state.lock().await;
        let OffloadRead {
            raw,
            long_run_warned,
        } = &mut *state;
        // 0 bytes is an error: the server stops and systemd restarts it, no busy loop.
        let n = checked_read_len(self.dev.recv(raw).await?)?;
        let read = raw.get_mut(..n).unwrap_or_default();
        match split_offload_read(read, bufs, lens) {
            Ok(n) => Ok(n),
            Err(Dropped::TooLong { segments }) => {
                debug!(segments, "dropped a run from the TUN device: too many segments");
                // Not malformed: the device makes runs this long. Say so at the default level,
                // once a minute at most.
                let now = Instant::now();
                if warn_due(*long_run_warned, now) {
                    *long_run_warned = Some(now);
                    warn!(
                        segments,
                        "dropped a run of packets from the TUN device: one read takes at most \
                         {OFFLOAD_SEGMENTS}. Check that the service sets gso_max_segs \
                         {OFFLOAD_SEGMENTS} on {} (ip -d link show {})",
                        self.name,
                        self.name
                    );
                }
                Ok(0)
            }
            Err(Dropped::Bad(e)) => {
                debug!(error = %e, "dropped a packet from the TUN device");
                Ok(0)
            }
        }
    }
}

impl PacketDevice for Tun {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match &self.offload {
            // 0 bytes is an error: the server stops and systemd restarts it, no busy loop.
            None => checked_read_len(self.dev.recv(buf).await?),
            // The server reads with `recv_batch`, so this is not used with offload. A read
            // that is not one packet is an error (`one_packet`).
            Some(state) => {
                let mut lens = [0];
                let n = self.recv_offload(state, &mut [buf], &mut lens).await?;
                one_packet(n, lens)
            }
        }
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        let n = match self.offload {
            None => self.dev.send(packet).await?,
            Some(_) => {
                // An all-zero header: no checksum to do, no segmentation.
                let header = [0u8; VIRTIO_NET_HDR_LEN];
                let parts = [IoSlice::new(&header), IoSlice::new(packet)];
                self.dev.send_vectored(&parts).await?.saturating_sub(VIRTIO_NET_HDR_LEN)
            }
        };
        if n != packet.len() {
            return Err(io::Error::other("the TUN device took only part of a packet"));
        }
        Ok(())
    }

    fn batch_size(&self) -> usize {
        if self.offload.is_some() {
            OFFLOAD_SEGMENTS
        } else {
            1
        }
    }

    async fn recv_batch(&self, bufs: &mut [Vec<u8>], lens: &mut [usize]) -> io::Result<usize> {
        match &self.offload {
            Some(state) => self.recv_offload(state, bufs, lens).await,
            None => {
                let (Some(buf), Some(len)) = (bufs.first_mut(), lens.first_mut()) else {
                    return Ok(0);
                };
                *len = self.recv(buf).await?;
                Ok(1)
            }
        }
    }
}

/// Splits one offload read (a virtio-net header, then a packet) into plain packets: packet `i`
/// into `bufs[i]`, its length into `lens[i]`. Returns how many. An error when the read is
/// malformed (`Bad`), or when it is a run of more segments than `bufs` (`TooLong`).
fn split_offload_read<B: AsRef<[u8]> + AsMut<[u8]>>(
    read: &mut [u8],
    bufs: &mut [B],
    lens: &mut [usize],
) -> Result<usize, Dropped> {
    let bad =
        |what: &str| Dropped::Bad(io::Error::new(io::ErrorKind::InvalidData, what.to_string()));
    if read.len() <= VIRTIO_NET_HDR_LEN {
        return Err(bad("shorter than its header"));
    }
    let (head, packet) = read.split_at_mut(VIRTIO_NET_HDR_LEN);
    let mut hdr = VirtioNetHdr::decode(head)?;
    if hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE {
        if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
            finish_checksum(packet, usize::from(hdr.csum_start), usize::from(hdr.csum_offset))
                .ok_or_else(|| bad("its checksum fields are out of range"))?;
        }
        let (Some(buf), Some(len)) = (bufs.first_mut(), lens.first_mut()) else {
            return Err(bad("no buffer"));
        };
        let out = buf
            .as_mut()
            .get_mut(..packet.len())
            .ok_or_else(|| bad("longer than a buffer"))?;
        out.copy_from_slice(packet);
        *len = packet.len();
        return Ok(1);
    }
    // A run of segments. Only IPv4 comes: the device has no IPv6 address or route.
    if packet.first().map(|b| b >> 4) != Some(4) {
        return Err(bad("a segment run that is not IPv4"));
    }
    // The kernel's header length is not reliable for forwarded packets; use the transport
    // header's own length, as tun-rs does.
    let csum_start = usize::from(hdr.csum_start);
    let transport = match hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN {
        VIRTIO_NET_HDR_GSO_TCPV4 => {
            let offset = packet
                .get(csum_start + 12)
                .ok_or_else(|| bad("a TCP run without a TCP header"))?;
            let len = usize::from(offset >> 4) * 4;
            if !(20..=60).contains(&len) {
                return Err(bad("a TCP run with a bad header length"));
            }
            len
        }
        VIRTIO_NET_HDR_GSO_UDP_L4 => 8,
        _ => return Err(bad("an unknown kind of segment run")),
    };
    hdr.hdr_len = u16::try_from(csum_start + transport).map_err(|_| bad("a header too long"))?;
    // A run longer than the buffers is told apart from a malformed one: the service's
    // `gso_max_segs` setting prevents it, so the reader warns about it. This count trusts the
    // kernel's `gso_size`: the kernel writes the header, not the peer. A wrong value only gives
    // a wrong count here (and a drop or a warning); `gso_split` checks the sizes itself.
    let gso_size = usize::from(hdr.gso_size);
    if gso_size > 0 {
        let segments = packet
            .len()
            .saturating_sub(usize::from(hdr.hdr_len))
            .div_ceil(gso_size);
        if segments > bufs.len() {
            return Err(Dropped::TooLong { segments });
        }
    }
    // Checks the rest (sizes, checksum place, buffer space) and makes each packet's headers
    // and checksums.
    let n = gso_split(packet, hdr, bufs, lens, 0, false)?;
    Ok(n)
}

/// Finishes a checksum the kernel left to do: the ones' complement sum from `start` to the
/// end, over the partial sum it left at `start + offset`. `None` when the fields are out of
/// range.
fn finish_checksum(packet: &mut [u8], start: usize, offset: usize) -> Option<()> {
    let at = start.checked_add(offset)?;
    let field = packet.get(at..at.checked_add(2)?)?;
    let initial = u32::from(u16::from_be_bytes([field[0], field[1]]));
    packet.get_mut(at..at + 2)?.fill(0);
    let mut sum = initial;
    for pair in packet.get(start..)?.chunks(2) {
        let word = u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]);
        sum += u32::from(word);
        // Fold now and then, so the sum never overflows.
        if sum > 0xFFFF_0000 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    // 0 goes out as 0xFFFF, the same in ones' complement: for UDP, 0 would mean "no checksum".
    let checksum = match !u16::try_from(sum).ok()? {
        0 => 0xFFFF,
        c => c,
    };
    packet.get_mut(at..at + 2)?.copy_from_slice(&checksum.to_be_bytes());
    Some(())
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

    // ---- Offload reads ----

    const SRC: [u8; 4] = [203, 0, 113, 20];
    const DST: [u8; 4] = [198, 18, 0, 2];

    /// The ones' complement sum of `data` on top of `initial`, folded to 16 bits.
    fn ones_sum(data: &[u8], initial: u32) -> u16 {
        let mut sum = initial;
        for pair in data.chunks(2) {
            sum += u32::from(u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]));
        }
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        u16::try_from(sum).expect("folded")
    }

    /// The pseudo-header sum of a transport segment of `len` bytes.
    fn pseudo(proto: u8, len: usize) -> u32 {
        let mut p = Vec::new();
        p.extend_from_slice(&SRC);
        p.extend_from_slice(&DST);
        p.extend_from_slice(&[0, proto]);
        p.extend_from_slice(&u16::try_from(len).expect("len").to_be_bytes());
        u32::from(ones_sum(&p, 0))
    }

    /// An IPv4 TCP packet with `payload`, its checksums not set. Sequence number `seq`.
    fn tcp_packet(seq: u32, payload: &[u8]) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&u16::try_from(total).unwrap_or(u16::MAX).to_be_bytes());
        p[4..6].copy_from_slice(&7u16.to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&SRC);
        p[16..20].copy_from_slice(&DST);
        p[20..22].copy_from_slice(&443u16.to_be_bytes());
        p[22..24].copy_from_slice(&50000u16.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        // Data offset 5 words; ACK and PSH.
        p[32] = 5 << 4;
        p[33] = 0x18;
        p[34..36].copy_from_slice(&64000u16.to_be_bytes());
        p[40..].copy_from_slice(payload);
        p
    }

    fn header(hdr: VirtioNetHdr) -> Vec<u8> {
        let mut h = vec![0u8; VIRTIO_NET_HDR_LEN];
        hdr.encode(&mut h).expect("encode");
        h
    }

    /// True when the packet's IP header checksum and its TCP checksum are right.
    fn checksums_hold(p: &[u8]) -> bool {
        let ip_ok = ones_sum(&p[..20], 0) == 0xFFFF;
        let tcp_ok = ones_sum(&p[20..], pseudo(6, p.len() - 20)) == 0xFFFF;
        ip_ok && tcp_ok
    }

    fn buffers(n: usize) -> (Vec<Vec<u8>>, Vec<usize>) {
        (vec![vec![0u8; 1500]; n], vec![0; n])
    }

    #[test]
    fn a_plain_offload_read_is_one_packet() {
        let packet = tcp_packet(1, b"hello");
        let mut read = header(VirtioNetHdr::default());
        read.extend_from_slice(&packet);
        let (mut bufs, mut lens) = buffers(4);
        assert_eq!(split_offload_read(&mut read, &mut bufs, &mut lens).expect("split"), 1);
        assert_eq!(&bufs[0][..lens[0]], &packet[..]);
    }

    #[test]
    fn a_checksum_left_to_do_is_finished() {
        // As the kernel leaves it: the pseudo-header sum in the TCP checksum field.
        let mut packet = tcp_packet(1, b"some data, odd length");
        let segment = packet.len() - 20;
        let partial = u16::try_from(pseudo(6, segment)).expect("folded");
        packet[36..38].copy_from_slice(&partial.to_be_bytes());
        let ip = !ones_sum(&packet[..20], 0);
        packet[10..12].copy_from_slice(&ip.to_be_bytes());
        let mut read = header(VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            csum_start: 20,
            csum_offset: 16,
            ..VirtioNetHdr::default()
        });
        read.extend_from_slice(&packet);
        let (mut bufs, mut lens) = buffers(1);
        assert_eq!(split_offload_read(&mut read, &mut bufs, &mut lens).expect("split"), 1);
        assert_eq!(lens[0], packet.len());
        assert!(checksums_hold(&bufs[0][..lens[0]]));
    }

    #[test]
    fn a_tcp_run_is_split_into_plain_packets() {
        // 3 full segments of 1,380 bytes and a short one, as from a forwarded download.
        let payload: Vec<u8> = (0..3 * 1380 + 500).map(|i| (i % 251) as u8).collect();
        let run = tcp_packet(1000, &payload);
        let mut read = header(VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            // The kernel's value is not used.
            hdr_len: 9999,
            gso_size: 1380,
            csum_start: 20,
            csum_offset: 16,
        });
        read.extend_from_slice(&run);
        let (mut bufs, mut lens) = buffers(OFFLOAD_SEGMENTS);
        let n = split_offload_read(&mut read, &mut bufs, &mut lens).expect("split");
        assert_eq!(n, 4);
        let mut data = Vec::new();
        for (i, (buf, &len)) in bufs.iter().zip(&lens).take(n).enumerate() {
            let p = &buf[..len];
            assert_eq!(len, 40 + if i < 3 { 1380 } else { 500 });
            assert!(len <= MAX_INNER);
            assert_eq!(usize::from(u16::from_be_bytes([p[2], p[3]])), len, "total length");
            assert_eq!((&p[12..16], &p[16..20]), (&SRC[..], &DST[..]));
            let seq = u32::from_be_bytes([p[24], p[25], p[26], p[27]]);
            assert_eq!(seq, 1000 + 1380 * u32::try_from(i).expect("i"));
            // PSH only on the last one.
            assert_eq!(p[33] & 0x08 != 0, i == 3);
            assert!(checksums_hold(p), "segment {i}");
            data.extend_from_slice(&p[40..]);
        }
        assert_eq!(data, payload);
    }

    #[test]
    fn a_run_longer_than_the_buffers_is_dropped_whole() {
        let payload = vec![7u8; 5 * 100];
        let mut read = header(VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 100,
            csum_start: 20,
            csum_offset: 16,
        });
        read.extend_from_slice(&tcp_packet(1, &payload));
        let (mut bufs, mut lens) = buffers(4);
        // Told apart from a malformed read, so the reader can warn about it.
        assert!(matches!(
            split_offload_read(&mut read, &mut bufs, &mut lens),
            Err(Dropped::TooLong { segments: 5 })
        ));
        // With one more buffer it fits.
        let (mut bufs, mut lens) = buffers(5);
        assert_eq!(split_offload_read(&mut read, &mut bufs, &mut lens).expect("split"), 5);
    }

    #[test]
    fn the_long_run_warning_comes_once_a_minute_at_most() {
        let start = Instant::now();
        assert!(warn_due(None, start));
        assert!(!warn_due(Some(start), start));
        assert!(!warn_due(Some(start), start + LONG_RUN_WARN_EVERY - Duration::from_millis(1)));
        assert!(warn_due(Some(start), start + LONG_RUN_WARN_EVERY));
        // A clock that went back does not make it due.
        assert!(!warn_due(Some(start + Duration::from_secs(5)), start));
    }

    #[test]
    fn recv_with_offload_gives_one_packet_or_an_error() {
        assert_eq!(one_packet(1, [40]).expect("one packet"), 40);
        // A dropped read or a run: an error, never 0 (0 means the device is gone).
        for n in [0, 2, OFFLOAD_SEGMENTS] {
            let err = one_packet(n, [40]).expect_err("not one packet");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{n} packets");
        }
    }

    #[test]
    fn malformed_offload_reads_are_errors_not_panics() {
        let run = tcp_packet(1, &[1u8; 300]);
        let good = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 100,
            csum_start: 20,
            csum_offset: 16,
        };
        let cases: Vec<(VirtioNetHdr, Vec<u8>)> = vec![
            // Checksum fields beyond the packet.
            (
                VirtioNetHdr {
                    gso_type: VIRTIO_NET_HDR_GSO_NONE,
                    csum_start: 5000,
                    ..good
                },
                run.clone(),
            ),
            (
                VirtioNetHdr {
                    gso_type: VIRTIO_NET_HDR_GSO_NONE,
                    csum_offset: u16::MAX,
                    ..good
                },
                run.clone(),
            ),
            // A run without a segment size, of an unknown kind, or with a bad TCP offset.
            (VirtioNetHdr { gso_size: 0, ..good }, run.clone()),
            (VirtioNetHdr { gso_type: 3, ..good }, run.clone()),
            (VirtioNetHdr { csum_start: 300, ..good }, run.clone()),
            (VirtioNetHdr { csum_offset: 6, ..good }, run.clone()),
            // Not IPv4, or cut short.
            (good, {
                let mut p = run.clone();
                p[0] = 0x60;
                p
            }),
            (good, run[..30].to_vec()),
            (good, {
                let mut p = run.clone();
                p[32] = 2 << 4;
                p
            }),
        ];
        for (i, (hdr, packet)) in cases.into_iter().enumerate() {
            let mut read = header(hdr);
            read.extend_from_slice(&packet);
            let (mut bufs, mut lens) = buffers(OFFLOAD_SEGMENTS);
            let result = split_offload_read(&mut read, &mut bufs, &mut lens);
            assert!(matches!(result, Err(Dropped::Bad(_))), "case {i}: {result:?}");
        }
        // Only a header, or less.
        for len in [0, 1, VIRTIO_NET_HDR_LEN] {
            let mut read = vec![0u8; len];
            let (mut bufs, mut lens) = buffers(1);
            let result = split_offload_read(&mut read, &mut bufs, &mut lens);
            assert!(matches!(result, Err(Dropped::Bad(_))), "{len} bytes: {result:?}");
        }
        // A plain packet longer than the buffer.
        let mut read = header(VirtioNetHdr::default());
        read.extend_from_slice(&tcp_packet(1, &[0u8; 2000]));
        let (mut bufs, mut lens) = buffers(1);
        let result = split_offload_read(&mut read, &mut bufs, &mut lens);
        assert!(matches!(result, Err(Dropped::Bad(_))), "{result:?}");
    }
}
