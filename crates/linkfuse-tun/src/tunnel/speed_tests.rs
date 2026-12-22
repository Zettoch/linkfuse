//! How fast the tunnel client is: a measurement, not a test of behaviour. Run it in release
//! mode, before and after a change, and compare the lines it prints:
//!
//! ```text
//! cargo test --release -p linkfuse-tun --lib client_speed -- --ignored --nocapture
//! ```
//!
//! A real `TunnelClient` and a real server (`run_threads`) talk over loopback, with one link and
//! without any adapter. The server's device is made here: it gives packets at the offered rate
//! (the download) and counts the packets it gets (the upload). All Mbit/s count the IP packets
//! only, without the tunnel's headers.
//!
//! The numbers depend on the PC and on what else runs on it. Compare runs of the same PC only.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use linkfuse_core::{Config, LinkKind, LinkTable, Treatment, link::LinkAddrs};
use linkfuse_server::{DEFAULT_CLIENT_INNER, PacketDevice, ServerConfig};
use linkfuse_wire::keys::StaticKeypair;
use tokio::sync::mpsc;

use super::*;

/// The size of every IP packet.
const LEN: usize = 1420;
/// The download rates offered, in Mbit/s. At the first one, almost nothing may be lost.
const OFFERED: [u64; 3] = [500, 1000, 2500];
/// Each phase runs this long before the counting starts.
const SETTLE: Duration = Duration::from_secs(1);
/// Each phase is counted this long.
const MEASURE: Duration = Duration::from_secs(3);

const INSIDE: [u8; 4] = [198, 18, 0, 1];
const OUTSIDE: [u8; 4] = [1, 1, 1, 1];

/// A UDP packet of `LEN` bytes from `src` to `dst`, with an empty payload.
fn packet(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0u8; LEN];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(LEN as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p
}

/// The server's device.
struct Device {
    /// Packets per second to give. 0: none.
    pps: AtomicU64,
    /// When the next packet is due.
    next: Mutex<Option<Instant>>,
    /// Packets the server took from the device.
    taken: AtomicU64,
    /// Packets the server wrote to the device.
    written: AtomicU64,
    packet: Vec<u8>,
}

impl PacketDevice for Device {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let pps = self.pps.load(Ordering::Relaxed);
            if pps == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            }
            {
                let now = Instant::now();
                let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
                let due = next.get_or_insert(now);
                if *due <= now {
                    // Never more than 2 ms behind, so there is no long burst after a stall.
                    let late_limit = now - Duration::from_millis(2);
                    *due = (*due).max(late_limit) + Duration::from_nanos(1_000_000_000 / pps);
                    self.taken.fetch_add(1, Ordering::Relaxed);
                    buf[..LEN].copy_from_slice(&self.packet);
                    return Ok(LEN);
                }
            }
            // Spin: a sleep is far too coarse for the gap between two packets.
            std::hint::spin_loop();
            tokio::task::yield_now().await;
        }
    }

    async fn send(&self, p: &[u8]) -> io::Result<()> {
        if p.len() == LEN {
            self.written.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

fn mbit(packets: u64, seconds: f64) -> f64 {
    packets as f64 * LEN as f64 * 8.0 / 1e6 / seconds
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "a measurement, run in release mode"]
async fn client_speed() {
    let (server_keys, client_keys) = (StaticKeypair::generate(), StaticKeypair::generate());
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let server: SocketAddr = socket.local_addr().expect("address");
    let device = Arc::new(Device {
        pps: AtomicU64::new(0),
        next: Mutex::new(None),
        taken: AtomicU64::new(0),
        written: AtomicU64::new(0),
        packet: packet(OUTSIDE, INSIDE),
    });
    let server_key = server_keys.public;
    let cfg = ServerConfig {
        listen: server,
        keypair: server_keys,
        client: client_keys.public,
        client_inner: DEFAULT_CLIENT_INNER,
        pinger: None,
    };
    let dev = Arc::clone(&device);
    // This thread never ends by itself. That is fine here: the test is ignored, so it runs in
    // a process of its own, which ends with it.
    std::thread::spawn(move || {
        let download = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        linkfuse_server::run_threads(cfg, socket, dev, download)
    });

    let table = Arc::new(LinkTable::new(Config::default()));
    let addrs = LinkAddrs { v4: Some(Ipv4Addr::new(127, 0, 0, 2)), v6: None };
    let _home = table.add_static("home", LinkKind::Ethernet, addrs, 10);
    let (to_adapter, mut from_tunnel) = mpsc::channel::<Vec<u8>>(1024);
    let params = TunnelParams { server, server_key, keypair: client_keys };
    let client = TunnelClient::start(params, Arc::clone(&table), to_adapter);
    let delivered = Arc::new(AtomicU64::new(0));
    let count = Arc::clone(&delivered);
    tokio::spawn(async move {
        while from_tunnel.recv().await.is_some() {
            count.fetch_add(1, Ordering::Relaxed);
        }
    });
    for _ in 0..200 {
        if client.is_up() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(client.is_up(), "{:?}", client.state());

    for offered in OFFERED {
        let pps = offered * 1_000_000 / 8 / LEN as u64;
        device.pps.store(pps, Ordering::Relaxed);
        tokio::time::sleep(SETTLE).await;
        let taken = device.taken.load(Ordering::Relaxed);
        let got = delivered.load(Ordering::Relaxed);
        let start = Instant::now();
        tokio::time::sleep(MEASURE).await;
        let seconds = start.elapsed().as_secs_f64();
        let taken = device.taken.load(Ordering::Relaxed) - taken;
        let got = delivered.load(Ordering::Relaxed) - got;
        // Of what the server took. Packets on their way at the two ends of the count can make
        // this a little negative. With nothing taken there is no figure, not a 0.
        let lost = if taken == 0 {
            " n/a".to_owned()
        } else {
            format!("{:>4.1}", (100.0 - got as f64 * 100.0 / taken as f64).max(0.0))
        };
        eprintln!(
            "client_speed down {offered:>5}: server took {:>5.0}, delivered {:>5.0} Mbit/s, lost {lost} %",
            mbit(taken, seconds),
            mbit(got, seconds),
        );
        assert!(client.is_up(), "{:?}", client.state());
        if offered == OFFERED[0] {
            // Almost nothing may be lost between the server and this end.
            assert!(got * 100 >= taken * 99, "only {got} of {taken} packets arrived");
            // And the rate must really have been offered: a server that takes nothing, or only
            // a part, must fail too. 90 %, not 99 %: the device drops the time it loses when
            // the PC leaves its thread waiting (up to 8 % less has been seen on a busy PC).
            let wanted = pps as f64 * seconds;
            assert!(got as f64 >= wanted * 0.9, "only {got} of {wanted:.0} offered packets arrived");
        }
    }
    device.pps.store(0, Ordering::Relaxed);
    tokio::time::sleep(SETTLE).await;

    // The upload has no offered rate: packets are queued as fast as this task can.
    let up = packet(INSIDE, OUTSIDE);
    let flood = async |time: Duration| {
        let start = Instant::now();
        while start.elapsed() < time {
            for _ in 0..32 {
                // A full queue drops the packet; a tunnel that is down fails the check below.
                let _ = client.send(&up, Treatment::default());
            }
            tokio::task::yield_now().await;
        }
    };
    flood(SETTLE).await;
    let written = device.written.load(Ordering::Relaxed);
    let start = Instant::now();
    flood(MEASURE).await;
    let seconds = start.elapsed().as_secs_f64();
    let written = device.written.load(Ordering::Relaxed) - written;
    eprintln!("client_speed up     max: delivered {:>5.0} Mbit/s", mbit(written, seconds));
    assert!(written > 0, "no upload packet reached the server");
    assert!(client.is_up(), "{:?}", client.state());
}
