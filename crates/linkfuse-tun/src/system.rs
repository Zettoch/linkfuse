//! Starting and stopping whole-system mode (Windows).

use crate::flows::{self, FlowCtx, in_net};
use crate::pipe::{PacketPipe, PipeStats};
use crate::routes::RouteGuard;
use crate::{ADAPTER_DESCRIPTION, ADAPTER_NAME, SystemError, dll, v6block};
use ipstack::{IpStack, IpStackConfig, IpStackStream, TcpConfig};
use linkfuse_core::LinkTable;
use linkfuse_core::config::Ipv6Mode;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tun_rs::{AsyncDevice, DeviceBuilder};

/// Packets buffered between the adapter and the stack, per direction.
const PIPE_DEPTH: usize = 1024;
/// The adapter's IPv6 address in block mode: a fixed unique-local (ULA, fc00::/7) address,
/// never routed on the internet.
const ADAPTER_V6: Ipv6Addr = Ipv6Addr::new(0xfd4c, 0x696e, 0x6b46, 0, 0, 0, 0, 1);

/// Aborts its tasks when dropped (a dropped `JoinHandle` alone would leave them running).
#[derive(Debug, Default)]
struct Tasks(Vec<JoinHandle<()>>);

impl Drop for Tasks {
    fn drop(&mut self) {
        for t in &self.0 {
            t.abort();
        }
    }
}

/// Running whole-system mode. Dropping it removes the routes, then the adapter.
pub struct SystemMode {
    // Field order is drop order: routes first, then tasks, then the adapter.
    _routes: RouteGuard,
    _tasks: Tasks,
    _device: Arc<AsyncDevice>,
    pub if_index: u32,
    pub stats: Arc<PipeStats>,
}

impl std::fmt::Debug for SystemMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemMode").field("if_index", &self.if_index).finish_non_exhaustive()
    }
}

fn adapter_error(e: std::io::Error) -> SystemError {
    let denied = e.kind() == std::io::ErrorKind::PermissionDenied
        || e.raw_os_error() == Some(5) // ERROR_ACCESS_DENIED
        || e.to_string().to_ascii_lowercase().contains("access is denied");
    if denied { SystemError::NotElevated } else { SystemError::Adapter(e) }
}

/// Start whole-system mode. `table` must already be refreshed (links discovered).
pub async fn start(table: Arc<LinkTable>) -> Result<SystemMode, SystemError> {
    let cfg = table.config().clone();
    let sys = &cfg.system;

    // Refuse an address range that overlaps a real link: traffic to it would be ambiguous.
    for l in table.links() {
        if let Some(v4) = l.addrs().v4
            && in_net(v4, sys.address, sys.prefix_len)
        {
            return Err(SystemError::AddressClash(format!("{}/{}", sys.address, sys.prefix_len), format!("{} ({v4})", l.name)));
        }
    }

    let dll_path = dll::locate_verified()?;
    let dll_str = dll_path
        .to_str()
        .ok_or_else(|| SystemError::Adapter(std::io::Error::other("wintun.dll path is not valid Unicode")))?
        .to_string();

    let block_v6 = sys.ipv6 == Ipv6Mode::Block;
    let mut builder = DeviceBuilder::new()
        .name(ADAPTER_NAME)
        .description(ADAPTER_DESCRIPTION)
        .ipv4(sys.address, sys.prefix_len, None)
        .mtu(sys.mtu)
        .wintun_file(dll_str);
    if block_v6 {
        // A private (ULA) address so Windows can route IPv6 to the adapter, where it's refused.
        builder = builder.ipv6(ADAPTER_V6, 64u8);
    }
    let device = Arc::new(builder.build_async().map_err(adapter_error)?);
    let if_index = device.if_index().map_err(SystemError::Adapter)?;
    tracing::info!(if_index, address = %sys.address, "LinkFuse adapter created");

    // Adapter <-> stack packet pipe.
    let stats = Arc::new(PipeStats::default());
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(PIPE_DEPTH);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(PIPE_DEPTH);
    let mut tasks = Tasks::default();

    let reader = Arc::clone(&device);
    let reply_tx = out_tx.clone();
    let reader_stats = Arc::clone(&stats);
    let buf_len = usize::from(sys.mtu).max(1500) + 64;
    tasks.0.push(tokio::spawn(async move {
        let mut buf = vec![0u8; buf_len];
        loop {
            match reader.recv(&mut buf).await {
                Ok(0) => continue,
                Ok(n) => {
                    let pkt = &buf[..n];
                    if block_v6 && v6block::is_ipv6(pkt) {
                        // Refuse here; IPv6 never reaches the stack or a real link.
                        if let Some(reply) = v6block::reject(pkt) {
                            reader_stats.v6_refused.fetch_add(1, Relaxed);
                            let _ = reply_tx.try_send(reply);
                        }
                        continue;
                    }
                    if in_tx.send(pkt.to_vec()).await.is_err() {
                        return;
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "reading from the LinkFuse adapter failed");
                    return;
                }
            }
        }
    }));
    let writer = Arc::clone(&device);
    tasks.0.push(tokio::spawn(async move {
        while let Some(pkt) = out_rx.recv().await {
            if let Err(e) = writer.send(&pkt).await {
                tracing::debug!(error = %e, "writing to the LinkFuse adapter failed");
            }
        }
    }));

    // Userspace TCP/IP stack.
    let mut ip_cfg = IpStackConfig::default();
    ip_cfg.mtu(sys.mtu).map_err(|e| SystemError::Stack(e.to_string()))?;
    ip_cfg.udp_timeout(sys.udp_idle_timeout());
    let mut tcp_cfg = TcpConfig::default();
    tcp_cfg.timeout = cfg.proxy.idle_timeout(); // default 60 s would drop quiet SSH/chat sessions
    ip_cfg.with_tcp_config(tcp_cfg);
    let stack = IpStack::new(ip_cfg, PacketPipe::new(in_rx, out_tx, Arc::clone(&stats)));

    let ctx = Arc::new(FlowCtx {
        table: Arc::clone(&table),
        limits: Arc::new(Semaphore::new(cfg.proxy.max_connections)),
        connect_timeout: cfg.proxy.connect_timeout(),
        idle: cfg.proxy.idle_timeout(),
        udp_idle: sys.udp_idle_timeout(),
        own_net: (sys.address, sys.prefix_len),
    });
    tasks.0.push(tokio::spawn(serve(stack, ctx)));

    // Routes last, once everything above is ready to carry traffic.
    let routes = RouteGuard::add_split_default(if_index, block_v6).map_err(SystemError::Routes)?;
    if block_v6 {
        tracing::info!("system routes added: IPv4 internet traffic goes through LinkFuse; IPv6 is refused so apps use IPv4");
    } else {
        tracing::info!("system routes added: IPv4 internet traffic goes through LinkFuse; IPv6 uses its normal route");
    }

    Ok(SystemMode { _routes: routes, _tasks: tasks, _device: device, if_index, stats })
}

async fn serve(mut stack: IpStack, ctx: Arc<FlowCtx>) {
    loop {
        let stream = match stack.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "system mode TCP/IP stack stopped");
                return;
            }
        };
        match stream {
            IpStackStream::Tcp(tcp) => {
                let dst = tcp.peer_addr();
                if ctx.is_own(dst.ip()) {
                    continue;
                }
                let Ok(permit) = Arc::clone(&ctx.limits).try_acquire_owned() else {
                    tracing::warn!("system mode connection limit reached; dropping a TCP connection");
                    continue;
                };
                let ctx = Arc::clone(&ctx);
                tokio::spawn(async move {
                    let _permit = permit;
                    flows::tcp_flow(tcp, dst, &ctx).await;
                });
            }
            IpStackStream::Udp(udp) => {
                let dst = udp.peer_addr();
                if ctx.is_own(dst.ip()) {
                    continue;
                }
                let Ok(permit) = Arc::clone(&ctx.limits).try_acquire_owned() else {
                    tracing::warn!("system mode connection limit reached; dropping a UDP flow");
                    continue;
                };
                let ctx = Arc::clone(&ctx);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = flows::udp_flow(udp, dst, &ctx).await {
                        tracing::debug!(%dst, error = %e, "system-mode UDP flow ended with error");
                    }
                });
            }
            // ICMP and other protocols are not forwarded.
            _ => {}
        }
    }
}
