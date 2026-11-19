//! Starting and stopping whole-system mode (Windows).

use crate::datapath::{
    self, ANSWERS_QUEUE, DNS_QUEUE, DNS_WORKERS, Dispatch, DnsFront, LookupQueue, OwnerFn, TunnelDns, TunnelSetup,
};
use crate::dns::{ADAPTER_DNS, DnsService, DomainTable, UdpDirect};
use crate::flows::{self, FlowCtx, in_net};
use crate::pipe::PacketPipe;
use crate::routes::{DnsGuard, RouteGuard};
use crate::splitter::{FlowKey, Splitter, SplitterConfig};
use crate::tunnel::{StartClient, TunnelClient, TunnelCounters, TunnelParams, TunnelSlot, TunnelState};
use crate::{ADAPTER_DESCRIPTION, ADAPTER_NAME, SystemError, dll, v6block};
use ipstack::{IpStack, IpStackConfig, IpStackStream, TcpConfig};
use linkfuse_core::LinkTable;
use linkfuse_core::config::{Ipv6Mode, SystemConfig};
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tun_rs::{AsyncDevice, DeviceBuilder};

/// Packets buffered between the adapter and the stack, per direction.
const PIPE_DEPTH: usize = 1024;
/// The adapter's IPv6 address in block and route modes: a fixed unique-local (ULA, fc00::/7) address,
/// never routed on the internet.
const ADAPTER_V6: Ipv6Addr = Ipv6Addr::new(0xfd4c, 0x696e, 0x6b46, 0, 0, 0, 0, 1);

/// What the adapter reader does with one captured packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Inbound {
    /// Hand it to the TCP/IP stack.
    Stack,
    /// Answer it with a refusal (`v6block::reject`); it never reaches the stack.
    Refuse,
}

/// Decide what to do with a captured packet. `v6_usable` is asked only for a new IPv6 TCP
/// connection in route mode, so the link table is consulted once per SYN, not per packet.
///
/// Route mode refuses only new IPv6 TCP connections (SYN) while no link can carry IPv6, so apps
/// fall back to IPv4; every other IPv6 packet passes, so established connections are never cut
/// (new UDP flows are dropped later, in `flows::udp_flow`).
fn classify(mode: Ipv6Mode, pkt: &[u8], v6_usable: impl FnOnce() -> bool) -> Inbound {
    if !v6block::is_ipv6(pkt) {
        return Inbound::Stack;
    }
    match mode {
        Ipv6Mode::Block => Inbound::Refuse,
        Ipv6Mode::Route if v6block::is_tcp_syn(pkt) && !v6_usable() => Inbound::Refuse,
        Ipv6Mode::Route | Ipv6Mode::Pass => Inbound::Stack,
    }
}

/// Where a captured packet goes when the splitter doesn't take it: IPv6 always, IPv4 without
/// the tunnel. Refused packets get their answer on `replies`. `false` once the stack is gone.
async fn captured(
    pkt: &[u8],
    v6_mode: Ipv6Mode,
    table: &LinkTable,
    dispatch: Option<&Dispatch>,
    stack: &mpsc::Sender<Vec<u8>>,
    replies: &mpsc::Sender<Vec<u8>>,
) -> bool {
    if let Some(dispatch) = dispatch
        && !v6block::is_ipv6(pkt)
    {
        return dispatch.ipv4(pkt, Instant::now()).await;
    }
    if classify(v6_mode, pkt, || table.has_usable_v6()) == Inbound::Refuse {
        // Refused here; this packet never reaches the stack or a real link.
        if let Some(reply) = v6block::reject(pkt) {
            let _ = replies.try_send(reply);
        }
        return true;
    }
    stack.send(pkt.to_vec()).await.is_ok()
}

/// Named tasks, aborted when dropped (a dropped `JoinHandle` alone would leave them running).
#[derive(Debug, Default)]
struct Tasks(Vec<(&'static str, JoinHandle<()>)>);

impl Tasks {
    fn spawn(&mut self, name: &'static str, task: impl std::future::Future<Output = ()> + Send + 'static) {
        self.0.push((name, tokio::spawn(task)));
    }
}

impl Drop for Tasks {
    fn drop(&mut self) {
        for (_, t) in &self.0 {
            t.abort();
        }
    }
}

/// Running whole-system mode. Dropping it removes the routes, then the adapter's DNS server,
/// then the adapter.
pub struct SystemMode {
    // Field order is drop order: routes first, then the DNS setting, then the tasks (aborted),
    // then the adapter last. The tunnel slot is shared with tasks and the engine (as an `Arc`);
    // the client in it is dropped (its task aborted) at once on drop, see `Drop` below.
    _routes: RouteGuard,
    _dns: Option<DnsGuard>,
    tasks: Tasks,
    tunnel: Option<Arc<TunnelSlot>>,
    /// Why a tunnel asked for at start is not used (see [`SystemMode::tunnel_refused`]).
    tunnel_refused: Option<String>,
    _device: Arc<AsyncDevice>,
}

impl Drop for SystemMode {
    fn drop(&mut self) {
        // The slot may outlive this struct for a moment (aborted tasks let go of it later): the
        // client must not.
        if let Some(slot) = &self.tunnel {
            slot.clear();
        }
    }
}

impl SystemMode {
    /// A task that should run as long as whole-system mode does, but has ended (it panicked, or
    /// the virtual adapter stopped answering): its name.
    pub fn stopped_task(&self) -> Option<&'static str> {
        if self.tunnel.as_ref().is_some_and(|t| t.client_stopped()) {
            return Some("the tunnel client");
        }
        self.tasks.0.iter().find(|(_, t)| t.is_finished()).map(|(name, _)| *name)
    }

    /// The tunnel's state, or `None` when no tunnel client runs.
    pub fn tunnel_state(&self) -> Option<TunnelState> {
        self.tunnel.as_ref().and_then(|t| t.state())
    }

    /// The tunnel's slot, or `None` when whole-system mode was started without the tunnel
    /// (then only a restart of whole-system mode can add it: the adapter's MTU and DNS server
    /// are set at start).
    pub fn tunnel(&self) -> Option<Arc<TunnelSlot>> {
        self.tunnel.clone()
    }

    /// Why a tunnel asked for at start was not set up (the adapter's address can't use it, or
    /// the program lookup couldn't start), with what to do. A restart with the same `[system]`
    /// settings would refuse the address again; a lookup thread that couldn't start may start
    /// next time, so that text says to restart LinkFuse.
    pub fn tunnel_refused(&self) -> Option<&str> {
        self.tunnel_refused.as_deref()
    }

    /// Stops the tunnel client (if one runs) and starts one for `params` (none for `None`),
    /// without restarting whole-system mode. `false` when whole-system mode runs without the
    /// tunnel (see [`SystemMode::tunnel`]).
    pub async fn set_tunnel(&self, params: Option<TunnelParams>) -> bool {
        match &self.tunnel {
            Some(slot) => {
                slot.set(params).await;
                true
            }
            None => false,
        }
    }
}

/// The running tunnel side of whole-system mode.
struct TunnelPath {
    slot: Arc<TunnelSlot>,
    dispatch: Arc<Dispatch>,
    front: Arc<DnsFront>,
}

/// Starts the program lookup thread (the real one is `LookupQueue::start`).
type StartLookups = fn(OwnerFn, mpsc::Sender<(FlowKey, Option<String>)>) -> std::io::Result<LookupQueue>;

/// Starts the tunnel slot (with a client if `setup` has parameters), the splitter, the app
/// lookup thread and the DNS service, and their tasks. Captured packets reach them through the
/// returned `dispatch`; the stack's input is `stack`, the adapter writer's is `adapter`.
///
/// `Err` (why, for a warning) when the lookup thread can't start. Nothing is left running then,
/// and whole-system mode goes on without the tunnel (fail-open).
#[expect(clippy::too_many_arguments, reason = "the parts of whole-system mode it joins; the test swaps start_lookups")]
async fn start_tunnel(
    setup: TunnelSetup,
    table: &Arc<LinkTable>,
    sys: &SystemConfig,
    mtu: u16,
    stack: &mpsc::Sender<Vec<u8>>,
    adapter: &mpsc::Sender<Vec<u8>>,
    tasks: &mut Tasks,
    start_lookups: StartLookups,
) -> Result<TunnelPath, String> {
    let server = match setup.params.as_ref().map(|p| p.server) {
        Some(SocketAddr::V4(a)) => Some(*a.ip()),
        _ => None,
    };
    // One channel for every client the slot runs, so the downstream task stays.
    let (down_tx, down_rx) = mpsc::channel(PIPE_DEPTH);
    let start_table = Arc::clone(table);
    let start: StartClient = Box::new(move |params, counters| {
        Box::new(TunnelClient::start_counted(params, Arc::clone(&start_table), down_tx.clone(), counters))
    });
    let slot = Arc::new(TunnelSlot::new(start, Arc::new(TunnelCounters::new(setup.day_bytes))));
    let up = {
        let slot = Arc::clone(&slot);
        move || slot.is_up()
    };
    let domains = Arc::new(DomainTable::new());
    let names = Arc::clone(&domains);
    let splitter = Splitter::new(
        Arc::clone(&setup.rules),
        Box::new(move |ip| names.lookup(ip)),
        Box::new(up.clone()),
        SplitterConfig { server, own_net: (sys.address, sys.prefix_len), udp_idle: sys.udp_idle_timeout() },
    );

    let (answers_tx, answers_rx) = mpsc::channel(ANSWERS_QUEUE);
    let owner: OwnerFn = Arc::new(linkfuse_core::procinfo::owner_exe);
    // First of everything that runs, so a failure leaves nothing behind.
    let lookups = start_lookups(owner, answers_tx)
        .map_err(|e| format!("cannot start the program lookup ({e}); running without the tunnel. Restart LinkFuse to try again."))?;

    let tunnel_dns = Arc::new(TunnelDns::new(slot.clone()));
    let service = DnsService::new(setup.rules, domains, Arc::new(UdpDirect::new()), tunnel_dns.clone(), Arc::new(up));
    let link_table = Arc::clone(table);
    let front = Arc::new(DnsFront {
        service,
        link: Box::new(move || datapath::link_dns(&link_table)),
        lookups: lookups.clone(),
        mtu,
    });

    let (dns_tx, dns_rx) = mpsc::channel(DNS_QUEUE);
    let splitter = Arc::new(Mutex::new(splitter));
    {
        // A stopped client's flows decide again (direct, or through the next client).
        let splitter = Arc::clone(&splitter);
        slot.set_on_stop(Box::new(move || {
            let forgotten = datapath::lock(&splitter).forget_tunnel_flows();
            tracing::debug!(forgotten, "tunnel client stopped: its flows decide again");
        }));
    }
    let dispatch = Arc::new(Dispatch {
        splitter,
        tunnel: slot.clone(),
        stack: stack.clone(),
        replies: adapter.clone(),
        dns: dns_tx,
        lookups,
    });
    tasks.spawn("passing on the tunnel's packets", datapath::downstream(down_rx, tunnel_dns, adapter.clone()));
    let state = {
        let slot = Arc::clone(&slot);
        move || slot.state()
    };
    tasks.spawn("the traffic splitter", datapath::run_splitter(Arc::clone(&dispatch), answers_rx, state));
    tasks.spawn("answering DNS questions", datapath::dns_pool(Arc::clone(&front), dns_rx, adapter.clone(), DNS_WORKERS));
    match setup.params {
        Some(params) => slot.set(Some(params)).await,
        None => tracing::info!("tunnel mode is off: no tunnel client runs"),
    }
    Ok(TunnelPath { slot, dispatch, front })
}

impl std::fmt::Debug for SystemMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemMode").finish_non_exhaustive()
    }
}

fn adapter_error(e: std::io::Error) -> SystemError {
    let denied = e.kind() == std::io::ErrorKind::PermissionDenied
        || e.raw_os_error() == Some(5) // ERROR_ACCESS_DENIED
        || e.to_string().to_ascii_lowercase().contains("access is denied");
    if denied { SystemError::NotElevated } else { SystemError::Adapter(e) }
}

/// Start whole-system mode. `table` must already be refreshed (links discovered).
///
/// With `tunnel`, the splitter sends the flows its rules pick through the tunnel, the adapter's
/// MTU is at most 1420, and the adapter's DNS server is LinkFuse itself (198.18.0.2), also
/// while no client runs (tunnel mode Off), so the client can be started and stopped later
/// ([`SystemMode::set_tunnel`]). Without it (or when the adapter's address can't use it),
/// everything is as before, except that a DNS server left on the adapter by a crash is always
/// cleared.
pub async fn start(table: Arc<LinkTable>, tunnel: Option<TunnelSetup>) -> Result<SystemMode, SystemError> {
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

    let plan = datapath::plan(sys, tunnel);
    if let Some(why) = &plan.warning {
        tracing::warn!("{why}");
    }
    let mtu = plan.mtu;

    let dll_path = dll::locate_verified()?;
    let dll_str = dll_path
        .to_str()
        .ok_or_else(|| SystemError::Adapter(std::io::Error::other("wintun.dll path is not valid Unicode")))?
        .to_string();

    let v6_mode = sys.ipv6;
    let capture_v6 = v6_mode.captures();
    let mut builder = DeviceBuilder::new()
        .name(ADAPTER_NAME)
        .description(ADAPTER_DESCRIPTION)
        .ipv4(sys.address, sys.prefix_len, None)
        .mtu(mtu)
        .wintun_file(dll_str);
    if capture_v6 {
        // A private (ULA) address so Windows can route IPv6 to the adapter (where it's refused
        // in block mode, or carried over links that have IPv6 in route mode).
        builder = builder.ipv6(ADAPTER_V6, 64u8);
    }
    let device = Arc::new(builder.build_async().map_err(adapter_error)?);
    let if_index = device.if_index().map_err(SystemError::Adapter)?;
    tracing::info!(if_index, address = %sys.address, "LinkFuse adapter created");
    // Always, with or without the tunnel: a crash while the tunnel was on can leave LinkFuse's
    // DNS server set on the adapter (Windows keeps it).
    if let Err(e) = DnsGuard::clear_leftover(if_index) {
        // Usually just "nothing to remove".
        tracing::debug!(error = %e, "clearing a leftover DNS server on the LinkFuse adapter failed");
    }

    // Adapter <-> stack packet pipe.
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(PIPE_DEPTH);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(PIPE_DEPTH);
    let mut tasks = Tasks::default();

    let mut tunnel_refused = plan.warning;
    let path = match plan.tunnel {
        Some(setup) => match start_tunnel(setup, &table, sys, mtu, &in_tx, &out_tx, &mut tasks, LookupQueue::start).await {
            Ok(path) => Some(path),
            Err(why) => {
                // The adapter keeps MTU 1420: harmless without the tunnel.
                tracing::warn!("{why}");
                tunnel_refused = Some(why);
                None
            }
        },
        None => None,
    };

    let reader = Arc::clone(&device);
    let reply_tx = out_tx.clone();
    let reader_table = Arc::clone(&table);
    let dispatch = path.as_ref().map(|p| Arc::clone(&p.dispatch));
    let buf_len = usize::from(sys.mtu).max(1500) + 64;
    tasks.spawn("reading from the virtual adapter", async move {
        let mut buf = vec![0u8; buf_len];
        loop {
            match reader.recv(&mut buf).await {
                Ok(0) => continue,
                Ok(n) => {
                    if !captured(&buf[..n], v6_mode, &reader_table, dispatch.as_deref(), &in_tx, &reply_tx).await {
                        return;
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "reading from the LinkFuse adapter failed");
                    return;
                }
            }
        }
    });
    let writer = Arc::clone(&device);
    let splitter = path.as_ref().map(|p| Arc::clone(&p.dispatch.splitter));
    tasks.spawn("writing to the virtual adapter", async move {
        while let Some(pkt) = out_rx.recv().await {
            if let Some(splitter) = &splitter {
                datapath::note_written(splitter, &pkt, Instant::now());
            }
            if let Err(e) = writer.send(&pkt).await {
                tracing::debug!(error = %e, "writing to the LinkFuse adapter failed");
            }
        }
    });

    // Userspace TCP/IP stack.
    let mut ip_cfg = IpStackConfig::default();
    ip_cfg.mtu(mtu).map_err(|e| SystemError::Stack(e.to_string()))?;
    ip_cfg.udp_timeout(sys.udp_idle_timeout());
    let mut tcp_cfg = TcpConfig::default();
    tcp_cfg.timeout = cfg.proxy.idle_timeout(); // default 60 s would drop quiet SSH/chat sessions
    ip_cfg.with_tcp_config(tcp_cfg);
    let stack = IpStack::new(ip_cfg, PacketPipe::new(in_rx, out_tx));

    let ctx = Arc::new(FlowCtx {
        table: Arc::clone(&table),
        limits: Arc::new(Semaphore::new(cfg.proxy.max_connections)),
        connect_timeout: cfg.proxy.connect_timeout(),
        idle: cfg.proxy.idle_timeout(),
        udp_idle: sys.udp_idle_timeout(),
        own_net: (sys.address, sys.prefix_len),
        move_back_hold: crate::flows::MOVE_BACK_HOLD,
    });
    let dns_front = path.as_ref().map(|p| Arc::clone(&p.front));
    tasks.spawn("the TCP/IP stack", serve(stack, ctx, dns_front));

    // LinkFuse answers the adapter's DNS server, so domain rules can see the names.
    let dns = match &path {
        Some(_) => match DnsGuard::set(if_index, ADAPTER_DNS) {
            Ok(guard) => Some(guard),
            Err(e) => {
                tracing::warn!(error = %e, "cannot make LinkFuse the adapter's DNS server; domain rules won't see names");
                None
            }
        },
        None => None,
    };

    // Routes last, once everything above is ready to carry traffic.
    let routes = RouteGuard::add_split_default(if_index, capture_v6).map_err(SystemError::Routes)?;
    match v6_mode {
        Ipv6Mode::Block => tracing::info!(
            "system routes added: IPv4 internet traffic goes through LinkFuse; IPv6 is refused so apps use IPv4"
        ),
        Ipv6Mode::Route => tracing::info!(
            "system routes added: IPv4 and IPv6 internet traffic go through LinkFuse; IPv6 uses the links that have it"
        ),
        Ipv6Mode::Pass => tracing::info!(
            "system routes added: IPv4 internet traffic goes through LinkFuse; IPv6 uses its normal route"
        ),
    }

    if path.is_some() {
        tracing::info!(mtu, "tunnel set up: LinkFuse answers the adapter's DNS at {ADAPTER_DNS}");
    }

    Ok(SystemMode { _routes: routes, _dns: dns, tasks, tunnel: path.map(|p| p.slot), tunnel_refused, _device: device })
}

/// Accept the stack's connections and flows. They belong to this task: when it is aborted
/// (LinkFuse stops or restarts), every one of them is closed too, instead of living on until it
/// times out. With `dns`, TCP connections to 198.18.0.2 port 53 are DNS questions it answers.
async fn serve(mut stack: IpStack, ctx: Arc<FlowCtx>, dns: Option<Arc<DnsFront>>) {
    let dns_server = SocketAddr::from((ADAPTER_DNS, 53));
    let mut running = JoinSet::new();
    loop {
        while running.try_join_next().is_some() {} // forget flows that have finished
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
                let to_dns = dns.as_ref().filter(|_| dst == dns_server).map(Arc::clone);
                if to_dns.is_none() && ctx.is_own(dst.ip()) {
                    continue;
                }
                let Ok(permit) = Arc::clone(&ctx.limits).try_acquire_owned() else {
                    tracing::warn!("system mode connection limit reached; dropping a TCP connection");
                    continue;
                };
                if let Some(front) = to_dns {
                    let from = match tcp.local_addr() {
                        SocketAddr::V4(a) => Some(a),
                        SocketAddr::V6(_) => None,
                    };
                    running.spawn(async move {
                        let _permit = permit;
                        front.serve_tcp(tcp, from).await;
                    });
                    continue;
                }
                let ctx = Arc::clone(&ctx);
                running.spawn(async move {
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
                running.spawn(async move {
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

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::{PacketBuilder, PacketBuilderStep, TcpHeader};

    const APP: [u8; 16] = [0xfd, 0x4c, 0x69, 0x6e, 0x6b, 0x46, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const SITE: [u8; 16] = [0x20, 0x01, 0x48, 0x60, 0x48, 0x2b, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0x0e];

    fn v6_tcp(flags: impl FnOnce(PacketBuilderStep<TcpHeader>) -> PacketBuilderStep<TcpHeader>) -> Vec<u8> {
        let mut v = Vec::new();
        flags(PacketBuilder::ipv6(APP, SITE, 64).tcp(50_000, 443, 1_000, 64_240)).write(&mut v, &[1]).expect("build");
        v
    }

    fn off_setup() -> TunnelSetup {
        let rules = linkfuse_core::tunnel_rules::TunnelRules::default();
        TunnelSetup { params: None, rules: Arc::new(linkfuse_core::tunnel_rules::LiveRules::new(rules)), day_bytes: None }
    }

    #[tokio::test]
    async fn a_lookup_thread_that_cannot_start_leaves_the_tunnel_out() {
        let table = Arc::new(LinkTable::new(linkfuse_core::Config::default()));
        let sys = SystemConfig::default();
        let (stack, _stack_rx) = mpsc::channel(1);
        let (adapter, _adapter_rx) = mpsc::channel(1);
        let mut tasks = Tasks::default();
        let failing: StartLookups = |_, _| Err(std::io::Error::other("no more threads"));
        let why = match start_tunnel(off_setup(), &table, &sys, 1420, &stack, &adapter, &mut tasks, failing).await {
            Ok(_) => panic!("refused"),
            Err(why) => why,
        };
        assert!(why.contains("program lookup") && why.contains("without the tunnel"), "{why}");
        // Unlike the address check, this can pass on the next start.
        assert!(why.contains("Restart LinkFuse to try again."), "{why}");
        assert!(tasks.0.is_empty(), "nothing left running");

        // A thread that starts: the tunnel side runs (no client while the mode is Off).
        let path = start_tunnel(off_setup(), &table, &sys, 1420, &stack, &adapter, &mut tasks, LookupQueue::start)
            .await
            .expect("starts");
        assert!(!path.slot.has_client());
        assert_eq!(tasks.0.len(), 3);
    }

    #[test]
    fn route_mode_gates_only_new_ipv6_tcp_connections() {
        let syn = v6_tcp(|b| b.syn());
        assert_eq!(classify(Ipv6Mode::Route, &syn, || true), Inbound::Stack, "IPv6 link available");
        assert_eq!(classify(Ipv6Mode::Route, &syn, || false), Inbound::Refuse, "none: reset, apps use IPv4");

        // Established connections are never cut, even with no usable IPv6 link.
        for pkt in [v6_tcp(|b| b.syn().ack(1)), v6_tcp(|b| b.ack(1)), v6_tcp(|b| b.ack(1).psh()), v6_tcp(|b| b.fin())] {
            assert_eq!(classify(Ipv6Mode::Route, &pkt, || false), Inbound::Stack);
        }
        let mut udp = Vec::new();
        PacketBuilder::ipv6(APP, SITE, 64).udp(53_000, 443).write(&mut udp, &[1]).expect("build");
        assert_eq!(classify(Ipv6Mode::Route, &udp, || false), Inbound::Stack, "UDP is gated in udp_flow");
    }

    #[test]
    fn ipv4_is_never_gated_and_block_refuses_all_ipv6() {
        let mut v4 = Vec::new();
        PacketBuilder::ipv4([10, 0, 0, 1], [1, 1, 1, 1], 64).tcp(1, 2, 3, 4).syn().write(&mut v4, &[]).expect("build");
        for mode in [Ipv6Mode::Block, Ipv6Mode::Pass, Ipv6Mode::Route] {
            assert_eq!(classify(mode, &v4, || false), Inbound::Stack);
        }
        assert_eq!(classify(Ipv6Mode::Block, &v6_tcp(|b| b.syn()), || true), Inbound::Refuse);
        assert_eq!(classify(Ipv6Mode::Block, &v6_tcp(|b| b.ack(1)), || true), Inbound::Refuse);
        assert_eq!(classify(Ipv6Mode::Pass, &v6_tcp(|b| b.syn()), || false), Inbound::Stack);
    }
}
