//! Starting and stopping whole-system mode (Windows).

use crate::datapath::{
    self, ANSWERS_QUEUE, DNS_QUEUE, DNS_WORKERS, Dispatch, DnsFront, LookupQueue, OwnerFn, TunnelDns, TunnelSetup,
};
use crate::dns::{ADAPTER_DNS, DnsService, DomainTable, UdpDirect};
use crate::flows::{self, FlowCtx, in_net};
use crate::keep_inside::{self, KeepInside, Wfp};
use crate::pipe::PacketPipe;
use crate::predial::PreDial;
use crate::routes::{self, DnsGuard, RouteGuard};
use crate::splitter::{FlowKey, GameDestinations, Splitter, SplitterConfig};
use crate::strong_host::{self, CloseOnDrop, HostNotes, Notice, StrongHost};
use crate::tunnel::{DOWN_QUEUE, StartClient, TunnelClient, TunnelCounters, TunnelSlot};
use crate::v6capture::{ADAPTER_V6, AddressFn, OFF_AFTER, OffDelay, Switched, V6Capture, V6Error};
use crate::{ADAPTER_DESCRIPTION, ADAPTER_GUID, ADAPTER_NAME, SystemError, address, dll, v6block};
use ipstack::{IpStack, IpStackConfig, IpStackStream, TcpConfig};
use linkfuse_core::LinkTable;
use linkfuse_core::config::{Ipv6Mode, SystemConfig};
use linkfuse_proxy::relay::IdleRule;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tun_rs::{AsyncDevice, DeviceBuilder};

/// Packets buffered between the adapter and the stack, per direction.
const PIPE_DEPTH: usize = 1024;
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

/// Where a captured packet goes. With the tunnel, the splitter takes IPv4, and IPv6 to a
/// public encrypted DNS service is refused like IPv4 (while the rules list domains). The rest
/// (IPv6, and IPv4 without the tunnel) goes on as before. Refused packets get their answer on
/// `replies`. A new direct connection's SYN waits in `predial` for its dial instead of going to
/// the stack at once (the splitter's ones too, through `dispatch`). `false` once the stack is
/// gone.
async fn captured(
    pkt: &[u8],
    v6_mode: Ipv6Mode,
    table: &LinkTable,
    dispatch: Option<&Dispatch>,
    predial: Option<&PreDial>,
    stack: &mpsc::Sender<Vec<u8>>,
    replies: &mpsc::Sender<Vec<u8>>,
) -> bool {
    if let Some(dispatch) = dispatch {
        if !v6block::is_ipv6(pkt) {
            return dispatch.ipv4(pkt, Instant::now()).await;
        }
        if dispatch.refuse_v6_doh(pkt) {
            return true;
        }
    }
    if classify(v6_mode, pkt, || table.has_usable_v6()) == Inbound::Refuse {
        // Refused here; this packet never reaches the stack or a real link.
        if let Some(reply) = v6block::reject(pkt) {
            let _ = replies.try_send(reply);
        }
        return true;
    }
    if predial.is_some_and(|p| p.takes_syn(pkt, Instant::now())) {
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

/// Running whole-system mode. Dropping it lets apps go around LinkFuse again, removes the routes,
/// puts the real adapters' settings back, and removes the adapter's DNS server and the adapter.
pub struct SystemMode {
    // Field order is drop order: routes first, then the adapters' own settings, the DNS setting,
    // the tasks (aborted), and the adapter last. The tunnel slot is shared with tasks and the engine (as an `Arc`);
    // the client in it is dropped (its task aborted) at once on drop, see `Drop` below. The
    // IPv6 capture and the filters that keep apps inside are shared with their watch tasks; the
    // filters go first of all, then the IPv6 routes, in `Drop` below.
    _routes: RouteGuard,
    /// Puts the real adapters' settings back.
    _host: CloseOnDrop,
    host_notice: Notice,
    v6: Arc<Mutex<V6Capture>>,
    keep_inside: Arc<Mutex<KeepInside>>,
    _dns: Option<DnsGuard>,
    tasks: Tasks,
    tunnel: Option<Arc<TunnelSlot>>,
    /// Why a tunnel asked for at start is not used (see [`SystemMode::tunnel_refused`]).
    tunnel_refused: Option<String>,
    /// The listed games' live flows, with the tunnel (see [`SystemMode::game_destinations`]).
    game_destinations: Option<GameDestinations>,
    _device: Arc<AsyncDevice>,
}

impl Drop for SystemMode {
    fn drop(&mut self) {
        // The filters before the routes: without the routes, they would leave apps no way out.
        keep_inside::lock(&self.keep_inside).close();
        // The watch task may hold the capture a while longer (aborted tasks let go of it later):
        // close it now, so its routes go here and the task can't add them back.
        lock_v6(&self.v6).close();
        // The slot may outlive this struct for a moment, too: the client must not.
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

    /// The tunnel's slot, or `None` when whole-system mode was started without the tunnel
    /// (then only a restart of whole-system mode can add it: the adapter's MTU and DNS server
    /// are set at start).
    pub fn tunnel(&self) -> Option<Arc<TunnelSlot>> {
        self.tunnel.clone()
    }

    /// Why a tunnel asked for at start was not set up (the adapter's address can't use it, or
    /// the program lookup couldn't start), with what to do. A restart helps only
    /// after the settings changed or the other program freed the address; a lookup thread that couldn't start may start
    /// next time, so that text says to restart LinkFuse.
    pub fn tunnel_refused(&self) -> Option<&str> {
        self.tunnel_refused.as_deref()
    }

    /// What to tell the user about settings of the adapters that LinkFuse turned off.
    pub fn host_notice(&self) -> Notice {
        self.host_notice.clone()
    }

    /// The filters that keep apps on LinkFuse, for a change of the settings while it runs
    /// ([`keep_inside::set_choice`]).
    pub fn keep_inside(&self) -> Arc<Mutex<KeepInside>> {
        Arc::clone(&self.keep_inside)
    }

    /// Why apps can go around LinkFuse although they shouldn't, if they can; it follows later
    /// changes.
    pub fn inside_notice(&self) -> Notice {
        keep_inside::lock(&self.keep_inside).notice()
    }

    /// The listed games of the live flows and the addresses they talk to, from the splitter
    /// (for measuring game routes). `None` without the tunnel. The splitter is held weakly:
    /// after whole-system mode stops, it finds nothing.
    pub fn game_destinations(&self) -> Option<GameDestinations> {
        self.game_destinations.clone()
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
/// returned `dispatch`; the stack's input is `stack`, the adapter writer's is `adapter`. New
/// direct TCP connections wait in `predial` for their dial.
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
    predial: Option<Arc<PreDial>>,
    tasks: &mut Tasks,
    start_lookups: StartLookups,
) -> Result<TunnelPath, String> {
    // Always direct: the configured server (also while the mode is Off), then each new
    // client's server (see `set_on_start` below).
    let server = setup.server.or(setup.params.as_ref().map(|p| p.server)).and_then(datapath::v4_of);
    // One channel for every client the slot runs, so the downstream task stays.
    let (down_tx, down_rx) = mpsc::channel(DOWN_QUEUE);
    let start_table = Arc::clone(table);
    let options = Arc::clone(&setup.client_options);
    let start: StartClient = Box::new(move |params, counters| {
        let table = Arc::clone(&start_table);
        Box::new(TunnelClient::start_counted_with(params, table, down_tx.clone(), counters, options()))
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
    )
    .with_game_routes(Arc::clone(&setup.game_routes));

    let (answers_tx, answers_rx) = mpsc::channel(ANSWERS_QUEUE);
    let owner: OwnerFn = Arc::new(linkfuse_core::procinfo::owner_exe);
    // First of everything that runs, so a failure leaves nothing behind.
    let lookups = start_lookups(owner, answers_tx)
        .map_err(|e| format!("cannot start the program lookup ({e}); running without the tunnel. Restart LinkFuse to try again."))?;

    let tunnel_dns = Arc::new(TunnelDns::new(slot.clone()));
    let rules = Arc::clone(&setup.rules);
    let service = DnsService::new(setup.rules, domains, Arc::new(UdpDirect::new()), tunnel_dns.clone(), Arc::new(up));
    let link_table = Arc::clone(table);
    let front = Arc::new(DnsFront {
        service,
        link: Box::new(move || datapath::link_dns(&link_table)),
        lookups: lookups.clone(),
        mtu,
    });

    let (dns_tx, dns_rx) = mpsc::channel(DNS_QUEUE);
    let forgotten_tcp = splitter.forgotten_tcp_count();
    let splitter = Arc::new(Mutex::new(splitter));
    datapath::follow_slot(&slot, &splitter);
    tasks.spawn(
        "passing on the tunnel's packets",
        datapath::downstream(down_rx, tunnel_dns, Arc::clone(&splitter), sys.address, adapter.clone()),
    );
    let dispatch = Arc::new(Dispatch {
        splitter,
        rules,
        forgotten_tcp,
        tunnel: slot.clone(),
        stack: stack.clone(),
        replies: adapter.clone(),
        dns: dns_tx,
        lookups,
        predial,
    });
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

/// How long the stack keeps a connection that its relay leaves alone, as it does while the site
/// takes no more of an upload. Longer than the relay's own limit, so that [`IdleRule`] decides. It
/// is also how long the stack waits for a program that doesn't finish closing.
fn stack_timeout(idle: std::time::Duration) -> std::time::Duration {
    idle.saturating_add(std::time::Duration::from_secs(300))
}

fn adapter_error(e: std::io::Error) -> SystemError {
    let denied = e.kind() == std::io::ErrorKind::PermissionDenied
        || e.raw_os_error() == Some(5) // ERROR_ACCESS_DENIED
        || e.to_string().to_ascii_lowercase().contains("access is denied");
    if denied { SystemError::NotElevated } else { SystemError::Adapter(e) }
}

/// Start whole-system mode. `table` must already be refreshed (links discovered): whether IPv6
/// is captured at start comes from that scan ([`LinkTable::ipv6_elsewhere`]).
///
/// With `tunnel`, the splitter sends the flows its rules pick through the tunnel, the adapter's
/// MTU is at most 1420, and the adapter's DNS server is LinkFuse itself (198.18.0.2), also
/// while no client runs (tunnel mode Off), so the client can be started and stopped later
/// (through [`SystemMode::tunnel`]'s slot). Without it (or when the adapter's address can't use it),
/// everything is as before, except that a DNS server left on the adapter by a crash is always
/// cleared.
///
/// `notes` keeps the adapters' settings that LinkFuse turns off, for the next start after a crash.
pub async fn start(
    table: Arc<LinkTable>,
    tunnel: Option<TunnelSetup>,
    notes: Option<Arc<dyn HostNotes>>,
) -> Result<SystemMode, SystemError> {
    let cfg = table.config().clone();
    let mut sys = cfg.system.clone();
    let mut moved_for = None;
    match linkfuse_core::iface::list() {
        Ok(adapters) => {
            let chosen = address::choose(&sys, &adapters)?;
            sys.address = chosen.address;
            moved_for = chosen.instead_of;
        }
        Err(e) => tracing::warn!(error = %e, "cannot check whether the virtual adapter's address is free"),
    }
    if let Some(other) = &moved_for {
        tracing::warn!(address = %sys.address, "{other} is in the way of LinkFuse's usual address; using another one");
    }
    let sys = &sys;

    // Refuse an address range that overlaps a real link: traffic to it would be ambiguous.
    for l in table.links() {
        if let Some(v4) = l.addrs().v4
            && in_net(v4, sys.address, sys.prefix_len)
        {
            return Err(SystemError::AddressClash(format!("{}/{}", sys.address, sys.prefix_len), format!("{} ({v4})", l.name)));
        }
    }

    let mut plan = datapath::plan(sys, tunnel);
    if let (Some(why), Some(other)) = (&mut plan.warning, &moved_for) {
        *why = format!(
            "the tunnel needs the address {}, but another network adapter is in the way: {other}. Close the program \
             it belongs to, or leave that network, then restart LinkFuse. Running without the tunnel",
            cfg.system.address
        );
    }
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
    // The adapter's IPv6 address comes later, with its routes, and only while some connection
    // has internet IPv6 (`V6Capture`).
    let builder = DeviceBuilder::new()
        .name(ADAPTER_NAME)
        .description(ADAPTER_DESCRIPTION)
        .device_guid(ADAPTER_GUID)
        .ipv4(sys.address, sys.prefix_len, None)
        .mtu(mtu)
        .wintun_file(dll_str);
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
    // Each new direct TCP connection is dialed before the stack answers its SYN, so a program
    // sees the real result (open, refused, or a timeout).
    let own_net = (sys.address, sys.prefix_len);
    // One cap for both: a dial takes a slot before it starts, and the flow keeps it. So a slot
    // is held while a connection is dialed, and while a dialed one waits for its flow.
    let limits = Arc::new(Semaphore::new(cfg.proxy.max_connections));
    let timeout = cfg.proxy.connect_timeout();
    let (stack_tx, reset_tx) = (in_tx.clone(), out_tx.clone());
    let predial = PreDial::for_table(Arc::clone(&table), timeout, own_net, Arc::clone(&limits), stack_tx, reset_tx);
    let predial = Arc::new(predial);
    let tunnel_predial = Some(Arc::clone(&predial));

    let mut tunnel_refused = plan.warning;
    let started = match plan.tunnel {
        Some(setup) => {
            let lookups = LookupQueue::start;
            Some(start_tunnel(setup, &table, sys, mtu, &in_tx, &out_tx, tunnel_predial, &mut tasks, lookups).await)
        }
        None => None,
    };
    let path = match started {
        Some(Ok(path)) => Some(path),
        Some(Err(why)) => {
            // The adapter keeps MTU 1420: harmless without the tunnel.
            tracing::warn!("{why}");
            tunnel_refused = Some(why);
            None
        }
        None => None,
    };

    let reader = Arc::clone(&device);
    let reply_tx = out_tx.clone();
    let reader_table = Arc::clone(&table);
    let dispatch = path.as_ref().map(|p| Arc::clone(&p.dispatch));
    let reader_predial = Arc::clone(&predial);
    let buf_len = usize::from(sys.mtu).max(1500) + 64;
    tasks.spawn("reading from the virtual adapter", async move {
        let mut buf = vec![0u8; buf_len];
        loop {
            match reader.recv(&mut buf).await {
                Ok(0) => continue,
                Ok(n) => {
                    let (dispatch, predial) = (dispatch.as_deref(), Some(&*reader_predial));
                    if !captured(&buf[..n], v6_mode, &reader_table, dispatch, predial, &in_tx, &reply_tx).await {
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
    let written = path.as_ref().map(|p| Arc::clone(&p.dispatch));
    tasks.spawn("writing to the virtual adapter", async move {
        while let Some(pkt) = out_rx.recv().await {
            if let Some(dispatch) = &written {
                dispatch.note_written(&pkt, Instant::now());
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
    let stack_timeout = stack_timeout(cfg.proxy.idle_timeout());
    tcp_cfg.timeout = stack_timeout;
    ip_cfg.with_tcp_config(tcp_cfg);
    let (pipe, broken) = PacketPipe::new(in_rx, out_tx, stack_timeout);
    let stack = IpStack::new(ip_cfg, pipe);

    let ctx = Arc::new(FlowCtx {
        table: Arc::clone(&table),
        connect_timeout: timeout,
        idle: IdleRule::new(cfg.proxy.idle_timeout(), Arc::clone(&limits), cfg.proxy.max_connections),
        limits,
        udp_idle: sys.udp_idle_timeout(),
        own_net,
        move_back_hold: crate::flows::MOVE_BACK_HOLD,
        predial: Some(predial),
        broken,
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

    // Before the routes: with them, a connection that Windows sends through another adapter than
    // the one it is bound to would come back into LinkFuse. Dropping `host` puts it all back.
    let mut host = StrongHost::changing(notes);
    host.restore_leftover();
    let host_notice = host.notice();
    let host = Arc::new(Mutex::new(host));
    let close_host = CloseOnDrop(Arc::clone(&host));
    strong_host::check_now(&table, &host);
    tasks.spawn("checking the adapters' settings", strong_host::watch(Arc::clone(&table), host));

    // Routes last, once everything above is ready to carry traffic.
    let routes = RouteGuard::add_split_default_v4(if_index).map_err(SystemError::Routes)?;
    // IPv6 too, if a connection has internet IPv6 now. A failure here stops the start, as
    // before; later switches are tried again at the next check.
    let mut v6 = V6Capture::new(if_index, adapter_v6(&device), routes::run_netsh);
    let capturing = wants_v6(v6_mode, &table);
    if capturing {
        v6.switch(true).map_err(|e| match e {
            V6Error::Address(e) => SystemError::Ipv6(e),
            V6Error::Routes(e) => SystemError::Routes(e),
        })?;
    }
    match (v6_mode, capturing) {
        (Ipv6Mode::Block, true) => tracing::info!(
            "system routes added: IPv4 internet traffic goes through LinkFuse; IPv6 is refused so apps use IPv4"
        ),
        (Ipv6Mode::Route, true) => tracing::info!(
            "system routes added: IPv4 and IPv6 internet traffic go through LinkFuse; IPv6 uses the links that have it"
        ),
        (Ipv6Mode::Block | Ipv6Mode::Route, false) => tracing::info!(
            "system routes added: IPv4 internet traffic goes through LinkFuse; no connection has internet IPv6, so Windows has none and apps use IPv4"
        ),
        (Ipv6Mode::Pass, _) => tracing::info!(
            "system routes added: IPv4 internet traffic goes through LinkFuse; IPv6 uses its normal route"
        ),
    }
    let v6 = Arc::new(Mutex::new(v6));
    if v6_mode.captures() {
        let watch = watch_v6(Arc::clone(&table), v6_mode, Arc::clone(&v6), V6_CHECK_EVERY, OFF_AFTER);
        tasks.spawn("watching for IPv6", watch);
    }

    if path.is_some() {
        tracing::info!(mtu, "tunnel set up: LinkFuse answers the adapter's DNS at {ADAPTER_DNS}");
    }

    // Last: refused programs find their way through LinkFuse at once. Nothing after this fails.
    let own = keep_inside::own_programs(&std::env::current_exe().unwrap_or_default());
    let keep_inside = KeepInside::new(Box::new(Wfp::default()), own, v6_mode.captures(), sys.into());
    let keep_inside = Arc::new(Mutex::new(keep_inside));
    if let Err(e) = keep_inside::check_now(&table, &keep_inside).await {
        tracing::warn!(error = %e, "the first check of the filters that keep apps on LinkFuse failed");
    }
    tasks.spawn("keeping apps on LinkFuse", keep_inside::watch(Arc::clone(&table), Arc::clone(&keep_inside)));

    Ok(SystemMode {
        _routes: routes,
        _host: close_host,
        host_notice,
        v6,
        keep_inside,
        _dns: dns,
        tasks,
        game_destinations: path.as_ref().map(|p| datapath::game_destinations_of(&p.dispatch.splitter)),
        tunnel: path.map(|p| p.slot),
        tunnel_refused,
        _device: device,
    })
}

/// How often whole-system mode checks whether to capture IPv6: a few times per adapter scan
/// (the health loop rescans every `links.refresh_secs`, 1 s by default), so a change found by
/// a scan is acted on soon after.
const V6_CHECK_EVERY: Duration = Duration::from_millis(250);

/// Whether the adapter should capture IPv6 now: in block and route modes, while some
/// connection has internet IPv6 (see `v6capture`). Never in pass mode.
fn wants_v6(mode: Ipv6Mode, table: &LinkTable) -> bool {
    mode.captures() && table.ipv6_elsewhere()
}

/// What to log when the capture switched, if anything.
fn v6_switch_message(mode: Ipv6Mode, switched: Switched) -> Option<&'static str> {
    match (switched, mode) {
        (Switched::On, Ipv6Mode::Route) => {
            Some("IPv6 found on a connection: LinkFuse now carries IPv6 over the links that have it")
        }
        (Switched::On, _) => Some("IPv6 found on a connection: LinkFuse now refuses IPv6, so apps use IPv4"),
        (Switched::Off, _) => Some("no connection has internet IPv6 now: Windows has none, programs use IPv4"),
        (Switched::Unchanged | Switched::Failed | Switched::Waiting, _) => None,
    }
}

/// Every `every`, brings the adapter's IPv6 capture in line with the table: on as soon as
/// some connection has internet IPv6, off once none has had it for `off_after`. A step that
/// failed is tried again after a wait that grows (see [`V6Capture::follow`]).
async fn watch_v6(
    table: Arc<LinkTable>,
    mode: Ipv6Mode,
    capture: Arc<Mutex<V6Capture>>,
    every: Duration,
    off_after: Duration,
) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut delay = OffDelay::new(off_after);
    loop {
        tick.tick().await;
        let elsewhere = wants_v6(mode, &table);
        let want = {
            let mut c = lock_v6(&capture);
            let now = Instant::now();
            let want = delay.want(elsewhere, !c.is_off(), now);
            if !c.due(want, now) {
                continue;
            }
            want
        };
        // Each netsh run takes about a tenth of a second: off the runtime's threads.
        let c = Arc::clone(&capture);
        let Ok(switched) = tokio::task::spawn_blocking(move || lock_v6(&c).follow(want, Instant::now())).await else {
            return; // it panicked: a bug; the watchdog sees this task stopped
        };
        if let Some(message) = v6_switch_message(mode, switched) {
            tracing::info!("{message}");
        }
    }
}

fn lock_v6(m: &Mutex<V6Capture>) -> MutexGuard<'_, V6Capture> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Adds or removes the adapter's IPv6 address ([`ADAPTER_V6`], a /64). The device is held
/// weakly, so this never keeps the adapter alive after whole-system mode stops.
fn adapter_v6(device: &Arc<AsyncDevice>) -> AddressFn {
    let device = Arc::downgrade(device);
    Box::new(move |add| {
        let device = device.upgrade().ok_or_else(|| std::io::Error::other("the LinkFuse adapter is gone"))?;
        if add { device.add_address_v6(ADAPTER_V6, 64u8) } else { device.remove_address(IpAddr::V6(ADAPTER_V6)) }
    })
}

/// Accept the stack's connections and flows. They belong to this task: when it is aborted
/// (LinkFuse stops or restarts), every one of them is closed too, instead of living on until it
/// times out. With `dns`, TCP connections to 198.18.0.2 port 53 are DNS questions it answers.
/// Other TCP connections were dialed before their SYN reached the stack; the flow takes that
/// connection and the connection slot its dial took ([`flows::claim_tcp`]).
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
                let (src, dst) = (tcp.local_addr(), tcp.peer_addr());
                let to_dns = dns.as_ref().filter(|_| dst == dns_server).map(Arc::clone);
                if to_dns.is_none() && ctx.is_own(dst.ip()) {
                    continue;
                }
                if let Some(front) = to_dns {
                    let Ok(permit) = Arc::clone(&ctx.limits).try_acquire_owned() else {
                        tracing::warn!("system mode connection limit reached; dropping a TCP connection");
                        continue;
                    };
                    let from = match src {
                        SocketAddr::V4(a) => Some(a),
                        SocketAddr::V6(_) => None,
                    };
                    running.spawn(async move {
                        let _permit = permit;
                        front.serve_tcp(tcp, from).await;
                    });
                    continue;
                }
                // A pre-dialed connection brings the slot its dial took.
                let Some((permit, dialed)) = flows::claim_tcp(&ctx, src, dst) else {
                    tracing::warn!("system mode connection limit reached; dropping a TCP connection");
                    continue;
                };
                let ctx = Arc::clone(&ctx);
                running.spawn(async move {
                    let _permit = permit;
                    flows::tcp_flow(tcp, src, dst, dialed, &ctx).await;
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
    use crate::tunnel::TunnelParams;
    use etherparse::{PacketBuilder, PacketBuilderStep, TcpHeader};
    use linkfuse_core::config::{TunnelConfig, TunnelMode};
    use linkfuse_core::tunnel_rules::{LiveRules, TunnelRules};
    use std::net::{Ipv4Addr, Ipv6Addr};

    const APP: [u8; 16] = [0xfd, 0x4c, 0x69, 0x6e, 0x6b, 0x46, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const SITE: [u8; 16] = [0x20, 0x01, 0x48, 0x60, 0x48, 0x2b, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0x0e];

    fn v6_tcp(flags: impl FnOnce(PacketBuilderStep<TcpHeader>) -> PacketBuilderStep<TcpHeader>) -> Vec<u8> {
        let mut v = Vec::new();
        flags(PacketBuilder::ipv6(APP, SITE, 64).tcp(50_000, 443, 1_000, 64_240)).write(&mut v, &[1]).expect("build");
        v
    }

    fn off_setup() -> TunnelSetup {
        setup_with(TunnelMode::Off, &[], None)
    }

    /// A setup without a client (as with the mode Off at start), with these rules and server.
    fn setup_with(mode: TunnelMode, domains: &[&str], server: Option<SocketAddr>) -> TunnelSetup {
        let domains = domains.iter().map(|d| d.to_string()).collect();
        let cfg = TunnelConfig { mode, domains, ..TunnelConfig::default() };
        let rules = TunnelRules::new(&cfg, &Default::default(), &Default::default());
        TunnelSetup {
            params: None,
            server,
            rules: Arc::new(LiveRules::new(rules)),
            day_bytes: None,
            client_options: crate::datapath::default_client_options(),
            game_routes: Default::default(),
        }
    }

    fn params(server: &str) -> TunnelParams {
        TunnelParams {
            server: server.parse().expect("addr"),
            server_key: linkfuse_wire::keys::PublicKey([7; 32]),
            keypair: linkfuse_wire::keys::StaticKeypair::generate(),
        }
    }

    #[tokio::test]
    async fn the_configured_server_goes_direct_from_the_start_and_then_each_new_clients_server() {
        let table = Arc::new(LinkTable::new(linkfuse_core::Config::default()));
        let sys = SystemConfig::default();
        let (stack, _stack_rx) = mpsc::channel(8);
        let (adapter, _adapter_rx) = mpsc::channel(8);
        let mut tasks = Tasks::default();
        // Paired, but the mode is Off at start: no client, the server is still known.
        let setup = setup_with(TunnelMode::Off, &[], Some("203.0.113.9:443".parse().expect("addr")));
        let path = start_tunnel(setup, &table, &sys, 1420, &stack, &adapter, None, &mut tasks, LookupQueue::start)
            .await
            .expect("starts");
        let server = || datapath::lock(&path.dispatch.splitter).server();
        assert_eq!(server(), Some(Ipv4Addr::new(203, 0, 113, 9)));
        // Off -> on: the client's server.
        path.slot.set(Some(params("203.0.113.9:443"))).await;
        assert_eq!(server(), Some(Ipv4Addr::new(203, 0, 113, 9)));
        // A new server takes the old one's place.
        path.slot.set(Some(params("198.51.100.20:8443"))).await;
        assert_eq!(server(), Some(Ipv4Addr::new(198, 51, 100, 20)));
        // Mode Off again: the last server stays direct.
        path.slot.set(None).await;
        assert_eq!(server(), Some(Ipv4Addr::new(198, 51, 100, 20)));
        path.slot.clear();
    }

    /// An IPv6 packet from the adapter's address to `dst`.
    fn v6_to(dst: Ipv6Addr, port: u16, udp: bool) -> Vec<u8> {
        let mut v = Vec::new();
        let b = PacketBuilder::ipv6(APP, dst.octets(), 64);
        if udp {
            b.udp(50_001, port).write(&mut v, &[1, 2]).expect("build");
        } else {
            b.tcp(50_000, port, 1_000, 64_240).ack(1).write(&mut v, &[1]).expect("build");
        }
        v
    }

    #[tokio::test]
    async fn ipv6_encrypted_dns_is_refused_like_ipv4_while_the_rules_list_domains() {
        let cloudflare: Ipv6Addr = "2606:4700:4700::1111".parse().expect("ip");
        let quad9: Ipv6Addr = "2620:fe::fe".parse().expect("ip");
        let table = Arc::new(LinkTable::new(linkfuse_core::Config::default()));
        let sys = SystemConfig::default();
        for (mode, domains, refused) in [
            (TunnelMode::All, &["example.com"][..], true),
            (TunnelMode::AllExcept, &["example.com"][..], true),
            (TunnelMode::Off, &["example.com"][..], false),
            (TunnelMode::All, &[][..], false),
        ] {
            let (stack, mut stack_rx) = mpsc::channel(8);
            let (adapter, mut adapter_rx) = mpsc::channel(8);
            let mut tasks = Tasks::default();
            let setup = setup_with(mode, domains, None);
            let path = start_tunnel(setup, &table, &sys, 1420, &stack, &adapter, None, &mut tasks, LookupQueue::start)
                .await
                .expect("starts");
            let d = Some(&*path.dispatch);
            let why = format!("{mode:?} {domains:?}");
            // TCP (to DoH on 443, and DoT on 853): a reset, never the stack.
            for (ip, port) in [(cloudflare, 443), (quad9, 853)] {
                assert!(captured(&v6_to(ip, port, false), Ipv6Mode::Route, &table, d, None, &stack, &adapter).await);
                if refused {
                    let reset = adapter_rx.try_recv().expect("a reset");
                    assert!(v6block::is_ipv6(&reset), "{why}");
                    assert!(stack_rx.try_recv().is_err(), "{why}");
                } else {
                    assert!(stack_rx.try_recv().is_ok(), "{why}: untouched");
                    assert!(adapter_rx.try_recv().is_err(), "{why}");
                }
            }
            // UDP (DNS over QUIC, HTTP/3): dropped, no answer.
            assert!(captured(&v6_to(cloudflare, 443, true), Ipv6Mode::Route, &table, d, None, &stack, &adapter).await);
            assert_eq!(stack_rx.try_recv().is_ok(), !refused, "{why}");
            assert!(adapter_rx.try_recv().is_err(), "{why}: no ICMP");
            // Other addresses and ports go on as before.
            for pkt in [v6_to(Ipv6Addr::from(SITE), 443, false), v6_to(cloudflare, 53, true)] {
                assert!(captured(&pkt, Ipv6Mode::Route, &table, d, None, &stack, &adapter).await);
                assert!(stack_rx.try_recv().is_ok(), "{why}");
            }
        }
    }

    #[tokio::test]
    async fn a_lookup_thread_that_cannot_start_leaves_the_tunnel_out() {
        let table = Arc::new(LinkTable::new(linkfuse_core::Config::default()));
        let sys = SystemConfig::default();
        let (stack, _stack_rx) = mpsc::channel(1);
        let (adapter, _adapter_rx) = mpsc::channel(1);
        let mut tasks = Tasks::default();
        let failing: StartLookups = |_, _| Err(std::io::Error::other("no more threads"));
        let why = match start_tunnel(off_setup(), &table, &sys, 1420, &stack, &adapter, None, &mut tasks, failing).await {
            Ok(_) => panic!("refused"),
            Err(why) => why,
        };
        assert!(why.contains("program lookup") && why.contains("without the tunnel"), "{why}");
        // Unlike the address check, this can pass on the next start.
        assert!(why.contains("Restart LinkFuse to try again."), "{why}");
        assert!(tasks.0.is_empty(), "nothing left running");

        // A thread that starts: the tunnel side runs (no client while the mode is Off).
        let path = start_tunnel(off_setup(), &table, &sys, 1420, &stack, &adapter, None, &mut tasks, LookupQueue::start)
            .await
            .expect("starts");
        assert!(!path.slot.has_client());
        assert_eq!(tasks.0.len(), 3);
    }

    #[tokio::test]
    async fn without_the_tunnel_a_new_direct_syn_waits_for_its_dial_in_ipv4_and_ipv6() {
        let table = Arc::new(LinkTable::new(linkfuse_core::Config::default()));
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&dials);
        let (stack, mut stack_rx) = mpsc::channel(8);
        let (adapter, mut adapter_rx) = mpsc::channel(8);
        let predial = PreDial::new(
            move |_| -> crate::predial::DialFuture {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::pin(std::future::pending())
            },
            (Ipv4Addr::new(198, 18, 0, 0), 30),
            Arc::new(Semaphore::new(16)),
            stack.clone(),
            adapter.clone(),
        );
        let dialed = || dials.load(std::sync::atomic::Ordering::SeqCst);
        let v4 = || PacketBuilder::ipv4([198, 18, 0, 1], [93, 184, 216, 34], 64).tcp(50_000, 443, 1, 64_240);
        let (mut v4_syn, mut v4_ack) = (Vec::new(), Vec::new());
        v4().syn().write(&mut v4_syn, &[]).expect("build");
        v4().ack(9).write(&mut v4_ack, &[1]).expect("build");

        // IPv4 without the tunnel: the SYN is held, other packets go on.
        assert!(captured(&v4_syn, Ipv6Mode::Block, &table, None, Some(&predial), &stack, &adapter).await);
        assert_eq!(dialed(), 1);
        assert!(stack_rx.try_recv().is_err(), "held");
        assert!(captured(&v4_ack, Ipv6Mode::Block, &table, None, Some(&predial), &stack, &adapter).await);
        assert_eq!(stack_rx.try_recv().expect("to the stack"), v4_ack);
        // IPv6 that reaches the stack: the same.
        let v6_syn = v6_tcp(|b| b.syn());
        assert!(captured(&v6_syn, Ipv6Mode::Pass, &table, None, Some(&predial), &stack, &adapter).await);
        assert_eq!(dialed(), 2);
        assert!(stack_rx.try_recv().is_err(), "held");
        // IPv6 refused at once (block mode) is refused as before, never dialed.
        assert!(captured(&v6_syn, Ipv6Mode::Block, &table, None, Some(&predial), &stack, &adapter).await);
        assert!(adapter_rx.try_recv().is_ok(), "a reset");
        assert_eq!(dialed(), 2);
        // Without a pre-dialer, as before: straight to the stack.
        let other = v6_tcp(|b| b.syn());
        assert!(captured(&other, Ipv6Mode::Pass, &table, None, None, &stack, &adapter).await);
        assert_eq!(stack_rx.try_recv().expect("to the stack"), other);
    }

    /// An up adapter with IPv4 and, if `v6`, internet IPv6.
    fn adapter(name: &str, v6: bool) -> linkfuse_core::iface::Interface {
        let mut addrs = vec!["10.0.0.2".parse().expect("ip")];
        let mut gateways = vec!["10.0.0.1".parse().expect("ip")];
        if v6 {
            addrs.push("2001:db8::5".parse().expect("ip"));
            gateways.push("fe80::1".parse().expect("ip"));
        }
        linkfuse_core::iface::Interface {
            name: name.into(),
            description: String::new(),
            kind: linkfuse_core::LinkKind::Ethernet,
            up: true,
            addrs,
            gateways,
            adapter_id: None,
            networks: Vec::new(),
            dns: Vec::new(),
        }
    }

    #[test]
    fn ipv6_is_captured_at_start_only_in_block_and_route_modes_while_a_connection_has_it() {
        let table = LinkTable::new(linkfuse_core::Config::default());
        // Before the first scan (not how start is called, but never "no" by mistake).
        assert!(wants_v6(Ipv6Mode::Block, &table) && wants_v6(Ipv6Mode::Route, &table));
        assert!(!wants_v6(Ipv6Mode::Pass, &table));
        for (v6, want) in [(false, [false, false, false]), (true, [true, true, false])] {
            table.apply(vec![adapter("Wi-Fi", v6)]);
            let got = [Ipv6Mode::Block, Ipv6Mode::Route, Ipv6Mode::Pass].map(|m| wants_v6(m, &table));
            assert_eq!(got, want, "a connection with IPv6: {v6}");
        }
    }

    #[test]
    fn the_switch_says_what_it_did() {
        let on = |m| v6_switch_message(m, Switched::On).expect("a message");
        assert!(on(Ipv6Mode::Block).contains("refuses IPv6"));
        assert!(on(Ipv6Mode::Route).contains("carries IPv6"));
        for m in [Ipv6Mode::Block, Ipv6Mode::Route] {
            let off = v6_switch_message(m, Switched::Off).expect("a message");
            assert!(off.starts_with("no connection has internet IPv6 now"));
            assert_eq!(v6_switch_message(m, Switched::Unchanged), None);
            assert_eq!(v6_switch_message(m, Switched::Failed), None, "warned by the switch itself");
            assert_eq!(v6_switch_message(m, Switched::Waiting), None);
        }
    }

    static WATCH: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn watch_run(args: &[String]) -> std::io::Result<()> {
        WATCH.lock().expect("lock").push(args.join(" "));
        Ok(())
    }

    #[tokio::test]
    async fn the_watch_switches_ipv6_as_connections_gain_and_lose_it() {
        let log = crate::testlog::record();
        let table = Arc::new(LinkTable::new(linkfuse_core::Config::default()));
        table.apply(vec![adapter("Wi-Fi", true)]);
        let address: AddressFn = Box::new(|add| {
            WATCH.lock().expect("lock").push(if add { "add address" } else { "remove address" }.into());
            Ok(())
        });
        let mut capture = V6Capture::new(7, address, watch_run);
        capture.switch(true).expect("on at start");
        let capture = Arc::new(Mutex::new(capture));
        let watch = Arc::clone(&capture);
        let every = Duration::from_millis(5);
        const OFF: Duration = Duration::from_millis(500);
        let task = tokio::spawn(watch_v6(Arc::clone(&table), Ipv6Mode::Block, watch, every, OFF));
        let calls = || WATCH.lock().expect("lock").len();
        tokio::time::sleep(every * 4).await;
        assert_eq!(calls(), 3, "already on: nothing done");

        // The phone loses its IPv6: off, but only after a while without it (the exact timing is
        // `OffDelay`'s test in v6capture.rs).
        table.apply(vec![adapter("Wi-Fi", false)]);
        let lost = Instant::now();
        wait_for("off", || lock_v6(&capture).is_off()).await;
        assert!(lost.elapsed() >= OFF, "not before {OFF:?}: {:?}", lost.elapsed());
        let off_line = || !log.matching(tracing::Level::INFO, "no connection has internet IPv6 now").is_empty();
        wait_for("the off line", off_line).await;
        // And back.
        table.apply(vec![adapter("Wi-Fi", false), adapter("Phone", true)]);
        wait_for("on", || lock_v6(&capture).is_on()).await;
        wait_for("the on line", || !log.matching(tracing::Level::INFO, "LinkFuse now refuses IPv6").is_empty()).await;
        task.abort();
        let _ = task.await;
        let all = WATCH.lock().expect("lock").clone();
        assert_eq!(all.len(), 9, "on, off, on: three steps each: {all:?}");
        assert_eq!(all.iter().filter(|c| c.as_str() == "remove address").count(), 1);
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

    // ---- audit 2, tester ----

    /// `pkt` (IPv6) with an extension header of 8 bytes put in front of its payload: a
    /// hop-by-hop options header (next header 0), or a fragment header (next header 44) of the
    /// first fragment (offset 0, more fragments).
    fn with_v6_extension(pkt: &[u8], fragment: bool) -> Vec<u8> {
        let proto = pkt[6];
        let mut p = pkt[..40].to_vec();
        let ext: [u8; 8] = if fragment { [proto, 0, 0x00, 0x01, 0, 0, 0, 7] } else { [proto, 0, 1, 4, 0, 0, 0, 0] };
        p.extend_from_slice(&ext);
        p.extend_from_slice(&pkt[40..]);
        p[6] = if fragment { 44 } else { 0 };
        let len = u16::from_be_bytes([p[4], p[5]]) + 8;
        p[4..6].copy_from_slice(&len.to_be_bytes());
        p
    }

    /// Runs `pkt` through `captured` with a started tunnel in `mode` with `domains`. Returns
    /// (reached the stack, a reset came back).
    async fn captured_v6(mode: TunnelMode, domains: &[&str], pkt: &[u8]) -> (bool, bool) {
        let table = Arc::new(LinkTable::new(linkfuse_core::Config::default()));
        let sys = SystemConfig::default();
        let (stack, mut stack_rx) = mpsc::channel(8);
        let (adapter, mut adapter_rx) = mpsc::channel(8);
        let mut tasks = Tasks::default();
        let path = start_tunnel(setup_with(mode, domains, None), &table, &sys, 1420, &stack, &adapter, None, &mut tasks, LookupQueue::start)
            .await
            .expect("starts");
        assert!(captured(pkt, Ipv6Mode::Route, &table, Some(&*path.dispatch), None, &stack, &adapter).await);
        path.slot.clear();
        (stack_rx.try_recv().is_ok(), adapter_rx.try_recv().is_ok())
    }

    #[tokio::test]
    async fn ipv6_encrypted_dns_is_refused_for_each_public_service_and_both_ports_and_protocols() {
        let services = [
            "2001:4860:4860::8888",
            "2001:4860:4860::8844",
            "2606:4700:4700::1111",
            "2606:4700:4700::1001",
            "2620:fe::fe",
            "2620:fe::9",
            "2620:119:35::35",
            "2620:119:53::53",
            // An IPv4 service in IPv6 clothes is still the same service.
            "::ffff:1.1.1.1",
            "::ffff:8.8.8.8",
        ];
        for service in services {
            let ip: Ipv6Addr = service.parse().expect("ip");
            for port in [443u16, 853] {
                for udp in [false, true] {
                    let (stack, reset) = captured_v6(TunnelMode::All, &["example.com"], &v6_to(ip, port, udp)).await;
                    assert!(!stack, "{service} port {port} udp {udp}: must not reach the stack");
                    assert_eq!(reset, !udp, "{service} port {port} udp {udp}: TCP gets a reset, UDP none");
                }
            }
        }
    }

    #[tokio::test]
    async fn ipv6_to_other_ports_and_other_addresses_is_untouched_and_so_is_mode_off_or_no_domains() {
        let cloudflare: Ipv6Addr = "2606:4700:4700::1111".parse().expect("ip");
        let near_miss: Ipv6Addr = "2606:4700:4700::1114".parse().expect("ip");
        let neighbour: Ipv6Addr = "2606:4700:4700::1110".parse().expect("ip");
        // Other ports on a DoH address (ordinary DNS, a web server's other port), and other
        // addresses on 443 / 853, including ones next to a DoH address.
        for (ip, port, udp) in [
            (cloudflare, 80, false),
            (cloudflare, 53, false),
            (cloudflare, 53, true),
            (cloudflare, 442, false),
            (cloudflare, 444, true),
            (cloudflare, 8443, false),
            (cloudflare, 784, true),
            (near_miss, 443, false),
            (neighbour, 853, true),
            (Ipv6Addr::from(SITE), 443, false),
            (Ipv6Addr::from(SITE), 853, true),
            ("2001:db8::1".parse().expect("ip"), 443, false),
        ] {
            let (stack, reset) = captured_v6(TunnelMode::All, &["example.com"], &v6_to(ip, port, udp)).await;
            assert!(stack && !reset, "{ip} {port} udp {udp}: untouched");
        }
        // Mode Off, and no domains in any mode: untouched, TCP and UDP.
        for (mode, domains) in [(TunnelMode::Off, &["example.com"][..]), (TunnelMode::All, &[][..]), (TunnelMode::OnlyListed, &[][..])] {
            for udp in [false, true] {
                let (stack, reset) = captured_v6(mode, domains, &v6_to(cloudflare, 443, udp)).await;
                assert!(stack && !reset, "{mode:?} {domains:?} udp {udp}");
            }
        }
        // Only listed with domains is a mode that is not Off: refused.
        let (stack, _) = captured_v6(TunnelMode::OnlyListed, &["example.com"], &v6_to(cloudflare, 443, false)).await;
        assert!(!stack);
    }

    #[tokio::test]
    async fn ipv6_encrypted_dns_behind_an_extension_header_is_refused_too() {
        let cloudflare: Ipv6Addr = "2606:4700:4700::1111".parse().expect("ip");
        for udp in [false, true] {
            let (stack, _) = captured_v6(TunnelMode::All, &["example.com"], &with_v6_extension(&v6_to(cloudflare, 443, udp), false)).await;
            assert!(!stack, "hop-by-hop header, udp {udp}");
        }
    }

    #[tokio::test]
    async fn ipv6_encrypted_dns_in_a_first_fragment_is_refused_too() {
        // A first fragment carries the ports. If this reaches the stack, a program can reach a
        // DoH resolver over IPv6 by fragmenting its first packet.
        let cloudflare: Ipv6Addr = "2606:4700:4700::1111".parse().expect("ip");
        let (stack, _) = captured_v6(TunnelMode::All, &["example.com"], &with_v6_extension(&v6_to(cloudflare, 443, true), true)).await;
        assert!(!stack, "UDP in a first fragment reached the stack");
        // TCP too, on both ports; dropped without a reset.
        for port in [443, 853] {
            let pkt = with_v6_extension(&v6_to(cloudflare, port, false), true);
            assert_eq!(captured_v6(TunnelMode::AllExcept, &["example.com"], &pkt).await, (false, false), "TCP {port}");
        }
        // Mode Off or no domains: untouched.
        let pkt = with_v6_extension(&v6_to(cloudflare, 443, true), true);
        assert_eq!(captured_v6(TunnelMode::Off, &["example.com"], &pkt).await, (true, false));
        assert_eq!(captured_v6(TunnelMode::All, &[], &pkt).await, (true, false));
    }

    /// `pkt` (with a fragment header from [`with_v6_extension`]) as a later fragment: offset
    /// one 8-byte unit, more fragments. What follows the header is no transport header.
    fn as_later_fragment(pkt: &[u8]) -> Vec<u8> {
        let mut p = pkt.to_vec();
        p[42..44].copy_from_slice(&((1u16 << 3) | 1).to_be_bytes());
        p
    }

    #[tokio::test]
    async fn a_later_ipv6_fragment_to_an_encrypted_dns_address_is_dropped() {
        for service in ["2606:4700:4700::1111", "2620:fe::fe", "2001:4860:4860::8888"] {
            let ip: Ipv6Addr = service.parse().expect("ip");
            for udp in [false, true] {
                // The port in the bytes doesn't matter: a later fragment has none.
                for port in [443, 53, 9] {
                    let pkt = as_later_fragment(&with_v6_extension(&v6_to(ip, port, udp), true));
                    let got = captured_v6(TunnelMode::All, &["example.com"], &pkt).await;
                    assert_eq!(got, (false, false), "{service} udp {udp} {port}");
                }
            }
        }
        // Mode Off or no domains: untouched.
        let pkt = as_later_fragment(&with_v6_extension(&v6_to("2606:4700:4700::1111".parse().expect("ip"), 443, true), true));
        assert_eq!(captured_v6(TunnelMode::Off, &["example.com"], &pkt).await, (true, false));
        assert_eq!(captured_v6(TunnelMode::All, &[], &pkt).await, (true, false));
    }

    /// A ping (ICMPv6 echo request) from the adapter's address to `dst`, 64 bytes of data.
    fn big_ping(dst: Ipv6Addr) -> Vec<u8> {
        let mut v = Vec::new();
        PacketBuilder::ipv6(APP, dst.octets(), 64).icmpv6_echo_request(1, 1).write(&mut v, &[7; 64]).expect("build");
        v
    }

    #[tokio::test]
    async fn fragmented_ipv6_to_other_addresses_or_ports_is_untouched() {
        let cloudflare: Ipv6Addr = "2606:4700:4700::1111".parse().expect("ip");
        let site = Ipv6Addr::from(SITE);
        let cases = [
            // Another address: first and later fragments, any port.
            with_v6_extension(&v6_to(site, 443, true), true),
            with_v6_extension(&v6_to(site, 853, false), true),
            as_later_fragment(&with_v6_extension(&v6_to(site, 443, true), true)),
            // The service's address, but a first fragment to another port (plain DNS).
            with_v6_extension(&v6_to(cloudflare, 53, true), true),
            // The service's address, a big ping (ICMPv6) split in fragments: first and later.
            with_v6_extension(&big_ping(cloudflare), true),
            as_later_fragment(&with_v6_extension(&big_ping(cloudflare), true)),
        ];
        for (i, pkt) in cases.iter().enumerate() {
            let (stack, reset) = captured_v6(TunnelMode::All, &["example.com"], pkt).await;
            assert!(stack && !reset, "case {i}");
        }
    }

    #[tokio::test]
    async fn the_server_stays_direct_when_the_slot_changes_servers_over_and_over() {
        let table = Arc::new(LinkTable::new(linkfuse_core::Config::default()));
        let sys = SystemConfig::default();
        let (stack, _stack_rx) = mpsc::channel(8);
        let (adapter, _adapter_rx) = mpsc::channel(8);
        let mut tasks = Tasks::default();
        let path = start_tunnel(setup_with(TunnelMode::All, &[], None), &table, &sys, 1420, &stack, &adapter, None, &mut tasks, LookupQueue::start)
            .await
            .expect("starts");
        let server = || datapath::lock(&path.dispatch.splitter).server();
        assert_eq!(server(), None, "unpaired: nothing is known");
        for i in 1..=5u8 {
            let want = format!("203.0.113.{i}:443");
            path.slot.set(Some(params(&want))).await;
            assert_eq!(server().map(|a| a.to_string()), Some(format!("203.0.113.{i}")), "server {i}");
        }
        // An IPv6 server never reaches the splitter: nothing to keep direct for IPv4.
        path.slot.set(Some(params("[2001:db8::1]:443"))).await;
        assert_eq!(server(), None);
        path.slot.clear();
    }

    /// Waits (in real time: the stack has its own timers) until `done`, at most 5 s.
    async fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
        for _ in 0..1000 {
            if done() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("{what}: not after 5 s");
    }

    // ipstack's TCP stream needs the multi-threaded runtime when it is dropped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn serve_hands_a_dialed_connection_to_its_flow_and_drops_one_without_a_slot() {
        use tracing::instrument::WithSubscriber;
        let log = crate::testlog::record();
        let (in_tx, in_rx) = mpsc::channel(16);
        let (out_tx, mut out_rx) = mpsc::channel(16);
        let mut ip_cfg = IpStackConfig::default();
        ip_cfg.mtu(1500).expect("mtu");
        let stack = IpStack::new(ip_cfg, PacketPipe::new(in_rx, out_tx, std::time::Duration::from_secs(300)).0);
        // The "destination": a local listener. Each dial connects to it.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let remote = listener.local_addr().expect("addr");
        let table = Arc::new(LinkTable::new(linkfuse_core::Config::default()));
        let link = table.add_static("home", linkfuse_core::LinkKind::Ethernet, Default::default(), 10);
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&dials);
        // One slot in all.
        let limits = Arc::new(Semaphore::new(1));
        let predial = PreDial::new(
            move |_| -> crate::predial::DialFuture {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let link = Arc::clone(&link);
                Box::pin(async move {
                    let stream = tokio::net::TcpStream::connect(remote).await.expect("connect");
                    let guard = link.begin();
                    crate::predial::DialOutcome::Connected(linkfuse_core::Dialed { stream, link, guard })
                })
            },
            (Ipv4Addr::new(198, 18, 0, 0), 30),
            Arc::clone(&limits),
            in_tx.clone(),
            mpsc::channel(16).0,
        );
        let predial = Arc::new(predial);
        let ctx = Arc::new(FlowCtx {
            table,
            limits: Arc::clone(&limits),
            connect_timeout: std::time::Duration::from_secs(1),
            idle: IdleRule::new(std::time::Duration::from_secs(60), Arc::clone(&limits), 1),
            udp_idle: std::time::Duration::from_secs(60),
            own_net: (Ipv4Addr::new(198, 18, 0, 0), 30),
            move_back_hold: crate::flows::MOVE_BACK_HOLD,
            predial: Some(Arc::clone(&predial)),
            broken: crate::pipe::Broken::unconnected(),
        });
        let serving = tokio::spawn(serve(stack, ctx, None).with_subscriber(log.dispatch()));
        // A packet of the program, from port `port` to the site's port 443.
        let tcp = |port: u16, seq: u32| {
            PacketBuilder::ipv4([198, 18, 0, 1], [93, 184, 216, 34], 64).tcp(port, 443, seq, 64_240)
        };
        let mut a = Vec::new();
        tcp(50_000, 1_000).syn().write(&mut a, &[]).expect("build");
        let mut b = Vec::new();
        tcp(50_001, 1_000).syn().write(&mut b, &[]).expect("build");
        let limit_line = "connection limit reached; dropping a TCP connection";
        let refused = || log.matching(tracing::Level::WARN, limit_line).len();
        let five_s = std::time::Duration::from_secs(5);

        // Connection A is dialed first (it takes the one slot), then its SYN reaches the stack.
        let (src, dst) = (SocketAddr::from(([198, 18, 0, 1], 50_000)), SocketAddr::from(([93, 184, 216, 34], 443)));
        assert_eq!(predial.on_syn(src, dst, 1_000, a, Instant::now()), crate::predial::SynStep::Hold);
        let (mut remote_a, _) = tokio::time::timeout(five_s, listener.accept()).await.expect("dialed").expect("accept");
        // The stack answers; the program finishes the handshake and sends data. It comes out of
        // the dialed connection: A's flow took it, with its slot.
        let syn_ack = tokio::time::timeout(five_s, out_rx.recv()).await.expect("an answer").expect("open");
        let sliced = etherparse::SlicedPacket::from_ip(&syn_ack).expect("a packet");
        let Some(etherparse::TransportSlice::Tcp(answer)) = sliced.transport else { panic!("not TCP") };
        assert!(answer.syn() && answer.ack());
        let their = answer.sequence_number().wrapping_add(1);
        let mut ack = Vec::new();
        tcp(50_000, 1_001).ack(their).write(&mut ack, &[]).expect("build");
        let mut data = Vec::new();
        tcp(50_000, 1_001).ack(their).psh().write(&mut data, b"hello").expect("build");
        in_tx.send(ack).await.expect("to the stack");
        in_tx.send(data).await.expect("to the stack");
        let mut got = [0u8; 5];
        tokio::time::timeout(five_s, tokio::io::AsyncReadExt::read_exact(&mut remote_a, &mut got))
            .await
            .expect("relayed")
            .expect("read");
        assert_eq!(&got, b"hello");
        assert_eq!(limits.available_permits(), 0, "A's flow keeps the slot");
        assert_eq!(refused(), 0);

        // Connection B reaches the stack without a dial, and no slot is free: no flow, no dial.
        in_tx.send(b).await.expect("to the stack");
        wait_for("the warning", || refused() == 1).await;
        assert_eq!(dials.load(std::sync::atomic::Ordering::SeqCst), 1, "only A was dialed");
        assert_eq!(limits.available_permits(), 0);
        serving.abort();
    }
}
