//! The packet path of whole-system mode with the tunnel: the parts `system::start` wires
//! together, kept here so they can be tested without the virtual adapter.
//!
//! - The adapter reader hands each captured IPv4 packet to [`Dispatch::ipv4`]: the splitter
//!   picks the stack, the tunnel, the DNS queue, a reset, or a wait for the program.
//! - The adapter writer calls [`note_written`] for each packet, so the splitter sees replies
//!   (from the stack and from the tunnel) and knows when a TCP flow is closed.
//! - [`downstream`] takes the tunnel's packets: those for 198.18.0.2 are LinkFuse's own DNS
//!   answers ([`TunnelDns`]), the rest go to the adapter.
//! - [`run_splitter`] applies the lookup thread's answers, the splitter's timers
//!   ([`Housekeeping`]) and the tunnel's state ([`StateWatch`]).
//!
//! All of them reach the tunnel client through the [`TunnelSlot`], which can be empty (tunnel
//! mode Off) and gets a new client when the server or key change.

mod dnsfront;
mod lookup;

use std::net::Ipv4Addr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use linkfuse_core::config::SystemConfig;
use linkfuse_core::tunnel_rules::LiveRules;
use tokio::sync::mpsc;

use crate::dns::ADAPTER_DNS;
use crate::flows::in_net;
use crate::splitter::{FlowKey, Released, Route, Splitter, Verdict, ipv4_packet};
use crate::tunnel::{TunnelClient, TunnelDown, TunnelParams, TunnelSlot, TunnelState};

pub(crate) use self::dnsfront::{DNS_QUEUE, DNS_WORKERS, DnsFront, TunnelDns, dns_pool, link_dns};
pub(crate) use self::lookup::{ANSWERS_QUEUE, LookupQueue, OwnerFn};

/// What whole-system mode needs to use the tunnel: how to reach the server, and the live rules
/// that pick the flows that go through it.
///
/// With a setup, the adapter's MTU is at most 1420 and LinkFuse is its DNS server for as long
/// as whole-system mode runs, even while no client runs. So the tunnel can be switched on and
/// off later without a restart (`SystemMode::tunnel`).
pub struct TunnelSetup {
    /// `None`: no client at first (tunnel mode Off); one can be started later.
    pub params: Option<TunnelParams>,
    pub rules: Arc<LiveRules>,
    /// Also gets the tunnel's IP bytes, both ways (the engine's count of today's bytes).
    pub day_bytes: Option<Arc<AtomicU64>>,
}

impl std::fmt::Debug for TunnelSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelSetup").field("params", &self.params).finish_non_exhaustive()
    }
}

/// The adapter's MTU while the tunnel is used: a tunnelled packet plus the tunnel's headers
/// must fit one datagram on a normal 1500-byte path.
pub const TUNNEL_MTU: u16 = 1420;
/// The only inner addresses the server accepts.
const TUNNEL_NET: (Ipv4Addr, u8) = (Ipv4Addr::new(198, 18, 0, 0), 30);
/// How often the splitter's timers run (late program answers).
pub(crate) const TICK: Duration = Duration::from_millis(100);
/// How often the splitter looks at every flow for expired ones.
pub(crate) const SWEEP_EVERY: Duration = Duration::from_secs(5);

/// Whether the adapter's address can use the tunnel: the server only accepts packets from
/// 198.18.0.0/30, and 198.18.0.2 is the adapter's DNS server. `Err` says why not.
pub(crate) fn check_tunnel_address(address: Ipv4Addr, prefix_len: u8) -> Result<(), String> {
    let (net, prefix) = TUNNEL_NET;
    let host = in_net(address, net, prefix) && address != net && address != ADAPTER_DNS && address != Ipv4Addr::new(198, 18, 0, 3);
    if prefix_len >= prefix && host {
        Ok(())
    } else {
        Err(format!(
            "the tunnel needs [system] address = \"198.18.0.1\" with prefix_len = 30 (inside 198.18.0.0/30), \
             but it is {address}/{prefix_len}; running without the tunnel"
        ))
    }
}

/// What `system::start` sets up.
#[derive(Debug)]
pub(crate) struct Plan {
    /// The adapter's (and the stack's) MTU.
    pub(crate) mtu: u16,
    /// The tunnel, if it is used.
    pub(crate) tunnel: Option<TunnelSetup>,
    /// Why a tunnel that was asked for isn't used (logged as a warning).
    pub(crate) warning: Option<String>,
}

/// The plan for `sys` with or without a tunnel. Without one (or with one the adapter's address
/// can't use) everything is as before: the configured MTU, no DNS service, and the adapter's
/// DNS server is not set (a leftover one is still cleared at every start).
pub(crate) fn plan(sys: &SystemConfig, tunnel: Option<TunnelSetup>) -> Plan {
    let Some(tunnel) = tunnel else { return Plan { mtu: sys.mtu, tunnel: None, warning: None } };
    match check_tunnel_address(sys.address, sys.prefix_len) {
        Ok(()) => Plan { mtu: sys.mtu.min(TUNNEL_MTU), tunnel: Some(tunnel), warning: None },
        Err(why) => Plan { mtu: sys.mtu, tunnel: None, warning: Some(why) },
    }
}

/// Sends raw IPv4 packets into the tunnel (the real one is [`TunnelClient`]).
pub(crate) trait TunnelSend: Send + Sync {
    fn send(&self, pkt: &[u8]) -> Result<(), TunnelDown>;
}

impl TunnelSend for TunnelClient {
    fn send(&self, pkt: &[u8]) -> Result<(), TunnelDown> {
        TunnelClient::send(self, pkt)
    }
}

impl TunnelSend for TunnelSlot {
    fn send(&self, pkt: &[u8]) -> Result<(), TunnelDown> {
        TunnelSlot::send(self, pkt)
    }
}

/// The splitter, also when a panic poisoned its lock (its state is still consistent: every
/// method is short and leaves it whole).
pub(crate) fn lock(splitter: &Mutex<Splitter>) -> MutexGuard<'_, Splitter> {
    splitter.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Where captured IPv4 packets go. The splitter's lock is never held across an `.await`.
pub(crate) struct Dispatch {
    pub(crate) splitter: Arc<Mutex<Splitter>>,
    pub(crate) tunnel: Arc<dyn TunnelSend>,
    /// To the TCP/IP stack (waits when it is behind, like before).
    pub(crate) stack: mpsc::Sender<Vec<u8>>,
    /// To the adapter writer (resets).
    pub(crate) replies: mpsc::Sender<Vec<u8>>,
    /// UDP questions to 198.18.0.2.
    pub(crate) dns: mpsc::Sender<Vec<u8>>,
    pub(crate) lookups: LookupQueue,
}

impl std::fmt::Debug for Dispatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dispatch").finish_non_exhaustive()
    }
}

impl Dispatch {
    /// Handles one captured IPv4 packet. `false` once the stack is gone (the reader stops).
    pub(crate) async fn ipv4(&self, raw: &[u8], now: Instant) -> bool {
        // Without trailing bytes; a malformed packet is dropped by the splitter.
        let pkt = ipv4_packet(raw).unwrap_or(raw);
        let verdict = lock(&self.splitter).route(pkt, now);
        match verdict {
            Verdict::Stack => return self.to_stack(pkt).await,
            Verdict::Tunnel => return self.to_tunnel(pkt).await,
            Verdict::Dns => {
                // Full: dropped; Windows asks again.
                let _ = self.dns.try_send(pkt.to_vec());
            }
            Verdict::RefuseTcp => {
                if let Some(reset) = crate::v6block::reject_v4_tcp(pkt) {
                    let _ = self.replies.try_send(reset);
                }
            }
            Verdict::NeedApp(key) => {
                if !self.lookups.ask_flow(key) {
                    // No room to ask: decide now without the program.
                    let released = lock(&self.splitter).resolve_app(key, None, now);
                    if let Some(released) = released {
                        return self.release(released).await;
                    }
                }
            }
            Verdict::Drop | Verdict::Held => {}
        }
        true
    }

    /// Applies the lookup thread's answer for a waiting flow.
    pub(crate) async fn apply_answer(&self, key: FlowKey, app: Option<&str>, now: Instant) -> bool {
        let released = lock(&self.splitter).resolve_app(key, app, now);
        match released {
            Some(released) => self.release(released).await,
            None => true,
        }
    }

    /// Sends the held packets of a decided flow, in order.
    pub(crate) async fn release(&self, released: Released) -> bool {
        for pkt in &released.packets {
            let alive = match released.route {
                Route::Tunnel => self.to_tunnel(pkt).await,
                Route::Direct => self.to_stack(pkt).await,
            };
            if !alive {
                return false;
            }
        }
        true
    }

    async fn to_stack(&self, pkt: &[u8]) -> bool {
        self.stack.send(pkt.to_vec()).await.is_ok()
    }

    /// Into the tunnel. If it went down since the flow was decided, the flow is forgotten (its
    /// next packet is decided again) and this packet goes to the stack: fail-open.
    async fn to_tunnel(&self, pkt: &[u8]) -> bool {
        match self.tunnel.send(pkt) {
            Ok(()) => true,
            Err(TunnelDown) => {
                lock(&self.splitter).forget_flow(pkt);
                self.to_stack(pkt).await
            }
        }
    }
}

/// Lets the splitter see a packet the adapter writer sends to a program (from the stack or the
/// tunnel). Only IPv4 counts.
pub(crate) fn note_written(splitter: &Mutex<Splitter>, pkt: &[u8], now: Instant) {
    if pkt.first().is_some_and(|b| b >> 4 == 4) {
        lock(splitter).note_reply(pkt, now);
    }
}

/// Whether a packet from the tunnel is for 198.18.0.2 (LinkFuse's own DNS questions).
fn for_own_dns(pkt: &[u8]) -> bool {
    pkt.first().is_some_and(|b| b >> 4 == 4)
        && pkt.get(16..20).and_then(|b| <[u8; 4]>::try_from(b).ok()).is_some_and(|d| Ipv4Addr::from(d) == ADAPTER_DNS)
}

/// Takes the tunnel's packets: those for 198.18.0.2 go to the tunnel DNS waiters, the rest to
/// the adapter writer. Ends when the tunnel or the writer is gone.
pub(crate) async fn downstream(mut from_tunnel: mpsc::Receiver<Vec<u8>>, dns: Arc<TunnelDns>, adapter: mpsc::Sender<Vec<u8>>) {
    while let Some(pkt) = from_tunnel.recv().await {
        if for_own_dns(&pkt) {
            dns.deliver(&pkt);
        } else if adapter.send(pkt).await.is_err() {
            return;
        }
    }
}

/// The splitter's timers: late program answers every tick, a full sweep every
/// [`SWEEP_EVERY`].
#[derive(Debug)]
pub(crate) struct Housekeeping {
    next_sweep: Instant,
}

impl Housekeeping {
    pub(crate) fn new(now: Instant) -> Housekeeping {
        Housekeeping { next_sweep: now + SWEEP_EVERY }
    }

    /// One tick: the flows that waited too long for their program, decided without it.
    pub(crate) fn tick(&mut self, splitter: &Mutex<Splitter>, now: Instant) -> Vec<Released> {
        let mut s = lock(splitter);
        let late = s.expire_pending(now);
        if now >= self.next_sweep {
            s.sweep(now);
            self.next_sweep = now + SWEEP_EVERY;
        }
        late
    }
}

/// A change of the tunnel's state that the splitter acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Change {
    /// Up, on this path (a new one, or after being down).
    Up(String),
    /// Unavailable: this many tunnel flows were forgotten.
    Unavailable(usize),
}

/// Follows the tunnel's state. On a change to unavailable it makes the splitter forget the
/// tunnel's flows (new connections go direct); each change is logged once.
#[derive(Debug, Default)]
pub(crate) struct StateWatch {
    /// The path while up; `Some(None)` while unavailable; `None` before up or down was seen.
    last: Option<Option<String>>,
}

impl StateWatch {
    pub(crate) fn on_state(&mut self, state: &TunnelState, splitter: &Mutex<Splitter>) -> Option<Change> {
        match state {
            TunnelState::Connecting => None,
            TunnelState::Up { path, .. } => {
                if matches!(&self.last, Some(Some(p)) if p == path) {
                    return None;
                }
                self.last = Some(Some(path.clone()));
                tracing::info!(path = %path, "tunnel up: chosen connections go through it");
                Some(Change::Up(path.clone()))
            }
            TunnelState::Unavailable { .. } => {
                if matches!(self.last, Some(None)) {
                    return None;
                }
                self.last = Some(None);
                let forgotten = lock(splitter).forget_tunnel_flows();
                tracing::info!(forgotten, "tunnel unavailable: new connections go direct");
                Some(Change::Unavailable(forgotten))
            }
        }
    }

    /// No client runs (the slot is empty): start again from nothing, so the next client's
    /// first state is logged. The slot made the splitter forget the tunnel's flows already.
    pub(crate) fn forget(&mut self) {
        self.last = None;
    }
}

/// Applies the lookup thread's answers, runs the splitter's timers and follows the tunnel's
/// state (`None` while no client runs). Ends when the lookup thread or the stack is gone.
pub(crate) async fn run_splitter(
    dispatch: Arc<Dispatch>,
    mut answers: mpsc::Receiver<(FlowKey, Option<String>)>,
    state: impl Fn() -> Option<TunnelState>,
) {
    let mut timers = Housekeeping::new(Instant::now());
    let mut watch = StateWatch::default();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            answer = answers.recv() => {
                let Some((key, app)) = answer else { return };
                if !dispatch.apply_answer(key, app.as_deref(), Instant::now()).await {
                    return;
                }
            }
            _ = tick.tick() => {
                match state() {
                    Some(s) => {
                        watch.on_state(&s, &dispatch.splitter);
                    }
                    None => watch.forget(),
                }
                let late = timers.tick(&dispatch.splitter, Instant::now());
                for released in late {
                    if !dispatch.release(released).await {
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
