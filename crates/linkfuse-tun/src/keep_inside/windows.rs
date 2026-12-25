//! The filters in Windows (the Windows Filtering Platform, through Mullvad's `wfp` crate).
//!
//! All filters belong to one dynamic session: Windows removes them when the session closes, and
//! so also when this process ends in any way. Nothing here outlives LinkFuse.

use super::{Backend, Cond, Filter, Identify, Probe};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use wfp::{
    ActionType, AppIdConditionBuilder, Condition, FilterBuilder, FilterEngine, FilterEngineBuilder, FilterWeight,
    Guid, InterfaceConditionBuilder, IpAddressConditionBuilder, Layer, PortConditionBuilder, ProtocolConditionBuilder,
    SubLayerBuilder, Transaction,
};

/// LinkFuse's own group of filters (a "sublayer"): within it, the weights decide.
const SUBLAYER: Guid = Guid::from_u128(0x6f1c_6a0e_90b5_4d0b_a4c7_3c5e_12d8_7b41);
const SUBLAYER_WEIGHT: u16 = 0x8000;
const LET_THROUGH_WEIGHT: u64 = 10;
const BLOCK_WEIGHT: u64 = 1;
/// How long to wait while another program changes Windows' filters.
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// `FWP_E_TIMEOUT`: another program changed Windows' filters for longer than that.
const TIMED_OUT: i32 = 0x8032_0012_u32 as i32;
/// `WSAEACCES`: what a refused connect returns.
const REFUSED: i32 = 10013;
/// Where [`Backend::probe`] connects to, and how long it waits. A refusal comes at once.
const PROBE_TARGET: (Ipv4Addr, u16) = (Ipv4Addr::new(1, 1, 1, 1), 443);
const PROBE_TIMEOUT: Duration = Duration::from_millis(300);

/// LinkFuse's filters in Windows. Needs administrator rights.
#[derive(Default)]
pub struct Wfp {
    /// `None`: no filters.
    session: Option<Session>,
}

struct Session {
    engine: FilterEngine,
    /// The filters Windows has now.
    ids: Vec<u64>,
}

impl std::fmt::Debug for Wfp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wfp").field("filters", &self.session.as_ref().map(|s| s.ids.len())).finish()
    }
}

impl Backend for Wfp {
    fn apply(&mut self, filters: &[Filter]) -> io::Result<()> {
        // Built first: a program that is gone changes nothing.
        let builders = filters.iter().map(builder).collect::<io::Result<Vec<_>>>()?;
        if let Some(session) = &mut self.session {
            match change(session, &builders) {
                Err(e) if e.raw_os_error() != Some(TIMED_OUT) => {
                    // Such as a filter that an administrator's tool deleted: start afresh.
                    tracing::debug!(error = %e, "can't change the filters; adding them anew");
                    self.session = None;
                }
                done => return done,
            }
        }
        self.session = Some(open(&builders)?);
        Ok(())
    }

    fn clear(&mut self) {
        self.session = None;
    }

    fn alive(&mut self) -> bool {
        // A session that Windows ended can't start a change.
        self.session.as_mut().is_some_and(|s| match Transaction::new(&mut s.engine) {
            Ok(change) => change.abort().is_ok(),
            Err(e) => e.raw_os_error() == Some(TIMED_OUT),
        })
    }

    fn probe(&mut self, from: Ipv4Addr) -> Probe {
        let answer = |e: io::Error| match e.raw_os_error() {
            Some(REFUSED) => Probe::Refused,
            // It went out: the other side refused it, or was slow.
            _ if matches!(e.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::TimedOut) => Probe::Fine,
            _ => Probe::Unknown,
        };
        connect(from).map_or_else(answer, |()| Probe::Fine)
    }

    fn identify(&self) -> Identify {
        Arc::new(identify)
    }

    fn leaves_from(&mut self, to: Ipv4Addr) -> Option<Ipv4Addr> {
        // Connecting a UDP socket only picks the route and the address; nothing is sent.
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        socket.connect((to, 53)).ok()?;
        match socket.local_addr().ok()?.ip() {
            IpAddr::V4(from) => Some(from),
            IpAddr::V6(_) => None,
        }
    }
}

fn identify(program: &Path) -> io::Result<()> {
    condition(&Cond::Program(program.into())).map(drop)
}

/// Replaces the filters of a session in one step.
fn change(session: &mut Session, builders: &[Complete]) -> io::Result<()> {
    // A transaction that isn't committed is undone.
    let change = Transaction::new(&mut session.engine)?;
    for id in &session.ids {
        wfp::delete_filter(&change, *id)?;
    }
    let ids = builders.iter().map(|b| b.add(&change)).collect::<io::Result<Vec<_>>>()?;
    change.commit()?;
    session.ids = ids;
    Ok(())
}

/// A new session with these filters.
fn open(builders: &[Complete]) -> io::Result<Session> {
    let mut engine = FilterEngineBuilder::default().dynamic().transaction_timeout(LOCK_TIMEOUT).open()?;
    let change = Transaction::new(&mut engine)?;
    SubLayerBuilder::default()
        .name("LinkFuse")
        .description("Keeps apps on LinkFuse while whole-system mode runs")
        .weight(SUBLAYER_WEIGHT)
        .guid(SUBLAYER)
        .add(&change)?;
    let ids = builders.iter().map(|b| b.add(&change)).collect::<io::Result<Vec<_>>>()?;
    change.commit()?;
    Ok(Session { engine, ids })
}

/// Connects from this address, and closes again.
fn connect(from: Ipv4Addr) -> io::Result<()> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    socket.bind(&SocketAddr::from((from, 0)).into())?;
    socket.connect_timeout(&SocketAddr::from(PROBE_TARGET).into(), PROBE_TIMEOUT)
}

type Complete = FilterBuilder<wfp::FilterBuilderHasName, wfp::FilterBuilderHasAction>;

fn builder(filter: &Filter) -> io::Result<Complete> {
    let (action, weight) =
        if filter.block { (ActionType::Block, BLOCK_WEIGHT) } else { (ActionType::Permit, LET_THROUGH_WEIGHT) };
    let mut out = FilterBuilder::default()
        .name(format!("LinkFuse: {}", filter.name))
        .description(if filter.block { "Refused, so that apps use LinkFuse" } else { "Let through" })
        .action(action)
        .layer(if filter.v6 { Layer::ConnectV6 } else { Layer::ConnectV4 })
        .sublayer(SUBLAYER)
        .weight(FilterWeight::Exact(weight));
    for cond in &filter.conds {
        out = out.condition(condition(cond)?);
    }
    Ok(out)
}

fn condition(cond: &Cond) -> io::Result<Condition> {
    let remote = IpAddressConditionBuilder::remote;
    Ok(match cond {
        Cond::Program(path) => AppIdConditionBuilder::default().equal(path)?.build(),
        Cond::Link(luid) => InterfaceConditionBuilder::local().luid(*luid).build(),
        Cond::Net(IpAddr::V4(net), prefix @ 0..=32) => remote().subnet_v4(*net, *prefix).build(),
        Cond::Net(IpAddr::V6(net), prefix @ 0..=128) => remote().subnet_v6(*net, *prefix).build(),
        Cond::Net(..) => return Err(io::Error::new(io::ErrorKind::InvalidInput, "a prefix longer than the address")),
        Cond::Tcp => ProtocolConditionBuilder::tcp().build(),
        Cond::Udp => ProtocolConditionBuilder::udp().build(),
        Cond::RemotePort(port) => PortConditionBuilder::remote().equal(*port).build(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letting_through_wins_over_blocking() {
        const { assert!(LET_THROUGH_WEIGHT > BLOCK_WEIGHT) };
        let this = std::env::current_exe().expect("exe");
        assert!(identify(&this).is_ok());
        assert!(identify(Path::new(r"C:\no such folder\x.exe")).is_err());
    }

    /// Only builds the conditions: no session with Windows' filter service is opened.
    #[test]
    fn every_condition_has_a_windows_form() {
        let this = std::env::current_exe().expect("exe");
        let all = [
            Cond::Program(this),
            Cond::Link(0x0006_0080_0000_0000),
            Cond::Net("192.168.0.0".parse().expect("ip"), 16),
            Cond::Net("fe80::".parse().expect("ip"), 10),
            Cond::Tcp,
            Cond::Udp,
            Cond::RemotePort(53),
        ];
        for cond in &all {
            assert!(condition(cond).is_ok(), "{cond:?}");
        }
        assert!(condition(&Cond::Program(r"C:\no such folder\x.exe".into())).is_err());
        // Never a panic, whatever the prefix.
        assert!(condition(&Cond::Net("192.168.0.0".parse().expect("ip"), 33)).is_err());
        assert!(condition(&Cond::Net("fe80::".parse().expect("ip"), 129)).is_err());
    }
}
