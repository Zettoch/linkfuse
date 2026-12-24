//! Background health monitor: rescans adapters and probes each link.
//!
//! Goal: notice a dead link within seconds, without spending much (mobile) data.
//! - Adapters are rescanned every `links.refresh_secs` (default 1 s), and at once when a socket
//!   reports that its local address vanished (`LinkTable::request_refresh`). An unplugged phone
//!   is noticed in about 0-1 s.
//! - Each link gets a normal probe every `health.interval_secs` (default 5 s): one TCP connect
//!   to one target (a handshake, no data), rotating through the targets.
//! - A phone, or a link with a daily cap, that carries nothing while another link is healthy gets
//!   one only every 2 minutes, to spare its battery and data. It is probed at once when the
//!   healthy link isn't any more.
//! - If a probe fails, a *confirmation* probe runs 1 s later against all targets at once; a
//!   second failure marks the link down.
//! - If traffic shows a problem (connections failing, or a link sending without receiving
//!   anything for 2 s: see `rates`), a confirmation probe runs immediately, and a single failure
//!   marks the link down. A link that dies silently while in use is caught in about 2-4 s.
//! - A failed probe doesn't count while the link is receiving data: a full link answers too late.
//!   It is probed again 1 s later. After 5 in a row they count, so a line that carries an old
//!   download but takes no new connection is still found.
//! - New and reconnected links are probed at once and carry traffic only after passing.

use crate::dial::connect_from;
use crate::link::{Link, LinkTable};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::MissedTickBehavior;

/// How often the monitor looks at its schedule.
const TICK: Duration = Duration::from_millis(500);
/// Delay before the confirmation probe after a failed normal probe.
const CONFIRM_DELAY: Duration = Duration::from_secs(1);
/// Delay before the next probe while a link is watched closely (after a failed or slow probe,
/// see `degraded`).
const FAST_PROBE: Duration = Duration::from_secs(1);

/// How often a link on standby is probed (see [`LinkTable::is_on_standby`]).
const STANDBY_PROBE: Duration = Duration::from_secs(120);

/// Whether to start the probe that `due` holds for a link now, and which kind. `last`: when its
/// last probe ended. A normal probe of a link on `standby` waits longer, but stays due: it starts
/// as soon as the standby ends.
fn starts_now(
    now: Instant,
    due: Option<(Instant, ProbeKind)>,
    last: Option<Instant>,
    standby: bool,
) -> Option<ProbeKind> {
    let Some((at, kind)) = due else { return Some(ProbeKind::Normal) };
    let rests = standby && kind == ProbeKind::Normal && last.is_some_and(|l| now.duration_since(l) < STANDBY_PROBE);
    (at <= now && !rests).then_some(kind)
}

/// When to probe a link next, and how, after a probe finished (`ok`) on a link that is now `up`.
/// `fast`: the link is being watched closely after a bad probe.
fn next_due(now: Instant, interval: Duration, ok: bool, kind: ProbeKind, up: bool, fast: bool) -> (Instant, ProbeKind) {
    match (ok, kind, up) {
        (true, _, _) if fast => (now + FAST_PROBE, ProbeKind::Normal),
        (true, _, _) => (now + interval, ProbeKind::Normal),
        // Failed and still counted as up: confirm soon against all targets.
        (false, ProbeKind::Normal, true) => (now + CONFIRM_DELAY, ProbeKind::Confirm),
        // Down (or failed confirmation): keep checking for recovery.
        (false, _, _) => (now + interval, ProbeKind::Normal),
    }
}

/// When to probe a link next after a failed probe that was set aside, because data was arriving
/// (see `Link::is_set_aside`).
fn after_set_aside(now: Instant) -> (Instant, ProbeKind) {
    (now + CONFIRM_DELAY, ProbeKind::Confirm)
}

/// Probe a link: time a TCP connect (no data is sent). With `race`, all targets of a family the
/// link has are tried at once and the first answer wins; otherwise only `targets[start]` (or
/// the next usable one) is tried.
pub async fn probe(link: &Link, targets: &[SocketAddr], timeout: Duration, race: bool, start: usize) -> Option<Duration> {
    let usable: Vec<(std::net::IpAddr, SocketAddr)> =
        targets.iter().filter_map(|t| link.local_addr_for(t.ip()).map(|l| (l, *t))).collect();
    if usable.is_empty() {
        return None;
    }
    let begin = Instant::now();
    if !race {
        let (local, target) = usable[start % usable.len()];
        return connect_from(local, target, timeout).await.ok().map(|_| begin.elapsed());
    }
    let mut set = JoinSet::new();
    for (local, target) in usable {
        set.spawn(async move { connect_from(local, target, timeout).await.is_ok() });
    }
    while let Some(res) = set.join_next().await {
        if matches!(res, Ok(true)) {
            return Some(begin.elapsed()); // dropping `set` aborts the other attempts
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeKind {
    /// Scheduled probe: one target.
    Normal,
    /// After a failed normal probe: all targets; second failure in a row marks the link down.
    Confirm,
    /// Traffic suggests the link died: all targets; one failure marks it down.
    Urgent,
}

/// Spawn the monitor. It runs until the returned handle is aborted or the runtime shuts down.
pub fn spawn(table: Arc<LinkTable>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let health = table.config().health.clone();
        let refresh_every = table.config().links.refresh_interval();
        let interval = health.interval();
        let timeout = health.timeout();
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut last_refresh = Instant::now();
        // Per link id: when it's due and which kind of probe; when its last probe ended; and which
        // probes are running.
        let mut due: HashMap<usize, (Instant, ProbeKind)> = HashMap::new();
        let mut ended: HashMap<usize, Instant> = HashMap::new();
        let mut running: HashSet<usize> = HashSet::new();
        let mut probes: JoinSet<(Arc<Link>, ProbeKind, Option<Duration>)> = JoinSet::new();
        let mut rotate = 0usize;

        loop {
            tokio::select! {
                _ = tick.tick() => {}
                () = table.woken() => {}
                Some(res) = probes.join_next(), if !probes.is_empty() => {
                    let Ok((link, kind, rtt)) = res else { continue };
                    running.remove(&link.id);
                    let threshold = match kind {
                        ProbeKind::Urgent => 1,
                        _ => health.failures_before_down,
                    };
                    let was_pending = link.is_pending();
                    match link.record_probe(rtt, threshold) {
                        Some(true) => tracing::info!(link = %link.name, "link is UP"),
                        Some(false) => tracing::warn!(link = %link.name, "link is DOWN"),
                        // A held-back link (new, reconnected or changed) failed its check: it was
                        // never "up", so there's no up->down change, but say so.
                        None if was_pending && rtt.is_none() => {
                            tracing::warn!(link = %link.name, "link failed its check: not used until it passes");
                        }
                        None => {}
                    }
                    let now = Instant::now();
                    let next = if link.is_set_aside() {
                        after_set_aside(now)
                    } else {
                        next_due(now, interval, rtt.is_some(), kind, link.is_up(), link.wants_fast_probe())
                    };
                    due.insert(link.id, next);
                    ended.insert(link.id, now);
                }
            }

            let now = Instant::now();
            if table.take_refresh_wanted() || now.duration_since(last_refresh) >= refresh_every {
                last_refresh = now;
                if let Err(e) = table.refresh() {
                    tracing::warn!(error = %e, "adapter rescan failed");
                }
            }

            for link in table.links().into_iter().filter(|l| l.is_present()) {
                link.tick_degraded(now);
                if running.contains(&link.id) {
                    continue;
                }
                let kind = if link.take_suspect() && link.is_up() {
                    ProbeKind::Urgent
                } else if link.is_pending() {
                    ProbeKind::Normal // new or reconnected: probe right away
                } else {
                    let (due, last) = (due.get(&link.id).copied(), ended.get(&link.id).copied());
                    match starts_now(now, due, last, table.is_on_standby(&link)) {
                        Some(kind) => kind,
                        None => continue,
                    }
                };
                running.insert(link.id);
                due.remove(&link.id);
                let targets = health.targets.clone();
                let start = rotate;
                rotate = rotate.wrapping_add(1);
                probes.spawn(async move {
                    let rtt = probe(&link, &targets, timeout, kind != ProbeKind::Normal, start).await;
                    (link, kind, rtt)
                });
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iface::LinkKind;
    use crate::link::LinkAddrs;
    use std::net::Ipv4Addr;

    fn lo_link() -> Link {
        Link::new(0, "lo".into(), LinkKind::Ethernet, LinkAddrs { v4: Some(Ipv4Addr::LOCALHOST), v6: None }, None)
    }

    #[tokio::test]
    async fn probe_succeeds_against_a_listening_target() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let good = l.local_addr().expect("addr");
        let rtt = probe(&lo_link(), &[good], Duration::from_secs(2), false, 0).await;
        assert!(rtt.is_some());
    }

    #[tokio::test]
    async fn race_probe_succeeds_if_any_target_answers() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let good = l.local_addr().expect("addr");
        // A closed port (refused) first, then the listening one.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind").local_addr().expect("addr");
        let rtt = probe(&lo_link(), &[closed, good], Duration::from_secs(3), true, 0).await;
        assert!(rtt.is_some(), "one good target is enough when racing");
    }

    #[tokio::test]
    async fn probe_without_matching_family_fails_fast() {
        let v6_only: SocketAddr = "[2606:4700:4700::1111]:443".parse().expect("addr");
        let start = Instant::now();
        assert!(probe(&lo_link(), &[v6_only], Duration::from_secs(5), true, 0).await.is_none());
        assert!(start.elapsed() < Duration::from_millis(100));
    }

    #[test]
    fn a_link_on_standby_is_probed_every_two_minutes_and_at_once_when_that_ends() {
        let t0 = Instant::now();
        let at = |secs| t0 + Duration::from_secs(secs);
        let normal = Some((at(5), ProbeKind::Normal));
        assert_eq!(starts_now(at(5), normal, Some(t0), false), Some(ProbeKind::Normal), "every 5 s, as before");
        assert_eq!(starts_now(at(4), normal, Some(t0), false), None);
        assert_eq!(starts_now(at(119), normal, Some(t0), true), None);
        assert_eq!(starts_now(at(120), normal, Some(t0), true), Some(ProbeKind::Normal));
        assert_eq!(starts_now(at(60), normal, Some(t0), false), Some(ProbeKind::Normal), "standby ended: at once");
        // A failed probe is confirmed soon, also on standby.
        let confirm = Some((at(1), ProbeKind::Confirm));
        assert_eq!(starts_now(at(1), confirm, Some(t0), true), Some(ProbeKind::Confirm));
        // Never probed.
        assert_eq!(starts_now(t0, None, None, true), Some(ProbeKind::Normal));
    }

    #[test]
    fn next_probe_is_soon_after_a_bad_one() {
        let now = Instant::now();
        let every = Duration::from_secs(5);
        // Good probe at the normal pace, or soon while the link is being watched closely.
        assert_eq!(next_due(now, every, true, ProbeKind::Normal, true, false), (now + every, ProbeKind::Normal));
        assert_eq!(next_due(now, every, true, ProbeKind::Normal, true, true), (now + FAST_PROBE, ProbeKind::Normal));
        // A failed probe on an up link is confirmed after 1 s, as before.
        assert_eq!(next_due(now, every, false, ProbeKind::Normal, true, true), (now + CONFIRM_DELAY, ProbeKind::Confirm));
        // A down link is checked at the normal pace.
        assert_eq!(next_due(now, every, false, ProbeKind::Confirm, false, true), (now + every, ProbeKind::Normal));
        assert_eq!(after_set_aside(now), (now + CONFIRM_DELAY, ProbeKind::Confirm), "a full link: soon, all targets");
    }
}
