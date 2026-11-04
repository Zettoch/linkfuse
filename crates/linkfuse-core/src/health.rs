//! Background health monitor: rescans adapters and probes each link.

use crate::dial::connect_from;
use crate::link::{Link, LinkTable};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::MissedTickBehavior;

/// Probe a link: time a TCP connect to the first reachable target (no data is sent).
pub async fn probe(link: &Link, targets: &[SocketAddr], timeout: Duration) -> Option<Duration> {
    for t in targets {
        let Some(local) = link.local_addr_for(t.ip()) else { continue };
        let start = Instant::now();
        if connect_from(local, *t, timeout).await.is_ok() {
            return Some(start.elapsed());
        }
    }
    None
}

/// Spawn the monitor. It runs until the returned handle is aborted or the runtime shuts down.
pub fn spawn(table: Arc<LinkTable>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let health = table.config().health.clone();
        let refresh_every = table.config().links.refresh_interval();
        let mut tick = tokio::time::interval(health.interval());
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut last_refresh = Instant::now();

        loop {
            tick.tick().await;

            if last_refresh.elapsed() >= refresh_every {
                last_refresh = Instant::now();
                if let Err(e) = table.refresh() {
                    tracing::warn!(error = %e, "adapter rescan failed");
                }
            }

            let mut probes = JoinSet::new();
            for link in table.links().into_iter().filter(|l| l.is_present()) {
                let targets = health.targets.clone();
                let timeout = health.timeout();
                probes.spawn(async move {
                    let rtt = probe(&link, &targets, timeout).await;
                    (link, rtt)
                });
            }
            while let Some(res) = probes.join_next().await {
                let Ok((link, rtt)) = res else { continue };
                match link.record_probe(rtt, health.failures_before_down) {
                    Some(true) => tracing::info!(link = %link.name, "link is UP"),
                    Some(false) => tracing::warn!(link = %link.name, "link is DOWN"),
                    None => {}
                }
            }
        }
    })
}
