//! Backup episodes: when, in "backup" mode, a link with a cap (the phone) carries new traffic
//! because no link without one is healthy, and when that ends.
//!
//! An episode starts with the first new connection or flow that goes to a link with a cap
//! because of that. It ends once a link without a cap is healthy again and no new connection
//! has gone to a link with a cap for 10 s, so a line that drops out every few seconds gives one
//! episode, not many. Nothing here reads the clock.

use std::time::{Duration, Instant, SystemTime};

/// Quiet time (no new connection on the backup, the home line healthy) that ends an episode.
pub const END_QUIET: Duration = Duration::from_secs(10);

/// Why the backup is in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupReason {
    /// The link without a cap is down or unplugged.
    Down,
    /// It is up but unreliable (see `degraded`).
    Unreliable,
}

/// One stretch of using the backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupEpisode {
    /// Wall-clock start, for showing the time.
    pub since: SystemTime,
    pub started: Instant,
    pub reason: BackupReason,
    /// The link without a cap that failed (e.g. the home line).
    pub home: String,
    /// The link with a cap that took over (e.g. the phone).
    pub backup: String,
    /// The backup link's byte count (up + down) when the episode started.
    pub backup_bytes_at_start: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupEvent {
    Started(BackupEpisode),
    Ended { episode: BackupEpisode, duration: Duration, backup_bytes: u64 },
}

#[derive(Debug, Default)]
pub struct BackupTracker {
    episode: Option<BackupEpisode>,
    last_fallback: Option<Instant>,
}

impl BackupTracker {
    /// A new connection or flow went to `backup` (a link with a cap) because `home` (a link
    /// without one) is down or unreliable. Returns `Started` for the first one of an episode.
    pub fn on_fallback_pick(
        &mut self,
        now: Instant,
        wall: SystemTime,
        home: &str,
        reason: BackupReason,
        backup: &str,
        backup_bytes: u64,
    ) -> Option<BackupEvent> {
        self.last_fallback = Some(now);
        if self.episode.is_some() {
            return None;
        }
        let e = BackupEpisode {
            since: wall,
            started: now,
            reason,
            home: home.to_owned(),
            backup: backup.to_owned(),
            backup_bytes_at_start: backup_bytes,
        };
        self.episode = Some(e.clone());
        Some(BackupEvent::Started(e))
    }

    /// Called about once a second. `home_healthy`: some link without a cap is healthy now;
    /// `backup_bytes`: the episode's backup link's byte count now. Returns `Ended` once.
    pub fn tick(&mut self, now: Instant, home_healthy: bool, backup_bytes: u64) -> Option<BackupEvent> {
        let quiet = self.last_fallback.is_none_or(|t| now.saturating_duration_since(t) >= END_QUIET);
        if !(home_healthy && quiet) {
            return None;
        }
        let episode = self.episode.take()?;
        Some(BackupEvent::Ended {
            duration: now.saturating_duration_since(episode.started),
            backup_bytes: backup_bytes.saturating_sub(episode.backup_bytes_at_start),
            episode,
        })
    }

    /// The episode running now, if any.
    pub fn current(&self) -> Option<BackupEpisode> {
        self.episode.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant, SystemTime};

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn fallback(t: &mut BackupTracker, now: Instant, reason: BackupReason, bytes: u64) -> Option<BackupEvent> {
        t.on_fallback_pick(now, SystemTime::now(), "Ethernet 2", reason, "Ethernet 3", bytes)
    }

    #[test]
    fn first_fallback_pick_starts_one_episode() {
        let mut t = BackupTracker::default();
        let t0 = Instant::now();
        let first = fallback(&mut t, t0, BackupReason::Down, 100);
        assert!(matches!(&first, Some(BackupEvent::Started(e)) if e.reason == BackupReason::Down && e.home == "Ethernet 2" && e.backup == "Ethernet 3"));
        assert!(fallback(&mut t, t0 + s(1), BackupReason::Down, 200).is_none(), "one start per episode");
        assert!(t.current().is_some());
    }

    #[test]
    fn unreliable_home_gives_reason_unreliable() {
        let mut t = BackupTracker::default();
        let ev = fallback(&mut t, Instant::now(), BackupReason::Unreliable, 0);
        assert!(matches!(ev, Some(BackupEvent::Started(e)) if e.reason == BackupReason::Unreliable));
    }

    #[test]
    fn episode_ends_ten_quiet_seconds_after_home_is_healthy() {
        let mut t = BackupTracker::default();
        let t0 = Instant::now();
        fallback(&mut t, t0, BackupReason::Down, 1_000);
        assert!(t.tick(t0 + s(30), false, 5_000).is_none(), "home still not healthy");
        fallback(&mut t, t0 + s(30), BackupReason::Down, 5_000);
        assert!(t.tick(t0 + s(39), true, 9_000).is_none(), "only 9 s without the phone");
        match t.tick(t0 + s(40), true, 15_000) {
            Some(BackupEvent::Ended { duration, backup_bytes, .. }) => {
                assert_eq!(duration, s(40));
                assert_eq!(backup_bytes, 14_000);
            }
            other => panic!("expected the end, got {other:?}"),
        }
        assert!(t.current().is_none());
        assert!(t.tick(t0 + s(60), true, 15_000).is_none(), "ends once");
    }

    #[test]
    fn flapping_home_line_gives_one_episode() {
        let mut t = BackupTracker::default();
        let t0 = Instant::now();
        let mut starts = 0;
        let mut ends = 0;
        for i in 0..60 {
            let now = t0 + s(i);
            // Home down every other 3 s: the phone gets new connections every few seconds.
            if i % 6 < 3 && matches!(fallback(&mut t, now, BackupReason::Down, i), Some(BackupEvent::Started(_))) {
                starts += 1;
            }
            if matches!(t.tick(now, i % 6 >= 3, i), Some(BackupEvent::Ended { .. })) {
                ends += 1;
            }
        }
        for i in 60..80 {
            if matches!(t.tick(t0 + s(i), true, 80), Some(BackupEvent::Ended { .. })) {
                ends += 1;
            }
        }
        assert_eq!((starts, ends), (1, 1));
    }
}
