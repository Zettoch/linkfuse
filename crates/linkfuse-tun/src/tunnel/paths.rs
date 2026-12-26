//! The health of one tunnel path, without any I/O. The client feeds it what it sent and what
//! it received; it says when the path is dead and when the next keep-alive is due.

use std::time::Duration;

use tokio::time::Instant;

/// Keep-alive interval on the active path while nothing is received on it.
pub const KEEPALIVE_ACTIVE: Duration = Duration::from_millis(250);

/// Keep-alive interval on a standby path whose link has a daily cap (the phone).
pub const KEEPALIVE_STANDBY_CAPPED: Duration = Duration::from_secs(5);

/// Keep-alive interval on a standby path whose link has no cap.
pub const KEEPALIVE_STANDBY: Duration = Duration::from_secs(1);

/// Keep-alive interval on a path of the bonding set while bonded or copied traffic flows (0.8).
/// Their answers time the path's queue (the one-way delay rise in path reports).
pub const KEEPALIVE_BONDING: Duration = Duration::from_millis(100);

/// Keep-alive interval on a path of the bonding set with a daily cap (the phone) that carries
/// nothing (0.9): bonded traffic flows, but none of it went over this path in the last second.
/// Never on the active path.
pub const KEEPALIVE_WAITING: Duration = Duration::from_secs(1);

/// A check of a waiting path with no answer for this long (0.9): the path is checked every
/// `KEEPALIVE_BONDING` until something arrives on it. With `KEEPALIVE_WAITING` alone, the next
/// check would come when the path already counts as dead: one lost datagram would be enough.
const WAITING_RETRY_AFTER: Duration = Duration::from_millis(400);

/// A path is dead once this long passed since the first unanswered datagram sent on it.
pub const DEAD_AFTER: Duration = Duration::from_secs(1);

/// The same for a spare path: one in no use at all (0.9.2). A phone that was idle may need more
/// than a second for its first answer, and nothing depends on the path yet.
pub const SPARE_DEAD_AFTER: Duration = Duration::from_millis(2500);

/// How often a spare path is asked again while a check has no answer, until it counts as dead.
const SPARE_RETRY_EVERY: Duration = Duration::from_millis(400);

/// What a path is used for now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Active,
    Standby { capped: bool },
    /// In the bonding set while bonded or copied traffic flows: timed every 100 ms, also
    /// while traffic arrives on it.
    Bonding,
    /// Like `Bonding`, but with a daily cap, not the active path and carrying nothing: timed
    /// every second only, to save its data.
    Waiting,
}

impl Role {
    fn interval(self) -> Duration {
        match self {
            Role::Active => KEEPALIVE_ACTIVE,
            Role::Standby { capped: true } => KEEPALIVE_STANDBY_CAPPED,
            Role::Standby { capped: false } => KEEPALIVE_STANDBY,
            Role::Bonding => KEEPALIVE_BONDING,
            Role::Waiting => KEEPALIVE_WAITING,
        }
    }
}

/// The health of one path.
#[derive(Debug, Clone, Default)]
pub(crate) struct Health {
    /// When the last valid packet other than a keep-alive answer arrived on this path.
    last_traffic: Option<Instant>,
    /// The first datagram sent since the last valid packet. `None`: everything sent was
    /// answered.
    unanswered_since: Option<Instant>,
    /// In no use at all (`Role::Standby`).
    spare: bool,
    /// The path was spare when `unanswered_since` began, and still is: `SPARE_DEAD_AFTER` counts.
    /// So a path that died in use does not come back to life because another one took over.
    patient: bool,
    /// When the last keep-alive was sent.
    last_keepalive: Option<Instant>,
    /// Smoothed round-trip time from keep-alive answers.
    srtt: Option<Duration>,
}

impl Health {
    /// Whether the path is in no use at all. One that comes into use is judged by `DEAD_AFTER`
    /// at once, from its first unanswered datagram.
    pub(crate) fn set_spare(&mut self, spare: bool) {
        self.spare = spare;
        self.patient &= spare;
    }

    /// Something was sent on this path.
    pub(crate) fn on_send(&mut self, now: Instant) {
        if self.unanswered_since.is_none() {
            self.unanswered_since = Some(now);
            self.patient = self.spare;
        }
    }

    /// A keep-alive was due and was tried. Whether it left is told by `on_send`: one refused
    /// by a full buffer waits for no answer, so it never makes the path dead.
    pub(crate) fn note_keepalive(&mut self, now: Instant) {
        self.last_keepalive = Some(now);
    }

    /// A valid packet arrived on this path.
    pub(crate) fn on_valid(&mut self) {
        self.unanswered_since = None;
    }

    /// A valid packet that is not a keep-alive answer arrived (data from the server).
    pub(crate) fn on_traffic(&mut self, now: Instant) {
        self.on_valid();
        self.last_traffic = Some(now);
    }

    /// A keep-alive answer measured this round-trip time.
    pub(crate) fn on_rtt(&mut self, rtt: Duration) {
        self.srtt = Some(match self.srtt {
            // Like TCP: 7/8 of the old value, 1/8 of the new one.
            Some(old) => (old * 7 + rtt) / 8,
            None => rtt,
        });
    }

    pub(crate) fn srtt(&self) -> Option<Duration> {
        self.srtt
    }

    /// When the path counts as dead, if nothing valid arrives before. `None`: not waiting for
    /// an answer.
    pub(crate) fn dead_at(&self) -> Option<Instant> {
        let after = if self.patient { SPARE_DEAD_AFTER } else { DEAD_AFTER };
        self.unanswered_since.map(|t| t + after)
    }

    pub(crate) fn is_dead(&self, now: Instant) -> bool {
        self.dead_at().is_some_and(|t| now >= t)
    }

    /// When the next keep-alive is due in this role. `None`: now.
    ///
    /// On the active path a keep-alive is only needed while no traffic arrives: data received
    /// in the last 250 ms already shows that the path works. Keep-alive answers do not count,
    /// so an idle path gets one every 250 ms exactly, whatever the round-trip time.
    pub(crate) fn next_keepalive(&self, role: Role) -> Option<Instant> {
        let by_interval = self.last_keepalive.map(|t| t + role.interval());
        match role {
            Role::Active => {
                let idle = self.last_traffic.map(|t| t + KEEPALIVE_ACTIVE);
                by_interval.max(idle)
            }
            Role::Bonding => by_interval,
            Role::Standby { .. } => {
                let again = self.last_keepalive.map(|t| t + SPARE_RETRY_EVERY);
                match again.zip(self.dead_at()) {
                    Some((again, dead)) if again < dead => by_interval.min(Some(again)),
                    _ => by_interval,
                }
            }
            Role::Waiting => {
                let retry = self
                    .unanswered_since
                    .zip(self.last_keepalive)
                    .map(|(first, last)| (first + WAITING_RETRY_AFTER).max(last + KEEPALIVE_BONDING));
                by_interval.map(|t| retry.map_or(t, |r| t.min(r)))
            }
        }
    }

    pub(crate) fn keepalive_due(&self, role: Role, now: Instant) -> bool {
        self.next_keepalive(role).is_none_or(|t| now >= t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn a_new_path_is_alive_and_wants_a_keepalive_now() {
        let h = Health::default();
        let now = Instant::now();
        assert!(!h.is_dead(now));
        assert_eq!(h.dead_at(), None);
        for role in [
            Role::Active,
            Role::Standby { capped: true },
            Role::Standby { capped: false },
        ] {
            assert!(h.keepalive_due(role, now));
        }
    }

    #[test]
    fn dead_one_second_after_the_first_unanswered_send() {
        let mut h = Health::default();
        let t0 = Instant::now();
        h.on_send(t0);
        h.on_send(t0 + 500 * MS);
        assert!(!h.is_dead(t0 + 999 * MS));
        assert!(h.is_dead(t0 + 1000 * MS));
        // An answer brings it back at once.
        h.on_valid();
        assert!(!h.is_dead(t0 + 5000 * MS), "nothing sent since: not dead");
        h.on_send(t0 + 6000 * MS);
        assert_eq!(h.dead_at(), Some(t0 + 7000 * MS));
    }

    #[test]
    fn active_keepalive_only_while_nothing_arrives() {
        let mut h = Health::default();
        let t0 = Instant::now();
        h.note_keepalive(t0);
        h.on_send(t0);
        h.on_valid();
        assert!(!h.keepalive_due(Role::Active, t0 + 249 * MS));
        // The answer does not move the next keep-alive: one every 250 ms exactly.
        assert!(h.keepalive_due(Role::Active, t0 + 250 * MS));
        // Traffic keeps arriving: no keep-alive needed.
        for i in 1..20 {
            h.on_traffic(t0 + i * 100 * MS);
            assert!(!h.keepalive_due(Role::Active, t0 + i * 100 * MS + 200 * MS));
        }
    }

    #[test]
    fn standby_intervals_follow_the_cap() {
        let mut h = Health::default();
        let t0 = Instant::now();
        h.note_keepalive(t0);
        h.on_valid();
        let capped = Role::Standby { capped: true };
        let free = Role::Standby { capped: false };
        assert_eq!(h.next_keepalive(capped), Some(t0 + KEEPALIVE_STANDBY_CAPPED));
        assert_eq!(h.next_keepalive(free), Some(t0 + KEEPALIVE_STANDBY));
        assert!(!h.keepalive_due(capped, t0 + 4999 * MS));
        assert!(h.keepalive_due(capped, t0 + 5000 * MS));
    }

    #[test]
    fn a_keepalive_that_did_not_leave_waits_for_no_answer() {
        let mut h = Health::default();
        let t0 = Instant::now();
        h.note_keepalive(t0);
        assert!(!h.is_dead(t0 + 10 * DEAD_AFTER), "nothing was sent");
        assert!(!h.keepalive_due(Role::Active, t0 + 249 * MS), "the next one is still timed");
    }

    #[test]
    fn a_bonding_path_is_timed_every_100_ms_even_while_traffic_arrives() {
        let mut h = Health::default();
        let t0 = Instant::now();
        h.note_keepalive(t0);
        h.on_traffic(t0 + 50 * MS);
        assert!(!h.keepalive_due(Role::Bonding, t0 + 99 * MS));
        assert!(h.keepalive_due(Role::Bonding, t0 + 100 * MS));
        assert!(!h.keepalive_due(Role::Active, t0 + 250 * MS), "the active path waits for idle");
    }

    #[test]
    fn a_waiting_path_is_checked_again_soon_while_a_check_is_unanswered() {
        let mut h = Health::default();
        let t0 = Instant::now();
        h.note_keepalive(t0);
        h.on_send(t0);
        h.on_valid();
        assert_eq!(h.next_keepalive(Role::Waiting), Some(t0 + KEEPALIVE_WAITING));
        let t1 = t0 + KEEPALIVE_WAITING;
        h.note_keepalive(t1);
        h.on_send(t1);
        assert_eq!(h.next_keepalive(Role::Waiting), Some(t1 + 400 * MS));
        h.note_keepalive(t1 + 400 * MS);
        h.on_send(t1 + 400 * MS);
        assert_eq!(h.next_keepalive(Role::Waiting), Some(t1 + 500 * MS));
        assert_eq!(h.dead_at(), Some(t1 + DEAD_AFTER), "the retries do not move it");
        h.on_valid();
        assert_eq!(h.next_keepalive(Role::Waiting), Some(t1 + 400 * MS + KEEPALIVE_WAITING));
    }

    #[test]
    fn rtt_is_smoothed() {
        let mut h = Health::default();
        h.on_rtt(80 * MS);
        assert_eq!(h.srtt(), Some(80 * MS));
        h.on_rtt(160 * MS);
        assert_eq!(h.srtt(), Some(90 * MS));
    }

    const CAPPED: Role = Role::Standby { capped: true };

    /// A check on `h` at `at`.
    fn check(h: &mut Health, at: Instant) {
        h.note_keepalive(at);
        h.on_send(at);
    }

    #[test]
    fn a_spare_path_is_asked_again_and_dead_after_2_5_s() {
        let mut h = Health::default();
        let t0 = Instant::now();
        h.set_spare(true);
        for i in 0..=6 {
            assert!(h.keepalive_due(CAPPED, t0 + i * 400 * MS), "{i}");
            check(&mut h, t0 + i * 400 * MS);
            assert!(!h.keepalive_due(CAPPED, t0 + i * 400 * MS + 399 * MS), "{i}");
        }
        assert!(!h.is_dead(t0 + 2499 * MS));
        assert!(h.is_dead(t0 + 2500 * MS));
        // Dead: back to the normal interval, so a phone that is gone costs no more than before.
        assert_eq!(h.next_keepalive(CAPPED), Some(t0 + 2400 * MS + KEEPALIVE_STANDBY_CAPPED));
        check(&mut h, t0 + 7400 * MS);
        assert_eq!(h.next_keepalive(CAPPED), Some(t0 + 7400 * MS + KEEPALIVE_STANDBY_CAPPED));
        // An answer, however late, ends it.
        h.on_valid();
        assert!(!h.is_dead(t0 + 7401 * MS));
        assert_eq!(h.next_keepalive(CAPPED), Some(t0 + 7400 * MS + KEEPALIVE_STANDBY_CAPPED));
    }

    #[test]
    fn a_path_that_is_spare_no_more_is_judged_by_1_s() {
        let mut h = Health::default();
        let t0 = Instant::now();
        h.set_spare(true);
        h.on_send(t0);
        h.set_spare(false);
        assert!(!h.is_dead(t0 + 999 * MS));
        assert!(h.is_dead(t0 + 1000 * MS));
        // Spare again before an answer: it stays dead.
        h.set_spare(true);
        assert!(h.is_dead(t0 + 1000 * MS));
    }

    #[test]
    fn a_path_that_died_in_use_stays_dead_as_a_spare_one() {
        let mut h = Health::default();
        let t0 = Instant::now();
        h.on_send(t0);
        assert!(h.is_dead(t0 + 1000 * MS));
        h.set_spare(true);
        assert!(h.is_dead(t0 + 1000 * MS));
        h.on_valid();
        h.on_send(t0 + 3000 * MS);
        assert!(!h.is_dead(t0 + 5499 * MS), "after an answer it is judged as a spare path");
    }
}
