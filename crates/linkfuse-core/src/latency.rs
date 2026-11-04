//! Link latency for game mode.
//!
//! Every health probe (a TCP connect to 1.1.1.1 / 8.8.8.8, every 5 s) gives one round-trip
//! sample per link. As in TCP's RTT estimator (RFC 6298) each link keeps a smoothed RTT and a
//! smoothed variation (jitter); the gains here are higher (1/4) so a lagging link is noticed
//! within a few probes.
//!
//! A link's **score** is `srtt + 2 × jitter`: low and *stable* beats low but spiky. Game traffic
//! goes to the best-scoring link, with hysteresis so it doesn't flip between two similar links.

/// Smoothed latency of one link, in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Latency {
    pub srtt_ms: f32,
    pub jitter_ms: f32,
}

const GAIN_SRTT: f32 = 0.25;
const GAIN_JITTER: f32 = 0.25;
/// Stay on the current game link unless another is better by more than this…
pub const SWITCH_MIN_MS: f32 = 10.0;
/// …and by more than this fraction of the best score.
pub const SWITCH_MIN_FRACTION: f32 = 0.2;

impl Latency {
    /// Fold one RTT sample into the estimate (`None` = no previous samples).
    pub fn update(prev: Option<Latency>, sample_ms: f32) -> Latency {
        let sample_ms = sample_ms.max(0.0);
        match prev {
            None => Latency { srtt_ms: sample_ms, jitter_ms: sample_ms / 2.0 },
            Some(p) => {
                let jitter = (1.0 - GAIN_JITTER) * p.jitter_ms + GAIN_JITTER * (p.srtt_ms - sample_ms).abs();
                let srtt = (1.0 - GAIN_SRTT) * p.srtt_ms + GAIN_SRTT * sample_ms;
                Latency { srtt_ms: srtt, jitter_ms: jitter }
            }
        }
    }

    /// Lower is better.
    pub fn score(&self) -> f32 {
        self.srtt_ms + 2.0 * self.jitter_ms
    }
}

/// One link as seen by [`choose`].
#[derive(Debug, Clone, Copy)]
pub struct LatCandidate {
    pub id: usize,
    /// `None` while the link has no samples yet.
    pub score: Option<f32>,
    pub eligible: bool,
}

/// Pick the link for latency-sensitive traffic.
///
/// - Links with a measured score beat links without one.
/// - The `current` game link is kept unless the best one beats it by more than
///   `max(SWITCH_MIN_MS, SWITCH_MIN_FRACTION × best)`.
pub fn choose(cands: &[LatCandidate], current: Option<usize>) -> Option<usize> {
    let eligible = || cands.iter().filter(|c| c.eligible);
    let best = eligible()
        .filter(|c| c.score.is_some())
        .min_by(|a, b| a.score.unwrap_or(f32::MAX).total_cmp(&b.score.unwrap_or(f32::MAX)))
        .or_else(|| eligible().next())?;

    if let (Some(cur), Some(best_score)) = (current, best.score)
        && let Some(c) = eligible().find(|c| c.id == cur)
        && let Some(cur_score) = c.score
    {
        let margin = SWITCH_MIN_MS.max(SWITCH_MIN_FRACTION * best_score);
        if cur_score <= best_score + margin {
            return Some(cur);
        }
    }
    Some(best.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(id: usize, score: Option<f32>) -> LatCandidate {
        LatCandidate { id, score, eligible: true }
    }

    #[test]
    fn estimator_follows_rfc6298_shape() {
        let l = Latency::update(None, 40.0);
        assert_eq!(l, Latency { srtt_ms: 40.0, jitter_ms: 20.0 });
        let l = Latency::update(Some(l), 40.0);
        assert_eq!(l.srtt_ms, 40.0);
        assert_eq!(l.jitter_ms, 15.0); // 0.75*20 + 0.25*0
        // A spike raises both, jitter more.
        let spiky = Latency::update(Some(l), 240.0);
        assert_eq!(spiky.srtt_ms, 90.0); // 0.75*40 + 0.25*240
        assert_eq!(spiky.jitter_ms, 61.25); // 0.75*15 + 0.25*200
        assert!(spiky.score() > l.score());
        assert_eq!(Latency::update(None, -5.0).srtt_ms, 0.0, "negative samples clamp to 0");
    }

    #[test]
    fn picks_lowest_score_and_prefers_measured_links() {
        assert_eq!(choose(&[c(0, Some(80.0)), c(1, Some(30.0))], None), Some(1));
        assert_eq!(choose(&[c(0, None), c(1, Some(500.0))], None), Some(1), "measured beats unknown");
        assert_eq!(choose(&[c(0, None), c(1, None)], None), Some(0), "nothing measured: first eligible");
        assert_eq!(choose(&[], None), None);
        let mut down = c(0, Some(5.0));
        down.eligible = false;
        assert_eq!(choose(&[down, c(1, Some(90.0))], None), Some(1));
        assert_eq!(choose(&[down], None), None);
    }

    #[test]
    fn hysteresis_keeps_current_link_unless_clearly_worse() {
        // Current link 0 at 38 ms vs best 30 ms: within 10 ms -> stay.
        assert_eq!(choose(&[c(0, Some(38.0)), c(1, Some(30.0))], Some(0)), Some(0));
        // 45 ms vs 30 ms: more than 10 ms worse -> switch.
        assert_eq!(choose(&[c(0, Some(45.0)), c(1, Some(30.0))], Some(0)), Some(1));
        // At higher latencies the 20 % margin applies: 230 vs 200 stays (margin 40), 250 switches.
        assert_eq!(choose(&[c(0, Some(230.0)), c(1, Some(200.0))], Some(0)), Some(0));
        assert_eq!(choose(&[c(0, Some(250.0)), c(1, Some(200.0))], Some(0)), Some(1));
        // Current link went down -> best.
        let mut cur = c(0, Some(10.0));
        cur.eligible = false;
        assert_eq!(choose(&[cur, c(1, Some(60.0))], Some(0)), Some(1));
        // Current link has no samples (e.g. just reconnected) -> best measured.
        assert_eq!(choose(&[c(0, None), c(1, Some(60.0))], Some(0)), Some(1));
    }
}
