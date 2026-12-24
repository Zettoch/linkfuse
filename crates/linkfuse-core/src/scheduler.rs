//! Link selection: weighted least-connections.
//!
//! Each new connection goes to the eligible link with the lowest `(active + 1) / weight`.
//! Ties are broken by a rotating start offset so equal links take turns.

#[derive(Debug, Clone, Copy)]
pub struct Candidate {
    pub id: usize,
    pub weight: u32,
    /// Connections that use the link now (for TCP without the silent ones, see `Link::load`).
    pub active: usize,
    pub eligible: bool,
}

/// Pick a link id, or `None` if no candidate is eligible. `rr` is a rotating counter.
pub fn choose(cands: &[Candidate], rr: usize) -> Option<usize> {
    let n = cands.len();
    let mut best: Option<(usize, u64, u64)> = None; // (id, numerator, denominator)
    for k in 0..n {
        let c = &cands[(rr + k) % n];
        if !c.eligible || c.weight == 0 {
            continue;
        }
        let num = c.active as u64 + 1;
        let den = u64::from(c.weight);
        // num/den < best_num/best_den  <=>  num*best_den < best_num*den (no floats, no overflow
        // for realistic values: active < 2^32, weight <= 100).
        let better = match best {
            None => true,
            Some((_, bn, bd)) => num * bd < bn * den,
        };
        if better {
            best = Some((c.id, num, den));
        }
    }
    best.map(|(id, _, _)| id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(id: usize, weight: u32, active: usize) -> Candidate {
        Candidate { id, weight, active, eligible: true }
    }

    #[test]
    fn empty_or_ineligible_gives_none() {
        assert_eq!(choose(&[], 0), None);
        let mut x = c(0, 1, 0);
        x.eligible = false;
        assert_eq!(choose(&[x], 0), None);
    }

    #[test]
    fn picks_least_loaded() {
        assert_eq!(choose(&[c(0, 1, 5), c(1, 1, 2), c(2, 1, 9)], 0), Some(1));
    }

    #[test]
    fn skips_ineligible() {
        let mut down = c(0, 1, 0);
        down.eligible = false;
        assert_eq!(choose(&[down, c(1, 1, 50)], 0), Some(1));
    }

    #[test]
    fn ties_rotate() {
        let cands = [c(0, 1, 0), c(1, 1, 0), c(2, 1, 0)];
        let picks: Vec<_> = (0..3).map(|rr| choose(&cands, rr)).collect();
        assert_eq!(picks, vec![Some(0), Some(1), Some(2)]);
    }

    /// Simulate long-lived connections: weight 2 should end up with twice the connections.
    #[test]
    fn respects_weights() {
        let mut cands = vec![c(0, 2, 0), c(1, 1, 0)];
        for rr in 0..300 {
            let id = choose(&cands, rr).expect("eligible");
            cands[id].active += 1;
        }
        assert_eq!(cands[0].active, 200);
        assert_eq!(cands[1].active, 100);
    }
}
