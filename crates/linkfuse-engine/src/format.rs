//! Short, human-readable numbers shared by the console table and the window.

use linkfuse_core::LinkSnapshot;

/// Whole MiB (rounded down).
pub fn mib(bytes: u64) -> u64 {
    bytes / (1024 * 1024)
}

/// "12.3 MiB", "512 B".
pub fn human_bytes(b: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{b} B") } else { format!("{v:.1} {}", U[i]) }
}

/// "45 s", "2 min 13 s", "1 h 5 min".
pub fn human_duration(d: std::time::Duration) -> String {
    let s = d.as_secs();
    match (s / 3600, s / 60 % 60, s % 60) {
        (0, 0, sec) => format!("{sec} s"),
        (0, min, sec) => format!("{min} min {sec} s"),
        (h, min, _) => format!("{h} h {min} min"),
    }
}

/// At most 12 characters: "999.9 Mbit/s", then Gbit/s.
pub fn human_rate(bytes_per_sec: f64) -> String {
    let bits = bytes_per_sec * 8.0;
    if bits >= 999.95e6 {
        format!("{:.1} Gbit/s", bits / 1e9)
    } else if bits >= 999.5e3 {
        format!("{:.1} Mbit/s", bits / 1e6)
    } else {
        format!("{:.0} kbit/s", bits / 1e3)
    }
}

/// "12±3ms" from the smoothed latency, or the last raw sample, or "-".
/// At most 11 characters; very high values show as ">9999ms".
pub fn latency_text(s: &LinkSnapshot) -> String {
    match (s.latency, s.rtt_ms) {
        (Some(l), _) if l.srtt_ms >= 9999.5 || l.jitter_ms >= 9999.5 => ">9999ms".into(),
        (Some(l), _) => format!("{:.0}±{:.0}ms", l.srtt_ms, l.jitter_ms),
        (None, Some(r)) if r > 9999 => ">9999ms".into(),
        (None, Some(r)) => format!("{r}ms"),
        (None, None) => "-".into(),
    }
}

/// A link's state in one word: GONE, DOWN, CAPPED or UP.
pub fn state_text(s: &LinkSnapshot) -> &'static str {
    if !s.present {
        "GONE"
    } else if !s.up {
        "DOWN"
    } else if s.capped {
        "CAPPED"
    } else {
        "UP"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linkfuse_core::LinkKind;
    use linkfuse_core::latency::Latency;

    fn link(latency: Option<Latency>, rtt_ms: Option<u32>) -> LinkSnapshot {
        LinkSnapshot {
            id: 0,
            name: "x".into(),
            kind: LinkKind::Ethernet,
            v4: None,
            v6: None,
            weight: 1,
            weight_manual: false,
            present: true,
            up: true,
            rtt_ms,
            latency,
            active: 0,
            total: 0,
            bytes_up: 0,
            bytes_down: 0,
            peak_bps: 0,
            public_ip: None,
            used_today: 0,
            data_cap: None,
            capped: false,
            degraded: false,
        }
    }

    #[test]
    fn durations_read_naturally() {
        use std::time::Duration;
        assert_eq!(human_duration(Duration::from_secs(45)), "45 s");
        assert_eq!(human_duration(Duration::from_secs(133)), "2 min 13 s");
        assert_eq!(human_duration(Duration::from_secs(3_900)), "1 h 5 min");
    }

    #[test]
    fn rate_and_latency_text_stay_short() {
        for (bps, want) in [
            (0.0, "0 kbit/s"),
            (124_000.0, "992 kbit/s"),
            (124_990.0, "1.0 Mbit/s"),
            (124_987_500.0, "999.9 Mbit/s"),
            (125_000_000.0, "1.0 Gbit/s"),
        ] {
            let got = human_rate(bps);
            assert_eq!(got, want);
            assert!(got.chars().count() <= 12);
        }
        assert_eq!(latency_text(&link(Some(Latency { srtt_ms: 12.4, jitter_ms: 3.0 }), None)), "12±3ms");
        assert_eq!(latency_text(&link(Some(Latency { srtt_ms: 15_000.0, jitter_ms: 20.0 }), None)), ">9999ms");
        assert_eq!(latency_text(&link(None, Some(25_000))), ">9999ms");
        assert_eq!(latency_text(&link(None, Some(40))), "40ms");
        assert_eq!(latency_text(&link(None, None)), "-");
    }

    #[test]
    fn states() {
        let mut s = link(None, None);
        assert_eq!(state_text(&s), "UP");
        s.capped = true;
        assert_eq!(state_text(&s), "CAPPED");
        s.up = false;
        assert_eq!(state_text(&s), "DOWN");
        s.present = false;
        assert_eq!(state_text(&s), "GONE");
    }

    #[test]
    fn bytes() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(3 * 1024 * 1024 * 1024), "3.0 GiB");
        assert_eq!(mib(5 * 1024 * 1024 + 1), 5);
    }
}
