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

    #[test]
    fn bytes() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(3 * 1024 * 1024 * 1024), "3.0 GiB");
        assert_eq!(mib(5 * 1024 * 1024 + 1), 5);
    }
}
