//! Today's date in the user's local time zone (for daily data caps).

/// A calendar date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

impl std::fmt::Display for Date {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl Date {
    /// Parse `YYYY-MM-DD` (as written by `Display`).
    pub fn parse(s: &str) -> Option<Date> {
        let mut it = s.split('-');
        let (y, m, d) = (it.next()?, it.next()?, it.next()?);
        if it.next().is_some() || y.len() != 4 || m.len() != 2 || d.len() != 2 {
            return None;
        }
        let date = Date { year: y.parse().ok()?, month: m.parse().ok()?, day: d.parse().ok()? };
        ((1..=12).contains(&date.month) && (1..=31).contains(&date.day)).then_some(date)
    }
}

/// Today in local time.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn today() -> Date {
    // SAFETY: GetLocalTime takes no pointers from us and only returns a plain SYSTEMTIME value.
    let st = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
    Date { year: st.wYear, month: u8::try_from(st.wMonth).unwrap_or(1), day: u8::try_from(st.wDay).unwrap_or(1) }
}

/// Today in UTC (no portable local time zone without extra dependencies; Windows is the shipped
/// platform).
#[cfg(not(windows))]
pub fn today() -> Date {
    let days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0) as i64;
    civil_from_days(days)
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
#[cfg_attr(windows, allow(dead_code))]
fn civil_from_days(z: i64) -> Date {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    Date { year: year as u16, month: month as u8, day: day as u8 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_and_parse_round_trip() {
        let d = Date { year: 2026, month: 11, day: 5 };
        assert_eq!(d.to_string(), "2026-11-05");
        assert_eq!(Date::parse("2026-11-05"), Some(d));
        for bad in ["2026-13-01", "2026-00-10", "2026-1-5", "26-11-05", "2026-11-05-1", "", "abcd-ef-gh"] {
            assert_eq!(Date::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), Date { year: 1970, month: 1, day: 1 });
        assert_eq!(civil_from_days(20_762), Date { year: 2026, month: 11, day: 5 });
        assert_eq!(civil_from_days(11_016), Date { year: 2000, month: 2, day: 29 });
    }

    #[test]
    fn today_is_plausible() {
        let t = today();
        assert!(t.year >= 2025 && (1..=12).contains(&t.month) && (1..=31).contains(&t.day));
    }
}
