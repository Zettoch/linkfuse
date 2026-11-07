//! The date and time in the user's local time zone (daily data caps, log times).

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

/// A local date and time, to the millisecond.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalTime {
    pub date: Date,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub millis: u16,
}

impl std::fmt::Display for LocalTime {
    /// `2026-11-07T15:28:46.301` (one word, so log lines stay easy to split).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}T{:02}:{:02}:{:02}.{:03}", self.date, self.hour, self.minute, self.second, self.millis)
    }
}

/// Today in local time.
pub fn today() -> Date {
    now_local().date
}

/// Now, in local time.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn now_local() -> LocalTime {
    // SAFETY: GetLocalTime takes no pointers from us and only returns a plain SYSTEMTIME value.
    let st = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
    let byte = |v: u16| u8::try_from(v).unwrap_or(0);
    LocalTime {
        date: Date { year: st.wYear, month: byte(st.wMonth).max(1), day: byte(st.wDay).max(1) },
        hour: byte(st.wHour),
        minute: byte(st.wMinute),
        second: byte(st.wSecond),
        millis: st.wMilliseconds,
    }
}

/// Now in UTC (no portable local time zone without extra dependencies; Windows is the shipped
/// platform).
#[cfg(not(windows))]
pub fn now_local() -> LocalTime {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let secs = since.as_secs();
    let day_secs = secs % 86_400;
    LocalTime {
        date: civil_from_days((secs / 86_400) as i64),
        hour: (day_secs / 3_600) as u8,
        minute: (day_secs / 60 % 60) as u8,
        second: (day_secs % 60) as u8,
        millis: since.subsec_millis() as u16,
    }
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
        let n = now_local();
        assert!(n.hour < 24 && n.minute < 60 && n.second < 61 && n.millis < 1000);
    }

    #[test]
    fn local_time_is_one_word() {
        let t = LocalTime { date: Date { year: 2026, month: 11, day: 7 }, hour: 15, minute: 8, second: 6, millis: 31 };
        assert_eq!(t.to_string(), "2026-11-07T15:08:06.031");
    }
}
