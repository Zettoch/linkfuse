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
    /// Parse `YYYY-MM-DD` (as written by `Display`): exactly 4, 2 and 2 ASCII digits.
    pub fn parse(s: &str) -> Option<Date> {
        let mut it = s.split('-');
        let (y, m, d) = (it.next()?, it.next()?, it.next()?);
        let digits = |part: &str, len: usize| part.len() == len && part.bytes().all(|b| b.is_ascii_digit());
        if it.next().is_some() || !digits(y, 4) || !digits(m, 2) || !digits(d, 2) {
            return None;
        }
        let date = Date { year: y.parse().ok()?, month: m.parse().ok()?, day: d.parse().ok()? };
        ((1..=12).contains(&date.month) && (1..=31).contains(&date.day)).then_some(date)
    }

    /// The first date `from_days` returns: 0001-01-01.
    pub const MIN: Date = Date { year: 1, month: 1, day: 1 };
    /// The last date `from_days` returns: 9999-12-31 (four-digit years, as `Display` writes them).
    pub const MAX: Date = Date { year: 9999, month: 12, day: 31 };

    /// Days since 1970-01-01 (negative before it).
    ///
    /// A day past the end of its month counts on into the next month, so 2026-02-31 gives the
    /// same number as 2026-03-03. A month outside 1..=12 is treated as 1 or 12.
    pub fn days(self) -> i64 {
        days_from_civil(i64::from(self.year), i64::from(self.month.clamp(1, 12)), i64::from(self.day))
    }

    /// The date `days` days after 1970-01-01 (before it when negative).
    ///
    /// Results are kept between `Date::MIN` and `Date::MAX`: a day count outside that range
    /// gives the nearest end. It never panics.
    pub fn from_days(days: i64) -> Date {
        civil_from_days(days.clamp(Date::MIN.days(), Date::MAX.days()))
    }

    /// The date `n` days later (earlier when `n` is negative), kept between `Date::MIN` and
    /// `Date::MAX`.
    pub fn add_days(self, n: i32) -> Date {
        Date::from_days(self.days() + i64::from(n))
    }

    /// The month as one number: `year * 12 + (month - 1)`.
    ///
    /// Later months give bigger numbers, and one year earlier is `month_index() - 12`. A month
    /// outside 1..=12 is treated as 1 or 12.
    pub fn month_index(self) -> i32 {
        i32::from(self.year) * 12 + i32::from(self.month.clamp(1, 12)) - 1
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
        date: Date::from_days((secs / 86_400) as i64),
        hour: (day_secs / 3_600) as u8,
        minute: (day_secs / 60 % 60) as u8,
        second: (day_secs % 60) as u8,
        millis: since.subsec_millis() as u16,
    }
}

/// A civil date to days since 1970-01-01 (Howard Hinnant's algorithm). Month must be 1..=12.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm). The year must fit in a
/// `u16`; `Date::from_days` makes sure of that.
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
        // Only ASCII digits: no signs, spaces or other digits, even where the number would parse.
        for bad in ["+026-11-05", "2026-+1-05", "2026-11-+5", " 026-11-05", "2026-11- 5", "２０２６-11-05", "2026-1٥-05"] {
            assert_eq!(Date::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), Date { year: 1970, month: 1, day: 1 });
        assert_eq!(civil_from_days(20_762), Date { year: 2026, month: 11, day: 5 });
        assert_eq!(civil_from_days(11_016), Date { year: 2000, month: 2, day: 29 });
    }

    fn date(year: u16, month: u8, day: u8) -> Date {
        Date { year, month, day }
    }

    #[test]
    fn day_numbers() {
        assert_eq!(date(1970, 1, 1).days(), 0);
        assert_eq!(date(1969, 12, 31).days(), -1);
        assert_eq!(date(2026, 11, 5).days(), 20_762);
        assert_eq!(date(2000, 2, 29).days(), 11_016);
        assert_eq!(Date::from_days(-1), date(1969, 12, 31));
    }

    #[test]
    fn month_and_year_ends() {
        assert_eq!(date(2026, 1, 31).add_days(1), date(2026, 2, 1));
        assert_eq!(date(2026, 4, 30).add_days(1), date(2026, 5, 1));
        assert_eq!(date(2026, 12, 31).add_days(1), date(2027, 1, 1));
        assert_eq!(date(2027, 1, 1).add_days(-1), date(2026, 12, 31));
    }

    #[test]
    fn leap_years() {
        assert_eq!(date(2028, 2, 28).add_days(1), date(2028, 2, 29));
        assert_eq!(date(2028, 2, 29).add_days(1), date(2028, 3, 1));
        assert_eq!(date(2026, 2, 28).add_days(1), date(2026, 3, 1));
        assert_eq!(date(2026, 3, 1).add_days(-1), date(2026, 2, 28));
        assert_eq!(date(2100, 2, 28).add_days(1), date(2100, 3, 1));
        assert_eq!(date(2000, 2, 28).add_days(1), date(2000, 2, 29));
        assert_eq!(date(2028, 12, 31).days() - date(2028, 1, 1).days(), 365);
        assert_eq!(date(2026, 12, 31).days() - date(2026, 1, 1).days(), 364);
    }

    #[test]
    fn round_trip_every_day() {
        let (first, last) = (date(1990, 1, 1).days(), date(2100, 12, 31).days());
        let mut prev: Option<Date> = None;
        for n in first..=last {
            let d = Date::from_days(n);
            assert_eq!(d.days(), n, "{d}");
            assert_eq!(Date::from_days(d.days()), d);
            assert_eq!(Date::parse(&d.to_string()), Some(d));
            if let Some(p) = prev {
                assert!(p < d);
                assert_eq!(p.add_days(1), d);
            }
            prev = Some(d);
        }
    }

    #[test]
    fn add_days_both_ways() {
        let d = date(2026, 11, 12);
        assert_eq!(d.add_days(0), d);
        assert_eq!(d.add_days(-30), date(2026, 10, 13));
        assert_eq!(d.add_days(-365), date(2025, 11, 12));
        assert_eq!(d.add_days(50), date(2027, 1, 1));
        assert_eq!(d.add_days(-50).add_days(50), d);
    }

    #[test]
    fn far_dates_are_clamped() {
        assert_eq!(Date::from_days(i64::MIN), Date::MIN);
        assert_eq!(Date::from_days(i64::MAX), Date::MAX);
        assert_eq!(Date::MAX.add_days(i32::MAX), Date::MAX);
        assert_eq!(Date::MIN.add_days(i32::MIN), Date::MIN);
        assert_eq!(Date::from_days(Date::MIN.days()), Date::MIN);
        assert_eq!(Date::from_days(Date::MAX.days()), Date::MAX);
    }

    #[test]
    fn odd_fields_do_not_panic() {
        // Day past the month end counts on; bad months are clamped.
        assert_eq!(date(2026, 2, 31).days(), date(2026, 3, 3).days());
        assert_eq!(date(2026, 0, 1).days(), date(2026, 1, 1).days());
        assert_eq!(date(2026, 13, 1).month_index(), date(2026, 12, 1).month_index());
        let _ = date(0, 0, 0).add_days(-1);
        let _ = date(u16::MAX, 255, 255).add_days(1);
    }

    #[test]
    fn month_index_orders_months() {
        let nov = date(2026, 11, 12);
        assert_eq!(nov.month_index(), 2026 * 12 + 10);
        assert!(date(2026, 12, 31).month_index() < date(2027, 1, 1).month_index());
        assert_eq!(date(2027, 1, 1).month_index() - date(2026, 12, 31).month_index(), 1);
        assert_eq!(date(2026, 11, 1).month_index(), date(2026, 11, 30).month_index());
        assert_eq!(nov.month_index() - 12, date(2025, 11, 1).month_index());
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
