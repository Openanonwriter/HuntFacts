//! UTC time as text, and the run's time budget. No time-zone data: everything HuntFacts writes is UTC.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// (year, month, day, hour, minute, second) in UTC for seconds since 1970.
fn civil(unix: u64) -> (i64, u32, u32, u32, u32, u32) {
    let (days, rem) = ((unix / 86_400) as i64, unix % 86_400);
    // Days to a calendar date (Howard Hinnant's algorithm), valid far beyond any real file time.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, (rem / 3600) as u32, (rem % 3600 / 60) as u32, (rem % 60) as u32)
}

/// `2026-12-06T21:40:05Z`
pub fn iso(unix: u64) -> String {
    let (y, mo, d, h, mi, s) = civil(unix);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// `20261206T214005Z`, for file names.
pub fn compact(unix: u64) -> String {
    let (y, mo, d, h, mi, s) = civil(unix);
    format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}Z")
}

/// Seconds since 1970 for a UTC time as Windows and this tool write it: `2026-12-09T05:35:05Z`,
/// with or without a fraction of a second, or with a space for the `T`. None for anything else.
pub fn parse_iso(s: &str) -> Option<u64> {
    let b = s.trim().as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || !(b[10] == b'T' || b[10] == b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let n = |from: usize, to: usize| std::str::from_utf8(&b[from..to]).ok()?.parse::<i64>().ok();
    let (y, mo, d, h, mi, sec) = (n(0, 4)?, n(5, 7)?, n(8, 10)?, n(11, 13)?, n(14, 16)?, n(17, 19)?);
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    // Calendar date to days (the reverse of `civil`).
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2.rem_euclid(400);
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + h * 3600 + mi * 60 + sec).ok()
}

/// The same instant to the second, as `iso` writes it: `2026-12-09T05:35:05.3921685Z` becomes
/// `2026-12-09T05:35:05Z`. None when it is not a time.
pub fn to_second(s: &str) -> Option<String> {
    parse_iso(s).map(iso)
}

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// How long the run may take. A section asks `expired()` between items and stops cleanly, so a
/// run that is cut short still writes a complete report that says what it did not get to.
pub struct Budget {
    start: Instant,
    limit: Duration,
}

impl Budget {
    pub fn new(secs: u64) -> Budget {
        Budget { start: Instant::now(), limit: Duration::from_secs(secs) }
    }

    pub fn expired(&self) -> bool {
        self.start.elapsed() >= self.limit
    }

    pub fn elapsed_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso(951_782_400), "2000-02-29T00:00:00Z"); // a leap day in a century year
        assert_eq!(iso(1_796_593_205), "2026-12-06T21:40:05Z");
        assert_eq!(compact(1_796_593_205), "20261206T214005Z");
        assert_eq!(iso(4_102_444_799), "2099-12-31T23:59:59Z");
        // And back again, for every form the box writes.
        for t in [0, 951_782_400, 1_796_593_205, 4_102_444_799, 1_709_251_199, 1_709_251_200] {
            assert_eq!(parse_iso(&iso(t)), Some(t), "{}", iso(t));
        }
        assert_eq!(parse_iso("2026-12-06T21:40:05.3921685Z"), Some(1_796_593_205));
        assert_eq!(parse_iso("2026-12-06 21:40:05"), Some(1_796_593_205));
        assert_eq!(to_second("2026-12-06T21:40:05.39Z").as_deref(), Some("2026-12-06T21:40:05Z"));
        for bad in ["", "-", "2026-12-06", "20261206T214005Z", "2026-13-06T21:40:05Z", "yesterday at noon, more or less"] {
            assert_eq!(parse_iso(bad), None, "{bad}");
        }
    }

    #[test]
    fn budget() {
        assert!(Budget::new(0).expired());
        assert!(!Budget::new(60).expired());
    }
}
