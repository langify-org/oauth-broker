//! Zero-dependency UTC RFC 3339 timestamp formatting using Howard Hinnant's
//! `civil_from_days` algorithm.

use std::time::{SystemTime, UNIX_EPOCH};

/// Returns the current Unix timestamp in whole seconds.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Formats a Unix timestamp (seconds since `1970-01-01T00:00:00Z`) as an
/// RFC 3339 UTC string (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_unix_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_epochs_and_leap_years() {
        assert_eq!(format_unix_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_rfc3339(86_399), "1970-01-01T23:59:59Z");
        // 2000 is a leap year (divisible by 400).
        assert_eq!(format_unix_rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(format_unix_rfc3339(951_868_800), "2000-03-01T00:00:00Z");
        // 2024 is a leap year (divisible by 4).
        assert_eq!(format_unix_rfc3339(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(format_unix_rfc3339(1_709_251_199), "2024-02-29T23:59:59Z");
        // 2026-12-04T09:17:58Z.
        assert_eq!(format_unix_rfc3339(1_796_375_878), "2026-12-04T09:17:58Z");
        // 2100 is NOT a leap year (divisible by 100, not 400): 2100-02-28 -> 2100-03-01.
        assert_eq!(format_unix_rfc3339(4_107_456_000), "2100-02-28T00:00:00Z");
        assert_eq!(format_unix_rfc3339(4_107_542_400), "2100-03-01T00:00:00Z");
    }

    #[test]
    fn now_unix_secs_is_after_2020() {
        assert!(now_unix_secs() > 1_577_836_800);
    }
}
