//! Turning the one timestamp the gateway stores into the one HTTP wants.
//!
//! The object index keeps ISO-8601 (`2026-09-12T07:56:01.266Z`), which is what S3's XML
//! renders in `<LastModified>` and what `ListBuckets` already used. The `Last-Modified`
//! *header* is a different format entirely — RFC 7231's `Wed, 12 Sep 2026 07:56:01 GMT` —
//! and an AWS SDK given an ISO-8601 value there does not ignore it: it fails to
//! deserialize the whole response, so a perfectly good `GetObject` surfaces to the caller
//! as a parse error.
//!
//! Converted here rather than stored twice, and without a date library: the input is a
//! fixed-width string this deployment produced, and the arithmetic is a dozen lines.

/// `2026-09-12T07:56:01.266Z` → `Sat, 12 Sep 2026 07:56:01 GMT`.
///
/// Returns `None` for anything that is not the form the index writes, so a caller can
/// omit the header rather than send one an SDK will choke on.
pub fn http_date_from_iso8601(iso: &str) -> Option<String> {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];

    let bytes = iso.as_bytes();
    if bytes.len() < 19 || bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' {
        return None;
    }

    let number = |from: usize, to: usize| iso.get(from..to)?.parse::<i64>().ok();
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let weekday = DAYS[((days_from_civil(year, month, day) + 4).rem_euclid(7)) as usize];
    Some(format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        weekday,
        day,
        MONTHS[month as usize - 1],
        year,
        hour,
        minute,
        second
    ))
}

/// Days since 1970-01-01, by Howard Hinnant's `days_from_civil`. Exact for every date in
/// the proleptic Gregorian calendar, with no table and no leap-year special cases.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    // March-based years, so a leap day is the last day of the year rather than the middle.
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_form_the_index_writes_becomes_the_form_http_wants() {
        assert_eq!(
            http_date_from_iso8601("2026-09-12T07:56:01.266Z").as_deref(),
            Some("Sat, 12 Sep 2026 07:56:01 GMT")
        );
        // Sub-second precision has no place in an HTTP date and is dropped, not rounded.
        assert_eq!(
            http_date_from_iso8601("2026-09-12T07:56:01.999Z").as_deref(),
            Some("Sat, 12 Sep 2026 07:56:01 GMT")
        );
    }

    #[test]
    fn the_weekday_is_right_at_the_places_calendar_arithmetic_usually_goes_wrong() {
        for (iso, expected) in [
            ("1970-01-01T00:00:00.000Z", "Thu, 01 Jan 1970 00:00:00 GMT"),
            // A leap day, in a century year that *is* a leap year.
            ("2000-02-29T12:00:00.000Z", "Tue, 29 Feb 2000 12:00:00 GMT"),
            // The day after a century year that is not.
            ("1900-03-01T00:00:00.000Z", "Thu, 01 Mar 1900 00:00:00 GMT"),
            ("2024-02-29T23:59:59.000Z", "Thu, 29 Feb 2024 23:59:59 GMT"),
            ("2025-12-31T23:59:59.000Z", "Wed, 31 Dec 2025 23:59:59 GMT"),
            ("2026-01-01T00:00:00.000Z", "Thu, 01 Jan 2026 00:00:00 GMT"),
        ] {
            assert_eq!(
                http_date_from_iso8601(iso).as_deref(),
                Some(expected),
                "{iso}"
            );
        }
    }

    #[test]
    fn anything_that_is_not_that_form_yields_no_header_rather_than_a_wrong_one() {
        // An SDK given a malformed Last-Modified fails the whole response, so omitting
        // the header is strictly better than guessing at one.
        for junk in [
            "",
            "yesterday",
            "2026-09-12",
            "2026/09/12T07:56:01Z",
            "2026-13-12T07:56:01Z",
        ] {
            assert_eq!(http_date_from_iso8601(junk), None, "{junk}");
        }
    }
}
