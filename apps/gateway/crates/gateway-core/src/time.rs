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
//!
//! ADR-002 added the other direction. A retain-until date arrives from a *client* — in a
//! header or in XML — so it has to be parsed rather than trusted, compared against now,
//! and rendered back in the one form §3 fixes (ISO 8601 UTC with milliseconds). That is
//! still arithmetic rather than a calendar library, because the comparison is on an
//! instant and the only calendar question is which day a second belongs to.
//!
//! SUP-1001 added the third: `If-Modified-Since` and `If-Unmodified-Since` arrive in the
//! *header* format, which has to be read back to an instant to be compared against an
//! object's last-modified. The same arithmetic, one more spelling of a date.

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

/// Seconds since the Unix epoch for an ISO 8601 instant, or `None` if it is not one.
///
/// Accepts what a client actually sends: `2027-01-01T00:00:00Z`, the same with a
/// fractional second of any length, a `+HH:MM` / `-HH:MM` offset, and a bare instant with
/// no zone (read as UTC, which is the only zone this deployment stores). The fractional
/// part is *truncated* rather than rounded — a retention is a second-resolution deadline,
/// and rounding up would extend a lock the caller did not ask to extend.
///
/// Deliberately strict about shape: a value this returns `None` for is reported to the
/// caller as `InvalidArgument` naming the field, never silently taken as "now".
pub fn epoch_seconds_from_iso8601(value: &str) -> Option<i64> {
    let value = value.trim();
    let bytes = value.as_bytes();
    if bytes.len() < 19 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    // Both separators RFC 3339 allows; S3's own documents use `T`.
    if bytes[10] != b'T' && bytes[10] != b't' && bytes[10] != b' ' {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }

    let number = |from: usize, to: usize| -> Option<i64> {
        let part = value.get(from..to)?;
        part.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| part.parse().ok())
            .flatten()
    };
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // A leap second is reported as :60 by some clients; everything above is not a time.
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // 31 April is not a date, and accepting it would silently move a retention a day.
    if day > days_in_month(year, month) {
        return None;
    }

    let offset = zone_offset_seconds(&value[19..])?;
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second - offset)
}

/// The seconds a trailing zone designator adds to the civil time, for the tail of a
/// timestamp after its seconds field — a fractional part, then `Z`, an offset, or nothing.
fn zone_offset_seconds(tail: &str) -> Option<i64> {
    let tail = match tail.split_once('.') {
        Some((before, after)) => {
            if !before.is_empty() {
                return None;
            }
            // Truncate the fraction: at least one digit, then the zone.
            let digits = after.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                return None;
            }
            &after[digits..]
        }
        None => tail,
    };

    // Nothing here is a zone designator unless it is ASCII, and slicing a multi-byte
    // character by byte offset panics rather than failing to parse. On this path that
    // meant a `<RetainUntilDate>` whose zone held one took down the connection task
    // instead of answering `400 InvalidArgument`.
    if !tail.is_ascii() {
        return None;
    }

    match tail.as_bytes() {
        [] | [b'Z'] | [b'z'] => Some(0),
        // `+HH:MM` and `+HHMM`, both of which RFC 3339 and the SDKs produce. Matched as
        // bytes, so there is no slicing left to get wrong.
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] | [sign @ (b'+' | b'-'), h1, h2, m1, m2] => {
            let digit = |byte: &u8| byte.is_ascii_digit().then(|| i64::from(byte - b'0'));
            let hours = digit(h1)? * 10 + digit(h2)?;
            let minutes = digit(m1)? * 10 + digit(m2)?;
            if hours > 23 || minutes > 59 {
                return None;
            }
            let magnitude = hours * 3_600 + minutes * 60;
            Some(if *sign == b'-' { -magnitude } else { magnitude })
        }
        _ => None,
    }
}

/// Seconds since the Unix epoch for an HTTP-date, or `None` if the value is not one.
///
/// What `If-Modified-Since` and `If-Unmodified-Since` carry. RFC 9110 §13.1 is explicit
/// that a recipient *ignores* a conditional date it cannot parse rather than refusing the
/// request, so `None` here means "this header states no condition" and never `400` — the
/// opposite of [`epoch_seconds_from_iso8601`], whose input is a retention a client is
/// asking to set.
///
/// All three forms §5.6.7 obliges a recipient to accept: the preferred IMF-fixdate every
/// AWS SDK sends, the obsolete RFC 850 form with its two-digit year, and C's `asctime`.
/// The day-of-week is not checked against the date — it is redundant with it, and a client
/// that computed it wrong still named an instant.
pub fn epoch_seconds_from_http_date(value: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];

    // `Sun, 06 Nov 1994 08:49:37 GMT` and `Sunday, 06-Nov-94 08:49:37 GMT` both put the
    // day-of-week before a comma; `Sun Nov  6 08:49:37 1994` has none. The RFC 850 form's
    // hyphens are separators like the spaces around them, so flattening them leaves one
    // shape to match.
    let value = value.trim();
    let (fields, asctime) = match value.split_once(',') {
        Some((_weekday, rest)) => (rest.replace('-', " "), false),
        None => (value.to_string(), true),
    };
    let fields: Vec<&str> = fields.split_whitespace().collect();

    let (day, month, year, clock) = match (asctime, fields.as_slice()) {
        // IMF-fixdate, and the RFC 850 form once its hyphens are spaces. Both name a zone,
        // and `GMT` is the only one HTTP allows: anything else is a value to ignore.
        (false, [day, month, year, clock, zone]) if zone.eq_ignore_ascii_case("GMT") => {
            (*day, *month, *year, *clock)
        }
        // `asctime` carries no zone at all and is UTC by definition.
        (true, [_weekday, month, day, clock, year]) => (*day, *month, *year, *clock),
        _ => return None,
    };

    let number = |text: &str| -> Option<i64> {
        (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
            .then(|| text.parse().ok())
            .flatten()
    };

    let month = MONTHS.iter().position(|name| *name == month)? as i64 + 1;
    let day = number(day)?;
    // §5.6.7 reads a two-digit year as the most recent year in the past with those
    // digits, which for every date HTTP actually carries is this century until 2070.
    let year = match (year.len(), number(year)?) {
        (4, year) => year,
        (2, year) if year < 70 => 2_000 + year,
        (2, year) => 1_900 + year,
        _ => return None,
    };

    let mut parts = clock.split(':');
    let (hour, minute, second) = (
        number(parts.next()?)?,
        number(parts.next()?)?,
        number(parts.next()?)?,
    );
    if parts.next().is_some() {
        return None;
    }

    if day < 1 || day > days_in_month(year, month) {
        return None;
    }
    // A leap second is reported as :60 by some clients; everything above is not a time.
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    Some(days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// The one form ADR-002 §3 renders a date in: ISO 8601 UTC with milliseconds.
///
/// The milliseconds are always `.000` — a retention is stored at second resolution, and
/// inventing precision the store does not have would make two equal dates compare unequal
/// as strings.
pub fn iso8601_from_epoch_seconds(epoch: i64) -> String {
    let days = epoch.div_euclid(86_400);
    let rest = epoch.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z",
        year,
        month,
        day,
        rest / 3_600,
        (rest % 3_600) / 60,
        rest % 60
    )
}

/// How many days a month has, leap years included.
fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 0,
    }
}

/// The inverse of [`days_from_civil`], by the same Howard Hinnant derivation.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    (year + i64::from(month <= 2), month, day)
}

#[cfg(test)]
mod object_lock_tests {
    use super::*;

    #[test]
    fn a_retain_until_date_parses_in_every_form_a_client_sends_it() {
        // `aws s3api` passes the user's string through, so all of these arrive in practice.
        for (value, expected) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2027-01-01T00:00:00Z", 1_798_761_600),
            ("2027-01-01T00:00:00.000Z", 1_798_761_600),
            // A fraction is truncated, never rounded up: a retention is a deadline.
            ("2027-01-01T00:00:00.999Z", 1_798_761_600),
            ("2027-01-01T00:00:00.123456789Z", 1_798_761_600),
            // No zone is UTC, which is the only zone anything here stores.
            ("2027-01-01T00:00:00", 1_798_761_600),
            ("2027-01-01t00:00:00Z", 1_798_761_600),
            // An offset moves the instant, in both directions and both spellings.
            ("2027-01-01T03:00:00+03:00", 1_798_761_600),
            ("2027-01-01T03:00:00+0300", 1_798_761_600),
            ("2026-12-31T21:00:00-03:00", 1_798_761_600),
        ] {
            assert_eq!(epoch_seconds_from_iso8601(value), Some(expected), "{value}");
        }
    }

    #[test]
    fn anything_that_is_not_a_date_is_refused_rather_than_read_as_now() {
        // Every one of these would otherwise become a retention the caller did not set —
        // in a product where a COMPLIANCE retention cannot be undone.
        for junk in [
            "",
            "tomorrow",
            "2027-01-01",
            "2027-01-01T00:00",
            "2027/01/01T00:00:00Z",
            "2027-13-01T00:00:00Z",
            "2027-01-32T00:00:00Z",
            // 2027 is not a leap year, and 31 April never is a date.
            "2027-02-29T00:00:00Z",
            "2027-04-31T00:00:00Z",
            "2027-01-01T24:00:00Z",
            "2027-01-01T00:60:00Z",
            "2027-01-01T00:00:00+99:00",
            "2027-01-01T00:00:00+3:00",
            "2027-01-01T00:00:00.Z",
            "2027-01-01T00:00:00 UTC",
            "2027-01-01T00:00:00PST",
            "20x7-01-01T00:00:00Z",
        ] {
            assert_eq!(epoch_seconds_from_iso8601(junk), None, "{junk}");
        }
    }

    #[test]
    fn a_multibyte_character_in_the_zone_is_refused_rather_than_a_panic() {
        // The value arrives from a client, in a header or in XML. Slicing the zone
        // designator by byte offset panicked on anything multi-byte, which took down the
        // connection task instead of answering `400 InvalidArgument`.
        for junk in [
            "2027-01-01T00:00:00+1\u{e9}1",
            "2027-01-01T00:00:00+1\u{e9}1\u{e9}",
            "2027-01-01T00:00:00\u{e9}",
            "2027-01-01T00:00:00.000+\u{4e2d}\u{6587}",
            "2027-01-01T00:00:00+\u{1f600}",
        ] {
            assert_eq!(epoch_seconds_from_iso8601(junk), None, "{junk}");
        }
    }

    #[test]
    fn rendering_and_parsing_are_inverses_at_the_awkward_dates() {
        for iso in [
            "1970-01-01T00:00:00.000Z",
            "2000-02-29T12:00:00.000Z",
            "2024-02-29T23:59:59.000Z",
            "2026-12-31T23:59:59.000Z",
            "2027-01-01T00:00:00.000Z",
            "2126-07-04T08:09:10.000Z",
        ] {
            let epoch = epoch_seconds_from_iso8601(iso).expect(iso);
            assert_eq!(iso8601_from_epoch_seconds(epoch), iso);
        }
    }

    #[test]
    fn an_http_date_parses_in_all_three_forms_rfc_9110_obliges_a_recipient_to_accept() {
        // `Fri, 01 Jan 2027 00:00:00 GMT`. The IMF-fixdate is what every AWS SDK sends;
        // the other two arrive from older tooling and a recipient MUST still read them.
        for value in [
            "Fri, 01 Jan 2027 00:00:00 GMT",
            "Friday, 01-Jan-27 00:00:00 GMT",
            "Fri Jan  1 00:00:00 2027",
            // The day-of-week is redundant with the date and is not checked against it: a
            // client that computed it wrong still named an instant.
            "Mon, 01 Jan 2027 00:00:00 GMT",
            "  Fri, 01 Jan 2027 00:00:00 gmt  ",
        ] {
            assert_eq!(
                epoch_seconds_from_http_date(value),
                Some(1_798_761_600),
                "{value}"
            );
        }
        // A two-digit year is the most recent one in the past with those digits, so the
        // RFC 850 form does not silently move a condition a century.
        assert_eq!(
            epoch_seconds_from_http_date("Thu, 01-Jan-70 00:00:00 GMT"),
            Some(0)
        );
        assert_eq!(
            epoch_seconds_from_http_date("Wed, 01-Jan-69 00:00:00 GMT"),
            epoch_seconds_from_http_date("Wed, 01 Jan 2069 00:00:00 GMT")
        );
    }

    #[test]
    fn an_http_date_that_is_not_one_states_no_condition_rather_than_an_error() {
        // RFC 9110 §13.1: a conditional date a recipient cannot parse is *ignored*. Every
        // one of these therefore has to come back `None` and never a wrong instant — a
        // date read wrong would serve a `304` for bytes that did change.
        for junk in [
            "",
            "tomorrow",
            // ISO 8601, which is the index's format and not the header's.
            "2027-01-01T00:00:00Z",
            "Fri, 01 Jan 2027",
            "Fri, 01 Jan 2027 00:00:00",
            // Only GMT is a zone HTTP allows here; anything else is a value to ignore
            // rather than an offset to guess at.
            "Fri, 01 Jan 2027 00:00:00 PST",
            "Fri, 01 Jan 2027 00:00:00 +0300",
            "Fri, 01 Jan 2027 00:00:00 GMT extra",
            "Fri, 01 Smarch 2027 00:00:00 GMT",
            "Fri, 01 jan 2027 00:00:00 GMT",
            "Fri, 32 Jan 2027 00:00:00 GMT",
            // 2027 is not a leap year.
            "Mon, 29 Feb 2027 00:00:00 GMT",
            "Fri, 01 Jan 2027 24:00:00 GMT",
            "Fri, 01 Jan 2027 00:60:00 GMT",
            "Fri, 01 Jan 2027 00:00:00:00 GMT",
            "Fri, 01 Jan 2027 0x:00:00 GMT",
            "Fri, 01 Jan 027 00:00:00 GMT",
        ] {
            assert_eq!(epoch_seconds_from_http_date(junk), None, "{junk}");
        }
    }

    #[test]
    fn a_last_modified_header_parses_back_to_the_instant_it_was_rendered_from() {
        // The two sides of one conditional read: the gateway renders `Last-Modified` from
        // the index, the client sends it back as `If-Modified-Since`, and the comparison
        // is only right if the round trip is exact to the second.
        for iso in [
            "1970-01-01T00:00:00.000Z",
            "2000-02-29T12:00:00.000Z",
            "2026-09-12T07:56:01.266Z",
            "2026-12-31T23:59:59.000Z",
            "2126-07-04T08:09:10.000Z",
        ] {
            let header = http_date_from_iso8601(iso).expect(iso);
            assert_eq!(
                epoch_seconds_from_http_date(&header),
                epoch_seconds_from_iso8601(iso),
                "{iso}"
            );
        }
    }

    #[test]
    fn a_rendered_date_is_the_form_the_rest_of_the_gateway_already_speaks() {
        // The retention documents and `Last-Modified` have to agree about what a date
        // looks like, or one of the two stops being parseable by an SDK.
        let iso = iso8601_from_epoch_seconds(1_798_761_600);
        assert_eq!(iso, "2027-01-01T00:00:00.000Z");
        assert_eq!(
            http_date_from_iso8601(&iso).as_deref(),
            Some("Fri, 01 Jan 2027 00:00:00 GMT")
        );
    }
}
