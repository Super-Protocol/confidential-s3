//! Conditional reads on the one path that has to decide them itself (RFC 9110 §13.2.2).
//!
//! [`evaluate_read`] is the one evaluator for all three bucket modes; what differs is where
//! the validators it judges against come from.
//!
//! `internal` and `external` forward `If-Match`, `If-None-Match`, `If-Modified-Since` and
//! `If-Unmodified-Since` to the backend with the rest of the request (see
//! [`crate::s3_resign`]), and the gateway then checks the backend's answer against the
//! condition over the ETag and `Last-Modified` that answer carries — because forwarding a
//! header is not the same as honouring it: Garage implements only the two that answer
//! `304`, and somebody else's S3 behind an `external` bucket may implement any subset.
//! See `screen_conditional_read` in `crates/gateway/src/server.rs`.
//!
//! `external_encrypted` has no backend that could hold the first word: the names there are
//! opaque and the bytes are ciphertext, so the object index is the only thing that knows
//! the representation's ETag and last-modified, and the gateway reading it answers the
//! precondition outright.
//!
//! All of it was a gap until SUP-1001 — total on the encrypted path, which served every
//! read `200`, and half-present on the plaintext ones. A conditional `GET` is not an exotic
//! request: it is what every cache, every `rsync`-shaped sync tool and every SDK's
//! if-changed-then-download does first.

use http::header::{IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_UNMODIFIED_SINCE};
use http::HeaderMap;

use gateway_core::epoch_seconds_from_http_date;

/// What a read's conditional headers decide about the representation it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precondition {
    /// No condition was stated, or every stated one holds.
    Serve,
    /// `304 Not Modified`: the validators, and no body.
    NotModified,
    /// `412 PreconditionFailed`.
    Failed,
}

/// Evaluate a `GetObject` or `HeadObject`'s conditional headers against the object it
/// would serve.
///
/// The precedence is §13.2.2's, which is the one S3 implements: `If-Match` is evaluated
/// first and `If-Unmodified-Since` only in its absence, then `If-None-Match` and
/// `If-Modified-Since` only in *its* absence. So a client that sends a contradictory pair
/// gets the ETag header's answer rather than the stricter of the two — a validator is an
/// exact statement about a representation and a date is a guess at one, which is also why
/// AWS documents the same order.
///
/// `last_modified` is epoch seconds, or `None` when the stored timestamp is not one this
/// gateway can read. The date conditions are then ignored, which is what §13.1 asks for
/// and is already what the `Last-Modified` header itself does on such a row: a read with
/// no validator to compare is not a read that fails.
pub fn evaluate_read(headers: &HeaderMap, etag: &str, last_modified: Option<i64>) -> Precondition {
    let date = |name: http::HeaderName| -> Option<i64> {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .and_then(epoch_seconds_from_http_date)
    };

    match headers.get(IF_MATCH).and_then(|value| value.to_str().ok()) {
        Some(list) if !etag_list_contains(list, etag) => return Precondition::Failed,
        Some(_) => {}
        // Only now, because `If-Match` outranks it: a client that sent both has already
        // told us exactly which bytes it means.
        None => {
            if let (Some(since), Some(modified)) = (date(IF_UNMODIFIED_SINCE), last_modified) {
                if modified > since {
                    return Precondition::Failed;
                }
            }
        }
    }

    match headers
        .get(IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
    {
        Some(list) if etag_list_contains(list, etag) => Precondition::NotModified,
        Some(_) => Precondition::Serve,
        None => match (date(IF_MODIFIED_SINCE), last_modified) {
            // "Earlier than or equal to" is not modified. Both sides are second
            // resolution — the header has no finer one, and the index's milliseconds are
            // truncated — so this agrees with the `Last-Modified` the client was given.
            (Some(since), Some(modified)) if modified <= since => Precondition::NotModified,
            _ => Precondition::Serve,
        },
    }
}

/// Whether an ETag list — `*`, or a comma-separated list of entity-tags — contains `etag`.
///
/// Comparison strips a weak prefix from both sides: a backend answering `W/"x"` and a
/// client asking for `"x"` mean the same object. RFC 9110 reserves strong comparison for
/// `If-Match`, which separates the two only for a resource that changes without its ETag
/// changing; nothing in this gateway emits a weak ETag, so the distinction has no instance
/// to separate here and one comparison is better than two no test can tell apart.
pub fn etag_list_contains(list: &str, etag: &str) -> bool {
    let list = list.trim();
    if list == "*" {
        return true;
    }
    list.split(',')
        .any(|candidate| etags_agree(candidate, etag))
}

/// Whether two entity-tags name the same representation — the comparison
/// [`etag_list_contains`] makes, over one tag rather than a list.
///
/// For the one condition the gateway states *itself* and must therefore judge itself: a
/// version-qualified read's `If-Match`, which a backend is free to ignore. See
/// `screen_version_guard` in `crates/gateway/src/server.rs`.
pub fn etags_agree(one: &str, other: &str) -> bool {
    strip_weak(one.trim()) == strip_weak(other.trim())
}

fn strip_weak(etag: &str) -> &str {
    etag.strip_prefix("W/").unwrap_or(etag)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ETAG: &str = "\"d41d8cd98f00b204e9800998ecf8427e\"";
    /// `Fri, 01 Jan 2027 00:00:00 GMT`.
    const MODIFIED: i64 = 1_798_761_600;

    fn headers(pairs: &[(http::HeaderName, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(name.clone(), http::HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    fn evaluate(pairs: &[(http::HeaderName, &str)]) -> Precondition {
        evaluate_read(&headers(pairs), ETAG, Some(MODIFIED))
    }

    #[test]
    fn a_read_with_no_conditions_is_served() {
        assert_eq!(evaluate(&[]), Precondition::Serve);
    }

    #[test]
    fn if_match_fails_the_request_it_cannot_describe() {
        assert_eq!(evaluate(&[(IF_MATCH, ETAG)]), Precondition::Serve);
        assert_eq!(evaluate(&[(IF_MATCH, "*")]), Precondition::Serve);
        assert_eq!(
            evaluate(&[(IF_MATCH, &format!("\"other\", {ETAG}"))]),
            Precondition::Serve
        );
        assert_eq!(
            evaluate(&[(IF_MATCH, "\"not-this-object\"")]),
            Precondition::Failed
        );
    }

    #[test]
    fn if_none_match_that_matches_is_not_modified_rather_than_failed() {
        // The one place a read and a write disagree: on a `GET` or a `HEAD` the client
        // already holds these bytes, so the answer is `304`, not `412`.
        assert_eq!(
            evaluate(&[(IF_NONE_MATCH, ETAG)]),
            Precondition::NotModified
        );
        assert_eq!(evaluate(&[(IF_NONE_MATCH, "*")]), Precondition::NotModified);
        assert_eq!(
            evaluate(&[(IF_NONE_MATCH, "\"something-else\"")]),
            Precondition::Serve
        );
    }

    #[test]
    fn the_date_conditions_compare_at_the_second_the_last_modified_header_states() {
        let same = "Fri, 01 Jan 2027 00:00:00 GMT";
        let later = "Sat, 02 Jan 2027 00:00:00 GMT";
        let earlier = "Thu, 31 Dec 2026 00:00:00 GMT";

        // Equal is "not modified", which is what makes a client's own `Last-Modified`
        // round trip into a `304` rather than a second download of the same bytes.
        assert_eq!(
            evaluate(&[(IF_MODIFIED_SINCE, same)]),
            Precondition::NotModified
        );
        assert_eq!(
            evaluate(&[(IF_MODIFIED_SINCE, later)]),
            Precondition::NotModified
        );
        assert_eq!(
            evaluate(&[(IF_MODIFIED_SINCE, earlier)]),
            Precondition::Serve
        );

        assert_eq!(
            evaluate(&[(IF_UNMODIFIED_SINCE, same)]),
            Precondition::Serve
        );
        assert_eq!(
            evaluate(&[(IF_UNMODIFIED_SINCE, later)]),
            Precondition::Serve
        );
        assert_eq!(
            evaluate(&[(IF_UNMODIFIED_SINCE, earlier)]),
            Precondition::Failed
        );
    }

    #[test]
    fn an_etag_condition_outranks_the_date_condition_beside_it() {
        // §13.2.2's precedence, and the reason it is not "whichever is stricter": a
        // validator states the representation exactly and a date approximates it.
        let earlier = "Thu, 31 Dec 2026 00:00:00 GMT";
        let later = "Sat, 02 Jan 2027 00:00:00 GMT";

        // `If-Unmodified-Since` alone would fail this; `If-Match` holds, so it is served.
        assert_eq!(
            evaluate(&[(IF_MATCH, ETAG), (IF_UNMODIFIED_SINCE, earlier)]),
            Precondition::Serve
        );
        // And the other way: `If-Match` fails, so the date is never consulted.
        assert_eq!(
            evaluate(&[(IF_MATCH, "\"other\""), (IF_UNMODIFIED_SINCE, later)]),
            Precondition::Failed
        );
        // `If-None-Match` matching is `304` even though the object changed after the date.
        assert_eq!(
            evaluate(&[(IF_NONE_MATCH, ETAG), (IF_MODIFIED_SINCE, earlier)]),
            Precondition::NotModified
        );
        // And `If-None-Match` not matching is a download even though the date says no.
        assert_eq!(
            evaluate(&[(IF_NONE_MATCH, "\"other\""), (IF_MODIFIED_SINCE, later)]),
            Precondition::Serve
        );
    }

    #[test]
    fn a_date_that_is_not_a_date_states_no_condition() {
        // §13.1: an unparseable conditional date is ignored, not refused. Refusing one
        // would turn a client's clock skew or a hand-written `curl` header into a `400`
        // on a read that is perfectly well formed.
        for junk in ["", "tomorrow", "2027-01-01T00:00:00Z", "Fri, 01 Jan 2027"] {
            assert_eq!(
                evaluate(&[(IF_MODIFIED_SINCE, junk)]),
                Precondition::Serve,
                "{junk}"
            );
            assert_eq!(
                evaluate(&[(IF_UNMODIFIED_SINCE, junk)]),
                Precondition::Serve,
                "{junk}"
            );
        }
    }

    #[test]
    fn an_object_whose_stored_timestamp_is_unreadable_ignores_the_date_conditions() {
        // The same row the `Last-Modified` header is omitted for. There is nothing to
        // compare, and inventing an answer would either fail a read that should succeed
        // or serve one a cache was told it could skip.
        let pairs = &[(IF_UNMODIFIED_SINCE, "Thu, 31 Dec 2026 00:00:00 GMT")];
        assert_eq!(
            evaluate_read(&headers(pairs), ETAG, None),
            Precondition::Serve
        );
        let pairs = &[(IF_MODIFIED_SINCE, "Sat, 02 Jan 2027 00:00:00 GMT")];
        assert_eq!(
            evaluate_read(&headers(pairs), ETAG, None),
            Precondition::Serve
        );
    }

    #[test]
    fn a_weak_prefix_on_either_side_names_the_same_object() {
        assert!(etag_list_contains("W/\"abc\"", "\"abc\""));
        assert!(etag_list_contains("\"abc\"", "W/\"abc\""));
        assert!(etag_list_contains("\"x\", \"abc\" , \"y\"", "\"abc\""));
        assert!(!etag_list_contains("", "\"abc\""));
        assert!(!etag_list_contains("\"x\", \"y\"", "\"abc\""));

        // And the single-tag form, which a version guard compares with: the same rule, so
        // a backend that reports `W/"abc"` to the read and `"abc"` to the check it was
        // verified against has not changed the object underneath it.
        assert!(etags_agree("\"abc\"", "\"abc\""));
        assert!(etags_agree("W/\"abc\"", "\"abc\""));
        assert!(etags_agree(" \"abc\" ", "W/\"abc\""));
        assert!(!etags_agree("\"abc\"", "\"other\""));
        // `*` is a list wildcard, not an entity-tag, and names nothing on its own.
        assert!(!etags_agree("*", "\"abc\""));
    }
}
