//! The Object Lock vocabulary of ADR-002: what a lock is, how a request states one, and
//! the five XML documents §3 fixes.
//!
//! Everything here is pure. The store it is read from and written to lives in
//! `gateway-store`, the verbs are served in `gateway-proxy::object_lock`, and the reason
//! the vocabulary sits apart from both is that *three* places have to agree about it: the
//! six lock verbs, the upload-time headers on `PutObject` and `CreateMultipartUpload`, and
//! the retention check that refuses a write. A second spelling of "is this protected"
//! anywhere is a lock that holds on one path and not another.
//!
//! Two shapes of wrongness, kept apart because ADR-002 §7 makes the split a contract:
//! `InvalidRequest` is *this request cannot be made against this resource at all*, and
//! `InvalidArgument` is *the request is the right shape and one value in it is wrong*.
//! Only the second names the field, because only the second is something a client can fix.

use http::HeaderMap;
use quick_xml::events::Event;
use quick_xml::Reader;

use crate::error::GatewayError;
use crate::time::{epoch_seconds_from_iso8601, iso8601_from_epoch_seconds};
use crate::types::{
    BucketLock, DefaultRetention, RetentionMode, MAX_DEFAULT_RETENTION_DAYS,
    MAX_DEFAULT_RETENTION_YEARS,
};
use crate::xml::escape;

const XML_DECL: &str = r#"<?xml version="1.0" encoding="UTF-8"?>"#;
const S3_NS: &str = r#" xmlns="http://s3.amazonaws.com/doc/2006-03-01/""#;

pub const HEADER_MODE: &str = "x-amz-object-lock-mode";
pub const HEADER_RETAIN_UNTIL: &str = "x-amz-object-lock-retain-until-date";
pub const HEADER_LEGAL_HOLD: &str = "x-amz-object-lock-legal-hold";
pub const HEADER_BYPASS: &str = "x-amz-bypass-governance-retention";

/// Every header this feature reads off a request, as the allow-list test in
/// `gateway-proxy::s3_resign` names them.
///
/// ADR-002 D3: these are consumed by the gateway and never forwarded. The gateway is the
/// only thing that enforces a lock here, so it has to be the only thing that creates one —
/// forwarding them to a real AWS backend in `external` mode would put a lock in that
/// backend's ledger which this deployment never recorded, cannot report through
/// `GET ?retention` and cannot lift through `PUT ?retention`.
pub const LOCK_REQUEST_HEADERS: &[&str] = &[
    HEADER_MODE,
    HEADER_RETAIN_UNTIL,
    HEADER_LEGAL_HOLD,
    HEADER_BYPASS,
];

/// The error `InvalidRequest` carries for a lock request against a bucket that has none.
/// AWS's own wording, so a client matching on the message still matches.
pub const NO_BUCKET_CONFIGURATION: &str = "Bucket is missing Object Lock Configuration";

/// An object's lock, as the retention store records it.
///
/// A row exists **only while the object is locked** — which is what keeps `internal` and
/// `external` buckets out of needing the full per-object index that only
/// `external_encrypted` has. [`ObjectLock::is_empty`] is therefore the signal to delete
/// the row rather than store a record saying "nothing".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ObjectLock {
    /// Set together with `retain_until`, or neither.
    pub mode: Option<RetentionMode>,
    /// Seconds since the epoch.
    pub retain_until: Option<i64>,
    pub legal_hold: bool,
}

impl ObjectLock {
    /// Whether a write or delete of this object must be refused at `now`, for a caller
    /// that may bypass nothing.
    ///
    /// A legal hold is independent of the retention and survives its expiry: an object
    /// whose retention lapsed yesterday and whose hold is `ON` is still protected, and
    /// there is no date at which a hold expires by itself (ADR-002 §6).
    pub fn is_protected(&self, now: i64) -> bool {
        self.blocks(now, Bypass::default())
    }

    /// Whether a write or delete must be refused at `now`, given what this caller is
    /// allowed to bypass — **the one spelling of ADR-002 §6's refusal**.
    ///
    /// Every write path asks this question and no path may answer it its own way, which
    /// is why it lives on the record rather than beside each caller. What `bypass` can
    /// and cannot reach is the whole of the difference between the two retention modes
    /// and the whole of what makes a legal hold worth having:
    ///
    /// - a **legal hold** blocks whatever the caller holds. There is no grant, header or
    ///   admin route that lifts one over the API; it is cleared by `PUT ?legal-hold` with
    ///   `OFF` and `lock_write`, and nothing else.
    /// - a **`COMPLIANCE`** retention in force blocks the same way. That mode exists to
    ///   be undoable by nobody, workspace admin included.
    /// - a **`GOVERNANCE`** retention in force blocks unless the caller both sent
    ///   `x-amz-bypass-governance-retention: true` and holds `lock_bypass`.
    pub fn blocks(&self, now: i64, bypass: Bypass) -> bool {
        if self.legal_hold {
            return true;
        }
        match self.retention() {
            Some((RetentionMode::Governance, until)) => until > now && !bypass.allows(),
            Some((RetentionMode::Compliance, until)) => until > now,
            // A date with no mode is not a shape this store writes — the two are set
            // together — so it is a corrupt row rather than a relaxable retention, and it
            // blocks. Reporting such an object as writable would be the wrong failure.
            None => self.retain_until.is_some_and(|until| until > now),
        }
    }

    /// Whether the lock records nothing, and so should not exist as a row.
    pub fn is_empty(&self) -> bool {
        self.mode.is_none() && self.retain_until.is_none() && !self.legal_hold
    }

    /// The retention half, when it has one.
    pub fn retention(&self) -> Option<(RetentionMode, i64)> {
        match (self.mode, self.retain_until) {
            (Some(mode), Some(until)) => Some((mode, until)),
            _ => None,
        }
    }
}

/// A lock a request asked for, out of its `x-amz-object-lock-*` headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestedLock {
    pub retention: Option<(RetentionMode, i64)>,
    pub legal_hold: Option<bool>,
}

impl RequestedLock {
    /// The lock to store for a freshly written object.
    ///
    /// The bucket's default rule is deliberately *not* consulted here. ADR-002 §6 applies
    /// it only to a request carrying no `x-amz-object-lock-*` header of its own, so a
    /// request that set only a legal hold has opted out of the default retention as much
    /// as one that set a date — and that case is the whole reason this is a separate
    /// constructor from [`ObjectLock::from_bucket_default`].
    pub fn resolve(self) -> ObjectLock {
        let (mode, retain_until) = match self.retention {
            Some((mode, until)) => (Some(mode), Some(until)),
            None => (None, None),
        };
        ObjectLock {
            mode,
            retain_until,
            legal_hold: self.legal_hold.unwrap_or(false),
        }
    }
}

impl ObjectLock {
    /// The lock a write with no lock headers at all gets on a lock-enabled bucket: the
    /// bucket's default rule, or nothing.
    pub fn from_bucket_default(default: Option<DefaultRetention>, now: i64) -> Self {
        match default {
            Some(rule) => Self {
                mode: Some(rule.mode),
                retain_until: Some(now + i64::from(rule.retain_days()) * 86_400),
                legal_hold: false,
            },
            None => Self::default(),
        }
    }
}

/// Read the three upload-time headers of ADR-002 §4.
///
/// `Ok(None)` means the request carried none of them and so asks for no lock — the case
/// every request on every bucket took before this feature existed, and the one the
/// "byte-identical without the flag" promise rests on.
///
/// Mode and retain-until are set together: one without the other is `InvalidRequest`,
/// because a mode with no deadline is not a retention and a deadline with no mode does not
/// say who may lift it.
pub fn parse_lock_headers(
    headers: &HeaderMap,
    now: i64,
) -> Result<Option<RequestedLock>, GatewayError> {
    let text = |name: &str| -> Result<Option<&str>, GatewayError> {
        match headers.get(name) {
            None => Ok(None),
            Some(value) => value.to_str().map(|value| Some(value.trim())).map_err(|_| {
                GatewayError::InvalidArgument(format!("{} is not a valid header value", name))
            }),
        }
    };

    let mode = text(HEADER_MODE)?.filter(|value| !value.is_empty());
    let until = text(HEADER_RETAIN_UNTIL)?.filter(|value| !value.is_empty());
    let hold = text(HEADER_LEGAL_HOLD)?.filter(|value| !value.is_empty());

    if mode.is_none() && until.is_none() && hold.is_none() {
        return Ok(None);
    }

    let legal_hold = hold.map(parse_legal_hold_status).transpose()?;

    let retention = match (mode, until) {
        (None, None) => None,
        (Some(mode), Some(until)) => {
            let mode = RetentionMode::parse(mode).ok_or_else(|| invalid_mode(HEADER_MODE))?;
            Some((mode, parse_future_date(HEADER_RETAIN_UNTIL, until, now)?))
        }
        _ => {
            return Err(GatewayError::InvalidRequest(format!(
                "{} and {} must be set together",
                HEADER_MODE, HEADER_RETAIN_UNTIL
            )))
        }
    };

    Ok(Some(RequestedLock {
        retention,
        legal_hold,
    }))
}

/// Refuse any lock header the signature did not cover.
///
/// Every header in [`LOCK_REQUEST_HEADERS`] is one the *gateway acts on*, not one it
/// forwards, and each of them either creates a lock or relaxes one. A presigned URL is a
/// bearer token for a single operation, normally signed with `SignedHeaders=host` alone —
/// so without this, whoever holds a presigned `PutObject` URL could add
/// `x-amz-object-lock-mode: COMPLIANCE` with a date in 2126 and make the object, and the
/// storage it occupies, permanent. The signer authorised an upload, not that.
///
/// Requiring them signed is also what AWS does. The refusal is the same opaque
/// `403 AccessDenied` as every other lock refusal: a caller learns it was denied, never
/// which check denied it.
pub fn require_signed_lock_headers(
    headers: &HeaderMap,
    is_signed: impl Fn(&str) -> bool,
) -> Result<(), GatewayError> {
    for name in LOCK_REQUEST_HEADERS {
        if headers.contains_key(*name) && !is_signed(name) {
            return Err(GatewayError::Auth(format!(
                "{} was sent but is not covered by the request signature",
                name
            )));
        }
    }
    Ok(())
}

/// Whether a request asked to bypass a governance retention.
///
/// Must be exactly `true`, case-insensitively; any other value is treated as absent, as
/// AWS treats it. Honouring it needs the `lock_bypass` grant, and sending it without that
/// grant is the same opaque `403 AccessDenied` the operation gets without the header — so
/// the header is not an oracle for which grants a credential holds (ADR-002 §4).
pub fn bypass_requested(headers: &HeaderMap) -> bool {
    headers
        .get(HEADER_BYPASS)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("true"))
}

/// A date that must be in the future, named in the error when it is not.
fn parse_future_date(field: &str, value: &str, now: i64) -> Result<i64, GatewayError> {
    let epoch = epoch_seconds_from_iso8601(value).ok_or_else(|| {
        GatewayError::InvalidArgument(format!(
            "{} must be an ISO 8601 date, for example 2027-01-01T00:00:00Z",
            field
        ))
    })?;
    if epoch <= now {
        return Err(GatewayError::InvalidArgument(
            "The retain until date must be in the future".into(),
        ));
    }
    Ok(epoch)
}

fn parse_legal_hold_status(value: &str) -> Result<bool, GatewayError> {
    match value {
        "ON" => Ok(true),
        "OFF" => Ok(false),
        _ => Err(GatewayError::InvalidArgument(format!(
            "{} must be ON or OFF",
            HEADER_LEGAL_HOLD
        ))),
    }
}

fn invalid_mode(field: &str) -> GatewayError {
    GatewayError::InvalidArgument(format!("{} must be GOVERNANCE or COMPLIANCE", field))
}

/// ADR-002 §6.1: a retention may not run past the bucket's ceiling.
///
/// The one refusal in this contract that says *why*, because the caller can act on it and
/// the ceiling is a property of the bucket rather than of any object — and because the
/// thing being bounded is the only irreversible operation the product has.
pub fn check_retention_ceiling(
    retain_until: i64,
    now: i64,
    max_retention_days: Option<u32>,
) -> Result<(), GatewayError> {
    let Some(days) = max_retention_days else {
        return Ok(());
    };
    let ceiling = now + i64::from(days) * 86_400;
    if retain_until > ceiling {
        return Err(GatewayError::InvalidArgument(format!(
            "the retain until date must be within this bucket's maximum retention period \
             of {} days, which ends at {}",
            days,
            iso8601_from_epoch_seconds(ceiling)
        )));
    }
    Ok(())
}

/// A change to an object's own lock, as one of the two `PUT` verbs asks for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockChange {
    SetRetention {
        mode: RetentionMode,
        retain_until: i64,
    },
    /// An empty `<Retention/>` body.
    RemoveRetention,
    SetLegalHold(bool),
}

/// Whether the caller may bypass a governance retention: it asked to, and it is allowed to.
///
/// Both halves are needed and neither alone is (ADR-002 §4): the header without the grant
/// is the same opaque `403` the operation gets without the header, and the grant without
/// the header does not silently relax anything.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bypass {
    pub requested: bool,
    pub granted: bool,
}

impl Bypass {
    /// Whether a `GOVERNANCE` retention may be relaxed for this caller.
    pub fn allows(&self) -> bool {
        self.requested && self.granted
    }

    /// ADR-002 §4: the header without the grant is refused outright, on every operation
    /// that accepts it, whether or not the object it names is locked at all.
    ///
    /// Checked separately from [`Self::allows`] so that the refusal does not depend on
    /// what the object's lock happens to be: if sending the header only failed when it
    /// would have made a difference, the header would be an oracle for which objects are
    /// under a `GOVERNANCE` retention. The code and the body are the opaque
    /// `403 AccessDenied` every other lock refusal carries.
    pub fn authorized(&self) -> Result<(), GatewayError> {
        if self.requested && !self.granted {
            return Err(GatewayError::Forbidden(format!(
                "{} was sent by a caller that does not hold lock_bypass",
                HEADER_BYPASS
            )));
        }
        Ok(())
    }
}

/// Apply a change to an object's lock, or refuse it — ADR-002 §6's matrix.
///
/// The restrictions apply only while the current retention is **in force**. A retention
/// whose date has passed protects nothing, so replacing it is an ordinary `lock_write`;
/// treating an expired `COMPLIANCE` retention as permanent would make the object
/// unlockable-again forever, which is not what the mode means.
///
/// Every refusal is [`GatewayError::Forbidden`] — the opaque `403 AccessDenied` of §7,
/// carrying no hint of which rule refused it. The reason goes to the log and to the
/// console, which authenticates a human against the control plane.
pub fn apply_lock_change(
    current: ObjectLock,
    change: LockChange,
    bypass: Bypass,
    now: i64,
) -> Result<ObjectLock, GatewayError> {
    // In force, as opposed to merely recorded.
    let active = current.retention().filter(|(_, until)| *until > now);

    let refuse = |reason: &str| GatewayError::Forbidden(format!("object lock: {}", reason));

    match change {
        // A hold is cleared by this verb with `lock_write` and never by the bypass header,
        // and setting one is always permitted — it protects, it never relaxes.
        LockChange::SetLegalHold(on) => Ok(ObjectLock {
            legal_hold: on,
            ..current
        }),

        LockChange::SetRetention { mode, retain_until } => {
            if let Some((current_mode, current_until)) = active {
                let shortening = retain_until < current_until;
                match current_mode {
                    RetentionMode::Compliance => {
                        if mode == RetentionMode::Governance {
                            return Err(refuse(
                                "a COMPLIANCE retention cannot be downgraded to GOVERNANCE",
                            ));
                        }
                        if shortening {
                            return Err(refuse("a COMPLIANCE retention cannot be shortened"));
                        }
                    }
                    RetentionMode::Governance => {
                        // Extending, and switching up to COMPLIANCE, are plain lock_write.
                        if shortening && !bypass.allows() {
                            return Err(refuse(
                                "shortening a GOVERNANCE retention needs the bypass \
                                 header and the lock_bypass grant",
                            ));
                        }
                    }
                }
            }
            Ok(ObjectLock {
                mode: Some(mode),
                retain_until: Some(retain_until),
                legal_hold: current.legal_hold,
            })
        }

        LockChange::RemoveRetention => {
            match active {
                None => {}
                Some((RetentionMode::Compliance, _)) => {
                    return Err(refuse("a COMPLIANCE retention cannot be removed"))
                }
                Some((RetentionMode::Governance, _)) if !bypass.allows() => {
                    return Err(refuse(
                        "removing a GOVERNANCE retention needs the bypass header and the \
                         lock_bypass grant",
                    ))
                }
                Some(_) => {}
            }
            Ok(ObjectLock {
                mode: None,
                retain_until: None,
                legal_hold: current.legal_hold,
            })
        }
    }
}

// ------------------------------------------------------------------- documents

/// `GET` / `PUT /{bucket}?object-lock`. `<Rule>` is absent when the bucket has no default
/// retention, which is how AWS renders a lock-enabled bucket with no rule.
pub fn object_lock_configuration(lock: &BucketLock) -> String {
    let mut out = String::with_capacity(256);
    out.push_str(XML_DECL);
    out.push_str("<ObjectLockConfiguration");
    out.push_str(S3_NS);
    out.push('>');
    out.push_str("<ObjectLockEnabled>Enabled</ObjectLockEnabled>");
    if let Some(rule) = &lock.default_retention {
        out.push_str("<Rule><DefaultRetention><Mode>");
        out.push_str(rule.mode.as_str());
        out.push_str("</Mode>");
        if let Some(days) = rule.days {
            out.push_str(&format!("<Days>{}</Days>", days));
        } else if let Some(years) = rule.years {
            out.push_str(&format!("<Years>{}</Years>", years));
        }
        out.push_str("</DefaultRetention></Rule>");
    }
    out.push_str("</ObjectLockConfiguration>");
    out
}

/// `GET /{bucket}/{key}?retention`.
pub fn retention_document(mode: RetentionMode, retain_until: i64) -> String {
    format!(
        "{}<Retention{}><Mode>{}</Mode><RetainUntilDate>{}</RetainUntilDate></Retention>",
        XML_DECL,
        S3_NS,
        mode.as_str(),
        iso8601_from_epoch_seconds(retain_until)
    )
}

/// `GET /{bucket}/{key}?legal-hold`.
pub fn legal_hold_document(on: bool) -> String {
    format!(
        "{}<LegalHold{}><Status>{}</Status></LegalHold>",
        XML_DECL,
        S3_NS,
        if on { "ON" } else { "OFF" }
    )
}

/// One `<Error>` entry of a `POST /{bucket}?delete` response, as AWS shapes it.
///
/// A key refused by a lock does not fail the batch: the response is still `200` and this
/// entry reports the one key (ADR-002 §6).
pub fn delete_error_entry(key: &str, code: &str, message: &str) -> String {
    format!(
        "<Error><Key>{}</Key><Code>{}</Code><Message>{}</Message></Error>",
        escape(key),
        escape(code),
        escape(message)
    )
}

// --------------------------------------------------------------------- parsing

/// A `PUT /{bucket}?object-lock` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectLockConfigurationRequest {
    pub default_retention: Option<DefaultRetention>,
}

/// Parse a `PUT ?object-lock` body.
///
/// `<ObjectLockEnabled>` must be `Enabled` — the element has no other legal value, and a
/// body that says something else is a client asking for a state that does not exist rather
/// than one with a typo, so it is `MalformedXML` and not `InvalidArgument` (ADR-002 §3).
pub fn parse_object_lock_configuration(
    body: &[u8],
) -> Result<ObjectLockConfigurationRequest, GatewayError> {
    let fields = read_fields(body, "ObjectLockConfiguration")?;

    match fields.get("ObjectLockEnabled").map(String::as_str) {
        Some("Enabled") => {}
        Some(other) => {
            return Err(GatewayError::MalformedXml(format!(
                "ObjectLockEnabled must be Enabled, not '{}'",
                other
            )))
        }
        None => {
            return Err(GatewayError::MalformedXml(
                "an ObjectLockConfiguration must carry ObjectLockEnabled".into(),
            ))
        }
    }

    // No `<Rule>` is a bucket with no default retention, which is a legal configuration
    // and the one every lock-enabled bucket starts in.
    if !fields.contains_key("Mode") && !fields.contains_key("Days") && !fields.contains_key("Years")
    {
        return Ok(ObjectLockConfigurationRequest {
            default_retention: None,
        });
    }

    let mode = fields
        .get("Mode")
        .ok_or_else(|| GatewayError::MalformedXml("a DefaultRetention must carry a Mode".into()))
        .and_then(|value| {
            RetentionMode::parse(value).ok_or_else(|| invalid_mode("DefaultRetention Mode"))
        })?;

    // Bounded, not merely positive. An unbounded value overflows the column it is stored
    // in and produces a date outside the range `timestamptz` can hold, which turns into a
    // failure on every later write to the bucket rather than an error on this request.
    let count = |field: &str, max: u32| -> Result<Option<u32>, GatewayError> {
        match fields.get(field) {
            None => Ok(None),
            Some(value) => value
                .parse::<u32>()
                .ok()
                .filter(|count| *count > 0 && *count <= max)
                .map(Some)
                .ok_or_else(|| {
                    GatewayError::InvalidArgument(format!(
                        "DefaultRetention {} must be a whole number between 1 and {}",
                        field, max
                    ))
                }),
        }
    };
    let (days, years) = (
        count("Days", MAX_DEFAULT_RETENTION_DAYS)?,
        count("Years", MAX_DEFAULT_RETENTION_YEARS)?,
    );

    // AWS's own message, verbatim: this is the one row of §7 where an SDK is known to
    // match on the text rather than the code.
    if days.is_some() == years.is_some() {
        return Err(GatewayError::InvalidArgument(
            "Either Days or Years must be specified, but not both".into(),
        ));
    }

    Ok(ObjectLockConfigurationRequest {
        default_retention: Some(DefaultRetention { mode, days, years }),
    })
}

/// Parse a `PUT /{bucket}/{key}?retention` body.
///
/// `Ok(None)` is an empty `<Retention/>`, which *removes* the retention — the one request
/// in this family that needs governance bypass (ADR-002 §3, §6).
pub fn parse_retention(
    body: &[u8],
    now: i64,
) -> Result<Option<(RetentionMode, i64)>, GatewayError> {
    let fields = read_fields(body, "Retention")?;
    let mode = fields.get("Mode");
    let until = fields.get("RetainUntilDate");

    match (mode, until) {
        (None, None) => Ok(None),
        (Some(mode), Some(until)) => {
            let mode = RetentionMode::parse(mode).ok_or_else(|| invalid_mode("Retention Mode"))?;
            Ok(Some((
                mode,
                parse_future_date("RetainUntilDate", until, now)?,
            )))
        }
        _ => Err(GatewayError::InvalidRequest(
            "a Retention must carry both Mode and RetainUntilDate, or neither".into(),
        )),
    }
}

/// Parse a `PUT /{bucket}/{key}?legal-hold` body.
pub fn parse_legal_hold(body: &[u8]) -> Result<bool, GatewayError> {
    let fields = read_fields(body, "LegalHold")?;
    match fields.get("Status") {
        Some(status) => match status.as_str() {
            "ON" => Ok(true),
            "OFF" => Ok(false),
            _ => Err(GatewayError::InvalidArgument(
                "LegalHold Status must be ON or OFF".into(),
            )),
        },
        None => Err(GatewayError::MalformedXml(
            "a LegalHold must carry a Status".into(),
        )),
    }
}

/// Flatten one of these small documents into its leaf elements.
///
/// Flat rather than path-addressed because none of the three has two leaves of one name at
/// different depths, and the alternative is three near-identical state machines. quick-xml
/// rather than hand-rolling: a client's body is untrusted input, which is how parsers get
/// holes.
fn read_fields(
    body: &[u8],
    root: &str,
) -> Result<std::collections::BTreeMap<String, String>, GatewayError> {
    let mut reader = Reader::from_reader(body);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut fields = std::collections::BTreeMap::new();
    let mut depth = 0usize;
    let mut seen_root = false;
    let mut current: Option<String> = None;

    loop {
        match reader.read_event_into(&mut buf).map_err(malformed)? {
            Event::Start(element) => {
                let name = local_name(element.name().as_ref());
                if depth == 0 {
                    if name != root {
                        return Err(GatewayError::MalformedXml(format!(
                            "expected a {} document, found '{}'",
                            root, name
                        )));
                    }
                    seen_root = true;
                }
                depth += 1;
                current = Some(name);
            }
            Event::Empty(element) => {
                let name = local_name(element.name().as_ref());
                if depth == 0 {
                    if name != root {
                        return Err(GatewayError::MalformedXml(format!(
                            "expected a {} document, found '{}'",
                            root, name
                        )));
                    }
                    // `<Retention/>`: a well-formed document carrying no fields.
                    seen_root = true;
                }
                current = None;
            }
            Event::End(_) => {
                depth = depth.saturating_sub(1);
                current = None;
            }
            Event::Text(text) => {
                if let Some(name) = &current {
                    let value = text.unescape().map_err(malformed)?.trim().to_string();
                    if !value.is_empty() {
                        fields.insert(name.clone(), value);
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }

    if !seen_root {
        return Err(GatewayError::MalformedXml(format!(
            "the request body is not a {} document",
            root
        )));
    }
    Ok(fields)
}

/// `<ns:Mode>` and `<Mode>` are the same element as far as these documents go.
fn local_name(name: &[u8]) -> String {
    let name = String::from_utf8_lossy(name);
    name.rsplit(':').next().unwrap_or(&name).to_string()
}

fn malformed(err: impl std::fmt::Display) -> GatewayError {
    GatewayError::MalformedXml(format!("the request body is not valid XML: {}", err))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_767_225_600; // 2026-01-01T00:00:00Z
    const FUTURE: &str = "2027-01-01T00:00:00Z";
    const FUTURE_EPOCH: i64 = 1_798_761_600;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        headers
    }

    #[test]
    fn a_request_with_no_lock_headers_asks_for_no_lock() {
        // Every request on every bucket took this path before ADR-002, and it must keep
        // taking it: `None` is what makes an unlocked bucket behave exactly as before.
        assert_eq!(parse_lock_headers(&HeaderMap::new(), NOW).unwrap(), None);
        assert_eq!(
            parse_lock_headers(&headers(&[("content-type", "image/jpeg")]), NOW).unwrap(),
            None
        );
        // An empty header value is a client sending nothing, not a client sending wrong.
        assert_eq!(
            parse_lock_headers(&headers(&[(HEADER_MODE, "")]), NOW).unwrap(),
            None
        );
    }

    #[test]
    fn the_upload_time_headers_become_the_lock_they_name() {
        let parsed = parse_lock_headers(
            &headers(&[
                (HEADER_MODE, "GOVERNANCE"),
                (HEADER_RETAIN_UNTIL, FUTURE),
                (HEADER_LEGAL_HOLD, "ON"),
            ]),
            NOW,
        )
        .unwrap()
        .unwrap();

        assert_eq!(
            parsed.retention,
            Some((RetentionMode::Governance, FUTURE_EPOCH))
        );
        assert_eq!(parsed.legal_hold, Some(true));

        let lock = parsed.resolve();
        assert_eq!(lock.mode, Some(RetentionMode::Governance));
        assert_eq!(lock.retain_until, Some(FUTURE_EPOCH));
        assert!(lock.legal_hold);
        assert!(lock.is_protected(NOW));
    }

    #[test]
    fn a_legal_hold_alone_is_a_lock_and_a_date_alone_is_not_a_request() {
        let hold = parse_lock_headers(&headers(&[(HEADER_LEGAL_HOLD, "ON")]), NOW)
            .unwrap()
            .unwrap();
        assert_eq!(hold.retention, None);
        assert_eq!(hold.legal_hold, Some(true));

        // ADR-002 §4: a mode with no deadline is not a retention, and a deadline with no
        // mode does not say who may lift it. Both are InvalidRequest, not InvalidArgument:
        // nothing in the request has a wrong *value*.
        for pairs in [
            vec![(HEADER_MODE, "GOVERNANCE")],
            vec![(HEADER_RETAIN_UNTIL, FUTURE)],
            vec![(HEADER_RETAIN_UNTIL, FUTURE), (HEADER_LEGAL_HOLD, "OFF")],
        ] {
            let err = parse_lock_headers(&headers(&pairs), NOW).unwrap_err();
            assert!(
                matches!(err, GatewayError::InvalidRequest(_)),
                "{pairs:?}: {err:?}"
            );
            assert_eq!(err.to_s3_error().code, "InvalidRequest");
        }
    }

    #[test]
    fn a_wrong_value_in_a_lock_header_is_invalid_argument_naming_the_header() {
        for (pairs, expected) in [
            (
                vec![(HEADER_MODE, "governance"), (HEADER_RETAIN_UNTIL, FUTURE)],
                HEADER_MODE,
            ),
            (
                vec![(HEADER_MODE, "ARCHIVE"), (HEADER_RETAIN_UNTIL, FUTURE)],
                HEADER_MODE,
            ),
            (
                vec![
                    (HEADER_MODE, "GOVERNANCE"),
                    (HEADER_RETAIN_UNTIL, "next Tuesday"),
                ],
                HEADER_RETAIN_UNTIL,
            ),
            (
                vec![
                    (HEADER_MODE, "GOVERNANCE"),
                    (HEADER_RETAIN_UNTIL, "2027-01-01"),
                ],
                HEADER_RETAIN_UNTIL,
            ),
            (vec![(HEADER_LEGAL_HOLD, "yes")], HEADER_LEGAL_HOLD),
            (vec![(HEADER_LEGAL_HOLD, "on")], HEADER_LEGAL_HOLD),
        ] {
            let err = parse_lock_headers(&headers(&pairs), NOW).unwrap_err();
            assert_eq!(err.to_s3_error().code, "InvalidArgument", "{pairs:?}");
            assert!(
                err.to_string().contains(expected),
                "{pairs:?} should name {expected}, said {err}"
            );
        }
    }

    #[test]
    fn a_retain_until_date_in_the_past_is_refused() {
        // Without this an expired date would store a lock that protects nothing, and the
        // client would get a 200 saying it had locked the object.
        for value in ["2020-01-01T00:00:00Z", "2026-01-01T00:00:00Z"] {
            let err = parse_lock_headers(
                &headers(&[(HEADER_MODE, "COMPLIANCE"), (HEADER_RETAIN_UNTIL, value)]),
                NOW,
            )
            .unwrap_err();
            assert_eq!(err.to_s3_error().code, "InvalidArgument", "{value}");
            assert!(err.to_string().contains("future"), "{err}");
        }
        // One second past now is in the future, and is accepted.
        assert!(parse_lock_headers(
            &headers(&[
                (HEADER_MODE, "COMPLIANCE"),
                (HEADER_RETAIN_UNTIL, "2026-01-01T00:00:01Z"),
            ]),
            NOW,
        )
        .is_ok());
    }

    #[test]
    fn a_lock_header_the_signature_did_not_cover_is_refused() {
        // Without this a presigned `PutObject` URL — signed with `SignedHeaders=host`, as
        // they are — becomes a way to create an irreversible lock the signer never
        // authorised, by whoever happens to hold the URL.
        let signed_nothing = |_: &str| false;
        let signed_everything = |_: &str| true;

        for name in LOCK_REQUEST_HEADERS {
            let sent = headers(&[(name, "COMPLIANCE")]);
            let err = require_signed_lock_headers(&sent, signed_nothing).unwrap_err();
            assert_eq!(err.to_s3_error().code, "AccessDenied", "{name}");
            assert_eq!(err.to_s3_error().message, "Access Denied");
            assert!(
                require_signed_lock_headers(&sent, signed_everything).is_ok(),
                "{name}"
            );
        }

        // A request that sends none of them has nothing to cover, whatever it signed.
        assert!(require_signed_lock_headers(&HeaderMap::new(), signed_nothing).is_ok());
        assert!(require_signed_lock_headers(
            &headers(&[("content-type", "text/plain")]),
            signed_nothing
        )
        .is_ok());

        // Only the header actually sent has to be signed; the check is per header.
        let one = headers(&[(HEADER_LEGAL_HOLD, "ON")]);
        assert!(require_signed_lock_headers(&one, |name| name == HEADER_LEGAL_HOLD).is_ok());
        assert!(require_signed_lock_headers(&one, |name| name == HEADER_MODE).is_err());
    }

    #[test]
    fn only_an_exact_true_counts_as_a_bypass() {
        assert!(bypass_requested(&headers(&[(HEADER_BYPASS, "true")])));
        assert!(bypass_requested(&headers(&[(HEADER_BYPASS, "TRUE")])));
        assert!(bypass_requested(&headers(&[(HEADER_BYPASS, " True ")])));
        // AWS treats anything else as absent; so do we, rather than guessing at intent
        // for a header whose only job is to relax a lock.
        for value in ["", "1", "yes", "false", "true,true"] {
            assert!(
                !bypass_requested(&headers(&[(HEADER_BYPASS, value)])),
                "{value:?}"
            );
        }
        assert!(!bypass_requested(&HeaderMap::new()));
    }

    #[test]
    fn a_legal_hold_outlives_the_retention_it_was_set_beside() {
        // ADR-002 §6: there is no date at which a hold expires by itself.
        let expired = ObjectLock {
            mode: Some(RetentionMode::Governance),
            retain_until: Some(NOW - 1),
            legal_hold: false,
        };
        assert!(!expired.is_protected(NOW));
        assert!(!expired.is_empty());

        let held = ObjectLock {
            legal_hold: true,
            ..expired
        };
        assert!(held.is_protected(NOW));
        assert!(held.is_protected(NOW + 86_400 * 365 * 100));

        // The boundary: a retention protects until its date, not past it.
        let boundary = ObjectLock {
            mode: Some(RetentionMode::Compliance),
            retain_until: Some(NOW),
            legal_hold: false,
        };
        assert!(!boundary.is_protected(NOW));
        assert!(boundary.is_protected(NOW - 1));

        assert!(ObjectLock::default().is_empty());
        assert!(!ObjectLock::default().is_protected(NOW));
    }

    #[test]
    fn a_bucket_default_rule_fills_in_a_retention_the_request_did_not_state() {
        let rule = DefaultRetention {
            mode: RetentionMode::Governance,
            days: Some(30),
            years: None,
        };

        // No headers at all: the default applies.
        let defaulted = ObjectLock::from_bucket_default(Some(rule), NOW);
        assert_eq!(
            defaulted.retention(),
            Some((RetentionMode::Governance, NOW + 30 * 86_400))
        );

        // A request that stated its own retention keeps it.
        let stated = RequestedLock {
            retention: Some((RetentionMode::Compliance, FUTURE_EPOCH)),
            legal_hold: None,
        }
        .resolve();
        assert_eq!(
            stated.retention(),
            Some((RetentionMode::Compliance, FUTURE_EPOCH))
        );

        // ADR-002 §6: the default applies only to a request carrying *no*
        // `x-amz-object-lock-*` header, so a legal-hold-only request opts out of it.
        let hold_only = RequestedLock {
            retention: None,
            legal_hold: Some(true),
        }
        .resolve();
        assert_eq!(hold_only.retention(), None);
        assert!(hold_only.legal_hold);

        // No rule, nothing stated: no lock, which is a row that must not exist.
        assert!(ObjectLock::from_bucket_default(None, NOW).is_empty());
    }

    #[test]
    fn the_bucket_ceiling_names_itself_when_it_refuses() {
        // ADR-002 §6.1: the one refusal in this contract that says why.
        let err = check_retention_ceiling(NOW + 400 * 86_400, NOW, Some(365)).unwrap_err();
        assert_eq!(err.to_s3_error().code, "InvalidArgument");
        assert!(err.to_string().contains("365"), "{err}");
        assert!(err.to_string().contains("2027-01-01"), "{err}");

        // Exactly at the ceiling is inside it; no ceiling admits anything.
        assert!(check_retention_ceiling(NOW + 365 * 86_400, NOW, Some(365)).is_ok());
        assert!(check_retention_ceiling(NOW + 365 * 86_400 + 1, NOW, Some(365)).is_err());
        assert!(check_retention_ceiling(i64::MAX / 2, NOW, None).is_ok());
    }

    const LATER: i64 = FUTURE_EPOCH + 86_400;

    fn governance(until: i64) -> ObjectLock {
        ObjectLock {
            mode: Some(RetentionMode::Governance),
            retain_until: Some(until),
            legal_hold: false,
        }
    }

    fn compliance(until: i64) -> ObjectLock {
        ObjectLock {
            mode: Some(RetentionMode::Compliance),
            retain_until: Some(until),
            legal_hold: false,
        }
    }

    const BYPASS: Bypass = Bypass {
        requested: true,
        granted: true,
    };
    const NO_BYPASS: Bypass = Bypass {
        requested: false,
        granted: false,
    };

    #[test]
    fn what_a_write_or_a_delete_is_refused_by_and_what_bypass_reaches() {
        // ADR-002 §6's refusal table, which every write path asks through this one
        // predicate. The three rows that matter are the three it would be easiest to get
        // wrong in a hurry: COMPLIANCE is not relaxable, a legal hold is not relaxable,
        // and GOVERNANCE is relaxable only by both halves of the bypass together.
        assert!(governance(FUTURE_EPOCH).blocks(NOW, NO_BYPASS));
        assert!(!governance(FUTURE_EPOCH).blocks(NOW, BYPASS));
        assert!(compliance(FUTURE_EPOCH).blocks(NOW, NO_BYPASS));
        assert!(
            compliance(FUTURE_EPOCH).blocks(NOW, BYPASS),
            "no credential relaxes a COMPLIANCE retention — that is what the mode is"
        );

        // Half a bypass is no bypass. The header without the grant is refused outright by
        // `authorized`, and the grant without the header relaxes nothing silently.
        for half in [
            Bypass {
                requested: true,
                granted: false,
            },
            Bypass {
                requested: false,
                granted: true,
            },
        ] {
            assert!(governance(FUTURE_EPOCH).blocks(NOW, half), "{:?}", half);
        }

        // A legal hold blocks whatever the caller holds, and outlives the retention it
        // was set beside — bypass is for a retention and there is no bypass for a hold.
        let held = ObjectLock {
            legal_hold: true,
            ..governance(NOW - 1)
        };
        assert!(held.blocks(NOW, BYPASS));
        assert!(held.blocks(NOW + 86_400 * 365 * 100, BYPASS));

        // An expired retention protects nothing, so it refuses nothing — bypass or not.
        assert!(!governance(NOW).blocks(NOW, NO_BYPASS));
        assert!(!compliance(NOW).blocks(NOW, NO_BYPASS));
        assert!(!ObjectLock::default().blocks(NOW, NO_BYPASS));

        // A date with no mode is a row this store never writes. It blocks, and no bypass
        // reaches it: a corrupt row must not read as a relaxable retention.
        let modeless = ObjectLock {
            mode: None,
            retain_until: Some(FUTURE_EPOCH),
            legal_hold: false,
        };
        assert!(modeless.blocks(NOW, BYPASS));
    }

    #[test]
    fn the_bypass_header_without_the_grant_is_refused_whatever_the_object() {
        // ADR-002 §4. Refused on its own rather than only when it would have mattered:
        // if sending it failed only over a GOVERNANCE object, it would be an oracle for
        // which objects are under one.
        let error = Bypass {
            requested: true,
            granted: false,
        }
        .authorized()
        .expect_err("the header without the grant is refused");
        let s3 = error.to_s3_error();
        assert_eq!(s3.status, 403);
        assert_eq!(s3.code, "AccessDenied");
        assert_eq!(s3.message, "Access Denied");

        // The grant with no header is an ordinary request, and so is neither.
        assert!(Bypass {
            requested: false,
            granted: true
        }
        .authorized()
        .is_ok());
        assert!(NO_BYPASS.authorized().is_ok());
        assert!(BYPASS.authorized().is_ok());
    }

    #[test]
    fn a_retention_can_always_be_extended_and_governance_upgraded() {
        // ADR-002 §6: extending, and switching GOVERNANCE up to COMPLIANCE, are plain
        // lock_write — neither relaxes anything.
        let extended = apply_lock_change(
            governance(FUTURE_EPOCH),
            LockChange::SetRetention {
                mode: RetentionMode::Governance,
                retain_until: LATER,
            },
            NO_BYPASS,
            NOW,
        )
        .unwrap();
        assert_eq!(extended.retain_until, Some(LATER));

        let upgraded = apply_lock_change(
            governance(FUTURE_EPOCH),
            LockChange::SetRetention {
                mode: RetentionMode::Compliance,
                retain_until: FUTURE_EPOCH,
            },
            NO_BYPASS,
            NOW,
        )
        .unwrap();
        assert_eq!(upgraded.mode, Some(RetentionMode::Compliance));

        // Setting a first retention on an unlocked object needs nothing extra.
        assert!(apply_lock_change(
            ObjectLock::default(),
            LockChange::SetRetention {
                mode: RetentionMode::Compliance,
                retain_until: FUTURE_EPOCH,
            },
            NO_BYPASS,
            NOW,
        )
        .is_ok());
    }

    #[test]
    fn a_governance_retention_relaxes_only_with_both_halves_of_the_bypass() {
        let shorten = LockChange::SetRetention {
            mode: RetentionMode::Governance,
            retain_until: FUTURE_EPOCH - 86_400,
        };

        for (bypass, label) in [
            (NO_BYPASS, "neither"),
            (
                Bypass {
                    requested: true,
                    granted: false,
                },
                "header without the grant",
            ),
            (
                Bypass {
                    requested: false,
                    granted: true,
                },
                "grant without the header",
            ),
        ] {
            for change in [shorten, LockChange::RemoveRetention] {
                let err =
                    apply_lock_change(governance(FUTURE_EPOCH), change, bypass, NOW).unwrap_err();
                // The same opaque 403 either way: the header must not be an oracle for
                // which grants a credential holds.
                assert_eq!(err.to_s3_error().code, "AccessDenied", "{label}");
                assert_eq!(err.to_s3_error().message, "Access Denied");
            }
        }

        assert_eq!(
            apply_lock_change(governance(FUTURE_EPOCH), shorten, BYPASS, NOW)
                .unwrap()
                .retain_until,
            Some(FUTURE_EPOCH - 86_400)
        );
        assert_eq!(
            apply_lock_change(
                governance(FUTURE_EPOCH),
                LockChange::RemoveRetention,
                BYPASS,
                NOW
            )
            .unwrap(),
            ObjectLock::default()
        );
    }

    #[test]
    fn a_compliance_retention_is_not_relaxed_by_any_credential_at_all() {
        // This is the sentence ADR-002 §11 bounds the whole feature with: COMPLIANCE
        // cannot be shortened or removed through any API this deployment exposes, by any
        // credential, including one holding lock_bypass.
        for change in [
            LockChange::SetRetention {
                mode: RetentionMode::Compliance,
                retain_until: FUTURE_EPOCH - 1,
            },
            LockChange::SetRetention {
                mode: RetentionMode::Governance,
                retain_until: LATER,
            },
            LockChange::RemoveRetention,
        ] {
            let err = apply_lock_change(compliance(FUTURE_EPOCH), change, BYPASS, NOW).unwrap_err();
            assert_eq!(err.to_s3_error().code, "AccessDenied", "{change:?}");
        }

        // Extending it is still allowed: that is not a relaxation.
        assert!(apply_lock_change(
            compliance(FUTURE_EPOCH),
            LockChange::SetRetention {
                mode: RetentionMode::Compliance,
                retain_until: LATER,
            },
            NO_BYPASS,
            NOW,
        )
        .is_ok());
    }

    #[test]
    fn an_expired_retention_restricts_nothing_whatever_mode_it_was() {
        // A retention whose date has passed protects nothing. Treating an expired
        // COMPLIANCE record as permanent would leave the object unlockable again forever,
        // which is not what the mode means.
        let expired = compliance(NOW - 1);
        assert!(apply_lock_change(expired, LockChange::RemoveRetention, NO_BYPASS, NOW).is_ok());
        assert!(apply_lock_change(
            expired,
            LockChange::SetRetention {
                mode: RetentionMode::Governance,
                retain_until: FUTURE_EPOCH,
            },
            NO_BYPASS,
            NOW,
        )
        .is_ok());
    }

    #[test]
    fn a_legal_hold_is_set_and_cleared_by_lock_write_alone_and_survives_the_retention() {
        // ADR-002 §6: bypass does nothing to a hold, in either direction, and clearing
        // one is lock_write.
        let held = ObjectLock {
            legal_hold: true,
            ..compliance(FUTURE_EPOCH)
        };
        let cleared =
            apply_lock_change(held, LockChange::SetLegalHold(false), NO_BYPASS, NOW).unwrap();
        assert!(!cleared.legal_hold);
        // Clearing the hold leaves the COMPLIANCE retention exactly where it was.
        assert_eq!(cleared.retention(), held.retention());

        // Removing the retention under a hold leaves the hold, and the object protected.
        let unretained = apply_lock_change(
            governance(FUTURE_EPOCH),
            LockChange::SetLegalHold(true),
            NO_BYPASS,
            NOW,
        )
        .and_then(|lock| apply_lock_change(lock, LockChange::RemoveRetention, BYPASS, NOW))
        .unwrap();
        assert!(unretained.legal_hold);
        assert_eq!(unretained.retention(), None);
        assert!(unretained.is_protected(NOW));
        assert!(!unretained.is_empty());
    }

    #[test]
    fn the_documents_are_the_shapes_adr_002_specifies() {
        let doc = object_lock_configuration(&BucketLock {
            enabled: true,
            default_retention: Some(DefaultRetention {
                mode: RetentionMode::Governance,
                days: Some(30),
                years: None,
            }),
            max_retention_days: Some(365),
        });
        assert!(doc.contains(
            r#"<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#
        ));
        assert!(doc.contains("<ObjectLockEnabled>Enabled</ObjectLockEnabled>"));
        assert!(doc.contains("<Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>30</Days>"));
        // `max_retention_days` is a control-plane property, not part of the S3 document —
        // AWS has no element for it, and inventing one would break an SDK's parser.
        assert!(!doc.contains("365"));

        // A lock-enabled bucket with no rule renders without `<Rule>`, as AWS does.
        let bare = object_lock_configuration(&BucketLock {
            enabled: true,
            ..BucketLock::default()
        });
        assert!(bare.contains("<ObjectLockEnabled>Enabled</ObjectLockEnabled>"));
        assert!(!bare.contains("<Rule>"));

        assert!(retention_document(RetentionMode::Compliance, FUTURE_EPOCH).contains(
            "<Mode>COMPLIANCE</Mode><RetainUntilDate>2027-01-01T00:00:00.000Z</RetainUntilDate>"
        ));
        assert!(legal_hold_document(true).contains("<Status>ON</Status>"));
        assert!(legal_hold_document(false).contains("<Status>OFF</Status>"));

        let entry = delete_error_entry("2026/a&b.jpg", "AccessDenied", "Access Denied");
        assert!(entry.contains("<Key>2026/a&amp;b.jpg</Key>"));
        assert!(entry.contains("<Code>AccessDenied</Code>"));
    }

    #[test]
    fn a_put_object_lock_configuration_body_round_trips_through_its_document() {
        let parsed = parse_object_lock_configuration(
            object_lock_configuration(&BucketLock {
                enabled: true,
                default_retention: Some(DefaultRetention {
                    mode: RetentionMode::Compliance,
                    days: None,
                    years: Some(2),
                }),
                max_retention_days: None,
            })
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            parsed.default_retention,
            Some(DefaultRetention {
                mode: RetentionMode::Compliance,
                days: None,
                years: Some(2),
            })
        );

        // No rule is a legal configuration: it is the state a lock-enabled bucket starts in.
        let bare = parse_object_lock_configuration(
            br#"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>"#,
        )
        .unwrap();
        assert_eq!(bare.default_retention, None);

        // A namespaced body is the same document.
        assert!(parse_object_lock_configuration(
            br#"<s3:ObjectLockConfiguration xmlns:s3="http://s3.amazonaws.com/doc/2006-03-01/"><s3:ObjectLockEnabled>Enabled</s3:ObjectLockEnabled></s3:ObjectLockConfiguration>"#
        )
        .is_ok());
    }

    #[test]
    fn an_object_lock_configuration_body_that_cannot_be_honoured_is_refused() {
        let cases: &[(&[u8], &str)] = &[
            (b"<ObjectLockConfiguration/>", "MalformedXML"),
            (
                br#"<ObjectLockConfiguration><ObjectLockEnabled>Suspended</ObjectLockEnabled></ObjectLockConfiguration>"#,
                "MalformedXML",
            ),
            (b"not xml at all <<<", "MalformedXML"),
            (br#"<Retention><Mode>GOVERNANCE</Mode></Retention>"#, "MalformedXML"),
            // Days and Years are mutually exclusive, and one of them is required.
            (
                br#"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>30</Days><Years>1</Years></DefaultRetention></Rule></ObjectLockConfiguration>"#,
                "InvalidArgument",
            ),
            (
                br#"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode></DefaultRetention></Rule></ObjectLockConfiguration>"#,
                "InvalidArgument",
            ),
            (
                br#"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>ARCHIVE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>"#,
                "InvalidArgument",
            ),
            (
                br#"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>0</Days></DefaultRetention></Rule></ObjectLockConfiguration>"#,
                "InvalidArgument",
            ),
            // Unbounded is the dangerous one: it overflows the column the rule is stored
            // in, and every later write to the bucket stores its bytes and then fails to
            // record the lock the rule asks for.
            (
                br#"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>4294967295</Days></DefaultRetention></Rule></ObjectLockConfiguration>"#,
                "InvalidArgument",
            ),
            (
                br#"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>36501</Days></DefaultRetention></Rule></ObjectLockConfiguration>"#,
                "InvalidArgument",
            ),
            (
                br#"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Years>101</Years></DefaultRetention></Rule></ObjectLockConfiguration>"#,
                "InvalidArgument",
            ),
        ];

        for (body, code) in cases {
            let err = parse_object_lock_configuration(body).unwrap_err();
            assert_eq!(
                err.to_s3_error().code,
                *code,
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn an_empty_retention_document_is_a_removal_not_a_malformed_body() {
        // ADR-002 §3: this is the request that needs governance bypass, so it has to
        // parse as a removal rather than as an error.
        for body in [
            &b"<Retention/>"[..],
            &b"<Retention></Retention>"[..],
            retention_document(RetentionMode::Governance, FUTURE_EPOCH)
                .as_bytes()
                .split(|b| *b == b'>')
                .next()
                .map(|_| &b"<Retention>  </Retention>"[..])
                .unwrap(),
        ] {
            assert_eq!(parse_retention(body, NOW).unwrap(), None);
        }

        assert_eq!(
            parse_retention(
                retention_document(RetentionMode::Compliance, FUTURE_EPOCH).as_bytes(),
                NOW
            )
            .unwrap(),
            Some((RetentionMode::Compliance, FUTURE_EPOCH))
        );
    }

    #[test]
    fn a_retention_body_is_checked_the_same_way_the_headers_are() {
        // The two paths that set a retention must agree, or a date refused in a header
        // lands through a body.
        let past = br#"<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2020-01-01T00:00:00Z</RetainUntilDate></Retention>"#;
        assert_eq!(
            parse_retention(past, NOW).unwrap_err().to_s3_error().code,
            "InvalidArgument"
        );

        let junk_date = br#"<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>soon</RetainUntilDate></Retention>"#;
        assert_eq!(
            parse_retention(junk_date, NOW)
                .unwrap_err()
                .to_s3_error()
                .code,
            "InvalidArgument"
        );

        let bad_mode = br#"<Retention><Mode>ARCHIVE</Mode><RetainUntilDate>2027-01-01T00:00:00Z</RetainUntilDate></Retention>"#;
        assert_eq!(
            parse_retention(bad_mode, NOW)
                .unwrap_err()
                .to_s3_error()
                .code,
            "InvalidArgument"
        );

        // Half a retention is a request that cannot be made, not a wrong value.
        let half = br#"<Retention><Mode>GOVERNANCE</Mode></Retention>"#;
        assert_eq!(
            parse_retention(half, NOW).unwrap_err().to_s3_error().code,
            "InvalidRequest"
        );
    }

    #[test]
    fn a_legal_hold_body_is_on_or_off_and_nothing_else() {
        assert!(parse_legal_hold(legal_hold_document(true).as_bytes()).unwrap());
        assert!(!parse_legal_hold(legal_hold_document(false).as_bytes()).unwrap());

        assert_eq!(
            parse_legal_hold(br#"<LegalHold><Status>on</Status></LegalHold>"#)
                .unwrap_err()
                .to_s3_error()
                .code,
            "InvalidArgument"
        );
        assert_eq!(
            parse_legal_hold(b"<LegalHold/>")
                .unwrap_err()
                .to_s3_error()
                .code,
            "MalformedXML"
        );
        assert_eq!(
            parse_legal_hold(b"<Retention/>")
                .unwrap_err()
                .to_s3_error()
                .code,
            "MalformedXML"
        );
    }
}
