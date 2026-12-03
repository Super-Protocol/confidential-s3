//! The S3 request vocabulary the data plane understands.
//!
//! Two jobs live here, both of which have to agree with each other and with the
//! storage backend:
//!
//! 1. **Addressing** — which bucket and key a request names, in either path style
//!    (`/bucket/key`) or virtual-host style (`bucket.s3.example.com/key`). The AWS SDKs
//!    default to virtual-host style, so a gateway that only parsed paths would answer
//!    `NoSuchBucket` to a correctly configured client.
//! 2. **Operation classification** — which S3 operation a request is, and therefore
//!    which grant it needs. Method alone is not enough: `POST /bucket?delete` deletes
//!    objects, and letting it through on a write grant would hand every writer the
//!    ability to erase a bucket's contents.
//!
//! Anything outside the subset is rejected here with `NotImplemented` rather than
//! forwarded. Passing, say, `PutBucketVersioning` through to the engine would let a
//! caller configure behaviour the gateway does not model and cannot enforce.
//!
//! The Object Lock family (ADR-002) is the first thing to leave those refusal lists, and
//! it leaves them *because* the enforcement lands with it: the gateway models a retention
//! and a legal hold, and is the only thing that creates one. The versioning family
//! (`versioning`, `versions`, `versionId`) follows it for the same reason — a lock-enabled
//! bucket is a single-version store (ADR-002 §1), and a single-version store can describe
//! itself in S3's versioned vocabulary without claiming anything it does not hold. The
//! reads are served on every bucket, because `null` and an empty configuration are what
//! AWS answers for a never-versioned bucket and are more accurate than a `501`.
//!
//! `PUT ?versioning` is the one member of the family that is not served as AWS serves it:
//! versioning here follows the bucket's object-lock flag, so there is nothing for a client
//! to switch on. It is classified rather than refused here, because what it answers
//! depends on the bucket — which this module never resolves.

use http::{HeaderMap, Method};

use crate::error::GatewayError;
use crate::types::PolicyAction;

/// Bucket-level subresources outside the v1 subset.
const UNSUPPORTED_BUCKET_SUBRESOURCES: &[&str] = &[
    "accelerate",
    "acl",
    "analytics",
    "cors",
    "encryption",
    "intelligent-tiering",
    "inventory",
    "lifecycle",
    "logging",
    "metrics",
    "notification",
    "ownershipControls",
    "policy",
    "policyStatus",
    "publicAccessBlock",
    "replication",
    "requestPayment",
    "tagging",
    "website",
];

/// Object-level subresources outside the v1 subset.
const UNSUPPORTED_OBJECT_SUBRESOURCES: &[&str] = &[
    "acl",
    "attributes",
    "restore",
    "select",
    "tagging",
    "torrent",
];

/// An S3 operation inside the subset (ADR-001 §6, extended by ADR-002 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    ListBuckets,
    HeadBucket,
    GetBucketLocation,
    ListObjects,
    ListMultipartUploads,
    DeleteObjects,
    GetObject,
    HeadObject,
    PutObject,
    DeleteObject,
    CreateMultipartUpload,
    UploadPart,
    CompleteMultipartUpload,
    AbortMultipartUpload,
    ListParts,
    GetBucketObjectLockConfiguration,
    PutBucketObjectLockConfiguration,
    GetObjectRetention,
    PutObjectRetention,
    GetObjectLegalHold,
    PutObjectLegalHold,
    GetBucketVersioning,
    PutBucketVersioning,
    ListObjectVersions,
}

impl Operation {
    /// Whether this is one of the six Object Lock verbs of ADR-002 §2.
    ///
    /// They are answered by the gateway on every bucket mode, from the retention store,
    /// rather than routed to a backend — the backend has no lock of ours to report, and
    /// on an encrypted bucket it does not even know the object's name.
    pub fn is_object_lock(&self) -> bool {
        matches!(
            self,
            Operation::GetBucketObjectLockConfiguration
                | Operation::PutBucketObjectLockConfiguration
                | Operation::GetObjectRetention
                | Operation::PutObjectRetention
                | Operation::GetObjectLegalHold
                | Operation::PutObjectLegalHold
        )
    }

    /// Whether this is one of the three versioning verbs of ADR-002 §1.
    ///
    /// Like the lock verbs they never reach a backend — but for a different reason: the
    /// answer is a projection of what the gateway already knows about the bucket, and no
    /// backend under any of the three modes has versioning to report.
    pub fn is_versioning(&self) -> bool {
        matches!(
            self,
            Operation::GetBucketVersioning
                | Operation::PutBucketVersioning
                | Operation::ListObjectVersions
        )
    }
}

impl Operation {
    /// The grant this operation consumes.
    ///
    /// Multipart is `write` throughout, abort included: a caller that may create an
    /// upload must be able to abandon it, and an abort destroys nothing but the
    /// caller's own unfinished parts.
    /// `lock_read` and `lock_write` rather than `read` and `write` (ADR-002 §8): a
    /// retention is not the object's bytes, and a caller granted one has not been granted
    /// the other in either direction.
    ///
    /// The versioning verbs are the exception that proves the rule. `GetBucketVersioning`
    /// and `ListObjectVersions` take `list`, because they report on the bucket's contents
    /// and a caller holding `list` already learns every key; `PutBucketVersioning` takes
    /// plain `write` rather than `lock_write` because on this deployment it can never
    /// mutate anything — every outcome is a no-op, a `409` or a `501` — and gating it
    /// behind the lock grant would only break the backup tools §1 accepts it for.
    pub fn action(&self) -> PolicyAction {
        match self {
            Operation::ListBuckets
            | Operation::HeadBucket
            | Operation::GetBucketLocation
            | Operation::ListObjects
            | Operation::ListMultipartUploads
            | Operation::GetBucketVersioning
            | Operation::ListObjectVersions => PolicyAction::List,
            Operation::GetObject | Operation::HeadObject | Operation::ListParts => {
                PolicyAction::Read
            }
            Operation::PutObject
            | Operation::CreateMultipartUpload
            | Operation::UploadPart
            | Operation::CompleteMultipartUpload
            | Operation::AbortMultipartUpload
            | Operation::PutBucketVersioning => PolicyAction::Write,
            Operation::DeleteObject | Operation::DeleteObjects => PolicyAction::Delete,
            Operation::GetBucketObjectLockConfiguration
            | Operation::GetObjectRetention
            | Operation::GetObjectLegalHold => PolicyAction::LockRead,
            Operation::PutBucketObjectLockConfiguration
            | Operation::PutObjectRetention
            | Operation::PutObjectLegalHold => PolicyAction::LockWrite,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Operation::ListBuckets => "ListBuckets",
            Operation::HeadBucket => "HeadBucket",
            Operation::GetBucketLocation => "GetBucketLocation",
            Operation::ListObjects => "ListObjects",
            Operation::ListMultipartUploads => "ListMultipartUploads",
            Operation::DeleteObjects => "DeleteObjects",
            Operation::GetObject => "GetObject",
            Operation::HeadObject => "HeadObject",
            Operation::PutObject => "PutObject",
            Operation::DeleteObject => "DeleteObject",
            Operation::CreateMultipartUpload => "CreateMultipartUpload",
            Operation::UploadPart => "UploadPart",
            Operation::CompleteMultipartUpload => "CompleteMultipartUpload",
            Operation::AbortMultipartUpload => "AbortMultipartUpload",
            Operation::ListParts => "ListParts",
            Operation::GetBucketObjectLockConfiguration => "GetObjectLockConfiguration",
            Operation::PutBucketObjectLockConfiguration => "PutObjectLockConfiguration",
            Operation::GetObjectRetention => "GetObjectRetention",
            Operation::PutObjectRetention => "PutObjectRetention",
            Operation::GetObjectLegalHold => "GetObjectLegalHold",
            Operation::PutObjectLegalHold => "PutObjectLegalHold",
            Operation::GetBucketVersioning => "GetBucketVersioning",
            Operation::PutBucketVersioning => "PutBucketVersioning",
            Operation::ListObjectVersions => "ListObjectVersions",
        }
    }
}

/// Classify a request into a v1 operation, or reject it.
pub fn classify(
    method: &Method,
    bucket: &str,
    key: &str,
    query: &str,
    headers: &HeaderMap,
) -> Result<Operation, GatewayError> {
    if bucket.is_empty() {
        return match *method {
            Method::GET | Method::HEAD => Ok(Operation::ListBuckets),
            _ => Err(unsupported(format!(
                "{} on the service root is not supported",
                method
            ))),
        };
    }

    if key.is_empty() {
        classify_bucket(method, query)
    } else {
        classify_object(method, query, headers)
    }
}

fn classify_bucket(method: &Method, query: &str) -> Result<Operation, GatewayError> {
    if let Some(sub) = first_present(query, UNSUPPORTED_BUCKET_SUBRESOURCES) {
        return Err(unsupported(format!(
            "the '{}' bucket subresource is not supported",
            sub
        )));
    }

    match *method {
        // Before the generic `GET` arm: `?versioning` and `?versions` are their own verbs
        // and a `ListObjects` would consume the same `list` grant while answering the
        // wrong document.
        Method::GET if has_param(query, "versioning") => Ok(Operation::GetBucketVersioning),
        Method::PUT if has_param(query, "versioning") => Ok(Operation::PutBucketVersioning),
        Method::GET if has_param(query, "versions") => Ok(Operation::ListObjectVersions),
        Method::GET if has_param(query, "object-lock") => {
            Ok(Operation::GetBucketObjectLockConfiguration)
        }
        Method::PUT if has_param(query, "object-lock") => {
            Ok(Operation::PutBucketObjectLockConfiguration)
        }
        Method::GET if has_param(query, "uploads") => Ok(Operation::ListMultipartUploads),
        Method::GET if has_param(query, "location") => Ok(Operation::GetBucketLocation),
        Method::GET => Ok(Operation::ListObjects),
        Method::HEAD => Ok(Operation::HeadBucket),
        Method::POST if has_param(query, "delete") => Ok(Operation::DeleteObjects),
        Method::PUT | Method::DELETE => Err(unsupported(
            "bucket lifecycle is managed by the Confidential S3 control plane, not the S3 API"
                .to_string(),
        )),
        _ => Err(unsupported(format!(
            "{} on a bucket is not supported",
            method
        ))),
    }
}

fn classify_object(
    method: &Method,
    query: &str,
    headers: &HeaderMap,
) -> Result<Operation, GatewayError> {
    if let Some(sub) = first_present(query, UNSUPPORTED_OBJECT_SUBRESOURCES) {
        return Err(unsupported(format!(
            "the '{}' object subresource is not supported",
            sub
        )));
    }

    // `?versionId` is not a subresource of its own: it *qualifies* a verb, so the request
    // classifies exactly as it would without it and the pipeline validates the id against
    // the object's current version afterwards (ADR-002 §1). Nothing to do here but let it
    // through, which is what taking it off the refusal list means.

    // Checked before the method arms below, and before `uploadId`: `?retention` and
    // `?legal-hold` are their own verbs, not a GetObject or a PutObject carrying an odd
    // query, and a PUT that reached `Operation::PutObject` would consume a `write` grant
    // instead of `lock_write`.
    for (name, get, put) in [
        (
            "retention",
            Operation::GetObjectRetention,
            Operation::PutObjectRetention,
        ),
        (
            "legal-hold",
            Operation::GetObjectLegalHold,
            Operation::PutObjectLegalHold,
        ),
    ] {
        if has_param(query, name) {
            return match *method {
                Method::GET => Ok(get),
                Method::PUT => Ok(put),
                _ => Err(unsupported(format!(
                    "{} on the '{}' object subresource is not supported",
                    method, name
                ))),
            };
        }
    }

    let upload_id = has_param(query, "uploadId");

    match *method {
        Method::GET if upload_id => Ok(Operation::ListParts),
        Method::GET => Ok(Operation::GetObject),
        Method::HEAD => Ok(Operation::HeadObject),
        // CopyObject carries its source bucket in a header, which would have to be
        // re-resolved, grant-checked and rewritten for the backend. ADR-001 §6 makes it
        // optional for v1; forwarding it unrewritten would copy from a *backend* bucket
        // name the caller never named, so it is refused instead.
        Method::PUT if headers.contains_key("x-amz-copy-source") => {
            Err(unsupported("CopyObject is not supported in v1".to_string()))
        }
        Method::PUT if upload_id => Ok(Operation::UploadPart),
        Method::PUT => Ok(Operation::PutObject),
        Method::POST if has_param(query, "uploads") => Ok(Operation::CreateMultipartUpload),
        Method::POST if upload_id => Ok(Operation::CompleteMultipartUpload),
        Method::DELETE if upload_id => Ok(Operation::AbortMultipartUpload),
        Method::DELETE => Ok(Operation::DeleteObject),
        _ => Err(unsupported(format!(
            "{} on an object is not supported",
            method
        ))),
    }
}

fn unsupported(message: String) -> GatewayError {
    GatewayError::NotImplemented(message)
}

/// Whether a query string carries a parameter, with or without a value.
pub fn has_param(query: &str, name: &str) -> bool {
    query
        .split('&')
        .any(|pair| pair.split('=').next().unwrap_or("") == name)
}

/// The value of a query parameter, percent-decoded. `None` when absent.
pub fn param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (key, value) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        (key == name).then(|| percent_decode(value))
    })
}

fn first_present<'a>(query: &str, names: &[&'a str]) -> Option<&'a str> {
    names.iter().copied().find(|name| has_param(query, name))
}

/// Percent-decoding for query values and path segments.
///
/// Decodes into a byte buffer and interprets the result as UTF-8, so multi-byte
/// sequences survive; invalid sequences are replaced rather than rejected, matching the
/// permissiveness of the surrounding parser.
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                match (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    (Some(hi), Some(lo)) => {
                        out.push(hi << 4 | lo);
                        i += 3;
                    }
                    _ => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// How a request named its bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressingStyle {
    /// `/bucket/key`
    Path,
    /// `bucket.s3.example.com/key`
    VirtualHost,
}

/// The bucket and key a request names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Addressing {
    pub bucket: String,
    /// Object key, still percent-encoded — the same form the signature covered and the
    /// form forwarded to the backend.
    pub key: String,
    pub style: AddressingStyle,
}

/// Resolve bucket and key from the `Host` header and the request path.
///
/// `s3_domains` are the endpoint domains this deployment answers on. A `Host` of
/// `<bucket>.<domain>` is virtual-host style; anything else is path style. With no
/// domains configured only path style is recognised, which is the safe default: treating
/// an arbitrary host label as a bucket name would let `Host: photos.evil.test` address
/// `photos` on a deployment that never meant to offer virtual-host addressing.
pub fn resolve_addressing(host: &str, path: &str, s3_domains: &[String]) -> Addressing {
    let host = host_without_port(host).to_ascii_lowercase();

    for domain in s3_domains {
        let domain = domain.trim_start_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            continue;
        }
        if let Some(label) = host.strip_suffix(&format!(".{}", domain)) {
            // Only a single label is a bucket; `a.b.s3.example.com` is not bucket `a.b`,
            // because S3 bucket names cannot contain dots in virtual-host addressing.
            if !label.is_empty() && !label.contains('.') {
                return Addressing {
                    bucket: label.to_string(),
                    key: path.trim_start_matches('/').to_string(),
                    style: AddressingStyle::VirtualHost,
                };
            }
        }
    }

    let (bucket, key) = split_path_style(path);
    Addressing {
        bucket,
        key,
        style: AddressingStyle::Path,
    }
}

fn host_without_port(host: &str) -> &str {
    // IPv6 literals are bracketed: `[::1]:9100`.
    if let Some(end) = host.find(']') {
        return &host[..=end];
    }
    match host.split_once(':') {
        Some((h, _)) => h,
        None => host,
    }
}

fn split_path_style(path: &str) -> (String, String) {
    let path = path.strip_prefix('/').unwrap_or(path);
    match path.find('/') {
        Some(pos) => (path[..pos].to_string(), path[pos + 1..].to_string()),
        None => (path.to_string(), String::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_headers() -> HeaderMap {
        HeaderMap::new()
    }

    fn op(method: &str, bucket: &str, key: &str, query: &str) -> Operation {
        classify(
            &Method::from_bytes(method.as_bytes()).unwrap(),
            bucket,
            key,
            query,
            &no_headers(),
        )
        .unwrap()
    }

    fn rejected(method: &str, bucket: &str, key: &str, query: &str) -> GatewayError {
        classify(
            &Method::from_bytes(method.as_bytes()).unwrap(),
            bucket,
            key,
            query,
            &no_headers(),
        )
        .unwrap_err()
    }

    #[test]
    fn the_v1_object_operations_classify_to_their_grants() {
        assert_eq!(op("GET", "b", "k", ""), Operation::GetObject);
        assert_eq!(op("GET", "b", "k", "").action(), PolicyAction::Read);
        assert_eq!(op("HEAD", "b", "k", ""), Operation::HeadObject);
        assert_eq!(op("PUT", "b", "k", ""), Operation::PutObject);
        assert_eq!(op("PUT", "b", "k", "").action(), PolicyAction::Write);
        assert_eq!(op("DELETE", "b", "k", ""), Operation::DeleteObject);
        assert_eq!(op("DELETE", "b", "k", "").action(), PolicyAction::Delete);
    }

    #[test]
    fn the_v1_bucket_operations_classify_to_list() {
        assert_eq!(op("GET", "b", "", "list-type=2"), Operation::ListObjects);
        assert_eq!(op("GET", "b", "", ""), Operation::ListObjects);
        assert_eq!(op("HEAD", "b", "", ""), Operation::HeadBucket);
        assert_eq!(
            op("GET", "b", "", "location="),
            Operation::GetBucketLocation
        );
        assert_eq!(op("GET", "", "", "").action(), PolicyAction::List);
        assert_eq!(op("GET", "b", "", "").action(), PolicyAction::List);
    }

    #[test]
    fn bulk_delete_needs_a_delete_grant_not_a_write_grant() {
        // POST /bucket?delete erases objects. Classifying it by method alone would let
        // every write-only service account empty the bucket.
        let bulk = op("POST", "b", "", "delete=");
        assert_eq!(bulk, Operation::DeleteObjects);
        assert_eq!(bulk.action(), PolicyAction::Delete);
    }

    #[test]
    fn the_multipart_sequence_is_write_throughout() {
        for (method, query, expected) in [
            ("POST", "uploads=", Operation::CreateMultipartUpload),
            ("PUT", "partNumber=1&uploadId=u", Operation::UploadPart),
            ("POST", "uploadId=u", Operation::CompleteMultipartUpload),
            ("DELETE", "uploadId=u", Operation::AbortMultipartUpload),
        ] {
            let classified = op(method, "b", "k", query);
            assert_eq!(classified, expected);
            assert_eq!(
                classified.action(),
                PolicyAction::Write,
                "{expected:?} should consume a write grant"
            );
        }
        // Reading back the parts of an upload in progress is a read.
        assert_eq!(op("GET", "b", "k", "uploadId=u"), Operation::ListParts);
        assert_eq!(op("GET", "b", "", "uploads=").action(), PolicyAction::List);
    }

    #[test]
    fn the_service_root_lists_buckets() {
        assert_eq!(op("GET", "", "", ""), Operation::ListBuckets);
        assert!(matches!(
            rejected("PUT", "", "", ""),
            GatewayError::NotImplemented(_)
        ));
    }

    #[test]
    fn out_of_subset_subresources_are_refused_rather_than_forwarded() {
        for (bucket, key, query) in [
            ("b", "", "acl="),
            ("b", "", "lifecycle="),
            ("b", "", "tagging="),
            ("b", "k", "acl="),
            ("b", "k", "tagging="),
            ("b", "k", "restore="),
        ] {
            let err = rejected("GET", bucket, key, query);
            assert!(
                matches!(err, GatewayError::NotImplemented(_)),
                "{query} should be refused, got {err:?}"
            );
        }
    }

    #[test]
    fn an_unsupported_subresource_is_refused_even_when_the_method_looks_ordinary() {
        // PUT /bucket?acl must not be mistaken for a PutObject with an odd query.
        assert!(matches!(
            rejected("PUT", "b", "", "acl="),
            GatewayError::NotImplemented(_)
        ));
    }

    #[test]
    fn the_object_lock_verbs_classify_to_their_own_lock_actions() {
        // ADR-002 §2. Reading a retention is not reading the object and setting one is
        // not writing it: these must not fall through to read/write, or the lock grants
        // would be unenforceable.
        for (method, key, query, expected, action) in [
            (
                "GET",
                "",
                "object-lock=",
                Operation::GetBucketObjectLockConfiguration,
                PolicyAction::LockRead,
            ),
            (
                "PUT",
                "",
                "object-lock=",
                Operation::PutBucketObjectLockConfiguration,
                PolicyAction::LockWrite,
            ),
            (
                "GET",
                "k",
                "retention=",
                Operation::GetObjectRetention,
                PolicyAction::LockRead,
            ),
            (
                "PUT",
                "k",
                "retention=",
                Operation::PutObjectRetention,
                PolicyAction::LockWrite,
            ),
            (
                "GET",
                "k",
                "legal-hold=",
                Operation::GetObjectLegalHold,
                PolicyAction::LockRead,
            ),
            (
                "PUT",
                "k",
                "legal-hold=",
                Operation::PutObjectLegalHold,
                PolicyAction::LockWrite,
            ),
        ] {
            let classified = op(method, "b", key, query);
            assert_eq!(classified, expected, "{method} ?{query}");
            assert_eq!(classified.action(), action, "{expected:?}");
            assert!(classified.is_object_lock(), "{expected:?}");
        }

        // Nothing outside the family claims to be in it — `is_object_lock` is what routes
        // a request away from the backend, so a false positive would stop serving an
        // ordinary PUT.
        assert!(!op("PUT", "b", "k", "").is_object_lock());
        assert!(!op("GET", "b", "", "").is_object_lock());
    }

    #[test]
    fn a_retention_subresource_is_its_own_verb_even_mid_multipart() {
        // `?retention&uploadId=u` is nonsense a client could still send; it must not be
        // classified as UploadPart (a write grant) or ListParts (a read one).
        assert_eq!(
            op("PUT", "b", "k", "retention=&uploadId=u"),
            Operation::PutObjectRetention
        );
        assert_eq!(
            op("GET", "b", "k", "legal-hold=&uploadId=u"),
            Operation::GetObjectLegalHold
        );
        // A method the subresource has no verb for is refused rather than silently
        // falling through to DeleteObject.
        assert!(matches!(
            rejected("DELETE", "b", "k", "retention="),
            GatewayError::NotImplemented(_)
        ));
    }

    #[test]
    fn the_versioning_family_classifies_to_the_grants_that_report_on_a_bucket() {
        // ADR-002 §1 and §2. The two reads take `list` rather than a lock action: they
        // report on the bucket's contents, which is what a `list` grant is for, and a
        // caller holding it already learns every key. `PUT ?versioning` takes plain
        // `write`, because gating a verb that can never mutate anything behind
        // `lock_write` would only break the backup tools §1 accepts it for.
        for (method, query, expected, action) in [
            (
                "GET",
                "versioning=",
                Operation::GetBucketVersioning,
                PolicyAction::List,
            ),
            (
                "PUT",
                "versioning=",
                Operation::PutBucketVersioning,
                PolicyAction::Write,
            ),
            (
                "GET",
                "versions=",
                Operation::ListObjectVersions,
                PolicyAction::List,
            ),
        ] {
            let classified = op(method, "b", "", query);
            assert_eq!(classified, expected, "{method} ?{query}");
            assert_eq!(classified.action(), action, "{expected:?}");
            assert!(classified.is_versioning(), "{expected:?}");
            // The two families are routed by different flags and must not overlap: a
            // versioning verb reaching the lock handler would answer the wrong document.
            assert!(!classified.is_object_lock(), "{expected:?}");
        }

        // And nothing outside the family claims to be in it.
        assert!(!op("GET", "b", "", "").is_versioning());
        assert!(!op("GET", "b", "k", "").is_versioning());
        assert!(!op("GET", "b", "", "object-lock=").is_versioning());
    }

    #[test]
    fn a_versioning_subresource_is_its_own_verb_and_not_a_listing() {
        // `GET /b?versioning` must not fall through to ListObjects — same grant, wrong
        // document — and a method the subresource has no verb for is refused rather than
        // classified as something that happens to share the method.
        assert_eq!(
            op("GET", "b", "", "versioning"),
            Operation::GetBucketVersioning
        );
        assert_eq!(
            op("GET", "b", "", "versions&prefix=2026%2F&max-keys=10"),
            Operation::ListObjectVersions
        );
        for (method, query) in [("DELETE", "versioning="), ("PUT", "versions=")] {
            assert!(
                matches!(
                    rejected(method, "b", "", query),
                    GatewayError::NotImplemented(_)
                ),
                "{method} ?{query}"
            );
        }
    }

    #[test]
    fn a_version_id_qualifies_a_verb_rather_than_replacing_it() {
        // ADR-002 §2: `?versionId` is accepted on these, and the operation — and so the
        // grant it consumes — is the one the request would have had without it. Whether
        // the id names the current version is decided where the object is, not here.
        assert_eq!(op("GET", "b", "k", "versionId=abc"), Operation::GetObject);
        assert_eq!(op("HEAD", "b", "k", "versionId=abc"), Operation::HeadObject);
        assert_eq!(
            op("DELETE", "b", "k", "versionId=abc"),
            Operation::DeleteObject
        );
        assert_eq!(
            op("DELETE", "b", "k", "versionId=abc").action(),
            PolicyAction::Delete
        );
        assert_eq!(
            op("GET", "b", "k", "retention=&versionId=abc"),
            Operation::GetObjectRetention
        );
        assert_eq!(
            op("PUT", "b", "k", "legal-hold=&versionId=abc"),
            Operation::PutObjectLegalHold
        );
    }

    #[test]
    fn bucket_creation_and_deletion_belong_to_the_control_plane() {
        // Unqualified PUT/DELETE on a bucket only — `PUT /b?object-lock` is a verb now.
        for method in ["PUT", "DELETE"] {
            let err = rejected(method, "b", "", "");
            assert!(matches!(err, GatewayError::NotImplemented(_)), "{err:?}");
            assert!(err.to_string().contains("control plane"));
        }
    }

    #[test]
    fn copy_object_is_refused_because_its_source_bucket_is_never_resolved() {
        let mut headers = HeaderMap::new();
        headers.insert("x-amz-copy-source", "/other/a.jpg".parse().unwrap());
        let err = classify(&Method::PUT, "b", "k", "", &headers).unwrap_err();
        assert!(matches!(err, GatewayError::NotImplemented(_)));
        assert!(err.to_string().contains("CopyObject"));
    }

    #[test]
    fn a_post_that_is_neither_multipart_nor_bulk_delete_is_refused() {
        assert!(matches!(
            rejected("POST", "b", "k", ""),
            GatewayError::NotImplemented(_)
        ));
        assert!(matches!(
            rejected("POST", "b", "", ""),
            GatewayError::NotImplemented(_)
        ));
    }

    #[test]
    fn query_parameters_are_found_with_or_without_a_value() {
        assert!(has_param("uploads", "uploads"));
        assert!(has_param("partNumber=1&uploads=", "uploads"));
        assert!(!has_param("uploadsx=1", "uploads"));
        assert!(!has_param("x-uploads=1", "uploads"));
        assert_eq!(
            param("uploadId=abc&x=1", "uploadId").as_deref(),
            Some("abc")
        );
        assert_eq!(param("prefix=a%2Fb", "prefix").as_deref(), Some("a/b"));
        assert_eq!(param("uploads", "uploads").as_deref(), Some(""));
        assert_eq!(param("x=1", "uploadId"), None);
    }

    #[test]
    fn percent_decoding_survives_multibyte_utf8() {
        assert_eq!(percent_decode("%D0%BA%D0%BB%D1%8E%D1%87"), "ключ");
        assert_eq!(percent_decode("a+b"), "a b");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%aé"), "%aé");
    }

    #[test]
    fn path_style_splits_the_first_segment_off_as_the_bucket() {
        let a = resolve_addressing("s3.example.com", "/photos/2026/a.jpg", &[]);
        assert_eq!(a.bucket, "photos");
        assert_eq!(a.key, "2026/a.jpg");
        assert_eq!(a.style, AddressingStyle::Path);

        assert_eq!(resolve_addressing("h", "/photos", &[]).key, "");
        assert_eq!(resolve_addressing("h", "/", &[]).bucket, "");
        assert_eq!(resolve_addressing("h", "", &[]).bucket, "");
    }

    #[test]
    fn virtual_host_style_takes_the_bucket_from_the_host_label() {
        let domains = vec!["s3.example.com".to_string()];
        let a = resolve_addressing("photos.s3.example.com:9100", "/2026/a.jpg", &domains);
        assert_eq!(a.bucket, "photos");
        assert_eq!(a.key, "2026/a.jpg");
        assert_eq!(a.style, AddressingStyle::VirtualHost);

        // The endpoint host itself stays path style.
        let root = resolve_addressing("s3.example.com", "/photos/a.jpg", &domains);
        assert_eq!(root.bucket, "photos");
        assert_eq!(root.style, AddressingStyle::Path);
    }

    #[test]
    fn an_unconfigured_domain_never_turns_a_host_label_into_a_bucket() {
        // Without this, `Host: photos.evil.test` would address the `photos` bucket.
        let a = resolve_addressing(
            "photos.evil.test",
            "/a.jpg",
            &["s3.example.com".to_string()],
        );
        assert_eq!(a.bucket, "a.jpg");
        assert_eq!(a.style, AddressingStyle::Path);
    }

    #[test]
    fn a_multi_label_prefix_is_not_a_bucket_name() {
        let domains = vec!["s3.example.com".to_string()];
        let a = resolve_addressing("a.b.s3.example.com", "/photos/x", &domains);
        assert_eq!(a.style, AddressingStyle::Path);
        assert_eq!(a.bucket, "photos");
    }

    #[test]
    fn host_matching_ignores_case_ports_and_ipv6_brackets() {
        let domains = vec!["S3.Example.com".to_string()];
        assert_eq!(
            resolve_addressing("PHOTOS.s3.example.COM:443", "/a", &domains).bucket,
            "photos"
        );
        assert_eq!(
            resolve_addressing("[::1]:9100", "/photos/a", &domains).bucket,
            "photos"
        );
    }
}
