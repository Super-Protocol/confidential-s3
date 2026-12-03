//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/error.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: renamed `GatekeeperError` → `GatewayError`; dropped the
//! `Redis` variant (this gateway's control-plane state lives in Postgres, ADR-001 §5)
//! and replaced it with a transport-agnostic `Store` variant; added `Backend`.
//!
//! Stage 2 added the S3 error vocabulary. Every failure a client can observe now carries
//! an S3 error code and renders as the `<Error>` document the AWS SDKs parse — an SDK
//! that gets `text/plain` back reports "unknown error" and retries what it should not.
//!
//! Stage 3's encrypted mode added the codes that only a gateway *serving* an operation
//! can raise. The re-sign path never needed them: it forwarded the request and let the
//! backend answer `InvalidRange` or `NoSuchUpload` itself.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("server error: {0}")]
    Server(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Control-plane state could not be read (Postgres, cache, whatever backs the store).
    #[error("store error: {0}")]
    Store(String),

    /// The caller is not authenticated, or is authenticated but unauthorized. Both are
    /// `AccessDenied` on the wire: distinguishing them tells an attacker which half of a
    /// guess was right.
    #[error("access denied: {0}")]
    Auth(String),

    /// The `Authorization` header (or the presigned query set) is structurally wrong.
    /// Distinct from [`GatewayError::Auth`] because it says nothing about any identity.
    #[error("malformed authorization: {0}")]
    MalformedAuth(String),

    /// The access-key envelope named a service account that does not exist or is disabled.
    ///
    /// Deliberately does not echo the id back, and is the same 403 an existing-but-
    /// unauthorized account gets, so the data plane cannot be used to enumerate
    /// service accounts.
    #[error("the access key id does not exist in our records")]
    InvalidAccessKey,

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("no such bucket: {0}")]
    NoSuchBucket(String),

    #[error("no such key: {0}")]
    NoSuchKey(String),

    /// An S3 operation outside the v1 subset of ADR-001 §6.
    #[error("not implemented: {0}")]
    NotImplemented(String),

    /// *This request cannot be made against this resource at all* — a lock verb on a
    /// bucket with no locking, a mode without its date.
    ///
    /// Distinct from [`GatewayError::InvalidArgument`] on exactly AWS's line (ADR-002
    /// §7). Two variants rather than one with two messages, because the split is a
    /// contract: a single variant would let either message appear under either code.
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    /// *The request is the right shape and one value in it is wrong* — an unparseable
    /// retain-until date, a mode outside the enum, a date past the bucket's ceiling.
    ///
    /// These messages name the offending field, where the `AccessDenied`s name nothing:
    /// a caller can act on a wrong value, and a value it already sent is not something it
    /// learns by being told.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// The bucket is not in a state this request can be made against: enabling locking on
    /// a bucket that was created without it, or suspending versioning on one that has it.
    #[error("invalid bucket state: {0}")]
    InvalidBucketState(String),

    /// `GET /{bucket}?object-lock` on a bucket created without locking (ADR-002 §7).
    ///
    /// Note the asymmetry with the next variant, which is AWS's and not ours: the
    /// bucket-level code ends in `Error` and the object-level one does not.
    #[error("the bucket has no object lock configuration")]
    ObjectLockConfigurationNotFound,

    /// `GET ?retention` on an object with no retention, or `GET ?legal-hold` on an object
    /// with no lock record at all.
    #[error("the object has no object lock configuration")]
    NoSuchObjectLockConfiguration,

    /// A `?versionId=` that does not name the object's current version (ADR-002 §1).
    ///
    /// There is exactly one version of a key here, so "not the current one" is the whole
    /// of what a client can get wrong. Carries no detail: the id it sent is the id it
    /// already has.
    #[error("the specified version does not exist")]
    NoSuchVersion,

    /// The object was written and the Object Lock it was to carry could not be recorded.
    ///
    /// A `5xx` and not a `403`, because by the time this can happen the bytes have already
    /// replaced the object: telling the client it was denied would be telling it nothing
    /// happened, which is false. It arises only on the plaintext modes, where the backend
    /// write is the commit and the gateway does not own it — the window `apps/gateway/README.md`
    /// records as accepted.
    #[error("the write landed but its object lock could not be recorded: {0}")]
    LockNotRecorded(String),

    /// An `If-Match` that does not hold.
    ///
    /// Raised by the gateway only where it has already established the object's ETag: a
    /// version-qualified read forwards `If-Match` with the ETag its `?versionId=` was
    /// verified against (ADR-002 §1.1), so a client's *own* `If-Match` naming a different
    /// ETag is a request that cannot succeed and is answered here rather than by replacing
    /// the condition with a weaker one.
    #[error("a precondition on the request does not hold")]
    PreconditionFailed,

    /// A `Content-MD5` or `x-amz-checksum-*` that does not match the body.
    ///
    /// Verified when present and never required (ADR-002 §7.1): SigV4 already covers the
    /// body here, so requiring a redundant hash would only break the streamed uploads
    /// AWS's own SDKs get wrong.
    #[error("the content digest does not match the body")]
    BadDigest,

    /// An `x-amz-content-sha256` stating a full-payload hex digest that is not the hash
    /// of the body that arrived.
    ///
    /// SigV4 signs the *declared* value; nothing in the signature compares it with the
    /// bytes. A forwarded body is held to it by the backend, which was given the
    /// client's own hash — so this is reported only where the gateway is the one party
    /// that sees the body, and would otherwise be nobody's check at all (SUP-999).
    #[error("the body does not match the x-amz-content-sha256 it was signed with")]
    ContentSha256Mismatch,

    /// A `Range` that names no byte of the object. The one range failure S3 reports;
    /// everything else it clamps or ignores.
    #[error("the requested range is not satisfiable")]
    InvalidRange,

    /// The upload id is unknown, or belongs to another bucket. Also what an upload
    /// already completed or aborted answers.
    #[error("no such upload: {0}")]
    NoSuchUpload(String),

    /// A `CompleteMultipartUpload` naming a part that was never uploaded, or listing
    /// parts out of order.
    #[error("invalid part: {0}")]
    InvalidPart(String),

    /// A body whose length the gateway has to know before it can seal it.
    #[error("missing content length")]
    MissingContentLength,

    /// A request body that should have been an S3 XML document and was not.
    #[error("malformed XML: {0}")]
    MalformedXml(String),

    #[error("policy error: {0}")]
    Policy(String),

    #[error("invalid signature")]
    SignatureInvalid,

    #[error("request has expired")]
    RequestExpired,

    #[error("the difference between the request time and the server's time is too large")]
    RequestTimeTooSkewed,

    #[error("proxy error: {0}")]
    Proxy(String),

    /// The bucket resolves to a storage backend that is missing or misconfigured.
    #[error("backend error: {0}")]
    Backend(String),
}

/// An S3 error as the wire format describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Error {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl GatewayError {
    pub fn status(&self) -> StatusCode {
        self.to_s3_error().status
    }

    /// The S3 code and status this failure is reported as.
    ///
    /// Internal detail stays out of `message` for anything a client could probe: a
    /// caller learns *that* it was denied, never *why*.
    pub fn to_s3_error(&self) -> S3Error {
        let (status, code, message): (StatusCode, &'static str, String) = match self {
            GatewayError::Config(_) | GatewayError::Server(_) | GatewayError::Io(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                "We encountered an internal error. Please try again.".into(),
            ),
            GatewayError::Policy(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                "The access policy could not be evaluated.".into(),
            ),
            GatewayError::Store(_) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "ServiceUnavailable",
                "Reduce your request rate.".into(),
            ),
            GatewayError::Auth(_) | GatewayError::Forbidden(_) => (
                StatusCode::FORBIDDEN,
                "AccessDenied",
                "Access Denied".into(),
            ),
            GatewayError::MalformedAuth(detail) => (
                StatusCode::BAD_REQUEST,
                "AuthorizationHeaderMalformed",
                detail.clone(),
            ),
            GatewayError::InvalidAccessKey => (
                StatusCode::FORBIDDEN,
                "InvalidAccessKeyId",
                "The AWS Access Key Id you provided does not exist in our records.".into(),
            ),
            GatewayError::SignatureInvalid => (
                StatusCode::FORBIDDEN,
                "SignatureDoesNotMatch",
                "The request signature we calculated does not match the signature you provided."
                    .into(),
            ),
            GatewayError::RequestExpired => (
                StatusCode::FORBIDDEN,
                "AccessDenied",
                "Request has expired".into(),
            ),
            GatewayError::RequestTimeTooSkewed => (
                StatusCode::FORBIDDEN,
                "RequestTimeTooSkewed",
                "The difference between the request time and the current time is too large.".into(),
            ),
            GatewayError::NotFound(_) | GatewayError::NoSuchKey(_) => (
                StatusCode::NOT_FOUND,
                "NoSuchKey",
                "The specified key does not exist.".into(),
            ),
            GatewayError::NoSuchBucket(_) => (
                StatusCode::NOT_FOUND,
                "NoSuchBucket",
                "The specified bucket does not exist.".into(),
            ),
            GatewayError::NotImplemented(detail) => (
                StatusCode::NOT_IMPLEMENTED,
                "NotImplemented",
                detail.clone(),
            ),
            GatewayError::InvalidRequest(detail) => {
                (StatusCode::BAD_REQUEST, "InvalidRequest", detail.clone())
            }
            GatewayError::InvalidArgument(detail) => {
                (StatusCode::BAD_REQUEST, "InvalidArgument", detail.clone())
            }
            GatewayError::InvalidBucketState(detail) => {
                (StatusCode::CONFLICT, "InvalidBucketState", detail.clone())
            }
            GatewayError::ObjectLockConfigurationNotFound => (
                StatusCode::NOT_FOUND,
                "ObjectLockConfigurationNotFoundError",
                "Object Lock configuration does not exist for this bucket".into(),
            ),
            GatewayError::NoSuchVersion => (
                StatusCode::NOT_FOUND,
                "NoSuchVersion",
                crate::versioning::NO_SUCH_VERSION.to_string(),
            ),
            GatewayError::NoSuchObjectLockConfiguration => (
                StatusCode::NOT_FOUND,
                "NoSuchObjectLockConfiguration",
                "The specified object does not have an ObjectLock configuration".into(),
            ),
            // A code of its own, and not `InternalError`. This is the only `5xx` here that
            // a client can act on — the write landed, so the thing to do is check the
            // object's lock and set it again — and `InternalError` is what `Config`,
            // `Server`, `Io` and `Policy` failures above all answer with. A caller that
            // had to tell them apart by matching the message would be depending on
            // prose, and a control plane that could not tell them apart would report a
            // failed upload as a successful one with a missing lock.
            GatewayError::LockNotRecorded(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "LockNotRecorded",
                "The object was written, but the object lock for it could not be recorded. \
                 The object's existing lock, if any, is unchanged."
                    .into(),
            ),
            GatewayError::PreconditionFailed => (
                StatusCode::PRECONDITION_FAILED,
                "PreconditionFailed",
                "At least one of the pre-conditions you specified did not hold".into(),
            ),
            GatewayError::BadDigest => (
                StatusCode::BAD_REQUEST,
                "BadDigest",
                "The Content-MD5 you specified did not match what we received.".into(),
            ),
            GatewayError::ContentSha256Mismatch => (
                StatusCode::BAD_REQUEST,
                "XAmzContentSHA256Mismatch",
                "The provided 'x-amz-content-sha256' header does not match what was \
                 computed."
                    .into(),
            ),
            GatewayError::InvalidRange => (
                StatusCode::RANGE_NOT_SATISFIABLE,
                "InvalidRange",
                "The requested range is not satisfiable.".into(),
            ),
            GatewayError::NoSuchUpload(_) => (
                StatusCode::NOT_FOUND,
                "NoSuchUpload",
                "The specified upload does not exist. The upload ID may be invalid, or the \
                 upload may have been aborted or completed."
                    .into(),
            ),
            GatewayError::InvalidPart(detail) => {
                (StatusCode::BAD_REQUEST, "InvalidPart", detail.clone())
            }
            GatewayError::MissingContentLength => (
                StatusCode::LENGTH_REQUIRED,
                "MissingContentLength",
                "You must provide the Content-Length HTTP header.".into(),
            ),
            GatewayError::MalformedXml(detail) => {
                (StatusCode::BAD_REQUEST, "MalformedXML", detail.clone())
            }
            GatewayError::Proxy(_) | GatewayError::Backend(_) => (
                StatusCode::BAD_GATEWAY,
                "InternalError",
                "The storage backend could not be reached.".into(),
            ),
        };

        S3Error {
            status,
            code,
            message,
        }
    }

    /// Render as the S3 `<Error>` document, with the resource and request id an SDK
    /// echoes back in its exception.
    pub fn into_s3_response(self, resource: &str, request_id: &str) -> Response {
        let S3Error {
            status,
            code,
            message,
        } = self.to_s3_error();
        let body = crate::xml::s3_error_document(code, &message, resource, request_id);

        let mut response = (status, body).into_response();
        response.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/xml"),
        );
        if let Ok(value) = axum::http::HeaderValue::from_str(request_id) {
            response
                .headers_mut()
                .insert("x-amz-request-id", value.clone());
            response.headers_mut().insert("x-amz-id-2", value);
        }
        response
    }
}

impl IntoResponse for GatewayError {
    fn into_response(self) -> Response {
        self.into_s3_response("/", "-")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authentication_and_authorization_failures_are_the_same_403_access_denied() {
        // Telling "no such account" apart from "not allowed" turns the data plane into a
        // service-account oracle; both must look identical to a caller.
        for err in [
            GatewayError::Auth("missing Authorization header".into()),
            GatewayError::Forbidden("no read grant".into()),
        ] {
            let s3 = err.to_s3_error();
            assert_eq!(s3.status, StatusCode::FORBIDDEN);
            assert_eq!(s3.code, "AccessDenied");
            assert_eq!(s3.message, "Access Denied");
        }
    }

    #[test]
    fn an_unknown_service_account_never_echoes_the_id_back() {
        let s3 = GatewayError::InvalidAccessKey.to_s3_error();
        assert_eq!(s3.status, StatusCode::FORBIDDEN);
        assert_eq!(s3.code, "InvalidAccessKeyId");
        assert!(!s3.message.contains("sa-"));
    }

    #[test]
    fn signature_expiry_and_skew_have_their_own_codes() {
        assert_eq!(
            GatewayError::SignatureInvalid.to_s3_error().code,
            "SignatureDoesNotMatch"
        );
        assert_eq!(
            GatewayError::RequestExpired.to_s3_error().message,
            "Request has expired"
        );
        assert_eq!(
            GatewayError::RequestTimeTooSkewed.to_s3_error().code,
            "RequestTimeTooSkewed"
        );
    }

    #[test]
    fn store_outage_is_retryable_503_and_internals_are_not_leaked() {
        let s3 = GatewayError::Store("connection refused to 10.0.0.5:5432".into()).to_s3_error();
        assert_eq!(s3.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!s3.message.contains("10.0.0.5"));
    }

    #[test]
    fn out_of_subset_operations_are_501_and_say_which() {
        let s3 = GatewayError::NotImplemented("PutBucketVersioning is not supported".into())
            .to_s3_error();
        assert_eq!(s3.status, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(s3.code, "NotImplemented");
        assert!(s3.message.contains("PutBucketVersioning"));
    }

    #[test]
    fn the_object_lock_errors_are_the_codes_and_statuses_adr_002_publishes() {
        // ADR-002 §7. Every one of these is a code an SDK matches on by name, and the two
        // "not found" codes differ by a suffix AWS chose and we did not — the bucket-level
        // one ends in `Error`, the object-level one does not.
        for (err, status, code) in [
            (
                GatewayError::InvalidArgument("the retain until date must be in the future".into()),
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
            ),
            (
                GatewayError::InvalidRequest("Bucket is missing Object Lock Configuration".into()),
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
            ),
            (
                GatewayError::InvalidBucketState(
                    "Object Lock configuration cannot be enabled on existing buckets".into(),
                ),
                StatusCode::CONFLICT,
                "InvalidBucketState",
            ),
            (
                GatewayError::ObjectLockConfigurationNotFound,
                StatusCode::NOT_FOUND,
                "ObjectLockConfigurationNotFoundError",
            ),
            (
                GatewayError::NoSuchObjectLockConfiguration,
                StatusCode::NOT_FOUND,
                "NoSuchObjectLockConfiguration",
            ),
            (
                GatewayError::BadDigest,
                StatusCode::BAD_REQUEST,
                "BadDigest",
            ),
            (
                GatewayError::LockNotRecorded("a.jpg".into()),
                StatusCode::INTERNAL_SERVER_ERROR,
                "LockNotRecorded",
            ),
        ] {
            let s3 = err.to_s3_error();
            assert_eq!(s3.status, status, "{code}");
            assert_eq!(s3.code, code);
        }
    }

    #[test]
    fn a_write_that_landed_without_its_lock_does_not_report_a_refusal() {
        // A `403` would tell the client nothing happened, and by the time this can be
        // raised the bytes have already replaced the object. The status has to say the
        // request half-succeeded, because it did.
        let s3 = GatewayError::LockNotRecorded("photos/a.jpg".into()).to_s3_error();
        assert_eq!(s3.status, StatusCode::INTERNAL_SERVER_ERROR);
        // Its own code, so that a client — and the control plane rendering this for a
        // human — can tell it from the `InternalError` that every other server fault
        // answers with. The two mean opposite things about whether the bytes arrived.
        assert_eq!(s3.code, "LockNotRecorded");
        assert_ne!(
            s3.code,
            GatewayError::Server("anything".into()).to_s3_error().code
        );
        assert!(s3.message.contains("was written"), "{}", s3.message);
        assert!(s3.message.contains("unchanged"), "{}", s3.message);
        // And it does not echo the key back, like every other message here.
        assert!(!s3.message.contains("photos/a.jpg"));
    }

    #[test]
    fn a_wrong_value_names_the_field_while_a_refusal_names_nothing() {
        // The asymmetry is deliberate (ADR-002 §7): a caller can act on a bad date, and
        // distinguishing "locked" from "no grant" would turn the data plane into a map of
        // which bytes are under retention and until when.
        let argument = GatewayError::InvalidArgument(
            "x-amz-object-lock-retain-until-date is not a date".into(),
        )
        .to_s3_error();
        assert!(argument
            .message
            .contains("x-amz-object-lock-retain-until-date"));

        let refused =
            GatewayError::Forbidden("object is under a compliance retention".into()).to_s3_error();
        assert_eq!(refused.message, "Access Denied");
        assert!(!refused.message.contains("retention"));
    }

    #[test]
    fn the_rendered_document_is_the_xml_an_sdk_parses() {
        let response =
            GatewayError::NoSuchBucket("photos".into()).into_s3_response("/photos/a.jpg", "req-1");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "application/xml"
        );
        assert_eq!(response.headers().get("x-amz-request-id").unwrap(), "req-1");
    }
}
