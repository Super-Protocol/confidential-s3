//! Shared vocabulary of the Confidential S3 gateway: the error type every module
//! returns, the S3 request grammar, and the normalized request the policy engine
//! consumes, plus the Object Lock vocabulary of ADR-002 and the single-version
//! presentation its §1 projects onto it.

pub mod error;
pub mod object_lock;
pub mod s3;
pub mod sealed;
pub mod time;
pub mod types;
pub mod versioning;
pub mod xml;

pub use error::{GatewayError, S3Error};
pub use object_lock::{apply_lock_change, Bypass, LockChange, ObjectLock, RequestedLock};
pub use s3::{classify, resolve_addressing, Addressing, AddressingStyle, Operation};
pub use sealed::{MasterKey, SealPurpose};
pub use time::http_date_from_iso8601;
pub use time::{
    epoch_seconds_from_http_date, epoch_seconds_from_iso8601, iso8601_from_epoch_seconds,
};
pub use types::{
    Bucket, BucketLock, BucketMode, Decision, DefaultRetention, Evidence, NormalizedRequest,
    PolicyAction, RetentionMode,
};
pub use versioning::{VersionIds, NULL_VERSION_ID};
