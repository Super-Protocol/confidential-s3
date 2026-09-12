//! Shared vocabulary of the Confidential S3 gateway: the error type every module
//! returns, the S3 request grammar, and the normalized request the policy engine
//! consumes.

pub mod error;
pub mod s3;
pub mod sealed;
pub mod types;
pub mod xml;

pub use error::{GatewayError, S3Error};
pub use s3::{classify, resolve_addressing, Addressing, AddressingStyle, Operation};
pub use sealed::{MasterKey, SealPurpose};
pub use types::{Bucket, BucketMode, Decision, Evidence, NormalizedRequest, PolicyAction};
