//! Shared vocabulary of the Confidential S3 gateway: the error type every module
//! returns and the normalized request the policy engine consumes.

pub mod error;
pub mod types;

pub use error::GatewayError;
pub use types::{Decision, Evidence, NormalizedRequest, PolicyAction};
