//! Authentication for the Confidential S3 data plane.
//!
//! The pieces here are ported from `swarm-cloud/apps/swarm-gatekeeper` — see
//! `apps/gateway/PORTED.md` for the provenance table and the list of deliberate
//! deviations. The load-bearing idea is the **access-key envelope**: a caller's
//! `access_key` is a base64 JSON array carrying the service-account id and,
//! optionally, an attestation token plus the URL it can be dereferenced against.
//! That is what lets an unmodified S3 SDK carry attestation (ADR-001 §2).

pub mod access_key;
pub mod evidence;
pub mod iam;
pub mod sigv4;

pub use access_key::AccessKeyPayload;
pub use iam::{BucketStore, InMemoryIam, ServiceAccount, ServiceAccountStore};
pub use sigv4::{AuthenticatedRequest, SigV4Authenticator};
