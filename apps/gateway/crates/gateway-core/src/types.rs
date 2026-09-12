//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/auth/common/types.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: stage 2 added the control-plane records the data plane
//! reads — [`BucketMode`] and [`Bucket`]. They live here rather than beside their store
//! because both the auth path and the proxy path need them, and this crate is the one
//! both already depend on.

use std::collections::HashMap;
use std::fmt;

/// Normalized request — unified format for the policy engine.
/// Produced by auth modules, consumed by the policy engine.
#[derive(Debug, Clone)]
pub struct NormalizedRequest {
    pub subject: String,
    pub object: String,
    pub action: PolicyAction,
    pub evidence: Option<Evidence>,
    pub metadata: HashMap<String, String>,
}

/// Evidence — JSON document obtained from an evidence service by `evidence_token`.
#[derive(Debug, Clone)]
pub struct Evidence {
    pub data: serde_json::Value,
    pub hash: String,
}

/// Policy actions supported by all models (S3, Registry, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyAction {
    Read,
    Write,
    Delete,
    List,
}

impl PolicyAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyAction::Read => "read",
            PolicyAction::Write => "write",
            PolicyAction::Delete => "delete",
            PolicyAction::List => "list",
        }
    }
}

impl fmt::Display for PolicyAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Policy decision returned by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_strings_match_the_rego_model_vocabulary() {
        assert_eq!(PolicyAction::Read.as_str(), "read");
        assert_eq!(PolicyAction::Write.as_str(), "write");
        assert_eq!(PolicyAction::Delete.as_str(), "delete");
        assert_eq!(PolicyAction::List.as_str(), "list");
        assert_eq!(PolicyAction::List.to_string(), "list");
    }
}

/// Where a bucket's bytes live, per ADR-001 §3. Chosen per bucket at creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BucketMode {
    /// Bytes live in the built-in engine (Garage), never leaving the environment.
    Internal,
    /// Bytes are proxied as-is to a registered external backend.
    External,
    /// Bytes are envelope-encrypted before they reach the external backend.
    ExternalEncrypted,
}

impl BucketMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            BucketMode::Internal => "internal",
            BucketMode::External => "external",
            BucketMode::ExternalEncrypted => "external_encrypted",
        }
    }

    /// Parse the `bucket_mode` enum value stored by the control plane.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "internal" => Some(BucketMode::Internal),
            "external" => Some(BucketMode::External),
            "external_encrypted" => Some(BucketMode::ExternalEncrypted),
            _ => None,
        }
    }
}

impl fmt::Display for BucketMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A bucket as the data plane needs to see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bucket {
    /// Internal id. Also the bucket's name in the internal engine, and the object path
    /// the policy model matches against — so renaming a bucket never re-points a policy.
    pub id: String,
    /// The name clients address it by, unique within the workspace.
    pub name: String,
    pub workspace_id: String,
    pub mode: BucketMode,
    /// Registered back storage, for the external modes. `None` for internal buckets.
    pub back_storage_id: Option<String>,
    /// Bucket name on the external backend. `None` for internal buckets.
    pub backend_bucket: Option<String>,
    /// ISO-8601, as `ListBuckets` renders it.
    pub created_at: String,
}

#[cfg(test)]
mod stage2_tests {
    use super::*;

    #[test]
    fn bucket_modes_round_trip_through_their_stored_form() {
        for mode in [
            BucketMode::Internal,
            BucketMode::External,
            BucketMode::ExternalEncrypted,
        ] {
            assert_eq!(BucketMode::parse(mode.as_str()), Some(mode));
        }
        assert_eq!(BucketMode::parse("archival"), None);
    }
}
