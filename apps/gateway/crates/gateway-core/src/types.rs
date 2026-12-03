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
///
/// The three lock actions are ADR-002 §8, and they are independent of the four above in
/// both directions: reading a retention is not reading the object, setting one is not
/// writing it, and bypassing a governance retention is a third thing that has to be
/// grantable on its own. `write` does not imply `lock_write`, and `lock_write` does not
/// imply `write` — otherwise the upload path would be a way around the lock grant, and
/// any writer could make a bucket's objects undeletable for decades.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyAction {
    Read,
    Write,
    Delete,
    List,
    LockRead,
    LockWrite,
    LockBypass,
}

impl PolicyAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyAction::Read => "read",
            PolicyAction::Write => "write",
            PolicyAction::Delete => "delete",
            PolicyAction::List => "list",
            PolicyAction::LockRead => "lock_read",
            PolicyAction::LockWrite => "lock_write",
            PolicyAction::LockBypass => "lock_bypass",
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
        // ADR-002 §8. These strings are the `action` values the control plane stores and
        // the Rego model compares against, so a typo here is a grant that never matches.
        assert_eq!(PolicyAction::LockRead.as_str(), "lock_read");
        assert_eq!(PolicyAction::LockWrite.as_str(), "lock_write");
        assert_eq!(PolicyAction::LockBypass.as_str(), "lock_bypass");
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
    /// Object Lock, per ADR-002. Default — locking off, no ceiling — is what every
    /// bucket created before this feature carries, and a bucket in that state behaves
    /// exactly as it did before there was a lock vocabulary at all.
    pub lock: BucketLock,
}

/// A bucket's Object Lock configuration (ADR-002 §10 and §6.1).
///
/// Locking is settable only when the bucket is created and immutable afterwards, as AWS
/// and MinIO have it — buckets here are made by the control plane, so this is a
/// control-plane property rather than something `PUT /{bucket}` could carry. The default
/// retention rule *is* mutable on a bucket that already has locking on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BucketLock {
    pub enabled: bool,
    /// Applied to an object created after the rule was set, and only to a request that
    /// carries no `x-amz-object-lock-*` header of its own. Never retroactive.
    pub default_retention: Option<DefaultRetention>,
    /// How far ahead a `RetainUntilDate` may be set, in days. `None` is no ceiling, which
    /// is the default so that nothing changes for a bucket that does not ask for one.
    ///
    /// Raisable but never lowerable (ADR-002 §6.1): lowering it would be a way to shorten
    /// locks already in force. Enforced by the control plane, not only by the console.
    pub max_retention_days: Option<u32>,
}

/// Which credentials can relax a retention. The two values AWS has, stored and rendered
/// in the same uppercase form the wire uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetentionMode {
    /// Shortened or removed with the bypass header *and* the `lock_bypass` grant.
    Governance,
    /// Not shortened, removed or downgraded by any credential this deployment exposes,
    /// including one holding `lock_bypass` (ADR-002 §11).
    Compliance,
}

impl RetentionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            RetentionMode::Governance => "GOVERNANCE",
            RetentionMode::Compliance => "COMPLIANCE",
        }
    }

    /// Parse the wire and stored form. Case-sensitive, as S3 is: `governance` is a value
    /// outside the enum rather than a spelling of one, and answering `InvalidArgument`
    /// for it is what tells the client which field to fix.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "GOVERNANCE" => Some(RetentionMode::Governance),
            "COMPLIANCE" => Some(RetentionMode::Compliance),
            _ => None,
        }
    }
}

impl fmt::Display for RetentionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The longest a default retention rule may run, in days — AWS's own `Days` limit.
///
/// A bound rather than a free `u32`, and the reason is arithmetic rather than policy: an
/// unbounded `Days` overflows the `integer` column the rule is stored in, and pushes
/// `now + days * 86400` past the range `timestamptz` can hold — so a bucket configured
/// with one would store every later object's bytes and *then* fail to record its lock.
pub const MAX_DEFAULT_RETENTION_DAYS: u32 = 36_500;

/// The same bound expressed in years, as AWS expresses it.
pub const MAX_DEFAULT_RETENTION_YEARS: u32 = 100;

/// A bucket's default retention rule — the `<Rule><DefaultRetention>` of ADR-002 §3.
///
/// `Days` and `Years` are mutually exclusive and one of them is required, which is why
/// they are not collapsed into a single day count here: `GET ?object-lock` has to render
/// back the element the bucket was configured with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultRetention {
    pub mode: RetentionMode,
    pub days: Option<u32>,
    pub years: Option<u32>,
}

impl DefaultRetention {
    /// The rule as a number of days. A year is 365 days, which is what AWS does.
    /// Clamped to [`MAX_DEFAULT_RETENTION_DAYS`]: the parser refuses anything larger, and
    /// a row that got past it — written before that bound existed, or by hand — must still
    /// produce a date this deployment can store rather than one that fails every write to
    /// the bucket.
    pub fn retain_days(&self) -> u32 {
        self.days
            .or_else(|| self.years.map(|years| years.saturating_mul(365)))
            .unwrap_or(0)
            .min(MAX_DEFAULT_RETENTION_DAYS)
    }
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

    #[test]
    fn retention_modes_round_trip_and_reject_anything_else() {
        for mode in [RetentionMode::Governance, RetentionMode::Compliance] {
            assert_eq!(RetentionMode::parse(mode.as_str()), Some(mode));
        }
        // Case matters: S3's enum is uppercase, and a lowercase value is a wrong value.
        assert_eq!(RetentionMode::parse("governance"), None);
        assert_eq!(RetentionMode::parse(""), None);
    }

    #[test]
    fn a_default_rule_in_years_is_evaluated_as_365_days_each() {
        let years = DefaultRetention {
            mode: RetentionMode::Compliance,
            days: None,
            years: Some(2),
        };
        assert_eq!(years.retain_days(), 730);
        let days = DefaultRetention {
            mode: RetentionMode::Governance,
            days: Some(30),
            years: None,
        };
        assert_eq!(days.retain_days(), 30);
    }

    #[test]
    fn a_bucket_is_unlocked_until_the_control_plane_says_otherwise() {
        // Every bucket created before ADR-002 carries exactly this, and the whole of the
        // "nothing changes for a bucket without the flag" promise rests on it.
        let lock = BucketLock::default();
        assert!(!lock.enabled);
        assert_eq!(lock.default_retention, None);
        assert_eq!(lock.max_retention_days, None);
    }
}
