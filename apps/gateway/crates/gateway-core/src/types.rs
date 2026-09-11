//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/auth/common/types.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: none beyond module placement.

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
