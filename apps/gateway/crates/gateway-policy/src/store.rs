//! Where per-service-account policy rules come from.
//!
//! Derived from `swarm-cloud/apps/swarm-gatekeeper/src/store/` at commit
//! `259044550e80cc04dfbc50ea46290082989e4979`, which read them from Redis and kept them
//! warm with a moka cache. Confidential S3 owns its rules in Postgres (ADR-001 §1), so
//! the engine depends on this trait rather than on any particular store.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use gateway_core::GatewayError;

/// One policy row, as the built-in Rego model expects to find it in `data.<package>.policies`.
///
/// `conditions` is the declarative "simple mode" of ADR-001 §8: absent means the rule
/// admits any caller; `{"evidence": "exists"}` means any attested caller; anything else
/// is a field-by-field match against the evidence document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    /// Service account id the rule belongs to.
    pub subject: String,
    /// Glob over the normalized object path, e.g. `/s3/bkt-1/*`.
    pub object: String,
    /// One of `read` / `write` / `delete` / `list`.
    pub action: String,
    /// Only `allow` is meaningful today; the model is default-deny.
    pub effect: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conditions: Option<serde_json::Value>,
}

impl PolicyRule {
    /// An unconfined grant — the default shape the console writes when a service account
    /// is given access to a bucket with no attestation requirement.
    pub fn allow(subject: &str, object: &str, action: &str) -> Self {
        Self {
            subject: subject.to_string(),
            object: object.to_string(),
            action: action.to_string(),
            effect: "allow".to_string(),
            conditions: None,
        }
    }

    /// The same grant, confined by a declarative condition set.
    pub fn with_conditions(mut self, conditions: serde_json::Value) -> Self {
        self.conditions = Some(conditions);
        self
    }
}

/// Everything the engine needs to decide for one service account, read once per request.
///
/// A request is one `load` and one evaluation. `ListBuckets` evaluates the same policy
/// once per bucket, which is why the two are separate: going back to the store for each
/// bucket would turn one listing into N lookups.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SubjectPolicy {
    /// The grants, each unconfined or carrying simple-mode `conditions`.
    pub rules: Vec<PolicyRule>,
    /// Advanced-mode confinement: the tenant's own Rego, ANDed with the built-in model.
    pub tenant_rego: Option<String>,
}

impl SubjectPolicy {
    pub fn new(rules: Vec<PolicyRule>) -> Self {
        Self {
            rules,
            tenant_rego: None,
        }
    }

    pub fn with_tenant_rego(mut self, rego: impl Into<String>) -> Self {
        self.tenant_rego = Some(rego.into());
        self
    }

    /// Whether this account asks anything of its callers (ADR-001 §8).
    ///
    /// What makes the difference between a failure to dereference an evidence token
    /// being a denial and being irrelevant: an unconfined account is an ordinary S3
    /// credential, and an evidence service it never consults must not be able to take
    /// it down.
    pub fn is_confined(&self) -> bool {
        self.tenant_rego.is_some() || self.rules.iter().any(|rule| rule.conditions.is_some())
    }
}

/// Loads the policy that applies to one subject.
#[async_trait]
pub trait PolicyStore: Send + Sync {
    async fn rules_for_subject(&self, subject: &str) -> Result<Vec<PolicyRule>, GatewayError>;

    /// The tenant's own Rego module, when the account is confined in advanced mode.
    ///
    /// Defaulted to `None`: simple mode travels with the rules as `conditions`, so a
    /// store that only knows about grants is a complete store.
    async fn tenant_rego(&self, _subject: &str) -> Result<Option<String>, GatewayError> {
        Ok(None)
    }
}

/// In-memory store for tests and local development.
#[derive(Debug, Default, Clone)]
pub struct InMemoryPolicyStore {
    rules: Vec<PolicyRule>,
    tenant_rego: Option<String>,
}

impl InMemoryPolicyStore {
    pub fn new(rules: Vec<PolicyRule>) -> Self {
        Self {
            rules,
            tenant_rego: None,
        }
    }

    /// Confine every subject in this store in advanced mode. Tests only — a real store
    /// reads the module the tenant saved for one account.
    pub fn with_tenant_rego(mut self, rego: impl Into<String>) -> Self {
        self.tenant_rego = Some(rego.into());
        self
    }
}

#[async_trait]
impl PolicyStore for InMemoryPolicyStore {
    async fn rules_for_subject(&self, subject: &str) -> Result<Vec<PolicyRule>, GatewayError> {
        Ok(self
            .rules
            .iter()
            .filter(|r| r.subject == subject)
            .cloned()
            .collect())
    }

    async fn tenant_rego(&self, _subject: &str) -> Result<Option<String>, GatewayError> {
        Ok(self.tenant_rego.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rules_are_scoped_to_their_subject() {
        let store = InMemoryPolicyStore::new(vec![
            PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read"),
            PolicyRule::allow("sa-2", "/s3/bkt-1/*", "read"),
        ]);
        assert_eq!(store.rules_for_subject("sa-1").await.unwrap().len(), 1);
        assert!(store.rules_for_subject("sa-3").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_store_that_only_knows_grants_reports_no_tenant_module() {
        let store = InMemoryPolicyStore::new(vec![PolicyRule::allow("sa-1", "/s3/b/**", "read")]);
        assert_eq!(store.tenant_rego("sa-1").await.unwrap(), None);
    }

    #[test]
    fn confinement_is_whatever_asks_something_of_the_caller() {
        let unconfined = SubjectPolicy::new(vec![PolicyRule::allow("sa-1", "/s3/b/**", "read")]);
        assert!(!unconfined.is_confined());

        let simple = SubjectPolicy::new(vec![PolicyRule::allow("sa-1", "/s3/b/**", "read")
            .with_conditions(serde_json::json!({ "evidence": "exists" }))]);
        assert!(simple.is_confined());

        // One confined grant confines the account: the evidence a rule asks for has to
        // be resolvable whichever bucket the request is for.
        let mixed = SubjectPolicy::new(vec![
            PolicyRule::allow("sa-1", "/s3/b/**", "read"),
            PolicyRule::allow("sa-1", "/s3/c/**", "read")
                .with_conditions(serde_json::json!({ "evidence": "exists" })),
        ]);
        assert!(mixed.is_confined());

        let advanced = SubjectPolicy::new(vec![]).with_tenant_rego("package sa_policy");
        assert!(advanced.is_confined());
    }

    #[test]
    fn conditions_are_omitted_from_the_serialized_rule_when_absent() {
        let json = serde_json::to_value(PolicyRule::allow("sa-1", "/s3/b/*", "read")).unwrap();
        assert!(json.get("conditions").is_none());

        let confined = serde_json::to_value(
            PolicyRule::allow("sa-1", "/s3/b/*", "read")
                .with_conditions(serde_json::json!({ "evidence": "exists" })),
        )
        .unwrap();
        assert_eq!(confined["conditions"]["evidence"], "exists");
    }
}
