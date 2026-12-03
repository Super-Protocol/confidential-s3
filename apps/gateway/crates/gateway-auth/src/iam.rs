//! What the data plane reads out of the control plane, reduced to two traits.
//!
//! Derived from `swarm-cloud/apps/swarm-gatekeeper/src/iam/` at commit
//! `259044550e80cc04dfbc50ea46290082989e4979`, which resolved identities from Redis
//! hashes. Confidential S3 keeps its control-plane state in Postgres inside the TEE
//! (ADR-001 §1, §5), so the concrete stores live in `gateway-store`; the auth path only
//! needs these lookups.
//!
//! There is deliberately no "grants" trait. A service account's per-bucket grants reach
//! the gateway already shaped as policy rules, so one Rego evaluation answers both "may
//! this account touch this bucket at all" and "is this caller attested enough to" —
//! rather than two authorization mechanisms that have to be kept in agreement.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;

use gateway_core::{Bucket, GatewayError};

/// A service account as the data plane needs to see it.
///
/// `salt` is the per-SA secret the client's `secret_key` is derived from:
/// `secret_key = HMAC-SHA256(salt, access_key)` (ADR-001 §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAccount {
    pub id: String,
    pub workspace_id: String,
    pub salt: String,
    pub enabled: bool,
}

/// Resolves a service account by the id carried in the access-key envelope.
#[async_trait]
pub trait ServiceAccountStore: Send + Sync {
    /// An unknown *or disabled* account must come back as
    /// [`GatewayError::InvalidAccessKey`] — anything more specific turns the data plane
    /// into a service-account oracle.
    async fn resolve_sa(&self, sa_id: &str) -> Result<Arc<ServiceAccount>, GatewayError>;
}

/// Resolves the buckets of a workspace.
#[async_trait]
pub trait BucketStore: Send + Sync {
    /// Resolution is always workspace-scoped: the workspace comes from the authenticated
    /// account, so a credential can never address another tenant's bucket.
    async fn resolve_bucket(
        &self,
        workspace_id: &str,
        name: &str,
    ) -> Result<Arc<Bucket>, GatewayError>;

    /// Every bucket of a workspace, for `ListBuckets` to narrow by policy.
    async fn list_buckets(&self, workspace_id: &str) -> Result<Vec<Arc<Bucket>>, GatewayError>;
}

/// In-memory implementations, for unit tests.
#[derive(Debug, Default, Clone)]
pub struct InMemoryIam {
    service_accounts: HashMap<String, Arc<ServiceAccount>>,
    /// Keyed by `(workspace_id, bucket_name)`.
    buckets: HashMap<(String, String), Arc<Bucket>>,
}

impl InMemoryIam {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_service_account(mut self, sa: ServiceAccount) -> Self {
        self.service_accounts.insert(sa.id.clone(), Arc::new(sa));
        self
    }

    pub fn with_bucket(mut self, bucket: Bucket) -> Self {
        self.buckets.insert(
            (bucket.workspace_id.clone(), bucket.name.clone()),
            Arc::new(bucket),
        );
        self
    }
}

#[async_trait]
impl ServiceAccountStore for InMemoryIam {
    async fn resolve_sa(&self, sa_id: &str) -> Result<Arc<ServiceAccount>, GatewayError> {
        match self.service_accounts.get(sa_id) {
            Some(sa) if sa.enabled => Ok(sa.clone()),
            _ => Err(GatewayError::InvalidAccessKey),
        }
    }
}

#[async_trait]
impl BucketStore for InMemoryIam {
    async fn resolve_bucket(
        &self,
        workspace_id: &str,
        name: &str,
    ) -> Result<Arc<Bucket>, GatewayError> {
        self.buckets
            .get(&(workspace_id.to_string(), name.to_string()))
            .cloned()
            .ok_or_else(|| GatewayError::NoSuchBucket(name.to_string()))
    }

    async fn list_buckets(&self, workspace_id: &str) -> Result<Vec<Arc<Bucket>>, GatewayError> {
        let mut buckets: Vec<Arc<Bucket>> = self
            .buckets
            .values()
            .filter(|b| b.workspace_id == workspace_id)
            .cloned()
            .collect();
        buckets.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(buckets)
    }
}

#[cfg(test)]
mod tests {
    use gateway_core::BucketMode;

    use super::*;

    fn bucket(workspace: &str, name: &str, id: &str) -> Bucket {
        Bucket {
            id: id.into(),
            name: name.into(),
            workspace_id: workspace.into(),
            mode: BucketMode::Internal,
            back_storage_id: None,
            backend_bucket: None,
            created_at: "2026-09-11T12:00:00.000Z".into(),
            lock: Default::default(),
        }
    }

    fn iam() -> InMemoryIam {
        InMemoryIam::new()
            .with_service_account(ServiceAccount {
                id: "sa-1".into(),
                workspace_id: "ws-1".into(),
                salt: "salt".into(),
                enabled: true,
            })
            .with_service_account(ServiceAccount {
                id: "sa-off".into(),
                workspace_id: "ws-1".into(),
                salt: "salt".into(),
                enabled: false,
            })
            .with_bucket(bucket("ws-1", "photos", "bkt-1"))
            .with_bucket(bucket("ws-2", "photos", "bkt-2"))
    }

    #[tokio::test]
    async fn resolves_known_entities() {
        let iam = iam();
        assert_eq!(iam.resolve_sa("sa-1").await.unwrap().workspace_id, "ws-1");
        assert_eq!(
            iam.resolve_bucket("ws-1", "photos").await.unwrap().id,
            "bkt-1"
        );
    }

    #[tokio::test]
    async fn a_bucket_name_resolves_inside_its_own_workspace_only() {
        let iam = iam();
        assert_eq!(
            iam.resolve_bucket("ws-1", "photos").await.unwrap().id,
            "bkt-1"
        );
        assert_eq!(
            iam.resolve_bucket("ws-2", "photos").await.unwrap().id,
            "bkt-2"
        );
        assert!(matches!(
            iam.resolve_bucket("ws-3", "photos").await,
            Err(GatewayError::NoSuchBucket(_))
        ));
    }

    #[tokio::test]
    async fn an_unknown_and_a_disabled_account_fail_identically() {
        let iam = iam();
        for sa_id in ["sa-nope", "sa-off"] {
            assert!(
                matches!(
                    iam.resolve_sa(sa_id).await,
                    Err(GatewayError::InvalidAccessKey)
                ),
                "{sa_id} should be indistinguishable from an unknown account"
            );
        }
    }

    #[tokio::test]
    async fn buckets_are_listed_per_workspace_in_name_order() {
        let iam = iam().with_bucket(bucket("ws-1", "archive", "bkt-3"));
        let names: Vec<String> = iam
            .list_buckets("ws-1")
            .await
            .unwrap()
            .iter()
            .map(|b| b.name.clone())
            .collect();
        assert_eq!(names, vec!["archive", "photos"]);
        assert!(iam.list_buckets("ws-9").await.unwrap().is_empty());
    }
}
