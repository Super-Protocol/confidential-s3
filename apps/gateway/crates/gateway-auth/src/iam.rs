//! Service-account and bucket lookup, reduced to two traits.
//!
//! Derived from `swarm-cloud/apps/swarm-gatekeeper/src/iam/` at commit
//! `259044550e80cc04dfbc50ea46290082989e4979`, which resolved both from Redis hashes.
//! Confidential S3 keeps its control-plane state in Postgres inside the TEE
//! (ADR-001 §1, §5), so the concrete resolver is deliberately left to the crate that
//! owns the database connection; the auth path only needs these two lookups.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;

use gateway_core::GatewayError;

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
    async fn resolve_sa(&self, sa_id: &str) -> Result<Arc<ServiceAccount>, GatewayError>;
}

/// Resolves a client-facing bucket name to the internal bucket id used for routing
/// and as the policy object path.
#[async_trait]
pub trait BucketResolver: Send + Sync {
    async fn resolve_bucket(&self, bucket_name: &str) -> Result<String, GatewayError>;
}

/// In-memory implementations, for tests and for the local `--dev` wiring until the
/// Postgres-backed control plane lands.
#[derive(Debug, Default, Clone)]
pub struct InMemoryIam {
    service_accounts: HashMap<String, Arc<ServiceAccount>>,
    buckets: HashMap<String, String>,
}

impl InMemoryIam {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_service_account(mut self, sa: ServiceAccount) -> Self {
        self.service_accounts.insert(sa.id.clone(), Arc::new(sa));
        self
    }

    pub fn with_bucket(mut self, name: impl Into<String>, id: impl Into<String>) -> Self {
        self.buckets.insert(name.into(), id.into());
        self
    }
}

#[async_trait]
impl ServiceAccountStore for InMemoryIam {
    async fn resolve_sa(&self, sa_id: &str) -> Result<Arc<ServiceAccount>, GatewayError> {
        self.service_accounts
            .get(sa_id)
            .cloned()
            .ok_or_else(|| GatewayError::NotFound(format!("service account not found: {}", sa_id)))
    }
}

#[async_trait]
impl BucketResolver for InMemoryIam {
    async fn resolve_bucket(&self, bucket_name: &str) -> Result<String, GatewayError> {
        self.buckets
            .get(bucket_name)
            .cloned()
            .ok_or_else(|| GatewayError::NotFound(format!("bucket not found: {}", bucket_name)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iam() -> InMemoryIam {
        InMemoryIam::new()
            .with_service_account(ServiceAccount {
                id: "sa-1".into(),
                workspace_id: "ws-1".into(),
                salt: "salt".into(),
                enabled: true,
            })
            .with_bucket("photos", "bkt-1")
    }

    #[tokio::test]
    async fn resolves_known_entities() {
        let iam = iam();
        assert_eq!(iam.resolve_sa("sa-1").await.unwrap().workspace_id, "ws-1");
        assert_eq!(iam.resolve_bucket("photos").await.unwrap(), "bkt-1");
    }

    #[tokio::test]
    async fn unknown_entities_are_not_found() {
        let iam = iam();
        assert!(matches!(
            iam.resolve_sa("sa-nope").await,
            Err(GatewayError::NotFound(_))
        ));
        assert!(matches!(
            iam.resolve_bucket("nope").await,
            Err(GatewayError::NotFound(_))
        ));
    }
}
