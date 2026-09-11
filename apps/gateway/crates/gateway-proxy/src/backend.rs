//! Which storage backend a bucket's bytes live on.
//!
//! Derived from the Redis `backend:<bucket_id>` lookup in
//! `swarm-cloud/apps/swarm-gatekeeper/src/proxy/s3_resign.rs` at commit
//! `259044550e80cc04dfbc50ea46290082989e4979`. Confidential S3 keeps bucket records in
//! Postgres (ADR-001 §1), so resolution is a trait; the proxy only needs the answer.

use std::collections::HashMap;

use async_trait::async_trait;

use gateway_core::GatewayError;

/// Bucket mode, per ADR-001 §3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BucketMode {
    /// Bytes live in the built-in engine (Garage), never leaving the environment.
    Internal,
    /// Bytes are proxied as-is to a registered external backend.
    External,
    /// Bytes are envelope-encrypted before they reach the external backend.
    ///
    /// Not served by the re-sign path: it needs the object index and the chunked
    /// AES-256-GCM layer, which are not part of this stage.
    ExternalEncrypted,
}

/// Everything the proxy needs to talk to a bucket's backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBackend {
    pub mode: BucketMode,
    /// Base URL of the backend, e.g. `http://garage:3900`.
    pub endpoint: String,
    /// Bucket name on the backend — not necessarily the name the client used.
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
}

impl ResolvedBackend {
    /// True when the re-sign data path can serve this bucket as-is.
    pub fn is_resignable(&self) -> bool {
        matches!(self.mode, BucketMode::Internal | BucketMode::External)
    }
}

/// Resolves an internal bucket id to its backend.
#[async_trait]
pub trait BackendResolver: Send + Sync {
    async fn resolve_backend(&self, bucket_id: &str) -> Result<ResolvedBackend, GatewayError>;
}

/// In-memory resolver for tests and local development.
#[derive(Debug, Default, Clone)]
pub struct InMemoryBackendResolver {
    backends: HashMap<String, ResolvedBackend>,
}

impl InMemoryBackendResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_backend(mut self, bucket_id: impl Into<String>, backend: ResolvedBackend) -> Self {
        self.backends.insert(bucket_id.into(), backend);
        self
    }
}

#[async_trait]
impl BackendResolver for InMemoryBackendResolver {
    async fn resolve_backend(&self, bucket_id: &str) -> Result<ResolvedBackend, GatewayError> {
        self.backends
            .get(bucket_id)
            .cloned()
            .ok_or_else(|| GatewayError::Backend(format!("no backend for bucket {}", bucket_id)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backend(mode: BucketMode) -> ResolvedBackend {
        ResolvedBackend {
            mode,
            endpoint: "http://garage:3900".into(),
            bucket: "bkt-1".into(),
            access_key: "key".into(),
            secret_key: "secret".into(),
            region: "us-east-1".into(),
        }
    }

    #[tokio::test]
    async fn an_unregistered_bucket_is_a_backend_error() {
        let resolver = InMemoryBackendResolver::new();
        assert!(matches!(
            resolver.resolve_backend("bkt-1").await,
            Err(GatewayError::Backend(_))
        ));
    }

    #[tokio::test]
    async fn a_registered_bucket_resolves() {
        let resolver =
            InMemoryBackendResolver::new().with_backend("bkt-1", backend(BucketMode::Internal));
        assert_eq!(
            resolver.resolve_backend("bkt-1").await.unwrap(),
            backend(BucketMode::Internal)
        );
    }

    #[test]
    fn only_the_unencrypted_modes_are_resignable() {
        assert!(backend(BucketMode::Internal).is_resignable());
        assert!(backend(BucketMode::External).is_resignable());
        assert!(!backend(BucketMode::ExternalEncrypted).is_resignable());
    }
}
