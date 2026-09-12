//! Which storage backend a bucket's bytes live on.
//!
//! Derived from the Redis `backend:<bucket_id>` lookup in
//! `swarm-cloud/apps/swarm-gatekeeper/src/proxy/s3_resign.rs` at commit
//! `259044550e80cc04dfbc50ea46290082989e4979`. Confidential S3 keeps bucket records in
//! Postgres (ADR-001 §1), so what arrives here is already a resolved [`Bucket`] and the
//! only question left is which endpoint and credentials serve it.

use async_trait::async_trait;

use gateway_core::{Bucket, BucketMode, GatewayError};

/// The built-in engine (Garage) that backs every internal bucket.
///
/// One engine, one credential, all internal buckets. Its S3 port is never exposed
/// outside the environment (ADR-001 §4) — the gateway is the only thing that speaks to
/// it, which is why a single deployment-wide key is enough: tenant isolation is enforced
/// here, before a request ever reaches it.
#[derive(Clone, PartialEq, Eq)]
pub struct InternalEngine {
    /// Base URL, e.g. `http://garage:3900`.
    pub endpoint: String,
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
}

impl std::fmt::Debug for InternalEngine {
    /// Redacted: this struct ends up in config dumps and error contexts, and the engine
    /// credential is the one thing that reads every tenant's bytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InternalEngine")
            .field("endpoint", &self.endpoint)
            .field("access_key", &"<redacted>")
            .field("secret_key", &"<redacted>")
            .field("region", &self.region)
            .finish()
    }
}

/// Everything the proxy needs to talk to a bucket's backend.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedBackend {
    pub mode: BucketMode,
    /// Base URL of the backend, e.g. `http://garage:3900`.
    pub endpoint: String,
    /// Bucket name on the backend — not the name the client used.
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
}

impl std::fmt::Debug for ResolvedBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedBackend")
            .field("mode", &self.mode)
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("access_key", &"<redacted>")
            .field("secret_key", &"<redacted>")
            .field("region", &self.region)
            .finish()
    }
}

impl ResolvedBackend {
    /// True when the re-sign data path can serve this bucket as-is.
    ///
    /// `external_encrypted` cannot: its bytes and object names are ciphertext, which
    /// needs the object index and the chunked AES-256-GCM layer.
    pub fn is_resignable(&self) -> bool {
        matches!(self.mode, BucketMode::Internal | BucketMode::External)
    }
}

/// Resolves a bucket to its backend.
#[async_trait]
pub trait BackendResolver: Send + Sync {
    async fn resolve_backend(&self, bucket: &Bucket) -> Result<ResolvedBackend, GatewayError>;
}

/// The stage-2 resolver: internal buckets only.
///
/// External modes route to a workspace-registered back storage whose credentials are
/// held encrypted by the control plane; that is stage 3 (SUP-120/SUP-121). Until then
/// they are refused explicitly rather than falling through to the internal engine, which
/// would silently write one tenant's external bucket into shared internal storage.
#[derive(Debug, Clone)]
pub struct InternalBackendResolver {
    engine: InternalEngine,
}

impl InternalBackendResolver {
    pub fn new(engine: InternalEngine) -> Self {
        Self { engine }
    }

    /// The backend a given internal bucket maps to.
    pub fn backend_for(&self, bucket_id: &str) -> ResolvedBackend {
        ResolvedBackend {
            mode: BucketMode::Internal,
            endpoint: self.engine.endpoint.clone(),
            // The internal id, not the client-facing name: two workspaces may both call
            // a bucket `photos`, and they must not collide in the engine.
            bucket: bucket_id.to_string(),
            access_key: self.engine.access_key.clone(),
            secret_key: self.engine.secret_key.clone(),
            region: self.engine.region.clone(),
        }
    }
}

#[async_trait]
impl BackendResolver for InternalBackendResolver {
    async fn resolve_backend(&self, bucket: &Bucket) -> Result<ResolvedBackend, GatewayError> {
        match bucket.mode {
            BucketMode::Internal => Ok(self.backend_for(&bucket.id)),
            mode => Err(GatewayError::NotImplemented(format!(
                "bucket mode '{}' is not served yet",
                mode
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine() -> InternalEngine {
        InternalEngine {
            endpoint: "http://garage:3900".into(),
            access_key: "GK0000".into(),
            secret_key: "super-secret".into(),
            region: "garage".into(),
        }
    }

    fn bucket(mode: BucketMode) -> Bucket {
        Bucket {
            id: "bkt-1".into(),
            name: "photos".into(),
            workspace_id: "ws-1".into(),
            mode,
            back_storage_id: None,
            backend_bucket: None,
            created_at: "2026-09-11T12:00:00.000Z".into(),
        }
    }

    #[tokio::test]
    async fn an_internal_bucket_is_addressed_by_its_id_in_the_engine() {
        let resolver = InternalBackendResolver::new(engine());
        let backend = resolver
            .resolve_backend(&bucket(BucketMode::Internal))
            .await
            .unwrap();
        // Not "photos": another workspace may have a bucket of the same name.
        assert_eq!(backend.bucket, "bkt-1");
        assert_eq!(backend.endpoint, "http://garage:3900");
        assert!(backend.is_resignable());
    }

    #[tokio::test]
    async fn external_modes_are_refused_rather_than_served_from_internal_storage() {
        let resolver = InternalBackendResolver::new(engine());
        for mode in [BucketMode::External, BucketMode::ExternalEncrypted] {
            let err = resolver.resolve_backend(&bucket(mode)).await.unwrap_err();
            assert!(matches!(err, GatewayError::NotImplemented(_)), "{err:?}");
        }
    }

    #[test]
    fn only_the_unencrypted_modes_are_resignable() {
        let resolver = InternalBackendResolver::new(engine());
        let mut backend = resolver.backend_for("bkt-1");
        assert!(backend.is_resignable());
        backend.mode = BucketMode::External;
        assert!(backend.is_resignable());
        backend.mode = BucketMode::ExternalEncrypted;
        assert!(!backend.is_resignable());
    }

    #[test]
    fn backend_credentials_never_reach_a_debug_log() {
        let rendered = format!(
            "{:?}",
            InternalBackendResolver::new(engine()).backend_for("b")
        );
        assert!(!rendered.contains("super-secret"), "{rendered}");
        assert!(!rendered.contains("GK0000"), "{rendered}");
        assert!(rendered.contains("<redacted>"));
        assert!(!format!("{:?}", engine()).contains("super-secret"));
    }
}
