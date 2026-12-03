//! Which storage backend a bucket's bytes live on.
//!
//! Derived from the Redis `backend:<bucket_id>` lookup in
//! `swarm-cloud/apps/swarm-gatekeeper/src/proxy/s3_resign.rs` at commit
//! `259044550e80cc04dfbc50ea46290082989e4979`. Confidential S3 keeps bucket records in
//! Postgres (ADR-001 §1), so what arrives here is already a resolved [`Bucket`] and the
//! only question left is which endpoint and credentials serve it.
//!
//! Two answers, per ADR-001 §3: the built-in engine for an `internal` bucket, and the
//! back storage its workspace admin registered for an `external` or `external_encrypted`
//! one. The two external modes route identically — same endpoint, same credential, same
//! bucket. What differs is what is written there, which is [`crate::encrypted`]'s job,
//! not this module's.

use std::sync::Arc;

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

/// An S3 endpoint a workspace admin registered, with its credentials already opened.
///
/// This is the one place in the gateway where another tenant's cloud credential exists
/// in the clear. It is never logged, never rendered into an error, and never reaches the
/// client: the caller authenticates to the gateway with its own key and the gateway
/// authenticates to the backend with this one.
#[derive(Clone, PartialEq, Eq)]
pub struct BackStorage {
    /// Base URL, e.g. `https://s3.eu-central-1.amazonaws.com`.
    pub endpoint: String,
    pub region: String,
    /// `false` addresses the backend as `https://<bucket>.<host>/<key>`, which is what
    /// AWS S3 prefers; `true` keeps the bucket in the path, which is what MinIO, Garage
    /// and most S3-compatible services want.
    pub force_path_style: bool,
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl std::fmt::Debug for BackStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackStorage")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("force_path_style", &self.force_path_style)
            .field("access_key_id", &"<redacted>")
            .field("secret_access_key", &"<redacted>")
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
    /// See [`BackStorage::force_path_style`]. Always true for the internal engine.
    pub force_path_style: bool,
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
            .field("force_path_style", &self.force_path_style)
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

/// The registered back storage a bucket's bytes live on, credentials opened.
///
/// Implemented by the control-plane store, which reads the sealed credentials out of
/// `gateway_buckets` and unseals them with the app master key.
#[async_trait]
pub trait BackStorageStore: Send + Sync {
    async fn resolve_back_storage(&self, bucket_id: &str)
        -> Result<Arc<BackStorage>, GatewayError>;
}

/// Resolves a bucket to its backend.
#[async_trait]
pub trait BackendResolver: Send + Sync {
    async fn resolve_backend(&self, bucket: &Bucket) -> Result<ResolvedBackend, GatewayError>;
}

/// The routing of ADR-001 §3: internal buckets to the built-in engine, both external
/// modes to the back storage their workspace registered.
///
/// Routing an `external_encrypted` bucket does not make it servable by the re-sign path —
/// [`ResolvedBackend::is_resignable`] still says no, and that is what stops a tenant's
/// bytes reaching their backend in the clear.
pub struct ControlPlaneBackendResolver {
    engine: InternalEngine,
    storages: Arc<dyn BackStorageStore>,
}

impl std::fmt::Debug for ControlPlaneBackendResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlPlaneBackendResolver")
            .field("engine", &self.engine)
            .finish_non_exhaustive()
    }
}

impl ControlPlaneBackendResolver {
    pub fn new(engine: InternalEngine, storages: Arc<dyn BackStorageStore>) -> Self {
        Self { engine, storages }
    }

    /// The backend a given internal bucket maps to.
    pub fn internal_backend_for(&self, bucket_id: &str) -> ResolvedBackend {
        ResolvedBackend {
            mode: BucketMode::Internal,
            endpoint: self.engine.endpoint.clone(),
            // The internal id, not the client-facing name: two workspaces may both call
            // a bucket `photos`, and they must not collide in the engine.
            bucket: bucket_id.to_string(),
            access_key: self.engine.access_key.clone(),
            secret_key: self.engine.secret_key.clone(),
            region: self.engine.region.clone(),
            force_path_style: true,
        }
    }

    async fn external_backend_for(&self, bucket: &Bucket) -> Result<ResolvedBackend, GatewayError> {
        // The schema requires both for an external bucket; the gateway does not assume
        // the constraint was applied, because serving the request without them would
        // mean guessing which bucket on the backend the caller meant.
        let backend_bucket = bucket.backend_bucket.as_deref().ok_or_else(|| {
            GatewayError::Backend(format!(
                "bucket '{}' is external but names no bucket on its backend",
                bucket.id
            ))
        })?;

        let storage = self.storages.resolve_back_storage(&bucket.id).await?;

        Ok(ResolvedBackend {
            mode: bucket.mode,
            endpoint: storage.endpoint.clone(),
            bucket: backend_bucket.to_string(),
            access_key: storage.access_key_id.clone(),
            secret_key: storage.secret_access_key.clone(),
            region: storage.region.clone(),
            force_path_style: storage.force_path_style,
        })
    }
}

#[async_trait]
impl BackendResolver for ControlPlaneBackendResolver {
    async fn resolve_backend(&self, bucket: &Bucket) -> Result<ResolvedBackend, GatewayError> {
        match bucket.mode {
            BucketMode::Internal => Ok(self.internal_backend_for(&bucket.id)),
            BucketMode::External | BucketMode::ExternalEncrypted => {
                self.external_backend_for(bucket).await
            }
        }
    }
}

/// A back-storage store held in memory, for tests and for a gateway configured with no
/// control-plane connection.
#[derive(Debug, Default)]
pub struct InMemoryBackStorages {
    by_bucket: std::collections::HashMap<String, Arc<BackStorage>>,
}

impl InMemoryBackStorages {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_bucket(mut self, bucket_id: &str, storage: BackStorage) -> Self {
        self.by_bucket
            .insert(bucket_id.to_string(), Arc::new(storage));
        self
    }
}

#[async_trait]
impl BackStorageStore for InMemoryBackStorages {
    async fn resolve_back_storage(
        &self,
        bucket_id: &str,
    ) -> Result<Arc<BackStorage>, GatewayError> {
        self.by_bucket.get(bucket_id).cloned().ok_or_else(|| {
            GatewayError::Backend(format!(
                "bucket '{}' has no registered back storage",
                bucket_id
            ))
        })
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

    fn storage() -> BackStorage {
        BackStorage {
            endpoint: "https://s3.eu-central-1.amazonaws.com".into(),
            region: "eu-central-1".into(),
            force_path_style: false,
            access_key_id: "AKIAEXAMPLE".into(),
            secret_access_key: "backend-secret".into(),
        }
    }

    fn bucket(mode: BucketMode) -> Bucket {
        Bucket {
            id: "bkt-1".into(),
            name: "photos".into(),
            workspace_id: "ws-1".into(),
            mode,
            back_storage_id: match mode {
                BucketMode::Internal => None,
                _ => Some("bs-1".into()),
            },
            backend_bucket: match mode {
                BucketMode::Internal => None,
                _ => Some("their-bucket".into()),
            },
            created_at: "2026-09-11T12:00:00.000Z".into(),
            lock: Default::default(),
        }
    }

    fn resolver() -> ControlPlaneBackendResolver {
        ControlPlaneBackendResolver::new(
            engine(),
            Arc::new(InMemoryBackStorages::new().with_bucket("bkt-1", storage())),
        )
    }

    #[tokio::test]
    async fn an_internal_bucket_is_addressed_by_its_id_in_the_engine() {
        let backend = resolver()
            .resolve_backend(&bucket(BucketMode::Internal))
            .await
            .unwrap();
        // Not "photos": another workspace may have a bucket of the same name.
        assert_eq!(backend.bucket, "bkt-1");
        assert_eq!(backend.endpoint, "http://garage:3900");
        assert_eq!(backend.access_key, "GK0000");
        assert!(backend.force_path_style);
        assert!(backend.is_resignable());
    }

    #[tokio::test]
    async fn an_external_bucket_is_addressed_by_its_name_on_the_registered_backend() {
        let backend = resolver()
            .resolve_backend(&bucket(BucketMode::External))
            .await
            .unwrap();

        // The backend's own name for it, not the gateway's id and not the client's name:
        // external mode exists to serve a bucket that already has content in it.
        assert_eq!(backend.bucket, "their-bucket");
        assert_eq!(backend.endpoint, "https://s3.eu-central-1.amazonaws.com");
        assert_eq!(backend.region, "eu-central-1");
        assert_eq!(backend.access_key, "AKIAEXAMPLE");
        assert_eq!(backend.secret_key, "backend-secret");
        assert!(!backend.force_path_style);
        assert!(backend.is_resignable());
    }

    #[tokio::test]
    async fn an_external_bucket_never_falls_back_to_the_internal_engine() {
        // No registered storage for this bucket. Answering from the engine instead would
        // silently write one tenant's external bucket into shared internal storage.
        let resolver =
            ControlPlaneBackendResolver::new(engine(), Arc::new(InMemoryBackStorages::new()));
        let err = resolver
            .resolve_backend(&bucket(BucketMode::External))
            .await
            .unwrap_err();

        assert!(matches!(err, GatewayError::Backend(_)), "{err:?}");
    }

    #[tokio::test]
    async fn an_external_bucket_with_no_backend_bucket_is_refused_rather_than_guessed() {
        let mut external = bucket(BucketMode::External);
        external.backend_bucket = None;

        let err = resolver().resolve_backend(&external).await.unwrap_err();
        assert!(matches!(err, GatewayError::Backend(_)), "{err:?}");
    }

    #[tokio::test]
    async fn an_encrypted_bucket_routes_to_its_backend_but_is_never_resignable() {
        // Same endpoint and credential as a plain external bucket — the ciphertext has
        // to reach the same place. What must not happen is the re-sign path serving it,
        // which would put the tenant's bytes there unencrypted.
        let backend = resolver()
            .resolve_backend(&bucket(BucketMode::ExternalEncrypted))
            .await
            .unwrap();

        assert_eq!(backend.bucket, "their-bucket");
        assert_eq!(backend.endpoint, "https://s3.eu-central-1.amazonaws.com");
        assert!(!backend.is_resignable());
    }

    #[tokio::test]
    async fn an_encrypted_bucket_with_no_registered_backend_is_refused() {
        let resolver =
            ControlPlaneBackendResolver::new(engine(), Arc::new(InMemoryBackStorages::new()));
        let err = resolver
            .resolve_backend(&bucket(BucketMode::ExternalEncrypted))
            .await
            .unwrap_err();

        assert!(matches!(err, GatewayError::Backend(_)), "{err:?}");
    }

    #[test]
    fn only_the_unencrypted_modes_are_resignable() {
        let mut backend = resolver().internal_backend_for("bkt-1");
        assert!(backend.is_resignable());
        backend.mode = BucketMode::External;
        assert!(backend.is_resignable());
        backend.mode = BucketMode::ExternalEncrypted;
        assert!(!backend.is_resignable());
    }

    #[tokio::test]
    async fn no_backend_credential_ever_reaches_a_debug_log() {
        let resolver = resolver();

        let internal = format!("{:?}", resolver.internal_backend_for("b"));
        assert!(!internal.contains("super-secret"), "{internal}");
        assert!(!internal.contains("GK0000"), "{internal}");
        assert!(internal.contains("<redacted>"));

        let external = format!(
            "{:?}",
            resolver
                .resolve_backend(&bucket(BucketMode::External))
                .await
                .unwrap()
        );
        assert!(!external.contains("backend-secret"), "{external}");
        assert!(!external.contains("AKIAEXAMPLE"), "{external}");

        assert!(!format!("{:?}", engine()).contains("super-secret"));
        assert!(!format!("{:?}", storage()).contains("backend-secret"));
        // The resolver itself is logged at startup and holds both.
        let rendered = format!("{:?}", resolver);
        assert!(!rendered.contains("super-secret"), "{rendered}");
    }
}
