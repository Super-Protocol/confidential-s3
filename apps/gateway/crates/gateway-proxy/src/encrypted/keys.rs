//! Where the gateway gets a bucket's KEK.
//!
//! Kept behind a trait, and resolved separately from the bucket record, for the same
//! reason the back-storage credential is: the [`Bucket`](gateway_core::Bucket) the rest
//! of the data plane passes around carries no key material at all, and only the code
//! actually sealing or opening bytes ever holds one.

use std::sync::Arc;

use async_trait::async_trait;

use gateway_core::GatewayError;
use gateway_crypto::BucketKek;

/// The bucket KEK the control plane stored, opened with the app master key.
#[async_trait]
pub trait BucketKeyStore: Send + Sync {
    async fn resolve_bucket_kek(&self, bucket_id: &str) -> Result<Arc<BucketKek>, GatewayError>;
}

/// A KEK store held in memory, for tests.
#[derive(Debug, Default)]
pub struct InMemoryBucketKeys {
    by_bucket: std::collections::HashMap<String, Arc<BucketKek>>,
}

impl InMemoryBucketKeys {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_bucket(mut self, bucket_id: &str, kek: BucketKek) -> Self {
        self.by_bucket.insert(bucket_id.to_string(), Arc::new(kek));
        self
    }
}

#[async_trait]
impl BucketKeyStore for InMemoryBucketKeys {
    async fn resolve_bucket_kek(&self, bucket_id: &str) -> Result<Arc<BucketKek>, GatewayError> {
        self.by_bucket.get(bucket_id).cloned().ok_or_else(|| {
            // An encrypted bucket with no KEK cannot be served at all: its objects were
            // sealed under a key this deployment no longer has. Refusing is the only
            // honest answer — the schema's CHECK makes it impossible to create one.
            GatewayError::Backend(format!(
                "bucket '{}' is external-encrypted but has no key",
                bucket_id
            ))
        })
    }
}
