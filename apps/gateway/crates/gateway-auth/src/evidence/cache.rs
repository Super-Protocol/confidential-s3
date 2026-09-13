//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/auth/evidence/cache.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: the Redis L2 tier is gone. Confidential S3 runs a single
//! gateway process next to its Postgres inside the confidential environment (ADR-001 §1),
//! so a shared evidence tier buys nothing and would put attestation documents outside
//! the TEE. What remains is the in-process moka cache and the fetch-on-miss path.

use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};

use gateway_core::{Evidence, GatewayError};

use super::client::EvidenceClient;

/// In-process evidence cache in front of an [`EvidenceClient`].
///
/// The TTL is what bounds how long a revoked attestation stays usable — see ADR-001's
/// open question 4 on revocation semantics.
pub struct EvidenceCache {
    entries: moka::future::Cache<String, Evidence>,
    client: Arc<dyn EvidenceClient>,
}

impl EvidenceCache {
    pub fn new(client: Arc<dyn EvidenceClient>, ttl: Duration, max_capacity: u64) -> Self {
        Self {
            entries: moka::future::Cache::builder()
                .time_to_live(ttl)
                .max_capacity(max_capacity)
                .build(),
            client,
        }
    }

    /// Return the evidence for `token`, fetching it on a miss.
    ///
    /// The cache key is a SHA-256 over the token *and the service it is dereferenced
    /// against*, never the token itself, so a heap dump of the gateway does not hand out
    /// usable credentials. The source is part of the key because it is caller-supplied:
    /// keyed on the token alone, one caller naming their own evidence service would
    /// decide what document another caller presenting the same token gets back.
    pub async fn get_or_fetch(
        &self,
        token: &str,
        source: Option<&str>,
    ) -> Result<Evidence, GatewayError> {
        let key = cache_key(token, source);
        let hash = token_hash(token);

        if let Some(evidence) = self.entries.get(&key).await {
            tracing::trace!(hash = %hash, "evidence cache hit");
            return Ok(evidence);
        }

        tracing::debug!(hash = %hash, "evidence cache miss, fetching from service");
        let data = self.client.fetch(token, source).await?;
        let evidence = Evidence { data, hash };
        self.entries.insert(key, evidence.clone()).await;

        Ok(evidence)
    }

    /// Drop every cached document — used when a policy or service account changes and
    /// stale evidence must not outlive it.
    pub fn invalidate_all(&self) {
        self.entries.invalidate_all();
    }
}

/// SHA-256 hex digest of an evidence token. Travels with the document as its identity.
fn token_hash(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// The cache key: token and source together, so two callers naming different evidence
/// services never share an entry. Length-prefixed, so `("ab", "c")` and `("a", "bc")`
/// are different keys.
fn cache_key(token: &str, source: Option<&str>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.len().to_le_bytes());
    hasher.update(token.as_bytes());
    hasher.update(source.unwrap_or("").as_bytes());
    format!("{:x}", hasher.finalize())
}

impl std::fmt::Debug for EvidenceCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvidenceCache")
            .field("entry_count", &self.entries.entry_count())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;

    use super::*;

    struct CountingClient {
        calls: AtomicUsize,
        fail: bool,
    }

    impl CountingClient {
        fn new(fail: bool) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                fail,
            })
        }
    }

    #[async_trait]
    impl EvidenceClient for CountingClient {
        async fn fetch(
            &self,
            token: &str,
            _source: Option<&str>,
        ) -> Result<serde_json::Value, GatewayError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(GatewayError::Auth("evidence token not found".into()));
            }
            Ok(serde_json::json!({ "token": token, "evidenceDigest": "sha256:abc" }))
        }
    }

    #[tokio::test]
    async fn a_second_lookup_of_the_same_token_is_served_from_cache() {
        let client = CountingClient::new(false);
        let cache = EvidenceCache::new(client.clone(), Duration::from_secs(60), 100);

        let first = cache.get_or_fetch("tok", None).await.unwrap();
        let second = cache.get_or_fetch("tok", None).await.unwrap();

        assert_eq!(first.data, second.data);
        assert_eq!(first.hash, second.hash);
        assert_eq!(client.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn distinct_tokens_do_not_share_an_entry() {
        let client = CountingClient::new(false);
        let cache = EvidenceCache::new(client.clone(), Duration::from_secs(60), 100);

        let a = cache.get_or_fetch("tok-a", None).await.unwrap();
        let b = cache.get_or_fetch("tok-b", None).await.unwrap();

        assert_ne!(a.hash, b.hash);
        assert_eq!(client.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn the_cache_key_is_a_digest_not_the_token() {
        let client = CountingClient::new(false);
        let cache = EvidenceCache::new(client, Duration::from_secs(60), 100);

        let evidence = cache
            .get_or_fetch("super-secret-token", None)
            .await
            .unwrap();
        assert_eq!(evidence.hash.len(), 64);
        assert!(!evidence.hash.contains("super-secret-token"));
    }

    #[tokio::test]
    async fn the_same_token_against_a_different_service_is_a_different_entry() {
        // `evidence_source` is caller-supplied. Keyed on the token alone, a caller
        // pointing at their own service would fill the entry every other caller
        // presenting that token then reads.
        let client = CountingClient::new(false);
        let cache = EvidenceCache::new(client.clone(), Duration::from_secs(60), 100);

        cache
            .get_or_fetch("tok", Some("https://evidence.example/{token}"))
            .await
            .unwrap();
        cache
            .get_or_fetch("tok", Some("https://evil.example/{token}"))
            .await
            .unwrap();

        assert_eq!(client.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_failed_fetch_is_not_cached() {
        let client = CountingClient::new(true);
        let cache = EvidenceCache::new(client.clone(), Duration::from_secs(60), 100);

        assert!(cache.get_or_fetch("tok", None).await.is_err());
        assert!(cache.get_or_fetch("tok", None).await.is_err());
        assert_eq!(client.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn invalidate_all_forces_a_refetch() {
        let client = CountingClient::new(false);
        let cache = EvidenceCache::new(client.clone(), Duration::from_secs(60), 100);

        cache.get_or_fetch("tok", None).await.unwrap();
        // moka invalidates entries written strictly before the call; sleep past its
        // clock granularity so the assertion does not race the insert.
        tokio::time::sleep(Duration::from_millis(10)).await;
        cache.invalidate_all();
        cache.get_or_fetch("tok", None).await.unwrap();

        assert_eq!(client.calls.load(Ordering::SeqCst), 2);
    }
}
