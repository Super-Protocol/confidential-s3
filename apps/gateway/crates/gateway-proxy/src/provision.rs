//! Making sure an internal bucket exists in the engine before bytes are sent to it.
//!
//! ADR-001 §3 says internal mode is "always available, no registration needed": creating
//! a bucket in the control plane is all a user does. Something still has to create the
//! matching bucket inside Garage, and the gateway is the only component that may speak
//! to it (§4). So the gateway does it — lazily, on the first request that touches the
//! bucket, and then remembers.
//!
//! `CreateBucket` is idempotent for our purposes: the engine answers 409 when the bucket
//! is already there, which is success as far as this is concerned.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use http::StatusCode;
use moka::future::Cache;

use gateway_auth::sigv4::signature::{sign_s3_request, SigningParams};
use gateway_core::GatewayError;

use crate::backend::ResolvedBackend;
use crate::forwarder::forward_streaming;

/// SHA-256 of the empty string — the payload hash of a body-less request.
const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Remembers which internal buckets have been created in the engine.
pub struct BucketProvisioner {
    /// Entries expire so that a bucket deleted out from under the gateway is recreated
    /// rather than assumed forever; the TTL is long because the common case is a hit.
    ensured: Cache<String, ()>,
}

impl BucketProvisioner {
    pub fn new(ttl: Duration, max_entries: u64) -> Self {
        Self {
            ensured: Cache::builder()
                .time_to_live(ttl)
                .max_capacity(max_entries)
                .build(),
        }
    }

    /// Ensure `backend.bucket` exists in the engine.
    ///
    /// Concurrent callers for the same bucket collapse into one request, and a failure
    /// is not cached — the next request tries again.
    pub async fn ensure(&self, backend: &ResolvedBackend) -> Result<(), GatewayError> {
        let backend = backend.clone();
        self.ensured
            .try_get_with(backend.bucket.clone(), async move {
                create_bucket(&backend).await
            })
            .await
            .map_err(|err: Arc<GatewayError>| {
                GatewayError::Backend(format!("could not provision internal bucket: {}", err))
            })
    }
}

impl std::fmt::Debug for BucketProvisioner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BucketProvisioner")
            .field("ensured", &self.ensured.entry_count())
            .finish()
    }
}

async fn create_bucket(backend: &ResolvedBackend) -> Result<(), GatewayError> {
    let path = format!("/{}", backend.bucket);
    let uri: http::Uri = format!("{}{}", backend.endpoint.trim_end_matches('/'), path)
        .parse()
        .map_err(|e| GatewayError::Backend(format!("invalid engine endpoint: {}", e)))?;
    let host = uri.authority().map(|a| a.as_str()).unwrap_or("localhost");

    let signed = sign_s3_request(&SigningParams {
        method: "PUT",
        path: &path,
        query: "",
        host,
        access_key: &backend.access_key,
        secret_key: &backend.secret_key,
        region: &backend.region,
        payload_hash: EMPTY_PAYLOAD_SHA256,
        extra_headers: &[],
    });

    let mut headers = http::HeaderMap::new();
    for (name, value) in [
        ("host", host),
        ("x-amz-date", signed.x_amz_date.as_str()),
        ("x-amz-content-sha256", signed.x_amz_content_sha256.as_str()),
        ("authorization", signed.authorization.as_str()),
        ("content-length", "0"),
    ] {
        let value = http::HeaderValue::from_str(value)
            .map_err(|e| GatewayError::Backend(format!("invalid {} header: {}", name, e)))?;
        headers.insert(http::header::HeaderName::from_static(name), value);
    }

    let response = forward_streaming(http::Method::PUT, uri, headers, Body::empty()).await?;
    let status = response.status();

    // 409 is either BucketAlreadyExists or BucketAlreadyOwnedByYou. Every internal
    // bucket belongs to the one engine credential, so both mean "already there".
    if status.is_success() || status == StatusCode::CONFLICT {
        tracing::debug!(bucket = %backend.bucket, %status, "internal bucket ensured");
        return Ok(());
    }

    Err(GatewayError::Backend(format!(
        "engine refused CreateBucket for {} with status {}",
        backend.bucket, status
    )))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::routing::any;
    use axum::Router;
    use gateway_core::BucketMode;

    use super::*;

    /// A stand-in engine that answers with a fixed status and counts what it received.
    async fn engine(
        status: StatusCode,
    ) -> (
        String,
        Arc<AtomicUsize>,
        Arc<parking_lot::Mutex<Vec<String>>>,
    ) {
        let calls = Arc::new(AtomicUsize::new(0));
        let paths = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (c, p) = (calls.clone(), paths.clone());

        let app = Router::new().fallback(any(move |req: http::Request<Body>| {
            let c = c.clone();
            let p = p.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                p.lock()
                    .push(format!("{} {}", req.method(), req.uri().path()));
                status
            }
        }));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        (format!("http://{}", addr), calls, paths)
    }

    fn backend(endpoint: &str) -> ResolvedBackend {
        ResolvedBackend {
            mode: BucketMode::Internal,
            endpoint: endpoint.to_string(),
            bucket: "bkt-1".into(),
            access_key: "k".into(),
            secret_key: "s".into(),
            region: "garage".into(),
            force_path_style: true,
        }
    }

    fn provisioner() -> BucketProvisioner {
        BucketProvisioner::new(Duration::from_secs(60), 100)
    }

    #[tokio::test]
    async fn a_bucket_is_created_once_and_then_remembered() {
        let (endpoint, calls, paths) = engine(StatusCode::OK).await;
        let provisioner = provisioner();

        provisioner.ensure(&backend(&endpoint)).await.unwrap();
        provisioner.ensure(&backend(&endpoint)).await.unwrap();
        provisioner.ensure(&backend(&endpoint)).await.unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(paths.lock().as_slice(), ["PUT /bkt-1"]);
    }

    #[tokio::test]
    async fn an_existing_bucket_is_not_an_error() {
        let (endpoint, _, _) = engine(StatusCode::CONFLICT).await;
        provisioner().ensure(&backend(&endpoint)).await.unwrap();
    }

    #[tokio::test]
    async fn a_refusal_is_reported_and_not_cached() {
        let (endpoint, calls, _) = engine(StatusCode::FORBIDDEN).await;
        let provisioner = provisioner();

        let err = provisioner.ensure(&backend(&endpoint)).await.unwrap_err();
        assert!(matches!(err, GatewayError::Backend(_)), "{err:?}");

        // Caching the failure would leave the bucket permanently unusable after one
        // transient engine problem.
        let _ = provisioner.ensure(&backend(&endpoint)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn an_unreachable_engine_is_a_backend_error() {
        // Port 1 is reserved and never listening.
        let err = provisioner()
            .ensure(&backend("http://127.0.0.1:1"))
            .await
            .unwrap_err();
        assert!(matches!(err, GatewayError::Backend(_)), "{err:?}");
    }
}
