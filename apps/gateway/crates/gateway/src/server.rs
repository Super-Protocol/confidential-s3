//! HTTP surface of the gateway: health probes plus the S3 data path.
//!
//! The data path is one ordered pipeline, and the order is the security argument:
//!
//! 1. **authenticate** — verify the SigV4 signature and resolve the service account;
//! 2. **classify** — decide which S3 operation this is, refusing anything outside the
//!    v1 subset before it can reach the engine;
//! 3. **resolve** — map the bucket name to a bucket *inside the caller's workspace*;
//! 4. **authorize** — one Rego evaluation, against the rules the control plane
//!    materialized for this account;
//! 5. **serve** — re-sign for the backend and stream, or, for an encrypted bucket,
//!    answer the operation from the object index and seal or open the bytes on the way
//!    past.
//!
//! Step 3 is why a credential can never reach another tenant: the workspace comes from
//! the authenticated account, never from the request.
//!
//! Step 4 is one decision, not two. A bucket grant and a confinement policy arrive as
//! the same kind of rule — a grant is a rule with no `conditions`, a confined grant the
//! same rule with them — so there is no second authorization mechanism that could drift
//! out of agreement with the first. No rules at all means no access: the model is
//! default-deny. Advanced-mode confinement (ADR-001 §8) is the tenant's own Rego, ANDed
//! with that decision by the policy engine rather than replacing it.
//!
//! The one thing step 4 adds on top of the engine: a caller whose evidence token could
//! not be dereferenced is refused if — and only if — the account is confined. The ADR
//! calls for a denial on fetch failure whenever a policy is set, while an unconfined
//! account is an ordinary S3 credential that never consults the evidence service and
//! must not be taken down by its outage.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::Router;

use gateway_auth::evidence::{EvidenceCache, HttpEvidenceClient};
use gateway_auth::iam::{BucketStore, ServiceAccount};
use gateway_auth::{AuthenticatedRequest, SigV4Authenticator};
use gateway_core::xml::{list_all_my_buckets, BucketEntry};
use gateway_core::{
    classify, Bucket, BucketMode, Decision, GatewayError, NormalizedRequest, Operation,
};
use gateway_policy::{PolicyEngine, PolicyStore, SubjectPolicy};
use gateway_proxy::{
    proxy_to_backend, BackendResolver, BucketProvisioner, ControlPlaneBackendResolver,
    EncryptedGateway, EncryptedRequest,
};
use gateway_store::{PostgresControlPlane, StoreConfig};

use crate::config::ResolvedConfig;

/// Bucket names the gateway cannot serve path-style, because the health probes own them.
///
/// Enforced by the control-plane schema too; repeated here so the data plane never
/// depends on that having been applied.
pub const RESERVED_BUCKET_NAMES: &[&str] = &["healthz", "readyz"];

/// Something the readiness probe can ask whether it is usable.
#[async_trait]
pub trait Readiness: Send + Sync {
    async fn ready(&self) -> Result<(), GatewayError>;
}

#[async_trait]
impl Readiness for PostgresControlPlane {
    async fn ready(&self) -> Result<(), GatewayError> {
        self.ping().await
    }
}

#[derive(Clone)]
pub struct AppState {
    authenticator: Arc<SigV4Authenticator>,
    buckets: Arc<dyn BucketStore>,
    policy: Arc<PolicyEngine>,
    policy_store: Arc<dyn PolicyStore>,
    backends: Arc<dyn BackendResolver>,
    provisioner: Arc<BucketProvisioner>,
    encrypted: Arc<EncryptedGateway>,
    readiness: Arc<dyn Readiness>,
}

/// Everything the data path needs, so tests can assemble it from in-memory stores.
pub struct AppStateParts {
    pub authenticator: Arc<SigV4Authenticator>,
    pub buckets: Arc<dyn BucketStore>,
    pub policy_store: Arc<dyn PolicyStore>,
    pub backends: Arc<dyn BackendResolver>,
    pub provisioner: Arc<BucketProvisioner>,
    /// Serves `external_encrypted` buckets, which cannot be proxied.
    pub encrypted: Arc<EncryptedGateway>,
    pub readiness: Arc<dyn Readiness>,
}

impl AppState {
    pub fn new(parts: AppStateParts) -> Result<Self, GatewayError> {
        Ok(Self {
            authenticator: parts.authenticator,
            buckets: parts.buckets,
            policy: Arc::new(PolicyEngine::new()?),
            policy_store: parts.policy_store,
            backends: parts.backends,
            provisioner: parts.provisioner,
            encrypted: parts.encrypted,
            readiness: parts.readiness,
        })
    }
}

/// Build the router and everything behind it from a settled config.
pub async fn build_resolved(config: &ResolvedConfig) -> Result<Router, GatewayError> {
    let control_plane = Arc::new(
        PostgresControlPlane::connect(&StoreConfig {
            database_url: config.database_url.clone(),
            max_connections: config.database.max_connections,
            ttl: std::time::Duration::from_secs(config.database.cache_ttl_seconds),
            max_entries: config.database.cache_max_entries,
            connect_timeout: std::time::Duration::from_secs(
                config.database.connect_timeout_seconds,
            ),
            master_key: config.master_key.clone(),
        })
        .await?,
    );
    // Fail at startup rather than on a client's first request.
    control_plane.ping().await?;

    let evidence_client = Arc::new(HttpEvidenceClient::new(
        config.evidence.default_url.clone(),
        config.evidence.timeout_seconds,
        config.evidence.max_body_bytes,
        config.evidence.guard()?,
    )?);
    let evidence_cache = Arc::new(EvidenceCache::new(
        evidence_client,
        config.evidence.ttl(),
        config.evidence.max_entries,
    ));

    let state = AppState::new(AppStateParts {
        authenticator: Arc::new(SigV4Authenticator::new(
            control_plane.clone(),
            Some(evidence_cache),
            config.server.s3_domains.clone(),
        )),
        buckets: control_plane.clone(),
        policy_store: control_plane.clone(),
        backends: Arc::new(ControlPlaneBackendResolver::new(
            config.engine.clone(),
            control_plane.clone(),
        )),
        provisioner: Arc::new(BucketProvisioner::new(
            std::time::Duration::from_secs(config.engine_settings.provision_ttl_seconds),
            config.engine_settings.provision_max_entries,
        )),
        encrypted: Arc::new(EncryptedGateway::new(
            control_plane.clone(),
            control_plane.clone(),
            config.encryption.chunk_size,
        )),
        readiness: control_plane,
    })?;

    Ok(router(state))
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .fallback(any(s3))
        .with_state(state)
}

async fn healthz() -> &'static str {
    "ok"
}

async fn readyz(State(state): State<AppState>) -> Response {
    match state.readiness.ready().await {
        Ok(()) => "ok".into_response(),
        Err(err) => {
            tracing::warn!(error = %err, "readiness probe failed");
            (axum::http::StatusCode::SERVICE_UNAVAILABLE, "not ready").into_response()
        }
    }
}

/// The S3 data path.
async fn s3(State(state): State<AppState>, request: Request) -> Response {
    let resource = request.uri().path().to_string();
    let request_id = next_request_id();

    match handle_s3(state, request).await {
        Ok(mut response) => {
            if let Ok(value) = axum::http::HeaderValue::from_str(&request_id) {
                response.headers_mut().insert("x-amz-request-id", value);
            }
            response
        }
        Err(err) => {
            // Full detail to the log, the S3 code to the client. The two differ on
            // purpose: `AccessDenied` must not explain which check rejected the caller.
            tracing::info!(error = %err, %resource, %request_id, "request rejected");
            err.into_s3_response(&resource, &request_id)
        }
    }
}

async fn handle_s3(state: AppState, request: Request) -> Result<Response, GatewayError> {
    let (parts, body) = request.into_parts();

    // 1. Who is this, and did they really sign this request?
    let authed = state.authenticator.authenticate(&parts).await?;
    let sa = authed.service_account.clone();

    let bucket_name = authed.request.bucket().to_string();
    let key = authed.request.key().to_string();
    let query = parts.uri.query().unwrap_or("").to_string();

    // 2. What are they asking for? Anything outside the v1 subset stops here.
    let operation = classify(&parts.method, &bucket_name, &key, &query, &parts.headers)?;

    // 3. ListBuckets is answered from the control plane, not from the engine: the engine
    //    holds every tenant's buckets under opaque ids.
    if operation == Operation::ListBuckets {
        return list_buckets(&state, &authed).await;
    }

    if RESERVED_BUCKET_NAMES.contains(&bucket_name.as_str()) {
        return Err(GatewayError::NoSuchBucket(bucket_name));
    }

    // 4. The workspace comes from the authenticated account, never from the request, so
    //    a credential cannot address another tenant's bucket of the same name.
    let bucket = state
        .buckets
        .resolve_bucket(&sa.workspace_id, &bucket_name)
        .await?;

    // 5. One decision: does this account hold a rule covering this object and action,
    //    and does this caller satisfy whatever that rule requires of it?
    let policy = state
        .policy
        .load(state.policy_store.as_ref(), &sa.id)
        .await?;
    refuse_unresolved_evidence(&authed, &policy)?;

    let normalized = normalized_request(&authed, &bucket, &key, operation);
    if state.policy.decide(&normalized, &policy) == Decision::Deny {
        return Err(GatewayError::Auth(format!(
            "{} on {} is not allowed for {}",
            normalized.action, normalized.object, sa.id
        )));
    }

    // 6. Route, provision if need be, and serve.
    let backend = state.backends.resolve_backend(&bucket).await?;
    if bucket.mode == BucketMode::Internal {
        state.provisioner.ensure(&backend).await?;
    }

    tracing::info!(
        subject = %sa.id,
        workspace = %sa.workspace_id,
        bucket = %bucket.id,
        mode = bucket.mode.as_str(),
        operation = operation.name(),
        "serving"
    );

    // An encrypted bucket has nothing on the backend to forward a request to: the names
    // there are opaque and the bytes are ciphertext. The gateway answers it instead.
    if bucket.mode == BucketMode::ExternalEncrypted {
        return state
            .encrypted
            .serve(EncryptedRequest {
                parts: &parts,
                body: Body::new(body),
                bucket: &bucket,
                backend: &backend,
                // Decoded: the index is keyed by the name the client means, while the
                // re-sign path wants the encoded form its signature covered.
                key: &decode_key(&key)?,
                operation,
                // The same chunk chain the re-sign path gets: an encrypted bucket
                // verifies it too, and seals only what it has verified (SUP-129).
                signed_chunks: authed.signed_chunks.as_ref(),
            })
            .await;
    }

    proxy_to_backend(
        parts,
        Body::new(body),
        &backend,
        &key,
        authed.signed_chunks.as_ref(),
    )
    .await
}

/// The object key as the client means it, out of the percent-encoded form it arrived in.
///
/// The re-sign path never decodes: it hands the encoded key to the backend, because that
/// is the form the signature covers. The encrypted path has to, because the index is
/// keyed by the real name — and because two encodings of one key must resolve to one
/// object, not two.
fn decode_key(key: &str) -> Result<String, GatewayError> {
    urlencoding::decode(key)
        .map(|decoded| decoded.into_owned())
        .map_err(|_| GatewayError::InvalidRequest("the object key is not valid UTF-8".into()))
}

/// ADR-001 §8: deny on evidence-fetch failure whenever a confinement policy is set.
///
/// Checked here rather than inside the engine, because it is not a property of the rules:
/// the evidence document is simply absent by the time the model sees it, and absent
/// evidence satisfies no condition. What this adds is the *reason*, in the log — a
/// confined account that starts refusing every caller because its evidence service is
/// unreachable looks exactly like a policy that stopped matching, and the two are hours
/// apart to debug.
fn refuse_unresolved_evidence(
    authed: &AuthenticatedRequest,
    policy: &SubjectPolicy,
) -> Result<(), GatewayError> {
    if !authed.evidence_unresolved() || !policy.is_confined() {
        return Ok(());
    }

    let reason = authed.evidence_error.as_deref().unwrap_or("unknown");
    tracing::warn!(
        subject = %authed.service_account.id,
        %reason,
        "denied: the account is confined and its caller's evidence could not be dereferenced"
    );
    Err(GatewayError::Auth(format!(
        "evidence could not be dereferenced for the confined account {}",
        authed.service_account.id
    )))
}

fn normalized_request(
    authed: &AuthenticatedRequest,
    bucket: &Bucket,
    key: &str,
    operation: Operation,
) -> NormalizedRequest {
    NormalizedRequest {
        subject: authed.service_account.id.clone(),
        // The bucket *id*, so renaming a bucket never re-points a policy.
        object: format!("/s3/{}/{}", bucket.id, key),
        action: operation.action(),
        evidence: authed.evidence.clone(),
        metadata: std::collections::HashMap::from([
            ("bucket_name".into(), bucket.name.clone()),
            ("bucket_id".into(), bucket.id.clone()),
            ("operation".into(), operation.name().to_string()),
        ]),
    }
}

/// `ListBuckets`: the workspace's buckets, narrowed to the ones this credential may
/// actually list.
///
/// Answered here rather than proxied. The engine holds every tenant's buckets under
/// opaque ids, and the same rules that decide a `ListObjectsV2` decide whether a bucket
/// belongs in the listing — so the listing never advertises a bucket the very next
/// request would be refused for.
async fn list_buckets(
    state: &AppState,
    authed: &AuthenticatedRequest,
) -> Result<Response, GatewayError> {
    let sa: &Arc<ServiceAccount> = &authed.service_account;
    let buckets = state.buckets.list_buckets(&sa.workspace_id).await?;
    let policy = state
        .policy
        .load(state.policy_store.as_ref(), &sa.id)
        .await?;
    refuse_unresolved_evidence(authed, &policy)?;

    let mut entries = Vec::with_capacity(buckets.len());
    for bucket in buckets {
        let normalized = normalized_request(authed, &bucket, "", Operation::ListObjects);
        if state.policy.decide(&normalized, &policy) == Decision::Allow {
            entries.push(BucketEntry {
                name: bucket.name.clone(),
                creation_date: bucket.created_at.clone(),
            });
        }
    }

    tracing::info!(subject = %sa.id, buckets = entries.len(), "ListBuckets");

    let body = list_all_my_buckets(&sa.workspace_id, &entries);
    let mut response = body.into_response();
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/xml"),
    );
    Ok(response)
}

/// A request id unique to this process, for correlating a client's error with a log line.
fn next_request_id() -> String {
    static SEED: OnceLock<u64> = OnceLock::new();
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let seed = *SEED.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or_default()
    });
    format!(
        "{:016X}",
        seed.wrapping_add(COUNTER.fetch_add(1, Ordering::Relaxed))
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;
    use std::time::Duration;

    use axum::http::StatusCode;
    use gateway_auth::access_key::AccessKeyPayload;
    use gateway_auth::iam::InMemoryIam;
    use gateway_auth::sigv4::signature::{derive_secret_key, sign_s3_request, SigningParams};
    use gateway_core::BucketMode;
    use gateway_policy::{InMemoryPolicyStore, PolicyRule};
    use gateway_proxy::{BackStorage, InMemoryBackStorages, InternalEngine};
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    use super::*;

    const SALT: &str = "per-service-account-salt";
    const HOST: &str = "s3.confidential.local";

    /// A stand-in storage backend that records what reached it and always answers 200.
    ///
    /// Stands in for the internal engine and, in the external-mode tests, for a
    /// registered back storage — the gateway talks to both the same way.
    struct FakeEngine {
        endpoint: String,
        seen: Arc<Mutex<Vec<String>>>,
        /// The access key id of the credential each request was signed with. Which key
        /// reached which backend is the whole question in external mode.
        signers: Arc<Mutex<Vec<String>>>,
        calls: Arc<AtomicUsize>,
    }

    /// `AWS4-HMAC-SHA256 Credential=GK1/20260911/…` → `GK1`.
    fn signer_of(headers: &axum::http::HeaderMap) -> String {
        headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|value| value.split("Credential=").nth(1))
            .and_then(|rest| rest.split('/').next())
            .unwrap_or("<unsigned>")
            .to_string()
    }

    async fn fake_engine() -> FakeEngine {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let signers = Arc::new(Mutex::new(Vec::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let (s, k, c) = (seen.clone(), signers.clone(), calls.clone());

        let app = Router::new().fallback(any(move |req: Request| {
            let s = s.clone();
            let k = k.clone();
            let c = c.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                let query = req
                    .uri()
                    .query()
                    .map(|q| format!("?{q}"))
                    .unwrap_or_default();
                s.lock()
                    .unwrap()
                    .push(format!("{} {}{}", req.method(), req.uri().path(), query));
                k.lock().unwrap().push(signer_of(req.headers()));
                "engine-ok"
            }
        }));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        FakeEngine {
            endpoint: format!("http://{}", addr),
            seen,
            signers,
            calls,
        }
    }

    struct AlwaysReady;

    #[async_trait]
    impl Readiness for AlwaysReady {
        async fn ready(&self) -> Result<(), GatewayError> {
            Ok(())
        }
    }

    fn bucket(workspace: &str, name: &str, id: &str) -> Bucket {
        Bucket {
            id: id.into(),
            name: name.into(),
            workspace_id: workspace.into(),
            mode: BucketMode::Internal,
            back_storage_id: None,
            backend_bucket: None,
            created_at: "2026-09-11T12:00:00.000Z".into(),
        }
    }

    /// A bucket in external mode: the bytes live on a registered back storage, under a
    /// name the backend chose and the gateway did not.
    fn external_bucket(workspace: &str, name: &str, id: &str) -> Bucket {
        Bucket {
            mode: BucketMode::External,
            back_storage_id: Some("bs-1".into()),
            backend_bucket: Some(BACKEND_BUCKET.into()),
            ..bucket(workspace, name, id)
        }
    }

    /// What the workspace admin registered, as the control plane hands it over: the
    /// backend's endpoint and its own credential, already unsealed.
    const BACKEND_BUCKET: &str = "their-bucket";
    const BACKEND_ACCESS_KEY: &str = "AKIAEXTERNAL";

    fn back_storage(endpoint: &str) -> BackStorage {
        BackStorage {
            endpoint: endpoint.to_string(),
            region: "eu-central-1".into(),
            force_path_style: true,
            access_key_id: BACKEND_ACCESS_KEY.into(),
            secret_access_key: "external-secret".into(),
        }
    }

    fn iam() -> InMemoryIam {
        InMemoryIam::new()
            .with_service_account(gateway_auth::ServiceAccount {
                id: "sa-1".into(),
                workspace_id: "ws-1".into(),
                salt: SALT.into(),
                enabled: true,
            })
            .with_bucket(bucket("ws-1", "photos", "bkt-1"))
            .with_bucket(bucket("ws-1", "locked", "bkt-2"))
            .with_bucket(bucket("ws-2", "theirs", "bkt-3"))
            .with_bucket(external_bucket("ws-1", "outsourced", "bkt-4"))
    }

    /// What the control plane materializes for a service account granted read, write and
    /// list — but *not* delete — on `photos`, and nothing on `locked`. The grant on
    /// `theirs` is deliberately present and deliberately useless: it belongs to another
    /// workspace.
    fn default_rules() -> Vec<PolicyRule> {
        ["read", "write", "list"]
            .iter()
            .map(|action| PolicyRule::allow("sa-1", "/s3/bkt-1/**", action))
            .chain(
                ["read", "write", "delete", "list"]
                    .iter()
                    .map(|action| PolicyRule::allow("sa-1", "/s3/bkt-3/**", action)),
            )
            .chain(
                ["read", "write", "delete", "list"]
                    .iter()
                    .map(|action| PolicyRule::allow("sa-1", "/s3/bkt-4/**", action)),
            )
            .collect()
    }

    const ENGINE_ACCESS_KEY: &str = "GK1";

    /// The gateway with its internal engine and the external bucket's back storage on
    /// two different servers, so a request landing on the wrong one is visible.
    fn state_with_external(
        engine: &FakeEngine,
        external: &FakeEngine,
        rules: Vec<PolicyRule>,
    ) -> AppState {
        let iam = Arc::new(iam());
        AppState::new(AppStateParts {
            authenticator: Arc::new(SigV4Authenticator::new(iam.clone(), None, vec![])),
            buckets: iam,
            policy_store: Arc::new(InMemoryPolicyStore::new(rules)),
            backends: Arc::new(ControlPlaneBackendResolver::new(
                InternalEngine {
                    endpoint: engine.endpoint.clone(),
                    access_key: ENGINE_ACCESS_KEY.into(),
                    secret_key: "SK1".into(),
                    region: "garage".into(),
                },
                Arc::new(
                    InMemoryBackStorages::new()
                        .with_bucket("bkt-4", back_storage(&external.endpoint)),
                ),
            )),
            provisioner: Arc::new(BucketProvisioner::new(Duration::from_secs(60), 100)),
            // No encrypted bucket in these fixtures; `tests/encrypted.rs` drives that
            // path end to end against a stand-in object store.
            encrypted: Arc::new(EncryptedGateway::new(
                Arc::new(gateway_proxy::InMemoryObjectIndex::new()),
                Arc::new(gateway_proxy::InMemoryBucketKeys::new()),
                gateway_crypto::DEFAULT_CHUNK_SIZE,
            )),
            readiness: Arc::new(AlwaysReady),
        })
        .unwrap()
    }

    fn state_with(engine: &FakeEngine, rules: Vec<PolicyRule>) -> AppState {
        state_with_external(engine, engine, rules)
    }

    fn granted(engine: &FakeEngine) -> AppState {
        state_with(engine, default_rules())
    }

    /// Build a request signed the way an SDK signs one.
    fn signed(method: &str, path: &str, query: &str, sa_id: &str) -> Request {
        let access_key = AccessKeyPayload::plain(sa_id).encode();
        let secret = derive_secret_key(&access_key, SALT);
        let signed = sign_s3_request(&SigningParams {
            method,
            path,
            query,
            host: HOST,
            access_key: &access_key,
            secret_key: &secret,
            region: "us-east-1",
            payload_hash: "UNSIGNED-PAYLOAD",
            extra_headers: &[],
        });

        let uri = if query.is_empty() {
            path.to_string()
        } else {
            format!("{}?{}", path, query)
        };

        Request::builder()
            .method(method)
            .uri(uri)
            .header("host", HOST)
            .header("x-amz-date", &signed.x_amz_date)
            .header("x-amz-content-sha256", &signed.x_amz_content_sha256)
            .header("authorization", &signed.authorization)
            .body(Body::empty())
            .unwrap()
    }

    async fn send(state: AppState, request: Request) -> (StatusCode, String) {
        let response = router(state).oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    fn error_code(body: &str) -> String {
        body.split("<Code>")
            .nth(1)
            .and_then(|rest| rest.split("</Code>").next())
            .unwrap_or("")
            .to_string()
    }

    #[tokio::test]
    async fn health_probes_answer_without_credentials() {
        let engine = fake_engine().await;
        for path in ["/healthz", "/readyz"] {
            let request = Request::builder().uri(path).body(Body::empty()).unwrap();
            let (status, body) = send(granted(&engine), request).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            assert_eq!(body, "ok");
        }
    }

    #[tokio::test]
    async fn an_unsigned_request_gets_an_s3_error_document_not_plain_text() {
        let engine = fake_engine().await;
        let request = Request::builder()
            .uri("/photos/a.jpg")
            .header("host", HOST)
            .body(Body::empty())
            .unwrap();
        let (status, body) = send(granted(&engine), request).await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&body), "AccessDenied");
        assert!(body.contains("<Resource>/photos/a.jpg</Resource>"));
    }

    #[tokio::test]
    async fn an_unknown_service_account_is_403_rather_than_404() {
        // A 404 here would let anyone enumerate service-account ids.
        let engine = fake_engine().await;
        let (status, body) = send(
            granted(&engine),
            signed("GET", "/photos/a.jpg", "", "sa-nope"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&body), "InvalidAccessKeyId");
        assert!(!body.contains("sa-nope"));
    }

    #[tokio::test]
    async fn a_granted_read_reaches_the_engine_under_the_bucket_id() {
        let engine = fake_engine().await;
        let (status, body) = send(
            granted(&engine),
            signed("GET", "/photos/2026/a.jpg", "", "sa-1"),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "engine-ok");
        // The engine is asked for the internal id, never the client-facing name, and the
        // bucket was created on the way.
        assert_eq!(
            engine.seen.lock().unwrap().as_slice(),
            ["PUT /bkt-1", "GET /bkt-1/2026/a.jpg"]
        );
    }

    #[tokio::test]
    async fn an_external_bucket_is_served_from_its_registered_backend_not_the_engine() {
        let engine = fake_engine().await;
        let external = fake_engine().await;
        let state = state_with_external(&engine, &external, default_rules());

        let (status, body) = send(state, signed("GET", "/outsourced/2026/a.jpg", "", "sa-1")).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "engine-ok");
        // The backend's own name for the bucket, not the client's name and not the
        // gateway's id: external mode exists to serve content that is already there.
        assert_eq!(
            external.seen.lock().unwrap().as_slice(),
            ["GET /their-bucket/2026/a.jpg"]
        );
        // The internal engine never hears about it — including no CreateBucket. The
        // backend belongs to the tenant; the gateway does not create buckets in it.
        assert_eq!(engine.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_external_request_is_signed_with_the_backends_credential_not_the_engines() {
        let engine = fake_engine().await;
        let external = fake_engine().await;
        let state = state_with_external(&engine, &external, default_rules());

        send(
            state.clone(),
            signed("GET", "/outsourced/a.jpg", "", "sa-1"),
        )
        .await;
        send(state, signed("GET", "/photos/a.jpg", "", "sa-1")).await;

        assert_eq!(
            external.signers.lock().unwrap().as_slice(),
            [BACKEND_ACCESS_KEY]
        );
        // The caller's own key reaches neither: it is stripped and the request re-signed.
        assert!(engine
            .signers
            .lock()
            .unwrap()
            .iter()
            .all(|signer| signer == ENGINE_ACCESS_KEY));
    }

    #[tokio::test]
    async fn the_multipart_sequence_survives_the_trip_to_an_external_backend() {
        let engine = fake_engine().await;
        let external = fake_engine().await;
        let state = state_with_external(&engine, &external, default_rules());

        for (method, path, query) in [
            ("POST", "/outsourced/big.bin", "uploads="),
            ("PUT", "/outsourced/big.bin", "partNumber=1&uploadId=u1"),
            ("POST", "/outsourced/big.bin", "uploadId=u1"),
        ] {
            let (status, _) = send(state.clone(), signed(method, path, query, "sa-1")).await;
            assert_eq!(status, StatusCode::OK, "{method} {path}?{query}");
        }

        let seen = external.seen.lock().unwrap();
        assert_eq!(
            seen.as_slice(),
            [
                "POST /their-bucket/big.bin?uploads=",
                "PUT /their-bucket/big.bin?partNumber=1&uploadId=u1",
                "POST /their-bucket/big.bin?uploadId=u1",
            ]
        );
    }

    #[tokio::test]
    async fn an_external_bucket_is_authorized_exactly_like_an_internal_one() {
        // Routing changes where the bytes go, never who may reach them.
        let engine = fake_engine().await;
        let external = fake_engine().await;
        let (status, body) = send(
            state_with_external(&engine, &external, vec![]),
            signed("GET", "/outsourced/a.jpg", "", "sa-1"),
        )
        .await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&body), "AccessDenied");
        assert_eq!(external.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_nested_key_is_covered_by_the_bucket_grant() {
        // The grant glob is `/s3/<id>/**`. With a single star this would be a 403 while
        // `/photos/a.jpg` worked — the most confusing possible failure.
        let engine = fake_engine().await;
        for path in ["/photos/a.jpg", "/photos/2026/03/a.jpg", "/photos/a/b/c/d"] {
            let (status, _) = send(granted(&engine), signed("GET", path, "", "sa-1")).await;
            assert_eq!(status, StatusCode::OK, "{path}");
        }
    }

    #[tokio::test]
    async fn the_internal_bucket_is_provisioned_once_across_requests() {
        let engine = fake_engine().await;
        let state = granted(&engine);
        for _ in 0..3 {
            let (status, _) = send(state.clone(), signed("GET", "/photos/a.jpg", "", "sa-1")).await;
            assert_eq!(status, StatusCode::OK);
        }
        let seen = engine.seen.lock().unwrap();
        assert_eq!(seen.iter().filter(|r| *r == "PUT /bkt-1").count(), 1);
        assert_eq!(engine.calls.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn a_missing_grant_is_refused_before_the_engine_is_touched() {
        let engine = fake_engine().await;
        let (status, body) =
            send(granted(&engine), signed("GET", "/locked/a.jpg", "", "sa-1")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&body), "AccessDenied");
        assert_eq!(engine.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_account_with_no_rules_at_all_can_do_nothing() {
        let engine = fake_engine().await;
        let (status, _) = send(
            state_with(&engine, vec![]),
            signed("GET", "/photos/a.jpg", "", "sa-1"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(engine.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn bulk_delete_needs_the_delete_grant_that_a_writer_does_not_have() {
        // sa-1 may write to `photos` but not delete. POST /photos?delete would erase
        // objects, so classifying it as a write would be a hole.
        let engine = fake_engine().await;
        let (status, _) = send(
            granted(&engine),
            signed("POST", "/photos", "delete=", "sa-1"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(engine.calls.load(Ordering::SeqCst), 0);

        // …while the write it does have still works.
        let engine = fake_engine().await;
        let (status, _) = send(granted(&engine), signed("PUT", "/photos/a.jpg", "", "sa-1")).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn deleting_a_single_object_needs_the_same_grant_bulk_delete_does() {
        let engine = fake_engine().await;
        let (status, _) = send(
            granted(&engine),
            signed("DELETE", "/photos/a.jpg", "", "sa-1"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_bucket_in_another_workspace_does_not_exist_for_this_credential() {
        // sa-1 even holds rules for bkt-3, but `theirs` belongs to ws-2 and the workspace
        // comes from the authenticated account.
        let engine = fake_engine().await;
        let (status, body) =
            send(granted(&engine), signed("GET", "/theirs/a.jpg", "", "sa-1")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(error_code(&body), "NoSuchBucket");
        assert_eq!(engine.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_operation_outside_the_v1_subset_never_reaches_the_engine() {
        let engine = fake_engine().await;
        let (status, body) = send(
            granted(&engine),
            signed("PUT", "/photos", "versioning=", "sa-1"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(error_code(&body), "NotImplemented");
        assert_eq!(engine.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn the_multipart_sequence_is_forwarded_with_its_subresources_intact() {
        let engine = fake_engine().await;
        let state = granted(&engine);
        for (method, path, query) in [
            ("POST", "/photos/big.bin", "uploads="),
            ("PUT", "/photos/big.bin", "partNumber=1&uploadId=u1"),
            ("POST", "/photos/big.bin", "uploadId=u1"),
        ] {
            let (status, _) = send(state.clone(), signed(method, path, query, "sa-1")).await;
            assert_eq!(status, StatusCode::OK, "{method} {path}?{query}");
        }

        let seen = engine.seen.lock().unwrap();
        assert!(
            seen.contains(&"POST /bkt-1/big.bin?uploads=".to_string()),
            "{seen:?}"
        );
        assert!(
            seen.contains(&"PUT /bkt-1/big.bin?partNumber=1&uploadId=u1".to_string()),
            "{seen:?}"
        );
    }

    #[tokio::test]
    async fn list_buckets_shows_only_the_buckets_this_account_may_list() {
        let engine = fake_engine().await;
        let (status, body) = send(granted(&engine), signed("GET", "/", "", "sa-1")).await;

        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<Name>photos</Name>"), "{body}");
        // No rules for `locked`; `theirs` is another workspace's.
        assert!(!body.contains("<Name>locked</Name>"), "{body}");
        assert!(!body.contains("<Name>theirs</Name>"), "{body}");
        assert!(body.contains("<CreationDate>2026-09-11T12:00:00.000Z</CreationDate>"));
        assert_eq!(engine.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn list_buckets_omits_a_bucket_the_account_can_read_but_not_list() {
        // Otherwise the listing advertises a bucket whose ListObjectsV2 is a 403.
        let engine = fake_engine().await;
        let rules = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/**", "read")];
        let (status, body) = send(state_with(&engine, rules), signed("GET", "/", "", "sa-1")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<Buckets></Buckets>"), "{body}");
    }

    #[tokio::test]
    async fn a_reserved_name_cannot_shadow_a_health_probe() {
        let engine = fake_engine().await;
        let (status, body) =
            send(granted(&engine), signed("GET", "/readyz/a.jpg", "", "sa-1")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(error_code(&body), "NoSuchBucket");
    }

    /// A grant carrying `conditions` is a confined grant: the same rule, now requiring
    /// the caller to have brought matching evidence (ADR-001 §8).
    fn confined_rules(digest: &str) -> Vec<PolicyRule> {
        ["read", "list"]
            .iter()
            .map(|action| {
                PolicyRule::allow("sa-1", "/s3/bkt-1/**", action).with_conditions(
                    serde_json::json!({ "evidenceDigest": { "one_of": [digest] } }),
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn a_confined_grant_refuses_a_caller_that_brought_no_evidence() {
        let engine = fake_engine().await;
        let (status, _) = send(
            state_with(&engine, confined_rules("sha256:abc")),
            signed("GET", "/photos/a.jpg", "", "sa-1"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(engine.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn list_buckets_hides_a_bucket_whose_grant_this_caller_cannot_satisfy() {
        let engine = fake_engine().await;
        let (status, body) = send(
            state_with(&engine, confined_rules("sha256:abc")),
            signed("GET", "/", "", "sa-1"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<Buckets></Buckets>"), "{body}");
    }

    #[tokio::test]
    async fn a_bucket_level_list_matches_a_bucket_wide_grant() {
        // `/s3/bkt-1/**` has to cover the empty key ListObjectsV2 produces, or an account
        // could read objects but never enumerate them.
        let engine = fake_engine().await;
        let (status, _) = send(
            granted(&engine),
            signed("GET", "/photos", "list-type=2", "sa-1"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn every_response_carries_a_request_id_for_correlation() {
        let engine = fake_engine().await;
        let response = router(granted(&engine))
            .oneshot(signed("GET", "/photos/a.jpg", "", "sa-1"))
            .await
            .unwrap();
        assert!(response.headers().contains_key("x-amz-request-id"));
    }

    // ── Caller confinement (ADR-001 §8) ──────────────────────────────

    /// The digest a confined account's policy names, and the one its caller presents.
    const EXPECTED_DIGEST: &str = "sha256:9f2c4e1a";

    /// A stand-in evidence service. Answers with a document, or refuses — which is what
    /// an unreachable service, an expired token and a revoked one all look like here.
    struct FakeEvidenceService {
        document: Option<serde_json::Value>,
    }

    impl FakeEvidenceService {
        fn serving(digest: &str) -> Arc<Self> {
            Arc::new(Self {
                document: Some(serde_json::json!({ "evidenceDigest": digest })),
            })
        }

        fn down() -> Arc<Self> {
            Arc::new(Self { document: None })
        }
    }

    #[async_trait]
    impl gateway_auth::evidence::EvidenceClient for FakeEvidenceService {
        async fn fetch(
            &self,
            _token: &str,
            _source: Option<&str>,
        ) -> Result<serde_json::Value, GatewayError> {
            self.document
                .clone()
                .ok_or_else(|| GatewayError::Auth("evidence service unreachable".into()))
        }
    }

    /// A gateway whose authenticator can dereference evidence tokens, with a policy store
    /// that may confine the account in advanced mode.
    fn confined_state(
        engine: &FakeEngine,
        rules: Vec<PolicyRule>,
        tenant_rego: Option<&str>,
        evidence: Arc<dyn gateway_auth::evidence::EvidenceClient>,
    ) -> AppState {
        let iam = Arc::new(iam());
        let cache = Arc::new(EvidenceCache::new(evidence, Duration::from_secs(60), 100));
        let mut store = InMemoryPolicyStore::new(rules);
        if let Some(rego) = tenant_rego {
            store = store.with_tenant_rego(rego);
        }

        AppState::new(AppStateParts {
            authenticator: Arc::new(SigV4Authenticator::new(iam.clone(), Some(cache), vec![])),
            buckets: iam,
            policy_store: Arc::new(store),
            backends: Arc::new(ControlPlaneBackendResolver::new(
                InternalEngine {
                    endpoint: engine.endpoint.clone(),
                    access_key: ENGINE_ACCESS_KEY.into(),
                    secret_key: "SK1".into(),
                    region: "garage".into(),
                },
                Arc::new(InMemoryBackStorages::new()),
            )),
            provisioner: Arc::new(BucketProvisioner::new(Duration::from_secs(60), 100)),
            encrypted: Arc::new(EncryptedGateway::new(
                Arc::new(gateway_proxy::InMemoryObjectIndex::new()),
                Arc::new(gateway_proxy::InMemoryBucketKeys::new()),
                gateway_crypto::DEFAULT_CHUNK_SIZE,
            )),
            readiness: Arc::new(AlwaysReady),
        })
        .unwrap()
    }

    /// Read and list on `photos`, confined by whatever `conditions` say.
    fn confined_with(conditions: serde_json::Value) -> Vec<PolicyRule> {
        ["read", "list"]
            .iter()
            .map(|action| {
                PolicyRule::allow("sa-1", "/s3/bkt-1/**", action)
                    .with_conditions(conditions.clone())
            })
            .collect()
    }

    /// A request signed with a credential whose access key carries an evidence token —
    /// the access-key envelope of ADR-001 §2, which is how an unmodified SDK attests.
    fn signed_attested(path: &str, sa_id: &str) -> Request {
        signed_attested_from(path, sa_id, "https://evidence.example/v1/{token}")
    }

    /// The same, with the caller choosing the evidence service — which is what an
    /// access-key envelope lets them do, and what SUP-127's guard exists to bound.
    fn signed_attested_from(path: &str, sa_id: &str, source: &str) -> Request {
        let access_key = AccessKeyPayload {
            sa_id: sa_id.into(),
            evidence_token: Some("tok-abc".into()),
            evidence_source: Some(source.into()),
        }
        .encode();
        let secret = derive_secret_key(&access_key, SALT);
        let signed = sign_s3_request(&SigningParams {
            method: "GET",
            path,
            query: "",
            host: HOST,
            access_key: &access_key,
            secret_key: &secret,
            region: "us-east-1",
            payload_hash: "UNSIGNED-PAYLOAD",
            extra_headers: &[],
        });

        Request::builder()
            .method("GET")
            .uri(path)
            .header("host", HOST)
            .header("x-amz-date", &signed.x_amz_date)
            .header("x-amz-content-sha256", &signed.x_amz_content_sha256)
            .header("authorization", &signed.authorization)
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn a_confined_account_admits_a_caller_whose_evidence_matches() {
        let engine = fake_engine().await;
        let state = confined_state(
            &engine,
            confined_with(serde_json::json!({ "evidenceDigest": { "one_of": [EXPECTED_DIGEST] } })),
            None,
            FakeEvidenceService::serving(EXPECTED_DIGEST),
        );

        let (status, body) = send(state, signed_attested("/photos/a.jpg", "sa-1")).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "engine-ok");
    }

    #[tokio::test]
    async fn a_confined_account_refuses_a_caller_whose_evidence_does_not_match() {
        let engine = fake_engine().await;
        let state = confined_state(
            &engine,
            confined_with(serde_json::json!({ "evidenceDigest": { "one_of": [EXPECTED_DIGEST] } })),
            None,
            FakeEvidenceService::serving("sha256:impostor"),
        );

        let (status, body) = send(state, signed_attested("/photos/a.jpg", "sa-1")).await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&body), "AccessDenied");
    }

    /// The regression test for the ported defect (SUP-123), at the boundary a client
    /// actually sees.
    ///
    /// A `glob` condition on a digest is a pattern regorus cannot compile, and the
    /// evaluation failure used to surface as `500 InternalError` — an authorization
    /// decision reported as a gateway fault, which a client retries and an operator pages
    /// on. It is a denial: the rule grants nothing, because nothing about it could be
    /// checked.
    #[tokio::test]
    async fn a_condition_the_engine_cannot_evaluate_is_a_denial_not_a_500() {
        let engine = fake_engine().await;
        let state = confined_state(
            &engine,
            confined_with(serde_json::json!({ "evidenceDigest": { "glob": "sha256:*" } })),
            None,
            FakeEvidenceService::serving(EXPECTED_DIGEST),
        );

        let (status, body) = send(state, signed_attested("/photos/a.jpg", "sa-1")).await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&body), "AccessDenied");
        assert!(!body.contains("InternalError"), "{body}");
        assert_eq!(engine.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_confined_account_denies_when_its_evidence_cannot_be_fetched() {
        // ADR-001 §8: deny on fetch failure whenever a confinement policy is set.
        let engine = fake_engine().await;
        let state = confined_state(
            &engine,
            confined_with(serde_json::json!({ "evidenceDigest": EXPECTED_DIGEST })),
            None,
            FakeEvidenceService::down(),
        );

        let (status, body) = send(state, signed_attested("/photos/a.jpg", "sa-1")).await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&body), "AccessDenied");
    }

    #[tokio::test]
    async fn an_unconfined_account_is_unaffected_by_an_evidence_service_outage() {
        // The other half of the same rule: an ordinary S3 credential never consults the
        // evidence service, and an outage of one it does not use must not take it down —
        // even when the client happens to carry a token.
        let engine = fake_engine().await;
        let state = confined_state(&engine, default_rules(), None, FakeEvidenceService::down());

        let (status, body) = send(state, signed_attested("/photos/a.jpg", "sa-1")).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "engine-ok");
    }

    /// The real evidence client, guarded as a deployment guards it (SUP-127).
    ///
    /// The other cases here stub the client out, which is right for testing what a
    /// document does to a decision. These two are about the fetch the gateway refuses to
    /// make, so the thing under test has to be the client that would have made it.
    fn guarded_evidence_client() -> Arc<dyn gateway_auth::evidence::EvidenceClient> {
        Arc::new(
            gateway_auth::evidence::HttpEvidenceClient::new(
                None,
                5,
                gateway_auth::evidence::DEFAULT_MAX_BODY_BYTES,
                gateway_auth::evidence::SourceGuard::strict(),
            )
            .expect("a strictly guarded evidence client"),
        )
    }

    /// The same client, with a cap a test can exceed and a guard that will dial the
    /// loopback service below. The cap is the thing under test, so the client has to be
    /// the one that enforces it.
    fn capped_evidence_client() -> Arc<dyn gateway_auth::evidence::EvidenceClient> {
        Arc::new(
            gateway_auth::evidence::HttpEvidenceClient::new(
                None,
                30,
                EVIDENCE_CAP,
                gateway_auth::evidence::SourceGuard::strict()
                    .allow_http(true)
                    .allow_private_addresses(true),
            )
            .expect("a capped evidence client"),
        )
    }

    const EVIDENCE_CAP: usize = 4096;

    /// An evidence service on loopback that answers every token with a document far over
    /// [`EVIDENCE_CAP`]. Returns the source template a credential would carry.
    async fn oversized_evidence_service() -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port");
        let port = listener.local_addr().expect("a bound address").port();

        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        match socket.read(&mut byte).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => head.push(byte[0]),
                        }
                    }
                    let body = format!(
                        r#"{{"evidenceDigest":"{}","padding":"{}"}}"#,
                        EXPECTED_DIGEST,
                        "x".repeat(EVIDENCE_CAP * 4)
                    );
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.flush().await;
                });
            }
        });

        format!("http://127.0.0.1:{port}/evidence/{{token}}")
    }

    #[tokio::test]
    async fn a_confined_account_denies_a_caller_whose_evidence_is_oversized() {
        // SUP-134. The document this service returns *would* satisfy the policy — it
        // carries the expected digest — but it is never read, because reading it is what
        // the cap refuses. So the fetch failed, and ADR-001 §8 decides the rest: the
        // account is confined, therefore deny, and not with a 500 the caller triggered.
        let source = oversized_evidence_service().await;
        let engine = fake_engine().await;
        let state = confined_state(
            &engine,
            confined_with(serde_json::json!({ "evidenceDigest": EXPECTED_DIGEST })),
            None,
            capped_evidence_client(),
        );

        let (status, body) = send(
            state,
            signed_attested_from("/photos/a.jpg", "sa-1", &source),
        )
        .await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&body), "AccessDenied");
        assert!(!body.contains("InternalError"), "{body}");
        assert_eq!(engine.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_unconfined_account_is_unaffected_by_an_oversized_evidence_response() {
        // The other half of the same rule: an ordinary S3 credential asks nothing of its
        // evidence, so a response the gateway declined to read costs it nothing.
        let source = oversized_evidence_service().await;
        let engine = fake_engine().await;
        let state = confined_state(&engine, default_rules(), None, capped_evidence_client());

        let (status, body) = send(
            state,
            signed_attested_from("/photos/a.jpg", "sa-1", &source),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "engine-ok");
    }

    /// An evidence source pointing back into the deployment: the SSRF attempt, and the
    /// canonical target of one.
    const INTERNAL_SOURCE: &str = "http://169.254.169.254/latest/meta-data/{token}";

    #[tokio::test]
    async fn a_confined_account_denies_a_caller_whose_evidence_source_is_refused() {
        // Refusing to dereference is a fetch failure, so ADR-001 §8's rule decides it:
        // the account is confined, therefore deny. What must not happen is a 500 — the
        // caller controls this URL, so a fault here would be a caller-triggered fault.
        let engine = fake_engine().await;
        let state = confined_state(
            &engine,
            confined_with(serde_json::json!({ "evidenceDigest": EXPECTED_DIGEST })),
            None,
            guarded_evidence_client(),
        );

        let (status, body) = send(
            state,
            signed_attested_from("/photos/a.jpg", "sa-1", INTERNAL_SOURCE),
        )
        .await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&body), "AccessDenied");
        assert!(!body.contains("InternalError"), "{body}");
        assert_eq!(engine.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_unconfined_account_is_unaffected_by_a_refused_evidence_source() {
        // The other half, as with an outage: an ordinary S3 credential asks nothing of
        // its evidence, so a source the gateway declines to dial costs it nothing.
        let engine = fake_engine().await;
        let state = confined_state(&engine, default_rules(), None, guarded_evidence_client());

        let (status, body) = send(
            state,
            signed_attested_from("/photos/a.jpg", "sa-1", INTERNAL_SOURCE),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "engine-ok");
    }

    #[tokio::test]
    async fn advanced_mode_confines_the_account_with_the_tenants_own_rego() {
        let rego = format!(
            "package sa_policy\n\ndefault allow = false\n\nallow {{\n\tinput.evidence.evidenceDigest == \"{}\"\n}}\n",
            EXPECTED_DIGEST
        );

        // The matching caller gets through.
        let engine = fake_engine().await;
        let state = confined_state(
            &engine,
            default_rules(),
            Some(&rego),
            FakeEvidenceService::serving(EXPECTED_DIGEST),
        );
        let (status, _) = send(state, signed_attested("/photos/a.jpg", "sa-1")).await;
        assert_eq!(status, StatusCode::OK);

        // An unattested one does not, even though the grant itself carries no conditions.
        let engine = fake_engine().await;
        let state = confined_state(
            &engine,
            default_rules(),
            Some(&rego),
            FakeEvidenceService::serving(EXPECTED_DIGEST),
        );
        let (status, body) = send(state, signed("GET", "/photos/a.jpg", "", "sa-1")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&body), "AccessDenied");
        assert_eq!(engine.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_advanced_mode_module_that_does_not_compile_denies_rather_than_500() {
        let engine = fake_engine().await;
        let state = confined_state(
            &engine,
            default_rules(),
            Some("this is not rego"),
            FakeEvidenceService::serving(EXPECTED_DIGEST),
        );

        let (status, body) = send(state, signed_attested("/photos/a.jpg", "sa-1")).await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&body), "AccessDenied");
        assert!(!body.contains("InternalError"), "{body}");
    }

    #[tokio::test]
    async fn a_listing_shows_a_confined_bucket_to_a_caller_that_can_satisfy_it() {
        // The mirror of `list_buckets_hides_a_bucket_whose_grant_this_caller_cannot_
        // satisfy`: the same listing, the same rules, an attested caller. A confined
        // bucket that never appeared would be a bucket nobody could find.
        let engine = fake_engine().await;
        let state = confined_state(
            &engine,
            confined_with(serde_json::json!({ "evidenceDigest": EXPECTED_DIGEST })),
            None,
            FakeEvidenceService::serving(EXPECTED_DIGEST),
        );

        let (status, body) = send(state, signed_attested("/", "sa-1")).await;

        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("photos"), "{body}");
    }
}

/// The data path has to stay `Send`, and the compiler is unhelpful when it stops being
/// so: axum's `Handler` bound fails with "`s3` is not a handler" and says nothing about
/// why. This asserts the bound directly, so the error names the future and the type that
/// lost it instead.
///
/// It is easy to lose by accident. `axum::body::Body` is `Send` but not `Sync`, so any
/// `&` reference to a struct holding one stops crossing an `.await` — which is why
/// `EncryptedRequest` is split into a body and a context before anything is awaited.
#[cfg(test)]
mod send_bound {
    fn assert_send<T: Send>(_: T) {}

    #[allow(dead_code)]
    fn the_s3_data_path_is_send(state: super::AppState, request: axum::extract::Request) {
        assert_send(super::handle_s3(state, request));
    }
}
