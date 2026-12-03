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
//!
//! ## Object Lock (ADR-002)
//!
//! Three places in the pipeline, all of them *after* step 4 so that nothing about a lock
//! is decided before the caller is known to be allowed the operation at all:
//!
//! - the six lock verbs are served from the retention store at step 5, on every bucket
//!   mode, because the lock is this deployment's record and no backend holds it;
//! - the `x-amz-object-lock-*` headers on a write are honoured by the gateway and never
//!   forwarded (D3), and setting one needs `lock_write` **in addition to** `write` —
//!   otherwise the upload path would be a way around the lock grant;
//! - the same headers come back on a read only to a caller holding `lock_read`, which is
//!   a second policy decision on the same request rather than a different mechanism.
//!
//! and one gate in front of all of it: [`refuse_protected_write`] runs before the backend
//! is resolved and before any mode-specific write path, so an overwrite or a delete of a
//! protected object is refused in **one** place for all three modes rather than once per
//! route. `x-amz-bypass-governance-retention` is decided here too — the header alone is
//! nothing, the `lock_bypass` grant alone is nothing, and neither together touches a
//! legal hold.
//!
//! Every lock action is decided by the same engine, against the same rules, as every other
//! action. A caller's grants are never consulted anywhere else.
//!
//! ## The single-version presentation (ADR-002 §1)
//!
//! A lock-enabled bucket answers as a bucket holding exactly one version per key, because
//! AWS requires versioning for Object Lock and tools check versioning first. Three more
//! places, all of them after step 4 for the same reason:
//!
//! - `?versioning` and `?versions` are served from the gateway on **every** bucket, like
//!   the lock verbs and because no backend under any mode has versioning to report;
//! - a `?versionId=` is checked against the object's current version before anything is
//!   read or changed, and never forwarded to a backend;
//! - `x-amz-version-id` comes back on every response that names one object of a
//!   lock-enabled bucket — on a delete, the id of the version that was removed, which is
//!   why it is minted before the delete rather than after.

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
use gateway_core::object_lock::{
    bypass_requested, check_retention_ceiling, parse_lock_headers, require_signed_lock_headers,
    Bypass, ObjectLock, RequestedLock, HEADER_LEGAL_HOLD, HEADER_MODE, HEADER_RETAIN_UNTIL,
    NO_BUCKET_CONFIGURATION,
};
use gateway_core::versioning::HEADER_VERSION_ID;
use gateway_core::xml::{list_all_my_buckets, BucketEntry};
use gateway_core::{
    classify, Bucket, BucketMode, Decision, GatewayError, NormalizedRequest, Operation,
};
use gateway_core::{
    epoch_seconds_from_http_date, iso8601_from_epoch_seconds, PolicyAction, VersionIds,
};
use gateway_policy::{PolicyEngine, PolicyStore, SubjectPolicy};
use gateway_proxy::conditional::{self, Precondition};
use gateway_proxy::encrypted::xml::DeleteOutcome;
use gateway_proxy::{
    bulk_delete, proxy_to_backend, BackendResolver, BucketProvisioner, ControlPlaneBackendResolver,
    EncryptedGateway, EncryptedRequest, LockRequest, LockStore, ObjectIndex, ObjectLockGateway,
    VersionGuard, VersioningGateway, VersionsRequest,
};
use gateway_store::{PostgresControlPlane, StoreConfig};

use crate::config::ResolvedConfig;

/// Bucket names the gateway cannot serve path-style, because the health probes own them.
///
/// Enforced by the control-plane schema too; repeated here so the data plane never
/// depends on that having been applied.
pub const RESERVED_BUCKET_NAMES: &[&str] = &["healthz", "readyz"];

/// The most of a `CompleteMultipartUpload` response the gateway will read.
///
/// The one place the data path buffers a response body, and it is bounded by the document
/// S3 defines: a `CompleteMultipartUploadResult` is a handful of elements. Two things need
/// it — whether the completion actually completed (a `200` can carry an `<Error>`) and the
/// ETag the version id of ADR-002 §5 is minted over.
const MAX_COMPLETE_RESPONSE: usize = 64 * 1024;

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
    locks: Arc<dyn LockStore>,
    object_lock: Arc<ObjectLockGateway>,
    versions: Arc<VersioningGateway>,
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
    /// The Object Lock retention store (ADR-002), read and written on every bucket mode.
    pub locks: Arc<dyn LockStore>,
    /// The object index, for the exists-test the two lock-creating verbs need on an
    /// encrypted bucket. The same index [`Self::encrypted`] serves from — one authority on
    /// what a bucket contains, not two.
    pub index: Arc<dyn ObjectIndex>,
    /// The key object version ids are minted under (ADR-002 §1.1), derived from the app
    /// master key so it is stable across restarts and across replicas of one deployment.
    pub version_ids: Arc<VersionIds>,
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
            object_lock: Arc::new(ObjectLockGateway::new(
                parts.locks.clone(),
                parts.index.clone(),
            )),
            versions: Arc::new(VersioningGateway::new(
                parts.index.clone(),
                parts.version_ids,
            )),
            locks: parts.locks,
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

    // One minter for the whole process: a version id is a MAC under an HKDF subkey of the
    // app master key, so two of them would be two namespaces for the same object.
    let version_ids = Arc::new(VersionIds::derive(&config.master_key));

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
            version_ids.clone(),
        )),
        locks: control_plane.clone(),
        index: control_plane.clone(),
        version_ids,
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
    let (mut parts, body) = request.into_parts();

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

    // One instant for the whole request, so every comparison in it — a retain-until date,
    // a ceiling, a protection test — agrees about when "now" was.
    let now = now_epoch();

    // Decoded only where something reads it: the encrypted path is keyed by the name the
    // client means, and so is the retention store. On an `internal` or `external` bucket
    // without locking nothing here consumes it, and decoding anyway would turn a key the
    // re-sign path has always proxied — `%FF`, say — into a `400`, which is exactly the
    // "byte-identical without the flag" promise broken for a key nobody asked about.
    let decoded_key = if bucket.mode == BucketMode::ExternalEncrypted || bucket.lock.enabled {
        decode_key(&key)?
    } else {
        String::new()
    };

    // 5a. Every lock header must be covered by the signature, whatever the operation.
    //     Checked here rather than beside the parsing, because it has to hold for the
    //     bypass header on a request that sets no lock at all.
    require_signed_lock_headers(&parts.headers, |name| authed.request.header_is_signed(name))?;

    // 5b. Governance bypass: the header, and the grant that makes it mean anything.
    //
    //     One evaluation for the whole request, taken here so that every path below —
    //     the lock verbs, a write, a delete, a key inside a batch — decides from the same
    //     pair. The policy engine owns the grant half; this module must not become a
    //     second authorization mechanism. The engine is asked only when the header is
    //     actually present, so an ordinary request on a lock-enabled bucket pays nothing.
    //
    //     `authorized` refuses the header outright when the caller does not hold
    //     `lock_bypass`, whatever the object's lock turns out to be (ADR-002 §4). Were it
    //     refused only when it would have mattered, sending it would be a way to ask
    //     which objects are under a GOVERNANCE retention.
    let bypass = if bucket.lock.enabled && bypass_requested(&parts.headers) {
        Bypass {
            requested: true,
            granted: holds(
                &state,
                &authed,
                &bucket,
                &decoded_key,
                PolicyAction::LockBypass,
                &policy,
            ),
        }
    } else {
        Bypass::default()
    };
    bypass.authorized()?;

    // 6. Route and provision. Before the lock verbs, because the two that *create* a lock
    //    have to know the object exists first, and on a plaintext bucket only the backend
    //    can say.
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

    // 6a. `?versionId=` (ADR-002 §1). Before anything is read, changed or deleted: a
    //     request naming a version that is not the current one must not touch the one that
    //     is. An empty value is treated as absent — it names nothing, and refusing it
    //     would be a 404 for a query parameter a client sent by accident.
    //
    //     The check is not the guarantee. It is a round trip of its own, and an operation
    //     that merely *follows* it hands an overwrite landing in between exactly what
    //     §1.1 forbids — the new bytes under the old id, or worse, a delete of the new
    //     object. So the guard carries the discriminator it verified against, and each
    //     path below makes its own operation conditional on it.
    let requested_version =
        gateway_core::s3::param(&query, "versionId").filter(|id| !id.is_empty());
    let version_guard = match &requested_version {
        Some(requested) if version_qualified(operation) => Some(
            state
                .versions
                .require_current_version(&bucket, Some(&backend), &decoded_key, &key, requested)
                .await?,
        ),
        _ => None,
    };

    // 6b. The three versioning verbs (ADR-002 §1), answered from what the gateway already
    //     knows about the bucket — on *every* bucket, not only a lock-enabled one, because
    //     an empty `<VersioningConfiguration/>` and a `VersionId` of `null` are what AWS
    //     answers for a never-versioned bucket and are more accurate than a `501`.
    if operation.is_versioning() {
        return state
            .versions
            .serve(VersionsRequest {
                parts: &parts,
                body: Body::new(body),
                bucket: &bucket,
                backend: Some(&backend),
                operation,
            })
            .await;
    }

    // 6c. The six Object Lock verbs (ADR-002 §2) are answered from the retention store on
    //     every bucket mode: the lock is this deployment's record, no backend holds it,
    //     and on an encrypted bucket the backend does not even know the object's name.
    if operation.is_object_lock() {
        return state
            .object_lock
            .serve(LockRequest {
                parts: &parts,
                body: Body::new(body),
                bucket: &bucket,
                backend: Some(&backend),
                key: &decoded_key,
                encoded_key: &key,
                operation,
                bypass_granted: bypass.granted,
                now,
            })
            .await;
    }

    // 6d. The lock this write will carry: from its own headers, from the bucket's default
    //     rule, or — for a completion — from the intent its `CreateMultipartUpload` left.
    //     Resolved before anything is written, so a request whose lock cannot be honoured
    //     never stores its bytes.
    let upload_id = gateway_core::s3::param(&query, "uploadId");
    let requested_lock = resolve_requested_lock(
        &state,
        &authed,
        &bucket,
        &decoded_key,
        operation,
        upload_id.as_deref(),
        &parts.headers,
        &policy,
        now,
    )
    .await?;

    // 6e. The retention check for the paths whose commit point the gateway does not own.
    //
    //     The one honest answer for `internal` and `external`: the backend write *is* the
    //     commit and we do not own it, so the window between this check and the write
    //     landing cannot be closed from here. It is narrowed to exactly that — the check
    //     is the last thing before the bytes leave — and recorded as a known limitation in
    //     `apps/gateway/README.md` rather than pretended away.
    //
    //     An encrypted bucket's `PutObject` and `DeleteObject` are deliberately absent:
    //     there the retention test, the index commit and the lock write are one
    //     transaction under a per-key advisory lock, so a check here would be a second
    //     authority over the same decision, with a race of its own.
    refuse_protected_write(&state, &bucket, &decoded_key, operation, bypass, now).await?;

    // 6f. A bulk delete on a lock-enabled plaintext bucket is decided per key, which a
    //     forwarded batch cannot be. The encrypted mode serves its own batch from the
    //     index and does not come through here.
    if operation == Operation::DeleteObjects
        && bucket.lock.enabled
        && bucket.mode != BucketMode::ExternalEncrypted
    {
        return bulk_delete_under_lock(
            &state,
            &parts,
            Body::new(body),
            &bucket,
            &backend,
            bypass,
            now,
        )
        .await;
    }

    // 6g. The id of the version a delete is about to remove (ADR-002 §5). Minted now:
    //     after the refusal, so a delete that is going to be denied does not pay for it,
    //     and before the delete, because afterwards there is nothing left to mint it from.
    //
    //     A version-qualified delete has already established it in 6a and is conditional on
    //     it, so it reports the id it was given rather than paying for a second `HEAD`.
    let known_version = match (&requested_version, version_guard.is_some()) {
        (Some(requested), true) => Some(requested.clone()),
        _ if bucket.lock.enabled && operation == Operation::DeleteObject => {
            state
                .versions
                .current_version_id(&bucket, Some(&backend), &decoded_key, &key)
                .await?
        }
        _ => None,
    };

    // An encrypted bucket has nothing on the backend to forward a request to: the names
    // there are opaque and the bytes are ciphertext. The gateway answers it instead.
    let mut response = if bucket.mode == BucketMode::ExternalEncrypted {
        state
            .encrypted
            .serve(EncryptedRequest {
                parts: &parts,
                body: Body::new(body),
                bucket: &bucket,
                backend: &backend,
                // Decoded: the index is keyed by the name the client means, while the
                // re-sign path wants the encoded form its signature covered.
                key: &decoded_key,
                operation,
                // The same chunk chain the re-sign path gets: an encrypted bucket
                // verifies it too, and seals only what it has verified (SUP-129).
                signed_chunks: authed.signed_chunks.as_ref(),
                // Written inside the index transaction on this mode, which is what makes
                // the commit and the lock one event.
                requested_lock,
                // Compared where the row is read, and for a delete inside the per-key
                // advisory-lock transaction — so the version check and the operation it
                // guards are one decision on this mode (ADR-002 §1.1).
                expected_backend_key: version_guard
                    .as_ref()
                    .and_then(|guard| guard.backend_key())
                    .map(str::to_string),
                bypass,
            })
            .await?
    } else {
        // The re-sign path has one conditional, and `If-Match` with the ETag the version
        // id was verified against is exactly the condition the id *is*. A GET or a HEAD is
        // therefore held to it by the backend; a `412` means the version went away between
        // the check and the read, which is `NoSuchVersion`. And because stating a condition
        // is not the same as a backend honouring it — Garage ignores `If-Match` — the
        // gateway judges the answer against the same ETag itself: see
        // [`screen_version_guard`].
        //
        // `DeleteObject` gets no such guard: Garage has no conditional delete, so the
        // window stays open on `internal` and `external` and is recorded in
        // `apps/gateway/README.md` beside the retention one rather than left implied.
        //
        // And the client's *own* conditional headers, taken before that guard overwrites
        // `If-Match`: on this path the backend gets the first word on them and the gateway
        // the last — see [`screen_conditional_read`].
        let conditions = conditional_headers(&parts.headers);

        let guarded = guard_with_if_match(&mut parts, operation, version_guard.as_ref())?;
        withhold_outranked_conditions(&mut parts.headers, &conditions, guarded.is_some());

        // A completion restates each part's checksum, and the algorithm that would have
        // made the backend store one was dropped before re-signing — so the document is
        // re-emitted without them, keeping the two requests consistent whatever the
        // backend is. See `gateway_proxy::multipart`.
        let outbound = if operation == Operation::CompleteMultipartUpload {
            let completion =
                gateway_proxy::multipart::without_part_checksums(&parts.headers, Body::new(body))
                    .await?;
            // The headers now describe the document the backend is about to receive
            // rather than the one that arrived — length, payload hash, and the digests
            // the client stated about its own copy.
            completion.describe(&mut parts.headers)?;
            Body::from(completion.document)
        } else {
            Body::new(body)
        };

        let response = proxy_to_backend(
            parts.clone(),
            outbound,
            &backend,
            &key,
            authed.signed_chunks.as_ref(),
        )
        .await?;
        if guarded.is_some() && response.status() == axum::http::StatusCode::PRECONDITION_FAILED {
            return Err(GatewayError::NoSuchVersion);
        }
        // Before the client's own conditions, because this one decides *which object* the
        // answer is about: a `304` over a representation the id no longer names would tell
        // a cache its stale copy is current.
        let response = screen_version_guard(guarded, response)?;
        screen_conditional_read(operation, &conditions, response)?
    };

    // 7. The lock the write asked for, now that there is an object to attach it to, and
    //    the lock an object already carries, for a reader allowed to see it.
    response = record_requested_lock(
        &state,
        &bucket,
        &decoded_key,
        operation,
        upload_id.as_deref(),
        requested_lock,
        bypass,
        response,
    )
    .await?;
    report_lock_headers(
        &state,
        &authed,
        &bucket,
        &decoded_key,
        operation,
        &policy,
        &mut response,
    )
    .await?;

    // 8. The version this response is about (ADR-002 §5). Not gated on `lock_read` the
    //    way the lock headers are: a version id says nothing about a retention schedule,
    //    and a caller that may read the object may name the bytes it just read.
    report_version_id(
        &state,
        &bucket,
        &decoded_key,
        operation,
        known_version,
        response,
    )
    .await
}

/// The four conditional headers a client sent, kept so that the answer to them does not
/// depend on what the backend chose to implement.
///
/// Taken before [`guard_with_if_match`] replaces `If-Match`: after that the header on the
/// request is the gateway's condition rather than the client's.
fn conditional_headers(headers: &axum::http::HeaderMap) -> axum::http::HeaderMap {
    use axum::http::header::{IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_UNMODIFIED_SINCE};

    let mut kept = axum::http::HeaderMap::new();
    for name in [
        IF_MATCH,
        IF_NONE_MATCH,
        IF_MODIFIED_SINCE,
        IF_UNMODIFIED_SINCE,
    ] {
        if let Some(value) = headers.get(&name) {
            kept.insert(name, value.clone());
        }
    }
    kept
}

/// Keep from the backend the two conditions RFC 9110 §13.2.2 outranks, when something on
/// this request outranks them.
///
/// `If-None-Match` and `If-Modified-Since` are the cheap pair to leave with the backend: it
/// holds the object, and a `304` it answers saves sending a body nobody wanted. But they
/// are also the pair §13.2.2 evaluates *last*, so a backend allowed to answer one when an
/// `If-Match`, an `If-Unmodified-Since` or a version guard was also stated answers the
/// wrong question — and leaves nothing behind to ask the right one with: Garage's `304`
/// carries no `ETag` at all, so [`screen_conditional_read`] would have no validator to
/// judge the outranking condition against.
///
/// So in exactly those cases the backend is asked unconditionally and the gateway decides
/// the whole precedence itself. Everywhere else the request goes out as the client wrote it
/// and a plain cache revalidation still costs one body-less round trip.
fn withhold_outranked_conditions(
    headers: &mut axum::http::HeaderMap,
    conditions: &axum::http::HeaderMap,
    guarded: bool,
) {
    use axum::http::header::{IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_UNMODIFIED_SINCE};

    let outranked = guarded
        || conditions.contains_key(IF_MATCH)
        || conditions.contains_key(IF_UNMODIFIED_SINCE);
    if !outranked {
        return;
    }
    headers.remove(IF_NONE_MATCH);
    headers.remove(IF_MODIFIED_SINCE);
}

/// Hold a proxied read to the conditions its client stated, whatever the backend did with
/// them (RFC 9110 §13.2.2).
///
/// Forwarding the four headers is not the same as honouring them. Garage — the internal
/// engine, and the stand-in for somebody else's S3 in the e2e suite — implements only the
/// two that answer `304`, `If-None-Match` and `If-Modified-Since`, and ignores `If-Match`
/// and `If-Unmodified-Since` outright: a plaintext bucket handed a contradictory `If-Match`
/// served the object the client had just said it did not want. An `external` bucket's
/// backend is somebody else's S3 and may implement any subset of the four, so "the backend
/// decides" is not a contract this gateway can offer at all.
///
/// So the backend gets the first word — it already has the object, and a `304` it answers
/// costs nothing — and the gateway the last, over the validators the response itself
/// carries. No extra round trip: the ETag and `Last-Modified` needed to judge the condition
/// are in the response that just arrived.
///
/// The cost is in the case that fails: on a `GetObject` the backend has by then begun
/// sending a body that is dropped. That is one wasted transfer on a request the client
/// asked to be refused, against one unconditional extra `HEAD` on *every* conditional read
/// if the check ran first instead.
///
/// A response that is neither the object nor a `304` is left alone: an error has already
/// decided the request, and a `404` must not become a `412`.
fn screen_conditional_read(
    operation: Operation,
    conditions: &axum::http::HeaderMap,
    response: Response,
) -> Result<Response, GatewayError> {
    use axum::http::header::{ETAG, LAST_MODIFIED};
    use axum::http::StatusCode;

    if conditions.is_empty() || !matches!(operation, Operation::GetObject | Operation::HeadObject) {
        return Ok(response);
    }
    let not_modified = response.status() == StatusCode::NOT_MODIFIED;
    if !response.status().is_success() && !not_modified {
        return Ok(response);
    }

    let header = |name: axum::http::HeaderName| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    };
    // Without an ETag there is nothing to compare an entity-tag with, and guessing would
    // turn a backend that reports no validator into a `412` on every conditional read.
    // After [`withhold_outranked_conditions`] the only response that reaches here without
    // one is a backend's own `304` over a condition nothing outranked — which is the
    // answer, and is passed through as the backend composed it.
    let Some(etag) = header(ETAG) else {
        return Ok(response);
    };
    let last_modified = header(LAST_MODIFIED)
        .as_deref()
        .and_then(epoch_seconds_from_http_date);

    match conditional::evaluate_read(conditions, &etag, last_modified) {
        Precondition::Failed => Err(GatewayError::PreconditionFailed),
        // Either the response is the object and may be passed on, or the backend already
        // answered `304` over a validator it can see and this gateway cannot — in which
        // case its answer stands, there being no body left here to serve instead.
        Precondition::Serve => Ok(response),
        Precondition::NotModified if not_modified => Ok(response),
        Precondition::NotModified => {
            let mut stripped = Response::new(Body::empty());
            *stripped.status_mut() = StatusCode::NOT_MODIFIED;
            for name in [ETAG, LAST_MODIFIED] {
                if let Some(value) = response.headers().get(&name) {
                    stripped.headers_mut().insert(name, value.clone());
                }
            }
            Ok(stripped)
        }
    }
}

/// Make a plaintext read conditional on the ETag its `?versionId=` was verified against.
///
/// Returns the ETag an `If-Match` was installed with, which is both what makes a backend
/// `412` readable as `NoSuchVersion` rather than as the client's own precondition failing,
/// and what [`screen_version_guard`] judges the answer against when the backend ignored the
/// header instead.
///
/// A client that sent its *own* `If-Match` is not quietly loosened. `If-Match` is a
/// disjunction, so replacing a list with one entry is equivalent only when that entry is in
/// it; when it is not, the request is one that cannot succeed and gets the `412` the backend
/// would have given it.
fn guard_with_if_match<'guard>(
    parts: &mut axum::http::request::Parts,
    operation: Operation,
    guard: Option<&'guard VersionGuard>,
) -> Result<Option<&'guard str>, GatewayError> {
    if !matches!(operation, Operation::GetObject | Operation::HeadObject) {
        return Ok(None);
    }
    let Some(etag) = guard.and_then(|guard| guard.etag()) else {
        return Ok(None);
    };

    let sent = parts
        .headers
        .get(axum::http::header::IF_MATCH)
        .and_then(|value| value.to_str().ok());
    if !gateway_proxy::versions::if_match_admits(sent, etag) {
        return Err(GatewayError::PreconditionFailed);
    }

    let value = axum::http::HeaderValue::from_str(etag).map_err(|_| {
        GatewayError::Backend("the backend reported an ETag that is not a header value".into())
    })?;
    parts.headers.insert(axum::http::header::IF_MATCH, value);
    Ok(Some(etag))
}

/// Hold a version-qualified plaintext read to the version it named, over the ETag the
/// answer itself carries.
///
/// [`guard_with_if_match`] *states* that condition; stating it is not the same as a backend
/// honouring it. Garage ignores `If-Match` outright, so an overwrite landing in the one hop
/// between the version check and this read came back `200` with the new bytes under the old
/// id — which ADR-002 §1.1 forbids, and is the one way of breaking it a client cannot
/// detect. An `external` bucket's backend is somebody else's S3 and may do the same.
///
/// So the gateway re-decides the condition it asked for, exactly as
/// [`screen_conditional_read`] re-decides the client's, and over the validator the response
/// that just arrived already carries: no extra round trip, and the body of a read that lost
/// the race is dropped rather than served.
///
/// A guarded response carrying **no** `ETag` is not served as that version either: there is
/// no validator to clear it with, and whether an id still names these bytes must not come
/// down to whether a backend chose to report one. That is a backend error rather than
/// `NoSuchVersion`, because the version may well still be there and it is the backend's
/// answer that is missing — the same answer [`gateway_proxy::versions`] gives to an
/// ETag-less `HEAD` on the check itself.
///
/// Only a successful response is screened: an error has already decided the request, and a
/// `304` cannot arrive here, because [`withhold_outranked_conditions`] keeps the two headers
/// that could produce one back from a guarded request.
fn screen_version_guard(
    guarded: Option<&str>,
    response: Response,
) -> Result<Response, GatewayError> {
    let Some(verified) = guarded else {
        return Ok(response);
    };
    if !response.status().is_success() {
        return Ok(response);
    }

    let etag = response
        .headers()
        .get(axum::http::header::ETAG)
        .and_then(|value| value.to_str().ok())
        .filter(|etag| !etag.is_empty())
        .ok_or_else(|| {
            GatewayError::Backend(
                "the backend answered a version-qualified read without an ETag, so nothing \
                 says it is still the version that was asked for"
                    .into(),
            )
        })?;
    if !gateway_proxy::conditional::etags_agree(etag, verified) {
        return Err(GatewayError::NoSuchVersion);
    }
    Ok(response)
}

/// Whether `?versionId=` qualifies this operation (ADR-002 §2).
///
/// On anything else it is a query parameter with no meaning here, and is left alone rather
/// than refused — the same thing AWS does with it.
///
/// `DeleteObjects` is deliberately absent. Its per-entry `<VersionId>` is accepted and not
/// checked: validating one would need the object's ETag per key on a plaintext bucket, and
/// the batch is still forwarded whole rather than served per key. SUP-993 is what makes
/// `DeleteObjects` a per-key decision on every mode, and the check belongs with it;
/// `apps/gateway/README.md` records the gap meanwhile.
fn version_qualified(operation: Operation) -> bool {
    matches!(
        operation,
        Operation::GetObject
            | Operation::HeadObject
            | Operation::DeleteObject
            | Operation::GetObjectRetention
            | Operation::PutObjectRetention
            | Operation::GetObjectLegalHold
            | Operation::PutObjectLegalHold
    )
}

/// ADR-002 §5: `x-amz-version-id` on every response of a lock-enabled bucket that names a
/// specific object, and on no response of any other bucket — which is what AWS does for an
/// unversioned bucket.
///
/// `known` is the id this request has already established: the one a `?versionId=` was
/// verified against and the operation was held to, or — for a delete that named no version
/// — the one minted before the object went away. It is reported verbatim where it exists,
/// which is both cheaper and more honest than minting again: a second mint is a second read
/// of a key another writer may have moved on by now, and reporting *that* id for bytes
/// served under the old one is the §1.1 property broken in the response headers.
///
/// Everything else is minted from what the response already carries: the ETag on the two
/// plaintext modes, which costs nothing, and one index read on an encrypted bucket, whose
/// discriminator is the `backend_key` only the index holds.
///
/// `x-amz-delete-marker` is never sent, because this product has no delete markers to
/// report (ADR-002 §1.2).
///
/// A `304` counts as a response that names an object, which is why the gate below is not
/// `is_success()` alone: AWS reports the version id on one, and §5 says *every* response
/// naming one object of a lock-enabled bucket carries it — a conditional read that
/// answered "the version you hold is still the one here" is exactly such a response. The
/// object-lock headers are not reported on a `304`, because those describe the
/// representation and a `304` carries none (RFC 9110 §15.4.5).
async fn report_version_id(
    state: &AppState,
    bucket: &Bucket,
    key: &str,
    operation: Operation,
    known: Option<String>,
    response: Response,
) -> Result<Response, GatewayError> {
    let reportable =
        response.status().is_success() || response.status() == axum::http::StatusCode::NOT_MODIFIED;
    if !bucket.lock.enabled || !reportable {
        return Ok(response);
    }

    match operation {
        // A delete reports the version it removed, which was read before it was removed.
        Operation::DeleteObject => Ok(with_version_id(response, known)),

        Operation::GetObject | Operation::HeadObject | Operation::PutObject => {
            if known.is_some() {
                return Ok(with_version_id(response, known));
            }
            let etag = response
                .headers()
                .get(axum::http::header::ETAG)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string);
            let id = state
                .versions
                .response_version_id(bucket, key, etag.as_deref())
                .await?;
            Ok(with_version_id(response, id))
        }

        Operation::CompleteMultipartUpload => {
            // The completion's ETag is in the body rather than a header: S3 streams that
            // document after the status line has already gone out. On a lock-enabled
            // plaintext bucket the body is already buffered by this point — the lock path
            // reads it to find the `<Error>` a `200` can carry — and it is bounded by the
            // document S3 defines, so reading it is the same trick `read_upload_id` uses.
            let (parts, body) = response.into_parts();
            let bytes =
                gateway_proxy::encrypted::origin::collect(body, MAX_COMPLETE_RESPONSE).await?;
            let etag = std::str::from_utf8(&bytes)
                .ok()
                .and_then(|text| first_element(text, "ETag"));
            let id = state
                .versions
                .response_version_id(bucket, key, etag.as_deref())
                .await?;
            Ok(with_version_id(
                Response::from_parts(parts, Body::from(bytes)),
                id,
            ))
        }

        _ => Ok(response),
    }
}

fn with_version_id(mut response: Response, id: Option<String>) -> Response {
    if let Some(value) = id.and_then(|id| axum::http::HeaderValue::from_str(&id).ok()) {
        response.headers_mut().insert(
            axum::http::HeaderName::from_static(HEADER_VERSION_ID),
            value,
        );
    }
    response
}

/// The text of the first `<name>` element of a small S3 document.
fn first_element(text: &str, name: &str) -> Option<String> {
    let open = text.find(&format!("<{}>", name))? + name.len() + 2;
    let close = text[open..].find(&format!("</{}>", name))? + open;
    Some(text[open..close].trim().to_string()).filter(|value: &String| !value.is_empty())
}

/// Refuse a write or a delete of an object under a retention or a legal hold.
///
/// **One gate, in front of all three modes, before the backend is resolved** — which is
/// what ADR-002 §6 asks for and what stops a mode-specific write path from being a second
/// route around the check. `DeleteObjects` is the one operation that cannot be answered
/// here, because its answer is per key rather than per request; it goes through
/// [`bulk_delete_under_lock`] (plaintext) or the encrypted gateway's own batch, and both
/// decide each key with the same [`ObjectLock::blocks`] this does.
///
/// What is checked where, and why the table is not uniform:
///
/// | Operation | `internal` / `external` | `external_encrypted` |
/// | --- | --- | --- |
/// | `PutObject` | here, immediately before the forward | in the index transaction |
/// | `DeleteObject` | here | in the index transaction |
/// | `CreateMultipartUpload` | here | **here**, advisory |
/// | `CompleteMultipartUpload` | here | in the index transaction |
///
/// An encrypted bucket's `PutObject`, `DeleteObject` and `CompleteMultipartUpload` are
/// absent because the gateway owns their commit point there: the protection test, the
/// index write and the lock write are one transaction under a per-key advisory lock, and a
/// check here would be a second authority over the same decision with a race of its own.
///
/// `CreateMultipartUpload` is the exception on that mode, and deliberately so. It has no
/// commit point to be atomic with — the object does not exist until the completion — so
/// its check can only ever be advisory, and its whole purpose is to fail *before* a client
/// streams gigabytes into a key the completion will refuse. The authoritative refusal
/// stays in the completion's transaction; this one is an early answer to a question that
/// will be asked again.
async fn refuse_protected_write(
    state: &AppState,
    bucket: &Bucket,
    key: &str,
    operation: Operation,
    bypass: Bypass,
    now: i64,
) -> Result<(), GatewayError> {
    if !bucket.lock.enabled {
        return Ok(());
    }

    let plaintext = bucket.mode != BucketMode::ExternalEncrypted;
    let checked = match operation {
        Operation::PutObject | Operation::DeleteObject | Operation::CompleteMultipartUpload => {
            plaintext
        }
        // Advisory on an encrypted bucket, authoritative on a plaintext one — see above.
        Operation::CreateMultipartUpload => true,
        _ => false,
    };
    if !checked {
        return Ok(());
    }

    let blocked = state
        .locks
        .object_lock(&bucket.id, key)
        .await?
        .is_some_and(|lock| lock.blocks(now, bypass));

    if blocked {
        // ADR-002 D2 and §7: with exactly one version, every delete is a permanent delete
        // and an overwrite destroys the protected bytes just as surely — so both take
        // AWS's permanent-delete answer, `403 AccessDenied`, opaque body and all.
        return Err(GatewayError::Forbidden(format!(
            "object lock: '{}' is under a retention or a legal hold",
            key
        )));
    }
    Ok(())
}

/// `POST /{bucket}?delete` on a lock-enabled `internal` or `external` bucket.
///
/// A batch is not one decision. ADR-002 §6 answers a locked key with an `<Error>` inside
/// an otherwise successful `200` and deletes everything else, because that is what an SDK
/// removing a prefix expects — `aws s3 rm --recursive` over a vault has to leave the
/// locked objects standing and take the rest, not fail outright and not take everything.
///
/// Which shape the request takes depends on what the locks say, and the split is for the
/// sake of the ordinary case:
///
/// - **nothing refused, no lock in force and no entry naming a version** — the batch is
///   forwarded exactly as it arrived, one request, and the backend's own `DeleteResult` is
///   the answer. The bytes are unchanged, so the payload hash the re-sign path computes
///   over them is the one it always computed.
/// - **anything refused, any key relying on the bypass, or any entry naming a version** —
///   the surviving keys are deleted one signed request at a time and the document is
///   composed here. A round trip per key, on a path only a client that tried to delete
///   locked bytes or named a version can reach; rewriting the request body instead would
///   mean re-deriving its payload hash and `Content-MD5` and then splicing refusals into
///   whatever the backend answered, which is more machinery than an error path deserves.
///
/// An entry's `<VersionId>` is validated against the key's current version and **never
/// forwarded** (ADR-002 §2): the id is this deployment's, minted over what identifies the
/// stored bytes, and handing it to a backend means a refusal where versioning is off and a
/// version of somebody else's history on an `external` bucket over a real versioned S3.
/// That is why naming one is enough to take the per-key path, where the gateway composes
/// each request itself.
///
/// A deleted key's lock row is cleared afterwards, for the same reason a single
/// `DeleteObject` clears its own: a row that outlived its object would make the next
/// object written at that key report a retention it was never written under.
///
/// **A row is cleared only for a key the backend confirmed it deleted**, and that is the
/// whole reason the forwarded path is narrower than "nothing refused". Without the bypass
/// a surviving row can only be an expired one, which protects nobody, so losing it when
/// the backend failed that key costs nothing. *With* the bypass it can be a `GOVERNANCE`
/// retention still in force — and clearing that for a key the backend did not delete
/// would leave the object standing with its lock gone, which is the one outcome this
/// whole feature exists to prevent. A forwarded batch cannot tell which keys the backend
/// took without parsing its `DeleteResult`, so a batch carrying such a row takes the
/// per-key path instead, where each outcome is known.
#[allow(clippy::too_many_arguments)]
async fn bulk_delete_under_lock(
    state: &AppState,
    parts: &axum::http::request::Parts,
    body: Body,
    bucket: &Bucket,
    backend: &gateway_proxy::ResolvedBackend,
    bypass: Bypass,
    now: i64,
) -> Result<Response, GatewayError> {
    let batch = bulk_delete::read_batch(body, &parts.headers).await?;
    let keys: Vec<String> = batch
        .objects
        .iter()
        .map(|object| object.key.clone())
        .collect();
    let locks = state.locks.object_locks(&bucket.id, &keys).await?;

    let refused: std::collections::BTreeSet<&str> = keys
        .iter()
        .filter(|key| locks.get(*key).is_some_and(|lock| lock.blocks(now, bypass)))
        .map(String::as_str)
        .collect();

    // A key the batch may delete only because this caller may bypass its retention. Such
    // a row is still in force, so it must not be cleared for a key the backend did not
    // actually take — and a forwarded batch cannot say which keys it took. One of these
    // in the batch is therefore enough to send the whole batch down the per-key path.
    let bypassed = locks
        .iter()
        .any(|(key, lock)| !refused.contains(key.as_str()) && lock.is_protected(now));

    // Keys that were deleted and had a lock row, filled in as the deletes are confirmed.
    // A row outliving its object would make the next object written at that key report a
    // retention it was never written under.
    let mut clear: Vec<&str> = Vec::new();

    let response = if refused.is_empty() && !bypassed && !batch.names_a_version {
        let response = proxy_to_backend(
            parts.clone(),
            Body::from(batch.bytes),
            backend,
            // A bulk delete addresses the bucket, not a key.
            "",
            None,
        )
        .await?;
        // Every row here is an expired one — `bypassed` is what kept the live ones off
        // this path — so the backend's own per-key outcomes do not have to be read back.
        // An expired row protects nobody, and ADR-002 already accepts such a row
        // disappearing; losing one for a key the backend happened to fail costs nothing
        // that a later `GET ?retention` was promised.
        if response.status().is_success() {
            clear.extend(locks.keys().map(String::as_str));
        }
        response
    } else {
        let mut outcomes = Vec::with_capacity(batch.objects.len());
        for target in &batch.objects {
            let key = target.key.as_str();
            // ADR-002 §2: an entry may name a version, and it has to name the current one.
            // Checked here and never forwarded — see `gateway_proxy::bulk_delete`. The
            // window between this check and the delete is the one §1 already accepts for a
            // version-qualified `DeleteObject` on a plaintext bucket, for the same reason:
            // S3 has no conditional delete to hold the object still with.
            //
            // **Before the lock**, because that is the order the single-key verbs take: on
            // every mode `DELETE /{key}?versionId=<stale>` answers `NoSuchVersion` whether
            // or not the key is locked — on an encrypted bucket because the comparison is
            // the first thing in the delete's transaction, on a plaintext one because the
            // check runs before the write gate. An entry of a batch has to answer what the
            // verb it stands for answers, and it costs nothing: a lock bucket reports
            // `x-amz-version-id` on every response that names an object, so a caller
            // holding `delete` can read the current id from a `HEAD` regardless.
            if let Some(requested) = &target.version_id {
                match state
                    .versions
                    .require_current_version(
                        bucket,
                        Some(backend),
                        key,
                        &bulk_delete::encode_key_path(key),
                        requested,
                    )
                    .await
                {
                    Ok(_) => {}
                    Err(GatewayError::NoSuchVersion) => {
                        outcomes.push(DeleteOutcome::Failed {
                            key: target.key.clone(),
                            code: "NoSuchVersion",
                            message: "The specified version does not exist.".into(),
                        });
                        continue;
                    }
                    // A backend that could not answer is not a stale version: it is this
                    // key failing, which the batch reports as that key's own error.
                    Err(error) => {
                        tracing::warn!(%error, bucket = %bucket.id, %key, "a bulk delete entry's version could not be checked");
                        outcomes.push(DeleteOutcome::Failed {
                            key: target.key.clone(),
                            code: "InternalError",
                            message: "The object could not be deleted.".into(),
                        });
                        continue;
                    }
                }
            }
            if refused.contains(key) {
                // The same opaque `Access Denied` a refused single delete carries: a batch
                // must not become a probe for which keys are locked and which are absent.
                outcomes.push(DeleteOutcome::Failed {
                    key: target.key.clone(),
                    code: "AccessDenied",
                    message: "Access Denied".into(),
                });
                continue;
            }
            match bulk_delete::delete_one(backend, key).await {
                Ok(()) => {
                    // Confirmed gone — the only state in which this key's lock may go
                    // too. A bypassed `GOVERNANCE` retention cleared for an object the
                    // backend kept would be the object standing with its lock removed.
                    if locks.contains_key(key) {
                        clear.push(key);
                    }
                    outcomes.push(DeleteOutcome::Deleted(target.key.clone()))
                }
                // One key the backend could not delete does not fail the batch, for the
                // same reason a locked one does not — and its lock stays exactly where it
                // was, because the object did.
                Err(error) => {
                    tracing::warn!(%error, bucket = %bucket.id, %key, "a bulk delete key failed");
                    outcomes.push(DeleteOutcome::Failed {
                        key: target.key.clone(),
                        code: "InternalError",
                        message: "The object could not be deleted.".into(),
                    })
                }
            }
        }
        bulk_delete::result_document(&outcomes, batch.quiet)
    };

    for key in clear {
        state
            .locks
            .set_object_lock_if_unprotected(&bucket.id, key, ObjectLock::default(), bypass, now)
            .await?;
    }
    Ok(response)
}

/// Whether this caller holds `action` on this object.
///
/// A second evaluation of the same rules by the same engine — never a second mechanism.
/// ADR-002's three lock actions are independent of the four ordinary ones in both
/// directions, so each has to be asked for separately.
fn holds(
    state: &AppState,
    authed: &AuthenticatedRequest,
    bucket: &Bucket,
    key: &str,
    action: PolicyAction,
    policy: &SubjectPolicy,
) -> bool {
    let mut normalized = normalized_request(authed, bucket, key, Operation::GetObject);
    normalized.action = action;
    state.policy.decide(&normalized, policy) == Decision::Allow
}

/// The lock a write will carry (ADR-002 §4).
///
/// Everything that can refuse the request happens here, before a byte is written: the
/// grant, the bucket's state, the values, and the bucket's retention ceiling. A write that
/// stores its bytes and then fails to store the lock would be the defect this feature
/// exists to fix, in a new place.
///
/// Three sources, in order of precedence: the request's own `x-amz-object-lock-*` headers;
/// for a `CompleteMultipartUpload`, the intent its `CreateMultipartUpload` left behind; and
/// the bucket's default retention rule, which applies only when the request states nothing
/// of its own (§6).
#[allow(clippy::too_many_arguments)]
async fn resolve_requested_lock(
    state: &AppState,
    authed: &AuthenticatedRequest,
    bucket: &Bucket,
    key: &str,
    operation: Operation,
    upload_id: Option<&str>,
    headers: &axum::http::HeaderMap,
    policy: &SubjectPolicy,
    now: i64,
) -> Result<Option<ObjectLock>, GatewayError> {
    // A completion carries no lock headers of its own: its lock was stated at `Create` and
    // has been waiting as an intent, keyed by the upload id so it cannot be another
    // upload's.
    if operation == Operation::CompleteMultipartUpload {
        if !bucket.lock.enabled {
            return Ok(None);
        }
        let intent = match upload_id {
            Some(upload_id) => {
                state
                    .locks
                    .upload_intent(upload_id, &bucket.id, key)
                    .await?
            }
            None => None,
        };
        return Ok(match intent {
            Some(lock) => Some(lock),
            // No intent: the upload stated no lock, so the bucket's default rule applies
            // to the object the completion is about to create.
            None => {
                let rule = state.locks.default_retention(&bucket.id).await?;
                let lock = ObjectLock::from_bucket_default(rule, now);
                (!lock.is_empty()).then_some(lock)
            }
        });
    }

    if !matches!(
        operation,
        Operation::PutObject | Operation::CreateMultipartUpload
    ) {
        return Ok(None);
    }

    let requested = parse_lock_headers(headers, now)?;

    // No lock headers, no locking on the bucket: the path every request took before
    // ADR-002, and nothing below runs.
    if requested.is_none() && !bucket.lock.enabled {
        return Ok(None);
    }

    let Some(requested) = requested else {
        // A lock-enabled bucket applies its default retention rule to a write that states
        // nothing of its own. Read from the store rather than the cached bucket record,
        // because `PUT ?object-lock` can have changed it since.
        let rule = state.locks.default_retention(&bucket.id).await?;
        let lock = ObjectLock::from_bucket_default(rule, now);
        return Ok((!lock.is_empty()).then_some(lock));
    };

    // ADR-002 §4, and AWS's own wording: the headers are never ignored on a bucket that
    // cannot honour them.
    if !bucket.lock.enabled {
        return Err(GatewayError::InvalidRequest(
            NO_BUCKET_CONFIGURATION.to_string(),
        ));
    }

    // In *addition to* `write`, which step 5 already checked. Without this the upload path
    // would be a way around the `lock_write` grant, and a write-only credential could make
    // a bucket's objects undeletable for decades.
    if !holds(state, authed, bucket, key, PolicyAction::LockWrite, policy) {
        return Err(GatewayError::Auth(format!(
            "setting an object lock at upload time needs lock_write, which {} does not hold",
            authed.service_account.id
        )));
    }

    let lock = RequestedLock::resolve(requested);
    if let Some((_, retain_until)) = lock.retention() {
        check_retention_ceiling(retain_until, now, bucket.lock.max_retention_days)?;
    }
    Ok((!lock.is_empty()).then_some(lock))
}

/// Store the lock the write asked for, once the write itself has succeeded.
///
/// What happens where, and why it is not one branch:
///
/// - **encrypted `PutObject` / `CompleteMultipartUpload`** — nothing. The lock was written
///   inside the index transaction, which is the only way the commit and the lock can be
///   one event (ADR-002's race).
/// - **plaintext `PutObject` / `CompleteMultipartUpload`** — write it now, refusing to
///   replace a row that is still protected. The protection check already ran before the
///   forward; this is the second half of it, at the moment the row is touched.
/// - **`CreateMultipartUpload`** — record an intent against the upload id this response
///   just minted, because the object does not exist yet and locking the key now would make
///   the completion refuse its own upload.
/// - **`AbortMultipartUpload`** — discard the intent, and only on a response that says the
///   upload is actually gone. Without this an abandoned upload leaves its lock waiting for
///   whoever completes that key next, which is how one caller's `COMPLIANCE` lands on
///   another caller's bytes.
///
/// Takes and returns the response because two operations have to read their own body: a
/// `CreateMultipartUpload` for the upload id, and a plaintext `CompleteMultipartUpload`
/// for the `<Error>` document AWS can put inside a `200`.
#[allow(clippy::too_many_arguments)]
async fn record_requested_lock(
    state: &AppState,
    bucket: &Bucket,
    key: &str,
    operation: Operation,
    upload_id: Option<&str>,
    requested: Option<ObjectLock>,
    bypass: Bypass,
    response: Response,
) -> Result<Response, GatewayError> {
    if !bucket.lock.enabled {
        return Ok(response);
    }

    // Only a response that says the upload is gone discards its intent, and only for the
    // upload *and key* the request actually named. On any other status the upload is still
    // there, so its lock has to still be waiting for it — a transient `503` on a genuine
    // abort must not silently unlock the completion that follows.
    if operation == Operation::AbortMultipartUpload {
        if let (Some(upload_id), true) = (upload_id, response.status().is_success()) {
            state
                .locks
                .discard_upload_intent(upload_id, &bucket.id, key)
                .await?;
        }
        return Ok(response);
    }

    // A backend that refused the write has nothing to lock. 2xx only, so a 403 or a 404
    // from the backend does not leave a lock over bytes that were never replaced.
    if !response.status().is_success() {
        return Ok(response);
    }

    match operation {
        Operation::CreateMultipartUpload => {
            let Some(lock) = requested else {
                return Ok(response);
            };
            let (upload_id, response) = read_upload_id(response).await?;
            state
                .locks
                .record_upload_intent(&upload_id, &bucket.id, key, lock)
                .await?;
            Ok(response)
        }

        // A delete leaves no object, so it must leave no lock row either: a row outliving
        // its object would make the *next* object at that key report a retention it was
        // never written under. By here the row is either an expired one — the check before
        // the forward refused anything else — or a `GOVERNANCE` retention this caller was
        // allowed to bypass, which is why `bypass` is passed on. Reached only after a 2xx
        // on *this* key, so the object really is gone. The encrypted path clears the row
        // inside the delete's own transaction.
        Operation::DeleteObject if bucket.mode != BucketMode::ExternalEncrypted => {
            state
                .locks
                .set_object_lock_if_unprotected(
                    &bucket.id,
                    key,
                    ObjectLock::default(),
                    bypass,
                    now_epoch(),
                )
                .await?;
            Ok(response)
        }

        Operation::PutObject | Operation::CompleteMultipartUpload => {
            // Already written, atomically, by the index transaction.
            if bucket.mode == BucketMode::ExternalEncrypted {
                if operation == Operation::CompleteMultipartUpload {
                    if let Some(upload_id) = upload_id {
                        state
                            .locks
                            .discard_upload_intent(upload_id, &bucket.id, key)
                            .await?;
                    }
                }
                return Ok(response);
            }

            // AWS can answer `CompleteMultipartUpload` with `200` and an `<Error>`
            // document — a `200` that did not complete anything. Locking on it would put
            // this upload's lock on whatever object happens to sit at that key, which on
            // an `external` bucket may be someone else's. The body is small and already
            // fully formed, so reading it is the same trick `read_upload_id` uses.
            let response = if operation == Operation::CompleteMultipartUpload {
                let (completed, response) = read_completion_outcome(response).await?;
                if !completed {
                    tracing::warn!(
                        bucket = %bucket.id,
                        %key,
                        "the backend answered CompleteMultipartUpload with 200 and an \
                         <Error> body, so no object lock was recorded"
                    );
                    return Ok(response);
                }
                response
            } else {
                response
            };

            let lock = requested.unwrap_or_default();
            // Refusing here is defence in depth rather than the primary check: a blind
            // upsert would let an ordinary write replace a `COMPLIANCE` retention running
            // to 2036 with the bucket default's `GOVERNANCE` for a day.
            //
            // And the failure is reported as a `5xx`, not the `403` the pre-forward check
            // uses, because by this point the backend has already replaced the bytes and
            // consumed the upload. A `403` would tell the client nothing happened. This is
            // reachable only through the plaintext window `apps/gateway/README.md` records
            // as accepted — a retention that landed after the check and before the write.
            if !state
                .locks
                .set_object_lock_if_unprotected(&bucket.id, key, lock, bypass, now_epoch())
                .await?
            {
                tracing::error!(
                    bucket = %bucket.id,
                    %key,
                    operation = operation.name(),
                    "the write landed and its object lock was refused by a retention that \
                     arrived after the pre-forward check; the object's existing lock is \
                     unchanged"
                );
                // The intent goes either way: the upload it belonged to is consumed, so
                // leaving it would hand this lock to the next completion on this key.
                if operation == Operation::CompleteMultipartUpload {
                    if let Some(upload_id) = upload_id {
                        state
                            .locks
                            .discard_upload_intent(upload_id, &bucket.id, key)
                            .await?;
                    }
                }
                return Err(GatewayError::LockNotRecorded(key.to_string()));
            }
            if operation == Operation::CompleteMultipartUpload {
                if let Some(upload_id) = upload_id {
                    state
                        .locks
                        .discard_upload_intent(upload_id, &bucket.id, key)
                        .await?;
                }
            }
            Ok(response)
        }

        _ => Ok(response),
    }
}

/// Whether a `CompleteMultipartUpload` response actually completed anything, and an
/// equivalent response to hand on.
///
/// S3 streams this document after it has already answered `200`, so a failure half way
/// through cannot change the status — it arrives as an `<Error>` element in the body
/// instead. A client that ignores it gets a success for an object that was never created;
/// a *gateway* that ignores it records a lock against whatever object is at that key.
async fn read_completion_outcome(response: Response) -> Result<(bool, Response), GatewayError> {
    let (parts, body) = response.into_parts();
    let bytes = gateway_proxy::encrypted::origin::collect(body, MAX_COMPLETE_RESPONSE).await?;
    let completed = !std::str::from_utf8(&bytes).is_ok_and(|text| text.contains("<Error"));
    Ok((completed, Response::from_parts(parts, Body::from(bytes))))
}

/// The upload id a `CreateMultipartUpload` response just minted, and an equivalent
/// response to hand on.
///
/// The one place the data path buffers a body, and it is bounded by the document S3
/// defines: an `InitiateMultipartUploadResult` is a handful of elements. Buffering is
/// unavoidable — a plaintext bucket's upload id is the *backend's*, so the response is the
/// only place it appears — and it happens only on a lock-enabled bucket for a request that
/// actually asked for a lock.
///
/// A response whose id cannot be read fails the request rather than succeeding without the
/// lock: answering `200` with nothing locked is precisely the defect ADR-002 was filed on.
async fn read_upload_id(response: Response) -> Result<(String, Response), GatewayError> {
    const MAX_CREATE_RESPONSE: usize = 64 * 1024;

    let (parts, body) = response.into_parts();
    let bytes = gateway_proxy::encrypted::origin::collect(body, MAX_CREATE_RESPONSE).await?;

    let upload_id = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| {
            let open = text.find("<UploadId>")? + "<UploadId>".len();
            let close = text[open..].find("</UploadId>")? + open;
            Some(text[open..close].trim().to_string())
        })
        .filter(|id| !id.is_empty())
        .ok_or_else(|| {
            GatewayError::Backend(
                "the backend's CreateMultipartUpload response carried no upload id, so the \
                 object lock this request asked for could not be recorded"
                    .into(),
            )
        })?;

    Ok((upload_id, Response::from_parts(parts, Body::from(bytes))))
}

/// ADR-002 §5: an object's lock headers come back on a read, to a caller holding
/// `lock_read` and to nobody else.
///
/// Omitted rather than refused for a caller with `read` alone: a reader that may not
/// inspect locks can still read bytes it was granted, and failing the GET would be worse.
/// Emitting them to everyone would leak the retention schedule to a credential that was
/// never granted it — a map of exactly which bytes cannot be touched, and until when.
async fn report_lock_headers(
    state: &AppState,
    authed: &AuthenticatedRequest,
    bucket: &Bucket,
    key: &str,
    operation: Operation,
    policy: &SubjectPolicy,
    response: &mut Response,
) -> Result<(), GatewayError> {
    if !bucket.lock.enabled
        || !matches!(operation, Operation::GetObject | Operation::HeadObject)
        || !response.status().is_success()
        || !holds(state, authed, bucket, key, PolicyAction::LockRead, policy)
    {
        return Ok(());
    }

    let Some(lock) = state.locks.object_lock(&bucket.id, key).await? else {
        return Ok(());
    };

    let mut set = |name: &'static str, value: String| {
        if let Ok(value) = axum::http::HeaderValue::from_str(&value) {
            response
                .headers_mut()
                .insert(axum::http::HeaderName::from_static(name), value);
        }
    };
    if let Some((mode, until)) = lock.retention() {
        set(HEADER_MODE, mode.as_str().to_string());
        set(HEADER_RETAIN_UNTIL, iso8601_from_epoch_seconds(until));
    }
    // Only when on: AWS omits the header for an object with no hold, and a client that
    // sees `OFF` where AWS sends nothing has learned something about our storage model.
    if lock.legal_hold {
        set(HEADER_LEGAL_HOLD, "ON".to_string());
    }
    Ok(())
}

/// Seconds since the epoch.
fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_secs() as i64)
        .unwrap_or_default()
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
    use gateway_proxy::{BackStorage, InMemoryBackStorages, InMemoryLockStore, InternalEngine};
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
                // A `CreateMultipartUpload` answers the document S3 answers, because the
                // gateway reads the upload id out of it to key the lock intent an
                // ADR-002 §4 request asked for. `BACKEND_UPLOAD_ID` is the backend's own
                // id, which is the point: on a plaintext bucket the gateway never chose it.
                if query == "?uploads" || query == "?uploads=" {
                    return (
                        StatusCode::OK,
                        format!(
                            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                             <InitiateMultipartUploadResult><Bucket>b</Bucket><Key>k</Key>\
                             <UploadId>{BACKEND_UPLOAD_ID}</UploadId>\
                             </InitiateMultipartUploadResult>"
                        ),
                    )
                        .into_response();
                }
                // The three shapes a lock test needs from a backend it cannot otherwise
                // steer. A key under `refuse-abort/` answers `404 NoSuchUpload` to an
                // abort, as a backend does for an upload that is not there; a key under
                // `complete-error/` answers S3's `200` with an `<Error>` body, which is
                // how `CompleteMultipartUpload` reports a failure it discovered after the
                // status line had already gone out; a key under `refuse-delete/` fails its
                // delete outright, which is the case where a lock row has to survive a
                // batch that answered `200`.
                if req.uri().path().contains("/refuse-delete/")
                    && req.method() == http::Method::DELETE
                {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "<?xml version=\"1.0\"?><Error><Code>SlowDown</Code></Error>".to_string(),
                    )
                        .into_response();
                }
                if req.uri().path().contains("/refuse-abort/")
                    && req.method() == http::Method::DELETE
                {
                    return (
                        StatusCode::NOT_FOUND,
                        "<?xml version=\"1.0\"?><Error><Code>NoSuchUpload</Code></Error>"
                            .to_string(),
                    )
                        .into_response();
                }
                if req.uri().path().contains("/complete-error/") && query.starts_with("?uploadId") {
                    return (
                        StatusCode::OK,
                        "<?xml version=\"1.0\"?><Error><Code>InternalError</Code>\
                         <Message>We encountered an internal error. Please try again.</Message>\
                         </Error>"
                            .to_string(),
                    )
                        .into_response();
                }
                // A completion answers the document S3 answers, ETag included: on a
                // plaintext bucket that element is the only place the completed object's
                // ETag appears, and ADR-002 §1.1 mints the version id over it.
                if req.method() == http::Method::POST && query.starts_with("?uploadId") {
                    return (
                        StatusCode::OK,
                        format!(
                            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                             <CompleteMultipartUploadResult><Bucket>b</Bucket><Key>k</Key>\
                             <ETag>{COMPLETED_ETAG}</ETag></CompleteMultipartUploadResult>"
                        ),
                    )
                        .into_response();
                }
                // Every other success carries an ETag, as a real backend does — the
                // discriminator a plaintext bucket's version id is minted over.
                (
                    StatusCode::OK,
                    [(axum::http::header::ETAG, BACKEND_ETAG)],
                    "engine-ok".to_string(),
                )
                    .into_response()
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

    /// The same fake backend, answering a `ListObjectsV2` with the keys it is given.
    ///
    /// `ListObjectVersions` on a plaintext bucket is a re-rendering of that listing
    /// (ADR-002, *Consequences*), so a fake that answers `engine-ok` to everything cannot
    /// witness the projection — only a real `ListBucketResult` can.
    async fn fake_engine_listing(objects: &[(&str, &str)]) -> FakeEngine {
        let mut contents = String::new();
        for (key, etag) in objects {
            contents.push_str(&format!(
                "<Contents><Key>{}</Key>\
                 <LastModified>2026-12-01T10:17:32.000Z</LastModified>\
                 <ETag>{}</ETag><Size>7</Size></Contents>",
                urlencoding::encode(key),
                etag.replace('"', "&quot;")
            ));
        }
        let listing = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <Name>bkt</Name><IsTruncated>false</IsTruncated>\
             <EncodingType>url</EncodingType>{}</ListBucketResult>",
            contents
        );

        let seen = Arc::new(Mutex::new(Vec::new()));
        let signers = Arc::new(Mutex::new(Vec::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let (s, k, c) = (seen.clone(), signers.clone(), calls.clone());

        let app = Router::new().fallback(any(move |req: Request| {
            let (s, k, c, listing) = (s.clone(), k.clone(), c.clone(), listing.clone());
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
                if query.contains("list-type=2") {
                    return (StatusCode::OK, listing).into_response();
                }
                (StatusCode::OK, "engine-ok".to_string()).into_response()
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

    /// The same fake backend, with an overwrite landing **between** the version check and
    /// the operation it guards — the race ADR-002 §1.1 forbids, and the one a backup tool
    /// walks into whenever it prunes by stored version id while something rewrites the key.
    ///
    /// The `HEAD` is the version check; answering it flips the object's ETag, so whatever
    /// runs next is looking at different bytes.
    ///
    /// `honours_if_match` is which kind of backend it then is, because the answer must not
    /// depend on that: `true` is a real S3, whose `412` the gateway turns into
    /// `NoSuchVersion`, and `false` is Garage, which ignores the header and serves the new
    /// bytes `200` — leaving the gateway's own comparison of the response's ETag with the
    /// verified one as the only thing that refuses them (SUP-1006).
    async fn fake_engine_overwritten_after_the_check(honours_if_match: bool) -> FakeEngine {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let signers = Arc::new(Mutex::new(Vec::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let overwritten = Arc::new(AtomicUsize::new(0));
        let (s, k, c) = (seen.clone(), signers.clone(), calls.clone());

        let app = Router::new().fallback(any(move |req: Request| {
            let (s, k, c, overwritten) = (s.clone(), k.clone(), c.clone(), overwritten.clone());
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

                let etag = if overwritten.load(Ordering::SeqCst) == 0 {
                    BACKEND_ETAG
                } else {
                    OVERWRITTEN_ETAG
                };
                // The version check is a HEAD; the rewrite lands the moment it is answered.
                if req.method() == http::Method::HEAD {
                    overwritten.store(1, Ordering::SeqCst);
                }
                let if_match = req
                    .headers()
                    .get(http::header::IF_MATCH)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string);
                if let Some(wanted) = if_match.filter(|_| honours_if_match) {
                    if wanted != etag {
                        return (
                            StatusCode::PRECONDITION_FAILED,
                            "<?xml version=\"1.0\"?><Error><Code>PreconditionFailed</Code></Error>"
                                .to_string(),
                        )
                            .into_response();
                    }
                }
                (
                    StatusCode::OK,
                    [(axum::http::header::ETAG, etag)],
                    "engine-ok".to_string(),
                )
                    .into_response()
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
            lock: Default::default(),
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

    /// A bucket created with Object Lock on, and a retention ceiling (ADR-002 §10, §6.1).
    fn locked_bucket(workspace: &str, name: &str, id: &str) -> Bucket {
        Bucket {
            lock: gateway_core::BucketLock {
                enabled: true,
                default_retention: None,
                max_retention_days: Some(365),
            },
            ..bucket(workspace, name, id)
        }
    }

    /// A lock-enabled bucket in the one mode the gateway *serves*: its version id comes
    /// from the object index rather than from a backend ETag, so it is a second
    /// implementation of §1.1 and needs its own coverage.
    fn locked_encrypted_bucket(workspace: &str, name: &str, id: &str) -> Bucket {
        Bucket {
            mode: BucketMode::ExternalEncrypted,
            back_storage_id: Some("bs-1".into()),
            backend_bucket: Some(BACKEND_BUCKET.into()),
            ..locked_bucket(workspace, name, id)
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
            .with_bucket(locked_bucket("ws-1", "vault", "bkt-5"))
            .with_bucket(locked_encrypted_bucket("ws-1", "sealed-vault", "bkt-6"))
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

    /// The upload id the fake backend mints. The gateway has to read it out of the
    /// `CreateMultipartUpload` response, because on a plaintext bucket the id is the
    /// backend's and appears nowhere else.
    const BACKEND_UPLOAD_ID: &str = "backend-upload-7f3c";

    /// A `CompleteMultipartUpload` body with a part list, as a client actually sends one.
    ///
    /// An empty document used to reach the backend untouched; since SUP-999 the re-sign
    /// path re-emits the part list without the checksums the client restates in it, so a
    /// completion has to carry a list the gateway can read — which is what every SDK
    /// sends and what S3 itself requires.
    const COMPLETION: &str = concat!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber>",
        "<ETag>\"etag-1\"</ETag></Part></CompleteMultipartUpload>",
    );

    /// The ETag the fake backend reports for an object, and the one it reports for a
    /// completed multipart upload. A plaintext bucket's version id is minted over it
    /// (ADR-002 §1.1), so a test can tell "a different object" from "the same one".
    const BACKEND_ETAG: &str = "\"d41d8cd98f00b204e9800998ecf8427e\"";
    const COMPLETED_ETAG: &str = "\"3858f62230ac3c915f300c664312c11f-2\"";
    /// What the object's ETag becomes once the racing overwrite has landed.
    const OVERWRITTEN_ETAG: &str = "\"0cc175b9c0f1b6a831c399e269772661\"";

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
                test_version_ids(),
            )),
            locks: Arc::new(InMemoryLockStore::new()),
            index: Arc::new(gateway_proxy::InMemoryObjectIndex::new()),
            version_ids: test_version_ids(),
            readiness: Arc::new(AlwaysReady),
        })
        .unwrap()
    }

    /// A fixed version-id key, so a test can assert that two responses agree about an
    /// object's version rather than only that each carried *some* id.
    fn test_version_ids() -> Arc<VersionIds> {
        Arc::new(VersionIds::derive(&gateway_core::MasterKey::from_bytes(
            [3u8; 32],
        )))
    }

    fn state_with(engine: &FakeEngine, rules: Vec<PolicyRule>) -> AppState {
        state_with_external(engine, engine, rules)
    }

    /// The same state, with the retention store handed back so a test can read what the
    /// pipeline wrote into it.
    ///
    /// `vault` is an `internal` bucket here, so the object-exists test the two
    /// lock-creating verbs run goes to the fake engine — which answers `200` to anything,
    /// and so reports every key as present. The refusal for a key that is *not* there is
    /// covered where a backend that can say so exists: in `gateway-proxy`'s own tests
    /// against the index, and end-to-end against Garage.
    fn state_with_locks(
        engine: &FakeEngine,
        rules: Vec<PolicyRule>,
        locks: Arc<InMemoryLockStore>,
    ) -> AppState {
        let mut state = state_with_external(engine, engine, rules);
        state.object_lock = Arc::new(gateway_proxy::ObjectLockGateway::new(
            locks.clone(),
            Arc::new(gateway_proxy::InMemoryObjectIndex::new()),
        ));
        state.locks = locks;
        state
    }

    /// The same state, with one object index shared by the encrypted data path and by
    /// everything else that reads it — the versioning and lock surfaces.
    ///
    /// Production wires all three to the same `PostgresControlPlane`; two in-memory
    /// instances would be a bucket whose contents depend on which surface is asking.
    fn state_with_index(
        engine: &FakeEngine,
        rules: Vec<PolicyRule>,
        index: Arc<gateway_proxy::InMemoryObjectIndex>,
    ) -> AppState {
        let mut state = state_with_external(engine, engine, rules);
        state.backends = Arc::new(ControlPlaneBackendResolver::new(
            InternalEngine {
                endpoint: engine.endpoint.clone(),
                access_key: ENGINE_ACCESS_KEY.into(),
                secret_key: "SK1".into(),
                region: "garage".into(),
            },
            Arc::new(
                InMemoryBackStorages::new()
                    .with_bucket("bkt-4", back_storage(&engine.endpoint))
                    .with_bucket("bkt-6", back_storage(&engine.endpoint)),
            ),
        ));
        state.encrypted = Arc::new(EncryptedGateway::new(
            index.clone(),
            Arc::new(gateway_proxy::InMemoryBucketKeys::new()),
            gateway_crypto::DEFAULT_CHUNK_SIZE,
            test_version_ids(),
        ));
        state.versions = Arc::new(VersioningGateway::new(index.clone(), test_version_ids()));
        state.object_lock = Arc::new(gateway_proxy::ObjectLockGateway::new(
            state.locks.clone(),
            index,
        ));
        state
    }

    /// An object in the index, as the encrypted write path would have left it — empty, so
    /// a `GET` of it never asks the backend for ciphertext there is none of.
    async fn indexed(index: &gateway_proxy::InMemoryObjectIndex, key: &str, backend_key: &str) {
        use gateway_proxy::{IndexedObject, ObjectIndex as _};
        index
            .put_object(
                "bkt-6",
                &IndexedObject {
                    object_key: key.into(),
                    backend_key: backend_key.into(),
                    size: 0,
                    content_type: None,
                    etag: "\"d41d8cd98f00b204e9800998ecf8427e\"".into(),
                    layout: gateway_crypto::ObjectLayout {
                        chunk_size: 65536,
                        parts: Vec::new(),
                    },
                    wrapped_dek: "wrapped".into(),
                    user_metadata: Default::default(),
                    last_modified: "2026-12-01T10:00:00.000Z".into(),
                },
            )
            .await
            .unwrap();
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

    // ------------------------------------------------------------ Object Lock (ADR-002)

    /// `vault` is created with Object Lock on and a 365-day ceiling; `photos` is not.
    const VAULT: &str = "/vault/a.jpg";

    /// Rules for a caller granted the ordinary four on `vault`, plus whichever lock
    /// actions a test names.
    ///
    /// The same lock actions are granted on `photos` (`bkt-1`), which has no locking: that
    /// is how a test can tell "refused for want of a grant" apart from "refused because
    /// this bucket has no Object Lock", which are different answers to different questions.
    fn vault_rules(lock_actions: &[&str]) -> Vec<PolicyRule> {
        default_rules()
            .into_iter()
            .chain(
                ["read", "write", "delete", "list"]
                    .iter()
                    .chain(lock_actions.iter())
                    .map(|action| PolicyRule::allow("sa-1", "/s3/bkt-5/**", action)),
            )
            // `sealed-vault`, the lock-enabled encrypted bucket: granted identically,
            // because the lock and versioning surfaces are not where the modes differ.
            .chain(
                ["read", "write", "delete", "list"]
                    .iter()
                    .chain(lock_actions.iter())
                    .map(|action| PolicyRule::allow("sa-1", "/s3/bkt-6/**", action)),
            )
            .chain(
                lock_actions
                    .iter()
                    .map(|action| PolicyRule::allow("sa-1", "/s3/bkt-1/**", action)),
            )
            .collect()
    }

    /// A signed request whose extra headers are deliberately **outside** the signature's
    /// `SignedHeaders`.
    ///
    /// That is the shape a presigned URL has — signed with `host` alone — and the shape
    /// every lock header must be refused in. Every other test uses [`signed_with`], which
    /// signs what it sends.
    fn signed_unsigned_headers(
        method: &str,
        path: &str,
        query: &str,
        sa_id: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Request {
        let mut request = signed(method, path, query, sa_id);
        for (name, value) in headers {
            request.headers_mut().insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        *request.body_mut() = Body::from(body.to_string());
        request
    }

    /// A signed request carrying extra headers and a body, with the signature covering
    /// them — which is how an SDK signs a request, and what the gateway now requires for
    /// every `x-amz-object-lock-*` header.
    fn signed_with(
        method: &str,
        path: &str,
        query: &str,
        sa_id: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Request {
        let access_key = AccessKeyPayload::plain(sa_id).encode();
        let secret = derive_secret_key(&access_key, SALT);
        let extra: Vec<(String, String)> = headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        let signed = sign_s3_request(&SigningParams {
            method,
            path,
            query,
            host: HOST,
            access_key: &access_key,
            secret_key: &secret,
            region: "us-east-1",
            payload_hash: "UNSIGNED-PAYLOAD",
            extra_headers: &extra,
        });

        let uri = if query.is_empty() {
            path.to_string()
        } else {
            format!("{}?{}", path, query)
        };
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", HOST)
            .header("x-amz-date", &signed.x_amz_date)
            .header("x-amz-content-sha256", &signed.x_amz_content_sha256)
            .header("authorization", &signed.authorization);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(Body::from(body.to_string())).unwrap()
    }

    /// A retain-until date the tests can set: far enough ahead to outlive any clock here,
    /// and inside `vault`'s 365-day ceiling.
    fn soon() -> String {
        soon_days(30)
    }

    /// A retain-until date `days` ahead. Over 365 it is outside `vault`'s ceiling, which
    /// is what the ceiling tests want.
    fn soon_days(days: i64) -> String {
        gateway_core::iso8601_from_epoch_seconds(now_epoch() + days * 86_400)
    }

    fn retention_body(mode: &str, until: &str) -> String {
        format!(
            "<Retention><Mode>{}</Mode><RetainUntilDate>{}</RetainUntilDate></Retention>",
            mode, until
        )
    }

    #[tokio::test]
    async fn the_lock_verbs_are_answered_by_the_gateway_and_never_reach_a_backend() {
        // ADR-002 §2: the lock is this deployment's record, so no backend is asked about
        // it — not even on an `internal` bucket, where there is one that would answer.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let state = || {
            state_with_locks(
                &engine,
                vault_rules(&["lock_read", "lock_write"]),
                locks.clone(),
            )
        };
        let until = soon();

        let (status, _) = send(
            state(),
            signed_with(
                "PUT",
                VAULT,
                "retention=",
                "sa-1",
                &[],
                &retention_body("GOVERNANCE", &until),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, body) = send(state(), signed("GET", VAULT, "retention=", "sa-1")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<Mode>GOVERNANCE</Mode>"), "{body}");
        assert!(
            body.contains(&format!("<RetainUntilDate>{until}</RetainUntilDate>")),
            "{body}"
        );

        // The bucket configuration round-trips through the same path.
        let (status, _) = send(
            state(),
            signed_with(
                "PUT",
                "/vault",
                "object-lock=",
                "sa-1",
                &[],
                "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>\
                 <Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>30</Days></DefaultRetention></Rule>\
                 </ObjectLockConfiguration>",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (_, body) = send(state(), signed("GET", "/vault", "object-lock=", "sa-1")).await;
        assert!(
            body.contains("<Mode>GOVERNANCE</Mode><Days>30</Days>"),
            "{body}"
        );

        // No lock subresource was forwarded: the documents came from the retention store.
        // The backend *is* spoken to on the way — one CreateBucket to provision the
        // internal bucket, and a HEAD per lock-creating verb to check the object is there
        // — and neither of those asks it about a lock.
        let seen = engine.seen.lock().unwrap().clone();
        assert!(
            !seen.iter().any(|request| request.contains("retention")
                || request.contains("object-lock")
                || request.contains("legal-hold")),
            "a lock subresource reached the backend: {seen:?}"
        );
        assert!(seen.iter().all(
            |request| request.starts_with("PUT /bkt-5") || request.starts_with("HEAD /bkt-5/")
        ));
    }

    #[tokio::test]
    async fn each_lock_verb_needs_its_own_action_and_not_read_or_write() {
        // ADR-002 §8. A caller holding every ordinary action and no lock action must be
        // refused all six, or the lock grants would be decoration.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let until = soon();

        let cases: &[(&str, &str, &str, &str, &str)] = &[
            ("GET", "/vault", "object-lock=", "", "lock_read"),
            (
                "PUT",
                "/vault",
                "object-lock=",
                "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>",
                "lock_write",
            ),
            ("GET", VAULT, "retention=", "", "lock_read"),
            ("GET", VAULT, "legal-hold=", "", "lock_read"),
            (
                "PUT",
                VAULT,
                "legal-hold=",
                "<LegalHold><Status>ON</Status></LegalHold>",
                "lock_write",
            ),
        ];

        for (method, path, query, body, needed) in cases {
            // Without the action: 403, and the body says nothing about why.
            let (status, response) = send(
                state_with_locks(&engine, vault_rules(&[]), locks.clone()),
                signed_with(method, path, query, "sa-1", &[], body),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}?{query}");
            assert_eq!(error_code(&response), "AccessDenied");

            // With it: served, or at least not refused for the grant.
            let (status, _) = send(
                state_with_locks(&engine, vault_rules(&[needed]), locks.clone()),
                signed_with(method, path, query, "sa-1", &[], body),
            )
            .await;
            assert_ne!(status, StatusCode::FORBIDDEN, "{method} {path}?{query}");
        }

        // `PUT ?retention` on its own, because it is the one whose body depends on a date.
        let (status, _) = send(
            state_with_locks(&engine, vault_rules(&[]), locks.clone()),
            signed_with(
                "PUT",
                VAULT,
                "retention=",
                "sa-1",
                &[],
                &retention_body("GOVERNANCE", &until),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = send(
            state_with_locks(&engine, vault_rules(&["lock_write"]), locks.clone()),
            signed_with(
                "PUT",
                VAULT,
                "retention=",
                "sa-1",
                &[],
                &retention_body("GOVERNANCE", &until),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn setting_a_lock_at_upload_time_needs_lock_write_as_well_as_write() {
        // ADR-002 §4, and the reason it is not just `write`: a COMPLIANCE lock removes
        // *everyone's* ability to delete, so a write-only credential that could set one
        // could make a customer's own storage permanent.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let until = soon();
        let lock_headers = [
            ("x-amz-object-lock-mode", "COMPLIANCE"),
            ("x-amz-object-lock-retain-until-date", until.as_str()),
        ];

        let (status, body) = send(
            state_with_locks(&engine, vault_rules(&[]), locks.clone()),
            signed_with("PUT", VAULT, "", "sa-1", &lock_headers, "bytes"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&body), "AccessDenied");
        // Refused *before* the write: the object was never addressed, and nothing was
        // locked. (The backend does see a CreateBucket, which provisions the internal
        // bucket and writes no object.)
        assert!(
            !engine
                .seen
                .lock()
                .unwrap()
                .iter()
                .any(|request| request.contains("/bkt-5/a.jpg")),
            "the object was written despite the refusal"
        );
        assert_eq!(locks.object_lock("bkt-5", "a.jpg").await.unwrap(), None);

        // With `lock_write`, the headers are honoured and the lock is where the retention
        // verbs read it — which is the whole defect ADR-002 set out to fix, since this
        // request used to answer 200 with nothing locked anywhere.
        let (status, _) = send(
            state_with_locks(
                &engine,
                vault_rules(&["lock_write", "lock_read"]),
                locks.clone(),
            ),
            signed_with("PUT", VAULT, "", "sa-1", &lock_headers, "bytes"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, body) = send(
            state_with_locks(&engine, vault_rules(&["lock_read"]), locks.clone()),
            signed("GET", VAULT, "retention=", "sa-1"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<Mode>COMPLIANCE</Mode>"), "{body}");
    }

    #[tokio::test]
    async fn an_upload_time_lock_header_is_checked_before_a_byte_is_written() {
        // Every refusal has to land before the write, or the bytes are stored under a lock
        // the request was told it could not have.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let rules = || vault_rules(&["lock_write"]);

        /// One case: the headers a request sent, the status it must get, the code in it.
        type Case = (
            &'static [(&'static str, &'static str)],
            StatusCode,
            &'static str,
        );

        let cases: &[Case] = &[
            // A mode with no date is not a retention (ADR-002 §4).
            (
                &[("x-amz-object-lock-mode", "GOVERNANCE")],
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
            ),
            (
                &[(
                    "x-amz-object-lock-retain-until-date",
                    "2027-01-01T00:00:00Z",
                )],
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
            ),
            // A value outside the mode enum.
            (
                &[
                    ("x-amz-object-lock-mode", "ARCHIVE"),
                    (
                        "x-amz-object-lock-retain-until-date",
                        "2027-01-01T00:00:00Z",
                    ),
                ],
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
            ),
            // A malformed date.
            (
                &[
                    ("x-amz-object-lock-mode", "GOVERNANCE"),
                    ("x-amz-object-lock-retain-until-date", "next Tuesday"),
                ],
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
            ),
            // A date in the past: a lock that protects nothing, reported as locked.
            (
                &[
                    ("x-amz-object-lock-mode", "GOVERNANCE"),
                    (
                        "x-amz-object-lock-retain-until-date",
                        "2020-01-01T00:00:00Z",
                    ),
                ],
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
            ),
            // Past the bucket's 365-day ceiling (ADR-002 §6.1).
            (
                &[
                    ("x-amz-object-lock-mode", "COMPLIANCE"),
                    (
                        "x-amz-object-lock-retain-until-date",
                        "2126-01-01T00:00:00Z",
                    ),
                ],
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
            ),
            // A legal hold outside its enum.
            (
                &[("x-amz-object-lock-legal-hold", "yes")],
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
            ),
        ];

        for (headers, expected, code) in cases {
            let (status, body) = send(
                state_with_locks(&engine, rules(), locks.clone()),
                signed_with("PUT", VAULT, "", "sa-1", headers, "bytes"),
            )
            .await;
            assert_eq!(status, *expected, "{headers:?}: {body}");
            assert_eq!(error_code(&body), *code, "{headers:?}");
            // The object itself was never addressed: every refusal lands before the
            // bytes leave. Provisioning the internal bucket is the only thing the backend
            // hears, and it writes no object.
            assert!(
                !engine
                    .seen
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|request| request.contains("/bkt-5/a.jpg")),
                "{headers:?} reached the object"
            );
        }

        // The ceiling's refusal is the one that says why, because the caller can act on it.
        let (_, body) = send(
            state_with_locks(&engine, rules(), locks.clone()),
            signed_with(
                "PUT",
                VAULT,
                "",
                "sa-1",
                &[
                    ("x-amz-object-lock-mode", "COMPLIANCE"),
                    (
                        "x-amz-object-lock-retain-until-date",
                        "2126-01-01T00:00:00Z",
                    ),
                ],
                "bytes",
            ),
        )
        .await;
        assert!(body.contains("365"), "{body}");
    }

    #[tokio::test]
    async fn the_lock_headers_come_back_on_a_read_only_to_a_caller_holding_lock_read() {
        // ADR-002 §5. Omitted rather than refused for a reader with `read` alone: it may
        // not inspect locks, and it may still read the bytes it was granted. Emitting them
        // to everyone would hand out a map of which objects cannot be touched, and until
        // when.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let until = soon();

        send(
            state_with_locks(&engine, vault_rules(&["lock_write"]), locks.clone()),
            signed_with(
                "PUT",
                VAULT,
                "",
                "sa-1",
                &[
                    ("x-amz-object-lock-mode", "GOVERNANCE"),
                    ("x-amz-object-lock-retain-until-date", until.as_str()),
                    ("x-amz-object-lock-legal-hold", "ON"),
                ],
                "bytes",
            ),
        )
        .await;

        let headers_of = |actions: &'static [&'static str]| {
            let (engine, locks) = (&engine, locks.clone());
            async move {
                let state = state_with_locks(engine, vault_rules(actions), locks);
                let response = router(state)
                    .oneshot(signed("HEAD", VAULT, "", "sa-1"))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                response.headers().clone()
            }
        };

        let reader = headers_of(&[]).await;
        assert!(reader.get("x-amz-object-lock-mode").is_none());
        assert!(reader.get("x-amz-object-lock-retain-until-date").is_none());
        assert!(reader.get("x-amz-object-lock-legal-hold").is_none());

        let inspector = headers_of(&["lock_read"]).await;
        assert_eq!(
            inspector.get("x-amz-object-lock-mode").unwrap(),
            "GOVERNANCE"
        );
        assert_eq!(
            inspector
                .get("x-amz-object-lock-retain-until-date")
                .unwrap(),
            until.as_str()
        );
        assert_eq!(inspector.get("x-amz-object-lock-legal-hold").unwrap(), "ON");
    }

    #[tokio::test]
    async fn a_bucket_without_the_flag_behaves_exactly_as_it_did_before_object_lock() {
        // The promise this whole change rests on, asserted rather than assumed. `photos`
        // was never created with locking, so: the verbs refuse, the headers are an error
        // rather than silently dropped, and an ordinary request is untouched.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let state = || {
            state_with_locks(
                &engine,
                vault_rules(&["lock_read", "lock_write"]),
                locks.clone(),
            )
        };

        // `GET ?object-lock` is the one that answers 404: it is asking for a configuration
        // that does not exist. Enabling it afterwards is 409 — AWS's restriction, kept.
        let (status, body) = send(state(), signed("GET", "/photos", "object-lock=", "sa-1")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(error_code(&body), "ObjectLockConfigurationNotFoundError");

        let (status, body) = send(
            state(),
            signed_with(
                "PUT",
                "/photos",
                "object-lock=",
                "sa-1",
                &[],
                "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(error_code(&body), "InvalidBucketState");

        // The object verbs are requests that cannot be made against this bucket at all.
        for (method, query, body) in [
            ("GET", "retention=", ""),
            ("GET", "legal-hold=", ""),
            (
                "PUT",
                "legal-hold=",
                "<LegalHold><Status>ON</Status></LegalHold>",
            ),
        ] {
            let (status, response) = send(
                state(),
                signed_with(method, "/photos/a.jpg", query, "sa-1", &[], body),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{method} ?{query}");
            assert_eq!(error_code(&response), "InvalidRequest");
            assert!(response.contains("Bucket is missing Object Lock Configuration"));
        }

        // The upload-time headers are an error, never ignored: a 200 with nothing locked
        // is the defect ADR-002 exists to fix, and it must not survive on this bucket.
        let (status, body) = send(
            state(),
            signed_with(
                "PUT",
                "/photos/a.jpg",
                "",
                "sa-1",
                &[
                    ("x-amz-object-lock-mode", "GOVERNANCE"),
                    ("x-amz-object-lock-retain-until-date", soon().as_str()),
                ],
                "bytes",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error_code(&body), "InvalidRequest");

        // And an ordinary request is byte-for-byte the request it was — one CreateBucket
        // for the internal engine, then the GET, exactly as
        // `a_granted_read_reaches_the_engine_under_the_bucket_id` pins it. Each `state()`
        // has its own provisioner cache, so the `PUT` is this call's own.
        let before = engine.seen.lock().unwrap().len();
        let (status, body) = send(state(), signed("GET", "/photos/2026/a.jpg", "", "sa-1")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "engine-ok");
        assert_eq!(
            engine.seen.lock().unwrap()[before..],
            ["PUT /bkt-1", "GET /bkt-1/2026/a.jpg"]
        );
    }

    // ------------------------------------- the single-version surface (ADR-002 §1)

    /// The response in full, for the two assertions a body cannot carry: a header, and a
    /// status on a response with no body at all.
    async fn send_response(
        state: AppState,
        request: Request,
    ) -> (StatusCode, axum::http::HeaderMap, String) {
        let response = router(state).oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }

    fn version_id_of(headers: &axum::http::HeaderMap) -> Option<String> {
        headers
            .get("x-amz-version-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    }

    #[tokio::test]
    async fn a_lock_bucket_reports_versioning_enabled_and_every_other_bucket_answers_empty() {
        // The whole reason this exists (ADR-002 §1): AWS requires versioning for Object
        // Lock, so `object-lock: Enabled` beside `versioning: not enabled` is a
        // combination no real S3 emits and a backup tool reads as "unprotected". Both
        // columns are served, because `null` and an empty configuration are what AWS
        // answers for a never-versioned bucket and are more accurate than the `501` that
        // preceded them.
        let engine = fake_engine().await;
        let state = || state_with(&engine, vault_rules(&[]));

        let (status, body) = send(state(), signed("GET", "/vault", "versioning=", "sa-1")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<Status>Enabled</Status>"), "{body}");

        let (status, body) = send(state(), signed("GET", "/photos", "versioning=", "sa-1")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<VersioningConfiguration"), "{body}");
        assert!(!body.contains("<Status>"), "{body}");

        // Answered by the gateway: no backend under any of the three modes has versioning
        // to report, so a request that reached one would be answered by something that
        // cannot know.
        assert!(
            !engine
                .seen
                .lock()
                .unwrap()
                .iter()
                .any(|seen| seen.contains("versioning")),
            "{:?}",
            engine.seen.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn versioning_is_a_consequence_of_the_lock_flag_and_not_a_client_setting() {
        let engine = fake_engine().await;
        let state = || state_with(&engine, vault_rules(&[]));
        const ENABLED: &str =
            "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
        const SUSPENDED: &str =
            "<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>";

        // The idempotent `Enabled` is accepted, which is why this verb is served at all:
        // backup and compliance tools call it to *ensure* versioning before they configure
        // locking, and refusing the state the bucket is already in would fail them.
        let (status, _) = send(
            state(),
            signed_with("PUT", "/vault", "versioning=", "sa-1", &[], ENABLED),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, body) = send(
            state(),
            signed_with("PUT", "/vault", "versioning=", "sa-1", &[], SUSPENDED),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(error_code(&body), "InvalidBucketState");

        // On a bucket without locking there is no state to ask for, so the answer names
        // where versioning *is* set rather than saying "not supported": a client that
        // reads the two takes different actions.
        for body in [ENABLED, SUSPENDED] {
            let (status, answer) = send(
                state(),
                signed_with("PUT", "/photos", "versioning=", "sa-1", &[], body),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
            assert_eq!(error_code(&answer), "NotImplemented");
            assert!(answer.contains("control plane"), "{answer}");
        }
    }

    #[tokio::test]
    async fn the_versioning_verbs_are_authorized_as_the_verbs_that_report_on_a_bucket() {
        // ADR-002 §2: `list` for the two reads, plain `write` for the `PUT`. A caller
        // holding neither is refused, and `lock_read` buys nothing here — which is the
        // point of them not being lock actions.
        let engine = fake_engine().await;
        let lock_only: Vec<PolicyRule> = ["lock_read", "lock_write", "lock_bypass"]
            .iter()
            .map(|action| PolicyRule::allow("sa-1", "/s3/bkt-5/**", action))
            .collect();

        for (method, query) in [
            ("GET", "versioning="),
            ("GET", "versions="),
            ("PUT", "versioning="),
        ] {
            let (status, body) = send(
                state_with(&engine, lock_only.clone()),
                signed_with(method, "/vault", query, "sa-1", &[], ""),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} ?{query}");
            assert_eq!(error_code(&body), "AccessDenied");
        }
    }

    #[tokio::test]
    async fn a_listing_of_versions_reports_one_version_per_key_from_the_backends_own_listing() {
        // The plaintext projection: the backend answers `ListObjectsV2` and the gateway
        // re-renders it as one `<Version>` per key. Not a second source of truth, and not
        // a lookup per key — the ETag the listing already carries is the discriminator.
        let engine =
            fake_engine_listing(&[("2026/a.jpg", "\"etag-a\""), ("2026/b.jpg", "\"etag-b\"")])
                .await;
        let (status, body) = send(
            state_with(&engine, vault_rules(&[])),
            signed("GET", "/vault", "versions=", "sa-1"),
        )
        .await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("<ListVersionsResult"), "{body}");
        assert_eq!(body.matches("<Version>").count(), 2, "{body}");
        assert_eq!(
            body.matches("<IsLatest>true</IsLatest>").count(),
            2,
            "{body}"
        );
        assert!(body.contains("<Key>2026/a.jpg</Key>"), "{body}");
        assert!(body.contains("<ETag>&quot;etag-a&quot;</ETag>"), "{body}");
        // D1: there is one version of a key, so there is nothing a marker could hide.
        assert!(!body.contains("DeleteMarker"), "{body}");
        // The listing the gateway asked the backend for is a `ListObjectsV2`, not a
        // `?versions` the backend has no answer for.
        assert!(
            engine
                .seen
                .lock()
                .unwrap()
                .iter()
                .any(|seen| seen.contains("list-type=2")),
            "{:?}",
            engine.seen.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn a_bucket_without_locking_lists_its_objects_with_a_null_version() {
        // AWS's answer for an object in a never-versioned bucket, and the only id such a
        // bucket accepts back.
        let engine = fake_engine_listing(&[("a.jpg", "\"etag-a\"")]).await;
        let (status, body) = send(
            state_with(&engine, vault_rules(&[])),
            signed("GET", "/photos", "versions=", "sa-1"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("<VersionId>null</VersionId>"), "{body}");
    }

    #[tokio::test]
    async fn a_version_id_has_to_name_the_current_version_and_never_reaches_a_backend() {
        let engine = fake_engine().await;
        let state = || state_with(&engine, vault_rules(&["lock_read", "lock_write"]));

        // The id a read reports is the id a read accepts: cache it, re-GET by it.
        let (status, headers, _) = send_response(state(), signed("GET", VAULT, "", "sa-1")).await;
        assert_eq!(status, StatusCode::OK);
        let current = version_id_of(&headers).expect("a lock bucket reports its version");

        for (method, query) in [
            ("GET", format!("versionId={current}")),
            ("HEAD", format!("versionId={current}")),
        ] {
            let (status, body) = send(state(), signed(method, VAULT, &query, "sa-1")).await;
            assert_eq!(status, StatusCode::OK, "{method} ?{query}: {body}");
        }

        // Anything else is `404 NoSuchVersion`, including `null` — which is reserved for
        // the unversioned presentation and so names nothing on a lock-enabled bucket.
        // A well-shaped id from another deployment, the reserved literal, and a
        // truncation of the real one: none of them names the current version.
        let truncated = &current[..current.len() - 1];
        for id in ["r9Qh2v1pL0sYc8KmTbN4wXeZ", "null", truncated] {
            let (status, body) = send(
                state(),
                signed("GET", VAULT, &format!("versionId={id}"), "sa-1"),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "?versionId={id}");
            assert_eq!(error_code(&body), "NoSuchVersion");
        }

        // And the id this gateway minted is never handed to a backend that has never
        // heard of it — a backend with versioning off refuses it outright.
        assert!(
            !engine
                .seen
                .lock()
                .unwrap()
                .iter()
                .any(|seen| seen.contains("versionId")),
            "{:?}",
            engine.seen.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn a_version_id_on_a_bucket_without_locking_is_null_and_nothing_else() {
        let engine = fake_engine().await;
        let state = || state_with(&engine, vault_rules(&[]));

        let (status, _) = send(
            state(),
            signed("GET", "/photos/a.jpg", "versionId=null", "sa-1"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, body) = send(
            state(),
            signed("GET", "/photos/a.jpg", "versionId=abc", "sa-1"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(error_code(&body), "NoSuchVersion");
    }

    #[tokio::test]
    async fn a_version_id_qualifies_the_retention_verbs_too() {
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let state = || {
            state_with_locks(
                &engine,
                vault_rules(&["lock_read", "lock_write"]),
                locks.clone(),
            )
        };

        let (_, headers, _) = send_response(state(), signed("GET", VAULT, "", "sa-1")).await;
        let current = version_id_of(&headers).unwrap();

        let (status, _) = send(
            state(),
            signed_with(
                "PUT",
                VAULT,
                &format!("retention=&versionId={current}"),
                "sa-1",
                &[],
                &retention_body("GOVERNANCE", &soon()),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, body) = send(
            state(),
            signed("GET", VAULT, "retention=&versionId=not-the-one", "sa-1"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(error_code(&body), "NoSuchVersion");
    }

    #[tokio::test]
    async fn every_response_that_names_an_object_of_a_lock_bucket_reports_its_version() {
        // ADR-002 §5, including the one that has to be read *before* the operation: a
        // delete reports the version it removed, and afterwards there is nothing left to
        // mint it from.
        let engine = fake_engine().await;
        let state = || state_with(&engine, vault_rules(&[]));

        let (_, read, _) = send_response(state(), signed("GET", VAULT, "", "sa-1")).await;
        let current = version_id_of(&read).expect("GetObject");

        for method in ["HEAD", "PUT", "DELETE"] {
            let (status, headers, _) = send_response(
                state(),
                signed_with(method, VAULT, "", "sa-1", &[], "bytes"),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{method}");
            assert_eq!(
                version_id_of(&headers).as_deref(),
                Some(current.as_str()),
                "{method} should report the version of the bytes it was about"
            );
        }

        // A delete marker is never reported, because this product has none (§1.2).
        let (_, headers, _) = send_response(state(), signed("DELETE", VAULT, "", "sa-1")).await;
        assert!(headers.get("x-amz-delete-marker").is_none());

        // And a bucket without locking reports nothing, which is AWS's answer for an
        // unversioned bucket: a client that sees no header has learnt the truth.
        let (_, headers, _) =
            send_response(state(), signed("GET", "/photos/a.jpg", "", "sa-1")).await;
        assert!(version_id_of(&headers).is_none());
    }

    #[tokio::test]
    async fn a_read_is_held_to_the_version_it_asked_for_when_an_overwrite_lands_mid_request() {
        // ADR-002 §1.1's first property, on the plaintext modes. The check is a round trip
        // of its own, so a read that merely *follows* it serves whatever the overwrite put
        // there — under the old id, which is the property broken in the one way a client
        // cannot detect.
        //
        // Both halves of the mechanism, because a backend decides only one of them: the
        // read states `If-Match` with the verified ETag, which a real S3 answers `412` and
        // this turns into `NoSuchVersion`; and the gateway compares the ETag of whatever
        // did come back with the same one, which is what refuses a backend — Garage — that
        // ignored the header and served the new bytes (SUP-1006).
        for honours_if_match in [true, false] {
            let engine = fake_engine_overwritten_after_the_check(honours_if_match).await;
            let state = || state_with(&engine, vault_rules(&[]));

            // The id of the bytes that are there now. No HEAD in this request, so nothing
            // has been overwritten yet.
            let (_, headers, _) = send_response(state(), signed("GET", VAULT, "", "sa-1")).await;
            let current = version_id_of(&headers).expect("a lock bucket reports its version");

            for method in ["GET", "HEAD"] {
                let (status, body) = send(
                    state(),
                    signed(method, VAULT, &format!("versionId={current}"), "sa-1"),
                )
                .await;
                assert_eq!(
                    status,
                    StatusCode::NOT_FOUND,
                    "{method} on a backend that honours If-Match: {honours_if_match}: {body}"
                );
                // A HEAD carries no body, so only the GET has a code to read.
                if method == "GET" {
                    assert_eq!(error_code(&body), "NoSuchVersion");
                }
            }

            // The request the backend was asked is the conditional one — stating it is half
            // the mechanism, and a forwarded read without it would have answered `200` on
            // either kind of backend.
            assert!(
                engine
                    .seen
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|seen| seen.starts_with("GET /bkt-5/a.jpg")),
                "{:?}",
                engine.seen.lock().unwrap()
            );
        }
    }

    #[tokio::test]
    async fn a_clients_own_if_match_is_answered_rather_than_quietly_loosened() {
        // `If-Match` is a disjunction, so replacing a client's list with the one ETag the
        // version id was verified against is equivalent only when it is in that list. When
        // it is not, the request cannot succeed and gets the `412` the backend would have
        // given it — not a `200` for a condition nobody evaluated.
        let engine = fake_engine().await;
        let state = || state_with(&engine, vault_rules(&[]));

        let (_, headers, _) = send_response(state(), signed("GET", VAULT, "", "sa-1")).await;
        let current = version_id_of(&headers).unwrap();

        let (status, body) = send(
            state(),
            signed_with(
                "GET",
                VAULT,
                &format!("versionId={current}"),
                "sa-1",
                &[("if-match", "\"someone-elses-etag\"")],
                "",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
        assert_eq!(error_code(&body), "PreconditionFailed");

        // And an `If-Match` that does admit it is served, because the two conditions agree.
        let (status, _) = send(
            state(),
            signed_with(
                "GET",
                VAULT,
                &format!("versionId={current}"),
                "sa-1",
                &[("if-match", BACKEND_ETAG)],
                "",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn an_encrypted_bucket_holds_a_version_qualified_read_and_delete_to_its_own_version() {
        // The same property on the mode the gateway *serves*, where the discriminator is
        // the `backend_key` and the comparison happens where the index row is read — and,
        // for the delete, inside the per-key advisory-lock transaction, so the check and
        // the delete are one decision rather than two.
        let engine = fake_engine().await;
        let index = Arc::new(gateway_proxy::InMemoryObjectIndex::new());
        let state = || state_with_index(&engine, vault_rules(&[]), index.clone());
        const KEY: &str = "/sealed-vault/a.jpg";

        indexed(&index, "a.jpg", "__swarm_encrypted/1").await;
        let (status, headers, body) = send_response(state(), signed("HEAD", KEY, "", "sa-1")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let stale = version_id_of(&headers).expect("an encrypted lock bucket reports its version");

        // The rewrite lands: same key, new ciphertext under a new backend key.
        indexed(&index, "a.jpg", "__swarm_encrypted/2").await;

        for method in ["GET", "HEAD", "DELETE"] {
            let (status, body) = send(
                state(),
                signed(method, KEY, &format!("versionId={stale}"), "sa-1"),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method}: {body}");
            // A HEAD carries no body, so only the other two have a code to read.
            if method != "HEAD" {
                assert_eq!(error_code(&body), "NoSuchVersion", "{method}");
            }
        }

        // The object the rewrite wrote is still there — the expensive half of the race:
        // a backup tool pruning by stored version id must not destroy it.
        use gateway_proxy::ObjectIndex as _;
        assert_eq!(
            index
                .get_object("bkt-6", "a.jpg")
                .await
                .unwrap()
                .expect("the rewritten object survives a stale delete")
                .backend_key,
            "__swarm_encrypted/2"
        );

        // And the id that does name the current version still works, on the read and on
        // the delete, so the guard refuses staleness rather than everything.
        let (_, headers, _) = send_response(state(), signed("HEAD", KEY, "", "sa-1")).await;
        let current = version_id_of(&headers).unwrap();
        assert_ne!(current, stale);
        let (status, _) = send(
            state(),
            signed("DELETE", KEY, &format!("versionId={current}"), "sa-1"),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(index.get_object("bkt-6", "a.jpg").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_version_qualified_delete_pays_for_one_backend_head_and_not_two() {
        // 6a establishes the id and the delete is conditional on it, so 6f reports the id
        // it was given rather than reading the key again — which would also be a second
        // chance to report an id for bytes the delete did not remove.
        let engine = fake_engine().await;
        let state = || state_with(&engine, vault_rules(&[]));

        let (_, headers, _) = send_response(state(), signed("GET", VAULT, "", "sa-1")).await;
        let current = version_id_of(&headers).unwrap();
        engine.seen.lock().unwrap().clear();

        let (status, headers, _) = send_response(
            state(),
            signed("DELETE", VAULT, &format!("versionId={current}"), "sa-1"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(version_id_of(&headers).as_deref(), Some(current.as_str()));
        assert_eq!(
            engine
                .seen
                .lock()
                .unwrap()
                .iter()
                .filter(|seen| seen.starts_with("HEAD /bkt-5/a.jpg"))
                .count(),
            1,
            "{:?}",
            engine.seen.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn a_completion_reports_the_version_of_the_object_it_created() {
        // The one response whose discriminator is in the body rather than a header: S3
        // streams the completion document after the status line, so the ETag the version
        // id is minted over arrives there.
        let engine = fake_engine().await;
        let state = state_with(&engine, vault_rules(&[]));
        let (status, headers, body) = send_response(
            state,
            signed_with("POST", VAULT, "uploadId=u", "sa-1", &[], COMPLETION),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("<CompleteMultipartUploadResult"), "{body}");
        assert!(version_id_of(&headers).is_some(), "{headers:?}");
    }

    #[tokio::test]
    async fn a_protected_object_refuses_an_overwrite_and_a_delete_on_a_plaintext_bucket() {
        // The accepted outcome for `internal` and `external`, asserted so a later change
        // cannot alter it silently.
        //
        // The *window* is what is accepted here, not the behaviour: the backend write is
        // the commit and the gateway does not own it, so a lock landing between this check
        // and the bytes arriving does not protect them. The check sits immediately before
        // the forward, which narrows the window to that hop and no more, and
        // `apps/gateway/README.md` records the residual race rather than pretending it is
        // closed. An encrypted bucket has no such window: there the test is inside the
        // index upsert.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        locks
            .set_object_lock_if_unprotected(
                "bkt-5",
                "a.jpg",
                gateway_core::ObjectLock {
                    mode: Some(gateway_core::RetentionMode::Compliance),
                    retain_until: Some(now_epoch() + 86_400),
                    legal_hold: false,
                },
                Bypass::default(),
                now_epoch(),
            )
            .await
            .unwrap();

        for method in ["PUT", "DELETE"] {
            let (status, body) = send(
                state_with_locks(&engine, vault_rules(&[]), locks.clone()),
                signed_with(method, VAULT, "", "sa-1", &[], "bytes"),
            )
            .await;
            // ADR-002 D2: with one version an overwrite destroys the protected bytes just
            // as a delete does, so both take AWS's permanent-delete answer.
            assert_eq!(status, StatusCode::FORBIDDEN, "{method}");
            assert_eq!(error_code(&body), "AccessDenied");
            // Nothing touched the object. The engine does see a `PUT /bkt-5` on the way —
            // that is the internal bucket being provisioned, which happens before any
            // object is addressed and destroys nothing.
            assert!(
                !engine
                    .seen
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|seen| seen.contains("/bkt-5/a.jpg")),
                "{method} reached the backend: {:?}",
                engine.seen.lock().unwrap()
            );
        }

        // A read is untouched: a lock restricts writes, never reads.
        let (status, _) = send(
            state_with_locks(&engine, vault_rules(&[]), locks.clone()),
            signed("GET", VAULT, "", "sa-1"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // An unlocked key in the same bucket is written as it always was.
        let (status, _) = send(
            state_with_locks(&engine, vault_rules(&[]), locks.clone()),
            signed_with("PUT", "/vault/other.jpg", "", "sa-1", &[], "bytes"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    /// A lock record that protects, or one that expired, as `now` sees it.
    fn lock_of(
        mode: gateway_core::RetentionMode,
        seconds_from_now: i64,
    ) -> gateway_core::ObjectLock {
        gateway_core::ObjectLock {
            mode: Some(mode),
            retain_until: Some(now_epoch() + seconds_from_now),
            legal_hold: false,
        }
    }

    /// Put a lock straight into the store, as a `PUT ?retention` would have left it.
    async fn locked(locks: &InMemoryLockStore, key: &str, lock: gateway_core::ObjectLock) {
        locks
            .set_object_lock_if_unprotected("bkt-5", key, lock, Bypass::default(), now_epoch())
            .await
            .unwrap();
    }

    /// A `Delete` document naming `keys`.
    fn delete_document(keys: &[&str]) -> String {
        delete_document_with(&keys.iter().map(|key| (*key, None)).collect::<Vec<_>>())
    }

    /// The same, with a `<VersionId>` on the entries that name one.
    fn delete_document_with(entries: &[(&str, Option<&str>)]) -> String {
        let objects: String = entries
            .iter()
            .map(|(key, version)| match version {
                Some(version) => {
                    format!("<Object><Key>{key}</Key><VersionId>{version}</VersionId></Object>")
                }
                None => format!("<Object><Key>{key}</Key></Object>"),
            })
            .collect();
        format!("<Delete>{objects}</Delete>")
    }

    /// Whether an operation can destroy or replace an object's bytes, and so has to be
    /// refused over a protected key.
    #[derive(Debug, PartialEq, Eq)]
    enum Gate {
        /// Refused for the whole request: by [`refuse_protected_write`] on the plaintext
        /// modes, and inside the index transaction on `external_encrypted` — except
        /// `CreateMultipartUpload`, which the gate answers on all three.
        Checked,
        /// Refused per key, because a batch's answer is per key: `bulk_delete_under_lock`
        /// on a plaintext bucket, the encrypted gateway's own loop on the other.
        PerKey,
        /// Writes no object and deletes none, so a lock has nothing to say about it.
        NotAWrite,
    }

    /// Classify every operation, exhaustively.
    ///
    /// The point of this function is the `match`: adding a variant to `Operation` does not
    /// compile until it is classified here, so a new write path cannot quietly arrive
    /// without somebody having decided whether a lock must refuse it. ADR-002 §6 asks for
    /// one enforcement point that no mode-specific path is a second route around, and the
    /// only way to keep that true as the subset grows is to make growing it say so.
    fn gate_of(operation: Operation) -> Gate {
        match operation {
            Operation::PutObject
            | Operation::DeleteObject
            | Operation::CreateMultipartUpload
            | Operation::CompleteMultipartUpload => Gate::Checked,
            Operation::DeleteObjects => Gate::PerKey,
            // `UploadPart` writes a part, not the object: there is nothing at the key yet
            // to protect, and the completion that creates one is checked. `Abort` destroys
            // nothing but the caller's own unfinished parts and ADR-002 §6 never refuses
            // it.
            Operation::UploadPart | Operation::AbortMultipartUpload => Gate::NotAWrite,
            Operation::ListBuckets
            | Operation::HeadBucket
            | Operation::GetBucketLocation
            | Operation::ListObjects
            | Operation::ListMultipartUploads
            | Operation::ListParts
            | Operation::GetObject
            | Operation::HeadObject => Gate::NotAWrite,
            // The lock verbs change the lock rather than the bytes, so they are refused
            // by ADR-002 §6's own transition matrix and not by the write gate.
            Operation::GetBucketObjectLockConfiguration
            | Operation::PutBucketObjectLockConfiguration
            | Operation::GetObjectRetention
            | Operation::PutObjectRetention
            | Operation::GetObjectLegalHold
            | Operation::PutObjectLegalHold => Gate::NotAWrite,
            // ADR-002 §1's versioning surface. `GET ?versioning` and `GET ?versions`
            // report; `PUT ?versioning` looks like the one configuration change in the
            // family and cannot be one on this deployment — every outcome is a no-op, a
            // `409` or a `501` (§1) — so none of the three can reach an object's bytes.
            Operation::GetBucketVersioning
            | Operation::PutBucketVersioning
            | Operation::ListObjectVersions => Gate::NotAWrite,
        }
    }

    #[tokio::test]
    async fn every_path_that_writes_or_deletes_an_object_passes_a_lock_check() {
        // ADR-002's acceptance criterion in one test: no path writes or deletes without
        // passing the check. Each operation below is *driven* against a locked key on a
        // plaintext bucket and must be refused; `gate_of` is what makes the list
        // exhaustive, so an operation added later cannot be left off it.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        locked(
            &locks,
            "a.jpg",
            lock_of(gateway_core::RetentionMode::Compliance, 86_400),
        )
        .await;

        let state = || state_with_locks(&engine, vault_rules(&[]), locks.clone());
        let attempts: Vec<(Operation, Request)> = vec![
            (
                Operation::PutObject,
                signed_with("PUT", VAULT, "", "sa-1", &[], "replacement"),
            ),
            (
                Operation::DeleteObject,
                signed_with("DELETE", VAULT, "", "sa-1", &[], ""),
            ),
            (
                Operation::CreateMultipartUpload,
                signed_with("POST", VAULT, "uploads=", "sa-1", &[], ""),
            ),
            (
                Operation::CompleteMultipartUpload,
                signed_with(
                    "POST",
                    VAULT,
                    &format!("uploadId={BACKEND_UPLOAD_ID}"),
                    "sa-1",
                    &[],
                    COMPLETION,
                ),
            ),
        ];

        for (operation, request) in attempts {
            let (status, body) = send(state(), request).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{} was not refused: {body}",
                operation.name()
            );
            assert_eq!(error_code(&body), "AccessDenied", "{}", operation.name());
            assert_eq!(
                gate_of(operation),
                Gate::Checked,
                "{} is refused but not classified as a checked write",
                operation.name()
            );
        }

        // `DeleteObjects` is the one whose refusal is a `200` with a per-key `<Error>`,
        // which is why it is not in the loop above and has a test of its own.
        assert_eq!(gate_of(Operation::DeleteObjects), Gate::PerKey);

        // Nothing reached the object. The engine sees the internal bucket being
        // provisioned, which addresses no key.
        assert!(
            !engine
                .seen
                .lock()
                .unwrap()
                .iter()
                .any(|seen| seen.contains("/bkt-5/a.jpg")),
            "a refused write reached the backend: {:?}",
            engine.seen.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn a_bulk_delete_refuses_the_locked_keys_and_takes_the_rest() {
        // ADR-002 §6: a locked key is an `<Error>` inside a `200`, not a failed batch.
        // Before this, `aws s3 rm --recursive` over a vault deleted everything in it —
        // `DeleteObjects` was the one write path a lock did not reach.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        locked(
            &locks,
            "locked.bin",
            lock_of(gateway_core::RetentionMode::Compliance, 86_400),
        )
        .await;
        locked(
            &locks,
            "held.bin",
            gateway_core::ObjectLock {
                legal_hold: true,
                ..Default::default()
            },
        )
        .await;
        // An expired row protects nothing, so its object goes — and the row goes with it.
        locked(
            &locks,
            "expired.bin",
            lock_of(gateway_core::RetentionMode::Governance, -1),
        )
        .await;

        let (status, body) = send(
            state_with_locks(&engine, vault_rules(&[]), locks.clone()),
            signed_with(
                "POST",
                "/vault",
                "delete=",
                "sa-1",
                &[],
                &delete_document(&["locked.bin", "held.bin", "free.bin", "expired.bin"]),
            ),
        )
        .await;

        assert_eq!(status, StatusCode::OK, "{body}");
        for refused in ["locked.bin", "held.bin"] {
            assert!(
                body.contains(&format!(
                    "<Error><Key>{refused}</Key><Code>AccessDenied</Code>"
                )),
                "{refused} is not refused in: {body}"
            );
        }
        for deleted in ["free.bin", "expired.bin"] {
            assert!(
                body.contains(&format!("<Deleted><Key>{deleted}</Key></Deleted>")),
                "{deleted} is not reported deleted in: {body}"
            );
        }

        // The refused keys never reached the backend, and the rest did — one signed
        // `DELETE` each, because a forwarded batch cannot carry a per-key answer.
        let seen = engine.seen.lock().unwrap().clone();
        for refused in ["locked.bin", "held.bin"] {
            assert!(
                !seen.iter().any(|request| request.contains(refused)),
                "{refused} reached the backend: {seen:?}"
            );
        }
        for deleted in ["free.bin", "expired.bin"] {
            assert!(
                seen.contains(&format!("DELETE /bkt-5/{deleted}")),
                "{deleted} was not deleted on the backend: {seen:?}"
            );
        }

        // The expired row went with its object. A row that outlived it would make the next
        // object written at that key report a retention it was never written under.
        assert!(locks
            .object_lock("bkt-5", "expired.bin")
            .await
            .unwrap()
            .is_none());
        // And the locks that refused are untouched.
        assert!(locks
            .object_lock("bkt-5", "locked.bin")
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn a_bulk_delete_entry_may_name_a_version_and_it_has_to_be_the_current_one() {
        // ADR-002 §2 accepts a version id on a batch's entries as it does on
        // `DeleteObject`, and `s3_resign` strips only the one in a query — a body's ids
        // belong to whoever owns the batch, which is this. A stale one deletes nothing.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let state = || state_with_locks(&engine, vault_rules(&[]), locks.clone());

        // The id a read reports is the id a delete accepts.
        let (status, headers, _) = send_response(state(), signed("GET", VAULT, "", "sa-1")).await;
        assert_eq!(status, StatusCode::OK);
        let current = version_id_of(&headers).expect("a lock bucket reports its version");

        let (status, body) = send(
            state(),
            signed_with(
                "POST",
                "/vault",
                "delete=",
                "sa-1",
                &[],
                &delete_document_with(&[
                    ("a.jpg", Some(&current)),
                    // A well-shaped id from another deployment, and the literal reserved
                    // for the unversioned presentation: neither names a current version.
                    ("stale.bin", Some("r9Qh2v1pL0sYc8KmTbN4wXeZ")),
                    ("nulled.bin", Some("null")),
                    ("plain.bin", None),
                ]),
            ),
        )
        .await;

        assert_eq!(status, StatusCode::OK, "{body}");
        for refused in ["stale.bin", "nulled.bin"] {
            assert!(
                body.contains(&format!(
                    "<Error><Key>{refused}</Key><Code>NoSuchVersion</Code>"
                )),
                "{refused} was not refused as a stale version: {body}"
            );
        }
        for deleted in ["a.jpg", "plain.bin"] {
            assert!(
                body.contains(&format!("<Deleted><Key>{deleted}</Key></Deleted>")),
                "{deleted} was not deleted: {body}"
            );
        }

        let seen = engine.seen.lock().unwrap().clone();
        // Naming a version is enough to take the batch apart, because the id must not be
        // forwarded — a backend with versioning off refuses it outright, and on an
        // `external` bucket over a real versioned S3 it would address a version of that
        // bucket's own history.
        assert!(
            !seen.contains(&"POST /bkt-5?delete=".to_string()),
            "a batch naming a version was forwarded whole: {seen:?}"
        );
        assert!(
            !seen.iter().any(|request| request.contains("versionId")),
            "a gateway-minted version id reached the backend: {seen:?}"
        );
        for refused in ["stale.bin", "nulled.bin"] {
            // The `HEAD` that read the key's current version is expected; a `DELETE` is
            // the thing a stale id must not reach.
            assert!(
                !seen.contains(&format!("DELETE /bkt-5/{refused}")),
                "{refused} was deleted despite a stale version: {seen:?}"
            );
        }
        assert!(
            seen.contains(&"DELETE /bkt-5/a.jpg".to_string()),
            "{seen:?}"
        );
    }

    #[tokio::test]
    async fn a_locked_key_answers_a_batch_entry_exactly_as_it_answers_a_single_delete() {
        // An entry of a batch stands for the verb it names, so it has to answer what that
        // verb answers — including the order the two refusals come in. On every mode a
        // stale `?versionId=` beats the lock, because the comparison is the first thing in
        // the encrypted delete's transaction and runs before the write gate on a plaintext
        // one. A batch that answered `AccessDenied` where the single verb answers
        // `NoSuchVersion` would be a third behaviour to keep in agreement with two.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let state = || state_with_locks(&engine, vault_rules(&[]), locks.clone());

        let (status, headers, _) = send_response(state(), signed("GET", VAULT, "", "sa-1")).await;
        assert_eq!(status, StatusCode::OK);
        let current = version_id_of(&headers).expect("a lock bucket reports its version");

        locked(
            &locks,
            "a.jpg",
            lock_of(gateway_core::RetentionMode::Compliance, 86_400),
        )
        .await;

        // The single verb, for both ids, is the reference the batch is held to.
        for (id, code) in [
            (current.as_str(), "AccessDenied"),
            ("r9Qh2v1pL0sYc8KmTbN4wXeZ", "NoSuchVersion"),
        ] {
            let (_, single) = send(
                state(),
                signed_with("DELETE", VAULT, &format!("versionId={id}"), "sa-1", &[], ""),
            )
            .await;
            assert_eq!(error_code(&single), code, "DELETE ?versionId={id}");

            let (status, batch) = send(
                state(),
                signed_with(
                    "POST",
                    "/vault",
                    "delete=",
                    "sa-1",
                    &[],
                    &delete_document_with(&[("a.jpg", Some(id))]),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{batch}");
            assert!(
                batch.contains(&format!("<Error><Key>a.jpg</Key><Code>{code}</Code>")),
                "the batch and the single delete disagree for ?versionId={id}: {batch}"
            );
        }

        // An entry naming no version answers the lock, as the unqualified verb does.
        let (status, batch) = send(
            state(),
            signed_with(
                "POST",
                "/vault",
                "delete=",
                "sa-1",
                &[],
                &delete_document(&["a.jpg"]),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            batch.contains("<Error><Key>a.jpg</Key><Code>AccessDenied</Code>"),
            "{batch}"
        );
        assert!(locks.object_lock("bkt-5", "a.jpg").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn a_bulk_delete_with_nothing_locked_is_still_one_request_to_the_backend() {
        // The ordinary case must not become a thousand round trips because the bucket has
        // locking on. Nothing refused means the batch is forwarded exactly as it arrived.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());

        let (status, _) = send(
            state_with_locks(&engine, vault_rules(&[]), locks.clone()),
            signed_with(
                "POST",
                "/vault",
                "delete=",
                "sa-1",
                &[],
                &delete_document(&["a.bin", "b.bin", "c.bin"]),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let seen = engine.seen.lock().unwrap().clone();
        assert!(
            seen.contains(&"POST /bkt-5?delete=".to_string()),
            "the batch was not forwarded as one request: {seen:?}"
        );
        assert!(
            !seen.iter().any(|request| request.starts_with("DELETE ")),
            "the batch was taken apart with nothing to refuse: {seen:?}"
        );
    }

    #[tokio::test]
    async fn a_bypassed_key_the_backend_kept_keeps_its_retention() {
        // The defect CTO review caught on PR #21. Clearing a lock row for a key the
        // backend did not actually delete leaves the object standing with its retention
        // gone — the one outcome this whole feature exists to prevent. Without the bypass
        // it could not happen, because a row that survives a refusal is an expired one;
        // with the bypass the row can be a `GOVERNANCE` retention still in force.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let kept = "refuse-delete/kept.bin";
        let taken = "bulk/taken.bin";
        let held = "bulk/held.bin";
        locked(
            &locks,
            kept,
            lock_of(gateway_core::RetentionMode::Governance, 86_400),
        )
        .await;
        locked(
            &locks,
            taken,
            lock_of(gateway_core::RetentionMode::Governance, 86_400),
        )
        .await;
        // A legal hold in the same batch, so the run also takes the per-key path for a
        // reason other than the bypass and the two cannot be confused.
        locked(
            &locks,
            held,
            gateway_core::ObjectLock {
                legal_hold: true,
                ..Default::default()
            },
        )
        .await;

        let (status, body) = send(
            state_with_locks(&engine, vault_rules(&["lock_bypass"]), locks.clone()),
            signed_with(
                "POST",
                "/vault",
                "delete=",
                "sa-1",
                &[("x-amz-bypass-governance-retention", "true")],
                &delete_document(&[kept, taken, held]),
            ),
        )
        .await;

        // The batch succeeds, as ADR-002 §6 wants, and reports each key for itself.
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            body.contains(&format!(
                "<Error><Key>{kept}</Key><Code>InternalError</Code>"
            )),
            "the backend's failure is not reported: {body}"
        );
        assert!(
            body.contains(&format!("<Deleted><Key>{taken}</Key></Deleted>")),
            "{body}"
        );
        assert!(
            body.contains(&format!(
                "<Error><Key>{held}</Key><Code>AccessDenied</Code>"
            )),
            "{body}"
        );

        // The point of the test: the object the backend kept kept its retention, and the
        // one it deleted did not keep a row to hand to the next object at that key.
        assert_eq!(
            locks
                .object_lock("bkt-5", kept)
                .await
                .unwrap()
                .and_then(|lock| lock.retention())
                .map(|(mode, _)| mode),
            Some(gateway_core::RetentionMode::Governance),
            "a bypassed key the backend refused lost its retention"
        );
        assert!(locks.object_lock("bkt-5", taken).await.unwrap().is_none());
        assert!(locks.object_lock("bkt-5", held).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn a_batch_relying_on_the_bypass_is_never_forwarded_whole() {
        // The forwarded path cannot say which keys the backend took, so it may only ever
        // drop rows that protect nobody. A single key relying on the bypass is enough to
        // send the whole batch down the per-key path — which is what keeps the case above
        // out of the forwarded path rather than merely rare there.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let bypassed = "refuse-delete/live.bin";
        locked(
            &locks,
            bypassed,
            lock_of(gateway_core::RetentionMode::Governance, 86_400),
        )
        .await;
        // An expired row beside it: expired rows are exactly what the forwarded path is
        // still allowed to carry, and they must not drag the live one onto it.
        locked(
            &locks,
            "bulk/expired.bin",
            lock_of(gateway_core::RetentionMode::Governance, -1),
        )
        .await;

        let (status, _) = send(
            state_with_locks(&engine, vault_rules(&["lock_bypass"]), locks.clone()),
            signed_with(
                "POST",
                "/vault",
                "delete=",
                "sa-1",
                &[("x-amz-bypass-governance-retention", "true")],
                &delete_document(&[bypassed, "bulk/expired.bin"]),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let seen = engine.seen.lock().unwrap().clone();
        assert!(
            !seen.contains(&"POST /bkt-5?delete=".to_string()),
            "a batch relying on the bypass was forwarded whole: {seen:?}"
        );
        assert!(
            seen.contains(&format!("DELETE /bkt-5/{bypassed}")),
            "{seen:?}"
        );
        assert!(
            locks
                .object_lock("bkt-5", bypassed)
                .await
                .unwrap()
                .is_some(),
            "the live retention was cleared for a key the backend refused"
        );

        // A batch whose only rows are expired still goes down the forwarded path, which
        // is the whole reason that path survives: it is the ordinary case, and an expired
        // row protects nobody whether or not the backend took its key.
        let plain = Arc::new(InMemoryLockStore::new());
        locked(
            &plain,
            "bulk/stale.bin",
            lock_of(gateway_core::RetentionMode::Compliance, -1),
        )
        .await;
        let (status, _) = send(
            state_with_locks(&engine, vault_rules(&["lock_bypass"]), plain.clone()),
            signed_with(
                "POST",
                "/vault",
                "delete=",
                "sa-1",
                &[("x-amz-bypass-governance-retention", "true")],
                &delete_document(&["bulk/stale.bin"]),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            engine
                .seen
                .lock()
                .unwrap()
                .contains(&"POST /bkt-5?delete=".to_string()),
            "an all-expired batch was not forwarded as one request"
        );
        assert!(plain
            .object_lock("bkt-5", "bulk/stale.bin")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn a_governance_retention_yields_to_a_bypass_the_caller_holds_and_to_nothing_less() {
        // ADR-002 §4 and §6. Three requests that all look alike to a reader of the wire
        // and must not behave alike: the header with the grant relaxes a GOVERNANCE
        // retention, the header without it is refused, and the grant without the header
        // relaxes nothing — a `lock_bypass` holder does not delete locked objects by
        // accident.
        let engine = fake_engine().await;
        let bypass_header = ("x-amz-bypass-governance-retention", "true");

        // The grant, and the header.
        let locks = Arc::new(InMemoryLockStore::new());
        locked(
            &locks,
            "a.jpg",
            lock_of(gateway_core::RetentionMode::Governance, 86_400),
        )
        .await;
        let (status, body) = send(
            state_with_locks(&engine, vault_rules(&["lock_bypass"]), locks.clone()),
            signed_with("DELETE", VAULT, "", "sa-1", &[bypass_header], ""),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            engine
                .seen
                .lock()
                .unwrap()
                .contains(&"DELETE /bkt-5/a.jpg".to_string()),
            "the bypassed delete never reached the backend"
        );
        // The row went with the object it was protecting.
        assert!(locks.object_lock("bkt-5", "a.jpg").await.unwrap().is_none());

        // The header, no grant. Refused with the same opaque answer the operation gets
        // without the header, so the header is not an oracle for which grants are held.
        let locks = Arc::new(InMemoryLockStore::new());
        locked(
            &locks,
            "a.jpg",
            lock_of(gateway_core::RetentionMode::Governance, 86_400),
        )
        .await;
        let (status, body) = send(
            state_with_locks(&engine, vault_rules(&[]), locks.clone()),
            signed_with("DELETE", VAULT, "", "sa-1", &[bypass_header], ""),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&body), "AccessDenied");
        assert!(locks.object_lock("bkt-5", "a.jpg").await.unwrap().is_some());

        // The grant, no header.
        let (status, body) = send(
            state_with_locks(&engine, vault_rules(&["lock_bypass"]), locks.clone()),
            signed_with("DELETE", VAULT, "", "sa-1", &[], ""),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&body), "AccessDenied");
        assert!(locks.object_lock("bkt-5", "a.jpg").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn the_bypass_header_is_refused_on_a_request_that_would_not_have_needed_it() {
        // ADR-002 §4: the header without `lock_bypass` is `403`, whatever the object's
        // lock turns out to be. Refusing it only where it would have made a difference
        // would make sending it a way to ask which objects are under a GOVERNANCE
        // retention and which are not locked at all.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());

        let (status, body) = send(
            state_with_locks(&engine, vault_rules(&[]), locks.clone()),
            signed_with(
                "DELETE",
                "/vault/never-locked.jpg",
                "",
                "sa-1",
                &[("x-amz-bypass-governance-retention", "true")],
                "",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(error_code(&body), "AccessDenied");

        // A value that is not `true` is treated as absent, as AWS treats it — so the same
        // request with `false` is an ordinary delete and needs no grant.
        let (status, _) = send(
            state_with_locks(&engine, vault_rules(&[]), locks.clone()),
            signed_with(
                "DELETE",
                "/vault/never-locked.jpg",
                "",
                "sa-1",
                &[("x-amz-bypass-governance-retention", "false")],
                "",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn neither_compliance_nor_a_legal_hold_yields_to_a_bypass() {
        // The two irreducible refusals of ADR-002 §6, asserted against the strongest
        // caller the product has: every grant, and the header. A COMPLIANCE retention is
        // the one thing no credential can undo, and a legal hold is relaxed by
        // `PUT ?legal-hold OFF` and by nothing else — not by a header, not by a grant.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        locked(
            &locks,
            "compliance.bin",
            lock_of(gateway_core::RetentionMode::Compliance, 86_400),
        )
        .await;
        // A hold over a retention that lapsed yesterday: the hold alone is doing the work.
        locked(
            &locks,
            "held.bin",
            gateway_core::ObjectLock {
                legal_hold: true,
                ..lock_of(gateway_core::RetentionMode::Governance, -1)
            },
        )
        .await;

        for key in ["compliance.bin", "held.bin"] {
            for method in ["PUT", "DELETE"] {
                let (status, body) = send(
                    state_with_locks(
                        &engine,
                        vault_rules(&["lock_read", "lock_write", "lock_bypass"]),
                        locks.clone(),
                    ),
                    signed_with(
                        method,
                        &format!("/vault/{key}"),
                        "",
                        "sa-1",
                        &[("x-amz-bypass-governance-retention", "true")],
                        "bytes",
                    ),
                )
                .await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{method} {key}: {body}");
                assert_eq!(error_code(&body), "AccessDenied", "{method} {key}");
            }
        }

        // And a batch is no softer than a single request.
        let (status, body) = send(
            state_with_locks(
                &engine,
                vault_rules(&["lock_read", "lock_write", "lock_bypass"]),
                locks.clone(),
            ),
            signed_with(
                "POST",
                "/vault",
                "delete=",
                "sa-1",
                &[("x-amz-bypass-governance-retention", "true")],
                &delete_document(&["compliance.bin", "held.bin"]),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body.matches("<Code>AccessDenied</Code>").count(),
            2,
            "{body}"
        );
    }

    #[tokio::test]
    async fn a_multipart_upload_carries_its_lock_from_create_to_complete() {
        // The object does not exist until the completion, so locking the key at `Create`
        // would make the completion refuse its own upload. The intent waits instead —
        // keyed by the upload id the backend minted, which the gateway reads out of its
        // own `CreateMultipartUpload` response.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let until = soon();
        let state = || {
            state_with_locks(
                &engine,
                vault_rules(&["lock_write", "lock_read"]),
                locks.clone(),
            )
        };

        let (status, _) = send(
            state(),
            signed_with(
                "POST",
                "/vault/big.bin",
                "uploads=",
                "sa-1",
                &[
                    ("x-amz-object-lock-mode", "GOVERNANCE"),
                    ("x-amz-object-lock-retain-until-date", until.as_str()),
                ],
                "",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        // Nothing is locked yet: there is no object to lock, and an eager lock here would
        // refuse the completion that creates it.
        assert_eq!(locks.object_lock("bkt-5", "big.bin").await.unwrap(), None);
        // The intent is under the *backend's* upload id, not the object's name.
        assert!(locks
            .upload_intent(BACKEND_UPLOAD_ID, "bkt-5", "big.bin")
            .await
            .unwrap()
            .is_some());

        let (status, _) = send(
            state(),
            signed_with(
                "POST",
                "/vault/big.bin",
                &format!("uploadId={BACKEND_UPLOAD_ID}"),
                "sa-1",
                &[],
                COMPLETION,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let lock = locks
            .object_lock("bkt-5", "big.bin")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lock.mode, Some(gateway_core::RetentionMode::Governance));
        // Consumed: the completion discarded it, so it is not waiting for anything else.
        assert_eq!(
            locks
                .upload_intent(BACKEND_UPLOAD_ID, "bkt-5", "big.bin")
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn an_aborted_uploads_lock_does_not_wait_for_the_next_completion() {
        // The blocker this keying and this cleanup exist for. A holds `lock_write` and
        // starts a COMPLIANCE upload, then abandons it. B holds `write` only, sends no
        // lock headers, and completes a multipart upload on the same key. B's bytes must
        // not come out under A's irreversible lock.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let a = || {
            state_with_locks(
                &engine,
                vault_rules(&["lock_write", "lock_read"]),
                locks.clone(),
            )
        };
        // B: the ordinary four on `vault` and no lock action at all.
        let b = || state_with_locks(&engine, vault_rules(&[]), locks.clone());

        let (status, _) = send(
            a(),
            signed_with(
                "POST",
                "/vault/shared.bin",
                "uploads=",
                "sa-1",
                &[
                    ("x-amz-object-lock-mode", "COMPLIANCE"),
                    (
                        "x-amz-object-lock-retain-until-date",
                        soon_days(300).as_str(),
                    ),
                ],
                "",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(locks
            .upload_intent(BACKEND_UPLOAD_ID, "bkt-5", "shared.bin")
            .await
            .unwrap()
            .is_some());

        // A abandons it.
        let (status, _) = send(
            a(),
            signed(
                "DELETE",
                "/vault/shared.bin",
                &format!("uploadId={BACKEND_UPLOAD_ID}"),
                "sa-1",
            ),
        )
        .await;
        // The fake backend answers 200 to everything it is not asked to shape; a real S3
        // answers 204. What matters here is that the abort was forwarded and the intent
        // went with it.
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            locks
                .upload_intent(BACKEND_UPLOAD_ID, "bkt-5", "shared.bin")
                .await
                .unwrap(),
            None
        );

        // B completes its own upload on the same key, and gets no lock from it.
        let (status, _) = send(
            b(),
            signed_with(
                "POST",
                "/vault/shared.bin",
                &format!("uploadId={BACKEND_UPLOAD_ID}"),
                "sa-1",
                &[],
                COMPLETION,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            locks.object_lock("bkt-5", "shared.bin").await.unwrap(),
            None,
            "an abandoned upload's lock landed on another caller's bytes"
        );
    }

    #[tokio::test]
    async fn an_abort_that_names_another_uploads_id_does_not_strip_its_lock() {
        // An upload id is the backend's on a plaintext bucket, and a client can read it
        // off `ListMultipartUploads`. Discarding on the id alone was therefore a way for
        // anyone holding `write` to unlock someone else's upload: abort their id against
        // your own key, take the 404 the backend answers, and their completion lands with
        // nothing locked — the original defect, reintroduced.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let victim = gateway_core::ObjectLock {
            mode: Some(gateway_core::RetentionMode::Compliance),
            retain_until: Some(now_epoch() + 300 * 86_400),
            legal_hold: false,
        };
        locks
            .record_upload_intent(BACKEND_UPLOAD_ID, "bkt-5", "victims-key.bin", victim)
            .await
            .unwrap();

        // The attacker's own key, the victim's upload id.
        let (status, _) = send(
            state_with_locks(&engine, vault_rules(&[]), locks.clone()),
            signed(
                "DELETE",
                "/vault/attackers-key.bin",
                &format!("uploadId={BACKEND_UPLOAD_ID}"),
                "sa-1",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            locks
                .upload_intent(BACKEND_UPLOAD_ID, "bkt-5", "victims-key.bin")
                .await
                .unwrap(),
            Some(victim),
            "an abort against another key stripped the victim's lock"
        );
    }

    #[tokio::test]
    async fn an_abort_the_backend_refused_leaves_the_intent_alone() {
        // Same end state, no attacker needed: a transient failure on a genuine abort would
        // otherwise unlock the completion that follows. The upload is still there, so its
        // lock has to still be waiting for it.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let lock = gateway_core::ObjectLock {
            mode: Some(gateway_core::RetentionMode::Compliance),
            retain_until: Some(now_epoch() + 300 * 86_400),
            legal_hold: false,
        };
        locks
            .record_upload_intent(BACKEND_UPLOAD_ID, "bkt-5", "refuse-abort/big.bin", lock)
            .await
            .unwrap();

        let (status, _) = send(
            state_with_locks(&engine, vault_rules(&[]), locks.clone()),
            signed(
                "DELETE",
                "/vault/refuse-abort/big.bin",
                &format!("uploadId={BACKEND_UPLOAD_ID}"),
                "sa-1",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            locks
                .upload_intent(BACKEND_UPLOAD_ID, "bkt-5", "refuse-abort/big.bin")
                .await
                .unwrap(),
            Some(lock),
            "a refused abort discarded the intent anyway"
        );
    }

    #[tokio::test]
    async fn a_completion_that_answers_200_with_an_error_body_locks_nothing() {
        // AWS streams this document after the status line has already gone out, so a
        // failure half way through arrives as an `<Error>` element inside a `200`. Locking
        // on it would put this upload's lock on whatever object currently sits at that key
        // — on an `external` bucket, possibly someone else's.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let key = "complete-error/big.bin";
        let lock = gateway_core::ObjectLock {
            mode: Some(gateway_core::RetentionMode::Compliance),
            retain_until: Some(now_epoch() + 300 * 86_400),
            legal_hold: false,
        };
        locks
            .record_upload_intent(BACKEND_UPLOAD_ID, "bkt-5", key, lock)
            .await
            .unwrap();

        let (status, body) = send(
            state_with_locks(&engine, vault_rules(&[]), locks.clone()),
            signed_with(
                "POST",
                &format!("/vault/{key}"),
                &format!("uploadId={BACKEND_UPLOAD_ID}"),
                "sa-1",
                &[],
                COMPLETION,
            ),
        )
        .await;

        // The backend's answer is passed through unchanged — body included, which is what
        // the client has to read to learn it failed.
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<Error>"), "{body}");
        assert_eq!(
            locks.object_lock("bkt-5", key).await.unwrap(),
            None,
            "a completion that completed nothing recorded a lock"
        );
    }

    #[tokio::test]
    async fn a_write_that_landed_without_its_lock_does_not_report_a_refusal() {
        // The plaintext window `apps/gateway/README.md` records as accepted: a retention
        // that arrives after the pre-forward check and before the write reaches the
        // backend. By the time the late lock write is refused the bytes have already
        // replaced the object, so a `403` would be telling the client nothing happened.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());

        // Stand in for the race by locking the key *after* the check would have run: the
        // store is shared, so a lock recorded here is what the late write meets.
        let protected = gateway_core::ObjectLock {
            mode: Some(gateway_core::RetentionMode::Compliance),
            retain_until: Some(now_epoch() + 300 * 86_400),
            legal_hold: false,
        };
        let state = state_with_locks(&engine, vault_rules(&["lock_write"]), locks.clone());
        locks
            .record_upload_intent(BACKEND_UPLOAD_ID, "bkt-5", "raced.bin", protected)
            .await
            .unwrap();
        locks
            .set_object_lock_if_unprotected(
                "bkt-5",
                "raced.bin",
                protected,
                Bypass::default(),
                now_epoch(),
            )
            .await
            .unwrap();

        // `refuse_protected_write` would normally stop this; it is bypassed here by going
        // straight at the recording step, which is the only thing the race can reach.
        let response = record_requested_lock(
            &state,
            &locked_bucket("ws-1", "vault", "bkt-5"),
            "raced.bin",
            Operation::CompleteMultipartUpload,
            Some(BACKEND_UPLOAD_ID),
            Some(protected),
            Bypass::default(),
            "engine-ok".into_response(),
        )
        .await;

        let err = response.unwrap_err();
        let s3 = err.to_s3_error();
        assert_eq!(s3.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(s3.message.contains("was written"), "{}", s3.message);
        // The existing lock is untouched, and the intent is gone — the upload it belonged
        // to is consumed, so leaving it would hand this lock to the next completion.
        assert_eq!(
            locks.object_lock("bkt-5", "raced.bin").await.unwrap(),
            Some(protected)
        );
        assert_eq!(
            locks
                .upload_intent(BACKEND_UPLOAD_ID, "bkt-5", "raced.bin")
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn a_completion_cannot_claim_another_uploads_lock() {
        // Even without an abort: an intent belongs to the upload that made it. A second
        // upload on the same key completes under its own terms, not under the first's.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());

        locks
            .record_upload_intent(
                "someone-elses-upload",
                "bkt-5",
                "shared.bin",
                gateway_core::ObjectLock {
                    mode: Some(gateway_core::RetentionMode::Compliance),
                    retain_until: Some(now_epoch() + 300 * 86_400),
                    legal_hold: false,
                },
            )
            .await
            .unwrap();

        let (status, _) = send(
            state_with_locks(&engine, vault_rules(&[]), locks.clone()),
            signed_with(
                "POST",
                "/vault/shared.bin",
                "uploadId=my-own-upload",
                "sa-1",
                &[],
                COMPLETION,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            locks.object_lock("bkt-5", "shared.bin").await.unwrap(),
            None
        );
        // And the other upload's intent is still its own, untouched.
        assert!(locks
            .upload_intent("someone-elses-upload", "bkt-5", "shared.bin")
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn a_completion_cannot_downgrade_the_lock_on_a_protected_object() {
        // A `COMPLIANCE` retention to 2027 and a bucket default of `GOVERNANCE` for a
        // day. Overwriting the *bytes* is the sibling issue's to refuse; replacing the
        // lock row with the weaker one is this PR's damage to prevent, since this PR is
        // what makes the completion write a lock at all.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        locks
            .set_default_retention(
                "bkt-5",
                Some(gateway_core::DefaultRetention {
                    mode: gateway_core::RetentionMode::Governance,
                    days: Some(1),
                    years: None,
                }),
            )
            .await
            .unwrap();
        let compliance = gateway_core::ObjectLock {
            mode: Some(gateway_core::RetentionMode::Compliance),
            retain_until: Some(now_epoch() + 300 * 86_400),
            legal_hold: false,
        };
        locks
            .set_object_lock_if_unprotected(
                "bkt-5",
                "locked.bin",
                compliance,
                Bypass::default(),
                now_epoch(),
            )
            .await
            .unwrap();

        for (method, query, body) in [
            ("PUT", "", "bytes"),
            ("POST", "uploads=", ""),
            ("POST", "uploadId=u1", COMPLETION),
            ("DELETE", "", ""),
        ] {
            let (status, response) = send(
                state_with_locks(&engine, vault_rules(&[]), locks.clone()),
                signed_with(method, "/vault/locked.bin", query, "sa-1", &[], body),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} ?{query}");
            assert_eq!(error_code(&response), "AccessDenied");
        }

        // The lock is exactly as it was.
        assert_eq!(
            locks.object_lock("bkt-5", "locked.bin").await.unwrap(),
            Some(compliance)
        );
    }

    #[tokio::test]
    async fn a_lock_header_the_signature_did_not_cover_is_refused() {
        // A presigned URL is a bearer token for one operation, signed with
        // `SignedHeaders=host`. Without this, whoever holds a presigned `PutObject` URL
        // could bolt on a COMPLIANCE lock the signer never authorised — and nobody could
        // lift it.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());

        // `signed_with` deliberately leaves the extra headers out of `SignedHeaders`.
        for header in [
            "x-amz-object-lock-mode",
            "x-amz-object-lock-retain-until-date",
            "x-amz-object-lock-legal-hold",
            "x-amz-bypass-governance-retention",
        ] {
            let (status, body) = send(
                state_with_locks(
                    &engine,
                    vault_rules(&["lock_write", "lock_read"]),
                    locks.clone(),
                ),
                signed_unsigned_headers(
                    "PUT",
                    VAULT,
                    "",
                    "sa-1",
                    &[(header, "GOVERNANCE")],
                    "bytes",
                ),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{header}");
            assert_eq!(error_code(&body), "AccessDenied");
        }

        // The same request with the header in the signature is served. `signed_full`
        // signs what it sends.
        let until = soon();
        let (status, _) = send(
            state_with_locks(
                &engine,
                vault_rules(&["lock_write", "lock_read"]),
                locks.clone(),
            ),
            signed_with(
                "PUT",
                VAULT,
                "",
                "sa-1",
                &[
                    ("x-amz-object-lock-mode", "GOVERNANCE"),
                    ("x-amz-object-lock-retain-until-date", until.as_str()),
                ],
                "bytes",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(locks.object_lock("bkt-5", "a.jpg").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn a_delete_and_an_overwrite_clear_a_lock_row_their_object_no_longer_has() {
        // An expired retention row outliving its object would make the *next* object at
        // that key report a retention it was never written under — a lock reported over
        // bytes it was never set against.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        let expired = gateway_core::ObjectLock {
            mode: Some(gateway_core::RetentionMode::Governance),
            retain_until: Some(now_epoch() - 60),
            legal_hold: false,
        };

        for (method, body) in [("DELETE", ""), ("PUT", "bytes")] {
            locks
                .set_object_lock_if_unprotected(
                    "bkt-5",
                    "a.jpg",
                    expired,
                    Bypass::default(),
                    now_epoch(),
                )
                .await
                .unwrap();
            assert!(locks.object_lock("bkt-5", "a.jpg").await.unwrap().is_some());

            let (status, _) = send(
                state_with_locks(&engine, vault_rules(&[]), locks.clone()),
                signed_with(method, VAULT, "", "sa-1", &[], body),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{method}");
            assert_eq!(
                locks.object_lock("bkt-5", "a.jpg").await.unwrap(),
                None,
                "{method} left a stale lock row behind"
            );
        }
    }

    #[tokio::test]
    async fn a_buckets_default_rule_locks_a_write_that_states_nothing_of_its_own() {
        // ADR-002 §6: the rule applies to a request carrying no `x-amz-object-lock-*` of
        // its own, and never retroactively.
        let engine = fake_engine().await;
        let locks = Arc::new(InMemoryLockStore::new());
        locks
            .set_default_retention(
                "bkt-5",
                Some(gateway_core::DefaultRetention {
                    mode: gateway_core::RetentionMode::Governance,
                    days: Some(30),
                    years: None,
                }),
            )
            .await
            .unwrap();
        let state = || {
            state_with_locks(
                &engine,
                vault_rules(&["lock_write", "lock_read"]),
                locks.clone(),
            )
        };

        let (status, _) = send(
            state(),
            signed_with("PUT", "/vault/defaulted.jpg", "", "sa-1", &[], "bytes"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let lock = locks
            .object_lock("bkt-5", "defaulted.jpg")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lock.mode, Some(gateway_core::RetentionMode::Governance));
        assert!(lock.retain_until.unwrap() > now_epoch() + 29 * 86_400);

        // A request that states only a legal hold has opted out of the default retention
        // as much as one that stated a date.
        let (status, _) = send(
            state(),
            signed_with(
                "PUT",
                "/vault/held.jpg",
                "",
                "sa-1",
                &[("x-amz-object-lock-legal-hold", "ON")],
                "bytes",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let held = locks
            .object_lock("bkt-5", "held.jpg")
            .await
            .unwrap()
            .unwrap();
        assert!(held.legal_hold);
        assert_eq!(held.retention(), None);

        // And nothing was applied to the bucket that has no rule.
        let (status, _) = send(
            state(),
            signed_with("PUT", "/photos/plain.jpg", "", "sa-1", &[], "bytes"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(locks.object_lock("bkt-1", "plain.jpg").await.unwrap(), None);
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

        for (method, path, query, body) in [
            ("POST", "/outsourced/big.bin", "uploads=", ""),
            (
                "PUT",
                "/outsourced/big.bin",
                "partNumber=1&uploadId=u1",
                "bytes",
            ),
            ("POST", "/outsourced/big.bin", "uploadId=u1", COMPLETION),
        ] {
            let (status, _) = send(
                state.clone(),
                signed_with(method, path, query, "sa-1", &[], body),
            )
            .await;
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
        // `?lifecycle` rather than `?versioning`: since ADR-002 §1 the versioning family
        // is *inside* the subset, so it no longer witnesses this claim.
        let engine = fake_engine().await;
        let (status, body) = send(
            granted(&engine),
            signed("PUT", "/photos", "lifecycle=", "sa-1"),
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
        for (method, path, query, body) in [
            ("POST", "/photos/big.bin", "uploads=", ""),
            (
                "PUT",
                "/photos/big.bin",
                "partNumber=1&uploadId=u1",
                "bytes",
            ),
            ("POST", "/photos/big.bin", "uploadId=u1", COMPLETION),
        ] {
            let (status, _) = send(
                state.clone(),
                signed_with(method, path, query, "sa-1", &[], body),
            )
            .await;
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
                test_version_ids(),
            )),
            locks: Arc::new(InMemoryLockStore::new()),
            index: Arc::new(gateway_proxy::InMemoryObjectIndex::new()),
            version_ids: test_version_ids(),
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
