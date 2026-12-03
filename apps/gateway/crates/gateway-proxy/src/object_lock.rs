//! The six Object Lock verbs of ADR-002 §2, and the store they read and write.
//!
//! Served by the gateway on **every** bucket mode rather than routed to a backend. There
//! is nothing to route to: the lock is this deployment's record and no backend holds it,
//! and on an `external_encrypted` bucket the backend does not even know the object's name.
//! One handler for all three modes is also what keeps the answer the same whichever mode a
//! customer picked — the lock vocabulary is not where the modes are allowed to differ.
//!
//! What is *not* here is the refusal of a write or a delete over a protected object. That
//! reads this store from three places, which is as few as the modes allow:
//! `refuse_protected_write` in the `gateway` crate asks [`LockStore::object_lock`] before
//! the backend is resolved, [`crate::bulk_delete`] asks [`LockStore::object_locks`] once
//! for a whole batch, and on an encrypted bucket [`crate::encrypted`] folds the retention
//! test into the index upsert itself — because that statement is the commit point and a
//! separate check before it would be the race.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use http::request::Parts;
use http::StatusCode;

use gateway_core::object_lock::{
    apply_lock_change, bypass_requested, check_retention_ceiling, legal_hold_document,
    object_lock_configuration, parse_legal_hold, parse_object_lock_configuration, parse_retention,
    retention_document, Bypass, LockChange, ObjectLock, NO_BUCKET_CONFIGURATION,
};
use gateway_core::{Bucket, BucketMode, DefaultRetention, GatewayError, Operation};

use crate::backend::ResolvedBackend;
use crate::checksum::verify_body_digests;
use crate::encrypted::index::ObjectIndex;
use crate::encrypted::origin::{collect, send, OriginRequest};

/// A lock document past this is not a real request. The three are a handful of elements
/// each; AWS's own limit is smaller still.
const MAX_LOCK_DOCUMENT: usize = 64 * 1024;

/// The retention store: the rows that say which objects are locked, and the bucket's
/// mutable default rule.
///
/// Rows exist **only for locked objects** (ADR-002, *Consequences*), which is what keeps
/// `internal` and `external` buckets from needing the full per-object index that only
/// `external_encrypted` has. Writing a lock that records nothing therefore deletes the
/// row rather than storing an empty one.
#[async_trait]
pub trait LockStore: Send + Sync {
    /// The lock on one object. `None` is an object with no lock record at all, which is
    /// every object until something locks it.
    async fn object_lock(
        &self,
        bucket_id: &str,
        key: &str,
    ) -> Result<Option<ObjectLock>, GatewayError>;

    /// The locks on a batch of keys, for the keys that have one.
    ///
    /// `DeleteObjects` names up to a thousand keys and almost none of them are locked —
    /// a row exists only while an object is — so the batch asks once rather than a
    /// thousand times. Keys with no row are simply absent from the map.
    async fn object_locks(
        &self,
        bucket_id: &str,
        keys: &[String],
    ) -> Result<HashMap<String, ObjectLock>, GatewayError>;

    /// Read the lock, apply `change` to it, and write the result — atomically with
    /// respect to any other lock write on the same key.
    ///
    /// One method rather than a read and a write, because the ADR-002 §6 matrix is a
    /// read-modify-write and two concurrent `PUT ?retention` calls interleaving through it
    /// is a lost update: the shorter date can win over the longer one. The implementation
    /// takes a short `pg_advisory_xact_lock` on `(bucket_id, object_key)` for exactly this
    /// transaction, which is small and bounded — unlike a lock held across a streaming
    /// write, which SUP-992 rejected for that reason.
    ///
    /// Returns the lock as it now stands.
    async fn change_object_lock(
        &self,
        bucket_id: &str,
        key: &str,
        change: LockChange,
        bypass: Bypass,
        now: i64,
    ) -> Result<ObjectLock, GatewayError>;

    /// Record the lock a write asked for at upload time (ADR-002 §4), **unless the key is
    /// already protected**.
    ///
    /// Not routed through [`Self::change_object_lock`]: a fresh write is not a change to
    /// the lock of the object that was there, because that object no longer exists. But it
    /// must not be a way *around* the §6 matrix either, and a blind upsert was exactly
    /// that — a bucket whose default rule is `GOVERNANCE` for a day would let an ordinary
    /// write replace a `COMPLIANCE` retention running to 2036 with it. Refusing the bytes
    /// of a protected object is the write gate's; refusing to *downgrade its lock row*
    /// belongs wherever that row is written, which is here.
    ///
    /// Returns `false` when the key was protected and nothing was written, so the caller
    /// can report the refusal rather than a success.
    ///
    /// `bypass` is the same one the write itself was admitted under: a caller that was
    /// allowed to overwrite or delete a `GOVERNANCE`-protected object must be allowed to
    /// replace the row that protected it, or the write would land and then fail to record
    /// its own lock.
    async fn set_object_lock_if_unprotected(
        &self,
        bucket_id: &str,
        key: &str,
        lock: ObjectLock,
        bypass: Bypass,
        now: i64,
    ) -> Result<bool, GatewayError>;

    /// Remember the lock a `CreateMultipartUpload` asked for, until the completion that
    /// will own it.
    ///
    /// An id that already has an intent in this bucket is an **error**, not an overwrite.
    /// On `external` the tenant owns the backend and therefore the ids it mints, so a
    /// backend that reuses one would otherwise silently replace an intent that is still
    /// waiting for its completion.
    ///
    /// A multipart upload cannot carry its lock the way a `PutObject` does: the object
    /// does not exist until `CompleteMultipartUpload`, and locking the key at `Create`
    /// would make the completion refuse its own upload. So the intent waits — keyed by the
    /// **upload id**, which is the only key that cannot attach one caller's lock to
    /// another caller's bytes.
    ///
    /// Keying it by object key was the first attempt and was wrong in a way worth
    /// recording, because it is the shape this feature invites: an intent nothing clears
    /// outlives the upload that made it, so a caller holding `lock_write` could create a
    /// `COMPLIANCE` upload, abandon it, and have the next completion on that key — by
    /// anyone holding only `write` — inherit an irreversible lock they never asked for and
    /// nobody can lift.
    async fn record_upload_intent(
        &self,
        upload_id: &str,
        bucket_id: &str,
        key: &str,
        lock: ObjectLock,
    ) -> Result<(), GatewayError>;

    /// The intent for this upload, if any. A read: the completion discards it once its
    /// own write has succeeded, so a completion that fails can be retried and still get
    /// the lock it asked for.
    ///
    /// `key` is checked rather than trusted: an upload id names one object, so an intent
    /// whose key is not the one being completed belongs to a different upload and is not
    /// this completion's to claim.
    async fn upload_intent(
        &self,
        upload_id: &str,
        bucket_id: &str,
        key: &str,
    ) -> Result<Option<ObjectLock>, GatewayError>;

    /// Forget an upload's intent without applying it — what `AbortMultipartUpload` does,
    /// and what a completion does once it has applied it.
    ///
    /// Scoped to all three of `(upload_id, bucket_id, object_key)`, not to the id alone.
    /// An upload id is the *backend's* on a plaintext bucket and a client can read it off
    /// `ListMultipartUploads`, so a delete keyed on it by itself is a way for anyone
    /// holding `write` to strip someone else's lock: abort their id against your own key,
    /// take the `404` the backend answers, and their completion lands unlocked.
    async fn discard_upload_intent(
        &self,
        upload_id: &str,
        bucket_id: &str,
        key: &str,
    ) -> Result<(), GatewayError>;

    /// The bucket's default retention rule, as `PUT ?object-lock` last set it.
    ///
    /// Read from here rather than from the [`Bucket`] record for a *write*'s sake only:
    /// the bucket record is cached for the control-plane TTL, and a rule set through
    /// `PUT ?object-lock` has to be visible to the `GET` that follows it.
    async fn default_retention(
        &self,
        bucket_id: &str,
    ) -> Result<Option<DefaultRetention>, GatewayError>;

    /// Set or clear the bucket's default retention rule.
    async fn set_default_retention(
        &self,
        bucket_id: &str,
        rule: Option<DefaultRetention>,
    ) -> Result<(), GatewayError>;
}

/// Serves the Object Lock verbs.
pub struct ObjectLockGateway {
    locks: Arc<dyn LockStore>,
    /// For the object-exists test the two `PUT` verbs need. The encrypted mode's index is
    /// the authority on what a bucket contains; the plaintext modes are asked directly.
    index: Arc<dyn ObjectIndex>,
}

/// One admitted lock request, with everything the pipeline already resolved.
pub struct LockRequest<'a> {
    pub parts: &'a Parts,
    pub body: Body,
    pub bucket: &'a Bucket,
    /// The bucket's resolved backend, for the object-exists test on a plaintext bucket.
    pub backend: Option<&'a ResolvedBackend>,
    /// The object key, percent-decoded — the name the client means and the name the
    /// retention store is keyed by. Empty for the two bucket-level verbs.
    pub key: &'a str,
    /// The same key still percent-encoded, which is the form a backend request signs.
    pub encoded_key: &'a str,
    pub operation: Operation,
    /// Whether this caller holds `lock_bypass`. Decided by the policy engine, because
    /// this module must not be a second authorization mechanism.
    pub bypass_granted: bool,
    /// Seconds since the epoch, taken once per request so that every comparison in it
    /// agrees about when "now" was.
    pub now: i64,
}

impl ObjectLockGateway {
    pub fn new(locks: Arc<dyn LockStore>, index: Arc<dyn ObjectIndex>) -> Self {
        Self { locks, index }
    }

    /// Whether the object a lock is being set on actually exists.
    ///
    /// AWS answers `404 NoSuchKey` for `PUT ?retention` on a key that is not there, and
    /// the reason to match it is not tidiness: without this check a caller holding
    /// `lock_write` and *not* `write` can create a `COMPLIANCE` row on any name it likes,
    /// and every later attempt to write that name is refused by a lock over nothing. It is
    /// a write-denial that needs no write grant.
    ///
    /// Only the two `PUT` verbs pay for it. A `GET` on a key with no lock row already
    /// answers `404`, so asking the backend as well would be a round trip that cannot
    /// change the answer.
    async fn object_exists(
        &self,
        bucket: &Bucket,
        backend: Option<&ResolvedBackend>,
        key: &str,
        encoded_key: &str,
    ) -> Result<bool, GatewayError> {
        if bucket.mode == BucketMode::ExternalEncrypted {
            return Ok(self.index.get_object(&bucket.id, key).await?.is_some());
        }

        let Some(backend) = backend else {
            return Err(GatewayError::Server(
                "a plaintext bucket's lock verb reached the gateway with no backend".into(),
            ));
        };
        // The encoded key, as the re-sign path forwards it: this request is signed with
        // the backend's own credential over exactly this path.
        let response = send(backend, OriginRequest::new(http::Method::HEAD, encoded_key)).await?;
        match response.status() {
            status if status.is_success() => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            // Anything else is the backend being unavailable rather than the object being
            // absent, and must not read as "no such key".
            status => Err(GatewayError::Backend(format!(
                "the backend answered {} to a HEAD while checking an object exists",
                status
            ))),
        }
    }

    pub async fn serve(&self, request: LockRequest<'_>) -> Result<Response, GatewayError> {
        let LockRequest {
            parts,
            body,
            bucket,
            backend,
            key,
            encoded_key,
            operation,
            bypass_granted,
            now,
        } = request;

        // ADR-002 §7: a lock verb against a bucket created without locking. The bucket
        // read is `404 ObjectLockConfigurationNotFoundError` and every other verb is
        // `400 InvalidRequest`, which is AWS's split — the read is asking for a
        // configuration that does not exist, the rest are requests that cannot be made.
        if !bucket.lock.enabled {
            return match operation {
                Operation::GetBucketObjectLockConfiguration => {
                    Err(GatewayError::ObjectLockConfigurationNotFound)
                }
                Operation::PutBucketObjectLockConfiguration => {
                    Err(GatewayError::InvalidBucketState(
                        "Object Lock configuration cannot be enabled on existing buckets".into(),
                    ))
                }
                _ => Err(GatewayError::InvalidRequest(
                    NO_BUCKET_CONFIGURATION.to_string(),
                )),
            };
        }

        let bypass = Bypass {
            requested: bypass_requested(&parts.headers),
            granted: bypass_granted,
        };

        match operation {
            Operation::GetBucketObjectLockConfiguration => {
                let rule = self.locks.default_retention(&bucket.id).await?;
                Ok(document(object_lock_configuration(
                    &gateway_core::BucketLock {
                        enabled: true,
                        default_retention: rule,
                        max_retention_days: bucket.lock.max_retention_days,
                    },
                )))
            }

            Operation::PutBucketObjectLockConfiguration => {
                let body = read_document(body, &parts.headers).await?;
                let parsed = parse_object_lock_configuration(&body)?;
                // The rule caps every retention it creates, so a rule that could only ever
                // produce a date past the ceiling is refused when it is set rather than
                // once per object written under it.
                if let Some(rule) = parsed.default_retention {
                    check_retention_ceiling(
                        now + i64::from(rule.retain_days()) * 86_400,
                        now,
                        bucket.lock.max_retention_days,
                    )?;
                }
                self.locks
                    .set_default_retention(&bucket.id, parsed.default_retention)
                    .await?;
                Ok(empty(StatusCode::OK))
            }

            Operation::GetObjectRetention => {
                let lock = self.locks.object_lock(&bucket.id, key).await?;
                match lock.and_then(|lock| lock.retention()) {
                    Some((mode, until)) => Ok(document(retention_document(mode, until))),
                    // AWS's answer, and ADR-002 open question 2 keeps it: an object with
                    // no retention has no retention document to return.
                    None => Err(GatewayError::NoSuchObjectLockConfiguration),
                }
            }

            Operation::PutObjectRetention => {
                let body = read_document(body, &parts.headers).await?;
                let change = match parse_retention(&body, now)? {
                    Some((mode, retain_until)) => {
                        check_retention_ceiling(retain_until, now, bucket.lock.max_retention_days)?;
                        LockChange::SetRetention { mode, retain_until }
                    }
                    // An empty `<Retention/>` removes the retention — the one request in
                    // this family that needs governance bypass.
                    None => LockChange::RemoveRetention,
                };
                // After the body and its values, so a malformed request never costs a
                // backend round trip, and before the store, so no row is created for a
                // key that does not exist.
                self.require_object(bucket, backend, key, encoded_key)
                    .await?;
                self.locks
                    .change_object_lock(&bucket.id, key, change, bypass, now)
                    .await?;
                Ok(empty(StatusCode::OK))
            }

            Operation::GetObjectLegalHold => {
                match self.locks.object_lock(&bucket.id, key).await? {
                    // An object with a lock record reports its hold, on or off — an object
                    // under retention with no hold answers `OFF`, which is AWS's answer.
                    Some(lock) => Ok(document(legal_hold_document(lock.legal_hold))),
                    None => Err(GatewayError::NoSuchObjectLockConfiguration),
                }
            }

            Operation::PutObjectLegalHold => {
                let body = read_document(body, &parts.headers).await?;
                let on = parse_legal_hold(&body)?;
                self.require_object(bucket, backend, key, encoded_key)
                    .await?;
                self.locks
                    .change_object_lock(&bucket.id, key, LockChange::SetLegalHold(on), bypass, now)
                    .await?;
                Ok(empty(StatusCode::OK))
            }

            other => Err(GatewayError::Server(format!(
                "{} is not an object lock verb",
                other.name()
            ))),
        }
    }
}

impl ObjectLockGateway {
    /// `404 NoSuchKey` unless the object is there.
    async fn require_object(
        &self,
        bucket: &Bucket,
        backend: Option<&ResolvedBackend>,
        key: &str,
        encoded_key: &str,
    ) -> Result<(), GatewayError> {
        if self
            .object_exists(bucket, backend, key, encoded_key)
            .await?
        {
            return Ok(());
        }
        Err(GatewayError::NoSuchKey(key.to_string()))
    }
}

/// Read a lock document, verifying whatever digest the request volunteered.
///
/// ADR-002 §7.1: `Content-MD5` is **verified when present and never required**. AWS
/// requires it here; SigV4 already covers the body on this deployment, so demanding a
/// redundant hash would add no integrity and would break exactly the streamed uploads
/// AWS's own SDKs get wrong. Accepting a request AWS would refuse never breaks a client;
/// refusing a correctly signed one does.
pub(crate) async fn read_document(
    body: Body,
    headers: &http::HeaderMap,
) -> Result<Vec<u8>, GatewayError> {
    let bytes = collect(body, MAX_LOCK_DOCUMENT).await?;
    // Both families, not just `Content-MD5`: the SDKs default to sending an
    // `x-amz-checksum-*` on these verbs, so checking only the one they mostly do not send
    // would have made "verified when present" true on paper and empty in practice.
    verify_body_digests(headers, &bytes)?;
    Ok(bytes.to_vec())
}

fn empty(status: StatusCode) -> Response {
    Response::builder()
        .status(status)
        .body(Body::empty())
        .expect("a status and an empty body always build")
}

fn document(body: String) -> Response {
    let mut response = Response::new(Body::from(body));
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/xml"),
    );
    response
}

/// A retention store held in memory, for tests and for the gateway's own suite.
///
/// Mirrors the SQL one's contract rather than its mechanism: a lock that records nothing
/// removes its entry, and `change_object_lock` holds the map's own lock across the
/// read-modify-write, which is the in-process equivalent of the advisory lock.
#[derive(Debug, Default)]
pub struct InMemoryLockStore {
    locks: parking_lot::Mutex<std::collections::BTreeMap<(String, String), ObjectLock>>,
    rules: parking_lot::Mutex<std::collections::BTreeMap<String, DefaultRetention>>,
    /// Keyed by upload id, carrying the bucket and key it was recorded for so a
    /// completion cannot claim another upload's intent.
    /// Keyed by `(bucket_id, upload_id)` as the SQL store's primary key is, carrying the
    /// object key it was recorded for so a completion cannot claim another upload's
    /// intent. On `external` the tenant's backend mints ids unique only within itself, so
    /// the bucket belongs in the key rather than merely beside it.
    intents: parking_lot::Mutex<std::collections::BTreeMap<(String, String), (String, ObjectLock)>>,
}

impl InMemoryLockStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl LockStore for InMemoryLockStore {
    async fn object_lock(
        &self,
        bucket_id: &str,
        key: &str,
    ) -> Result<Option<ObjectLock>, GatewayError> {
        Ok(self
            .locks
            .lock()
            .get(&(bucket_id.to_string(), key.to_string()))
            .copied())
    }

    async fn object_locks(
        &self,
        bucket_id: &str,
        keys: &[String],
    ) -> Result<HashMap<String, ObjectLock>, GatewayError> {
        let locks = self.locks.lock();
        Ok(keys
            .iter()
            .filter_map(|key| {
                locks
                    .get(&(bucket_id.to_string(), key.clone()))
                    .map(|lock| (key.clone(), *lock))
            })
            .collect())
    }

    async fn change_object_lock(
        &self,
        bucket_id: &str,
        key: &str,
        change: LockChange,
        bypass: Bypass,
        now: i64,
    ) -> Result<ObjectLock, GatewayError> {
        let mut locks = self.locks.lock();
        let at = (bucket_id.to_string(), key.to_string());
        let current = locks.get(&at).copied().unwrap_or_default();
        let next = apply_lock_change(current, change, bypass, now)?;
        if next.is_empty() {
            locks.remove(&at);
        } else {
            locks.insert(at, next);
        }
        Ok(next)
    }

    async fn set_object_lock_if_unprotected(
        &self,
        bucket_id: &str,
        key: &str,
        lock: ObjectLock,
        bypass: Bypass,
        now: i64,
    ) -> Result<bool, GatewayError> {
        let mut locks = self.locks.lock();
        let at = (bucket_id.to_string(), key.to_string());
        if locks
            .get(&at)
            .is_some_and(|current| current.blocks(now, bypass))
        {
            return Ok(false);
        }
        if lock.is_empty() {
            locks.remove(&at);
        } else {
            locks.insert(at, lock);
        }
        Ok(true)
    }

    async fn record_upload_intent(
        &self,
        upload_id: &str,
        bucket_id: &str,
        key: &str,
        lock: ObjectLock,
    ) -> Result<(), GatewayError> {
        let mut intents = self.intents.lock();
        let at = (bucket_id.to_string(), upload_id.to_string());
        if intents.contains_key(&at) {
            return Err(GatewayError::Server(format!(
                "upload id {} already has an object lock intent in this bucket",
                upload_id
            )));
        }
        intents.insert(at, (key.to_string(), lock));
        Ok(())
    }

    async fn upload_intent(
        &self,
        upload_id: &str,
        bucket_id: &str,
        key: &str,
    ) -> Result<Option<ObjectLock>, GatewayError> {
        Ok(self
            .intents
            .lock()
            .get(&(bucket_id.to_string(), upload_id.to_string()))
            .and_then(|(intent_key, lock)| (intent_key == key).then_some(*lock)))
    }

    async fn discard_upload_intent(
        &self,
        upload_id: &str,
        bucket_id: &str,
        key: &str,
    ) -> Result<(), GatewayError> {
        let mut intents = self.intents.lock();
        let at = (bucket_id.to_string(), upload_id.to_string());
        if intents
            .get(&at)
            .is_some_and(|(intent_key, _)| intent_key == key)
        {
            intents.remove(&at);
        }
        Ok(())
    }

    async fn default_retention(
        &self,
        bucket_id: &str,
    ) -> Result<Option<DefaultRetention>, GatewayError> {
        Ok(self.rules.lock().get(bucket_id).copied())
    }

    async fn set_default_retention(
        &self,
        bucket_id: &str,
        rule: Option<DefaultRetention>,
    ) -> Result<(), GatewayError> {
        match rule {
            Some(rule) => {
                self.rules.lock().insert(bucket_id.to_string(), rule);
            }
            None => {
                self.rules.lock().remove(bucket_id);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::encrypted::index::{InMemoryObjectIndex, IndexedObject};
    use gateway_core::object_lock::{HEADER_BYPASS, HEADER_LEGAL_HOLD};
    use gateway_core::{BucketLock, BucketMode, RetentionMode};
    use http_body_util::BodyExt as _;

    use super::*;

    const NOW: i64 = 1_767_225_600; // 2026-01-01T00:00:00Z
    const FUTURE: &str = "2027-01-01T00:00:00Z";
    const FUTURE_EPOCH: i64 = 1_798_761_600;

    fn bucket(lock: BucketLock) -> Bucket {
        Bucket {
            id: "bkt-1".into(),
            name: "photos".into(),
            workspace_id: "ws-1".into(),
            mode: BucketMode::ExternalEncrypted,
            back_storage_id: None,
            backend_bucket: None,
            created_at: "2026-01-01T00:00:00.000Z".into(),
            lock,
        }
    }

    fn locked_bucket() -> Bucket {
        bucket(BucketLock {
            enabled: true,
            ..BucketLock::default()
        })
    }

    fn parts(headers: &[(&str, &str)]) -> Parts {
        let mut builder = http::Request::builder().uri("/photos/a.jpg");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(()).unwrap().into_parts().0
    }

    #[derive(Debug)]
    struct Served {
        status: StatusCode,
        body: String,
    }

    async fn serve(
        gateway: &ObjectLockGateway,
        bucket: &Bucket,
        operation: Operation,
        key: &str,
        body: &str,
        headers: &[(&str, &str)],
        bypass_granted: bool,
    ) -> Result<Served, GatewayError> {
        let parts = parts(headers);
        let response = gateway
            .serve(LockRequest {
                parts: &parts,
                body: Body::from(body.to_string()),
                bucket,
                // An internal bucket in these tests, served against the in-memory index
                // standing in for the presence check — see `gateway()`.
                backend: None,
                key,
                encoded_key: key,
                operation,
                bypass_granted,
                now: NOW,
            })
            .await?;
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Ok(Served {
            status,
            body: String::from_utf8_lossy(&body).into_owned(),
        })
    }

    /// The gateway, its lock store, and its index.
    ///
    /// The buckets here are `external_encrypted` so the object-exists test the two `PUT`
    /// verbs run is answered from the index rather than from a backend — which is what
    /// lets these tests stay in-process. The plaintext path of that test is covered where
    /// a real backend exists, in the data-plane end-to-end suite.
    fn gateway() -> (
        ObjectLockGateway,
        Arc<InMemoryLockStore>,
        Arc<InMemoryObjectIndex>,
    ) {
        let store = Arc::new(InMemoryLockStore::new());
        let index = Arc::new(InMemoryObjectIndex::new());
        (
            ObjectLockGateway::new(store.clone(), index.clone()),
            store,
            index,
        )
    }

    /// An object in the index, so a lock may be set on it.
    async fn existing(index: &InMemoryObjectIndex, bucket: &str, key: &str) {
        index
            .put_object(
                bucket,
                &IndexedObject {
                    object_key: key.into(),
                    backend_key: format!("__swarm_encrypted/{key}"),
                    size: 4,
                    content_type: None,
                    etag: "\"etag\"".into(),
                    layout: gateway_crypto::ObjectLayout::single(4096, 4),
                    wrapped_dek: "wrapped".into(),
                    user_metadata: Default::default(),
                    last_modified: String::new(),
                },
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_retention_round_trips_through_the_store_and_the_documents() {
        let (gateway, _store, index) = gateway();
        let bucket = locked_bucket();
        existing(&index, "bkt-1", "a.jpg").await;

        let put = serve(
            &gateway,
            &bucket,
            Operation::PutObjectRetention,
            "a.jpg",
            &format!(
                "<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>{}</RetainUntilDate></Retention>",
                FUTURE
            ),
            &[],
            false,
        )
        .await
        .unwrap();
        assert_eq!(put.status, StatusCode::OK);

        let got = serve(
            &gateway,
            &bucket,
            Operation::GetObjectRetention,
            "a.jpg",
            "",
            &[],
            false,
        )
        .await
        .unwrap();
        assert_eq!(got.status, StatusCode::OK);
        assert!(got.body.contains("<Mode>COMPLIANCE</Mode>"));
        assert!(got
            .body
            .contains("<RetainUntilDate>2027-01-01T00:00:00.000Z</RetainUntilDate>"));

        // A legal hold set beside it is reported on its own document, and the retention
        // survives it.
        serve(
            &gateway,
            &bucket,
            Operation::PutObjectLegalHold,
            "a.jpg",
            "<LegalHold><Status>ON</Status></LegalHold>",
            &[],
            false,
        )
        .await
        .unwrap();
        let hold = serve(
            &gateway,
            &bucket,
            Operation::GetObjectLegalHold,
            "a.jpg",
            "",
            &[],
            false,
        )
        .await
        .unwrap();
        assert!(hold.body.contains("<Status>ON</Status>"));
        assert!(serve(
            &gateway,
            &bucket,
            Operation::GetObjectRetention,
            "a.jpg",
            "",
            &[],
            false
        )
        .await
        .unwrap()
        .body
        .contains("COMPLIANCE"));
    }

    #[tokio::test]
    async fn an_object_with_no_lock_record_has_no_lock_document() {
        let (gateway, _store, index) = gateway();
        let bucket = locked_bucket();
        existing(&index, "bkt-1", "a.jpg").await;

        for operation in [Operation::GetObjectRetention, Operation::GetObjectLegalHold] {
            let err = serve(&gateway, &bucket, operation, "absent.jpg", "", &[], false)
                .await
                .unwrap_err();
            assert_eq!(
                err.to_s3_error().code,
                "NoSuchObjectLockConfiguration",
                "{operation:?}"
            );
        }

        // An object under retention with no hold answers OFF rather than 404 — it has a
        // lock record, and AWS reports the hold as off.
        serve(
            &gateway,
            &bucket,
            Operation::PutObjectRetention,
            "a.jpg",
            &format!(
                "<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>{}</RetainUntilDate></Retention>",
                FUTURE
            ),
            &[],
            false,
        )
        .await
        .unwrap();
        assert!(serve(
            &gateway,
            &bucket,
            Operation::GetObjectLegalHold,
            "a.jpg",
            "",
            &[],
            false
        )
        .await
        .unwrap()
        .body
        .contains("<Status>OFF</Status>"));
    }

    #[tokio::test]
    async fn clearing_the_last_of_an_objects_lock_leaves_no_row_behind() {
        // Rows exist only for locked objects, which is what keeps internal and external
        // buckets out of needing a per-object index. ADR-002 §3 records the consequence:
        // a hold turned on and then off answers 404 where AWS would answer OFF.
        let (gateway, store, index) = gateway();
        let bucket = locked_bucket();
        existing(&index, "bkt-1", "a.jpg").await;

        for status in ["ON", "OFF"] {
            serve(
                &gateway,
                &bucket,
                Operation::PutObjectLegalHold,
                "a.jpg",
                &format!("<LegalHold><Status>{}</Status></LegalHold>", status),
                &[],
                false,
            )
            .await
            .unwrap();
        }

        assert_eq!(store.object_lock("bkt-1", "a.jpg").await.unwrap(), None);
        let err = serve(
            &gateway,
            &bucket,
            Operation::GetObjectLegalHold,
            "a.jpg",
            "",
            &[],
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_s3_error().code, "NoSuchObjectLockConfiguration");
    }

    #[tokio::test]
    async fn the_bucket_configuration_round_trips_and_reports_its_rule() {
        let (gateway, _store, _index) = gateway();
        let bucket = locked_bucket();

        // A lock-enabled bucket with no rule yet.
        let bare = serve(
            &gateway,
            &bucket,
            Operation::GetBucketObjectLockConfiguration,
            "",
            "",
            &[],
            false,
        )
        .await
        .unwrap();
        assert!(bare
            .body
            .contains("<ObjectLockEnabled>Enabled</ObjectLockEnabled>"));
        assert!(!bare.body.contains("<Rule>"));

        serve(
            &gateway,
            &bucket,
            Operation::PutBucketObjectLockConfiguration,
            "",
            "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>\
             <Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>30</Days></DefaultRetention></Rule>\
             </ObjectLockConfiguration>",
            &[],
            false,
        )
        .await
        .unwrap();

        let configured = serve(
            &gateway,
            &bucket,
            Operation::GetBucketObjectLockConfiguration,
            "",
            "",
            &[],
            false,
        )
        .await
        .unwrap();
        assert!(configured
            .body
            .contains("<Mode>GOVERNANCE</Mode><Days>30</Days>"));
    }

    #[tokio::test]
    async fn every_lock_verb_is_refused_on_a_bucket_without_locking() {
        // ADR-002 §7, and the whole of "nothing changes for a bucket that never asked for
        // this": the verbs exist, and on an ordinary bucket they say so rather than
        // pretending to lock anything.
        let (gateway, _store, _index) = gateway();
        let plain = bucket(BucketLock::default());

        let cases = [
            (
                Operation::GetBucketObjectLockConfiguration,
                "",
                "ObjectLockConfigurationNotFoundError",
            ),
            (
                Operation::PutBucketObjectLockConfiguration,
                "",
                "InvalidBucketState",
            ),
            (Operation::GetObjectRetention, "a.jpg", "InvalidRequest"),
            (Operation::PutObjectRetention, "a.jpg", "InvalidRequest"),
            (Operation::GetObjectLegalHold, "a.jpg", "InvalidRequest"),
            (Operation::PutObjectLegalHold, "a.jpg", "InvalidRequest"),
        ];

        for (operation, key, code) in cases {
            let err = serve(&gateway, &plain, operation, key, "", &[], false)
                .await
                .unwrap_err();
            assert_eq!(err.to_s3_error().code, code, "{operation:?}");
        }

        // The object-level refusal carries AWS's own wording, so a client matching on the
        // message still matches.
        let err = serve(
            &gateway,
            &plain,
            Operation::PutObjectRetention,
            "a.jpg",
            "",
            &[],
            false,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains(NO_BUCKET_CONFIGURATION), "{err}");
    }

    #[tokio::test]
    async fn a_retention_past_the_buckets_ceiling_is_refused_naming_the_ceiling() {
        let (gateway, _store, index) = gateway();
        let capped = bucket(BucketLock {
            enabled: true,
            default_retention: None,
            max_retention_days: Some(30),
        });
        existing(&index, "bkt-1", "a.jpg").await;

        let err = serve(
            &gateway,
            &capped,
            Operation::PutObjectRetention,
            "a.jpg",
            &format!(
                "<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>{}</RetainUntilDate></Retention>",
                FUTURE
            ),
            &[],
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_s3_error().code, "InvalidArgument");
        assert!(err.to_string().contains("30 days"), "{err}");

        // A default rule that could only ever breach the ceiling is refused when it is
        // set, rather than once per object written under it.
        let err = serve(
            &gateway,
            &capped,
            Operation::PutBucketObjectLockConfiguration,
            "",
            "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>\
             <Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>7</Years></DefaultRetention></Rule>\
             </ObjectLockConfiguration>",
            &[],
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_s3_error().code, "InvalidArgument");

        // Inside the ceiling, the same request is served.
        assert_eq!(
            serve(
                &gateway,
                &capped,
                Operation::PutObjectRetention,
                "a.jpg",
                "<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>2026-01-20T00:00:00Z</RetainUntilDate></Retention>",
                &[],
                false,
            )
            .await
            .unwrap()
            .status,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn relaxing_a_retention_goes_through_the_adr_matrix_and_not_around_it() {
        let (gateway, _store, index) = gateway();
        let bucket = locked_bucket();
        existing(&index, "bkt-1", "a.jpg").await;

        serve(
            &gateway,
            &bucket,
            Operation::PutObjectRetention,
            "a.jpg",
            &format!(
                "<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>{}</RetainUntilDate></Retention>",
                FUTURE
            ),
            &[],
            false,
        )
        .await
        .unwrap();

        // Removing it needs the header and the grant. Without either it is the opaque 403.
        let err = serve(
            &gateway,
            &bucket,
            Operation::PutObjectRetention,
            "a.jpg",
            "<Retention/>",
            &[],
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_s3_error().code, "AccessDenied");
        assert_eq!(err.to_s3_error().message, "Access Denied");

        // The grant without the header changes nothing, and the header without the grant
        // is the same 403 — so it is not an oracle for which grants a credential holds.
        assert_eq!(
            serve(
                &gateway,
                &bucket,
                Operation::PutObjectRetention,
                "a.jpg",
                "<Retention/>",
                &[(HEADER_BYPASS, "true")],
                false,
            )
            .await
            .unwrap_err()
            .to_s3_error()
            .code,
            "AccessDenied"
        );

        // With both, it is removed.
        assert_eq!(
            serve(
                &gateway,
                &bucket,
                Operation::PutObjectRetention,
                "a.jpg",
                "<Retention/>",
                &[(HEADER_BYPASS, "true")],
                true,
            )
            .await
            .unwrap()
            .status,
            StatusCode::OK
        );
        assert_eq!(
            serve(
                &gateway,
                &bucket,
                Operation::GetObjectRetention,
                "a.jpg",
                "",
                &[],
                false
            )
            .await
            .unwrap_err()
            .to_s3_error()
            .code,
            "NoSuchObjectLockConfiguration"
        );
    }

    #[tokio::test]
    async fn a_content_md5_is_verified_when_sent_and_never_required() {
        // ADR-002 §7.1, the one place this contract is deliberately laxer than AWS.
        let (gateway, _store, index) = gateway();
        let bucket = locked_bucket();
        let body = "<LegalHold><Status>ON</Status></LegalHold>";
        existing(&index, "bkt-1", "a.jpg").await;

        // Absent: accepted, where AWS would answer 400.
        assert!(serve(
            &gateway,
            &bucket,
            Operation::PutObjectLegalHold,
            "a.jpg",
            body,
            &[],
            false
        )
        .await
        .is_ok());

        // Wrong: BadDigest.
        let err = serve(
            &gateway,
            &bucket,
            Operation::PutObjectLegalHold,
            "a.jpg",
            body,
            &[("content-md5", "d41d8cd98f00b204e9800998ecf8427e")],
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_s3_error().code, "BadDigest");

        // Right: accepted.
        use base64::Engine as _;
        use md5::Digest as _;
        let digest = base64::engine::general_purpose::STANDARD
            .encode(md5::Md5::digest(body.as_bytes()).as_slice());
        assert!(serve(
            &gateway,
            &bucket,
            Operation::PutObjectLegalHold,
            "a.jpg",
            body,
            &[("content-md5", &digest)],
            false,
        )
        .await
        .is_ok());
    }

    #[tokio::test]
    async fn a_lock_cannot_be_created_on_a_key_that_does_not_exist() {
        // AWS answers `404 NoSuchKey`, and matching it is not tidiness: without this a
        // caller holding `lock_write` and *not* `write` could put a `COMPLIANCE` row on
        // any name it liked, and every later attempt to write that name would be refused
        // by a lock over nothing. A write denial that needs no write grant.
        let (gateway, store, index) = gateway();
        let bucket = locked_bucket();
        let retention = format!(
            "<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>{}</RetainUntilDate></Retention>",
            FUTURE
        );

        for (operation, body) in [
            (Operation::PutObjectRetention, retention.as_str()),
            (
                Operation::PutObjectLegalHold,
                "<LegalHold><Status>ON</Status></LegalHold>",
            ),
        ] {
            let err = serve(&gateway, &bucket, operation, "absent.jpg", body, &[], false)
                .await
                .unwrap_err();
            assert_eq!(err.to_s3_error().code, "NoSuchKey", "{operation:?}");
            // And nothing was recorded, which is the point rather than the status code.
            assert_eq!(
                store.object_lock("bkt-1", "absent.jpg").await.unwrap(),
                None
            );
        }

        // The same request succeeds once the object is there.
        existing(&index, "bkt-1", "absent.jpg").await;
        assert!(serve(
            &gateway,
            &bucket,
            Operation::PutObjectRetention,
            "absent.jpg",
            &retention,
            &[],
            false,
        )
        .await
        .is_ok());
    }

    #[tokio::test]
    async fn a_malformed_request_is_refused_before_the_object_is_looked_up() {
        // The exists test costs a backend round trip on a plaintext bucket, so the free
        // checks go first: a body that cannot be honoured is refused on its own terms
        // rather than reported as a missing key, which would send a client looking in the
        // wrong place.
        let (gateway, _store, _index) = gateway();
        let bucket = locked_bucket();

        for (operation, body, code) in [
            (Operation::PutObjectRetention, "not xml <<<", "MalformedXML"),
            (
                Operation::PutObjectRetention,
                "<Retention><Mode>ARCHIVE</Mode><RetainUntilDate>2027-01-01T00:00:00Z</RetainUntilDate></Retention>",
                "InvalidArgument",
            ),
            (
                Operation::PutObjectLegalHold,
                "<LegalHold><Status>maybe</Status></LegalHold>",
                "InvalidArgument",
            ),
        ] {
            let err = serve(&gateway, &bucket, operation, "absent.jpg", body, &[], false)
                .await
                .unwrap_err();
            assert_eq!(err.to_s3_error().code, code, "{operation:?} {body}");
        }
    }

    #[tokio::test]
    async fn an_upload_intent_belongs_to_its_upload_and_to_no_other() {
        // The blocker this keying exists to prevent: an intent keyed by object name
        // outlives the upload that made it, so one caller's `COMPLIANCE` lands on the next
        // caller's bytes — and nobody can lift it.
        let (_gateway, store, _index) = gateway();
        let lock = ObjectLock {
            mode: Some(RetentionMode::Compliance),
            retain_until: Some(FUTURE_EPOCH),
            legal_hold: false,
        };

        store
            .record_upload_intent("upload-a", "bkt-1", "big.bin", lock)
            .await
            .unwrap();

        // Its own upload and key sees it; nothing else does.
        assert_eq!(
            store
                .upload_intent("upload-a", "bkt-1", "big.bin")
                .await
                .unwrap(),
            Some(lock)
        );
        for (upload_id, bucket, key) in [
            ("upload-b", "bkt-1", "big.bin"),
            ("upload-a", "bkt-1", "other.bin"),
            ("upload-a", "bkt-2", "big.bin"),
        ] {
            assert_eq!(
                store.upload_intent(upload_id, bucket, key).await.unwrap(),
                None,
                "{upload_id} / {bucket} / {key} saw another upload's intent"
            );
        }

        // Reading does not consume it, so a completion that fails can be retried.
        assert_eq!(
            store
                .upload_intent("upload-a", "bkt-1", "big.bin")
                .await
                .unwrap(),
            Some(lock)
        );

        // An id that already has an intent in this bucket is an error, not an overwrite:
        // on `external` the tenant owns the backend and so the ids it mints, and an
        // overwrite would silently replace an intent still waiting for its completion.
        assert!(store
            .record_upload_intent("upload-a", "bkt-1", "another-key.bin", lock)
            .await
            .is_err());
        assert_eq!(
            store
                .upload_intent("upload-a", "bkt-1", "big.bin")
                .await
                .unwrap(),
            Some(lock),
            "a refused conflict disturbed the intent it collided with"
        );

        // The same id in a different bucket is a different intent, because
        // `(bucket_id, upload_id)` is the key — an id unique only within one tenant's
        // backend must not collide across buckets.
        store
            .record_upload_intent("upload-a", "bkt-2", "big.bin", lock)
            .await
            .unwrap();

        // Discarding is scoped to all three, not the id alone. A delete keyed on the id by
        // itself lets anyone holding `write` strip someone else's lock: abort their id
        // against your own key, take the 404 the backend answers, and their completion
        // lands unlocked.
        store
            .discard_upload_intent("upload-a", "bkt-1", "someone-elses-key.bin")
            .await
            .unwrap();
        assert_eq!(
            store
                .upload_intent("upload-a", "bkt-1", "big.bin")
                .await
                .unwrap(),
            Some(lock),
            "an intent was discarded by an abort naming the wrong key"
        );

        // Its own upload and key takes it, which is what stops it waiting for whoever
        // completes that key next — and leaves the other bucket's alone.
        store
            .discard_upload_intent("upload-a", "bkt-1", "big.bin")
            .await
            .unwrap();
        assert_eq!(
            store
                .upload_intent("upload-a", "bkt-1", "big.bin")
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .upload_intent("upload-a", "bkt-2", "big.bin")
                .await
                .unwrap(),
            Some(lock),
            "discarding one bucket's intent took another bucket's with it"
        );
    }

    #[tokio::test]
    async fn an_upload_time_lock_write_cannot_downgrade_an_active_retention() {
        // A bucket default of `GOVERNANCE` for a day, over an object under `COMPLIANCE`
        // until 2027: a blind upsert would let an ordinary write replace the one with the
        // other. Refusing the *bytes* is the write gate's; refusing to rewrite the lock
        // row belongs wherever that row is written.
        let (_gateway, store, _index) = gateway();
        store
            .set_object_lock_if_unprotected(
                "bkt-1",
                "a.jpg",
                ObjectLock {
                    mode: Some(RetentionMode::Compliance),
                    retain_until: Some(FUTURE_EPOCH),
                    legal_hold: false,
                },
                Bypass::default(),
                NOW,
            )
            .await
            .unwrap();

        let weaker = ObjectLock {
            mode: Some(RetentionMode::Governance),
            retain_until: Some(NOW + 86_400),
            legal_hold: false,
        };
        assert!(
            !store
                .set_object_lock_if_unprotected("bkt-1", "a.jpg", weaker, Bypass::default(), NOW)
                .await
                .unwrap(),
            "a protected row was replaced"
        );
        assert_eq!(
            store
                .object_lock("bkt-1", "a.jpg")
                .await
                .unwrap()
                .unwrap()
                .retention(),
            Some((RetentionMode::Compliance, FUTURE_EPOCH))
        );

        // Clearing it is refused the same way: an empty lock is still a rewrite.
        assert!(!store
            .set_object_lock_if_unprotected(
                "bkt-1",
                "a.jpg",
                ObjectLock::default(),
                Bypass::default(),
                NOW
            )
            .await
            .unwrap());

        // Once the retention has expired it protects nothing, and the row is replaceable.
        assert!(store
            .set_object_lock_if_unprotected(
                "bkt-1",
                "a.jpg",
                weaker,
                Bypass::default(),
                FUTURE_EPOCH + 1
            )
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn an_upload_time_lock_is_stored_where_the_retention_verbs_read_it() {
        // The two ways a lock is created have to agree about where it lives, or
        // `aws s3 cp --object-lock-mode` locks something `GET ?retention` cannot report.
        let (gateway, store, _index) = gateway();
        let bucket = locked_bucket();

        store
            .set_object_lock_if_unprotected(
                "bkt-1",
                "a.jpg",
                ObjectLock {
                    mode: Some(RetentionMode::Governance),
                    retain_until: Some(FUTURE_EPOCH),
                    legal_hold: true,
                },
                Bypass::default(),
                NOW,
            )
            .await
            .unwrap();

        let got = serve(
            &gateway,
            &bucket,
            Operation::GetObjectRetention,
            "a.jpg",
            "",
            &[],
            false,
        )
        .await
        .unwrap();
        assert!(got.body.contains("<Mode>GOVERNANCE</Mode>"));
        assert!(serve(
            &gateway,
            &bucket,
            Operation::GetObjectLegalHold,
            "a.jpg",
            "",
            &[(HEADER_LEGAL_HOLD, "ignored")],
            false
        )
        .await
        .unwrap()
        .body
        .contains("<Status>ON</Status>"));
    }
}
