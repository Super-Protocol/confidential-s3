//! The six Object Lock verbs of ADR-002 §2, and the store they read and write.
//!
//! Served by the gateway on **every** bucket mode rather than routed to a backend. There
//! is nothing to route to: the lock is this deployment's record and no backend holds it,
//! and on an `external_encrypted` bucket the backend does not even know the object's name.
//! One handler for all three modes is also what keeps the answer the same whichever mode a
//! customer picked — the lock vocabulary is not where the modes are allowed to differ.
//!
//! What is *not* here is the refusal of a write or a delete over a protected object. That
//! is the sibling issue (SUP-993), which consumes [`LockStore::object_lock`] on the five
//! write paths of ADR-002 §6. The one exception is the write that closes the check/write
//! race on an encrypted bucket — [`crate::encrypted`] folds the retention test into the
//! index upsert itself, because that statement is the commit point and a separate check
//! before it would be the race.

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
use gateway_core::{Bucket, DefaultRetention, GatewayError, Operation};

use crate::encrypted::origin::collect;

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

    /// Record the lock a write asked for at upload time (ADR-002 §4), replacing whatever
    /// the key had.
    ///
    /// Not routed through [`Self::change_object_lock`]: a fresh write is not a change to
    /// the lock of the object that was there, because that object no longer exists. The
    /// write itself is what the §6 matrix guards, and that guard is the caller's.
    async fn set_object_lock(
        &self,
        bucket_id: &str,
        key: &str,
        lock: ObjectLock,
    ) -> Result<(), GatewayError>;

    /// Remember the lock a `CreateMultipartUpload` asked for, until the completion that
    /// will own it.
    ///
    /// A multipart upload cannot carry its lock the way a `PutObject` does: the object
    /// does not exist until `CompleteMultipartUpload`, and locking the key at `Create`
    /// would make the completion refuse its own upload. So the intent waits, keyed by the
    /// object key — see the store's own note for why that, and not the upload id.
    async fn record_upload_intent(
        &self,
        bucket_id: &str,
        key: &str,
        lock: ObjectLock,
    ) -> Result<(), GatewayError>;

    /// Take the intent for this key, if any, and forget it.
    async fn take_upload_intent(
        &self,
        bucket_id: &str,
        key: &str,
    ) -> Result<Option<ObjectLock>, GatewayError>;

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
}

/// One admitted lock request, with everything the pipeline already resolved.
pub struct LockRequest<'a> {
    pub parts: &'a Parts,
    pub body: Body,
    pub bucket: &'a Bucket,
    /// The object key, percent-decoded — the name the client means and the name the
    /// retention store is keyed by. Empty for the two bucket-level verbs.
    pub key: &'a str,
    pub operation: Operation,
    /// Whether this caller holds `lock_bypass`. Decided by the policy engine, because
    /// this module must not be a second authorization mechanism.
    pub bypass_granted: bool,
    /// Seconds since the epoch, taken once per request so that every comparison in it
    /// agrees about when "now" was.
    pub now: i64,
}

impl ObjectLockGateway {
    pub fn new(locks: Arc<dyn LockStore>) -> Self {
        Self { locks }
    }

    pub async fn serve(&self, request: LockRequest<'_>) -> Result<Response, GatewayError> {
        let LockRequest {
            parts,
            body,
            bucket,
            key,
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

/// Read a lock document, verifying whatever digest the request volunteered.
///
/// ADR-002 §7.1: `Content-MD5` is **verified when present and never required**. AWS
/// requires it here; SigV4 already covers the body on this deployment, so demanding a
/// redundant hash would add no integrity and would break exactly the streamed uploads
/// AWS's own SDKs get wrong. Accepting a request AWS would refuse never breaks a client;
/// refusing a correctly signed one does.
async fn read_document(body: Body, headers: &http::HeaderMap) -> Result<Vec<u8>, GatewayError> {
    let bytes = collect(body, MAX_LOCK_DOCUMENT).await?;
    if let Some(declared) = headers.get("content-md5").and_then(|v| v.to_str().ok()) {
        use base64::Engine as _;
        use md5::Digest as _;
        let digest = base64::engine::general_purpose::STANDARD
            .encode(md5::Md5::digest(bytes.as_ref()).as_slice());
        if digest != declared.trim() {
            return Err(GatewayError::BadDigest);
        }
    }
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
    intents: parking_lot::Mutex<std::collections::BTreeMap<(String, String), ObjectLock>>,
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

    async fn set_object_lock(
        &self,
        bucket_id: &str,
        key: &str,
        lock: ObjectLock,
    ) -> Result<(), GatewayError> {
        let mut locks = self.locks.lock();
        let at = (bucket_id.to_string(), key.to_string());
        if lock.is_empty() {
            locks.remove(&at);
        } else {
            locks.insert(at, lock);
        }
        Ok(())
    }

    async fn record_upload_intent(
        &self,
        bucket_id: &str,
        key: &str,
        lock: ObjectLock,
    ) -> Result<(), GatewayError> {
        self.intents
            .lock()
            .insert((bucket_id.to_string(), key.to_string()), lock);
        Ok(())
    }

    async fn take_upload_intent(
        &self,
        bucket_id: &str,
        key: &str,
    ) -> Result<Option<ObjectLock>, GatewayError> {
        Ok(self
            .intents
            .lock()
            .remove(&(bucket_id.to_string(), key.to_string())))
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
            mode: BucketMode::Internal,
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
                key,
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

    fn gateway() -> (ObjectLockGateway, Arc<InMemoryLockStore>) {
        let store = Arc::new(InMemoryLockStore::new());
        (ObjectLockGateway::new(store.clone()), store)
    }

    #[tokio::test]
    async fn a_retention_round_trips_through_the_store_and_the_documents() {
        let (gateway, _) = gateway();
        let bucket = locked_bucket();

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
        let (gateway, _) = gateway();
        let bucket = locked_bucket();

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
        let (gateway, store) = gateway();
        let bucket = locked_bucket();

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
        let (gateway, _) = gateway();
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
        let (gateway, _) = gateway();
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
        let (gateway, _) = gateway();
        let capped = bucket(BucketLock {
            enabled: true,
            default_retention: None,
            max_retention_days: Some(30),
        });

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
        let (gateway, _) = gateway();
        let bucket = locked_bucket();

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
        let (gateway, _) = gateway();
        let bucket = locked_bucket();
        let body = "<LegalHold><Status>ON</Status></LegalHold>";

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
    async fn an_upload_time_lock_is_stored_where_the_retention_verbs_read_it() {
        // The two ways a lock is created have to agree about where it lives, or
        // `aws s3 cp --object-lock-mode` locks something `GET ?retention` cannot report.
        let (gateway, store) = gateway();
        let bucket = locked_bucket();

        store
            .set_object_lock(
                "bkt-1",
                "a.jpg",
                ObjectLock {
                    mode: Some(RetentionMode::Governance),
                    retain_until: Some(FUTURE_EPOCH),
                    legal_hold: true,
                },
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
