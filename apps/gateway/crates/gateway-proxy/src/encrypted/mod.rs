//! The `external_encrypted` data path (ADR-001 §5).
//!
//! The other two modes are a proxy: the request is re-signed and the backend answers it.
//! This one cannot be. On an encrypted bucket the backend holds opaque keys under
//! `__swarm_encrypted/` and ciphertext, so there is nothing there to ask what the bucket
//! contains, what an object is called or how long it is — the gateway *serves* the
//! operation, reading the index for everything the backend used to answer and doing the
//! sealing and opening in the middle.
//!
//! What stays identical is the client's view. The same SDK calls, the same XML, the same
//! range semantics, the same ETags, and the same answer to a conditional read — see
//! [`crate::conditional`], which this path has to evaluate itself. That is the claim
//! `tests/e2e` makes by running the CRUD, multipart and presigned suites against an
//! encrypted bucket unchanged.
//!
//! Nothing is buffered. A `PutObject` seals as the body arrives and a `GetObject` opens
//! as the backend's response arrives, a chunk at a time — see [`gateway_crypto::stream`].
//!
//! **The index is the truth, and the backend follows it.** Every write goes to the
//! backend first and the index second, so a failure between the two leaves ciphertext
//! nobody points at rather than an index row nothing can open: unreadable bytes under an
//! opaque key, which cost storage and reveal nothing. The same applies to the ciphertext
//! an overwrite or a delete orphans — see [`EncryptedGateway::forget_ciphertext`].
//!
//! **Recovery, accepted (ADR-001 §5).** The index and the bucket KEK are the only record
//! of what an encrypted bucket contains. Lose this deployment's database or its master
//! key and the ciphertext on the backend survives but nothing can open it or even say
//! what it was. That is the price of the backend owner learning nothing, and it belongs
//! in the listing's backup guidance.

pub(crate) mod aws_chunked;
pub mod index;
pub mod keys;
pub mod origin;
pub mod xml;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::response::Response;
use futures_util::StreamExt as _;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, ETAG, LAST_MODIFIED};
use http::request::Parts;
use http::StatusCode;
use md5::{Digest as _, Md5};

use gateway_core::object_lock::{Bypass, ObjectLock};
use gateway_core::{
    epoch_seconds_from_iso8601, http_date_from_iso8601, Bucket, GatewayError, Operation, VersionIds,
};
use gateway_crypto::{
    decrypting_stream, encrypting_stream, opaque_backend_key, parse_range, part_cipher_len,
    DataKey, ObjectLayout, PartLayout,
};

use crate::backend::ResolvedBackend;
use crate::bulk_delete::MAX_DELETE_KEYS;
use crate::checksum::{verify_content_md5, verify_content_sha256};
use crate::chunked_body::verified_empty_stream;
use crate::conditional::{self, Precondition};

use aws_chunked::{plaintext_of, Plaintext};
use gateway_auth::sigv4::chunked::SignedChunkedPayload;
use index::{
    IndexedDelete, IndexedObject, IndexedPart, IndexedUpload, ListCursor, ListQuery, ObjectIndex,
    PutOutcome,
};
use keys::BucketKeyStore;
use origin::{body_stream, collect, send, send_for_document, send_ok, OriginRequest};
use xml::{DeleteOutcome, KeyEncoding};

/// S3's default and maximum page size for a listing.
const DEFAULT_MAX_KEYS: usize = 1000;
/// A `Delete` or `CompleteMultipartUpload` body past this is not a real request.
const MAX_REQUEST_DOCUMENT: usize = 2 * 1024 * 1024;

/// Serves the v1 S3 subset on an external-encrypted bucket.
pub struct EncryptedGateway {
    index: Arc<dyn ObjectIndex>,
    keys: Arc<dyn BucketKeyStore>,
    /// The chunk size *new* objects are sealed in. Existing objects keep the size they
    /// were written with, which is why it is recorded per object rather than read here.
    chunk_size: u32,
    /// For the per-entry `<VersionId>` of a `DeleteObjects` document (ADR-002 §2). The
    /// single-object paths get their discriminator from the pipeline, which checked the
    /// id before routing; a batch's ids are inside a body only this module reads, so the
    /// check belongs here — and here it lands inside the same transaction as the delete.
    version_ids: Arc<VersionIds>,
}

/// One admitted request, with everything the pipeline already resolved.
pub struct EncryptedRequest<'a> {
    pub parts: &'a Parts,
    pub body: Body,
    pub bucket: &'a Bucket,
    pub backend: &'a ResolvedBackend,
    /// The object key, percent-decoded: the name the client means, and the name the
    /// index is keyed by.
    pub key: &'a str,
    pub operation: Operation,
    /// The chunk chain the authenticator extracted, present only for a body the caller
    /// sent as signed `aws-chunked` under an `Authorization` header. Built during
    /// authentication because that is the only place the caller's signing key exists.
    pub signed_chunks: Option<&'a SignedChunkedPayload>,
    /// The Object Lock this write asked for (ADR-002 §4), already authorized and
    /// validated, or the bucket's default rule — resolved by the pipeline and written in
    /// the *same* transaction as the index commit, which is what closes the race on this
    /// mode. `None` on a bucket without locking, and on every read.
    pub requested_lock: Option<ObjectLock>,
    /// The `backend_key` a `?versionId=` was verified against (ADR-002 §1.1), present only
    /// for a request that named one.
    ///
    /// Compared *where the row is read* rather than trusted from the earlier check: the
    /// check is a round trip behind, and an overwrite landing in between would otherwise
    /// let a version-qualified read serve the new bytes and a version-qualified delete
    /// destroy the new object.
    pub expected_backend_key: Option<String>,
    /// Whether this caller asked to bypass a `GOVERNANCE` retention and is allowed to
    /// (ADR-002 §4). Decided by the pipeline, which owns both halves — the header and the
    /// `lock_bypass` grant — and carried in so that the transaction deciding the refusal
    /// knows what this caller may relax. Never a legal hold, whatever it says.
    pub bypass: Bypass,
}

/// The request without its body.
///
/// The split is not tidiness. `axum::body::Body` is `Send` but not `Sync`, so a `&`
/// reference to anything holding one cannot cross an `.await` — and every operation here
/// is a sequence of awaits. Handing the body to whichever step consumes it, and a shared
/// reference to everything else, is what keeps the whole data path `Send`.
struct Context<'a> {
    parts: &'a Parts,
    bucket: &'a Bucket,
    backend: &'a ResolvedBackend,
    key: &'a str,
    signed_chunks: Option<&'a SignedChunkedPayload>,
    requested_lock: Option<ObjectLock>,
    expected_backend_key: Option<String>,
    bypass: Bypass,
}

impl<'a> EncryptedRequest<'a> {
    fn split(self) -> (Context<'a>, Body) {
        (
            Context {
                parts: self.parts,
                bucket: self.bucket,
                backend: self.backend,
                key: self.key,
                signed_chunks: self.signed_chunks,
                requested_lock: self.requested_lock,
                expected_backend_key: self.expected_backend_key,
                bypass: self.bypass,
            },
            self.body,
        )
    }
}

impl EncryptedGateway {
    pub fn new(
        index: Arc<dyn ObjectIndex>,
        keys: Arc<dyn BucketKeyStore>,
        chunk_size: u32,
        version_ids: Arc<VersionIds>,
    ) -> Self {
        Self {
            index,
            keys,
            chunk_size,
            version_ids,
        }
    }

    pub async fn serve(&self, request: EncryptedRequest<'_>) -> Result<Response, GatewayError> {
        let operation = request.operation;
        let head_only = operation == Operation::HeadObject;
        let (ctx, body) = request.split();

        match operation {
            Operation::HeadBucket => Ok(empty(StatusCode::OK)),
            Operation::GetBucketLocation => {
                Ok(document(xml::location_constraint(&ctx.backend.region)))
            }
            Operation::ListObjects => self.list_objects(&ctx).await,
            Operation::GetObject | Operation::HeadObject => self.get_object(&ctx, head_only).await,
            Operation::PutObject => self.put_object(&ctx, body).await,
            Operation::DeleteObject => self.delete_object(&ctx).await,
            Operation::DeleteObjects => self.delete_objects(&ctx, body).await,
            Operation::CreateMultipartUpload => self.create_upload(&ctx).await,
            Operation::UploadPart => self.upload_part(&ctx, body).await,
            Operation::CompleteMultipartUpload => self.complete_upload(&ctx, body).await,
            Operation::AbortMultipartUpload => self.abort_upload(&ctx).await,
            Operation::ListParts => self.list_parts(&ctx).await,
            Operation::ListMultipartUploads => self.list_uploads(&ctx).await,
            // Answered before routing, from the control plane.
            Operation::ListBuckets => Err(GatewayError::Server(
                "ListBuckets is not routed to a bucket".into(),
            )),
            // Answered before routing too, from the retention store: the lock is this
            // deployment's record and no backend holds it, least of all one that cannot
            // read the object's name (ADR-002 §2). Listed rather than matched by a guard
            // so that a seventh lock verb cannot be added without this arm noticing.
            Operation::GetBucketObjectLockConfiguration
            | Operation::PutBucketObjectLockConfiguration
            | Operation::GetObjectRetention
            | Operation::PutObjectRetention
            | Operation::GetObjectLegalHold
            | Operation::PutObjectLegalHold
            // And the versioning family for the mirror reason (ADR-002 §1): the answer is
            // a projection of what the gateway already knows about the bucket, and this
            // backend has no versions of its own to report.
            | Operation::GetBucketVersioning
            | Operation::PutBucketVersioning
            | Operation::ListObjectVersions => Err(GatewayError::Server(format!(
                "{} is not routed to a bucket mode",
                operation.name()
            ))),
        }
    }

    // ---------------------------------------------------------------- objects

    async fn list_objects(&self, ctx: &Context<'_>) -> Result<Response, GatewayError> {
        let params = Query::of(ctx.parts);
        let encoding = KeyEncoding::from_query(params.get("encoding-type").as_deref());
        let token = params.get("continuation-token");

        let after = match &token {
            Some(token) => Some(xml::decode_cursor(token)?),
            None => params.get("start-after").map(|key| ListCursor {
                key,
                skip_prefix: false,
            }),
        };

        let query = ListQuery {
            prefix: params.get("prefix").unwrap_or_default(),
            delimiter: params.get("delimiter").filter(|d| !d.is_empty()),
            after,
            max_keys: params
                .get("max-keys")
                .and_then(|value| value.parse().ok())
                .unwrap_or(DEFAULT_MAX_KEYS)
                .clamp(0, DEFAULT_MAX_KEYS),
        };

        let page = self.index.list_objects(&ctx.bucket.id, &query).await?;
        Ok(document(xml::list_objects_v2(
            &ctx.bucket.name,
            &query,
            &page,
            encoding,
            token.as_deref(),
        )))
    }

    async fn get_object(
        &self,
        ctx: &Context<'_>,
        head_only: bool,
    ) -> Result<Response, GatewayError> {
        let object = self.require_object(ctx.bucket, ctx.key).await?;
        // Where the row is actually read, which is the only place the comparison means
        // anything: the `?versionId=` check ran a round trip ago, and an overwrite landing
        // in between would otherwise serve the new bytes under the old id.
        if let Some(expected) = &ctx.expected_backend_key {
            if &object.backend_key != expected {
                return Err(GatewayError::NoSuchVersion);
            }
        }

        // The conditional headers, decided here because nothing else can (RFC 9110
        // §13.2.2). On the plaintext modes the backend holds the object and evaluates
        // them; here it holds ciphertext under an opaque name, so the index row that was
        // just read *is* the representation's ETag and last-modified.
        //
        // After the version comparison above, so that a `?versionId=` naming bytes that
        // are gone answers `404 NoSuchVersion` rather than a precondition about the bytes
        // that replaced them — the same order the plaintext modes arrive at, where the id
        // is verified a step before any header is installed.
        match conditional::evaluate_read(
            &ctx.parts.headers,
            &object.etag,
            epoch_seconds_from_iso8601(&object.last_modified),
        ) {
            Precondition::Failed => return Err(GatewayError::PreconditionFailed),
            Precondition::NotModified => return Ok(not_modified(&object)),
            Precondition::Serve => {}
        }

        let range = parse_range(header(ctx.parts, "range").as_deref(), object.size)?;
        let resolved = object.layout.resolve(range);

        let status = if range.is_some() {
            StatusCode::PARTIAL_CONTENT
        } else {
            StatusCode::OK
        };

        let mut response = if head_only || resolved.cipher_len == 0 {
            Response::builder().status(status).body(Body::empty())
        } else {
            let dek = self.data_key(&ctx.bucket.id, &object.wrapped_dek).await?;
            // One request, because a plaintext range always maps to one contiguous
            // ciphertext range — parts and chunks concatenate in the same order.
            let whole =
                resolved.cipher_offset == 0 && resolved.cipher_len == object.layout.cipher_len();
            let mut origin = OriginRequest::new(http::Method::GET, &object.backend_key);
            let range_header;
            if !whole {
                range_header = format!(
                    "bytes={}-{}",
                    resolved.cipher_offset,
                    resolved.cipher_offset + resolved.cipher_len - 1
                );
                origin = origin.header("range", range_header);
            }

            let fetched = send(ctx.backend, origin).await?;
            if origin::is_not_found(fetched.status()) {
                // The index says the object exists and the backend disagrees. Report the
                // client's own truth — the object is not there — rather than a 502.
                tracing::error!(
                    bucket = %ctx.bucket.id,
                    key = %ctx.key,
                    "the backend has lost an object the index still records"
                );
                return Err(GatewayError::NoSuchKey(ctx.key.to_string()));
            }
            if !fetched.status().is_success() {
                return Err(origin::backend_refused("a ranged read", fetched).await);
            }

            let plaintext = decrypting_stream(
                body_stream(fetched.into_body()),
                dek,
                resolved.chunks,
                resolved.skip,
                resolved.take,
            );
            Response::builder()
                .status(status)
                .body(Body::from_stream(plaintext))
        }
        .map_err(|e| GatewayError::Server(format!("could not build a response: {}", e)))?;

        object_headers(response.headers_mut(), &object);
        set(
            response.headers_mut(),
            CONTENT_LENGTH,
            &resolved.take.to_string(),
        );
        set(response.headers_mut(), "accept-ranges", "bytes");
        if let Some((start, _)) = range {
            set(
                response.headers_mut(),
                "content-range",
                &format!(
                    "bytes {}-{}/{}",
                    start,
                    start + resolved.take - 1,
                    object.size
                ),
            );
        }
        Ok(response)
    }

    async fn put_object(&self, ctx: &Context<'_>, body: Body) -> Result<Response, GatewayError> {
        let Context {
            parts, bucket, key, ..
        } = *ctx;

        let kek = self.keys.resolve_bucket_kek(&bucket.id).await?;
        let dek = DataKey::generate();
        let wrapped_dek = kek.wrap(&dek)?;
        let backend_key = opaque_backend_key();

        let sealed = self
            .seal_to_backend(ctx, body, &dek, 0, &backend_key, "")
            .await?;

        let object = IndexedObject {
            object_key: key.to_string(),
            backend_key,
            size: sealed.plain_len,
            content_type: header(parts, "content-type"),
            etag: sealed.etag.clone(),
            layout: ObjectLayout::single(self.chunk_size, sealed.plain_len),
            wrapped_dek,
            user_metadata: user_metadata(parts),
            last_modified: String::new(),
        };

        self.commit_object(ctx, &object).await?;

        let mut response = empty(StatusCode::OK);
        set(response.headers_mut(), ETAG, &sealed.etag);
        Ok(response)
    }

    async fn delete_object(&self, ctx: &Context<'_>) -> Result<Response, GatewayError> {
        // On a lock-enabled bucket the protection test and the delete are one transaction
        // under the per-key advisory lock: the gateway owns the commit point here, so
        // unlike the plaintext modes there is no window to accept. A bucket without the
        // flag takes the path it always took, down to the same query.
        let orphan = if ctx.bucket.lock.enabled {
            match self
                .index
                .delete_object_if_unlocked(
                    &ctx.bucket.id,
                    ctx.key,
                    ctx.expected_backend_key.as_deref(),
                    ctx.bypass,
                    now_epoch(),
                )
                .await?
            {
                IndexedDelete::Deleted(orphan) => orphan,
                // ADR-002 D2 and §7: with exactly one version every delete is a permanent
                // delete, so this is AWS's permanent-delete answer, opaque body and all.
                IndexedDelete::Protected => {
                    return Err(GatewayError::Forbidden(format!(
                        "object lock: '{}' is under a retention or a legal hold",
                        ctx.key
                    )))
                }
                // The object at this key is no longer the one the request's `?versionId=`
                // addressed (ADR-002 §1.1). Nothing was deleted, which is the point: a
                // backup tool pruning by stored version id must not remove whatever a
                // rewrite put there while it was asking.
                IndexedDelete::VersionMismatch => return Err(GatewayError::NoSuchVersion),
            }
        } else {
            self.index.delete_object(&ctx.bucket.id, ctx.key).await?
        };
        // S3's DeleteObject is idempotent: deleting what is not there succeeds.
        self.forget_ciphertext(ctx.backend, orphan).await;
        Ok(empty(StatusCode::NO_CONTENT))
    }

    async fn delete_objects(
        &self,
        ctx: &Context<'_>,
        body: Body,
    ) -> Result<Response, GatewayError> {
        let body = collect(body, MAX_REQUEST_DOCUMENT).await?;
        let parsed = xml::parse_delete_request(&body)?;
        if parsed.objects.len() > MAX_DELETE_KEYS {
            return Err(GatewayError::MalformedXml(format!(
                "a DeleteObjects request may name at most {} objects",
                MAX_DELETE_KEYS
            )));
        }

        let now = now_epoch();
        let mut outcomes = Vec::with_capacity(parsed.objects.len());
        for target in parsed.objects {
            let key = target.key;
            // ADR-002 §2: an entry may name a version, and it has to name the current one.
            // Resolved to the `backend_key` that id was minted over, which the delete then
            // compares *inside its own transaction* — so on this mode the check and the
            // delete are one decision and an overwrite cannot slip between them.
            let expected = match &target.version_id {
                None => None,
                Some(requested) => {
                    match self.index.get_object(&ctx.bucket.id, &key).await? {
                        Some(object)
                            if self
                                .version_ids
                                .mint(&ctx.bucket.id, &key, &object.backend_key)
                                == *requested =>
                        {
                            Some(object.backend_key)
                        }
                        // Including the object not being there at all: an id that names no
                        // current version names nothing.
                        _ => {
                            outcomes.push(DeleteOutcome::Failed {
                                key,
                                code: "NoSuchVersion",
                                message: "The specified version does not exist.".into(),
                            });
                            continue;
                        }
                    }
                }
            };
            // Per key, through the same transaction a single `DeleteObject` takes: the
            // batch is a thousand independent deletes as far as a lock is concerned, and
            // one of them being refused is reported in its own `<Error>` rather than
            // failing the other nine hundred and ninety-nine (ADR-002 §6). That is what
            // an SDK deleting a prefix expects, and the reason `aws s3 rm --recursive`
            // over a vault bucket now leaves the locked objects standing instead of
            // taking them. The transaction is also what keeps the row and the object in
            // step: a refused delete cannot lose a lock, and a key that goes takes its
            // row with it.
            let deleted = if ctx.bucket.lock.enabled {
                self.index
                    .delete_object_if_unlocked(
                        &ctx.bucket.id,
                        &key,
                        expected.as_deref(),
                        ctx.bypass,
                        now,
                    )
                    .await
                    .map(|outcome| match outcome {
                        IndexedDelete::Deleted(orphan) => Ok(Some(orphan)),
                        IndexedDelete::Protected => Err("AccessDenied"),
                        // The version moved between the resolution above and the
                        // transaction, which is the race that comparison closes.
                        IndexedDelete::VersionMismatch => Err("NoSuchVersion"),
                    })
            } else {
                self.index
                    .delete_object(&ctx.bucket.id, &key)
                    .await
                    .map(|orphan| Ok(Some(orphan)))
            };

            match deleted {
                Ok(Ok(Some(orphan))) => {
                    self.forget_ciphertext(ctx.backend, orphan).await;
                    outcomes.push(DeleteOutcome::Deleted(key));
                }
                Ok(Ok(None)) => outcomes.push(DeleteOutcome::Deleted(key)),
                // ADR-002 §6 and §7: `200` on the batch, `AccessDenied` on the key, with
                // the same opaque message a refused single delete carries — the batch
                // must not become a probe for which keys are locked and which are merely
                // absent.
                Ok(Err("AccessDenied")) => outcomes.push(DeleteOutcome::Failed {
                    key,
                    code: "AccessDenied",
                    message: "Access Denied".into(),
                }),
                Ok(Err(_)) => outcomes.push(DeleteOutcome::Failed {
                    key,
                    code: "NoSuchVersion",
                    message: "The specified version does not exist.".into(),
                }),
                // One key failing does not fail the batch: S3 reports per key, and a
                // client that got a blanket 500 could not tell what was deleted.
                Err(err) => {
                    tracing::warn!(error = %err, %key, "could not delete an encrypted object");
                    outcomes.push(DeleteOutcome::Failed {
                        key,
                        code: "InternalError",
                        message: "The object could not be deleted.".into(),
                    })
                }
            }
        }

        Ok(document(xml::delete_result(&outcomes, parsed.quiet)))
    }

    // -------------------------------------------------------------- multipart

    async fn create_upload(&self, ctx: &Context<'_>) -> Result<Response, GatewayError> {
        let kek = self.keys.resolve_bucket_kek(&ctx.bucket.id).await?;
        let wrapped_dek = kek.wrap(&DataKey::generate())?;
        let backend_key = opaque_backend_key();

        let created = send_for_document(
            ctx.backend,
            "the start of a multipart upload",
            OriginRequest::new(http::Method::POST, &backend_key).query("uploads"),
        )
        .await?;
        let backend_upload_id = xml_text(&created, "UploadId").ok_or_else(|| {
            GatewayError::Backend("the backend did not return an upload id".into())
        })?;

        let upload = IndexedUpload {
            id: String::new(),
            bucket_id: ctx.bucket.id.clone(),
            object_key: ctx.key.to_string(),
            backend_key,
            backend_upload_id,
            chunk_size: self.chunk_size,
            wrapped_dek,
            content_type: header(ctx.parts, "content-type"),
            user_metadata: user_metadata(ctx.parts),
            created_at: String::new(),
        };
        let upload_id = self.index.create_upload(&upload).await?;

        Ok(document(xml::initiate_multipart_upload(
            &ctx.bucket.name,
            ctx.key,
            &upload_id,
        )))
    }

    async fn upload_part(&self, ctx: &Context<'_>, body: Body) -> Result<Response, GatewayError> {
        let params = Query::of(ctx.parts);
        let upload = self.require_upload(ctx, &params).await?;
        let Context { bucket, .. } = *ctx;
        let part_number: u32 = params
            .get("partNumber")
            .and_then(|value| value.parse().ok())
            .filter(|number| (1..=10_000).contains(number))
            .ok_or_else(|| {
                GatewayError::InvalidRequest("partNumber must be between 1 and 10000".into())
            })?;

        // A slot this upload has never issued, even if the client is replacing a part it
        // already uploaded: resealing at the old position would reuse a nonce.
        let slot = self.index.next_slot(&upload.id).await?;
        let dek = self.data_key(&bucket.id, &upload.wrapped_dek).await?;

        let query = format!(
            "partNumber={}&uploadId={}",
            part_number,
            urlencoding::encode(&upload.backend_upload_id)
        );
        let sealed = self
            .seal_to_backend(ctx, body, &dek, slot, &upload.backend_key, &query)
            .await?;

        self.index
            .put_part(
                &upload.id,
                &IndexedPart {
                    part_number,
                    slot,
                    plain_size: sealed.plain_len,
                    backend_etag: sealed.backend_etag,
                    etag: sealed.etag.clone(),
                    created_at: String::new(),
                },
            )
            .await?;

        let mut response = empty(StatusCode::OK);
        set(response.headers_mut(), ETAG, &sealed.etag);
        Ok(response)
    }

    async fn complete_upload(
        &self,
        ctx: &Context<'_>,
        body: Body,
    ) -> Result<Response, GatewayError> {
        let params = Query::of(ctx.parts);
        let upload = self.require_upload(ctx, &params).await?;
        let body = collect(body, MAX_REQUEST_DOCUMENT).await?;
        // This mode has always been the only party that sees the client's completion
        // document — it builds its own for the backend — so the checks a forwarded body
        // got from the backend never happened here at all. Same two as the re-sign path's
        // rewrite (`crate::multipart`), and for the same reason: these are the headers
        // that describe *this document*. An `x-amz-checksum-*` on a completion describes
        // the assembled object and is no claim about the XML (SUP-999).
        verify_content_sha256(&ctx.parts.headers, &body)?;
        verify_content_md5(&ctx.parts.headers, &body)?;
        let requested = xml::parse_complete_request(&body)?;

        let uploaded = self.index.list_parts(&upload.id).await?;
        let mut chosen = Vec::with_capacity(requested.len());
        let mut previous = 0;
        for part in &requested {
            if part.part_number <= previous {
                return Err(GatewayError::InvalidPart(
                    "parts must be listed in ascending order and may not repeat".into(),
                ));
            }
            previous = part.part_number;

            let found = uploaded
                .iter()
                .find(|candidate| candidate.part_number == part.part_number)
                .ok_or_else(|| {
                    GatewayError::InvalidPart(format!(
                        "part {} was never uploaded",
                        part.part_number
                    ))
                })?;
            // The client replays the ETag we gave it; a mismatch means it is completing
            // an upload whose parts have since been replaced.
            if found.etag.trim_matches('"') != part.etag.trim_matches('"') {
                return Err(GatewayError::InvalidPart(format!(
                    "the ETag replayed for part {} is not the one it was uploaded with",
                    part.part_number
                )));
            }
            chosen.push(found.clone());
        }

        let completion = xml::complete_request(
            chosen
                .iter()
                .map(|part| (part.part_number, part.backend_etag.as_str())),
        );

        send_ok(
            ctx.backend,
            "the completion of a multipart upload",
            OriginRequest::new(http::Method::POST, &upload.backend_key)
                .query(&format!(
                    "uploadId={}",
                    urlencoding::encode(&upload.backend_upload_id)
                ))
                .header("content-type", "application/xml")
                .bytes_body(completion.into_bytes()),
        )
        .await?;

        let etag = multipart_etag(&chosen)?;
        let object = IndexedObject {
            object_key: upload.object_key.clone(),
            backend_key: upload.backend_key.clone(),
            size: chosen.iter().map(|part| part.plain_size).sum(),
            content_type: upload.content_type.clone(),
            etag: etag.clone(),
            layout: ObjectLayout {
                chunk_size: upload.chunk_size,
                parts: chosen
                    .iter()
                    .map(|part| PartLayout {
                        slot: part.slot,
                        plain_len: part.plain_size,
                    })
                    .collect(),
            },
            wrapped_dek: upload.wrapped_dek.clone(),
            user_metadata: upload.user_metadata.clone(),
            last_modified: String::new(),
        };

        // The upload row goes whatever the commit decided. A completion refused by a lock
        // is still a completion the client cannot retry into success, and leaving the row
        // behind would leave an upload that `ListMultipartUploads` reports forever.
        let committed = self.commit_object(ctx, &object).await;
        self.index.delete_upload(&upload.id).await?;
        committed?;

        Ok(document(xml::complete_multipart_upload(
            &format!("/{}/{}", ctx.bucket.name, upload.object_key),
            &ctx.bucket.name,
            &upload.object_key,
            &etag,
        )))
    }

    async fn abort_upload(&self, ctx: &Context<'_>) -> Result<Response, GatewayError> {
        let params = Query::of(ctx.parts);
        let upload = self.require_upload(ctx, &params).await?;

        let aborted = send(
            ctx.backend,
            OriginRequest::new(http::Method::DELETE, &upload.backend_key).query(&format!(
                "uploadId={}",
                urlencoding::encode(&upload.backend_upload_id)
            )),
        )
        .await?;
        // An upload the backend has already forgotten is still an upload we must forget.
        if !aborted.status().is_success() && !origin::is_not_found(aborted.status()) {
            return Err(origin::backend_refused("an abort", aborted).await);
        }

        self.index.delete_upload(&upload.id).await?;
        Ok(empty(StatusCode::NO_CONTENT))
    }

    async fn list_parts(&self, ctx: &Context<'_>) -> Result<Response, GatewayError> {
        let params = Query::of(ctx.parts);
        let upload = self.require_upload(ctx, &params).await?;
        let parts = self.index.list_parts(&upload.id).await?;

        Ok(document(xml::list_parts(
            &ctx.bucket.name,
            &upload.object_key,
            &upload.id,
            &parts,
        )))
    }

    async fn list_uploads(&self, ctx: &Context<'_>) -> Result<Response, GatewayError> {
        let params = Query::of(ctx.parts);
        let prefix = params.get("prefix").unwrap_or_default();
        let (uploads, is_truncated) = self
            .index
            .list_uploads(&ctx.bucket.id, &prefix, DEFAULT_MAX_KEYS)
            .await?;

        Ok(document(xml::list_multipart_uploads(
            &ctx.bucket.name,
            &prefix,
            params.get("delimiter").as_deref(),
            &uploads,
            is_truncated,
        )))
    }

    // ----------------------------------------------------------------- shared

    async fn require_object(
        &self,
        bucket: &Bucket,
        key: &str,
    ) -> Result<IndexedObject, GatewayError> {
        self.index
            .get_object(&bucket.id, key)
            .await?
            .ok_or_else(|| GatewayError::NoSuchKey(key.to_string()))
    }

    async fn require_upload(
        &self,
        ctx: &Context<'_>,
        params: &Query,
    ) -> Result<IndexedUpload, GatewayError> {
        let upload_id = params
            .get("uploadId")
            .ok_or_else(|| GatewayError::InvalidRequest("uploadId is missing".into()))?;

        // Scoped to the bucket the caller was authorized for: an upload id from another
        // bucket must not become a way to write into this one.
        let upload = self
            .index
            .get_upload(&ctx.bucket.id, &upload_id)
            .await?
            .ok_or_else(|| GatewayError::NoSuchUpload(upload_id.clone()))?;

        // The key is part of every multipart request, and S3 checks it.
        if upload.object_key != ctx.key {
            return Err(GatewayError::NoSuchUpload(upload_id));
        }
        Ok(upload)
    }

    async fn data_key(&self, bucket_id: &str, wrapped: &str) -> Result<DataKey, GatewayError> {
        self.keys
            .resolve_bucket_kek(bucket_id)
            .await?
            .unwrap_dek(wrapped)
    }

    /// Seal the request body into the backend at `backend_key`, returning the plaintext
    /// length and the ETag the client is told.
    ///
    /// The ETag is the MD5 of the *plaintext*: the ciphertext's digest would be a number
    /// the client cannot compute and cannot check anything with. It is accumulated as the
    /// body streams past, so nothing is buffered to produce it.
    ///
    /// **Nothing here commits anything.** The caller writes the index row — and so makes
    /// the object or the part visible — only after this returns `Ok`, and this returns
    /// `Ok` only when the backend accepted a write of exactly `cipher_len` bytes, which
    /// needs every plaintext byte, which [`aws_chunked::plaintext_of`] does not release
    /// until the body's framing has been accounted for to its end.
    async fn seal_to_backend(
        &self,
        ctx: &Context<'_>,
        body: Body,
        dek: &DataKey,
        slot: u32,
        backend_key: &str,
        query: &str,
    ) -> Result<SealedPart, GatewayError> {
        let Plaintext {
            mut stream,
            len: plain_len,
            verification,
        } = plaintext_of(ctx.parts, ctx.signed_chunks, body)?;
        let cipher_len = part_cipher_len(plain_len, self.chunk_size);

        // The one payload the held-back byte cannot carry: an empty object seals to no
        // ciphertext at all, so the backend's write is satisfied without the stream ever
        // being polled and a chunk chain that fails would never run. Check it here,
        // before anything is written — an empty object's framing is one chunk header
        // long, so there is nothing to buffer.
        if let (0, Some(outcome)) = (plain_len, &verification) {
            stream = verified_empty_stream(stream, outcome).await?;
        }

        // The digest accumulates as the body goes past, so the ETag costs no buffering.
        let digest = Arc::new(Mutex::new(Md5::new()));
        let tapped: gateway_crypto::ByteStream = {
            let digest = digest.clone();
            Box::pin(stream.map(move |frame| {
                if let Ok(bytes) = &frame {
                    digest.lock().expect("poisoned").update(bytes);
                }
                frame
            }))
        };

        // A body whose framing fails verification aborts the sealed stream, which the
        // backend sees as a short write and the transport reports as a broken request.
        // The caller must hear what actually happened — that its own chunk chain did not
        // verify — rather than a bad gateway.
        //
        // The check after a *successful* response is the tail of the same rule rather
        // than a race: the last plaintext byte, and so the last sealed chunk, is withheld
        // until the chain has verified to its end, and the one payload with no byte to
        // withhold was already run above. What it still catches is a body that keeps
        // talking after its chain was complete — bytes past the final chunk, which the
        // decoder rejects once the backend may already have answered.
        let failed = || verification.as_ref().and_then(|outcome| outcome.take());

        let sealed = encrypting_stream(tapped, dek.clone(), slot, self.chunk_size as usize);
        let stored = match send_ok(
            ctx.backend,
            "a write",
            OriginRequest::new(http::Method::PUT, backend_key)
                .query(query)
                .streaming_body(Body::from_stream(sealed), cipher_len),
        )
        .await
        {
            Ok(stored) => stored,
            Err(error) => return Err(failed().unwrap_or(error)),
        };
        if let Some(error) = failed() {
            return Err(error);
        }

        let backend_etag = stored
            .headers()
            .get(ETAG)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let digest = std::mem::take(&mut *digest.lock().expect("poisoned"));

        Ok(SealedPart {
            plain_len,
            etag: format!("\"{:x}\"", digest.finalize()),
            backend_etag,
        })
    }

    /// Make a sealed object visible — the one commit point an encrypted bucket has.
    ///
    /// On a lock-enabled bucket the retention test happens *inside* that commit, which is
    /// how ADR-002's check/write race is closed here (see
    /// [`ObjectIndex::put_object_if_unlocked`]). The refusal lands after the bytes are
    /// sealed and before the index points at them, so the rejected write is never
    /// readable; the ciphertext it left behind is cleaned up like any other orphan.
    ///
    /// A bucket without the flag takes the path it always took, down to the same query.
    async fn commit_object(
        &self,
        ctx: &Context<'_>,
        object: &IndexedObject,
    ) -> Result<(), GatewayError> {
        if !ctx.bucket.lock.enabled {
            let replaced = self.index.put_object(&ctx.bucket.id, object).await?;
            self.forget_ciphertext(ctx.backend, replaced).await;
            return Ok(());
        }

        match self
            .index
            .put_object_if_unlocked(
                &ctx.bucket.id,
                object,
                ctx.requested_lock,
                ctx.bypass,
                now_epoch(),
            )
            .await?
        {
            PutOutcome::Written(replaced) => {
                self.forget_ciphertext(ctx.backend, replaced).await;
                Ok(())
            }
            PutOutcome::Protected => {
                // The bytes we just sealed are unreachable: nothing points at them.
                self.forget_ciphertext(ctx.backend, Some(object.backend_key.clone()))
                    .await;
                // ADR-002 §7, D2: overwriting the only version destroys the protected
                // bytes, so it *is* the delete the lock exists to refuse, and it takes the
                // delete's code. Opaque, like every other lock refusal.
                Err(GatewayError::Forbidden(format!(
                    "object lock: '{}' is under a retention or a legal hold",
                    object.object_key
                )))
            }
        }
    }

    /// Remove ciphertext nothing points at any more.
    ///
    /// Best effort on purpose: the index is the truth, and an object that has already
    /// been dropped from it must not come back because a `DELETE` to the backend failed.
    /// What is left behind is unreadable bytes under an opaque key.
    async fn forget_ciphertext(&self, backend: &ResolvedBackend, orphan: Option<String>) {
        let Some(backend_key) = orphan else {
            return;
        };
        match send(
            backend,
            OriginRequest::new(http::Method::DELETE, &backend_key),
        )
        .await
        {
            Ok(response)
                if response.status().is_success() || origin::is_not_found(response.status()) => {}
            Ok(response) => tracing::warn!(
                status = %response.status(),
                "orphaned ciphertext was left on the backend"
            ),
            Err(err) => tracing::warn!(error = %err, "orphaned ciphertext was left on the backend"),
        }
    }
}

/// What one sealed write produced.
struct SealedPart {
    plain_len: u64,
    /// What the client is told: the MD5 of the plaintext, quoted.
    etag: String,
    /// What the backend called the ciphertext, replayed when a multipart upload completes.
    backend_etag: String,
}

/// S3's ETag for a multipart object: the MD5 of the concatenated part digests, then the
/// part count. A client that knows how it uploaded the object can recompute it.
fn multipart_etag(parts: &[IndexedPart]) -> Result<String, GatewayError> {
    let mut digest = Md5::new();
    for part in parts {
        let hex = part.etag.trim_matches('"');
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(hex.get(at..at + 2).unwrap_or(""), 16).ok())
            .collect::<Option<Vec<u8>>>()
            .ok_or_else(|| GatewayError::Server("a recorded part ETag is not a digest".into()))?;
        digest.update(bytes);
    }
    Ok(format!("\"{:x}-{}\"", digest.finalize(), parts.len()))
}

/// The query string, parsed once.
struct Query(Vec<(String, String)>);

impl Query {
    fn of(parts: &Parts) -> Self {
        Self(
            parts
                .uri
                .query()
                .unwrap_or_default()
                .split('&')
                .filter(|pair| !pair.is_empty())
                .map(|pair| {
                    let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                    (
                        urlencoding::decode(name).unwrap_or_default().into_owned(),
                        urlencoding::decode(value).unwrap_or_default().into_owned(),
                    )
                })
                .collect(),
        )
    }

    fn get(&self, name: &str) -> Option<String> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
    }
}

fn header(parts: &Parts, name: &str) -> Option<String> {
    parts
        .headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

/// `x-amz-meta-*`, which S3 stores with the object and returns on every read.
fn user_metadata(parts: &Parts) -> BTreeMap<String, String> {
    parts
        .headers
        .iter()
        .filter_map(|(name, value)| {
            let name = name.as_str().to_ascii_lowercase();
            let suffix = name.strip_prefix("x-amz-meta-")?;
            Some((suffix.to_string(), value.to_str().ok()?.to_string()))
        })
        .collect()
}

/// The `304` a conditional read earns: the validators the client's condition was about,
/// and nothing else.
///
/// Not [`object_headers`]: RFC 9110 §15.4.5 limits a `304` to the fields that would have
/// been sent with the `200` *and are relevant to cache validation*, which is what AWS
/// answers too. Sending the content type and the user metadata as well would describe a
/// body this response does not have.
fn not_modified(object: &IndexedObject) -> Response {
    let mut response = empty(StatusCode::NOT_MODIFIED);
    set(response.headers_mut(), ETAG, &object.etag);
    if let Some(date) = http_date_from_iso8601(&object.last_modified) {
        set(response.headers_mut(), LAST_MODIFIED, &date);
    }
    response
}

fn object_headers(headers: &mut http::HeaderMap, object: &IndexedObject) {
    set(headers, ETAG, &object.etag);
    // The index keeps ISO-8601, which is what the XML renders; the header is RFC 7231,
    // and an SDK handed the wrong form fails to parse the whole response rather than
    // ignoring it.
    if let Some(date) = http_date_from_iso8601(&object.last_modified) {
        set(headers, LAST_MODIFIED, &date);
    }
    if let Some(content_type) = &object.content_type {
        set(headers, CONTENT_TYPE, content_type);
    }
    for (name, value) in &object.user_metadata {
        set(headers, &format!("x-amz-meta-{}", name), value);
    }
}

fn set(headers: &mut http::HeaderMap, name: impl AsHeaderName, value: &str) {
    if let (Some(name), Ok(value)) = (name.into_name(), http::HeaderValue::from_str(value)) {
        headers.insert(name, value);
    }
}

/// Lets [`set`] take either a static header constant or a name built at run time.
trait AsHeaderName {
    fn into_name(self) -> Option<http::HeaderName>;
}

impl AsHeaderName for http::HeaderName {
    fn into_name(self) -> Option<http::HeaderName> {
        Some(self)
    }
}

impl AsHeaderName for &str {
    fn into_name(self) -> Option<http::HeaderName> {
        http::HeaderName::from_bytes(self.as_bytes()).ok()
    }
}

impl AsHeaderName for &String {
    fn into_name(self) -> Option<http::HeaderName> {
        http::HeaderName::from_bytes(self.as_bytes()).ok()
    }
}

/// Seconds since the epoch, for comparing a retention against now.
fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_secs() as i64)
        .unwrap_or_default()
}

fn empty(status: StatusCode) -> Response {
    Response::builder()
        .status(status)
        .body(Body::empty())
        .expect("a status and an empty body always build")
}

fn document(body: String) -> Response {
    let mut response = Response::new(Body::from(body));
    set(response.headers_mut(), CONTENT_TYPE, "application/xml");
    response
}

/// Pull one element's text out of a small backend document.
fn xml_text(body: &[u8], element: &str) -> Option<String> {
    let body = std::str::from_utf8(body).ok()?;
    let open = format!("<{}>", element);
    let close = format!("</{}>", element);
    let start = body.find(&open)? + open.len();
    let end = body[start..].find(&close)? + start;
    Some(body[start..end].to_string())
}
