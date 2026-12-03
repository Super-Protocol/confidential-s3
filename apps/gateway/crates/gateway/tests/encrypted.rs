//! The `external_encrypted` bucket mode, end to end through the real router.
//!
//! Everything is real except the backend and the control-plane stores: the SigV4
//! verification, the policy decision, the routing, the envelope encryption, the chunk
//! layout and the multipart assembly are the shipping code. The backend is
//! [`support::FakeObjectStore`], which stores bytes and honours `Range`, so
//! these tests can assert the thing that matters most — that what lands there is
//! ciphertext under an opaque name, and that it reads back byte for byte anyway.
//!
//! The chunk size is deliberately tiny. At the deployed 4 MiB nothing in a unit test is
//! ever more than one chunk, and every interesting case here — a range inside a chunk, a
//! range spanning two, a range spanning two *parts* — only exists past the first
//! boundary.

mod support;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::Router;
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

use gateway::server::{router, AppState, AppStateParts, Readiness};
use gateway_auth::access_key::AccessKeyPayload;
use gateway_auth::iam::InMemoryIam;
use gateway_auth::sigv4::signature::{derive_secret_key, sign_s3_request, SigningParams};
use gateway_auth::SigV4Authenticator;
use gateway_core::sealed::MasterKey;
use gateway_core::{Bucket, BucketMode, GatewayError, VersionIds};
use gateway_crypto::{BucketKek, ENCRYPTED_PREFIX};
use gateway_policy::{InMemoryPolicyStore, PolicyRule};
use gateway_proxy::{
    BackStorage, BucketProvisioner, ControlPlaneBackendResolver, EncryptedGateway,
    InMemoryBackStorages, InMemoryBucketKeys, InMemoryLockStore, InMemoryObjectIndex,
    InternalEngine,
};
use support::chunked::ChunkedUpload;
use support::{fake_object_store, FakeObjectStore};

const SALT: &str = "per-service-account-salt";
const HOST: &str = "s3.confidential.local";
const REGION: &str = "us-east-1";
const SA: &str = "sa-1";
const BUCKET: &str = "sealed";
const BUCKET_ID: &str = "bkt-enc";
const BACKEND_BUCKET: &str = "tenant-sealed";
/// Small enough that a few hundred bytes span several chunks.
const CHUNK: u32 = 64;

struct AlwaysReady;

#[async_trait::async_trait]
impl Readiness for AlwaysReady {
    async fn ready(&self) -> Result<(), GatewayError> {
        Ok(())
    }
}

fn encrypted_bucket() -> Bucket {
    Bucket {
        id: BUCKET_ID.into(),
        name: BUCKET.into(),
        workspace_id: "ws-1".into(),
        mode: BucketMode::ExternalEncrypted,
        back_storage_id: Some("bs-1".into()),
        backend_bucket: Some(BACKEND_BUCKET.into()),
        created_at: "2026-09-11T12:00:00.000Z".into(),
        lock: Default::default(),
    }
}

fn gateway(backend: &FakeObjectStore) -> Router {
    sealed_gateway(
        backend,
        encrypted_bucket(),
        &[],
        Arc::new(InMemoryLockStore::new()),
    )
    .0
}

/// The same bucket, created with Object Lock on (ADR-002 §10).
fn locked_encrypted_bucket() -> Bucket {
    Bucket {
        lock: gateway_core::BucketLock {
            enabled: true,
            default_retention: None,
            max_retention_days: Some(365),
        },
        ..encrypted_bucket()
    }
}

/// A lock-enabled encrypted bucket, the retention store handed back so a test can put a
/// lock in it, and whichever lock actions the test wants granted.
fn locked_gateway(
    backend: &FakeObjectStore,
    lock_actions: &[&str],
) -> (Router, Arc<InMemoryLockStore>) {
    sealed_gateway(
        backend,
        locked_encrypted_bucket(),
        lock_actions,
        Arc::new(InMemoryLockStore::new()),
    )
}

fn sealed_gateway(
    backend: &FakeObjectStore,
    bucket: Bucket,
    lock_actions: &[&str],
    locks: Arc<InMemoryLockStore>,
) -> (Router, Arc<InMemoryLockStore>) {
    let iam = Arc::new(
        InMemoryIam::new()
            .with_service_account(gateway_auth::ServiceAccount {
                id: SA.into(),
                workspace_id: "ws-1".into(),
                salt: SALT.into(),
                enabled: true,
            })
            .with_bucket(bucket),
    );

    // The index the encrypted path writes through is the one that consults the retention
    // store, which is what makes the protection test and the index commit one event on
    // this mode.
    let index: Arc<InMemoryObjectIndex> = Arc::new(InMemoryObjectIndex::with_locks(locks.clone()));
    // One minter, shared by the data path and the versioning surface: two would be two
    // namespaces for the same object.
    let version_ids = Arc::new(VersionIds::derive(&MasterKey::from_bytes([3u8; 32])));
    let state = AppState::new(AppStateParts {
        authenticator: Arc::new(SigV4Authenticator::new(iam.clone(), None, vec![])),
        buckets: iam,
        policy_store: Arc::new(InMemoryPolicyStore::new(
            ["read", "write", "delete", "list"]
                .iter()
                .chain(lock_actions.iter())
                .map(|action| PolicyRule::allow(SA, &format!("/s3/{BUCKET_ID}/**"), action))
                .collect(),
        )),
        backends: Arc::new(ControlPlaneBackendResolver::new(
            InternalEngine {
                endpoint: "http://unused.invalid".into(),
                access_key: "GK1".into(),
                secret_key: "SK1".into(),
                region: "garage".into(),
            },
            Arc::new(InMemoryBackStorages::new().with_bucket(
                BUCKET_ID,
                BackStorage {
                    endpoint: backend.endpoint.clone(),
                    region: "us-east-1".into(),
                    force_path_style: true,
                    access_key_id: "AKIAEXTERNAL".into(),
                    secret_access_key: "external-secret".into(),
                },
            )),
        )),
        provisioner: Arc::new(BucketProvisioner::new(Duration::from_secs(60), 100)),
        encrypted: Arc::new(EncryptedGateway::new(
            index.clone(),
            Arc::new(
                InMemoryBucketKeys::new().with_bucket(BUCKET_ID, BucketKek::from_bytes([5u8; 32])),
            ),
            CHUNK,
            version_ids.clone(),
        )),
        locks: locks.clone(),
        // One index, shared: the encrypted data path writes it and the versioning and lock
        // surfaces read it, and a second instance would be a bucket whose contents depend
        // on which surface is asking.
        index,
        version_ids,
        readiness: Arc::new(AlwaysReady),
    })
    .unwrap();

    (router(state), locks)
}

/// A request signed the way an SDK signs one, with an optional body.
fn signed(method: &str, path: &str, query: &str, body: &[u8], headers: &[(&str, &str)]) -> Request {
    signed_as("UNSIGNED-PAYLOAD", method, path, query, body, headers)
}

/// The same, for the payload forms that announce themselves in `x-amz-content-sha256`.
///
/// It is a *signed* header, so a test that patched it afterwards would be testing the
/// signature check, not the body framing.
fn signed_as(
    payload_hash: &str,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    headers: &[(&str, &str)],
) -> Request {
    let access_key = AccessKeyPayload::plain(SA).encode();
    let secret = derive_secret_key(&access_key, SALT);
    let signed = sign_s3_request(&SigningParams {
        method,
        path,
        query,
        host: HOST,
        access_key: &access_key,
        secret_key: &secret,
        region: REGION,
        payload_hash,
        extra_headers: &[],
    });

    let uri = if query.is_empty() {
        format!("http://{HOST}{path}")
    } else {
        format!("http://{HOST}{path}?{query}")
    };

    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", HOST)
        .header("x-amz-date", &signed.x_amz_date)
        .header("x-amz-content-sha256", &signed.x_amz_content_sha256)
        .header("authorization", &signed.authorization)
        // Always present: the encrypted path must know the plaintext length before it
        // can sign the backend's write.
        .header("content-length", body.len().to_string());
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(Body::from(body.to_vec())).unwrap()
}

struct Answer {
    status: u16,
    body: Vec<u8>,
    headers: axum::http::HeaderMap,
}

impl Answer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    }
}

async fn call(app: &Router, request: Request) -> Answer {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    Answer {
        status,
        body,
        headers,
    }
}

/// Deterministic filler, so a range read can be checked against what was written.
fn filler(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i % 251) as u8).collect()
}

async fn put(app: &Router, key: &str, body: &[u8], headers: &[(&str, &str)]) -> Answer {
    call(
        app,
        signed("PUT", &format!("/{BUCKET}/{key}"), "", body, headers),
    )
    .await
}

async fn get(app: &Router, key: &str, headers: &[(&str, &str)]) -> Answer {
    call(
        app,
        signed("GET", &format!("/{BUCKET}/{key}"), "", b"", headers),
    )
    .await
}

#[tokio::test]
async fn an_object_round_trips_while_the_backend_only_ever_sees_ciphertext() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    // Several chunks' worth, so the round trip exercises re-chunking rather than one
    // seal and one open.
    let payload = filler(200);

    let stored = put(
        &app,
        "secret/report.bin",
        &payload,
        &[("content-type", "application/pdf")],
    )
    .await;
    assert_eq!(stored.status, 200);
    assert!(stored.header("etag").is_some());

    let read = get(&app, "secret/report.bin", &[]).await;
    assert_eq!(read.status, 200);
    assert_eq!(read.body, payload);
    assert_eq!(
        read.header("content-type").as_deref(),
        Some("application/pdf")
    );
    assert_eq!(read.header("content-length").as_deref(), Some("200"));

    // What the backend's owner can see: one opaque name under the prefix, and nothing
    // that betrays the object's name, its type or its contents.
    let keys = backend.keys();
    assert_eq!(keys.len(), 1);
    assert!(keys[0].starts_with(ENCRYPTED_PREFIX), "{:?}", keys);
    assert!(!keys[0].contains("report"));
    assert!(!keys[0].contains("secret"));

    let ciphertext = backend.all_bytes();
    assert_ne!(ciphertext, payload);
    assert!(
        !ciphertext
            .windows(32)
            .any(|window| window == &payload[..32]),
        "a run of the plaintext reached the backend"
    );
    // A tag per chunk, and nothing else, is the size the backend learns.
    assert_eq!(ciphertext.len(), 200 + 4 * 16);
}

#[tokio::test]
async fn a_range_get_opens_only_the_chunks_it_covers() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let payload = filler(500);
    put(&app, "blob.bin", &payload, &[]).await;

    for (range, expected) in [
        ("bytes=0-9", 0usize..10),
        // Entirely inside one chunk, past the first.
        ("bytes=100-110", 100..111),
        // Across a chunk boundary.
        ("bytes=60-70", 60..71),
        // To the end.
        ("bytes=480-", 480..500),
        // A suffix range.
        ("bytes=-16", 484..500),
        // The last byte on its own.
        ("bytes=499-499", 499..500),
    ] {
        let read = get(&app, "blob.bin", &[("range", range)]).await;
        assert_eq!(read.status, 206, "{range}");
        assert_eq!(read.body, payload[expected.clone()], "{range}");
        assert_eq!(
            read.header("content-length").as_deref(),
            Some(expected.len().to_string().as_str()),
            "{range}"
        );
        assert_eq!(
            read.header("content-range").as_deref(),
            Some(format!("bytes {}-{}/500", expected.start, expected.end - 1).as_str()),
            "{range}"
        );
    }
}

#[tokio::test]
async fn a_range_fetches_a_fraction_of_the_object_rather_than_all_of_it() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    put(&app, "blob.bin", &filler(4096), &[]).await;

    let read = get(&app, "blob.bin", &[("range", "bytes=2000-2003")]).await;
    assert_eq!(read.status, 206);
    assert_eq!(read.body.len(), 4);

    // The whole point of chunking: the backend was asked for one chunk, not the object.
    let ranged = backend
        .seen()
        .into_iter()
        .filter(|request| request.starts_with("GET"))
        .count();
    assert_eq!(ranged, 1);
}

#[tokio::test]
async fn a_range_past_the_end_is_refused_the_way_s3_refuses_it() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    put(&app, "small.bin", &filler(10), &[]).await;

    let refused = get(&app, "small.bin", &[("range", "bytes=100-200")]).await;
    assert_eq!(refused.status, 416);
    assert!(
        refused.text().contains("InvalidRange"),
        "{}",
        refused.text()
    );
}

#[tokio::test]
async fn an_empty_object_is_stored_and_read_without_touching_a_cipher() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);

    assert_eq!(put(&app, "empty.txt", b"", &[]).await.status, 200);
    let read = get(&app, "empty.txt", &[]).await;

    assert_eq!(read.status, 200);
    assert!(read.body.is_empty());
    assert_eq!(read.header("content-length").as_deref(), Some("0"));
    // No chunks means no ciphertext at all — not even a tag.
    assert_eq!(backend.all_bytes().len(), 0);
}

#[tokio::test]
async fn a_head_reports_the_plaintext_size_not_the_ciphertexts() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    put(
        &app,
        "doc.bin",
        &filler(100),
        &[
            ("content-type", "text/plain"),
            ("x-amz-meta-author", "denis"),
        ],
    )
    .await;

    let head = call(
        &app,
        signed("HEAD", &format!("/{BUCKET}/doc.bin"), "", b"", &[]),
    )
    .await;
    assert_eq!(head.status, 200);
    // 100, not 100 + two tags: the ciphertext's length is the backend's business.
    assert_eq!(head.header("content-length").as_deref(), Some("100"));
    assert_eq!(head.header("content-type").as_deref(), Some("text/plain"));
    assert_eq!(head.header("x-amz-meta-author").as_deref(), Some("denis"));
    assert!(head.body.is_empty());
}

#[tokio::test]
async fn a_missing_object_is_a_404_from_the_index_without_asking_the_backend() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);

    let missing = get(&app, "never-written.bin", &[]).await;
    assert_eq!(missing.status, 404);
    assert!(missing.text().contains("NoSuchKey"));
    assert!(backend.seen().is_empty());
}

/// A conditional read on a sealed bucket, which the gateway has to decide itself: the
/// backend holds ciphertext under an opaque name, so there is nothing there to compare an
/// `If-Match` against (SUP-1001).
#[tokio::test]
async fn a_contradictory_if_match_is_refused_rather_than_served_from_the_index() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    put(&app, "doc.bin", &filler(100), &[]).await;
    let etag = get(&app, "doc.bin", &[]).await.header("etag").unwrap();

    // The ETag the *client* was given, which is the plaintext's — never the ciphertext's,
    // which is the only ETag the backend could have answered with.
    let served = get(&app, "doc.bin", &[("if-match", &etag)]).await;
    assert_eq!(served.status, 200);
    assert_eq!(served.body, filler(100));
    let wildcard = get(&app, "doc.bin", &[("if-match", "*")]).await;
    assert_eq!(wildcard.status, 200);

    for method in ["GET", "HEAD"] {
        let refused = call(
            &app,
            signed(
                method,
                &format!("/{BUCKET}/doc.bin"),
                "",
                b"",
                &[("if-match", "\"not-this-object\"")],
            ),
        )
        .await;
        assert_eq!(refused.status, 412, "{method}");
    }
    // The body only a GET carries, since a HEAD's is dropped before it leaves.
    let refused = get(&app, "doc.bin", &[("if-match", "\"not-this-object\"")]).await;
    assert!(
        refused.text().contains("PreconditionFailed"),
        "{}",
        refused.text()
    );
}

#[tokio::test]
async fn an_if_none_match_the_client_already_satisfies_is_a_304_with_the_validators() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    put(
        &app,
        "doc.bin",
        &filler(100),
        &[("content-type", "text/plain")],
    )
    .await;
    let read = get(&app, "doc.bin", &[]).await;
    let etag = read.header("etag").unwrap();
    let last_modified = read.header("last-modified").unwrap();

    let asked_before_the_backend = backend.seen().len();
    for method in ["GET", "HEAD"] {
        let unchanged = call(
            &app,
            signed(
                method,
                &format!("/{BUCKET}/doc.bin"),
                "",
                b"",
                &[("if-none-match", &etag)],
            ),
        )
        .await;
        assert_eq!(unchanged.status, 304, "{method}");
        assert!(unchanged.body.is_empty(), "{method}");
        // §15.4.5's fields and only those: enough for the client to re-validate, and no
        // claim about a body this response does not have.
        assert_eq!(unchanged.header("etag").as_deref(), Some(etag.as_str()));
        assert_eq!(
            unchanged.header("last-modified").as_deref(),
            Some(last_modified.as_str())
        );
        assert_eq!(unchanged.header("content-type"), None, "{method}");
    }
    // And no ciphertext was fetched to answer a response with no body — the index row the
    // decision was made from is the whole of the work.
    assert_eq!(backend.seen().len(), asked_before_the_backend);

    let changed = get(&app, "doc.bin", &[("if-none-match", "\"something-else\"")]).await;
    assert_eq!(changed.status, 200);
    assert_eq!(changed.body, filler(100));
}

#[tokio::test]
async fn the_date_conditions_are_evaluated_against_the_last_modified_the_client_was_given() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    put(&app, "doc.bin", &filler(100), &[]).await;
    let read = get(&app, "doc.bin", &[]).await;
    let etag = read.header("etag").unwrap();
    // The header the object itself reports, parsed back: the one value a client has to
    // compare with, and the one this must therefore agree with to the second.
    let stated = read.header("last-modified").unwrap();
    let modified = gateway_core::epoch_seconds_from_http_date(&stated).expect(&stated);
    let http_date = |epoch: i64| {
        gateway_core::http_date_from_iso8601(&gateway_core::iso8601_from_epoch_seconds(epoch))
            .expect("a rendered date is a date")
    };
    let (before, after) = (http_date(modified - 60), http_date(modified + 60));

    // `If-Modified-Since`: earlier than or equal to the last modification is unchanged.
    assert_eq!(
        get(&app, "doc.bin", &[("if-modified-since", &stated)])
            .await
            .status,
        304
    );
    assert_eq!(
        get(&app, "doc.bin", &[("if-modified-since", &after)])
            .await
            .status,
        304
    );
    assert_eq!(
        get(&app, "doc.bin", &[("if-modified-since", &before)])
            .await
            .status,
        200
    );

    // `If-Unmodified-Since`: the mirror, and a `412` rather than a `304`.
    assert_eq!(
        get(&app, "doc.bin", &[("if-unmodified-since", &stated)])
            .await
            .status,
        200
    );
    assert_eq!(
        get(&app, "doc.bin", &[("if-unmodified-since", &before)])
            .await
            .status,
        412
    );

    // RFC 9110 §13.2.2's precedence, which S3 implements: the ETag header decides and the
    // date beside it is never consulted. A client sending a contradictory pair gets the
    // exact statement's answer rather than the stricter of the two.
    assert_eq!(
        get(
            &app,
            "doc.bin",
            &[("if-match", &etag), ("if-unmodified-since", &before)]
        )
        .await
        .status,
        200
    );
    assert_eq!(
        get(
            &app,
            "doc.bin",
            &[
                ("if-none-match", "\"other\""),
                ("if-modified-since", &after)
            ]
        )
        .await
        .status,
        200
    );

    // §13.1: a date that is not a date states no condition, and is ignored rather than
    // refused — a client's bad header is not a reason to fail a well-formed read.
    assert_eq!(
        get(&app, "doc.bin", &[("if-modified-since", "tomorrow")])
            .await
            .status,
        200
    );
}

#[tokio::test]
async fn listing_is_answered_from_the_index_with_s3_prefix_and_delimiter_semantics() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    for key in ["tree/a.txt", "tree/b.txt", "tree/nested/c.txt", "other.txt"] {
        put(&app, key, key.as_bytes(), &[]).await;
    }

    let listed = call(
        &app,
        signed(
            "GET",
            &format!("/{BUCKET}"),
            "list-type=2&prefix=tree%2F&delimiter=%2F",
            b"",
            &[],
        ),
    )
    .await;
    assert_eq!(listed.status, 200);
    let body = listed.text();

    assert!(body.contains("<Key>tree/a.txt</Key>"), "{body}");
    assert!(body.contains("<Key>tree/b.txt</Key>"), "{body}");
    // Rolled up, not listed: the delimiter groups everything below it.
    assert!(!body.contains("tree/nested/c.txt"), "{body}");
    assert!(body.contains("<Prefix>tree/nested/</Prefix>"), "{body}");
    // Outside the prefix entirely.
    assert!(!body.contains("other.txt"), "{body}");
    assert!(body.contains("<KeyCount>3</KeyCount>"), "{body}");

    // The listing came from the index; the backend was only ever written to.
    assert!(backend
        .seen()
        .iter()
        .all(|request| request.starts_with("PUT")));
}

#[tokio::test]
async fn a_listing_pages_through_a_bucket_without_repeating_or_skipping() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    for index in 0..5 {
        put(&app, &format!("key-{index}"), b"x", &[]).await;
    }

    let mut seen = Vec::new();
    let mut token = String::new();
    for _ in 0..5 {
        let query = if token.is_empty() {
            "list-type=2&max-keys=2".to_string()
        } else {
            format!(
                "list-type=2&max-keys=2&continuation-token={}",
                urlencoding::encode(&token)
            )
        };
        let page = call(&app, signed("GET", &format!("/{BUCKET}"), &query, b"", &[])).await;
        let body = page.text();

        for key in body.split("<Key>").skip(1) {
            seen.push(key.split("</Key>").next().unwrap().to_string());
        }
        match body.split("<NextContinuationToken>").nth(1) {
            Some(rest) => {
                token = rest
                    .split("</NextContinuationToken>")
                    .next()
                    .unwrap()
                    .to_string()
            }
            None => break,
        }
    }

    assert_eq!(
        seen,
        vec!["key-0", "key-1", "key-2", "key-3", "key-4"],
        "a paged listing must see every key exactly once"
    );
}

#[tokio::test]
async fn overwriting_an_object_leaves_no_readable_remains_on_the_backend() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);

    put(&app, "doc.bin", &filler(100), &[]).await;
    let first = backend.keys();
    put(&app, "doc.bin", &filler(50), &[]).await;

    // A new random key each time, and the one it replaced is deleted rather than left
    // to accumulate.
    let now = backend.keys();
    assert_eq!(now.len(), 1);
    assert_ne!(now, first);
    assert_eq!(get(&app, "doc.bin", &[]).await.body, filler(50));
}

#[tokio::test]
async fn deleting_an_object_removes_its_ciphertext_too() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    put(&app, "doomed.bin", &filler(80), &[]).await;

    let deleted = call(
        &app,
        signed("DELETE", &format!("/{BUCKET}/doomed.bin"), "", b"", &[]),
    )
    .await;
    assert_eq!(deleted.status, 204);
    assert!(backend.keys().is_empty());
    assert_eq!(get(&app, "doomed.bin", &[]).await.status, 404);

    // S3's delete is idempotent, and so is this one.
    assert_eq!(
        call(
            &app,
            signed("DELETE", &format!("/{BUCKET}/doomed.bin"), "", b"", &[])
        )
        .await
        .status,
        204
    );
}

#[tokio::test]
async fn a_bulk_delete_reports_each_key_and_clears_the_backend() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    for key in ["bulk/1", "bulk/2", "bulk/3"] {
        put(&app, key, b"x", &[]).await;
    }

    let body =
        b"<Delete><Object><Key>bulk/1</Key></Object><Object><Key>bulk/2</Key></Object></Delete>";
    let deleted = call(
        &app,
        signed(
            "POST",
            &format!("/{BUCKET}"),
            "delete",
            body,
            &[("content-type", "application/xml")],
        ),
    )
    .await;

    assert_eq!(deleted.status, 200);
    let text = deleted.text();
    assert!(text.contains("<Key>bulk/1</Key>"), "{text}");
    assert!(text.contains("<Key>bulk/2</Key>"), "{text}");
    assert!(!text.contains("<Error>"), "{text}");
    assert_eq!(backend.keys().len(), 1);
}

// ----------------------------------------------------- Object Lock (ADR-002 §6, §9)

/// A request whose extra headers are **inside** `SignedHeaders`, which every
/// `x-amz-object-lock-*` header has to be (ADR-002 §4).
fn signed_full(
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    headers: &[(&str, &str)],
) -> Request {
    let access_key = AccessKeyPayload::plain(SA).encode();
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
        region: REGION,
        payload_hash: "UNSIGNED-PAYLOAD",
        extra_headers: &extra,
    });

    let uri = if query.is_empty() {
        format!("http://{HOST}{path}")
    } else {
        format!("http://{HOST}{path}?{query}")
    };
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", HOST)
        .header("x-amz-date", &signed.x_amz_date)
        .header("x-amz-content-sha256", &signed.x_amz_content_sha256)
        .header("authorization", &signed.authorization)
        .header("content-length", body.len().to_string());
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(Body::from(body.to_vec())).unwrap()
}

fn epoch_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_secs() as i64)
        .unwrap_or_default()
}

async fn lock_key(locks: &InMemoryLockStore, key: &str, lock: gateway_core::ObjectLock) {
    use gateway_proxy::LockStore as _;
    locks
        .set_object_lock_if_unprotected(
            BUCKET_ID,
            key,
            lock,
            gateway_core::object_lock::Bypass::default(),
            epoch_now(),
        )
        .await
        .unwrap();
}

fn retention(mode: gateway_core::RetentionMode, seconds: i64) -> gateway_core::ObjectLock {
    gateway_core::ObjectLock {
        mode: Some(mode),
        retain_until: Some(epoch_now() + seconds),
        legal_hold: false,
    }
}

#[tokio::test]
async fn a_bulk_delete_on_a_sealed_vault_refuses_each_locked_key_and_takes_the_rest() {
    // ADR-002 §6 on the mode that serves its own batch: the refusal is per key, and it
    // comes out of the same index transaction a single delete uses, so there is no window
    // between deciding and deleting here at all.
    let backend = fake_object_store().await;
    let (app, locks) = locked_gateway(&backend, &[]);
    for key in ["locked.bin", "held.bin", "free.bin"] {
        assert_eq!(put(&app, key, b"bytes", &[]).await.status, 200);
    }
    lock_key(
        &locks,
        "locked.bin",
        retention(gateway_core::RetentionMode::Compliance, 86_400),
    )
    .await;
    lock_key(
        &locks,
        "held.bin",
        gateway_core::ObjectLock {
            legal_hold: true,
            ..Default::default()
        },
    )
    .await;

    let body = b"<Delete><Object><Key>locked.bin</Key></Object>\
                 <Object><Key>held.bin</Key></Object>\
                 <Object><Key>free.bin</Key></Object></Delete>";
    let answer = call(
        &app,
        signed("POST", &format!("/{BUCKET}"), "delete", body, &[]),
    )
    .await;

    assert_eq!(answer.status, 200, "{}", answer.text());
    let text = answer.text();
    for refused in ["locked.bin", "held.bin"] {
        assert!(
            text.contains(&format!(
                "<Error><Key>{refused}</Key><Code>AccessDenied</Code>"
            )),
            "{refused} is not refused in: {text}"
        );
    }
    assert!(
        text.contains("<Deleted><Key>free.bin</Key></Deleted>"),
        "{text}"
    );

    // And the ciphertext tells the same story: the two locked objects still read back,
    // the third is gone from the backend as well as from the index.
    assert_eq!(get(&app, "locked.bin", &[]).await.status, 200);
    assert_eq!(get(&app, "held.bin", &[]).await.status, 200);
    assert_eq!(get(&app, "free.bin", &[]).await.status, 404);
    assert_eq!(backend.keys().len(), 2);
}

#[tokio::test]
async fn a_bulk_delete_entry_on_a_sealed_vault_has_to_name_the_current_version() {
    // ADR-002 §2 on the mode where the check can be atomic: the id is resolved to the
    // `backend_key` it was minted over and the delete compares it inside its own
    // transaction, so an overwrite cannot land between the two.
    let backend = fake_object_store().await;
    let (app, _) = locked_gateway(&backend, &["lock_read"]);
    for key in ["named.bin", "stale.bin", "plain.bin"] {
        assert_eq!(put(&app, key, b"bytes", &[]).await.status, 200);
    }

    // The id a read reports is the id a delete accepts.
    let current = get(&app, "named.bin", &[])
        .await
        .header("x-amz-version-id")
        .expect("a lock bucket reports its version");

    let body = format!(
        "<Delete><Object><Key>named.bin</Key><VersionId>{current}</VersionId></Object>\
         <Object><Key>stale.bin</Key><VersionId>r9Qh2v1pL0sYc8KmTbN4wXeZ</VersionId></Object>\
         <Object><Key>plain.bin</Key></Object></Delete>"
    );
    let answer = call(
        &app,
        signed(
            "POST",
            &format!("/{BUCKET}"),
            "delete",
            body.as_bytes(),
            &[],
        ),
    )
    .await;

    assert_eq!(answer.status, 200, "{}", answer.text());
    let text = answer.text();
    assert!(
        text.contains("<Error><Key>stale.bin</Key><Code>NoSuchVersion</Code>"),
        "{text}"
    );
    for deleted in ["named.bin", "plain.bin"] {
        assert!(
            text.contains(&format!("<Deleted><Key>{deleted}</Key></Deleted>")),
            "{deleted} was not deleted: {text}"
        );
    }

    // And the objects agree with the document: the one whose id was stale is still there.
    assert_eq!(get(&app, "named.bin", &[]).await.status, 404);
    assert_eq!(get(&app, "plain.bin", &[]).await.status, 404);
    assert_eq!(get(&app, "stale.bin", &[]).await.status, 200);
    assert_eq!(backend.keys().len(), 1);
}

#[tokio::test]
async fn a_multipart_upload_onto_a_locked_key_is_refused_at_create_and_again_at_complete() {
    // The fail-fast half of ADR-002 §6's pair, which on this mode is *advisory*: the
    // authoritative refusal is the completion's index transaction, and this one exists so
    // that a client does not stream gigabytes into a key it was never going to be allowed
    // to write. The two must agree, which is why both halves are asserted here — the
    // early refusal for a key that is already locked, and the late one for a lock that
    // arrived while the parts were going up.
    let backend = fake_object_store().await;
    let (app, locks) = locked_gateway(&backend, &[]);
    assert_eq!(put(&app, "big.bin", b"bytes", &[]).await.status, 200);
    lock_key(
        &locks,
        "big.bin",
        retention(gateway_core::RetentionMode::Governance, 86_400),
    )
    .await;

    let refused = call(
        &app,
        signed("POST", &format!("/{BUCKET}/big.bin"), "uploads", b"", &[]),
    )
    .await;
    assert_eq!(refused.status, 403, "{}", refused.text());
    assert!(
        refused.text().contains("AccessDenied"),
        "{}",
        refused.text()
    );

    // Nothing was started: no upload to abandon, and no part key on the backend beyond
    // the one object that was already there.
    assert_eq!(backend.keys().len(), 1);

    // The other half of the pair, and the one that is authoritative: a lock that lands
    // while the upload is in flight. The `Create` passed its check because there was
    // nothing to refuse yet, so only the completion's own transaction can catch this.
    let upload = start_upload(&app, "late.bin").await;
    let part = call(
        &app,
        signed(
            "PUT",
            &format!("/{BUCKET}/late.bin"),
            &format!("partNumber=1&uploadId={upload}"),
            &filler(80),
            &[],
        ),
    )
    .await;
    assert_eq!(part.status, 200, "{}", part.text());
    let etag = part.header("etag").expect("a part is given an etag");

    // Something else writes the key and locks it, which is the shape the race has.
    assert_eq!(put(&app, "late.bin", b"first", &[]).await.status, 200);
    lock_key(
        &locks,
        "late.bin",
        retention(gateway_core::RetentionMode::Compliance, 86_400),
    )
    .await;

    let completed = complete_with_part(&app, "late.bin", &upload, &etag).await;
    assert_eq!(completed.status, 403, "{}", completed.text());
    assert!(
        completed.text().contains("AccessDenied"),
        "{}",
        completed.text()
    );
    // The locked bytes are untouched: the completion refused before the index pointed at
    // the assembled object.
    assert_eq!(get(&app, "late.bin", &[]).await.body, b"first".to_vec());
}

#[tokio::test]
async fn a_governance_lock_on_a_sealed_bucket_yields_only_to_a_bypass_the_caller_holds() {
    // The bypass has to reach *inside* the index transaction on this mode, because that
    // transaction is where the refusal lives. A bypass decided in the pipeline and then
    // dropped on the way down would read as a working grant and refuse every request.
    let backend = fake_object_store().await;
    let header = &[("x-amz-bypass-governance-retention", "true")][..];

    // Granted `lock_bypass`: the overwrite and then the delete both go through.
    let (app, locks) = locked_gateway(&backend, &["lock_bypass"]);
    assert_eq!(put(&app, "a.bin", b"first", &[]).await.status, 200);
    lock_key(
        &locks,
        "a.bin",
        retention(gateway_core::RetentionMode::Governance, 86_400),
    )
    .await;

    let overwritten = call(
        &app,
        signed_full("PUT", &format!("/{BUCKET}/a.bin"), "", b"second", header),
    )
    .await;
    assert_eq!(overwritten.status, 200, "{}", overwritten.text());
    assert_eq!(get(&app, "a.bin", &[]).await.body, b"second".to_vec());

    lock_key(
        &locks,
        "a.bin",
        retention(gateway_core::RetentionMode::Governance, 86_400),
    )
    .await;
    let deleted = call(
        &app,
        signed_full("DELETE", &format!("/{BUCKET}/a.bin"), "", b"", header),
    )
    .await;
    assert_eq!(deleted.status, 204, "{}", deleted.text());
    assert!(backend.keys().is_empty());

    // Without the grant, the same request is refused — and the object is still there.
    let (app, locks) = locked_gateway(&backend, &[]);
    assert_eq!(put(&app, "b.bin", b"bytes", &[]).await.status, 200);
    lock_key(
        &locks,
        "b.bin",
        retention(gateway_core::RetentionMode::Governance, 86_400),
    )
    .await;
    for method in ["PUT", "DELETE"] {
        let answer = call(
            &app,
            signed_full(method, &format!("/{BUCKET}/b.bin"), "", b"x", header),
        )
        .await;
        assert_eq!(answer.status, 403, "{method}: {}", answer.text());
    }
    assert_eq!(get(&app, "b.bin", &[]).await.body, b"bytes".to_vec());
}

#[tokio::test]
async fn a_legal_hold_on_a_sealed_bucket_is_not_bypassable() {
    // A hold is cleared by `PUT ?legal-hold OFF` and by nothing else — not by the header,
    // not by `lock_bypass`, not by both. Asserted against the strongest caller there is.
    let backend = fake_object_store().await;
    let (app, locks) = locked_gateway(&backend, &["lock_read", "lock_write", "lock_bypass"]);
    assert_eq!(put(&app, "held.bin", b"bytes", &[]).await.status, 200);
    lock_key(
        &locks,
        "held.bin",
        gateway_core::ObjectLock {
            legal_hold: true,
            // A hold over a retention that lapsed yesterday: the hold alone protects.
            ..retention(gateway_core::RetentionMode::Governance, -1)
        },
    )
    .await;

    for method in ["PUT", "DELETE"] {
        let answer = call(
            &app,
            signed_full(
                method,
                &format!("/{BUCKET}/held.bin"),
                "",
                b"x",
                &[("x-amz-bypass-governance-retention", "true")],
            ),
        )
        .await;
        assert_eq!(answer.status, 403, "{method}: {}", answer.text());
    }
    assert_eq!(get(&app, "held.bin", &[]).await.body, b"bytes".to_vec());
}

#[tokio::test]
async fn a_multipart_upload_assembles_into_one_readable_object() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let key = "multipart/large.bin";
    // Neither part is a whole number of chunks, so the layout arithmetic is doing real
    // work rather than lining up by luck.
    let first = filler(150);
    let second = filler(70);

    let created = call(
        &app,
        signed("POST", &format!("/{BUCKET}/{key}"), "uploads", b"", &[]),
    )
    .await;
    assert_eq!(created.status, 200);
    let upload_id = between(&created.text(), "<UploadId>", "</UploadId>");

    let mut etags = Vec::new();
    for (number, part) in [(1u32, &first), (2, &second)] {
        let uploaded = call(
            &app,
            signed(
                "PUT",
                &format!("/{BUCKET}/{key}"),
                &format!("partNumber={number}&uploadId={upload_id}"),
                part,
                &[],
            ),
        )
        .await;
        assert_eq!(uploaded.status, 200);
        etags.push(uploaded.header("etag").unwrap());
    }

    let listed = call(
        &app,
        signed(
            "GET",
            &format!("/{BUCKET}/{key}"),
            &format!("uploadId={upload_id}"),
            b"",
            &[],
        ),
    )
    .await;
    assert_eq!(listed.text().matches("<Part>").count(), 2);
    // The sizes a client sees are the plaintext ones it uploaded.
    assert!(
        listed.text().contains("<Size>150</Size>"),
        "{}",
        listed.text()
    );

    let completion = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{}</ETag></Part>\
         <Part><PartNumber>2</PartNumber><ETag>{}</ETag></Part></CompleteMultipartUpload>",
        etags[0], etags[1]
    );
    let completed = call(
        &app,
        signed(
            "POST",
            &format!("/{BUCKET}/{key}"),
            &format!("uploadId={upload_id}"),
            completion.as_bytes(),
            &[("content-type", "application/xml")],
        ),
    )
    .await;
    assert_eq!(completed.status, 200);
    // S3's multipart ETag shape, which a client can recompute from its own parts. The
    // quotes are part of the ETag and XML-escaped in the document, as S3 escapes them.
    assert!(
        completed.text().contains("-2&quot;</ETag>"),
        "{}",
        completed.text()
    );

    let whole = get(&app, key, &[]).await;
    assert_eq!(whole.status, 200);
    assert_eq!(whole.body, [first.clone(), second.clone()].concat());
    assert_eq!(whole.header("content-length").as_deref(), Some("220"));

    // A range that crosses the seam between two parts — different nonce slots, and the
    // arithmetic has to step from one run of chunks into the next.
    let across = get(&app, key, &[("range", "bytes=140-160")]).await;
    assert_eq!(across.status, 206);
    assert_eq!(across.body, [first.clone(), second].concat()[140..=160]);

    assert_eq!(backend.uploads_in_flight(), 0);
}

#[tokio::test]
async fn re_uploading_a_part_reseals_it_somewhere_new_rather_than_over_the_old_nonce() {
    // The AES-GCM trap: S3 lets a client replace part 3, and sealing the replacement at
    // the position the first attempt used would encrypt two different plaintexts under
    // one key and nonce. Every UploadPart takes a slot the upload has not issued before.
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let key = "retried.bin";

    let created = call(
        &app,
        signed("POST", &format!("/{BUCKET}/{key}"), "uploads", b"", &[]),
    )
    .await;
    let upload_id = between(&created.text(), "<UploadId>", "</UploadId>");

    let abandoned = filler(100);
    let kept: Vec<u8> = filler(100).iter().map(|byte| byte ^ 0xff).collect();
    let mut etag = String::new();
    for attempt in [&abandoned, &kept] {
        let uploaded = call(
            &app,
            signed(
                "PUT",
                &format!("/{BUCKET}/{key}"),
                &format!("partNumber=1&uploadId={upload_id}"),
                attempt,
                &[],
            ),
        )
        .await;
        assert_eq!(uploaded.status, 200);
        etag = uploaded.header("etag").unwrap();
    }

    let completion = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
    );
    assert_eq!(
        call(
            &app,
            signed(
                "POST",
                &format!("/{BUCKET}/{key}"),
                &format!("uploadId={upload_id}"),
                completion.as_bytes(),
                &[("content-type", "application/xml")],
            ),
        )
        .await
        .status,
        200
    );

    // The second attempt is what the object is, and it opens — which it could not if the
    // index had recorded the first attempt's slot.
    assert_eq!(get(&app, key, &[]).await.body, kept);
}

#[tokio::test]
async fn completing_with_an_etag_the_gateway_never_issued_is_refused() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let key = "picky.bin";
    let created = call(
        &app,
        signed("POST", &format!("/{BUCKET}/{key}"), "uploads", b"", &[]),
    )
    .await;
    let upload_id = between(&created.text(), "<UploadId>", "</UploadId>");

    call(
        &app,
        signed(
            "PUT",
            &format!("/{BUCKET}/{key}"),
            &format!("partNumber=1&uploadId={upload_id}"),
            &filler(10),
            &[],
        ),
    )
    .await;

    let refused = call(
        &app,
        signed(
            "POST",
            &format!("/{BUCKET}/{key}"),
            &format!("uploadId={upload_id}"),
            b"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"nonsense\"</ETag></Part></CompleteMultipartUpload>",
            &[("content-type", "application/xml")],
        ),
    )
    .await;
    assert_eq!(refused.status, 400);
    assert!(refused.text().contains("InvalidPart"), "{}", refused.text());

    // And a part that was never uploaded at all.
    let missing = call(
        &app,
        signed(
            "POST",
            &format!("/{BUCKET}/{key}"),
            &format!("uploadId={upload_id}"),
            b"<CompleteMultipartUpload><Part><PartNumber>7</PartNumber><ETag>\"x\"</ETag></Part></CompleteMultipartUpload>",
            &[("content-type", "application/xml")],
        ),
    )
    .await;
    assert_eq!(missing.status, 400);
}

#[tokio::test]
async fn an_upload_can_be_abandoned_and_leaves_nothing_behind() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let key = "abandoned.bin";
    let created = call(
        &app,
        signed("POST", &format!("/{BUCKET}/{key}"), "uploads", b"", &[]),
    )
    .await;
    let upload_id = between(&created.text(), "<UploadId>", "</UploadId>");

    call(
        &app,
        signed(
            "PUT",
            &format!("/{BUCKET}/{key}"),
            &format!("partNumber=1&uploadId={upload_id}"),
            &filler(100),
            &[],
        ),
    )
    .await;

    let in_flight = call(
        &app,
        signed("GET", &format!("/{BUCKET}"), "uploads", b"", &[]),
    )
    .await;
    assert!(
        in_flight.text().contains(&format!("<Key>{key}</Key>")),
        "{}",
        in_flight.text()
    );

    let aborted = call(
        &app,
        signed(
            "DELETE",
            &format!("/{BUCKET}/{key}"),
            &format!("uploadId={upload_id}"),
            b"",
            &[],
        ),
    )
    .await;
    assert_eq!(aborted.status, 204);
    assert_eq!(backend.uploads_in_flight(), 0);
    assert_eq!(get(&app, key, &[]).await.status, 404);
}

#[tokio::test]
async fn an_upload_id_from_another_key_cannot_be_used_to_write_this_one() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let created = call(
        &app,
        signed(
            "POST",
            &format!("/{BUCKET}/theirs.bin"),
            "uploads",
            b"",
            &[],
        ),
    )
    .await;
    let upload_id = between(&created.text(), "<UploadId>", "</UploadId>");

    let refused = call(
        &app,
        signed(
            "PUT",
            &format!("/{BUCKET}/mine.bin"),
            &format!("partNumber=1&uploadId={upload_id}"),
            &filler(10),
            &[],
        ),
    )
    .await;
    assert_eq!(refused.status, 404);
    assert!(
        refused.text().contains("NoSuchUpload"),
        "{}",
        refused.text()
    );
}

/// A signed `aws-chunked` upload of `payload` to `path`, the way the AWS Java SDK sends
/// one: every frame's signature chained from the request's own.
fn chunked<'a>(path: &'a str, payload: &'a [u8]) -> ChunkedUpload<'a> {
    ChunkedUpload::new(HOST, REGION, (SA, SALT), path, payload)
}

/// The upload id of a fresh multipart upload on `key`.
async fn start_upload(app: &Router, key: &str) -> String {
    let created = call(
        app,
        signed("POST", &format!("/{BUCKET}/{key}"), "uploads", b"", &[]),
    )
    .await;
    assert_eq!(created.status, 200, "{}", created.text());
    between(&created.text(), "<UploadId>", "</UploadId>")
}

/// `CompleteMultipartUpload` naming one part.
async fn complete_with_part(app: &Router, key: &str, upload_id: &str, etag: &str) -> Answer {
    let completion = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
    );
    call(
        app,
        signed(
            "POST",
            &format!("/{BUCKET}/{key}"),
            &format!("uploadId={upload_id}"),
            completion.as_bytes(),
            &[("content-type", "application/xml")],
        ),
    )
    .await
}

/// The same completion, with extra headers — for the digests a client volunteers on it.
async fn complete_with_headers(
    app: &Router,
    key: &str,
    upload_id: &str,
    etag: &str,
    extra: &[(&str, &str)],
) -> Answer {
    let completion = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
    );
    let mut headers = vec![("content-type", "application/xml")];
    headers.extend_from_slice(extra);
    call(
        app,
        signed(
            "POST",
            &format!("/{BUCKET}/{key}"),
            &format!("uploadId={upload_id}"),
            completion.as_bytes(),
            &headers,
        ),
    )
    .await
}

#[tokio::test]
async fn a_completion_carrying_a_full_object_checksum_is_still_accepted() {
    // SUP-999 round 3. `x-amz-checksum-<alg>` on a completion is the checksum of the
    // assembled *object*, not of the XML — `x-amz-checksum-type` says which kind. A
    // round of this PR checked it against the document and so answered `BadDigest` to
    // every correct upload, on the one mode that had always accepted them. This is the
    // test that would have caught it: the value is a digest of something that is not
    // this document, exactly as a real one is.
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let key = "multipart/full-object-checksum.bin";
    let upload_id = start_upload(&app, key).await;

    let payload = filler(200);
    let path = format!("/{BUCKET}/{key}");
    let query = format!("partNumber=1&uploadId={upload_id}");
    let uploaded = call(&app, signed("PUT", &path, &query, &payload, &[])).await;
    assert_eq!(uploaded.status, 200, "{}", uploaded.text());

    let completed = complete_with_headers(
        &app,
        key,
        &upload_id,
        &uploaded.header("etag").unwrap(),
        &[
            // A CRC64NVME of the payload — a claim about the object, which is not the
            // document carrying it.
            ("x-amz-checksum-crc64nvme", &crc64nvme(&payload)),
            ("x-amz-checksum-type", "FULL_OBJECT"),
        ],
    )
    .await;
    assert_eq!(completed.status, 200, "{}", completed.text());

    let read = get(&app, key, &[]).await;
    assert_eq!(read.body, payload);
}

#[tokio::test]
async fn a_completion_whose_content_md5_does_not_match_its_body_is_refused() {
    // The other half: `Content-MD5` *is* a claim about this document, on every verb, so
    // it is the one digest the completion path does check. This mode is the only party
    // that ever sees the client's completion — it writes its own for the backend — so
    // without the check nothing would hold the document to it.
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let key = "multipart/bad-md5.bin";
    let upload_id = start_upload(&app, key).await;

    let payload = filler(200);
    let path = format!("/{BUCKET}/{key}");
    let query = format!("partNumber=1&uploadId={upload_id}");
    let uploaded = call(&app, signed("PUT", &path, &query, &payload, &[])).await;
    assert_eq!(uploaded.status, 200, "{}", uploaded.text());

    let refused = complete_with_headers(
        &app,
        key,
        &upload_id,
        &uploaded.header("etag").unwrap(),
        &[("content-md5", "q2dsWJ0NQeuDRPTcTTAdAg==")],
    )
    .await;
    assert_eq!(refused.status, 400, "{}", refused.text());
    assert!(refused.text().contains("BadDigest"), "{}", refused.text());
}

/// Base64 CRC64NVME, as a client computes a full-object checksum.
fn crc64nvme(data: &[u8]) -> String {
    use base64::Engine as _;
    static CRC: crc::Crc<u64> = crc::Crc::<u64>::new(&crc::CRC_64_NVME);
    base64::engine::general_purpose::STANDARD.encode(CRC.checksum(data).to_be_bytes())
}

#[tokio::test]
async fn a_signed_chunked_upload_is_sealed_and_reads_back_byte_for_byte() {
    // The AWS Java SDK's default `PutObject` over plain HTTP. The framing cannot be
    // forwarded here — an encrypted bucket has to seal the plaintext inside it — so the
    // gateway verifies the chain with the caller's own key and seals what it verified.
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    // Several chunks' worth at CHUNK = 64, in frames that do not line up with them.
    let payload = filler(300);
    let path = format!("/{BUCKET}/java/report.bin");

    let stored = call(&app, chunked(&path, &payload).chunk_size(70).request()).await;
    assert_eq!(stored.status, 200, "{}", stored.text());
    assert!(stored.header("etag").is_some());

    let read = get(&app, "java/report.bin", &[]).await;
    assert_eq!(read.status, 200);
    assert_eq!(read.body, payload);
    assert_eq!(read.header("content-length").as_deref(), Some("300"));

    // The framing was stripped before sealing, not baked into the object: what the
    // backend holds is the payload's ciphertext and one tag per chunk, nothing more.
    let keys = backend.keys();
    assert_eq!(keys.len(), 1);
    assert!(keys[0].starts_with(ENCRYPTED_PREFIX), "{keys:?}");
    assert_eq!(backend.all_bytes().len(), 300 + 5 * 16);
}

#[tokio::test]
async fn an_upload_whose_checksum_arrives_in_a_signed_trailer_is_sealed_too() {
    // What an SDK sends with flexible checksums enabled over plain HTTP. The trailer is
    // the chain's last link, and it is not payload: sealing it would lengthen the object.
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let payload = b"a checksummed confidential upload".to_vec();
    let path = format!("/{BUCKET}/trailer.txt");

    let stored = call(
        &app,
        chunked(&path, &payload)
            .chunk_size(8)
            // The payload's real CRC32. It used to be any old base64: nothing compared
            // it with the bytes, so the test could not have told the difference — which
            // is the gap SUP-999 closed.
            .trailer("x-amz-checksum-crc32", "gReHfQ==")
            .request(),
    )
    .await;
    assert_eq!(stored.status, 200, "{}", stored.text());

    let read = get(&app, "trailer.txt", &[]).await;
    assert_eq!(read.body, payload);
}

#[tokio::test]
async fn a_trailing_checksum_of_other_bytes_is_refused_and_nothing_is_sealed() {
    // The trailer arrives after the plaintext, so the digest has to run past with it —
    // and the answer still lands before the held byte leaves, so the sealed object is
    // never complete and no index row makes it visible.
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let payload = b"a confidential upload with a wrong checksum".to_vec();
    let path = format!("/{BUCKET}/bad-trailer.txt");

    let refused = call(
        &app,
        chunked(&path, &payload)
            .chunk_size(8)
            .trailer("x-amz-checksum-crc32", "AAAAAA==")
            .request(),
    )
    .await;
    assert_eq!(refused.status, 400, "{}", refused.text());
    assert!(refused.text().contains("BadDigest"), "{}", refused.text());

    let read = get(&app, "bad-trailer.txt", &[]).await;
    assert_eq!(read.status, 404, "{}", read.text());
}

#[tokio::test]
async fn a_tampered_signed_chunked_upload_is_refused_and_nothing_is_sealed() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let payload = filler(400);
    let path = format!("/{BUCKET}/tampered.bin");

    let refused = call(
        &app,
        chunked(&path, &payload).chunk_size(100).corrupt().request(),
    )
    .await;

    // The caller hears about its own signature, not about the storage backend — the
    // decoder's verdict has to travel past the aborted stream to say so.
    assert_eq!(refused.status, 403, "{}", refused.text());
    assert!(
        refused.text().contains("SignatureDoesNotMatch"),
        "{}",
        refused.text()
    );
    assert_eq!(get(&app, "tampered.bin", &[]).await.status, 404);
    assert!(backend.all_bytes().is_empty());
}

#[tokio::test]
async fn a_chain_that_fails_only_after_its_last_plaintext_byte_is_never_indexed() {
    // The adversarial boundary SUP-125 found, in the shape it takes here: the peer
    // flushes every plaintext byte, waits, and only then sends the framing that rejects
    // them. Without the held-back byte the sealed length derived from
    // `x-amz-decoded-content-length` would already be satisfied, the backend's write
    // would return, and `put_object` would write the index row — making a visible object,
    // sealed under the bucket's key and recorded as this tenant's data, whose chunk chain
    // never verified.
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    // An exact multiple of CHUNK, deliberately: a plaintext that ends mid-chunk is held
    // back by `encrypting_stream`'s own buffering anyway, and would pass this test
    // whether or not the byte is withheld. Whole chunks are where the hole is.
    let payload = filler(5 * CHUNK as usize);
    let path = format!("/{BUCKET}/split-tampered.bin");

    let refused = call(
        &app,
        chunked(&path, &payload)
            .corrupt()
            .split_at_last_payload_byte(),
    )
    .await;

    assert_eq!(refused.status, 403, "{}", refused.text());
    assert!(
        refused.text().contains("SignatureDoesNotMatch"),
        "{}",
        refused.text()
    );
    // Nothing in the index…
    assert_eq!(get(&app, "split-tampered.bin", &[]).await.status, 404);
    assert!(
        call(
            &app,
            signed("GET", &format!("/{BUCKET}"), "list-type=2", b"", &[])
        )
        .await
        .text()
        .contains("<KeyCount>0</KeyCount>"),
        "a body that failed verification must not become a listed object"
    );
    // …and nothing readable on the backend: at worst an orphan nobody points at.
    assert!(backend.all_bytes().is_empty());
}

#[tokio::test]
async fn an_upload_split_at_that_same_boundary_still_seals_whole() {
    // The other half of the held-back byte: it must be released, and released in order,
    // when the chain does verify — otherwise every honest chunked upload is short by one.
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let payload = filler(5 * CHUNK as usize);
    let path = format!("/{BUCKET}/split-valid.bin");

    let stored = call(&app, chunked(&path, &payload).split_at_last_payload_byte()).await;
    assert_eq!(stored.status, 200, "{}", stored.text());

    let read = get(&app, "split-valid.bin", &[]).await;
    assert_eq!(read.body, payload);
}

#[tokio::test]
async fn an_empty_signed_chunked_upload_is_sealed_once_its_one_chunk_verifies() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let path = format!("/{BUCKET}/empty-chunked.bin");

    let stored = call(&app, chunked(&path, b"").request()).await;
    assert_eq!(stored.status, 200, "{}", stored.text());

    let read = get(&app, "empty-chunked.bin", &[]).await;
    assert_eq!(read.status, 200);
    assert!(read.body.is_empty());
    assert_eq!(read.header("content-length").as_deref(), Some("0"));
}

#[tokio::test]
async fn an_empty_object_whose_one_chunk_does_not_verify_is_refused_too() {
    // Zero length is the one shape the held-back byte cannot cover: there is no
    // plaintext byte to withhold, and `part_cipher_len(0, _)` is zero, so the backend's
    // write is satisfied by a body it never polls — and the chain would never run at
    // all. An empty object is a single final chunk, so its signature is the only thing
    // in it to break.
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let path = format!("/{BUCKET}/empty-tampered.bin");

    let refused = call(&app, chunked(&path, b"").corrupt_last_signature().request()).await;

    assert_eq!(refused.status, 403, "{}", refused.text());
    assert!(
        refused.text().contains("SignatureDoesNotMatch"),
        "{}",
        refused.text()
    );
    assert_eq!(get(&app, "empty-tampered.bin", &[]).await.status, 404);
    assert!(
        call(
            &app,
            signed("GET", &format!("/{BUCKET}"), "list-type=2", b"", &[])
        )
        .await
        .text()
        .contains("<KeyCount>0</KeyCount>"),
        "an empty body whose chain never verified must not become a listed object"
    );
}

#[tokio::test]
async fn a_signed_chunked_upload_part_assembles_into_the_object() {
    // What a Java SDK's transfer manager does for a large object: every `UploadPart` is
    // its own signed chunked request.
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let key = "multipart/chunked.bin";
    let upload_id = start_upload(&app, key).await;

    let payload = filler(200);
    let path = format!("/{BUCKET}/{key}");
    let query = format!("partNumber=1&uploadId={upload_id}");
    let uploaded = call(
        &app,
        chunked(&path, &payload)
            .chunk_size(60)
            .query(&query)
            .request(),
    )
    .await;
    assert_eq!(uploaded.status, 200, "{}", uploaded.text());

    let completed =
        complete_with_part(&app, key, &upload_id, &uploaded.header("etag").unwrap()).await;
    assert_eq!(completed.status, 200, "{}", completed.text());

    let read = get(&app, key, &[]).await;
    assert_eq!(read.body, payload);
}

#[tokio::test]
async fn a_part_whose_chain_fails_late_is_never_recorded_against_a_slot() {
    // The same hazard one level down. A part that sealed completely before its tail
    // failed would be recorded against a slot — and could then be named by
    // `CompleteMultipartUpload`, which is how it would become a visible object.
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let key = "multipart/tampered.bin";
    let upload_id = start_upload(&app, key).await;

    let payload = filler(5 * CHUNK as usize);
    let path = format!("/{BUCKET}/{key}");
    let query = format!("partNumber=1&uploadId={upload_id}");
    let refused = call(
        &app,
        chunked(&path, &payload)
            .query(&query)
            .corrupt()
            .split_at_last_payload_byte(),
    )
    .await;
    assert_eq!(refused.status, 403, "{}", refused.text());

    // The slot was consumed, but no part row points at it, so there is nothing to name.
    let listed = call(
        &app,
        signed(
            "GET",
            &format!("/{BUCKET}/{key}"),
            &format!("uploadId={upload_id}"),
            b"",
            &[],
        ),
    )
    .await;
    assert!(!listed.text().contains("<Part>"), "{}", listed.text());

    let completed = complete_with_part(&app, key, &upload_id, "\"anything\"").await;
    assert_eq!(completed.status, 400, "{}", completed.text());
    assert!(
        completed.text().contains("InvalidPart"),
        "{}",
        completed.text()
    );
    assert_eq!(get(&app, key, &[]).await.status, 404);
}

// A *presigned* request that declares signed chunks has no chain to verify them
// against, and is refused rather than sealed. There is no presigned request builder here
// — that decision is unit-tested in `gateway_proxy::encrypted::aws_chunked` and driven
// against a real SDK-signed URL in `tests/e2e/src/encrypted.e2e.ts`.

#[tokio::test]
async fn an_unsigned_chunked_upload_is_unwrapped_before_it_is_sealed() {
    // What the JS SDK v3 sends for a streaming PutObject: aws-chunked framing with the
    // checksum in a trailer. Sealing the frames instead of the payload would store an
    // object with the framing baked into it.
    let backend = fake_object_store().await;
    let app = gateway(&backend);
    let framed = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";

    let request = signed_as(
        "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
        "PUT",
        &format!("/{BUCKET}/streamed.txt"),
        "",
        framed,
        &[("x-amz-decoded-content-length", "11")],
    );

    assert_eq!(call(&app, request).await.status, 200);
    let read = get(&app, "streamed.txt", &[]).await;
    assert_eq!(read.body, b"hello world");
}

#[tokio::test]
async fn a_bucket_head_and_a_location_are_answered_without_the_backend() {
    let backend = fake_object_store().await;
    let app = gateway(&backend);

    assert_eq!(
        call(&app, signed("HEAD", &format!("/{BUCKET}"), "", b"", &[]))
            .await
            .status,
        200
    );

    let location = call(
        &app,
        signed("GET", &format!("/{BUCKET}"), "location", b"", &[]),
    )
    .await;
    assert_eq!(location.status, 200);
    assert!(
        location.text().contains("LocationConstraint"),
        "{}",
        location.text()
    );
    assert!(backend.seen().is_empty());
}

fn between(text: &str, open: &str, close: &str) -> String {
    text.split(open)
        .nth(1)
        .and_then(|rest| rest.split(close).next())
        .unwrap_or_else(|| panic!("no {open} in {text}"))
        .to_string()
}
