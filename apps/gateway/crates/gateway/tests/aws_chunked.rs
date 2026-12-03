//! The `aws-chunked` data path, end to end through the router — signed (SUP-125) and
//! unsigned (SUP-999).
//!
//! The pieces are unit-tested where they live — the chunk chain and the framing in
//! `gateway_auth::sigv4::chunked`, the streaming body in `gateway_proxy::chunked_body`,
//! the header rewriting in `gateway_proxy::s3_resign`. What can only be checked here is
//! the whole trip: a client sends a chunked `PutObject` the way the AWS Java SDK or the
//! AWS CLI v2 does, and the storage backend receives the object — plain bytes, at the
//! right length, described by headers that match what it was sent. That last part is
//! what SUP-999 was: the backend was being told `x-amz-content-sha256:
//! STREAMING-UNSIGNED-PAYLOAD-TRAILER` and a framed body, and Garage reads that literal
//! as a hex digest and refuses the upload.
//!
//! The client side of the framing lives in [`support::chunked`], written out from the
//! AWS specification rather than borrowed from the decoder, so a mistake in the decoder
//! cannot make these tests agree with it. `encrypted.rs` drives the same client against
//! the other data path.

mod support;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode};
use axum::Router;
use base64::Engine as _;
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

use gateway_auth::iam::InMemoryIam;
use gateway_auth::SigV4Authenticator;
use gateway_core::sealed::MasterKey;
use gateway_core::{Bucket, BucketMode, GatewayError, VersionIds};
use gateway_policy::{InMemoryPolicyStore, PolicyRule};
use gateway_proxy::{
    BucketProvisioner, ControlPlaneBackendResolver, EncryptedGateway, InMemoryBackStorages,
    InMemoryBucketKeys, InMemoryLockStore, InMemoryObjectIndex, InternalEngine,
};
use support::chunked::ChunkedUpload;
use support::{fake_object_store, FakeObjectStore};

use gateway::server::{router, AppState, AppStateParts, Readiness};

const SALT: &str = "per-service-account-salt";
const HOST: &str = "s3.confidential.local";
const REGION: &str = "us-east-1";
const SA: &str = "sa-1";
const BUCKET_ID: &str = "bkt-1";

struct AlwaysReady;

#[async_trait::async_trait]
impl Readiness for AlwaysReady {
    async fn ready(&self) -> Result<(), GatewayError> {
        Ok(())
    }
}

/// The router, with an *internal* bucket — the re-sign path — pointed at `backend`.
fn gateway(backend: &FakeObjectStore) -> Router {
    let iam = Arc::new(
        InMemoryIam::new()
            .with_service_account(gateway_auth::ServiceAccount {
                id: SA.into(),
                workspace_id: "ws-1".into(),
                salt: SALT.into(),
                enabled: true,
            })
            .with_bucket(Bucket {
                id: BUCKET_ID.into(),
                name: "photos".into(),
                workspace_id: "ws-1".into(),
                mode: BucketMode::Internal,
                back_storage_id: None,
                backend_bucket: None,
                created_at: "2026-09-11T12:00:00.000Z".into(),
                lock: Default::default(),
            }),
    );

    let version_ids = Arc::new(VersionIds::derive(&MasterKey::from_bytes([3u8; 32])));

    let state = AppState::new(AppStateParts {
        authenticator: Arc::new(SigV4Authenticator::new(iam.clone(), None, vec![])),
        buckets: iam,
        policy_store: Arc::new(InMemoryPolicyStore::new(
            ["read", "write"]
                .iter()
                .map(|action| PolicyRule::allow(SA, &format!("/s3/{BUCKET_ID}/**"), action))
                .collect(),
        )),
        backends: Arc::new(ControlPlaneBackendResolver::new(
            InternalEngine {
                endpoint: backend.endpoint.clone(),
                access_key: "GK1".into(),
                secret_key: "SK1".into(),
                region: "garage".into(),
            },
            Arc::new(InMemoryBackStorages::new()),
        )),
        provisioner: Arc::new(BucketProvisioner::new(Duration::from_secs(60), 100)),
        encrypted: Arc::new(EncryptedGateway::new(
            Arc::new(InMemoryObjectIndex::new()),
            Arc::new(InMemoryBucketKeys::new()),
            4 * 1024 * 1024,
            version_ids.clone(),
        )),
        locks: Arc::new(InMemoryLockStore::new()),
        index: Arc::new(InMemoryObjectIndex::new()),
        version_ids,
        readiness: Arc::new(AlwaysReady),
    })
    .unwrap();

    router(state)
}

/// What the backend was sent for the object itself, leaving out the internal bucket's
/// own provisioning call.
fn object_puts(backend: &FakeObjectStore) -> Vec<(String, HeaderMap)> {
    backend
        .requests()
        .into_iter()
        .filter(|(request, _)| request.starts_with("PUT /") && request != "PUT /")
        .collect()
}

fn header(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .map(|value| value.to_str().unwrap().to_string())
}

async fn send(backend: &FakeObjectStore, request: Request) -> (StatusCode, String) {
    let response = gateway(backend).oneshot(request).await.unwrap();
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

/// A `PutObject` on this suite's bucket, carrying `payload` in chunks of `chunk_size`.
fn upload(payload: &[u8], chunk_size: usize) -> ChunkedUpload<'_> {
    ChunkedUpload::new(HOST, REGION, (SA, SALT), "/photos/a.jpg", payload).chunk_size(chunk_size)
}

/// The CRC32 an SDK would put in the trailer, computed here the way a client computes
/// it rather than through the gateway's own checksum code.
fn crc32_of(payload: &[u8]) -> String {
    let crc = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC).checksum(payload);
    base64::engine::general_purpose::STANDARD.encode(crc.to_be_bytes())
}

#[tokio::test]
async fn a_signed_chunked_upload_arrives_at_storage_as_the_object_it_is() {
    let backend = fake_object_store().await;
    // Several chunks, and a payload that is not a multiple of the chunk size.
    let payload: Vec<u8> = (0..2500u32).map(|i| (i % 251) as u8).collect();

    let (status, body) = send(&backend, upload(&payload, 700).request()).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The object, not the framing: before SUP-125 this request never got this far.
    assert_eq!(backend.object("a.jpg").as_deref(), Some(payload.as_slice()));

    // And the backend was told about the body it actually received.
    let puts = object_puts(&backend);
    assert_eq!(puts.len(), 1, "expected exactly one stored object");
    let (request, headers) = &puts[0];
    assert_eq!(request, "PUT /a.jpg");
    assert_eq!(header(headers, "content-length").as_deref(), Some("2500"));
    assert_eq!(header(headers, "content-encoding"), None);
    assert_eq!(header(headers, "x-amz-decoded-content-length"), None);
    assert_eq!(
        header(headers, "x-amz-content-sha256").as_deref(),
        Some("UNSIGNED-PAYLOAD")
    );
}

#[tokio::test]
async fn an_upload_with_a_signed_trailing_checksum_is_accepted_too() {
    // What an SDK sends with flexible checksums enabled over plain HTTP.
    let backend = fake_object_store().await;
    let payload = b"a checksummed upload".to_vec();

    let (status, body) = send(
        &backend,
        upload(&payload, 8)
            // The payload's real CRC32, because the gateway now holds the trailer to the
            // bytes it describes (SUP-999) rather than reading the value and dropping it.
            .trailer("x-amz-checksum-crc32", "By1GdA==")
            .request(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    assert_eq!(backend.object("a.jpg").as_deref(), Some(payload.as_slice()));
    // The trailer was consumed here, so nothing may promise the backend a checksum it
    // will never be sent.
    let (_, headers) = &object_puts(&backend)[0];
    assert_eq!(header(headers, "x-amz-trailer"), None);
    assert_eq!(header(headers, "x-amz-sdk-checksum-algorithm"), None);
}

#[tokio::test]
async fn the_cli_default_upload_reaches_storage_as_plain_bytes() {
    // SUP-999: `aws s3 cp` with nothing configured. Unsigned frames, the payload length
    // declared beside them, the CRC32 promised in a trailer — and before this the
    // gateway forwarded all of it, so Garage answered "Invalid content sha256 hash:
    // Invalid character 'S' at position 0" and the upload failed.
    let backend = fake_object_store().await;
    let payload: Vec<u8> = (0..2500u32).map(|i| (i % 251) as u8).collect();
    let crc32 = crc32_of(&payload);

    let (status, body) = send(
        &backend,
        upload(&payload, 700)
            .unsigned()
            .trailer("x-amz-checksum-crc32", &crc32)
            .request(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    assert_eq!(backend.object("a.jpg").as_deref(), Some(payload.as_slice()));

    let puts = object_puts(&backend);
    assert_eq!(puts.len(), 1, "expected exactly one stored object");
    let (request, headers) = &puts[0];
    assert_eq!(request, "PUT /a.jpg");
    // The payload's own length, and no framing left for the backend to decode — nor a
    // trailer announced to it whose value was consumed here.
    assert_eq!(header(headers, "content-length").as_deref(), Some("2500"));
    assert_eq!(header(headers, "content-encoding"), None);
    assert_eq!(header(headers, "x-amz-decoded-content-length"), None);
    assert_eq!(header(headers, "x-amz-trailer"), None);
    assert_eq!(header(headers, "x-amz-sdk-checksum-algorithm"), None);
    // Not the `STREAMING-…` literal that Garage refused.
    assert_eq!(
        header(headers, "x-amz-content-sha256").as_deref(),
        Some("UNSIGNED-PAYLOAD")
    );
}

#[tokio::test]
async fn an_unsigned_upload_whose_trailing_checksum_is_wrong_stores_nothing() {
    // Nothing signs an unsigned frame, so the checksum the caller volunteered is the
    // only claim there is about these bytes — and it is held to them before the backend
    // can hold a complete body. Before SUP-999 nothing read the trailer at all.
    let backend = fake_object_store().await;
    let payload: Vec<u8> = (0..2500u32).map(|i| (i % 251) as u8).collect();

    let (status, body) = send(
        &backend,
        upload(&payload, 700)
            .unsigned()
            .trailer("x-amz-checksum-crc32", &crc32_of(b"other bytes"))
            .request(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(error_code(&body), "BadDigest");
    assert_eq!(backend.object("a.jpg"), None);
}

#[tokio::test]
async fn an_empty_unsigned_upload_is_a_single_final_chunk_too() {
    // The one payload the held-back byte cannot carry, on the framing this suite gained
    // in SUP-999: an empty body is checked up front rather than written and regretted.
    let backend = fake_object_store().await;

    let (status, body) = send(
        &backend,
        upload(b"", 64)
            .unsigned()
            .trailer("x-amz-checksum-crc32", &crc32_of(b""))
            .request(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(backend.object("a.jpg").as_deref(), Some(&b""[..]));
}

#[tokio::test]
async fn an_unsigned_upload_may_send_no_trailer_at_all() {
    // `STREAMING-UNSIGNED-PAYLOAD`, which is what the CLI sends with checksums off but
    // chunking on. Nothing announced a trailer, so there is nothing to miss.
    let backend = fake_object_store().await;
    let payload = b"no trailer here".to_vec();

    let (status, body) = send(&backend, upload(&payload, 4).unsigned().request()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(backend.object("a.jpg").as_deref(), Some(payload.as_slice()));
}

#[tokio::test]
async fn an_empty_object_uploads_as_a_single_final_chunk() {
    let backend = fake_object_store().await;

    let (status, body) = send(&backend, upload(b"", 64).request()).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    assert_eq!(backend.object("a.jpg").as_deref(), Some(b"".as_slice()));
    let (_, headers) = &object_puts(&backend)[0];
    assert_eq!(header(headers, "content-length").as_deref(), Some("0"));
}

#[tokio::test]
async fn an_empty_upload_whose_one_chunk_does_not_verify_leaves_the_object_alone() {
    // Zero length is the one shape the held-back byte cannot cover: there is no payload
    // byte to withhold, and the outbound `Content-Length` is zero, so the backend's
    // write is satisfied by a body it never polls — and the chain would never run at
    // all. On this path the write lands on the caller's own key, so what that costs is
    // not a stray object but the one already there. And because the chain never ran,
    // nothing is recorded for the post-response check to report: it is a silent 200, not
    // a 403 after the damage. Hence the check before the request is forwarded.
    let backend = fake_object_store().await;
    let existing: Vec<u8> = (0..128u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(
        send(&backend, upload(&existing, 64).request()).await.0,
        StatusCode::OK
    );

    let (status, body) = send(&backend, upload(b"", 64).corrupt_last_signature().request()).await;

    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(error_code(&body), "SignatureDoesNotMatch");
    assert_eq!(
        backend.object("a.jpg").as_deref(),
        Some(existing.as_slice()),
        "an empty body whose chain never verified must not truncate the caller's object"
    );
}

#[tokio::test]
async fn a_tampered_upload_is_refused_as_a_signature_failure_and_stores_nothing() {
    let backend = fake_object_store().await;
    let payload: Vec<u8> = (0..900u32).map(|i| (i % 97) as u8).collect();

    let (status, body) = send(&backend, upload(&payload, 300).corrupt().request()).await;

    // The caller hears about its own signature, not about the storage backend.
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(error_code(&body), "SignatureDoesNotMatch");
    assert!(
        backend.object("a.jpg").is_none(),
        "a body that failed verification must not become an object"
    );
}

#[tokio::test]
async fn a_chunk_that_fails_only_after_its_last_payload_byte_still_stores_nothing() {
    // The end-of-stream hole: the peer flushes every payload byte, waits, and only then
    // sends the CRLF that lets the gateway check the signature. If the gateway had
    // already forwarded the last byte, the backend would hold a complete body — and
    // would have committed the object — before the failure was even parseable.
    let backend = fake_object_store().await;
    let payload: Vec<u8> = (0..1_500u32).map(|i| (i % 89) as u8).collect();

    let (status, body) = send(
        &backend,
        upload(&payload, payload.len())
            .corrupt()
            .split_at_last_payload_byte(),
    )
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(error_code(&body), "SignatureDoesNotMatch");
    assert!(
        backend.object("a.jpg").is_none(),
        "storage must not hold an object whose chunk chain never verified"
    );
}

#[tokio::test]
async fn an_upload_split_at_the_same_boundary_still_arrives_whole() {
    // The other half of the held-back byte: it must be released, and released in order,
    // when the chain does verify.
    let backend = fake_object_store().await;
    let payload: Vec<u8> = (0..1_500u32).map(|i| (i % 89) as u8).collect();

    let (status, response) = send(
        &backend,
        upload(&payload, payload.len()).split_at_last_payload_byte(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");

    assert_eq!(backend.object("a.jpg").as_deref(), Some(payload.as_slice()));
}

#[tokio::test]
async fn the_internal_bucket_is_provisioned_before_the_object_reaches_it() {
    // Regression guard for the decode path sharing the request pipeline: the internal
    // bucket is still created on the way past, and the object lands after it.
    let backend = fake_object_store().await;

    let (status, _) = send(&backend, upload(b"body", 2).request()).await;
    assert_eq!(status, StatusCode::OK);

    assert_eq!(backend.seen(), ["PUT /", "PUT /a.jpg"]);
}
