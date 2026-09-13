//! The signed `aws-chunked` data path, end to end through the router (SUP-125).
//!
//! The pieces are unit-tested where they live — the chunk chain in
//! `gateway_auth::sigv4::chunked`, the streaming body in `gateway_proxy::chunked_body`,
//! the header rewriting in `gateway_proxy::s3_resign`. What can only be checked here is
//! the whole trip: a client signs a chunked `PutObject` the way the AWS Java SDK does,
//! and the storage backend receives the object — plain bytes, at the right length,
//! described by headers that match what it was sent.
//!
//! The client side of the framing is written out from the AWS specification rather than
//! borrowed from the decoder, so a mistake in the decoder cannot make these tests agree
//! with it.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::any;
use axum::Router;
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

use gateway_auth::access_key::AccessKeyPayload;
use gateway_auth::iam::InMemoryIam;
use gateway_auth::sigv4::signature::{
    derive_secret_key, derive_signing_key, hmac_sha256_hex, sha256_hex, sign_s3_request,
    SigningParams,
};
use gateway_auth::SigV4Authenticator;
use gateway_core::{Bucket, BucketMode, GatewayError};
use gateway_policy::{InMemoryPolicyStore, PolicyRule};
use gateway_proxy::{BucketProvisioner, InternalBackendResolver, InternalEngine};

use crate::server::{router, AppState, AppStateParts, Readiness};

const SALT: &str = "per-service-account-salt";
const HOST: &str = "s3.confidential.local";
const REGION: &str = "us-east-1";

/// What one request looked like by the time it reached storage.
#[derive(Clone)]
struct Received {
    method: String,
    path: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

/// A stand-in storage backend that reads every body to the end, the way a real S3
/// backend does before it answers a `PutObject`.
struct FakeEngine {
    endpoint: String,
    received: Arc<Mutex<Vec<Received>>>,
}

impl FakeEngine {
    fn objects(&self) -> Vec<Received> {
        self.received
            .lock()
            .unwrap()
            .iter()
            // Everything but the internal bucket's own provisioning call.
            .filter(|request| request.method == "PUT" && request.path.starts_with("/bkt-1/"))
            .cloned()
            .collect()
    }
}

async fn fake_engine() -> FakeEngine {
    let received = Arc::new(Mutex::new(Vec::new()));
    let recorder = received.clone();

    let app = Router::new().fallback(any(move |request: Request| {
        let recorder = recorder.clone();
        async move {
            let method = request.method().to_string();
            let path = request.uri().path().to_string();
            let headers = request.headers().clone();
            // A body that fails verification mid-stream arrives truncated; recording
            // nothing for it is exactly what a real backend does with a short PUT.
            match request.into_body().collect().await {
                Ok(collected) => {
                    recorder.lock().unwrap().push(Received {
                        method,
                        path,
                        headers,
                        body: collected.to_bytes().to_vec(),
                    });
                    StatusCode::OK
                }
                Err(_) => StatusCode::BAD_REQUEST,
            }
        }
    }));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    FakeEngine {
        endpoint: format!("http://{}", addr),
        received,
    }
}

struct AlwaysReady;

#[async_trait]
impl Readiness for AlwaysReady {
    async fn ready(&self) -> Result<(), GatewayError> {
        Ok(())
    }
}

fn state(engine: &FakeEngine) -> AppState {
    let iam = Arc::new(
        InMemoryIam::new()
            .with_service_account(gateway_auth::ServiceAccount {
                id: "sa-1".into(),
                workspace_id: "ws-1".into(),
                salt: SALT.into(),
                enabled: true,
            })
            .with_bucket(Bucket {
                id: "bkt-1".into(),
                name: "photos".into(),
                workspace_id: "ws-1".into(),
                mode: BucketMode::Internal,
                back_storage_id: None,
                backend_bucket: None,
                created_at: "2026-09-11T12:00:00.000Z".into(),
            }),
    );

    AppState::new(AppStateParts {
        authenticator: Arc::new(SigV4Authenticator::new(iam.clone(), None, vec![])),
        buckets: iam,
        policy_store: Arc::new(InMemoryPolicyStore::new(vec![
            PolicyRule::allow("sa-1", "/s3/bkt-1/**", "write"),
            PolicyRule::allow("sa-1", "/s3/bkt-1/**", "read"),
        ])),
        backends: Arc::new(InternalBackendResolver::new(InternalEngine {
            endpoint: engine.endpoint.clone(),
            access_key: "GK1".into(),
            secret_key: "SK1".into(),
            region: "garage".into(),
        })),
        provisioner: Arc::new(BucketProvisioner::new(Duration::from_secs(60), 100)),
        readiness: Arc::new(AlwaysReady),
    })
    .unwrap()
}

/// The client side: an SDK that uploads with chunked signing switched on.
struct ChunkedUpload;

impl ChunkedUpload {
    /// `PUT /photos/a.jpg` carrying `payload` in chunks of `chunk_size`, with an
    /// optional signed trailing checksum.
    fn signed(payload: &[u8], chunk_size: usize, trailer: Option<(&str, &str)>) -> Request {
        Self::build(payload, chunk_size, trailer, false)
    }

    /// The same upload with one payload byte corrupted, the way a broken client or a
    /// tampering middlebox would leave it.
    fn tampered(payload: &[u8], chunk_size: usize) -> Request {
        Self::build(payload, chunk_size, None, true)
    }

    fn build(
        payload: &[u8],
        chunk_size: usize,
        trailer: Option<(&str, &str)>,
        corrupt: bool,
    ) -> Request {
        let (parts, wire) = Self::parts(payload, chunk_size, trailer, corrupt);
        Request::from_parts(parts, Body::from(wire))
    }

    /// The request's headers and its framed body, separately — for a test that wants to
    /// choose where the writes land.
    fn parts(
        payload: &[u8],
        chunk_size: usize,
        trailer: Option<(&str, &str)>,
        corrupt: bool,
    ) -> (http::request::Parts, Vec<u8>) {
        let access_key = AccessKeyPayload::plain("sa-1").encode();
        let secret = derive_secret_key(&access_key, SALT);

        let content_sha256 = if trailer.is_some() {
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
        } else {
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
        };
        let decoded_length = payload.len().to_string();

        // Everything the SDK signs besides the three headers `sign_s3_request` always
        // covers. The framed length is not known until the body is built, so it is not
        // signed — no SDK signs `content-length` for a chunked upload either.
        let mut extra_headers = vec![
            ("content-encoding".to_string(), "aws-chunked".to_string()),
            (
                "x-amz-decoded-content-length".to_string(),
                decoded_length.clone(),
            ),
        ];
        if let Some((name, _)) = trailer {
            extra_headers.push(("x-amz-trailer".to_string(), name.to_string()));
        }

        let signed = sign_s3_request(&SigningParams {
            method: "PUT",
            path: "/photos/a.jpg",
            query: "",
            host: HOST,
            access_key: &access_key,
            secret_key: &secret,
            region: REGION,
            payload_hash: content_sha256,
            extra_headers: &extra_headers,
        });

        // The chunk chain starts at the request's own signature.
        let seed = signed
            .authorization
            .rsplit_once("Signature=")
            .expect("a signature in the Authorization header")
            .1
            .to_string();
        let signing_key = derive_signing_key(&secret, &signed.x_amz_date[..8], REGION, "s3");
        let scope = format!("{}/{}/s3/aws4_request", &signed.x_amz_date[..8], REGION);

        let mut chain = Chain {
            signing_key,
            timestamp: signed.x_amz_date.clone(),
            scope,
            previous: seed,
        };

        let mut wire = Vec::new();
        for piece in payload.chunks(chunk_size.max(1)) {
            wire.extend_from_slice(&chain.chunk(piece));
        }
        wire.extend_from_slice(&chain.chunk(b""));
        if let Some((name, value)) = trailer {
            wire.extend_from_slice(&chain.trailer(name, value));
        }
        if corrupt {
            // The first payload byte: a data byte, so what fails is the chunk's
            // signature rather than the shape of its header.
            let first_chunk_data = wire
                .windows(2)
                .position(|pair| pair == b"\r\n")
                .expect("a chunk header")
                + 2;
            wire[first_chunk_data] ^= 0x40;
        }

        let mut builder = Request::builder()
            .method("PUT")
            .uri("/photos/a.jpg")
            .header("host", HOST)
            .header("x-amz-date", &signed.x_amz_date)
            .header("x-amz-content-sha256", content_sha256)
            .header("authorization", &signed.authorization)
            .header("content-encoding", "aws-chunked")
            .header("x-amz-decoded-content-length", &decoded_length)
            .header("content-length", wire.len().to_string());
        if let Some((name, _)) = trailer {
            builder = builder.header("x-amz-trailer", name);
        }

        (builder.body(()).unwrap().into_parts().0, wire)
    }
}

/// The chunk chain, as the AWS specification defines it for the client.
struct Chain {
    signing_key: Vec<u8>,
    timestamp: String,
    scope: String,
    previous: String,
}

impl Chain {
    fn chunk(&mut self, data: &[u8]) -> Vec<u8> {
        let signature = hmac_sha256_hex(
            &self.signing_key,
            format!(
                "AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{}\n{}\n{}",
                self.timestamp,
                self.scope,
                self.previous,
                sha256_hex(b""),
                sha256_hex(data)
            )
            .as_bytes(),
        );
        self.previous = signature.clone();

        let mut out = format!("{:x};chunk-signature={}\r\n", data.len(), signature).into_bytes();
        out.extend_from_slice(data);
        out.extend_from_slice(b"\r\n");
        out
    }

    fn trailer(&mut self, name: &str, value: &str) -> Vec<u8> {
        let signature = hmac_sha256_hex(
            &self.signing_key,
            format!(
                "AWS4-HMAC-SHA256-TRAILER\n{}\n{}\n{}\n{}",
                self.timestamp,
                self.scope,
                self.previous,
                sha256_hex(format!("{}:{}\n", name, value).as_bytes())
            )
            .as_bytes(),
        );
        format!("{name}:{value}\r\nx-amz-trailer-signature:{signature}\r\n\r\n").into_bytes()
    }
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

fn header(received: &Received, name: &str) -> Option<String> {
    received
        .headers
        .get(name)
        .map(|value| value.to_str().unwrap().to_string())
}

#[tokio::test]
async fn a_signed_chunked_upload_arrives_at_storage_as_the_object_it_is() {
    let engine = fake_engine().await;
    // Several chunks, and a payload that is not a multiple of the chunk size.
    let payload: Vec<u8> = (0..2500u32).map(|i| (i % 251) as u8).collect();

    let (status, body) = send(state(&engine), ChunkedUpload::signed(&payload, 700, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let objects = engine.objects();
    assert_eq!(objects.len(), 1, "expected exactly one stored object");
    let stored = &objects[0];

    // The object, not the framing: before SUP-125 this request never got this far.
    assert_eq!(stored.path, "/bkt-1/a.jpg");
    assert_eq!(stored.body, payload);

    // And the backend was told about the body it actually received.
    assert_eq!(header(stored, "content-length").as_deref(), Some("2500"));
    assert_eq!(header(stored, "content-encoding"), None);
    assert_eq!(header(stored, "x-amz-decoded-content-length"), None);
    assert_eq!(
        header(stored, "x-amz-content-sha256").as_deref(),
        Some("UNSIGNED-PAYLOAD")
    );
}

#[tokio::test]
async fn an_upload_with_a_signed_trailing_checksum_is_accepted_too() {
    // What an SDK sends with flexible checksums enabled over plain HTTP.
    let engine = fake_engine().await;
    let payload = b"a checksummed upload".to_vec();

    let (status, body) = send(
        state(&engine),
        ChunkedUpload::signed(&payload, 8, Some(("x-amz-checksum-crc32", "wdBDMA=="))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let objects = engine.objects();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].body, payload);
    // The trailer was consumed here, so nothing may promise the backend a checksum it
    // will never be sent.
    assert_eq!(header(&objects[0], "x-amz-trailer"), None);
    assert_eq!(header(&objects[0], "x-amz-sdk-checksum-algorithm"), None);
}

#[tokio::test]
async fn an_empty_object_uploads_as_a_single_final_chunk() {
    let engine = fake_engine().await;

    let (status, body) = send(state(&engine), ChunkedUpload::signed(b"", 64, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let objects = engine.objects();
    assert_eq!(objects.len(), 1);
    assert!(objects[0].body.is_empty());
    assert_eq!(header(&objects[0], "content-length").as_deref(), Some("0"));
}

#[tokio::test]
async fn a_tampered_upload_is_refused_as_a_signature_failure_and_stores_nothing() {
    let engine = fake_engine().await;
    let payload: Vec<u8> = (0..900u32).map(|i| (i % 97) as u8).collect();

    let (status, body) = send(state(&engine), ChunkedUpload::tampered(&payload, 300)).await;

    // The caller hears about its own signature, not about the storage backend.
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(error_code(&body), "SignatureDoesNotMatch");
    assert!(
        engine.objects().is_empty(),
        "a body that failed verification must not become an object"
    );
}

/// A request body that delivers its two halves in separate polls, with a real pause
/// between them — so a backend that would answer early gets every chance to.
///
/// The peer chooses where its writes land, and on the plain-HTTP hop this upload mode
/// exists for, so does anything in the middle. This is that choice, made adversarially.
struct SplitBody {
    head: Option<Vec<u8>>,
    tail: Option<Vec<u8>>,
    pause: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl SplitBody {
    /// Split `wire` so that the first frame ends on the last payload byte and the
    /// second carries the framing that verifies it.
    fn at_last_payload_byte(wire: Vec<u8>, payload_len: usize) -> Body {
        // The wire is `<header>\r\n<payload>\r\n0;chunk-signature=…`: the last payload
        // byte sits immediately before the CRLF that closes its chunk.
        let boundary = wire
            .windows(2)
            .position(|pair| pair == b"\r\n")
            .expect("a chunk header")
            + 2
            + payload_len;
        let tail = wire[boundary..].to_vec();

        Body::new(Self {
            head: Some(wire[..boundary].to_vec()),
            tail: Some(tail),
            pause: None,
        })
    }
}

impl HttpBody for SplitBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(head) = self.head.take() {
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(head)))));
        }
        if self.tail.is_some() {
            let pause = self
                .pause
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(100))));
            if pause.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            let tail = self.tail.take().unwrap_or_default();
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(tail)))));
        }
        Poll::Ready(None)
    }
}

/// An upload delivered in two writes that break exactly on the last payload byte.
///
/// `corrupt` flips one payload byte and leaves the framing alone, which is what puts the
/// failing signature in the second write.
fn split_upload(payload: &[u8], corrupt: bool) -> Request {
    // One chunk, so the boundary is the last payload byte of the whole object.
    let (parts, wire) = ChunkedUpload::parts(payload, payload.len(), None, corrupt);
    Request::from_parts(parts, SplitBody::at_last_payload_byte(wire, payload.len()))
}

#[tokio::test]
async fn a_chunk_that_fails_only_after_its_last_payload_byte_still_stores_nothing() {
    // The end-of-stream hole: the peer flushes every payload byte, waits, and only then
    // sends the CRLF that lets the gateway check the signature. If the gateway had
    // already forwarded the last byte, the backend would hold a complete body — and
    // would have committed the object — before the failure was even parseable.
    let engine = fake_engine().await;
    let payload: Vec<u8> = (0..1_500u32).map(|i| (i % 89) as u8).collect();

    let (status, body) = send(state(&engine), split_upload(&payload, true)).await;

    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(error_code(&body), "SignatureDoesNotMatch");
    assert!(
        engine.objects().is_empty(),
        "storage must not hold an object whose chunk chain never verified"
    );
}

#[tokio::test]
async fn an_upload_split_at_the_same_boundary_still_arrives_whole() {
    // The other half of the held-back byte: it must be released, and released in order,
    // when the chain does verify.
    let engine = fake_engine().await;
    let payload: Vec<u8> = (0..1_500u32).map(|i| (i % 89) as u8).collect();

    let (status, response) = send(state(&engine), split_upload(&payload, false)).await;
    assert_eq!(status, StatusCode::OK, "{response}");

    let objects = engine.objects();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].body, payload);
}

#[tokio::test]
async fn the_provisioning_call_still_happens_exactly_once() {
    // Regression guard for the decode path sharing the request pipeline: the internal
    // bucket is created before the object, and only once.
    let engine = fake_engine().await;
    let state = state(&engine);
    for _ in 0..2 {
        let (status, _) = send(state.clone(), ChunkedUpload::signed(b"body", 2, None)).await;
        assert_eq!(status, StatusCode::OK);
    }

    let received = engine.received.lock().unwrap();
    let provisions = received
        .iter()
        .filter(|request| request.path == "/bkt-1")
        .count();
    assert_eq!(provisions, 1);
}
