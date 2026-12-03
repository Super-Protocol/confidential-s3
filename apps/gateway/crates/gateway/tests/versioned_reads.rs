//! A version-qualified read on a **plaintext** bucket, against a backend that ignores
//! `If-Match` (SUP-1006).
//!
//! ADR-002 §1.1's first property is that a version id never addresses different bytes than
//! it did when it was minted, and a replaced id answers `404 NoSuchVersion`. On the
//! plaintext modes the check is a `HEAD` of its own and the read is the next request, so
//! the id is carried into that read as an `If-Match` — which closes the hop between them
//! only on a backend that *honours* the header. Garage ignores it outright, and an
//! `external` bucket's backend is somebody else's S3 and may do the same, so the gateway
//! judges the answer against the same ETag itself.
//!
//! [`support::FakeObjectStore`] ignores `If-Match` the way Garage does, which is what makes
//! every assertion below the gateway's own answer. It also arms the overwrite to land
//! exactly in that hop — the instant the check's `HEAD` is answered — so the race is hit
//! deterministically rather than hoped for.

mod support;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::Router;
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

use gateway::server::{router, AppState, AppStateParts, Readiness};
use gateway_auth::access_key::AccessKeyPayload;
use gateway_auth::iam::InMemoryIam;
use gateway_auth::sigv4::signature::{derive_secret_key, sign_s3_request, SigningParams};
use gateway_auth::SigV4Authenticator;
use gateway_core::sealed::MasterKey;
use gateway_core::{Bucket, BucketLock, BucketMode, GatewayError, VersionIds};
use gateway_policy::{InMemoryPolicyStore, PolicyRule};
use gateway_proxy::{
    BucketProvisioner, ControlPlaneBackendResolver, EncryptedGateway, InMemoryBackStorages,
    InMemoryBucketKeys, InMemoryLockStore, InMemoryObjectIndex, InternalEngine,
};
use support::{fake_object_store, FakeObjectStore};

const SALT: &str = "per-service-account-salt";
const HOST: &str = "s3.confidential.local";
const REGION: &str = "us-east-1";
const SA: &str = "sa-1";
const BUCKET: &str = "vault";
const BUCKET_ID: &str = "bkt-1";
const KEY: &str = "doc.txt";
const PAYLOAD: &[u8] = b"the bytes the version id was minted for";
const OVERWRITE: &[u8] = b"what a concurrent writer put there instead";

struct AlwaysReady;

#[async_trait::async_trait]
impl Readiness for AlwaysReady {
    async fn ready(&self) -> Result<(), GatewayError> {
        Ok(())
    }
}

/// The router, with a lock-enabled *internal* bucket — the re-sign path, and the only kind
/// of bucket on which a `?versionId=` names anything but `null`.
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
                name: BUCKET.into(),
                workspace_id: "ws-1".into(),
                mode: BucketMode::Internal,
                back_storage_id: None,
                backend_bucket: None,
                created_at: "2026-09-11T12:00:00.000Z".into(),
                lock: BucketLock {
                    enabled: true,
                    ..Default::default()
                },
            }),
    );

    let version_ids = Arc::new(VersionIds::derive(&MasterKey::from_bytes([7u8; 32])));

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

fn signed(method: &str, query: &str, body: &[u8], headers: &[(&str, &str)]) -> Request {
    let path = format!("/{BUCKET}/{KEY}");
    let access_key = AccessKeyPayload::plain(SA).encode();
    let secret = derive_secret_key(&access_key, SALT);
    let extra: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    let signed = sign_s3_request(&SigningParams {
        method,
        path: &path,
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

struct Answer {
    status: StatusCode,
    body: Vec<u8>,
    headers: axum::http::HeaderMap,
}

impl Answer {
    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    }

    fn error_code(&self) -> String {
        String::from_utf8_lossy(&self.body)
            .split("<Code>")
            .nth(1)
            .and_then(|rest| rest.split("</Code>").next())
            .unwrap_or("")
            .to_string()
    }
}

async fn call(app: &Router, request: Request) -> Answer {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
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

/// The object in place, and the version id the bucket reports for it.
async fn stored(backend: &FakeObjectStore) -> (Router, String) {
    let app = gateway(backend);
    let put = call(&app, signed("PUT", "", PAYLOAD, &[])).await;
    assert_eq!(put.status, StatusCode::OK);

    let read = call(&app, signed("GET", "", b"", &[])).await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.body, PAYLOAD);
    let version = read
        .header("x-amz-version-id")
        .expect("a lock-enabled bucket reports the version of every object it names");
    (app, version)
}

#[tokio::test]
async fn an_overwrite_inside_the_window_is_not_served_under_the_version_it_replaced() {
    // The property SUP-1001 left open on this mode: the id is checked a hop before the read,
    // the read states `If-Match`, and this backend ignores it — so without the gateway
    // judging the answer itself, the overwrite's bytes come back `200` under the old id,
    // which is §1.1 broken in the one way the client cannot see.
    for method in ["GET", "HEAD"] {
        // A backend of its own per method: the overwrite is permanent, and a second request
        // against the same one would be refused by the *check* rather than by the screen
        // under test — that race SUP-1001 already closed.
        let backend = fake_object_store().await;
        let (app, version) = stored(&backend).await;
        backend.overwrite_in_the_hop_after_the_next_head(KEY, OVERWRITE);

        let answer = call(
            &app,
            signed(method, &format!("versionId={version}"), b"", &[]),
        )
        .await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{method}");
        // A HEAD carries no body, so only the GET has a code to read.
        if method == "GET" {
            assert_eq!(answer.error_code(), "NoSuchVersion");
            // And the overwrite's bytes are not served under the refusal either.
            assert!(!answer.body.ends_with(OVERWRITE));
        }

        // The backend *was* asked conditionally — the mechanism is a second opinion on a
        // condition that was stated, not a replacement for stating it.
        let (_, headers) = backend
            .requests()
            .into_iter()
            .rev()
            .find(|(line, _)| line == &format!("{method} /{KEY}"))
            .expect("the read reached the backend");
        assert!(headers.get("if-match").is_some(), "{method}");

        // The object the overwrite wrote is untouched: a reader that loses this race is
        // refused, not served, and nothing of the writer's is rolled back.
        assert_eq!(backend.object(KEY).as_deref(), Some(OVERWRITE), "{method}");
    }
}

#[tokio::test]
async fn the_id_that_does_name_the_current_version_is_still_served() {
    // The guard refuses staleness rather than everything — including on a ranged read,
    // whose `206` names the whole representation's ETag as S3 does.
    let backend = fake_object_store().await;
    let (app, version) = stored(&backend).await;

    let served = call(
        &app,
        signed("GET", &format!("versionId={version}"), b"", &[]),
    )
    .await;
    assert_eq!(served.status, StatusCode::OK);
    assert_eq!(served.body, PAYLOAD);
    assert_eq!(
        served.header("x-amz-version-id").as_deref(),
        Some(&*version)
    );

    let head = call(
        &app,
        signed("HEAD", &format!("versionId={version}"), b"", &[]),
    )
    .await;
    assert_eq!(head.status, StatusCode::OK);

    let ranged = call(
        &app,
        signed(
            "GET",
            &format!("versionId={version}"),
            b"",
            &[("range", "bytes=0-3")],
        ),
    )
    .await;
    assert_eq!(ranged.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(ranged.body, PAYLOAD[..4].to_vec());
}

#[tokio::test]
async fn a_guarded_read_the_backend_reports_no_etag_for_is_not_served_as_that_version() {
    // There is no validator to clear the version with, and whether an id still names these
    // bytes must not come down to whether the backend chose to report one. `NoSuchVersion`
    // would be a claim about the object; what is actually missing is the backend's answer,
    // so it is a `502` — the same reading the check itself gives an ETag-less `HEAD`.
    let backend = fake_object_store().await;
    let (app, version) = stored(&backend).await;

    backend.stop_reporting_etags_after_the_next_head();

    let answer = call(
        &app,
        signed("GET", &format!("versionId={version}"), b"", &[]),
    )
    .await;
    assert_eq!(answer.status, StatusCode::BAD_GATEWAY);
    assert_eq!(answer.error_code(), "InternalError");
    assert!(!answer.body.ends_with(PAYLOAD));
}

#[tokio::test]
async fn an_unqualified_read_is_not_screened_against_anything() {
    // The guard exists only where a version id was named. A plain `GET` asks for whatever
    // is at the key, so an overwrite landing beside it is served rather than refused, and a
    // backend that reports no ETag is still a backend serving an object.
    let backend = fake_object_store().await;
    let (app, _) = stored(&backend).await;

    backend.stop_reporting_etags_after_the_next_head();
    // Nothing here issues the `HEAD` that would arm it — an unqualified read on a plaintext
    // bucket mints its version id from the response it already has.
    let served = call(&app, signed("GET", "", b"", &[])).await;
    assert_eq!(served.status, StatusCode::OK);
    assert_eq!(served.body, PAYLOAD);

    // And with the `HEAD` of a `HeadObject` to arm it, the ETag-less read that follows is
    // still an answer: it reports no version id, which is all an id-less response can say.
    let head = call(&app, signed("HEAD", "", b"", &[])).await;
    assert_eq!(head.status, StatusCode::OK);
    let served = call(&app, signed("GET", "", b"", &[])).await;
    assert_eq!(served.status, StatusCode::OK);
    assert_eq!(served.body, PAYLOAD);
    assert!(served.header("x-amz-version-id").is_none());
}
