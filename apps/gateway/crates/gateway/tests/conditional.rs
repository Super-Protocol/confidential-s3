//! Conditional reads on a **plaintext** bucket, end to end through the real router
//! (SUP-1001).
//!
//! The encrypted path's half of this lives in `encrypted.rs`, where the gateway answers
//! the condition from its own index. This file is the other half, and the reason it exists
//! is that forwarding a header is not the same as honouring it: the four conditional
//! headers survive re-signing, and the backend behind an `internal` or `external` bucket
//! may do nothing with them. Garage implements only the two that answer `304`; somebody
//! else's S3 behind an `external` bucket may implement any subset.
//!
//! [`support::FakeObjectStore`] ignores all four, which is the worst case and therefore
//! the useful one: every answer below is the gateway's, taken over the validators the
//! backend's own response carries.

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
use gateway_core::{Bucket, BucketMode, GatewayError, VersionIds};
use gateway_policy::{InMemoryPolicyStore, PolicyRule};
use gateway_proxy::{
    BucketProvisioner, ControlPlaneBackendResolver, EncryptedGateway, InMemoryBackStorages,
    InMemoryBucketKeys, InMemoryLockStore, InMemoryObjectIndex, InternalEngine,
};
use support::{fake_object_store, FakeObjectStore, STORED_AT};

const SALT: &str = "per-service-account-salt";
const HOST: &str = "s3.confidential.local";
const REGION: &str = "us-east-1";
const SA: &str = "sa-1";
const BUCKET: &str = "photos";
const BUCKET_ID: &str = "bkt-1";
const KEY: &str = "doc.txt";
const PAYLOAD: &[u8] = b"conditional bytes";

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
                name: BUCKET.into(),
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

fn signed(method: &str, key: &str, body: &[u8], headers: &[(&str, &str)]) -> Request {
    let path = format!("/{BUCKET}/{key}");
    let access_key = AccessKeyPayload::plain(SA).encode();
    let secret = derive_secret_key(&access_key, SALT);
    let signed = sign_s3_request(&SigningParams {
        method,
        path: &path,
        query: "",
        host: HOST,
        access_key: &access_key,
        secret_key: &secret,
        region: REGION,
        payload_hash: "UNSIGNED-PAYLOAD",
        extra_headers: &[],
    });

    let mut request = Request::builder()
        .method(method)
        .uri(format!("http://{HOST}{path}"))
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

/// The object in place, and the ETag the client was given for it.
async fn stored(backend: &FakeObjectStore) -> (Router, String) {
    let app = gateway(backend);
    let put = call(&app, signed("PUT", KEY, PAYLOAD, &[])).await;
    assert_eq!(put.status, StatusCode::OK);
    let read = call(&app, signed("GET", KEY, b"", &[])).await;
    assert_eq!(read.body, PAYLOAD);
    let etag = read.header("etag").expect("a read reports an ETag");
    (app, etag)
}

/// `STORED_AT` ± a minute, in the header format a client sends them in.
const BEFORE: &str = "Fri, 11 Sep 2026 11:59:00 GMT";
const AFTER: &str = "Fri, 11 Sep 2026 12:01:00 GMT";

#[tokio::test]
async fn a_backend_that_ignores_if_match_does_not_get_to_decide_the_request() {
    let backend = fake_object_store().await;
    let (app, etag) = stored(&backend).await;

    // The condition that holds is served, body and all.
    let served = call(&app, signed("GET", KEY, b"", &[("if-match", &etag)])).await;
    assert_eq!(served.status, StatusCode::OK);
    assert_eq!(served.body, PAYLOAD);

    // And the one that cannot is refused — by the gateway, because this backend answered
    // the request as if the header were not there at all.
    for method in ["GET", "HEAD"] {
        let refused = call(
            &app,
            signed(method, KEY, b"", &[("if-match", "\"not-this-object\"")]),
        )
        .await;
        assert_eq!(refused.status, StatusCode::PRECONDITION_FAILED, "{method}");
    }
    let refused = call(
        &app,
        signed("GET", KEY, b"", &[("if-match", "\"not-this-object\"")]),
    )
    .await;
    assert_eq!(refused.error_code(), "PreconditionFailed");
    // The body the backend sent is gone rather than served under a `412`.
    assert!(!refused.body.ends_with(PAYLOAD));
}

#[tokio::test]
async fn a_cache_revalidation_is_left_with_the_backend_that_can_answer_it_cheaply() {
    // `If-None-Match` on its own is the pair §13.2.2 evaluates last and the pair a backend
    // can answer without sending a body, so it is forwarded and the backend's answer is
    // passed through — bare, in this one's case, exactly as Garage composes it.
    let backend = fake_object_store().await;
    let (app, etag) = stored(&backend).await;

    for method in ["GET", "HEAD"] {
        let unchanged = call(&app, signed(method, KEY, b"", &[("if-none-match", &etag)])).await;
        assert_eq!(unchanged.status, StatusCode::NOT_MODIFIED, "{method}");
        assert!(unchanged.body.is_empty(), "{method}");
    }

    let changed = call(
        &app,
        signed("GET", KEY, b"", &[("if-none-match", "\"something-else\"")]),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK);
    assert_eq!(changed.body, PAYLOAD);
}

#[tokio::test]
async fn an_outranked_condition_is_withheld_so_the_backend_cannot_answer_the_wrong_question() {
    // The two pairs together, contradicting each other: §13.2.2 says `If-Match` decides, and
    // it fails, so the answer is `412`. This backend honours `If-None-Match` and ignores
    // `If-Match` — so forwarding both would have it answer `304` over the condition that was
    // outranked, and its `304` carries no ETag to judge the real one with afterwards. The
    // outranked pair is kept back instead.
    let backend = fake_object_store().await;
    let (app, etag) = stored(&backend).await;

    let refused = call(
        &app,
        signed(
            "GET",
            KEY,
            b"",
            &[
                ("if-match", "\"not-this-object\""),
                ("if-none-match", &etag),
            ],
        ),
    )
    .await;
    assert_eq!(refused.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(refused.error_code(), "PreconditionFailed");
}

#[tokio::test]
async fn a_304_the_gateway_decides_itself_carries_the_validators_and_nothing_else() {
    // `If-Match` holds and `If-None-Match` matches, so the gateway — which had to ask the
    // backend unconditionally to judge the `If-Match` — composes the `304` itself. RFC 9110
    // §15.4.5 limits it to the fields relevant to cache validation.
    let backend = fake_object_store().await;
    let (app, etag) = stored(&backend).await;

    for method in ["GET", "HEAD"] {
        let unchanged = call(
            &app,
            signed(
                method,
                KEY,
                b"",
                &[("if-match", &etag), ("if-none-match", &etag)],
            ),
        )
        .await;
        assert_eq!(unchanged.status, StatusCode::NOT_MODIFIED, "{method}");
        assert!(unchanged.body.is_empty(), "{method}");
        assert_eq!(unchanged.header("etag").as_deref(), Some(etag.as_str()));
        assert_eq!(
            unchanged.header("last-modified").as_deref(),
            Some(STORED_AT)
        );
    }
}

#[tokio::test]
async fn the_date_conditions_are_judged_against_the_last_modified_the_backend_reported() {
    let backend = fake_object_store().await;
    let (app, etag) = stored(&backend).await;

    let answer = |header: &'static str, value: &'static str| {
        let app = app.clone();
        async move {
            call(&app, signed("GET", KEY, b"", &[(header, value)]))
                .await
                .status
        }
    };

    assert_eq!(
        answer("if-modified-since", STORED_AT).await,
        StatusCode::NOT_MODIFIED
    );
    assert_eq!(
        answer("if-modified-since", AFTER).await,
        StatusCode::NOT_MODIFIED
    );
    assert_eq!(answer("if-modified-since", BEFORE).await, StatusCode::OK);

    assert_eq!(
        answer("if-unmodified-since", STORED_AT).await,
        StatusCode::OK
    );
    assert_eq!(answer("if-unmodified-since", AFTER).await, StatusCode::OK);
    assert_eq!(
        answer("if-unmodified-since", BEFORE).await,
        StatusCode::PRECONDITION_FAILED
    );

    // RFC 9110 §13.2.2's precedence: the ETag header decides and the date beside it is
    // never consulted, so a pair that contradicts each other is served.
    let both = call(
        &app,
        signed(
            "GET",
            KEY,
            b"",
            &[("if-match", &etag), ("if-unmodified-since", BEFORE)],
        ),
    )
    .await;
    assert_eq!(both.status, StatusCode::OK);
    assert_eq!(both.body, PAYLOAD);
}

#[tokio::test]
async fn a_refusal_from_the_backend_is_not_turned_into_a_precondition_failure() {
    // The screen runs over a response that is the object or a `304`, and over nothing
    // else: a key that is not there is a `404`, and a condition stated about it does not
    // make it a `412`.
    let backend = fake_object_store().await;
    let app = gateway(&backend);

    let missing = call(
        &app,
        signed("GET", "never-written.txt", b"", &[("if-match", "\"any\"")]),
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.error_code(), "NoSuchKey");
}
