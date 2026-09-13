//! Talking to the backend on the gateway's own behalf.
//!
//! The re-sign path forwards a request the client shaped. The encrypted path does not
//! have one to forward: it is putting *different* bytes at a *different* key, and often
//! several requests where the client made one. So it composes requests here — signed with
//! the backend's credential, exactly as [`crate::s3_resign`] signs the ones it forwards.

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use futures_util::StreamExt as _;
use http::header::CONTENT_LENGTH;
use http::StatusCode;

use gateway_auth::sigv4::signature::{sign_s3_request, SigningParams};
use gateway_core::GatewayError;
use gateway_crypto::stream::ByteStream;

use crate::addressing::{address, build_target_uri};
use crate::backend::ResolvedBackend;
use crate::forwarder::forward_streaming;

/// SHA-256 of the empty string — the payload hash of a body-less request.
pub const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The most XML the gateway will read from a backend response before deciding the
/// backend is not answering S3. Every document it reads here is a few hundred bytes.
const MAX_BACKEND_DOCUMENT: usize = 1024 * 1024;

/// One request to the backend.
pub struct OriginRequest<'a> {
    pub method: http::Method,
    /// The opaque backend key, `__swarm_encrypted/…`. Empty addresses the bucket itself.
    pub key: &'a str,
    /// Already-encoded query string, without the leading `?`.
    pub query: &'a str,
    /// Headers to sign *and* send. Anything not listed here does not reach the backend.
    pub headers: Vec<(String, String)>,
    pub body: Body,
    /// `UNSIGNED-PAYLOAD` for a streamed body: the gateway cannot hash bytes it has not
    /// buffered, and buffering an object to hash it is the thing this path avoids.
    pub payload_hash: &'a str,
    /// Required for a body: HTTP/1 needs it and S3 refuses `PutObject` without it.
    pub content_length: Option<u64>,
}

impl<'a> OriginRequest<'a> {
    pub fn new(method: http::Method, key: &'a str) -> Self {
        Self {
            method,
            key,
            query: "",
            headers: Vec::new(),
            body: Body::empty(),
            payload_hash: EMPTY_PAYLOAD_SHA256,
            content_length: None,
        }
    }

    pub fn query(mut self, query: &'a str) -> Self {
        self.query = query;
        self
    }

    pub fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_ascii_lowercase(), value.into()));
        self
    }

    /// Attach a streamed body of a known length, unsigned.
    pub fn streaming_body(mut self, body: Body, length: u64) -> Self {
        self.body = body;
        self.content_length = Some(length);
        self.payload_hash = "UNSIGNED-PAYLOAD";
        self
    }

    pub fn bytes_body(mut self, bytes: Vec<u8>) -> Self {
        self.content_length = Some(bytes.len() as u64);
        self.payload_hash = "UNSIGNED-PAYLOAD";
        self.body = Body::from(bytes);
        self
    }
}

/// Sign and send. The response comes back untouched, status and all — every caller here
/// has its own idea of which statuses mean success.
pub async fn send(
    backend: &ResolvedBackend,
    request: OriginRequest<'_>,
) -> Result<Response, GatewayError> {
    let addressed = address(backend, request.key)?;
    let target = build_target_uri(&addressed.endpoint, &addressed.path, request.query)?;
    let host = target
        .authority()
        .map(|authority| authority.as_str())
        .unwrap_or("localhost");

    let mut extra = request.headers.clone();
    if let Some(length) = request.content_length {
        // Signed as well as sent: a backend that validates the signed header set against
        // what arrived rejects a Content-Length that was not in the signature.
        extra.push(("content-length".into(), length.to_string()));
    }

    let signed = sign_s3_request(&SigningParams {
        method: request.method.as_str(),
        path: &addressed.path,
        query: request.query,
        host,
        access_key: &backend.access_key,
        secret_key: &backend.secret_key,
        region: &backend.region,
        payload_hash: request.payload_hash,
        extra_headers: &extra,
    });

    let mut headers = http::HeaderMap::new();
    for (name, value) in [
        ("host", host),
        ("x-amz-date", signed.x_amz_date.as_str()),
        ("x-amz-content-sha256", signed.x_amz_content_sha256.as_str()),
        ("authorization", signed.authorization.as_str()),
    ] {
        headers.insert(
            http::header::HeaderName::from_static(name),
            http::HeaderValue::from_str(value)
                .map_err(|e| GatewayError::Proxy(format!("invalid {} header: {}", name, e)))?,
        );
    }
    for (name, value) in &extra {
        if let (Ok(name), Ok(value)) = (
            http::header::HeaderName::from_bytes(name.as_bytes()),
            http::HeaderValue::from_str(value),
        ) {
            headers.insert(name, value);
        }
    }
    if request.content_length.is_none() {
        headers.remove(CONTENT_LENGTH);
    }

    tracing::debug!(target = %target, method = %request.method, "encrypted path: calling the backend");
    forward_streaming(request.method, target, headers, request.body).await
}

/// Send, and insist the backend was happy.
///
/// A backend failure is reported as a backend failure — never as the client's error. The
/// client asked for something legitimate; what went wrong is on the other side of us.
pub async fn send_ok(
    backend: &ResolvedBackend,
    what: &str,
    request: OriginRequest<'_>,
) -> Result<Response, GatewayError> {
    let response = send(backend, request).await?;
    if !response.status().is_success() {
        return Err(backend_refused(what, response).await);
    }
    Ok(response)
}

/// Send and read the whole response body — for the small XML documents the backend
/// answers a multipart request with, never for object content.
pub async fn send_for_document(
    backend: &ResolvedBackend,
    what: &str,
    request: OriginRequest<'_>,
) -> Result<Bytes, GatewayError> {
    let response = send_ok(backend, what, request).await?;
    collect(response.into_body(), MAX_BACKEND_DOCUMENT).await
}

/// Turn a backend's failure response into an error that says what we were doing, with
/// whatever it said, and nothing of the credentials that were used.
pub async fn backend_refused(what: &str, response: Response) -> GatewayError {
    let status = response.status();
    let detail = collect(response.into_body(), 4096)
        .await
        .ok()
        .map(|bytes| {
            String::from_utf8_lossy(&bytes)
                .chars()
                .take(512)
                .collect::<String>()
        })
        .unwrap_or_default();

    // A 404 from the backend on an object the index knows about means the two have
    // diverged; it is still the backend's answer, not the client's mistake.
    GatewayError::Backend(format!(
        "the storage backend refused {} with {}: {}",
        what, status, detail
    ))
}

/// Read a body into memory, refusing anything larger than `limit`.
pub async fn collect(body: Body, limit: usize) -> Result<Bytes, GatewayError> {
    let mut stream = body.into_data_stream();
    let mut out = Vec::new();
    while let Some(frame) = stream.next().await {
        let frame =
            frame.map_err(|e| GatewayError::Proxy(format!("reading a body failed: {}", e)))?;
        if out.len() + frame.len() > limit {
            return Err(GatewayError::InvalidRequest(format!(
                "the request body is larger than the {} bytes this operation accepts",
                limit
            )));
        }
        out.extend_from_slice(&frame);
    }
    Ok(Bytes::from(out))
}

/// A response body as a stream the crypto layer can consume.
pub fn body_stream(body: Body) -> ByteStream {
    Box::pin(
        body.into_data_stream().map(|frame| {
            frame.map_err(|e| GatewayError::Proxy(format!("the stream failed: {}", e)))
        }),
    )
}

/// True when the backend said "no such key". Used only to turn a diverged index into a
/// 404 rather than a 502.
pub fn is_not_found(status: StatusCode) -> bool {
    status == StatusCode::NOT_FOUND
}
