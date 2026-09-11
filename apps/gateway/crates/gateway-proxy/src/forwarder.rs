//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/proxy/forwarder.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: the hyper client is built once and reused. The source built
//! a fresh `Client` — and therefore a fresh connection pool and TLS config — on every
//! forwarded request, which cost a TCP and TLS handshake per object operation.

use std::sync::OnceLock;

use axum::body::Body;
use axum::response::Response;
use http::header::{CONTENT_LENGTH, TRANSFER_ENCODING};
use http::uri::Uri;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

use gateway_core::GatewayError;

use crate::exact_len_body::ExactLenBody;

type HttpsClient = Client<HttpsConnector<HttpConnector>, Body>;

fn client() -> &'static HttpsClient {
    static CLIENT: OnceLock<HttpsClient> = OnceLock::new();
    CLIENT.get_or_init(|| {
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        let https = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(http);
        Client::builder(TokioExecutor::new()).build(https)
    })
}

/// Send the request to the target endpoint and stream the response body back without
/// buffering it.
pub async fn forward_streaming(
    method: http::Method,
    uri: Uri,
    mut headers: http::HeaderMap,
    body: Body,
) -> Result<Response, GatewayError> {
    // S3 `UploadPart` / `PutObject` require `Content-Length` on HTTP/1. Hyper falls back
    // to `Transfer-Encoding: chunked` when the body has no exact `size_hint`, which drops
    // `Content-Length` on the wire even if we copied the header — and the backend then
    // answers MissingContentLength. When the inbound request has a valid Content-Length,
    // wrap the body with an exact size hint and strip Transfer-Encoding (mutually
    // exclusive with it).
    let body = match headers.get(CONTENT_LENGTH) {
        Some(cl) => {
            let len: u64 = cl
                .to_str()
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| GatewayError::Proxy("invalid Content-Length header".into()))?;
            headers.remove(TRANSFER_ENCODING);
            Body::new(ExactLenBody::new(body, len))
        }
        None => body,
    };

    let mut request = http::Request::builder()
        .method(method)
        .uri(uri)
        .body(body)
        .map_err(|e| GatewayError::Proxy(format!("failed to build request: {}", e)))?;
    *request.headers_mut() = headers;

    let response = client()
        .request(request)
        .await
        .map_err(|e| GatewayError::Proxy(format!("upstream request failed: {}", e)))?;

    let (parts, body) = response.into_parts();
    Ok(Response::from_parts(parts, Body::new(body)))
}
