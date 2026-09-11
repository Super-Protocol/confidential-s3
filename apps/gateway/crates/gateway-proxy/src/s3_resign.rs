//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/proxy/s3_resign.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: backend lookup goes through [`BackendResolver`] instead of
//! Redis, and the local/external split collapses into one path because a
//! [`ResolvedBackend`] already carries its endpoint and credentials; an
//! `external-encrypted` bucket is refused here rather than silently proxied as
//! plaintext; the source had no tests for the URL-rewriting helpers.
//!
//! What it does: strip the caller's signature, rewrite the bucket name in the path,
//! re-sign with the backend's own credentials, and stream the body through.

use std::sync::Arc;

use axum::body::Body;
use axum::response::Response;
use http::header::{CONTENT_LENGTH, TRANSFER_ENCODING};
use http::request::Parts;

use gateway_auth::sigv4::signature::{sign_s3_request, SigningParams};
use gateway_core::{GatewayError, NormalizedRequest};

use crate::backend::{BackendResolver, ResolvedBackend};
use crate::forwarder::forward_streaming;

/// Headers that must survive re-signing because they change how the backend decodes the
/// payload or validates it. Anything else the client sent is dropped: it was signed
/// against our signature, not the backend's.
const PRESERVED_HEADERS: &[&str] = &[
    "content-type",
    "content-encoding",
    "content-md5",
    "expect",
    "x-amz-decoded-content-length",
    "x-amz-sdk-checksum-algorithm",
    "x-amz-trailer",
];

/// S3 re-sign proxy.
pub struct S3ResignProxy {
    backends: Arc<dyn BackendResolver>,
}

impl S3ResignProxy {
    pub fn new(backends: Arc<dyn BackendResolver>) -> Self {
        Self { backends }
    }

    /// Forward an admitted request to its bucket's backend.
    pub async fn proxy(
        &self,
        parts: Parts,
        body: Body,
        normalized: &NormalizedRequest,
    ) -> Result<Response, GatewayError> {
        let bucket_id = normalized
            .metadata
            .get("bucket_id")
            .ok_or_else(|| GatewayError::Proxy("missing bucket_id in metadata".into()))?;
        let bucket_name = normalized
            .metadata
            .get("bucket_name")
            .ok_or_else(|| GatewayError::Proxy("missing bucket_name in metadata".into()))?;

        let backend = self.backends.resolve_backend(bucket_id).await?;

        if !backend.is_resignable() {
            return Err(GatewayError::Backend(format!(
                "bucket {} is external-encrypted; the re-sign path cannot serve it",
                bucket_name
            )));
        }

        resign_and_forward(parts, body, bucket_name, &backend).await
    }
}

/// Rewrite the bucket, re-sign with the backend's credentials, forward.
async fn resign_and_forward(
    parts: Parts,
    body: Body,
    original_bucket: &str,
    backend: &ResolvedBackend,
) -> Result<Response, GatewayError> {
    let method = parts.method.clone();

    let new_path = rewrite_bucket_in_path(parts.uri.path(), original_bucket, &backend.bucket);

    // Presigned auth params are dropped: we authenticate to the backend with a header
    // signature, and a backend that sees both rejects the request outright.
    let query = strip_presigned_query_params(parts.uri.query().unwrap_or(""));
    let target_uri = build_target_uri(&backend.endpoint, &new_path, &query)?;

    let host = target_uri
        .authority()
        .map(|a| a.as_str())
        .unwrap_or("localhost");

    let payload_hash = parts
        .headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("UNSIGNED-PAYLOAD");

    let extra_headers = headers_to_preserve(&parts.headers);

    let signed = sign_s3_request(&SigningParams {
        method: method.as_str(),
        path: &new_path,
        query: &query,
        host,
        access_key: &backend.access_key,
        secret_key: &backend.secret_key,
        region: &backend.region,
        payload_hash,
        extra_headers: &extra_headers,
    });

    let mut headers = http::HeaderMap::new();
    for (name, value) in [
        ("host", host),
        ("x-amz-date", signed.x_amz_date.as_str()),
        ("x-amz-content-sha256", signed.x_amz_content_sha256.as_str()),
        ("authorization", signed.authorization.as_str()),
    ] {
        let value = http::HeaderValue::from_str(value)
            .map_err(|e| GatewayError::Proxy(format!("invalid {} header: {}", name, e)))?;
        headers.insert(http::header::HeaderName::from_static(name), value);
    }

    // Forward exactly the headers that went into the signature — no more, no less.
    for (k, v) in &extra_headers {
        if let (Ok(name), Ok(value)) = (
            http::header::HeaderName::from_bytes(k.as_bytes()),
            http::HeaderValue::from_str(v),
        ) {
            headers.insert(name, value);
        }
    }

    // Content-Length handling:
    // - keep the original when the client sent one;
    // - otherwise fall back to the decoded length, but only for payloads that are not
    //   aws-chunked — for those the wire length is larger than the decoded length.
    if let Some(cl) = parts.headers.get(CONTENT_LENGTH) {
        headers.insert(CONTENT_LENGTH, cl.clone());
    } else if let Some(decoded_len) = parts.headers.get("x-amz-decoded-content-length") {
        if !is_aws_chunked(&parts.headers) {
            headers.insert(CONTENT_LENGTH, decoded_len.clone());
            headers.remove(TRANSFER_ENCODING);
        }
    }

    tracing::debug!(target_uri = %target_uri, method = %method, "forwarding to backend");

    forward_streaming(method, target_uri, headers, body).await
}

fn is_aws_chunked(headers: &http::HeaderMap) -> bool {
    headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|enc| enc.to_ascii_lowercase().contains("aws-chunked"))
}

/// Collect the headers that must be re-signed and forwarded verbatim.
fn headers_to_preserve(headers: &http::HeaderMap) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();

    for name in PRESERVED_HEADERS {
        if let Some(value) = headers.get(*name).and_then(|v| v.to_str().ok()) {
            out.push(((*name).to_string(), value.to_string()));
        }
    }

    // Checksum headers are open-ended (`x-amz-checksum-crc32`, `-sha256`, …).
    for (name, value) in headers.iter() {
        let name = name.as_str().to_ascii_lowercase();
        if name.starts_with("x-amz-checksum-") {
            if let Ok(value) = value.to_str() {
                out.push((name, value.to_string()));
            }
        }
    }

    out
}

/// Rewrite the bucket name in the path: `/original/key` → `/target/key`.
fn rewrite_bucket_in_path(path: &str, original_bucket: &str, target_bucket: &str) -> String {
    let prefix = format!("/{}/", original_bucket);
    let prefix_bare = format!("/{}", original_bucket);

    if let Some(rest) = path.strip_prefix(&prefix) {
        format!("/{}/{}", target_bucket, rest)
    } else if path == prefix_bare {
        format!("/{}", target_bucket)
    } else {
        // Not a path-style URL for this bucket — leave it alone rather than
        // string-replacing the bucket name out of the middle of an object key.
        path.to_string()
    }
}

/// Strip S3 presigned-URL query parameters.
///
/// A proxied presigned URL still carries `X-Amz-Algorithm`, `X-Amz-Credential`,
/// `X-Amz-Signature` and friends. We re-sign with header auth, and a backend that sees
/// both forms answers "multiple authentication types".
fn strip_presigned_query_params(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }

    query
        .split('&')
        .filter(|pair| {
            let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
            !key.starts_with("x-amz-") && key != "x-id"
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Build the full target URI from endpoint + path + query.
fn build_target_uri(endpoint: &str, path: &str, query: &str) -> Result<http::Uri, GatewayError> {
    let base = endpoint.trim_end_matches('/');
    let uri_str = if query.is_empty() {
        format!("{}{}", base, path)
    } else {
        format!("{}{}?{}", base, path, query)
    };
    uri_str
        .parse()
        .map_err(|e| GatewayError::Proxy(format!("invalid target URI '{}': {}", uri_str, e)))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use gateway_core::PolicyAction;

    use crate::backend::{BucketMode, InMemoryBackendResolver};

    use super::*;

    #[test]
    fn rewrites_the_bucket_and_keeps_the_key() {
        assert_eq!(
            rewrite_bucket_in_path("/photos/2026/a.jpg", "photos", "bkt-1"),
            "/bkt-1/2026/a.jpg"
        );
        assert_eq!(
            rewrite_bucket_in_path("/photos", "photos", "bkt-1"),
            "/bkt-1"
        );
        assert_eq!(
            rewrite_bucket_in_path("/photos/", "photos", "bkt-1"),
            "/bkt-1/"
        );
    }

    #[test]
    fn a_bucket_name_inside_an_object_key_is_not_rewritten() {
        // The source fell back to `replacen`, which turned /other/photos/a.jpg into
        // /other/bkt-1/a.jpg — the wrong object, silently.
        assert_eq!(
            rewrite_bucket_in_path("/other/photos/a.jpg", "photos", "bkt-1"),
            "/other/photos/a.jpg"
        );
        assert_eq!(
            rewrite_bucket_in_path("/photos-archive/a.jpg", "photos", "bkt-1"),
            "/photos-archive/a.jpg"
        );
    }

    #[test]
    fn presigned_auth_params_are_stripped_and_s3_subresources_survive() {
        let query = "X-Amz-Algorithm=AWS4-HMAC-SHA256&uploadId=abc&X-Amz-Signature=sig&partNumber=2&x-id=PutObject";
        assert_eq!(
            strip_presigned_query_params(query),
            "uploadId=abc&partNumber=2"
        );
        assert_eq!(strip_presigned_query_params(""), "");
        assert_eq!(strip_presigned_query_params("uploads"), "uploads");
    }

    #[test]
    fn stripping_is_case_insensitive() {
        assert_eq!(
            strip_presigned_query_params("x-amz-signature=sig&list-type=2"),
            "list-type=2"
        );
    }

    #[test]
    fn target_uris_are_built_from_endpoint_path_and_query() {
        assert_eq!(
            build_target_uri("http://garage:3900/", "/bkt-1/a.jpg", "")
                .unwrap()
                .to_string(),
            "http://garage:3900/bkt-1/a.jpg"
        );
        assert_eq!(
            build_target_uri("https://s3.example.com", "/bkt-1", "list-type=2")
                .unwrap()
                .to_string(),
            "https://s3.example.com/bkt-1?list-type=2"
        );
        assert!(build_target_uri("not a url", "/x", "").is_err());
    }

    #[test]
    fn only_body_affecting_headers_are_carried_into_the_new_signature() {
        let headers = http::Request::builder()
            .header("content-type", "image/jpeg")
            .header("x-amz-checksum-crc32", "abc=")
            .header("authorization", "AWS4-HMAC-SHA256 Credential=client/...")
            .header("x-amz-date", "20260228T153000Z")
            .header("user-agent", "aws-sdk-go/1.0")
            .body(())
            .unwrap()
            .into_parts()
            .0
            .headers;

        let preserved = headers_to_preserve(&headers);
        let names: Vec<&str> = preserved.iter().map(|(k, _)| k.as_str()).collect();

        assert!(names.contains(&"content-type"));
        assert!(names.contains(&"x-amz-checksum-crc32"));
        // The client's own credential must never be replayed to the backend.
        assert!(!names.contains(&"authorization"));
        assert!(!names.contains(&"x-amz-date"));
        assert!(!names.contains(&"user-agent"));
    }

    #[test]
    fn aws_chunked_payloads_are_recognised() {
        let with = http::Request::builder()
            .header("content-encoding", "aws-chunked")
            .body(())
            .unwrap()
            .into_parts()
            .0
            .headers;
        assert!(is_aws_chunked(&with));

        let without = http::Request::builder()
            .header("content-encoding", "gzip")
            .body(())
            .unwrap()
            .into_parts()
            .0
            .headers;
        assert!(!is_aws_chunked(&without));
        assert!(!is_aws_chunked(&http::HeaderMap::new()));
    }

    fn normalized(bucket_name: &str, bucket_id: &str) -> NormalizedRequest {
        NormalizedRequest {
            subject: "sa-1".into(),
            object: format!("/s3/{}/a.jpg", bucket_id),
            action: PolicyAction::Read,
            evidence: None,
            metadata: HashMap::from([
                ("bucket_name".into(), bucket_name.to_string()),
                ("bucket_id".into(), bucket_id.to_string()),
            ]),
        }
    }

    fn parts() -> Parts {
        http::Request::builder()
            .method("GET")
            .uri("/photos/a.jpg")
            .body(())
            .unwrap()
            .into_parts()
            .0
    }

    #[tokio::test]
    async fn an_external_encrypted_bucket_is_refused_rather_than_leaked_in_plaintext() {
        let proxy = S3ResignProxy::new(Arc::new(InMemoryBackendResolver::new().with_backend(
            "bkt-1",
            ResolvedBackend {
                mode: BucketMode::ExternalEncrypted,
                endpoint: "https://s3.example.com".into(),
                bucket: "real".into(),
                access_key: "k".into(),
                secret_key: "s".into(),
                region: "us-east-1".into(),
            },
        )));

        let err = proxy
            .proxy(parts(), Body::empty(), &normalized("photos", "bkt-1"))
            .await
            .unwrap_err();
        assert!(matches!(err, GatewayError::Backend(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn a_request_without_routing_metadata_is_a_proxy_error() {
        let proxy = S3ResignProxy::new(Arc::new(InMemoryBackendResolver::new()));
        let mut normalized = normalized("photos", "bkt-1");
        normalized.metadata.remove("bucket_id");

        assert!(matches!(
            proxy.proxy(parts(), Body::empty(), &normalized).await,
            Err(GatewayError::Proxy(_))
        ));
    }
}
