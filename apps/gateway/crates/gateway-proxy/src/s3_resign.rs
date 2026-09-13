//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/proxy/s3_resign.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: backend lookup happens before this module is reached, so it
//! takes a [`ResolvedBackend`] rather than talking to Redis; the target path is
//! *constructed* from the backend bucket and the object key instead of string-replacing
//! the bucket name inside the incoming path (the source used `replacen`, which turned
//! `/other/photos/a.jpg` into `/other/bkt-1/a.jpg` — a different object, silently — and
//! which cannot work at all for virtual-host addressing, where the path carries no
//! bucket); an `external-encrypted` bucket is refused here rather than proxied as
//! plaintext; a backend that wants virtual-host addressing gets it (the source was
//! path-style only, which AWS S3 no longer prefers); the source had no tests for the URL
//! helpers.
//!
//! What it does: strip the caller's signature, point the request at the backend's
//! bucket, re-sign with the backend's own credentials, and stream the body through.

use axum::body::Body;
use axum::response::Response;
use http::header::{CONTENT_LENGTH, TRANSFER_ENCODING};
use http::request::Parts;

use gateway_auth::sigv4::signature::{sign_s3_request, SigningParams};
use gateway_core::GatewayError;

use crate::backend::ResolvedBackend;
use crate::forwarder::forward_streaming;

/// Headers that must survive re-signing because they change how the backend decodes the
/// payload or validates it. Anything else the client sent is dropped: it was signed
/// against our signature, not the backend's.
const PRESERVED_HEADERS: &[&str] = &[
    "content-type",
    "content-encoding",
    "content-md5",
    "expect",
    "range",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
    "x-amz-decoded-content-length",
    "x-amz-sdk-checksum-algorithm",
    "x-amz-trailer",
];

/// Forward an admitted request to its bucket's backend.
///
/// `key` is the object key exactly as it arrived — still percent-encoded, because that
/// is the form the backend's own signature must cover.
pub async fn proxy_to_backend(
    parts: Parts,
    body: Body,
    backend: &ResolvedBackend,
    key: &str,
) -> Result<Response, GatewayError> {
    if !backend.is_resignable() {
        return Err(GatewayError::NotImplemented(format!(
            "bucket mode '{}' cannot be served by the re-sign data path",
            backend.mode
        )));
    }

    let method = parts.method.clone();
    let Address {
        path: new_path,
        endpoint,
    } = address(backend, key)?;

    // Presigned auth params are dropped: we authenticate to the backend with a header
    // signature, and a backend that sees both rejects the request outright.
    let query = strip_presigned_query_params(parts.uri.query().unwrap_or(""));
    let target_uri = build_target_uri(&endpoint, &new_path, &query)?;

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

    let mut response = forward_streaming(method, target_uri, headers, body).await?;
    strip_partial_response_checksums(&mut response);
    Ok(response)
}

/// Drop whole-object checksums from a `206 Partial Content` response.
///
/// A `x-amz-checksum-*` header covers the *whole* object. Garage returns it on ranged
/// reads too, and the AWS SDKs then validate the few bytes they received against the
/// checksum of the entire object and report a corrupt download — so every range GET
/// fails. S3 itself omits the header unless the range happens to be exactly one part,
/// which the gateway cannot know; omitting it means the SDK simply does not validate,
/// which is what it does against S3 for an ordinary ranged read.
fn strip_partial_response_checksums(response: &mut Response) {
    if response.status() != http::StatusCode::PARTIAL_CONTENT {
        return;
    }

    let checksum_headers: Vec<http::HeaderName> = response
        .headers()
        .keys()
        .filter(|name| name.as_str().starts_with("x-amz-checksum-"))
        .cloned()
        .collect();

    for name in checksum_headers {
        response.headers_mut().remove(&name);
    }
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

/// Where a request goes on the backend: the endpoint to send it to, and the path to ask
/// for once there.
#[derive(Debug)]
struct Address {
    endpoint: String,
    path: String,
}

/// Point the request at the backend's own bucket, in the addressing style that backend
/// wants.
///
/// Building the path rather than rewriting the incoming one is what makes virtual-host
/// addressing work on the *inbound* side — there the incoming path is the bare key — and
/// what makes it impossible for a bucket name occurring inside an object key to be
/// rewritten. The two sides are independent: a client may address the gateway either way
/// and the backend is addressed however it was registered.
fn address(backend: &ResolvedBackend, key: &str) -> Result<Address, GatewayError> {
    if backend.force_path_style {
        return Ok(Address {
            endpoint: backend.endpoint.clone(),
            path: backend_path(&backend.bucket, key),
        });
    }

    Ok(Address {
        endpoint: virtual_host_endpoint(&backend.endpoint, &backend.bucket)?,
        path: format!("/{}", key),
    })
}

/// The path the backend is asked for, path-style: always the backend's own bucket name.
fn backend_path(backend_bucket: &str, key: &str) -> String {
    if key.is_empty() {
        format!("/{}", backend_bucket)
    } else {
        format!("/{}/{}", backend_bucket, key)
    }
}

/// `https://s3.example.com` + `photos` → `https://photos.s3.example.com`.
///
/// The bucket becomes the first label of the host, which is also what the backend's
/// signature then covers — `host` is a signed header, so getting this wrong is a 403
/// rather than a wrong object.
fn virtual_host_endpoint(endpoint: &str, bucket: &str) -> Result<String, GatewayError> {
    let uri: http::Uri = endpoint
        .parse()
        .map_err(|e| GatewayError::Proxy(format!("invalid backend endpoint: {}", e)))?;
    let scheme = uri.scheme_str().unwrap_or("https");
    let authority = uri
        .authority()
        .ok_or_else(|| GatewayError::Proxy("backend endpoint has no host".into()))?;

    Ok(format!("{}://{}.{}", scheme, bucket, authority))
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
    use gateway_core::BucketMode;

    use super::*;

    fn backend(mode: BucketMode) -> ResolvedBackend {
        ResolvedBackend {
            mode,
            endpoint: "http://garage:3900".into(),
            bucket: "bkt-1".into(),
            access_key: "k".into(),
            secret_key: "s".into(),
            region: "garage".into(),
            force_path_style: true,
        }
    }

    #[test]
    fn the_target_path_is_the_backend_bucket_plus_the_key_verbatim() {
        assert_eq!(backend_path("bkt-1", "2026/a.jpg"), "/bkt-1/2026/a.jpg");
        assert_eq!(backend_path("bkt-1", ""), "/bkt-1");
        // Percent-encoding is carried through untouched: re-encoding it would change the
        // object the backend resolves, and decoding it would change the signature.
        assert_eq!(backend_path("bkt-1", "a%20b.jpg"), "/bkt-1/a%20b.jpg");
    }

    #[test]
    fn a_path_style_backend_keeps_the_bucket_in_the_path() {
        let addressed = address(&backend(BucketMode::External), "2026/a.jpg").unwrap();
        assert_eq!(addressed.endpoint, "http://garage:3900");
        assert_eq!(addressed.path, "/bkt-1/2026/a.jpg");
    }

    #[test]
    fn a_virtual_host_backend_moves_the_bucket_into_the_host() {
        // What AWS S3 prefers, and what a back storage registered with
        // force_path_style = false asks for.
        let mut aws = backend(BucketMode::External);
        aws.endpoint = "https://s3.eu-central-1.amazonaws.com".into();
        aws.bucket = "their-bucket".into();
        aws.force_path_style = false;

        let addressed = address(&aws, "2026/a.jpg").unwrap();
        assert_eq!(
            addressed.endpoint,
            "https://their-bucket.s3.eu-central-1.amazonaws.com"
        );
        // The bucket is in the host now, so the path is the bare key — and the bucket
        // root is `/`, which is what ListObjectsV2 and HeadBucket are.
        assert_eq!(addressed.path, "/2026/a.jpg");
        assert_eq!(address(&aws, "").unwrap().path, "/");

        // A port and a plain-HTTP endpoint survive.
        aws.endpoint = "http://minio.internal:9000".into();
        assert_eq!(
            address(&aws, "a.jpg").unwrap().endpoint,
            "http://their-bucket.minio.internal:9000"
        );
    }

    #[test]
    fn a_backend_endpoint_that_is_not_a_url_is_a_proxy_error_not_a_panic() {
        let mut broken = backend(BucketMode::External);
        broken.endpoint = "not a url".into();
        broken.force_path_style = false;

        assert!(matches!(
            address(&broken, "a.jpg").unwrap_err(),
            GatewayError::Proxy(_)
        ));
    }

    #[test]
    fn a_bucket_name_inside_an_object_key_cannot_be_rewritten() {
        // The source's `replacen` turned /other/photos/a.jpg into /other/bkt-1/a.jpg.
        // Constructing the path makes that failure mode unreachable.
        assert_eq!(
            backend_path("bkt-1", "other/photos/a.jpg"),
            "/bkt-1/other/photos/a.jpg"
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
            .header("range", "bytes=0-1023")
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
        // Range GET only works if the range survives re-signing (ADR-001 §6).
        assert!(names.contains(&"range"));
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

    fn parts() -> Parts {
        http::Request::builder()
            .method("GET")
            .uri("/photos/a.jpg")
            .body(())
            .unwrap()
            .into_parts()
            .0
    }

    fn response_with(status: http::StatusCode) -> Response {
        let mut response = Response::new(Body::empty());
        *response.status_mut() = status;
        response
            .headers_mut()
            .insert("x-amz-checksum-crc32", "f6pQ0w==".parse().unwrap());
        response
            .headers_mut()
            .insert("content-range", "bytes 0-99/4096".parse().unwrap());
        response
    }

    #[test]
    fn a_ranged_response_loses_the_whole_object_checksum() {
        let mut partial = response_with(http::StatusCode::PARTIAL_CONTENT);
        strip_partial_response_checksums(&mut partial);
        assert!(partial.headers().get("x-amz-checksum-crc32").is_none());
        // Everything else the backend said still stands.
        assert!(partial.headers().get("content-range").is_some());
    }

    #[test]
    fn a_whole_object_response_keeps_its_checksum() {
        let mut whole = response_with(http::StatusCode::OK);
        strip_partial_response_checksums(&mut whole);
        assert_eq!(
            whole.headers().get("x-amz-checksum-crc32").unwrap(),
            "f6pQ0w=="
        );
    }

    #[tokio::test]
    async fn an_external_encrypted_bucket_is_refused_rather_than_leaked_in_plaintext() {
        let err = proxy_to_backend(
            parts(),
            Body::empty(),
            &backend(BucketMode::ExternalEncrypted),
            "a.jpg",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, GatewayError::NotImplemented(_)), "{err:?}");
    }
}
