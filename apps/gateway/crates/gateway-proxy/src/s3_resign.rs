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
//! path-style only, which AWS S3 no longer prefers); an `aws-chunked` body is decoded
//! here rather than forwarded — a signed one into a signature error (SUP-125), an
//! unsigned one into Garage reading the `STREAMING-…` literal as a hex digest (SUP-999);
//! the source had no tests for the URL helpers.
//!
//! What it does: strip the caller's signature, point the request at the backend's
//! bucket, re-sign with the backend's own credentials, and stream the body through.

use axum::body::Body;
use axum::response::Response;
use http::header::CONTENT_LENGTH;
use http::request::Parts;

use gateway_auth::sigv4::chunked::{ChunkedDecoder, PayloadFraming, SignedChunkedPayload};
use gateway_auth::sigv4::signature::{sign_s3_request, SigningParams};
use gateway_core::GatewayError;

use crate::addressing::{address, build_target_uri, Address};
use crate::backend::ResolvedBackend;
use crate::checksum::TrailerDigests;
use crate::chunked_body::{decode_chunked_body, verified_empty_body, VerificationOutcome};
use crate::forwarder::forward_streaming;

/// The `x-amz-checksum-*` headers that are not a checksum *value*, and so are not
/// forwarded by the open-ended rule in [`headers_to_preserve`].
///
/// `-algorithm` names an algorithm and `-type` says whether a multipart object's checksum
/// is composite or full-object. Neither carries a digest: both ask the backend to
/// *compute and manage* checksums, which is a job this gateway has taken on — it verifies
/// a trailing checksum against the payload and drops it, because the value arrives after
/// the outbound headers are gone (SUP-999). A backend that was never given a part
/// checksum must not be asked to check one.
///
/// It is also what made `aws s3 cp` fail on a file over 8 MiB: the AWS CLI v2 announces
/// `x-amz-checksum-algorithm: CRC64NVME` on `CreateMultipartUpload`, and Garage — which
/// knows CRC32, CRC32C, SHA1 and SHA256 — answers `InvalidRequest: invalid checksum
/// algorithm`. Forwarding an algorithm name means the backend's own set of algorithms
/// decides which uploads work, which is exactly the coupling the gateway otherwise avoids.
/// The matching half of this is [`crate::multipart`], which takes the restated part
/// checksums out of the completion: having removed the algorithm, the gateway must not
/// then ask the backend to confirm checksums it was never given.
///
/// **`x-amz-checksum-mode` is deliberately not here.** It asks a `GET` or `HEAD` to
/// *report* a checksum the backend already holds, which costs nothing and loses nothing:
/// a backend with no checksum stored simply returns none. Only the two directives that
/// hand the backend a job belong in this list.
const CHECKSUM_DIRECTIVES: &[&str] = &["x-amz-checksum-algorithm", "x-amz-checksum-type"];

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
///
/// `chunked` is the chunk chain the authenticator extracted, present only for a body
/// the caller sent as signed `aws-chunked`.
pub async fn proxy_to_backend(
    parts: Parts,
    body: Body,
    backend: &ResolvedBackend,
    key: &str,
    chunked: Option<&SignedChunkedPayload>,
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

    // How the caller's payload reaches the backend: as it arrived, or decoded out of
    // its signed aws-chunked framing.
    let mut payload = Payload::prepare(&parts.headers, body, chunked)?;

    // The one payload the held-back byte cannot carry: an empty one leaves the outbound
    // body with nothing to be short of, so the backend's write is satisfied without it
    // ever being polled and a chunk chain that fails would never run. Check it here,
    // before the backend is asked to replace the caller's own object with an empty one.
    if let Some(outcome) = payload.verification.clone() {
        if decoded_content_length(&parts.headers)? == 0 {
            payload.body = verified_empty_body(payload.body, &outcome).await?;
        }
    }

    let extra_headers = headers_to_preserve(&parts.headers, payload.decoded);

    let signed = sign_s3_request(&SigningParams {
        method: method.as_str(),
        path: &new_path,
        query: &query,
        host,
        access_key: &backend.access_key,
        secret_key: &backend.secret_key,
        region: &backend.region,
        payload_hash: &payload.hash,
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

    // `Content-Length` is the one header the backend needs that the caller's own may not
    // supply: a decoded body is shorter than the framing it arrived in. Transfer-Encoding
    // never survives into `headers`, and `forward_streaming` keeps the two exclusive.
    if let Some(length) = &payload.length {
        headers.insert(CONTENT_LENGTH, length.clone());
    }

    tracing::debug!(target_uri = %target_uri, method = %method, "forwarding to backend");

    let Payload {
        body, verification, ..
    } = payload;
    // A chunk chain that fails verification aborts the outbound body, which the
    // transport reports as a broken request. The caller must hear what actually
    // happened rather than a bad gateway.
    //
    // The check after a successful response is the tail of the same rule rather than a
    // race: the body withholds its last byte until the whole chain has verified, so a
    // response to a *complete* body cannot arrive before that, and the one payload with
    // no byte to withhold was already run above. What it still catches is a body that
    // keeps talking after its chain was complete — bytes past the final chunk, which the
    // decoder rejects once the backend may already have answered.
    let failed = |outcome: &Option<VerificationOutcome>| outcome.as_ref().and_then(|o| o.take());
    let mut response = match forward_streaming(method, target_uri, headers, body).await {
        Ok(response) => response,
        Err(error) => return Err(failed(&verification).unwrap_or(error)),
    };
    if let Some(error) = failed(&verification) {
        return Err(error);
    }

    strip_partial_response_checksums(&mut response);
    Ok(response)
}

/// The body as the backend will receive it, and what the backend must be told about it.
struct Payload {
    body: Body,
    /// The `x-amz-content-sha256` the backend's signature covers.
    hash: String,
    /// `Content-Length` for the outbound request, when it is known exactly.
    length: Option<http::HeaderValue>,
    /// Whether the aws-chunked framing was terminated here rather than forwarded.
    decoded: bool,
    /// Set when the body verifies a chunk chain as it streams.
    verification: Option<VerificationOutcome>,
}

impl Payload {
    fn prepare(
        headers: &http::HeaderMap,
        body: Body,
        chunked: Option<&SignedChunkedPayload>,
    ) -> Result<Self, GatewayError> {
        // Each aws-chunked framing's decoder, with the payload length it needs — the
        // backend has to be given a `Content-Length` for the decoded body, and the only
        // alternative to the caller's own declared number is buffering the object.
        let (decoder, length) = match (PayloadFraming::from_headers(headers), chunked) {
            // Already the bytes the backend should see: a full-payload hash, or
            // UNSIGNED-PAYLOAD from a presigned PUT. Forwarded as it arrived.
            (PayloadFraming::Plain, _) => {
                return Ok(Self {
                    body,
                    hash: headers
                        .get("x-amz-content-sha256")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("UNSIGNED-PAYLOAD")
                        .to_string(),
                    // Keep the original when the client sent one; a plain body is not
                    // aws-chunked, so a decoded length it also declared is the same
                    // number.
                    length: headers
                        .get(CONTENT_LENGTH)
                        .or_else(|| headers.get("x-amz-decoded-content-length"))
                        .cloned(),
                    decoded: false,
                    verification: None,
                });
            }
            // Unsigned aws-chunked. Nothing signs these frames, so the framing *could*
            // be forwarded — and used to be, on the theory that the backend decodes it.
            // Garage does not: it reads `x-amz-content-sha256:
            // STREAMING-UNSIGNED-PAYLOAD-TRAILER` as a hex digest and refuses the
            // upload, which is the AWS CLI v2 default and so broke `aws s3 cp` on every
            // `internal` bucket (SUP-999). Deciding per backend would mean knowing what
            // each one supports, which this gateway otherwise never does — so the
            // framing ends here too, exactly as the signed form's does.
            (PayloadFraming::Unsigned { trailer }, _) => {
                let length = decoded_content_length(headers)?;
                (ChunkedDecoder::unsigned(Some(length), trailer), length)
            }
            // Signed aws-chunked: each chunk's signature is chained from the caller's
            // seed signature, which re-signing replaces — so the framing *has* to end
            // here. What the backend gets is the payload, at its decoded length, with
            // the chunk chain already verified on the way past.
            (PayloadFraming::Signed { .. }, Some(chain)) => {
                let length = decoded_content_length(headers)?;
                (chain.decoder(length), length)
            }
            // Signed aws-chunked with no chain to verify it against: only a presigned
            // request can get here, and AWS roots no chunk chain in a presigned
            // signature. Refuse it in terms the caller can act on.
            (PayloadFraming::Signed { .. }, None) => {
                return Err(GatewayError::NotImplemented(
                    "a signed aws-chunked payload (x-amz-content-sha256: \
                     STREAMING-AWS4-HMAC-SHA256-PAYLOAD) needs an Authorization header to \
                     chain its chunk signatures from; a presigned request must send its \
                     payload unsigned"
                        .into(),
                ))
            }
        };

        let (body, outcome) =
            decode_chunked_body(decoder, TrailerDigests::announced(headers), body);
        Ok(Self {
            body,
            // The gateway cannot state a payload hash it has not seen yet, and will not
            // buffer an object to compute one. Unsigned is what a presigned PUT already
            // forwards; the hop to the backend is the deployment's own, and the bytes
            // are held to the chunk chain (signed) or to the length and checksum the
            // caller declared (unsigned).
            hash: "UNSIGNED-PAYLOAD".into(),
            length: Some(length.into()),
            decoded: true,
            verification: Some(outcome),
        })
    }
}

/// The payload length an aws-chunked body declared.
///
/// Required of both framings now that both are decoded here: the backend has to be given
/// a `Content-Length` for the payload, and the only alternative to the caller's own
/// number is buffering the object to count it. A signed body's signature covers this
/// header; an unsigned body's does too, since `x-amz-decoded-content-length` is signed.
fn decoded_content_length(headers: &http::HeaderMap) -> Result<u64, GatewayError> {
    headers
        .get("x-amz-decoded-content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .ok_or_else(|| {
            GatewayError::InvalidRequest(
                "an aws-chunked payload must carry a valid x-amz-decoded-content-length".into(),
            )
        })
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

/// `Content-Encoding` with the `aws-chunked` token removed, or `None` if that was the
/// only encoding.
///
/// A client may combine the two — `aws-chunked,gzip` means gzipped content inside
/// aws-chunked framing — and the gzip still applies to the bytes we forward.
fn without_aws_chunked(value: &str) -> Option<String> {
    let rest: Vec<&str> = value
        .split(',')
        .map(str::trim)
        .filter(|token| !token.is_empty() && !token.eq_ignore_ascii_case("aws-chunked"))
        .collect();

    (!rest.is_empty()).then(|| rest.join(","))
}

/// Collect the headers that must be re-signed and forwarded verbatim.
///
/// `decoded` drops the ones that described framing this gateway has already removed:
/// forwarding them would describe a body the backend is not going to receive.
fn headers_to_preserve(headers: &http::HeaderMap, decoded: bool) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    // A checksum whose value travelled in a trailer we consumed: announcing the
    // algorithm without ever sending the value is what a backend rejects. The bytes are
    // no less verified for it — the trailer's signature was checked as part of the chain.
    let trailer_consumed = decoded && headers.contains_key("x-amz-trailer");

    for name in PRESERVED_HEADERS {
        let Some(value) = headers.get(*name).and_then(|v| v.to_str().ok()) else {
            continue;
        };
        match *name {
            "x-amz-decoded-content-length" | "x-amz-trailer" if decoded => continue,
            "x-amz-sdk-checksum-algorithm" if trailer_consumed => continue,
            "content-encoding" if decoded => {
                if let Some(rest) = without_aws_chunked(value) {
                    out.push(((*name).to_string(), rest));
                }
            }
            _ => out.push(((*name).to_string(), value.to_string())),
        }
    }

    // Checksum *values* are open-ended (`x-amz-checksum-crc32`, `-sha256`, …) and are
    // the backend's to record. The two directives that merely name an algorithm are
    // not: see `CHECKSUM_DIRECTIVES`.
    for (name, value) in headers.iter() {
        let name = name.as_str().to_ascii_lowercase();
        if name.starts_with("x-amz-checksum-") && !CHECKSUM_DIRECTIVES.contains(&name.as_str()) {
            if let Ok(value) = value.to_str() {
                out.push((name, value.to_string()));
            }
        }
    }

    out
}

/// Strip the query parameters that must not reach the backend.
///
/// Two kinds, for two reasons:
///
/// - **Presigned-URL parameters.** A proxied presigned URL still carries
///   `X-Amz-Algorithm`, `X-Amz-Credential`, `X-Amz-Signature` and friends. We re-sign with
///   header auth, and a backend that sees both forms answers "multiple authentication
///   types".
/// - **A `?versionId=` in the query.** ADR-002 §1: the version id is this gateway's, minted
///   over what identifies the stored bytes, and the pipeline has already checked that it
///   names the object's current version and made the read conditional on the ETag it was
///   checked against. Forwarding the id itself would hand a backend one from a namespace it
///   has never heard of — refused outright by a backend with versioning off, and on an
///   `external` bucket over a real versioned S3 it would address a version of *that*
///   bucket's history, which this deployment neither records nor reports.
///
///   **Only the query.** A `DeleteObjects` body's per-entry `<VersionId>` lives in a
///   document rather than a URL, and is handled where that document is read:
///   [`crate::bulk_delete`] validates it per entry against the key's current version and
///   never forwards it — an entry naming a version is enough to take the batch apart into
///   one composed request per key, so nothing here ever has such a body to strip. A
///   bucket without locking has no id of this deployment's to name, and its batch is
///   forwarded untouched.
fn strip_presigned_query_params(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }

    query
        .split('&')
        .filter(|pair| {
            let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
            !key.starts_with("x-amz-") && key != "x-id" && key != "versionid"
        })
        .collect::<Vec<_>>()
        .join("&")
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
    fn a_version_id_is_this_gateways_and_never_reaches_a_backend() {
        // ADR-002 §1: the id is minted over what identifies the stored bytes here, and
        // the pipeline has already checked it names the current version. A backend with
        // versioning off refuses it outright, and a real versioned S3 would read it as a
        // version of its own history — one this deployment neither records nor reports.
        assert_eq!(
            strip_presigned_query_params("versionId=r9Qh2v1pL0sYc8KmTbN4wXeZ"),
            ""
        );
        assert_eq!(
            strip_presigned_query_params("versionId=abc&partNumber=2"),
            "partNumber=2"
        );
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

        let preserved = headers_to_preserve(&headers, false);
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
    fn the_object_lock_headers_never_reach_the_backend() {
        // ADR-002 D3, and the requirement that replaced SUP-991's non-existent
        // "forwarding defect". `PRESERVED_HEADERS` is an allow-list and already behaves
        // correctly; this test is what keeps it behaving correctly, because the failure it
        // guards against is invisible from here. Forwarding these to a backend that is a
        // real AWS S3 bucket with Object Lock on would create a lock in *that* backend's
        // ledger — one this gateway never recorded, cannot report through `GET ?retention`
        // and cannot lift through `PUT ?retention`. Two enforcement authorities over one
        // object, disagreeing, is strictly worse than one and an honest limitation.
        //
        // Widening the allow-list for anything else — `x-amz-meta-*`, say (SUP-997) — must
        // not widen it for these.
        let mut builder = http::Request::builder().header("content-type", "image/jpeg");
        for name in gateway_core::object_lock::LOCK_REQUEST_HEADERS {
            builder = builder.header(*name, "GOVERNANCE");
        }
        let headers = builder.body(()).unwrap().into_parts().0.headers;

        for decoded in [false, true] {
            let preserved = headers_to_preserve(&headers, decoded);
            let names: Vec<&str> = preserved.iter().map(|(k, _)| k.as_str()).collect();
            // The ordinary header still survives, so this is not passing by preserving
            // nothing at all.
            assert!(names.contains(&"content-type"), "decoded={decoded}");
            for name in gateway_core::object_lock::LOCK_REQUEST_HEADERS {
                assert!(
                    !names.contains(name),
                    "{name} must be consumed by the gateway, never forwarded (decoded={decoded})"
                );
            }
        }
    }

    #[test]
    fn a_checksum_directive_is_not_forwarded_but_a_checksum_value_is() {
        // SUP-999. `aws s3 cp` of a file over 8 MiB announces
        // `x-amz-checksum-algorithm: CRC64NVME` on CreateMultipartUpload, and Garage —
        // which knows CRC32, CRC32C, SHA1 and SHA256 — refuses the request over it. The
        // gateway verifies each part's checksum itself, so the backend is never asked to.
        let headers = http::Request::builder()
            .header("x-amz-checksum-algorithm", "CRC64NVME")
            .header("x-amz-checksum-type", "FULL_OBJECT")
            .header("x-amz-checksum-crc32", "rfPzYw==")
            .header("x-amz-checksum-mode", "ENABLED")
            .body(())
            .unwrap()
            .into_parts()
            .0
            .headers;

        let names: Vec<String> = headers_to_preserve(&headers, false)
            .into_iter()
            .map(|(k, _)| k)
            .collect();

        assert!(!names.iter().any(|n| n == "x-amz-checksum-algorithm"));
        assert!(!names.iter().any(|n| n == "x-amz-checksum-type"));
        // A digest the client computed is still the backend's to record…
        assert!(names.iter().any(|n| n == "x-amz-checksum-crc32"));
        // …and asking a read to report one the backend already holds costs nothing.
        assert!(names.iter().any(|n| n == "x-amz-checksum-mode"));
    }

    #[test]
    fn a_lock_header_is_not_mistaken_for_a_checksum_header() {
        // The one open-ended rule in the allow-list is `x-amz-checksum-*`. A name that
        // merely starts with `x-amz-` must not ride in on it.
        let headers = http::Request::builder()
            .header("x-amz-object-lock-mode", "COMPLIANCE")
            .header("x-amz-checksum-sha256", "abc=")
            .body(())
            .unwrap()
            .into_parts()
            .0
            .headers;
        let names: Vec<String> = headers_to_preserve(&headers, false)
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert!(names.iter().any(|name| name == "x-amz-checksum-sha256"));
        assert!(!names
            .iter()
            .any(|name| name.starts_with("x-amz-object-lock")));
    }

    /// What the AWS CLI v2 puts on a default `aws s3 cp`: unsigned `aws-chunked`
    /// framing, the payload length beside it, and the CRC32 promised in a trailer.
    fn cli_upload_headers() -> http::HeaderMap {
        http::Request::builder()
            .header("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER")
            .header("content-encoding", "aws-chunked")
            .header("content-length", "120")
            .header("x-amz-decoded-content-length", "9")
            .header("x-amz-sdk-checksum-algorithm", "CRC32")
            .header("x-amz-trailer", "x-amz-checksum-crc32")
            .body(())
            .unwrap()
            .into_parts()
            .0
            .headers
    }

    #[test]
    fn the_cli_default_upload_is_decoded_here_rather_than_forwarded() {
        // SUP-999. Forwarding the framing meant forwarding the literal
        // `STREAMING-UNSIGNED-PAYLOAD-TRAILER` as the payload hash, and Garage — the
        // engine behind every `internal` bucket — reads that as a malformed hex digest
        // and refuses the upload. The decoder was already here for the signed form; what
        // was missing was using it for this one.
        let payload = Payload::prepare(&cli_upload_headers(), Body::empty(), None).unwrap();

        assert!(payload.decoded, "the framing must end at the gateway");
        assert_eq!(payload.hash, "UNSIGNED-PAYLOAD");
        // The backend is told the payload's length, not the wire length of its framing.
        assert_eq!(payload.length.unwrap(), "9");
        assert!(payload.verification.is_some());
    }

    #[test]
    fn the_headers_that_described_the_framing_do_not_outlive_it() {
        // A backend told to expect `aws-chunked` frames, or a trailing checksum whose
        // value was consumed here, is a backend that refuses the request or records a
        // promise nothing kept.
        let preserved = headers_to_preserve(&cli_upload_headers(), true);
        let names: Vec<&str> = preserved.iter().map(|(k, _)| k.as_str()).collect();

        assert!(!names.contains(&"content-encoding"));
        assert!(!names.contains(&"x-amz-decoded-content-length"));
        assert!(!names.contains(&"x-amz-trailer"));
        assert!(!names.contains(&"x-amz-sdk-checksum-algorithm"));
    }

    #[test]
    fn an_aws_chunked_body_that_declares_no_payload_length_is_refused_in_words() {
        // Both framings are decoded now, and the backend has to be given a
        // `Content-Length` for the decoded body — which leaves the caller's own declared
        // number as the only source that does not mean buffering the object.
        let headers = http::Request::builder()
            .header("content-encoding", "aws-chunked")
            .body(())
            .unwrap()
            .into_parts()
            .0
            .headers;

        let Err(error) = Payload::prepare(&headers, Body::empty(), None) else {
            panic!("an aws-chunked body with no declared payload length must be refused");
        };
        assert_eq!(error.to_s3_error().code, "InvalidRequest");
    }

    #[test]
    fn a_plain_body_is_still_forwarded_as_it_arrived() {
        // The hash the client computed over the whole payload is the backend's to check,
        // and there is no framing in the way of it.
        let hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let headers = http::Request::builder()
            .header("x-amz-content-sha256", hash)
            .header("content-length", "9")
            .body(())
            .unwrap()
            .into_parts()
            .0
            .headers;

        let payload = Payload::prepare(&headers, Body::empty(), None).unwrap();
        assert!(!payload.decoded);
        assert_eq!(payload.hash, hash);
        assert_eq!(payload.length.unwrap(), "9");
        assert!(payload.verification.is_none());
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
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, GatewayError::NotImplemented(_)), "{err:?}");
    }

    /// A chunk chain root, built the way the authenticator builds one.
    fn chain() -> SignedChunkedPayload {
        use gateway_auth::sigv4::parser::S3Request;
        use gateway_auth::sigv4::signature::{derive_secret_key, sign_s3_request, SigningParams};

        let access_key = gateway_auth::AccessKeyPayload::plain("sa-1").encode();
        let secret = derive_secret_key(&access_key, "salt");
        let signed = sign_s3_request(&SigningParams {
            method: "PUT",
            path: "/photos/a.jpg",
            query: "",
            host: "s3.confidential.local",
            access_key: &access_key,
            secret_key: &secret,
            region: "us-east-1",
            payload_hash: "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
            extra_headers: &[],
        });
        let parts = http::Request::builder()
            .method("PUT")
            .uri("/photos/a.jpg")
            .header("host", "s3.confidential.local")
            .header("x-amz-date", &signed.x_amz_date)
            .header("x-amz-content-sha256", &signed.x_amz_content_sha256)
            .header("authorization", &signed.authorization)
            .body(())
            .unwrap()
            .into_parts()
            .0;

        SignedChunkedPayload::detect(&parts, &S3Request::parse(&parts, &[]).unwrap(), &secret)
            .expect("a signed chunked payload")
    }

    /// The headers a signed aws-chunked `PutObject` arrives with.
    fn chunked_headers(trailer: bool) -> http::HeaderMap {
        let mut builder = http::Request::builder()
            .header("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
            .header("content-encoding", "aws-chunked")
            .header("content-length", "4096")
            .header("x-amz-decoded-content-length", "3000")
            .header("content-type", "image/jpeg");
        if trailer {
            builder = builder
                .header("x-amz-trailer", "x-amz-checksum-crc32")
                .header("x-amz-sdk-checksum-algorithm", "CRC32");
        }
        builder.body(()).unwrap().into_parts().0.headers
    }

    #[test]
    fn decoding_a_body_drops_the_headers_that_described_its_framing() {
        let headers = chunked_headers(false);
        let names = |decoded| -> Vec<String> {
            headers_to_preserve(&headers, decoded)
                .into_iter()
                .map(|(name, _)| name)
                .collect()
        };

        // Forwarded as sent, the framing headers are exactly what the backend needs.
        assert!(names(false).contains(&"x-amz-decoded-content-length".to_string()));

        // Decoded here, they describe a body the backend will never see: the decoded
        // length would contradict Content-Length, and `aws-chunked` would have it look
        // for framing that is gone.
        let decoded = headers_to_preserve(&headers, true);
        let names: Vec<&str> = decoded.iter().map(|(name, _)| name.as_str()).collect();
        assert!(!names.contains(&"x-amz-decoded-content-length"));
        assert!(!names.contains(&"content-encoding"));
        // Anything that describes the payload itself still stands.
        assert!(names.contains(&"content-type"));
    }

    #[test]
    fn a_checksum_that_travelled_in_a_consumed_trailer_is_not_announced_to_the_backend() {
        let decoded = headers_to_preserve(&chunked_headers(true), true);
        let names: Vec<&str> = decoded.iter().map(|(name, _)| name.as_str()).collect();

        assert!(!names.contains(&"x-amz-trailer"));
        assert!(!names.contains(&"x-amz-sdk-checksum-algorithm"));
    }

    #[test]
    fn a_checksum_the_client_sent_as_a_header_survives_decoding() {
        // No trailer: the checksum covers the decoded payload and arrived up front, so
        // the backend can still verify it.
        let mut headers = chunked_headers(false);
        headers.insert("x-amz-checksum-crc32", "wdBDMA==".parse().unwrap());
        headers.insert("x-amz-sdk-checksum-algorithm", "CRC32".parse().unwrap());

        let decoded = headers_to_preserve(&headers, true);
        let names: Vec<&str> = decoded.iter().map(|(name, _)| name.as_str()).collect();
        assert!(names.contains(&"x-amz-checksum-crc32"));
        assert!(names.contains(&"x-amz-sdk-checksum-algorithm"));
    }

    #[test]
    fn an_encoding_that_is_not_just_framing_survives_decoding() {
        assert_eq!(without_aws_chunked("aws-chunked"), None);
        // gzip applies to the payload inside the framing, so it still applies to the
        // bytes the backend receives.
        assert_eq!(
            without_aws_chunked("aws-chunked,gzip").as_deref(),
            Some("gzip")
        );
        assert_eq!(
            without_aws_chunked("gzip, AWS-CHUNKED").as_deref(),
            Some("gzip")
        );
    }

    #[test]
    fn a_decoded_payload_is_forwarded_at_its_decoded_length_and_unsigned() {
        // The gateway has not seen the bytes yet, so it cannot state their hash; what it
        // can state exactly is how many of them there are.
        let payload = Payload::prepare(&chunked_headers(false), Body::empty(), Some(&chain()))
            .expect("a decodable payload");

        assert!(payload.decoded);
        assert_eq!(payload.hash, "UNSIGNED-PAYLOAD");
        assert_eq!(payload.length.unwrap(), "3000");
        assert!(payload.verification.is_some());
    }

    #[test]
    fn a_signed_chunked_payload_with_no_chain_to_verify_it_is_refused_deliberately() {
        // Only a presigned request reaches this: its signature lives in the query
        // string and roots no chunk chain. Before SUP-125 the body went to the backend
        // and came back as the backend's own opaque signature error.
        let Err(err) = Payload::prepare(&chunked_headers(false), Body::empty(), None) else {
            panic!("a signed chunked payload with no chain must not be forwarded");
        };

        assert!(matches!(err, GatewayError::NotImplemented(_)), "{err:?}");
        let message = err.to_s3_error().message;
        assert!(
            message.contains("STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
            "{message}"
        );
    }

    #[test]
    fn a_signed_chunked_payload_that_will_not_say_how_long_it_is_cannot_be_decoded() {
        let mut headers = chunked_headers(false);
        headers.remove("x-amz-decoded-content-length");

        let Err(err) = Payload::prepare(&headers, Body::empty(), Some(&chain())) else {
            panic!("a body of unknown decoded length must not be forwarded");
        };
        assert!(matches!(err, GatewayError::InvalidRequest(_)), "{err:?}");
    }
}
