//! `POST /{bucket}?delete` on a plaintext bucket that has Object Lock enabled.
//!
//! Without locking, a bulk delete is forwarded like everything else: one request in, one
//! request out, the backend's `DeleteResult` returned verbatim. A lock-enabled bucket
//! cannot do that, because the answer is **per key** — ADR-002 §6 refuses a locked key
//! with an `<Error>` inside a `200` and deletes the rest, which is what an SDK removing a
//! prefix expects and what `aws s3 rm --recursive` needs in order to leave a vault's
//! locked objects standing.
//!
//! So the batch is read here, the pipeline decides each key against its lock, and:
//!
//! - **nothing refused** — the common case — the original bytes are forwarded unchanged,
//!   one request, and the backend's own document is the answer. Unchanged matters: the
//!   bytes are what the backend's re-signed payload hash is computed over, and a document
//!   rewritten only to be identical would be a second thing that can be wrong.
//! - **something refused** the batch is taken apart: one signed `DELETE` per surviving
//!   key, and the document is composed here. That costs a round trip per key, on a path
//!   that is only reached when a client tried to delete something a lock protects —
//!   rewriting the request body instead would mean re-deriving its payload hash and its
//!   `Content-MD5`, and then splicing our refusals into whatever the backend answered.
//!   Neither is worth owning for an error path.
//!
//! The encrypted mode does not come through here: there the gateway already serves each
//! delete from the index, so its batch is a loop over
//! [`crate::encrypted::index::ObjectIndex::delete_object_if_unlocked`] and nothing is
//! forwarded at all.
//!
//! ## The per-entry `<VersionId>`
//!
//! ADR-002 §2 accepts a version id on a batch's entries as it does on `DeleteObject`, and
//! `s3_resign` strips only the one in a *query* — a body's ids belong to whoever owns the
//! batch, which is this. They are validated per entry against the key's current version
//! and never forwarded: the id is minted by this deployment over what identifies the
//! stored bytes, so a backend with versioning off refuses it outright, and an `external`
//! bucket over a real versioned S3 would have it address a version of *that* bucket's
//! history — one this deployment neither records nor reports. A batch that names any
//! version therefore takes the per-key path, where the gateway composes each request
//! itself and no id reaches anybody.

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::{HeaderMap, StatusCode};

use gateway_auth::sigv4::chunked::PayloadFraming;
use gateway_core::GatewayError;

use crate::backend::ResolvedBackend;
use crate::encrypted::origin::{send, OriginRequest};
use crate::encrypted::xml::{self, DeleteOutcome, DeleteTarget};

/// The largest `DeleteObjects` request S3 accepts.
pub const MAX_DELETE_KEYS: usize = 1000;
/// A `Delete` body past this is not a real request.
const MAX_DELETE_DOCUMENT: usize = 2 * 1024 * 1024;

/// A bulk delete, read and parsed, with the bytes kept so the untouched batch can still
/// be forwarded as it arrived.
#[derive(Debug)]
pub struct ParsedBulkDelete {
    pub objects: Vec<DeleteTarget>,
    pub quiet: bool,
    pub bytes: Bytes,
    /// Whether any entry names a version — which is what makes the batch unforwardable,
    /// because the id is this deployment's and a backend has never heard of it.
    pub names_a_version: bool,
}

/// Read and parse a `Delete` document.
pub async fn read_batch(body: Body, headers: &HeaderMap) -> Result<ParsedBulkDelete, GatewayError> {
    // An `aws-chunked` body cannot be parsed as XML — it is the payload wrapped in chunk
    // framing — and decoding one here would mean re-running the chunk-signature chain
    // outside the path that owns it. No SDK sends a bulk delete that way: chunked signing
    // is for streamed uploads, and a `Delete` document is a small string the signer has
    // in hand. Refuse in terms a caller can act on rather than answer `MalformedXML` to a
    // request that is not malformed.
    if !matches!(PayloadFraming::from_headers(headers), PayloadFraming::Plain) {
        return Err(GatewayError::NotImplemented(
            "a DeleteObjects body sent as aws-chunked cannot be checked against Object Lock; \
             send the Delete document as an ordinary signed payload"
                .into(),
        ));
    }

    let bytes = crate::encrypted::origin::collect(body, MAX_DELETE_DOCUMENT).await?;
    let parsed = xml::parse_delete_request(&bytes)?;
    if parsed.objects.len() > MAX_DELETE_KEYS {
        return Err(GatewayError::MalformedXml(format!(
            "a DeleteObjects request may name at most {} objects",
            MAX_DELETE_KEYS
        )));
    }
    Ok(ParsedBulkDelete {
        names_a_version: parsed.names_a_version(),
        objects: parsed.objects,
        quiet: parsed.quiet,
        bytes,
    })
}

/// Delete one key on the backend, signed with the backend's own credential.
///
/// `Ok(())` for a key that is gone *or* was never there: S3's `DeleteObject` is
/// idempotent, and the batch form reports an absent key as deleted rather than as an
/// error. Anything else is the backend refusing or failing, which belongs in that key's
/// `<Error>` and nowhere else.
pub async fn delete_one(backend: &ResolvedBackend, key: &str) -> Result<(), GatewayError> {
    let response = send(
        backend,
        OriginRequest::new(http::Method::DELETE, &encode_key_path(key)),
    )
    .await?;
    match response.status() {
        status if status.is_success() => Ok(()),
        StatusCode::NOT_FOUND => Ok(()),
        status => Err(GatewayError::Backend(format!(
            "the backend answered {} to a delete of '{}'",
            status, key
        ))),
    }
}

/// The `DeleteResult` document, as a `200` response.
pub fn result_document(outcomes: &[DeleteOutcome], quiet: bool) -> Response {
    let mut response = Response::new(Body::from(xml::delete_result(outcomes, quiet)));
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/xml"),
    );
    response
}

/// An object key as a request path carries it.
///
/// Public because a batch's entries arrive decoded, out of an XML body, and anything that
/// asks a backend about one of them — a `HEAD` for its version id as much as the `DELETE`
/// below — has to encode it the same way.
///
/// Segment by segment, because a `/` inside a key *is* the path separator the backend
/// will read back out of it — encoding the whole key in one go turns `a/b.txt` into the
/// single object `a%2Fb.txt`. The backend's signature covers exactly the string produced
/// here, so the encoding only has to be a valid one, not any particular one.
pub fn encode_key_path(key: &str) -> String {
    key.split('/')
        .map(|segment| urlencoding::encode(segment).into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_keeps_its_separators_and_encodes_everything_else() {
        assert_eq!(
            encode_key_path("photos/2026/a b.jpg"),
            "photos/2026/a%20b.jpg"
        );
        assert_eq!(encode_key_path("ключ"), "%D0%BA%D0%BB%D1%8E%D1%87");
        // The separator survives: a key with slashes is one object at a nested path, not
        // one object whose name contains `%2F`.
        assert_eq!(encode_key_path("a/b/c"), "a/b/c");
    }

    #[tokio::test]
    async fn a_chunk_framed_batch_is_refused_rather_than_parsed_as_xml() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-content-sha256",
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD".parse().unwrap(),
        );
        let error = read_batch(
            Body::from("<Delete><Object><Key>a</Key></Object></Delete>"),
            &headers,
        )
        .await
        .expect_err("a chunk-framed delete document is refused");
        assert!(
            matches!(error, GatewayError::NotImplemented(_)),
            "{:?}",
            error
        );
    }

    #[tokio::test]
    async fn an_ordinary_batch_parses_and_keeps_its_bytes() {
        let body = "<Delete><Quiet>true</Quiet><Object><Key>a/b.txt</Key></Object></Delete>";
        let parsed = read_batch(Body::from(body), &HeaderMap::new())
            .await
            .expect("an ordinary delete document parses");
        assert_eq!(
            parsed
                .objects
                .iter()
                .map(|o| o.key.as_str())
                .collect::<Vec<_>>(),
            vec!["a/b.txt"]
        );
        assert!(!parsed.names_a_version);
        assert!(parsed.quiet);
        // The bytes are kept verbatim so an untouched batch can be forwarded as it
        // arrived, under the payload hash its own signature was computed over.
        assert_eq!(parsed.bytes, Bytes::from(body));
    }
}
