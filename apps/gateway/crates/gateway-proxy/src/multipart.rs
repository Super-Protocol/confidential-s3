//! What a `CompleteMultipartUpload` says about checksums, on the re-sign path (SUP-999).
//!
//! The AWS CLI v2 uploads anything over 8 MiB as a multipart, and with its default
//! `request_checksum_calculation = when_supported` it asks for a flexible checksum on the
//! whole upload. Three requests carry that intent, and the gateway answers each of them
//! itself rather than passing it on:
//!
//! - **`CreateMultipartUpload`** announces the algorithm in
//!   `x-amz-checksum-algorithm` (`CRC64NVME`, for a current CLI). That header is dropped
//!   before re-signing — see `s3_resign::CHECKSUM_DIRECTIVES` — because forwarding it
//!   makes the backend's own set of algorithms decide which uploads work. Garage knows
//!   CRC32, CRC32C, SHA1 and SHA256, so it answered `InvalidRequest: invalid checksum
//!   algorithm` and `aws s3 cp` of a real-sized file failed on every `internal` bucket.
//! - **`UploadPart`** sends that part's checksum in an `aws-chunked` trailer, which is
//!   verified against the part's own bytes and then dropped, exactly as a single
//!   `PutObject`'s is (`crate::chunked_body`). This is the check that actually covers the
//!   data, and it is the reason the ones below are redundant rather than missing.
//! - **`CompleteMultipartUpload`** restates each part's checksum in the part list, as
//!   `<ChecksumCRC64NVME>` and friends. That is what this module removes.
//!
//! ## Why removed rather than verified
//!
//! Two reasons, and the second is the one that matters.
//!
//! The value is a restatement. Every part's checksum was already checked against that
//! part's bytes as it streamed past; comparing the copy in this document against a
//! remembered value would only catch a client that contradicts itself between its own two
//! requests. Buying that would cost per-upload, cross-request state on a path that holds
//! none — `internal` and `external` keep no index — and it would not make a single byte
//! better verified.
//!
//! Leaving them in, though, is not "harmless forwarding": it hands the backend a pair of
//! requests that disagree. The algorithm was taken out of `Create`, so no backend
//! downstream has stored a part checksum, and `Complete` then asks it to confirm several.
//! Garage happens to ignore the elements, which is how this survived the first round of
//! SUP-999 — but an `external` bucket can point at a real AWS S3, which does not ignore
//! them. Removing them keeps the two requests consistent whatever the backend is, which
//! is the same rule the rest of this gateway follows: it never depends on knowing what its
//! backend supports.
//!
//! The document the backend receives is therefore one the gateway wrote, through the same
//! emitter the encrypted path uses — `encrypted::xml::complete_request` — so neither path
//! can start sending a part checksum without the other noticing.

use axum::body::Body;
use bytes::Bytes;

use gateway_auth::sigv4::signature::sha256_hex;
use gateway_core::GatewayError;

use crate::checksum::{verify_content_md5, verify_content_sha256};
use crate::encrypted::origin::collect;
use crate::encrypted::xml::{complete_request, parse_complete_request};

/// The most of a `CompleteMultipartUpload` request this will read.
///
/// S3 allows 10 000 parts, and a part entry is an ETag, a number and a checksum — well
/// inside this. The point of the bound is that an unbounded body cannot be buffered here.
const MAX_COMPLETE_REQUEST: usize = 2 * 1024 * 1024;

/// Headers that described the document the *client* sent, and so must not survive a
/// rewrite of it.
///
/// `Content-MD5` is on `s3_resign`'s preserve list and a checksum value rides its
/// open-ended rule, so both would otherwise reach the backend describing a document it
/// never receives: the MD5 earns a `BadDigest` for a request the gateway itself rewrote,
/// and a full-object `x-amz-checksum-*` with `FULL_OBJECT` asks the backend to confirm a
/// whole-object checksum for an upload it was never told the algorithm of — the same
/// contradiction the part list's checksums were removed to avoid.
///
/// The two are **not** checked the same way, because they do not describe the same thing.
/// `Content-MD5` is one of S3's common request headers and always covers the message
/// body, so it is verified against the incoming document before being dropped. An
/// `x-amz-checksum-*` on a completion is the checksum of the assembled **object** — with
/// `x-amz-checksum-type: FULL_OBJECT` or `COMPOSITE` — not of the XML, so comparing it
/// with the document would refuse every correct upload. It is dropped unchecked, and
/// deliberately: the gateway would need the whole object to recompute it, and never holds
/// one. What stands behind the object instead is per part — each part was held to its own
/// checksum against its own bytes as it streamed past, which is the check that covers the
/// data.
fn stale_after_rewrite(name: &str) -> bool {
    name == "content-md5" || name.starts_with("x-amz-checksum-")
}

/// A rewritten `CompleteMultipartUpload` body, and what now has to be said about it.
#[derive(Debug)]
pub struct Completion {
    /// The document the backend will receive.
    pub document: Bytes,
    /// `x-amz-content-sha256` for that document.
    ///
    /// The client's own hash covered the document the *client* sent, which is not the one
    /// going out — and a backend holds a request to whatever hash it was signed with.
    /// Restating it rather than falling back to `UNSIGNED-PAYLOAD` keeps the hop to the
    /// backend integrity-checked, which costs nothing for a document already in hand.
    pub payload_hash: String,
}

/// Re-emit a `CompleteMultipartUpload` body with the per-part checksums left out.
///
/// The parts keep their order and their ETags exactly as the client replayed them: it is
/// the ETags that name the parts, and the backend compares them against what it stored.
///
/// Rewriting makes the gateway the only party that ever sees the client's document, so
/// the checks the backend used to make on *that body* happen here first: the hash it was
/// signed with, and its `Content-MD5`. Skipping them would not be a behaviour change but
/// a lost integrity property — nothing downstream can check a body it is never given. An
/// `x-amz-checksum-*` is not among them; it describes the object, not this document (see
/// [`stale_after_rewrite`]).
pub async fn without_part_checksums(
    headers: &http::HeaderMap,
    body: Body,
) -> Result<Completion, GatewayError> {
    let bytes = collect(body, MAX_COMPLETE_REQUEST).await?;
    verify_content_sha256(headers, &bytes)?;
    verify_content_md5(headers, &bytes)?;
    let parts = parse_complete_request(&bytes)?;
    let document = Bytes::from(complete_request(
        parts
            .iter()
            .map(|part| (part.part_number, part.etag.as_str())),
    ));
    Ok(Completion {
        payload_hash: sha256_hex(&document),
        document,
    })
}

impl Completion {
    /// Make `headers` describe the document this carries rather than the one that arrived.
    ///
    /// The length changed, the hash the re-signature will cover changed, and the digests
    /// the client stated about its own document are now stale — all three in one place, so
    /// a future change to the rewrite cannot leave one of them behind.
    pub fn describe(&self, headers: &mut http::HeaderMap) -> Result<(), GatewayError> {
        headers.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from(self.document.len()),
        );
        headers.insert(
            "x-amz-content-sha256",
            http::HeaderValue::from_str(&self.payload_hash).map_err(|e| {
                GatewayError::Proxy(format!("invalid payload hash for a completion: {e}"))
            })?,
        );

        let stale: Vec<http::HeaderName> = headers
            .keys()
            .filter(|name| stale_after_rewrite(name.as_str()))
            .cloned()
            .collect();
        for name in stale {
            headers.remove(&name);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;

    use super::*;

    /// What the AWS CLI v2 sends, indentation and all.
    const CLI_DOCUMENT: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
    <Part>
        <ETag>0391b548254566c644afb032a87ad906</ETag>
         <PartNumber>1</PartNumber>
         <ChecksumCRC64NVME>1JqthLa+4Mg=</ChecksumCRC64NVME>
    </Part>
    <Part>
        <ETag>43f970316bfd431d64d0c2345dbd9f14</ETag>
         <PartNumber>2</PartNumber>
         <ChecksumCRC64NVME>vXGrhJurkqU=</ChecksumCRC64NVME>
    </Part>
</CompleteMultipartUpload>"#;

    fn headers(pairs: &[(&str, &str)]) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        headers
    }

    async fn rewrite(document: &[u8]) -> Completion {
        rewrite_with(&http::HeaderMap::new(), document)
            .await
            .expect("a completion document")
    }

    async fn rewrite_with(
        headers: &http::HeaderMap,
        document: &[u8],
    ) -> Result<Completion, GatewayError> {
        without_part_checksums(headers, Body::from(document.to_vec())).await
    }

    async fn rewritten(document: &[u8]) -> String {
        String::from_utf8(rewrite(document).await.document.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn the_part_checksums_the_cli_restates_do_not_reach_the_backend() {
        let out = rewritten(CLI_DOCUMENT).await;

        assert!(!out.contains("Checksum"), "{out}");
        // The parts themselves survive, in order and with the ETags that name them —
        // this is not passing by emitting an empty list.
        assert_eq!(
            out,
            concat!(
                r#"<?xml version="1.0" encoding="UTF-8"?><CompleteMultipartUpload>"#,
                "<Part><PartNumber>1</PartNumber>",
                "<ETag>0391b548254566c644afb032a87ad906</ETag></Part>",
                "<Part><PartNumber>2</PartNumber>",
                "<ETag>43f970316bfd431d64d0c2345dbd9f14</ETag></Part>",
                "</CompleteMultipartUpload>",
            )
        );
    }

    #[tokio::test]
    async fn a_quoted_etag_survives_as_the_client_replayed_it() {
        // S3 ETags are quoted, and the quotes are part of the value the backend compares.
        let out = rewritten(
            br#"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"abc-1"</ETag></Part></CompleteMultipartUpload>"#,
        )
        .await;
        assert!(out.contains("&quot;abc-1&quot;"), "{out}");
    }

    #[tokio::test]
    async fn every_algorithm_the_sdks_restate_is_removed() {
        for algorithm in ["CRC32", "CRC32C", "CRC64NVME", "SHA1", "SHA256"] {
            let document = format!(
                "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>e</ETag>\
                 <Checksum{algorithm}>dGVzdA==</Checksum{algorithm}></Part></CompleteMultipartUpload>"
            );
            let out = rewritten(document.as_bytes()).await;
            assert!(!out.contains("Checksum"), "{algorithm}: {out}");
            assert!(out.contains("<PartNumber>1</PartNumber>"), "{algorithm}");
        }
    }

    #[tokio::test]
    async fn the_payload_hash_describes_the_document_that_is_actually_sent() {
        // The one way this rewrite can go wrong without any of it looking wrong. The JS
        // SDK signs a completion with the SHA-256 of its own body; re-signing replays
        // whatever `x-amz-content-sha256` says, so a changed body with the client's hash
        // earns `Bad request: Request content hash does not match signed hash` from
        // Garage — for a request the gateway itself rewrote. The AWS CLI sends
        // `UNSIGNED-PAYLOAD` here and never notices, which is why only the SDK suite
        // caught it.
        let completion = rewrite(CLI_DOCUMENT).await;
        assert_eq!(
            completion.payload_hash,
            gateway_auth::sigv4::signature::sha256_hex(&completion.document)
        );
        // And it is not the hash of what arrived, because what arrived is not what leaves.
        assert_ne!(
            completion.payload_hash,
            gateway_auth::sigv4::signature::sha256_hex(CLI_DOCUMENT)
        );
    }

    #[tokio::test]
    async fn a_hex_payload_hash_that_does_not_describe_the_body_is_refused() {
        // Round 2 of the review, and the reason it matters: SigV4 signs the *declared*
        // hash and never compares it with the bytes, so a forwarded body was held to it
        // by the backend. A rewritten body is not forwarded — the hash that goes out is
        // the gateway's own — so if this check is not here it is nobody's.
        let mismatched = headers(&[(
            "x-amz-content-sha256",
            &gateway_auth::sigv4::signature::sha256_hex(b"some other document"),
        )]);
        let err = rewrite_with(&mismatched, CLI_DOCUMENT)
            .await
            .expect_err("a body that does not match its signed hash must be refused");
        assert_eq!(err.to_s3_error().code, "XAmzContentSHA256Mismatch");

        // The hash the client actually signed for passes, in either hex case.
        let correct = gateway_auth::sigv4::signature::sha256_hex(CLI_DOCUMENT);
        for declared in [correct.clone(), correct.to_uppercase()] {
            assert!(
                rewrite_with(
                    &headers(&[("x-amz-content-sha256", &declared)]),
                    CLI_DOCUMENT
                )
                .await
                .is_ok(),
                "{declared}"
            );
        }

        // And the literals that state no hash are held to none — `UNSIGNED-PAYLOAD` is
        // what the AWS CLI sends here.
        for literal in ["UNSIGNED-PAYLOAD", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"] {
            assert!(
                rewrite_with(&headers(&[("x-amz-content-sha256", literal)]), CLI_DOCUMENT)
                    .await
                    .is_ok(),
                "{literal}"
            );
        }
    }

    #[tokio::test]
    async fn a_stale_content_md5_is_refused_and_a_matching_one_is_not_forwarded() {
        let md5_of = |body: &[u8]| {
            use md5::Digest as _;
            base64::engine::general_purpose::STANDARD.encode(md5::Md5::digest(body))
        };

        let wrong = headers(&[("content-md5", &md5_of(b"some other document"))]);
        let err = rewrite_with(&wrong, CLI_DOCUMENT)
            .await
            .expect_err("a Content-MD5 that does not match the body must be refused");
        assert_eq!(err.to_s3_error().code, "BadDigest");

        // A correct one is verified here — and then must not reach the backend, because it
        // describes the document that arrived rather than the one being sent.
        let mut right = headers(&[("content-md5", &md5_of(CLI_DOCUMENT))]);
        let completion = rewrite_with(&right, CLI_DOCUMENT)
            .await
            .expect("a correct Content-MD5 is accepted");
        completion.describe(&mut right).unwrap();
        assert!(!right.contains_key("content-md5"));
        // And what is left describes what is actually going out.
        assert_eq!(
            right[http::header::CONTENT_LENGTH],
            completion.document.len().to_string()
        );
        assert_eq!(right["x-amz-content-sha256"], completion.payload_hash);
    }

    #[tokio::test]
    async fn a_full_object_checksum_on_a_completion_is_dropped_unchecked() {
        // The subject of this header is the *object*, not the XML — `x-amz-checksum-type`
        // says so. Comparing it with the document would refuse every correct upload, and
        // the test that used to live here only passed because it built its "correct"
        // value as the SHA-256 of the XML, which no client would ever send.
        //
        // So the value here is a CRC64NVME of bytes that are not this document, exactly
        // as a real full-object checksum is: the completion must be accepted anyway, and
        // the header must not reach a backend that was never told the algorithm.
        let full_object = {
            static CRC64NVME: crc::Crc<u64> = crc::Crc::<u64>::new(&crc::CRC_64_NVME);
            let digest = CRC64NVME.checksum(b"the assembled object, which is not this XML");
            base64::engine::general_purpose::STANDARD.encode(digest.to_be_bytes())
        };

        let mut sent = headers(&[
            ("x-amz-checksum-crc64nvme", &full_object),
            ("x-amz-checksum-type", "FULL_OBJECT"),
        ]);
        let completion = rewrite_with(&sent, CLI_DOCUMENT)
            .await
            .expect("a full-object checksum is not a claim about the XML and must not refuse it");

        completion.describe(&mut sent).unwrap();
        assert!(
            !sent
                .keys()
                .any(|name| name.as_str().starts_with("x-amz-checksum-")),
            "a whole-object claim the gateway cannot recompute must not be forwarded"
        );
    }

    #[tokio::test]
    async fn a_composite_checksum_is_left_alone_too() {
        // `COMPOSITE` is a checksum of the part checksums rather than of the bytes, and
        // just as much not a digest of this document.
        let mut sent = headers(&[
            ("x-amz-checksum-crc32", "AAAAAA=="),
            ("x-amz-checksum-type", "COMPOSITE"),
        ]);
        let completion = rewrite_with(&sent, CLI_DOCUMENT)
            .await
            .expect("a composite checksum must not refuse the completion either");
        completion.describe(&mut sent).unwrap();
        assert!(!sent
            .keys()
            .any(|name| name.as_str().starts_with("x-amz-checksum-")));
    }

    #[tokio::test]
    async fn a_document_that_is_not_a_completion_is_refused_rather_than_rewritten() {
        // The backend would answer `MalformedXML` to this anyway; saying so here means the
        // caller is not told its upload completed by a gateway that rewrote nonsense.
        assert!(rewrite_with(&http::HeaderMap::new(), b"not xml at all")
            .await
            .is_err());
        assert!(
            rewrite_with(
                &http::HeaderMap::new(),
                b"<CompleteMultipartUpload></CompleteMultipartUpload>"
            )
            .await
            .is_err(),
            "a completion naming no part has nothing to complete"
        );
    }
}
