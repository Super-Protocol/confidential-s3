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

use crate::encrypted::origin::collect;
use crate::encrypted::xml::{complete_request, parse_complete_request};

/// The most of a `CompleteMultipartUpload` request this will read.
///
/// S3 allows 10 000 parts, and a part entry is an ETag, a number and a checksum — well
/// inside this. The point of the bound is that an unbounded body cannot be buffered here.
const MAX_COMPLETE_REQUEST: usize = 2 * 1024 * 1024;

/// A rewritten `CompleteMultipartUpload` body, and what now has to be said about it.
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
pub async fn without_part_checksums(body: Body) -> Result<Completion, GatewayError> {
    let bytes = collect(body, MAX_COMPLETE_REQUEST).await?;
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

#[cfg(test)]
mod tests {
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

    async fn rewrite(document: &[u8]) -> Completion {
        without_part_checksums(Body::from(document.to_vec()))
            .await
            .expect("a completion document")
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
    async fn a_document_that_is_not_a_completion_is_refused_rather_than_rewritten() {
        // The backend would answer `MalformedXML` to this anyway; saying so here means the
        // caller is not told its upload completed by a gateway that rewrote nonsense.
        assert!(without_part_checksums(Body::from("not xml at all"))
            .await
            .is_err());
        assert!(
            without_part_checksums(Body::from(
                "<CompleteMultipartUpload></CompleteMultipartUpload>"
            ))
            .await
            .is_err(),
            "a completion naming no part has nothing to complete"
        );
    }
}
