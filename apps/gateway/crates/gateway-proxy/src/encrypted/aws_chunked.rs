//! Getting the client's plaintext out of the body it actually sent.
//!
//! The re-sign path forwards a plain or unsigned-chunked body and lets the backend
//! decode it. An encrypted bucket cannot — it has to seal the *plaintext*, so it has to
//! know where the plaintext is inside the frames the SDK wrapped it in.
//!
//! Neither the framing nor the hold-back is written here. [`gateway_auth::sigv4::chunked`]
//! owns one decoder for both data paths, and [`crate::chunked_body`] owns the rule about
//! when a decoded byte may leave; this module is the encrypted bucket's own policy —
//! which framings it accepts, where the plaintext length comes from, and which of the
//! two decoders each framing gets.
//!
//! Four forms arrive in practice, named by `x-amz-content-sha256`:
//!
//! - a plain body (a full payload hash, or `UNSIGNED-PAYLOAD` from a presigned PUT) —
//!   the body is the plaintext;
//! - **`STREAMING-UNSIGNED-PAYLOAD[-TRAILER]`** — `aws-chunked` framing, with the
//!   checksum in a trailer in the `-TRAILER` form. The AWS CLI v2 default, and the
//!   default for a streaming `PutObject` from the JS SDK v3. There is no chain to verify,
//!   so the decoder strips the framing, holds the payload to the length the caller
//!   declared, and holds a trailing `x-amz-checksum-*` to the payload itself (SUP-999);
//! - **`STREAMING-AWS4-HMAC-SHA256-PAYLOAD[-TRAILER]`** — `aws-chunked` framing where
//!   every frame carries a signature chained from the client's seed. The AWS Java SDK's
//!   default `PutObject` over plain HTTP. The chain is verified against the caller's own
//!   key, and the object is not complete on the backend until it has verified to its end
//!   (SUP-129);
//! - the same, on a **presigned** request, where AWS roots no chunk chain in the
//!   query-string signature and there is therefore nothing to verify the frames against.
//!   Refused, in terms the caller can act on.
//!
//! ## Why the hold-back matters more here than on the re-sign path
//!
//! An encrypted `PutObject` becomes *visible* when the index row lands, which is after
//! the backend's write returns. That ordering already covers the honest failure: a
//! plaintext stream that breaks leaves the backend's PUT short, so nothing is stored and
//! nothing is indexed.
//!
//! It does not cover the adversarial one. The peer chooses where its writes land: flush
//! every plaintext byte, then send a tail that fails. Without a hold-back the sealed
//! length derived from `x-amz-decoded-content-length` would already be satisfied, the
//! backend's write would return, and the index row would be written — a visible object,
//! sealed under the bucket's key and recorded as this tenant's data, whose chunk chain
//! never verified. `UploadPart` has the same shape one level down: a part that seals
//! completely before its tail fails would be recorded against a slot and could then be
//! named by `CompleteMultipartUpload`.
//!
//! Holding the last plaintext byte back closes that. One plaintext byte short is at
//! least one sealed chunk short, so the backend's write cannot complete, so
//! [`EncryptedGateway::seal_to_backend`](crate::encrypted::EncryptedGateway) fails and
//! no row is ever written.

use axum::body::Body;
use http::request::Parts;

use gateway_auth::sigv4::chunked::{ChunkedDecoder, PayloadFraming, SignedChunkedPayload};
use gateway_core::GatewayError;
use gateway_crypto::stream::ByteStream;

use crate::checksum::TrailerDigests;
use crate::chunked_body::{decode_chunked_stream, VerificationOutcome};

use super::origin::body_stream;

/// The request body as the sealing layer will read it.
pub(crate) struct Plaintext {
    /// The payload, with any framing already stripped.
    pub stream: ByteStream,
    /// How long the payload is, which is what the backend's write is signed for.
    pub len: u64,
    /// Where a failure that aborted `stream` recorded itself, for framings that check
    /// anything. Read it before reporting a backend error: the caller's own body is the
    /// likelier culprit, and the transport error says nothing about why.
    pub verification: Option<VerificationOutcome>,
}

/// Read the plaintext out of whatever framing the client used.
///
/// `chunked` is the chunk chain the authenticator extracted, present only for a body the
/// caller sent as signed `aws-chunked` under an `Authorization` header.
pub(crate) fn plaintext_of(
    parts: &Parts,
    chunked: Option<&SignedChunkedPayload>,
    body: Body,
) -> Result<Plaintext, GatewayError> {
    let framing = PayloadFraming::from_headers(&parts.headers);
    let len = declared_length(&parts.headers, framing)?;
    let raw = body_stream(body);

    let decoder = match (framing, chunked) {
        // The body is the payload already.
        (PayloadFraming::Plain, _) => {
            return Ok(Plaintext {
                stream: raw,
                len,
                verification: None,
            })
        }
        // Framing with nothing signed over it: strip it, hold the payload to the length
        // the caller declared, and hold a trailing checksum to the payload.
        (PayloadFraming::Unsigned { trailer }, _) => ChunkedDecoder::unsigned(Some(len), trailer),
        // Every frame signed, chained from the seed signature the authenticator already
        // checked. Verified here, byte for byte, before any of it is committed.
        (PayloadFraming::Signed { .. }, Some(chain)) => chain.decoder(len),
        // Only a presigned request reaches this: its signature lives in the query
        // string, and AWS roots no chunk chain in one. Refusing beats sealing frames
        // nothing can check.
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

    let (stream, verification) =
        decode_chunked_stream(decoder, TrailerDigests::announced(&parts.headers), raw);
    Ok(Plaintext {
        stream,
        len,
        verification: Some(verification),
    })
}

/// The plaintext length of the body, whichever framing it is in.
///
/// `x-amz-decoded-content-length` is what an aws-chunked request declares; a plain body
/// declares `Content-Length`. One of the two has to be there: the gateway must know the
/// sealed length before it can sign the backend's `PutObject`, and there is no way to
/// learn it without buffering the whole object.
fn declared_length(
    headers: &http::HeaderMap,
    framing: PayloadFraming,
) -> Result<u64, GatewayError> {
    let header = if framing.is_chunked() {
        "x-amz-decoded-content-length"
    } else {
        "content-length"
    };

    headers
        .get(header)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .ok_or(GatewayError::MissingContentLength)
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use futures_util::StreamExt as _;

    use super::*;

    fn parts(pairs: &[(&str, &str)]) -> Parts {
        let mut builder = http::Request::builder().method("PUT").uri("/sealed/a.bin");
        for (name, value) in pairs {
            builder = builder.header(*name, *value);
        }
        builder.body(()).unwrap().into_parts().0
    }

    /// A body that delivers `data` in frames of `frame` bytes, the way the network does
    /// and the way a peer choosing its boundaries would.
    fn body_of(data: &[u8], frame: usize) -> Body {
        let frames: Vec<Result<Bytes, std::io::Error>> = data
            .chunks(frame.max(1))
            .map(|slice| Ok(Bytes::copy_from_slice(slice)))
            .collect();
        Body::from_stream(futures_util::stream::iter(frames))
    }

    /// The unsigned framing the AWS CLI v2 and the JS SDK v3 send, declaring
    /// `decoded_length` bytes of payload and a CRC32 to follow them.
    fn unsigned(decoded_length: usize) -> Parts {
        let length = decoded_length.to_string();
        parts(&[
            ("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"),
            ("content-encoding", "aws-chunked"),
            ("x-amz-decoded-content-length", &length),
            ("x-amz-trailer", "x-amz-checksum-crc32"),
        ])
    }

    /// Everything `plaintext_of` handed out of an unsigned body, and what it recorded if
    /// it stopped early.
    async fn read(
        decoded_length: usize,
        data: &[u8],
        frame: usize,
    ) -> (Result<Vec<u8>, GatewayError>, Option<GatewayError>) {
        let parts = unsigned(decoded_length);
        let Plaintext {
            mut stream,
            verification,
            ..
        } = plaintext_of(&parts, None, body_of(data, frame)).expect("unsigned framing is read");

        let mut out = Vec::new();
        let mut failure = None;
        while let Some(next) = stream.next().await {
            match next {
                Ok(bytes) => out.extend_from_slice(&bytes),
                Err(err) => {
                    failure = Some(err);
                    break;
                }
            }
        }

        let recorded = verification.and_then(|outcome| outcome.take());
        match failure {
            Some(err) => (Err(err), recorded),
            None => (Ok(out), recorded),
        }
    }

    #[tokio::test]
    async fn a_plain_body_is_the_plaintext_and_has_nothing_to_verify() {
        let parts = parts(&[
            ("x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
            ("content-length", "11"),
        ]);
        let payload = plaintext_of(&parts, None, Body::from("hello world")).unwrap();

        assert_eq!(payload.len, 11);
        assert!(payload.verification.is_none());
        let read: Vec<u8> = payload
            .stream
            .map(|frame| frame.unwrap())
            .collect::<Vec<_>>()
            .await
            .concat();
        assert_eq!(read, b"hello world");
    }

    #[tokio::test]
    async fn the_js_sdks_streaming_upload_is_unwrapped_whatever_the_frame_sizes() {
        for frame in [1usize, 3, 7, 1024] {
            let (read, _) = read(11, b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", frame).await;
            assert_eq!(read.unwrap(), b"hello world", "frame size {frame}");
        }
    }

    #[tokio::test]
    async fn a_trailer_after_the_last_frame_is_not_payload_but_is_checked() {
        // The trailing block is framing, not plaintext: sealing it would lengthen the
        // object. What it claims about the payload is still held to the payload — the
        // CRC32 here is `data`'s own (SUP-999).
        for frame in [1usize, 5, 1024] {
            let (read, recorded) = read(
                4,
                b"4\r\ndata\r\n0\r\nx-amz-checksum-crc32:rfPzYw==\r\n\r\n",
                frame,
            )
            .await;
            assert_eq!(read.unwrap(), b"data", "frame size {frame}");
            assert!(recorded.is_none(), "frame size {frame}: {recorded:?}");
        }
    }

    #[tokio::test]
    async fn a_trailing_checksum_of_other_bytes_stops_the_plaintext_short() {
        // One plaintext byte short is one sealed chunk short, so the backend's write
        // cannot complete and no index row is written. Accepting it would have told the
        // caller its bytes arrived intact after checking nothing.
        let (read, recorded) = read(
            4,
            b"4\r\ndata\r\n0\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n",
            5,
        )
        .await;

        assert!(read.is_err());
        assert!(
            matches!(recorded, Some(GatewayError::BadDigest)),
            "{recorded:?}"
        );
    }

    #[tokio::test]
    async fn a_trailing_checksum_the_request_never_announced_is_refused() {
        // `x-amz-trailer` is signed, so a body sending a trailer it never declared has
        // contradicted its own signature — and no digest was prepared to check it with.
        let parts = parts(&[
            ("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"),
            ("content-encoding", "aws-chunked"),
            ("x-amz-decoded-content-length", "4"),
        ]);
        let Plaintext {
            mut stream,
            verification,
            ..
        } = plaintext_of(
            &parts,
            None,
            body_of(
                b"4\r\ndata\r\n0\r\nx-amz-checksum-crc32:rfPzYw==\r\n\r\n",
                5,
            ),
        )
        .expect("unsigned framing is read");

        let mut failed = false;
        while let Some(next) = stream.next().await {
            failed |= next.is_err();
        }
        assert!(failed);
        assert!(
            matches!(
                verification.and_then(|outcome| outcome.take()),
                Some(GatewayError::InvalidRequest(_))
            ),
            "an unannounced trailing checksum must be refused in words"
        );
    }

    #[tokio::test]
    async fn an_empty_payload_is_a_single_zero_frame() {
        let (read, _) = read(0, b"0\r\n\r\n", 2).await;
        assert_eq!(read.unwrap(), b"");
    }

    #[tokio::test]
    async fn a_body_that_stops_mid_frame_is_an_error_not_a_short_object() {
        let (read, recorded) = read(16, b"10\r\nonly-four", 64).await;

        assert!(read.is_err());
        // And the reason is the caller's own — a 400, not a backend failure.
        assert!(
            matches!(recorded, Some(GatewayError::InvalidRequest(_))),
            "{recorded:?}"
        );
    }

    #[tokio::test]
    async fn a_malformed_frame_is_reported_through_the_stream() {
        // The parser's verdict has to reach the caller as a stream error, not a panic
        // and not silently-truncated plaintext.
        let (read, recorded) = read(4, b"zz\r\ndata\r\n0\r\n\r\n", 64).await;

        assert!(read.is_err());
        assert!(
            matches!(recorded, Some(GatewayError::InvalidRequest(_))),
            "{recorded:?}"
        );
    }

    #[tokio::test]
    async fn unsigned_framing_may_not_carry_more_than_it_declared() {
        // Nothing signs the payload here, so the declared length is the only promise
        // there is — and sealing more than it would store an object longer than the
        // backend's write was signed for.
        let (read, recorded) = read(4, b"5\r\nhello\r\n0\r\n\r\n", 64).await;

        assert!(read.is_err());
        assert!(
            matches!(recorded, Some(GatewayError::InvalidRequest(_))),
            "{recorded:?}"
        );
    }

    #[tokio::test]
    async fn the_last_plaintext_byte_waits_for_the_framing_to_be_accounted_for() {
        // The hold-back, in the shape the sealing layer sees it: every payload byte has
        // arrived, but the frame that closes the body has not, so the plaintext stream
        // is still one byte short of what the backend's write was signed for.
        let parts = unsigned(11);
        let Plaintext { mut stream, .. } =
            plaintext_of(&parts, None, Body::from("5\r\nhello\r\n6\r\n world\r\n"))
                .expect("unsigned framing is read");

        let mut out = Vec::new();
        // Everything the stream will give up before it needs the rest of the body.
        for _ in 0..3 {
            match stream.next().await {
                Some(Ok(bytes)) => out.extend_from_slice(&bytes),
                _ => break,
            }
        }
        assert_eq!(
            out, b"hello worl",
            "the last plaintext byte must not be sealed before the framing has ended"
        );
    }

    #[tokio::test]
    async fn a_signed_chunked_body_with_no_chain_to_verify_it_is_refused_in_words_the_caller_can_act_on(
    ) {
        // Only a presigned request gets here: AWS roots no chunk chain in a query-string
        // signature, so there is nothing to check the frames against.
        let parts = parts(&[
            ("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
            ("content-encoding", "aws-chunked"),
            ("x-amz-decoded-content-length", "4"),
        ]);
        let Err(err) = plaintext_of(&parts, None, Body::from("body")) else {
            panic!("signed framing with no chain to check it must not be sealed");
        };

        assert!(matches!(err, GatewayError::NotImplemented(_)), "{err:?}");
        // Not an opaque signature error from somewhere downstream: it names what is
        // missing and what to send instead.
        assert!(err.to_string().contains("presigned"), "{err}");
    }

    #[test]
    fn the_plaintext_length_comes_from_whichever_header_the_framing_uses() {
        let plain = parts(&[("content-length", "1024")]);
        assert_eq!(
            declared_length(&plain.headers, PayloadFraming::Plain).unwrap(),
            1024
        );

        let chunked = parts(&[
            ("content-length", "1200"),
            ("x-amz-decoded-content-length", "1024"),
        ]);
        // The wire length is larger than the payload; sealing the wire length would
        // produce an object 176 bytes too long.
        assert_eq!(
            declared_length(&chunked.headers, PayloadFraming::Unsigned { trailer: true }).unwrap(),
            1024
        );
    }

    #[test]
    fn a_body_that_declares_no_length_cannot_be_sealed() {
        let parts = parts(&[]);
        assert!(matches!(
            declared_length(&parts.headers, PayloadFraming::Plain),
            Err(GatewayError::MissingContentLength)
        ));
    }

    // What the framing itself accepts — extensions, junk sizes, unbounded headers — is
    // the shared decoder's contract and is tested against it directly, in
    // `gateway_auth::sigv4::chunked`. When a decoded byte may leave is
    // `crate::chunked_body`'s, and is tested there in both shapes. What is left here is
    // this bucket mode's policy, above, and the whole trip — a Java-SDK-shaped upload
    // sealed, indexed and read back — in `gateway/tests/encrypted.rs`.
}
