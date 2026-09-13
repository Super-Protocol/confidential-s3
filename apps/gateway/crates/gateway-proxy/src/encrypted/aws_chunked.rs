//! Getting the client's plaintext out of the body it actually sent.
//!
//! The re-sign path forwards a plain or unsigned-chunked body and lets the backend
//! decode it. An encrypted bucket cannot — it has to seal the *plaintext*, so it has to
//! know where the plaintext is inside the frames the SDK wrapped it in.
//!
//! The framing itself is not parsed here. [`gateway_auth::sigv4::chunked`] owns one
//! decoder for both data paths: the re-sign proxy runs it with the caller's chunk chain
//! and verifies every frame (SUP-125), and this path runs it with no chain at all, to
//! strip framing it never promises to have checked. Two implementations of chunk
//! framing would be two places for a divergence to become a security bug, which is why
//! there is one.
//!
//! What stays here is this bucket mode's own policy: which framings it will accept, and
//! where the plaintext length comes from.
//!
//! Three forms arrive in practice, named by `x-amz-content-sha256`:
//!
//! - a plain body (a full payload hash, or `UNSIGNED-PAYLOAD` from a presigned PUT) —
//!   the body is the plaintext;
//! - **`STREAMING-UNSIGNED-PAYLOAD-TRAILER`** — `aws-chunked` framing with the checksum
//!   in a trailer. The default for a streaming `PutObject` from the JS SDK v3. Decoded
//!   here;
//! - **`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`** — `aws-chunked` framing where every frame
//!   carries a signature chained from the client's seed. Refused: the shared decoder can
//!   verify that chain, but sealing what it yields is a different question from
//!   forwarding it — the write is already committed to the backend and the index by the
//!   time a late link fails — so an encrypted bucket keeps saying no until that is
//!   worked through deliberately.

use bytes::Bytes;
use futures_util::stream::{unfold, Stream, StreamExt};

use gateway_auth::sigv4::chunked::{ChunkedDecoder, PayloadFraming};
use gateway_core::GatewayError;
use gateway_crypto::stream::ByteStream;

/// Decide how to read a body, and refuse the form this bucket mode cannot read safely.
pub fn framing_of(headers: &http::HeaderMap) -> Result<PayloadFraming, GatewayError> {
    let framing = PayloadFraming::from_headers(headers);

    if matches!(framing, PayloadFraming::Signed { .. }) {
        return Err(GatewayError::NotImplemented(
            "signed aws-chunked uploads are not supported on an encrypted bucket; disable \
             chunked signing in your SDK (for example `AWS_S3_DISABLE_CHUNKED_ENCODING=true`, \
             or request checksum mode `WHEN_REQUIRED`)"
                .into(),
        ));
    }

    Ok(framing)
}

/// The plaintext length of the body, whichever framing it is in.
///
/// `x-amz-decoded-content-length` is what an aws-chunked request declares; a plain body
/// declares `Content-Length`. One of the two has to be there: the gateway must know the
/// sealed length before it can sign the backend's `PutObject`, and there is no way to
/// learn it without buffering the whole object.
pub fn declared_length(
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

struct Decoding {
    inner: ByteStream,
    decoder: ChunkedDecoder,
    input_done: bool,
}

/// Strip `aws-chunked` framing, yielding just the payload.
///
/// The length is left unchecked here: the encrypted path signs the backend's write with
/// the length it read from the headers, so a body that does not match fails there, and
/// this stream stays usable for a caller that does not know the length up front.
pub fn decode_aws_chunked(
    inner: ByteStream,
) -> impl Stream<Item = Result<Bytes, GatewayError>> + Send {
    let state = Decoding {
        inner,
        decoder: ChunkedDecoder::unsigned(None),
        input_done: false,
    };

    unfold(Some(state), |state| async move {
        let mut state = state?;
        loop {
            if state.input_done {
                // The frames have to have ended with the body: a stream that stops
                // mid-frame would otherwise seal a truncated object.
                return match state.decoder.finish() {
                    Ok(()) => None,
                    Err(err) => Some((Err(err), None)),
                };
            }

            let plaintext = match state.inner.next().await {
                Some(Ok(bytes)) => match state.decoder.decode(&bytes) {
                    Ok(plaintext) => plaintext,
                    Err(err) => return Some((Err(err), None)),
                },
                Some(Err(err)) => return Some((Err(err), None)),
                None => {
                    state.input_done = true;
                    continue;
                }
            };

            // Framing only: nothing of the payload was in that frame.
            if plaintext.is_empty() {
                continue;
            }
            return Some((Ok(Bytes::from(plaintext)), Some(state)));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(
                http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                http::HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    fn stream_of(data: &[u8], frame: usize) -> ByteStream {
        let frames: Vec<Result<Bytes, GatewayError>> = data
            .chunks(frame.max(1))
            .map(|slice| Ok(Bytes::copy_from_slice(slice)))
            .collect();
        Box::pin(futures_util::stream::iter(frames))
    }

    async fn decode(data: &[u8], frame: usize) -> Result<Vec<u8>, GatewayError> {
        let mut out = Vec::new();
        let mut stream = Box::pin(decode_aws_chunked(stream_of(data, frame)));
        while let Some(next) = stream.next().await {
            out.extend_from_slice(&next?);
        }
        Ok(out)
    }

    #[test]
    fn a_plain_body_is_read_as_it_is() {
        assert_eq!(
            framing_of(&headers(&[("x-amz-content-sha256", "UNSIGNED-PAYLOAD")])).unwrap(),
            PayloadFraming::Plain
        );
        assert_eq!(
            framing_of(&http::HeaderMap::new()).unwrap(),
            PayloadFraming::Plain
        );
    }

    #[test]
    fn the_js_sdks_streaming_upload_is_recognised_as_framed() {
        assert_eq!(
            framing_of(&headers(&[
                ("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"),
                ("content-encoding", "aws-chunked"),
            ]))
            .unwrap(),
            PayloadFraming::Unsigned
        );
        // The encoding header alone is enough: some clients send only that.
        assert_eq!(
            framing_of(&headers(&[("content-encoding", "aws-chunked")])).unwrap(),
            PayloadFraming::Unsigned
        );
    }

    #[test]
    fn a_signed_chunked_upload_is_refused_in_words_the_caller_can_act_on() {
        // The shared decoder can verify that chain — the re-sign path does (SUP-125) —
        // but an encrypted write is committed to the backend and the index before a late
        // link could fail it, so this mode still says no rather than sealing bytes whose
        // chain may yet turn out to be wrong.
        let err = framing_of(&headers(&[(
            "x-amz-content-sha256",
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
        )]))
        .unwrap_err();

        assert!(matches!(err, GatewayError::NotImplemented(_)), "{err:?}");
        // Not an opaque signature error from somewhere downstream: it names the switch.
        assert!(err.to_string().contains("chunked"), "{err}");
    }

    #[test]
    fn the_plaintext_length_comes_from_whichever_header_the_framing_uses() {
        let plain = headers(&[("content-length", "1024")]);
        assert_eq!(
            declared_length(&plain, PayloadFraming::Plain).unwrap(),
            1024
        );

        let chunked = headers(&[
            ("content-length", "1200"),
            ("x-amz-decoded-content-length", "1024"),
        ]);
        // The wire length is larger than the payload; sealing the wire length would
        // produce an object 176 bytes too long.
        assert_eq!(
            declared_length(&chunked, PayloadFraming::Unsigned).unwrap(),
            1024
        );
    }

    #[test]
    fn a_body_that_declares_no_length_cannot_be_sealed() {
        assert!(matches!(
            declared_length(&http::HeaderMap::new(), PayloadFraming::Plain),
            Err(GatewayError::MissingContentLength)
        ));
    }

    // What the framing itself accepts — extensions, junk sizes, unbounded headers — is
    // the shared decoder's contract and is tested against it directly, in
    // `gateway_auth::sigv4::chunked`'s `unsigned` tests. What is left here is this
    // adapter: that it pulls frames until the payload is out, and that a body which
    // stops mid-frame becomes an error rather than a short object.

    #[tokio::test]
    async fn framing_is_stripped_whatever_the_network_frame_sizes() {
        let body = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        for frame in [1usize, 3, 7, 1024] {
            assert_eq!(decode(body, frame).await.unwrap(), b"hello world");
        }
    }

    #[tokio::test]
    async fn a_trailer_after_the_last_frame_is_ignored() {
        let body = b"4\r\ndata\r\n0\r\nx-amz-checksum-crc32:abcd=\r\n\r\n";
        assert_eq!(decode(body, 5).await.unwrap(), b"data");
    }

    #[tokio::test]
    async fn an_empty_payload_is_a_single_zero_frame() {
        assert_eq!(decode(b"0\r\n\r\n", 2).await.unwrap(), b"");
    }

    #[tokio::test]
    async fn a_body_that_stops_mid_frame_is_an_error_not_a_short_object() {
        assert!(decode(b"10\r\nonly-four", 64).await.is_err());
        assert!(decode(b"5\r\nhello", 64).await.is_err());
    }

    #[tokio::test]
    async fn a_malformed_frame_is_reported_through_the_stream() {
        // The parser's verdict has to reach the caller as a stream error, not a panic
        // and not silently-truncated plaintext.
        assert!(decode(b"zz\r\ndata\r\n0\r\n\r\n", 64).await.is_err());
    }
}
