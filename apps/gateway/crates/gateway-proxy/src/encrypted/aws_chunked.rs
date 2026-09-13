//! Getting the client's plaintext out of the body it actually sent.
//!
//! The re-sign path never had to look: it forwarded the bytes and let the backend decode
//! them. An encrypted bucket cannot — it has to seal the *plaintext*, so it has to know
//! where the plaintext is inside the frames the SDK wrapped it in.
//!
//! Three forms arrive in practice, named by `x-amz-content-sha256`:
//!
//! - a plain body (a full payload hash, or `UNSIGNED-PAYLOAD` from a presigned PUT) —
//!   the body is the plaintext;
//! - **`STREAMING-UNSIGNED-PAYLOAD-TRAILER`** — `aws-chunked` framing with the checksum
//!   in a trailer. The default for a streaming `PutObject` from the JS SDK v3. Decoded
//!   here;
//! - **`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`** — `aws-chunked` framing where every frame
//!   carries a signature chained from the client's seed. Refused: verifying that chain is
//!   [SUP-125], and decoding it *without* verifying would mean sealing a body whose
//!   integrity nobody checked, which is worse than saying no.
//!
//! [SUP-125]: the data-plane issue that also covers the re-sign path's half of this.

use bytes::{Buf, Bytes, BytesMut};
use futures_util::stream::{unfold, Stream, StreamExt};

use gateway_core::GatewayError;
use gateway_crypto::stream::ByteStream;

/// How a request body carries its payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFraming {
    /// The body is the payload.
    Plain,
    /// `aws-chunked` frames with no per-chunk signature.
    AwsChunked,
}

/// Decide how to read a body, and refuse the form that cannot be read safely.
pub fn framing_of(headers: &http::HeaderMap) -> Result<BodyFraming, GatewayError> {
    let payload = headers
        .get("x-amz-content-sha256")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();

    if payload.eq_ignore_ascii_case("STREAMING-AWS4-HMAC-SHA256-PAYLOAD") {
        return Err(GatewayError::NotImplemented(
            "signed aws-chunked uploads are not supported on an encrypted bucket; disable \
             chunked signing in your SDK (for example `AWS_S3_DISABLE_CHUNKED_ENCODING=true`, \
             or request checksum mode `WHEN_REQUIRED`)"
                .into(),
        ));
    }

    let chunked = payload.eq_ignore_ascii_case("STREAMING-UNSIGNED-PAYLOAD-TRAILER")
        || headers
            .get("content-encoding")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|encoding| encoding.to_ascii_lowercase().contains("aws-chunked"));

    Ok(if chunked {
        BodyFraming::AwsChunked
    } else {
        BodyFraming::Plain
    })
}

/// The plaintext length of the body, whichever framing it is in.
///
/// `x-amz-decoded-content-length` is what an aws-chunked request declares; a plain body
/// declares `Content-Length`. One of the two has to be there: the gateway must know the
/// sealed length before it can sign the backend's `PutObject`, and there is no way to
/// learn it without buffering the whole object.
pub fn declared_length(
    headers: &http::HeaderMap,
    framing: BodyFraming,
) -> Result<u64, GatewayError> {
    let header = match framing {
        BodyFraming::AwsChunked => "x-amz-decoded-content-length",
        BodyFraming::Plain => "content-length",
    };

    headers
        .get(header)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .ok_or(GatewayError::MissingContentLength)
}

enum Phase {
    /// Reading `<hex size>[;ext]\r\n`.
    Size,
    /// Reading `n` more bytes of payload.
    Data(usize),
    /// Reading the `\r\n` that closes a frame.
    Crlf,
    /// Past the zero-length frame: trailers, and then nothing.
    Done,
}

struct Decoding {
    inner: ByteStream,
    buffer: BytesMut,
    phase: Phase,
    input_done: bool,
}

/// Longest `<hex size>;<extensions>` line accepted before the framing is called bad.
/// A signed frame's header is ~90 bytes; this is generous and still bounded, so a stream
/// of junk cannot be buffered without limit.
const MAX_FRAME_HEADER: usize = 1024;

/// Strip `aws-chunked` framing, yielding just the payload.
pub fn decode_aws_chunked(
    inner: ByteStream,
) -> impl Stream<Item = Result<Bytes, GatewayError>> + Send {
    let state = Decoding {
        inner,
        buffer: BytesMut::new(),
        phase: Phase::Size,
        input_done: false,
    };

    unfold(Some(state), |state| async move {
        let mut state = state?;
        loop {
            match state.phase {
                Phase::Done => return None,

                Phase::Size => match take_line(&mut state.buffer) {
                    Some(line) => {
                        // `1000;chunk-signature=…` — the size is everything before the
                        // first extension.
                        let size_text = line.split(';').next().unwrap_or_default().trim();
                        let Ok(size) = usize::from_str_radix(size_text, 16) else {
                            return Some((Err(malformed("a chunk size is not hexadecimal")), None));
                        };
                        state.phase = if size == 0 {
                            Phase::Done
                        } else {
                            Phase::Data(size)
                        };
                    }
                    None => {
                        if state.buffer.len() > MAX_FRAME_HEADER {
                            return Some((Err(malformed("a chunk header never ended")), None));
                        }
                        match refill(&mut state).await {
                            Ok(true) => continue,
                            Ok(false) => {
                                return Some((Err(malformed("the body ended mid-frame")), None))
                            }
                            Err(err) => return Some((Err(err), None)),
                        }
                    }
                },

                Phase::Data(remaining) => {
                    if state.buffer.is_empty() {
                        match refill(&mut state).await {
                            Ok(true) => continue,
                            Ok(false) => {
                                return Some((Err(malformed("the body ended mid-frame")), None))
                            }
                            Err(err) => return Some((Err(err), None)),
                        }
                    }
                    let take = remaining.min(state.buffer.len());
                    let data = state.buffer.split_to(take).freeze();
                    state.phase = if take == remaining {
                        Phase::Crlf
                    } else {
                        Phase::Data(remaining - take)
                    };
                    return Some((Ok(data), Some(state)));
                }

                Phase::Crlf => {
                    if state.buffer.len() < 2 {
                        match refill(&mut state).await {
                            Ok(true) => continue,
                            Ok(false) => {
                                return Some((Err(malformed("a chunk was not terminated")), None))
                            }
                            Err(err) => return Some((Err(err), None)),
                        }
                    }
                    if &state.buffer[..2] != b"\r\n" {
                        return Some((Err(malformed("a chunk was not terminated")), None));
                    }
                    state.buffer.advance(2);
                    state.phase = Phase::Size;
                }
            }
        }
    })
}

/// Pull one more frame from the inner stream. `false` means it ended.
async fn refill(state: &mut Decoding) -> Result<bool, GatewayError> {
    if state.input_done {
        return Ok(false);
    }
    match state.inner.next().await {
        Some(Ok(bytes)) => {
            state.buffer.extend_from_slice(&bytes);
            Ok(true)
        }
        Some(Err(err)) => Err(err),
        None => {
            state.input_done = true;
            Ok(false)
        }
    }
}

/// Take one CRLF-terminated line out of the buffer, if there is a whole one.
fn take_line(buffer: &mut BytesMut) -> Option<String> {
    let at = buffer.windows(2).position(|pair| pair == b"\r\n")?;
    let line = buffer.split_to(at);
    buffer.advance(2);
    Some(String::from_utf8_lossy(&line).into_owned())
}

fn malformed(detail: &str) -> GatewayError {
    GatewayError::InvalidRequest(format!(
        "the aws-chunked request body is malformed: {}",
        detail
    ))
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
            BodyFraming::Plain
        );
        assert_eq!(
            framing_of(&http::HeaderMap::new()).unwrap(),
            BodyFraming::Plain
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
            BodyFraming::AwsChunked
        );
        // The encoding header alone is enough: some clients send only that.
        assert_eq!(
            framing_of(&headers(&[("content-encoding", "aws-chunked")])).unwrap(),
            BodyFraming::AwsChunked
        );
    }

    #[test]
    fn a_signed_chunked_upload_is_refused_in_words_the_caller_can_act_on() {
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
        assert_eq!(declared_length(&plain, BodyFraming::Plain).unwrap(), 1024);

        let chunked = headers(&[
            ("content-length", "1200"),
            ("x-amz-decoded-content-length", "1024"),
        ]);
        // The wire length is larger than the payload; sealing the wire length would
        // produce an object 176 bytes too long.
        assert_eq!(
            declared_length(&chunked, BodyFraming::AwsChunked).unwrap(),
            1024
        );
    }

    #[test]
    fn a_body_that_declares_no_length_cannot_be_sealed() {
        assert!(matches!(
            declared_length(&http::HeaderMap::new(), BodyFraming::Plain),
            Err(GatewayError::MissingContentLength)
        ));
    }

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
    async fn chunk_signatures_in_the_extension_do_not_confuse_the_size() {
        // The form a signed upload takes. We refuse those before decoding, but the
        // extension syntax also appears on unsigned frames from some clients.
        let body = b"4;chunk-signature=deadbeef\r\ndata\r\n0;chunk-signature=cafe\r\n\r\n";
        assert_eq!(decode(body, 9).await.unwrap(), b"data");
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
    async fn a_frame_size_that_is_not_a_number_is_refused() {
        assert!(decode(b"zz\r\ndata\r\n0\r\n\r\n", 64).await.is_err());
    }

    #[tokio::test]
    async fn a_frame_header_that_never_ends_is_bounded_rather_than_buffered_forever() {
        let junk = vec![b'a'; MAX_FRAME_HEADER * 2];
        assert!(decode(&junk, 4096).await.is_err());
    }
}
