//! Stripping `aws-chunked` framing off a body on its way through, verifying the chunk
//! chain as it goes (SUP-125, SUP-129) and holding a trailing checksum to the bytes it
//! describes (SUP-999).
//!
//! Why a wrapper rather than "read it, check it, send it": a `PutObject` may be
//! gigabytes, and the gateway runs inside a confidential VM with a fixed amount of
//! memory. Nothing here holds more than one inbound frame plus at most one chunk header.
//!
//! The cost of streaming is that a chunk's bytes leave before that chunk's signature has
//! been checked, so a failure surfaces as an aborted outbound body. What makes that safe
//! is the **held-back byte**: until the decoder reports the whole chain verified — last
//! chunk signature, final chunk, trailer, declared length — [`HeldBack`] keeps one
//! decoded byte to itself, so what leaves stays one byte short of what the backend was
//! promised.
//!
//! Without it the invariant has an end-of-stream hole, and the peer controls exactly
//! where it opens: flush the last payload byte without the CRLF that closes its chunk,
//! and the backend holds a complete body — and commits the object — while the signature
//! that would have rejected it is still in flight. The same trick hides a bad final
//! chunk or a bad trailer. Holding one byte closes all three, at a constant cost, and
//! makes the handler's post-response check deterministic: the response head for a
//! complete body cannot arrive before verification has finished.
//!
//! An aborted stream is still unhelpful on its own — the transport error says nothing
//! about why — so [`VerificationOutcome`] carries the real reason back to the handler
//! and the client is told what actually went wrong.
//!
//! The same byte buys the trailing checksum its answer. `x-amz-checksum-*` in a trailer
//! arrives *after* the payload, so [`crate::checksum::TrailerDigests`] runs the digest
//! past as the bytes go by and compares it once the trailer lands — which is still
//! before the held byte leaves. A body whose checksum does not match is therefore never
//! complete on the backend, and the caller gets `BadDigest` rather than a stored object
//! it was told nothing about.
//!
//! ## The one payload the held-back byte cannot carry
//!
//! A zero-length payload promises nothing, so there is nothing to be short of. The
//! outbound body is empty, storage's write is satisfied without it ever being polled,
//! and a chunk chain that fails is never run at all. The hold-back has no byte to work
//! with, and the answer is not to weaken the claim but to check first:
//! [`verified_empty_body`] and [`verified_empty_stream`] run the chain to its end before
//! anything is written, which costs one chunk header's worth of parsing.
//!
//! Checking *first*, rather than writing and reporting afterwards, is the point, and on
//! the re-sign path it is the difference between a wart and data loss. That write lands
//! on the caller's *own* key, so what an unverified empty body costs is not a stray
//! object but the one already there — and because the chain never ran there is no
//! recorded failure for the guard after the write to find, so the caller is told it
//! succeeded. Measured against the code with the check removed: 128 bytes at the key, an
//! empty body with a broken final-chunk signature, `200 OK`, nothing left. On the
//! encrypted path the write goes to an opaque key nothing points at, so the same mistake
//! costs one orphan per attempt instead.
//!
//! The draining is bounded in memory but not in time: the decoder clears its buffer on
//! every call, so nothing accumulates, but unsigned framing that declares zero tolerates
//! whatever follows its final frame — an authenticated caller can make the gateway read
//! and discard a long body. Read cost, not a leak.
//!
//! ## Two shapes, one invariant
//!
//! The re-sign path forwards an `http_body::Body` to the backend, so its wrapper is a
//! body: [`decode_signed_chunks`]. The encrypted path has to seal the plaintext before
//! anything goes anywhere, and the crypto layer consumes a `Stream` of `Bytes`, so its
//! wrapper is a stream: [`decode_chunked_stream`]. They differ only in what they are
//! polled through — the decoder, the held byte and the recorded outcome are [`HeldBack`],
//! written once. A second copy of "when may this byte leave" is the last thing this
//! should have.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use axum::body::Body;
use bytes::Bytes;
use futures_util::stream::{unfold, Stream, StreamExt as _};
use http_body::{Body as HttpBody, Frame};

use gateway_auth::sigv4::chunked::ChunkedDecoder;
use gateway_core::GatewayError;
use gateway_crypto::stream::ByteStream;

use crate::checksum::TrailerDigests;

/// Somewhere for a mid-stream verification failure to be recorded, so the handler can
/// report it as the 403 (or 400) it is rather than as the broken-pipe it became.
#[derive(Clone, Default)]
pub(crate) struct VerificationOutcome(Arc<Mutex<Option<GatewayError>>>);

impl VerificationOutcome {
    fn record(&self, error: GatewayError) {
        if let Ok(mut slot) = self.0.lock() {
            *slot = Some(error);
        }
    }

    /// The failure that aborted the body, if that is what happened.
    pub(crate) fn take(&self) -> Option<GatewayError> {
        self.0.lock().ok().and_then(|mut slot| slot.take())
    }
}

/// A decoder, the byte it is holding back, and somewhere to say why it stopped.
///
/// This is the whole safety argument in one place: bytes come out of
/// [`decode`](Self::decode) and [`finish`](Self::finish) and nowhere else, and the last
/// one of them does not come out until [`ChunkedDecoder::is_complete`].
pub(crate) struct HeldBack {
    decoder: ChunkedDecoder,
    outcome: VerificationOutcome,
    /// The checksums the request announced it would send in a trailer, run over the
    /// payload on its way past — the trailing value arrives after the bytes it
    /// describes, so this is the only moment they exist together. Taken once the
    /// comparison has been made, so it is made exactly once.
    digests: Option<TrailerDigests>,
    /// The last decoded byte, withheld until the chain has verified to its end so that
    /// the backend cannot see — and therefore cannot store — a complete body first.
    held: Option<u8>,
}

impl HeldBack {
    fn new(decoder: ChunkedDecoder, digests: TrailerDigests) -> Self {
        Self {
            decoder,
            outcome: VerificationOutcome::default(),
            digests: Some(digests),
            held: None,
        }
    }

    /// Feed wire bytes; get back the ones that may be passed on — everything decoded so
    /// far except its final byte, until the chain has verified to its end. Empty means
    /// "framing only, or the one payload byte is still being held".
    fn decode(&mut self, input: &[u8]) -> Result<Bytes, String> {
        let decoded = match self.decoder.decode(input) {
            Ok(decoded) => decoded,
            Err(error) => return Err(self.abort(error)),
        };
        // Before the hold-back, so the digest covers the whole payload: the byte being
        // withheld is still one of its bytes.
        if let Some(digests) = self.digests.as_mut() {
            digests.update(&decoded);
        }
        // And before `release`, which lets the held byte go the moment the framing is
        // complete — so the trailing checksum has to be answered here rather than at
        // `finish`, which is after. A body whose trailer arrives in the same read as
        // its final frame would otherwise be complete on the backend before anything
        // had compared the two.
        if let Err(error) = self.check_trailers() {
            return Err(self.abort(error));
        }
        Ok(self.release(decoded))
    }

    /// The body has ended, so the chunk chain must have ended too. Verified to the end
    /// — trailing checksums included — the byte held back for exactly this moment is
    /// released.
    fn finish(&mut self) -> Result<Option<Bytes>, String> {
        if let Err(error) = self.decoder.finish() {
            return Err(self.abort(error));
        }
        // For a body that only became complete as it ended: no CRLF after its final
        // frame, or a trailing-header block the end of the body closed.
        if let Err(error) = self.check_trailers() {
            return Err(self.abort(error));
        }
        Ok(self.held.take().map(|last| Bytes::copy_from_slice(&[last])))
    }

    /// Hold the trailing checksums to the payload, once the framing is complete and
    /// every payload byte has gone into the digest.
    ///
    /// Nothing to do until then, and nothing to do twice: taking the digests is what
    /// makes the second call a no-op.
    fn check_trailers(&mut self) -> Result<(), GatewayError> {
        if !self.decoder.is_complete() {
            return Ok(());
        }
        match self.digests.take() {
            Some(digests) => digests.verify(self.decoder.trailers()),
            None => Ok(()),
        }
    }

    /// Hand out what may be handed out.
    ///
    /// The held byte is prepended to the next release rather than sent on its own, so
    /// the backend sees the payload in the frames it arrived in.
    fn release(&mut self, decoded: Vec<u8>) -> Bytes {
        let mut out = match self.held.take() {
            None => decoded,
            Some(held) => {
                let mut out = Vec::with_capacity(decoded.len() + 1);
                out.push(held);
                out.extend_from_slice(&decoded);
                out
            }
        };

        if !self.decoder.is_complete() {
            // `pop` on an empty release simply holds nothing: there is no byte yet.
            self.held = out.pop();
        }

        Bytes::from(out)
    }

    /// Record why the stream is being cut, and hand back the message that cuts it.
    ///
    /// The recorded error is the caller's real answer. What is returned here only has to
    /// abort the outbound transfer and never reaches the client: both data paths read
    /// the outcome before they report anything.
    fn abort(&self, error: GatewayError) -> String {
        let reported = error.to_string();
        self.outcome.record(error);
        reported
    }
}

/// Replace an aws-chunked request body with the payload bytes inside it.
///
/// `decoder` is what decides how much is being promised, as for
/// [`decode_chunked_stream`] below; `digests` are the trailing checksums the request
/// announced, held to the payload once the trailer lands.
pub(crate) fn decode_chunked_body(
    decoder: ChunkedDecoder,
    digests: TrailerDigests,
    body: Body,
) -> (Body, VerificationOutcome) {
    let held = HeldBack::new(decoder, digests);
    let outcome = held.outcome.clone();
    let decoded = DecodedBody {
        inner: body,
        held,
        ended: false,
    };
    (Body::new(decoded), outcome)
}

/// The same, for a path that consumes a `Stream` rather than a body: the encrypted one,
/// which has to seal the plaintext instead of forwarding it.
///
/// `decoder` is what decides how much is being promised — [`ChunkedDecoder::unsigned`]
/// strips framing and checks only the declared length, while
/// [`SignedChunkedPayload::decoder`] verifies every link of the caller's chunk chain.
/// Either way the last byte waits for [`ChunkedDecoder::is_complete`], so a sealed
/// object cannot reach the backend whole before its framing has been accounted for.
pub(crate) fn decode_chunked_stream(
    decoder: ChunkedDecoder,
    digests: TrailerDigests,
    inner: ByteStream,
) -> (ByteStream, VerificationOutcome) {
    let held = HeldBack::new(decoder, digests);
    let outcome = held.outcome.clone();

    let state = Decoding {
        inner,
        held,
        input_done: false,
    };
    let stream = unfold(Some(state), |state| async move {
        let mut state = state?;
        loop {
            if state.input_done {
                return match state.held.finish() {
                    Ok(None) => None,
                    Ok(Some(last)) => Some((Ok(last), None)),
                    Err(reported) => Some((Err(GatewayError::Proxy(reported)), None)),
                };
            }

            match state.inner.next().await {
                Some(Ok(bytes)) => match state.held.decode(&bytes) {
                    // Framing only, or a payload byte still being held: nothing to
                    // hand on yet.
                    Ok(out) if out.is_empty() => continue,
                    Ok(out) => return Some((Ok(out), Some(state))),
                    Err(reported) => return Some((Err(GatewayError::Proxy(reported)), None)),
                },
                Some(Err(err)) => return Some((Err(err), None)),
                None => state.input_done = true,
            }
        }
    });

    (Box::pin(stream), outcome)
}

struct Decoding {
    inner: ByteStream,
    held: HeldBack,
    input_done: bool,
}

/// Run a decoded request body whose payload is empty, and hand back what is left of it:
/// nothing.
///
/// For why this exists rather than trusting the hold-back, see the module header. The
/// caller is expected to have checked that the declared payload length is zero; for any
/// other length the hold-back is what carries the invariant, and draining here would
/// buffer the object.
pub(crate) async fn verified_empty_body(
    body: Body,
    outcome: &VerificationOutcome,
) -> Result<Body, GatewayError> {
    let frames = body
        .into_data_stream()
        .map(|frame| frame.map_err(|error| GatewayError::Proxy(error.to_string())));
    run_to_end(Box::pin(frames), outcome).await?;
    Ok(Body::empty())
}

/// The same, for the path that consumes a `Stream` rather than a body.
pub(crate) async fn verified_empty_stream(
    stream: ByteStream,
    outcome: &VerificationOutcome,
) -> Result<ByteStream, GatewayError> {
    run_to_end(stream, outcome).await?;
    Ok(Box::pin(futures_util::stream::empty()))
}

async fn run_to_end(
    mut frames: impl Stream<Item = Result<Bytes, GatewayError>> + Unpin,
    outcome: &VerificationOutcome,
) -> Result<(), GatewayError> {
    while let Some(frame) = frames.next().await {
        if let Err(error) = frame {
            // The adapter has already recorded the caller's real reason when it was the
            // framing that failed. When it was the transport, this is the only record
            // there will be — and a body that broke must not read as a clean empty one.
            return Err(outcome.take().unwrap_or(error));
        }
    }
    Ok(())
}

struct DecodedBody {
    inner: Body,
    held: HeldBack,
    ended: bool,
}

impl HttpBody for DecodedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        loop {
            if self.ended {
                return Poll::Ready(None);
            }

            let frame = match Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(frame))) => frame,
                Poll::Ready(Some(Err(error))) => {
                    self.ended = true;
                    return Poll::Ready(Some(Err(error)));
                }
                // The client's body has ended, so the chunk chain must have ended too.
                Poll::Ready(None) => {
                    self.ended = true;
                    return match self.held.finish() {
                        Ok(Some(last)) => Poll::Ready(Some(Ok(Frame::data(last)))),
                        Ok(None) => Poll::Ready(None),
                        Err(reported) => Poll::Ready(Some(Err(axum::Error::new(reported)))),
                    };
                }
            };

            // Inbound trailers are part of the aws-chunked framing only when the client
            // used HTTP `Transfer-Encoding` to carry it, which the payload bytes never
            // depend on: there is nothing here to decode.
            let Some(data) = frame.data_ref() else {
                continue;
            };

            match self.held.decode(data) {
                // Framing only, or a payload byte still being held: nothing to forward
                // yet.
                Ok(out) if out.is_empty() => continue,
                Ok(out) => return Poll::Ready(Some(Ok(Frame::data(out)))),
                Err(reported) => {
                    self.ended = true;
                    return Poll::Ready(Some(Err(axum::Error::new(reported))));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt as _;

    use gateway_auth::sigv4::chunked::SignedChunkedPayload;
    use gateway_auth::sigv4::parser::S3Request;
    use gateway_auth::sigv4::signature::{derive_secret_key, sign_s3_request, SigningParams};

    use super::*;

    /// A chain root built the way the authenticator builds one: sign a request that
    /// declares a signed aws-chunked payload, then read the chain back out of its parts.
    ///
    /// The happy path — a body that verifies and reaches a backend without its framing —
    /// is covered end to end in `gateway/tests/aws_chunked.rs` and, for the sealing
    /// path, in `gateway/tests/encrypted.rs`. What matters here is the other half: what a
    /// body that does *not* verify does to the stream, in both shapes.
    fn chain() -> SignedChunkedPayload {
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

        let s3_req = S3Request::parse(&parts, &[]).unwrap();
        SignedChunkedPayload::detect(&parts, &s3_req, &secret).expect("a signed chunked payload")
    }

    /// A body that yields each of its frames separately, the way TCP delivers them and
    /// the way a peer that wants to choose the boundary would.
    struct Frames(std::collections::VecDeque<Vec<u8>>);

    impl Frames {
        fn body(frames: impl IntoIterator<Item = Vec<u8>>) -> Body {
            Body::new(Self(frames.into_iter().collect()))
        }
    }

    impl HttpBody for Frames {
        type Data = Bytes;
        type Error = axum::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(
                self.0
                    .pop_front()
                    .map(|frame| Ok(Frame::data(Bytes::from(frame)))),
            )
        }
    }

    /// Everything the body handed out, and whether it ended by failing.
    async fn drain(body: Body) -> (Vec<u8>, bool) {
        let mut body = body;
        let mut out = Vec::new();
        loop {
            match body.frame().await {
                None => return (out, false),
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        out.extend_from_slice(data);
                    }
                }
                Some(Err(_)) => return (out, true),
            }
        }
    }

    #[tokio::test]
    async fn the_last_payload_byte_is_withheld_until_its_chunk_has_verified() {
        // The adversarial split: every payload byte in one frame, the signature that
        // rejects them in the next — a boundary the peer chooses, and a tampering
        // middlebox on a plain-HTTP hop chooses too. Without the held-back byte the
        // backend would hold a complete body, and would have stored the object, before
        // the failing link was even parseable.
        let head = format!("4;chunk-signature={}\r\nbody", "a".repeat(64)).into_bytes();
        let (body, outcome) = decode_chunked_body(
            chain().decoder(4),
            announcing(""),
            Frames::body([head, b"\r\n".to_vec()]),
        );

        let (emitted, failed) = drain(body).await;
        assert_eq!(
            emitted, b"bod",
            "the last decoded byte must not leave before the chain has verified"
        );
        assert!(failed);
        assert!(matches!(
            outcome.take(),
            Some(GatewayError::SignatureInvalid)
        ));
    }

    #[tokio::test]
    async fn a_body_whose_framing_does_not_verify_aborts_the_stream_and_says_why() {
        // A correctly framed chunk with a signature from some other chain — which is
        // exactly what the backend used to receive when the gateway re-signed the
        // request and forwarded the client's chunks verbatim.
        let wire = format!("4;chunk-signature={}\r\nbody\r\n", "a".repeat(64));
        let (body, outcome) =
            decode_chunked_body(chain().decoder(4), announcing(""), Body::from(wire));

        assert!(body.collect().await.is_err());
        // Without the recorded outcome the caller would see a bad-gateway for a request
        // whose own signature was wrong: the opaque failure SUP-125 is about.
        assert!(matches!(
            outcome.take(),
            Some(GatewayError::SignatureInvalid)
        ));
    }

    #[tokio::test]
    async fn plain_http_chunked_framing_is_reported_as_the_bad_request_it_is() {
        // A client that asks for signed chunks and then sends unsigned ones.
        let (body, outcome) = decode_chunked_body(
            chain().decoder(4),
            announcing(""),
            Body::from("4\r\nbody\r\n0\r\n\r\n"),
        );

        assert!(body.collect().await.is_err());
        assert!(matches!(
            outcome.take(),
            Some(GatewayError::InvalidRequest(_))
        ));
    }

    #[tokio::test]
    async fn a_body_that_ends_before_its_final_chunk_aborts_the_stream() {
        let (body, outcome) =
            decode_chunked_body(chain().decoder(4), announcing(""), Body::empty());

        assert!(body.collect().await.is_err());
        assert!(matches!(
            outcome.take(),
            Some(GatewayError::InvalidRequest(_))
        ));
    }

    /// Everything the stream shape handed out, and whether it ended by failing.
    async fn drain_stream(mut stream: ByteStream) -> (Vec<u8>, bool) {
        let mut out = Vec::new();
        while let Some(next) = stream.next().await {
            match next {
                Ok(bytes) => out.extend_from_slice(&bytes),
                Err(_) => return (out, true),
            }
        }
        (out, false)
    }

    fn frames(frames: impl IntoIterator<Item = Vec<u8>>) -> ByteStream {
        let frames: Vec<Result<Bytes, GatewayError>> = frames
            .into_iter()
            .map(|frame| Ok(Bytes::from(frame)))
            .collect();
        Box::pin(futures_util::stream::iter(frames))
    }

    #[tokio::test]
    async fn the_stream_shape_withholds_its_last_byte_at_the_same_boundary() {
        // The same adversarial split as above, through the wrapper the encrypted path
        // uses: every payload byte in one frame, the signature that rejects them in the
        // next. One plaintext byte short is one sealed chunk short, so the backend's
        // write cannot complete and no index row is ever written.
        let head = format!("4;chunk-signature={}\r\nbody", "a".repeat(64)).into_bytes();
        let (stream, outcome) = decode_chunked_stream(
            chain().decoder(4),
            announcing(""),
            frames([head, b"\r\n".to_vec()]),
        );

        let (emitted, failed) = drain_stream(stream).await;
        assert_eq!(
            emitted, b"bod",
            "the last decoded byte must not be sealed before the chain has verified"
        );
        assert!(failed);
        assert!(matches!(
            outcome.take(),
            Some(GatewayError::SignatureInvalid)
        ));
    }

    #[tokio::test]
    async fn the_stream_shape_releases_the_held_byte_when_the_body_simply_ends() {
        // Unsigned framing that stops right after its final frame, without the CRLF some
        // SDKs omit: `finish` accepts it, and the byte held for that moment comes out.
        let (stream, outcome) = decode_chunked_stream(
            ChunkedDecoder::unsigned(Some(11), false),
            announcing(""),
            frames([b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec()]),
        );

        let (emitted, failed) = drain_stream(stream).await;
        assert_eq!(emitted, b"hello world");
        assert!(!failed);
        assert!(outcome.take().is_none());
    }

    /// The digests a client's `x-amz-trailer` asks for — empty for a body that
    /// announced no trailer at all.
    fn announcing(trailer: &str) -> TrailerDigests {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-amz-trailer", trailer.parse().unwrap());
        TrailerDigests::announced(&headers)
    }

    #[tokio::test]
    async fn a_trailing_checksum_is_held_to_the_payload_it_describes() {
        // The AWS CLI v2's default upload: unsigned frames, the CRC32 in a trailer. The
        // value arrives after the bytes, so the digest has to have been running — and
        // the comparison still happens before the held byte leaves, which is why a
        // mismatch cannot leave a complete body on the backend.
        let wire = b"4\r\ndata\r\n0\r\nx-amz-checksum-crc32:rfPzYw==\r\n\r\n".to_vec();
        let (body, outcome) = decode_chunked_body(
            ChunkedDecoder::unsigned(Some(4), true),
            announcing("x-amz-checksum-crc32"),
            Frames::body([wire.clone()]),
        );
        let (emitted, failed) = drain(body).await;
        assert_eq!(emitted, b"data");
        assert!(!failed);
        assert!(outcome.take().is_none());

        // The same upload with the checksum of some other bytes, split the way a peer
        // that wants to choose the boundary would: every payload byte in one frame, the
        // trailer that rejects them in the next. Before SUP-999 this was accepted on
        // every bucket mode — the trailer was read by nobody, so a client was told its
        // bytes arrived intact by a gateway that had never looked.
        let (body, outcome) = decode_chunked_body(
            ChunkedDecoder::unsigned(Some(4), true),
            announcing("x-amz-checksum-crc32"),
            Frames::body([
                b"4\r\ndata\r\n".to_vec(),
                b"0\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n".to_vec(),
            ]),
        );
        let (emitted, failed) = drain(body).await;
        assert_eq!(
            emitted, b"dat",
            "the last byte must not leave before the checksum has been checked"
        );
        assert!(failed);
        assert!(matches!(outcome.take(), Some(GatewayError::BadDigest)));
    }

    #[tokio::test]
    async fn a_trailing_checksum_the_request_never_announced_is_refused() {
        // `x-amz-trailer` is signed, so a body sending a trailer it did not declare has
        // contradicted its own signature — and nothing was computed to check it with.
        // Accepting it would be the silent pass this whole path exists to remove.
        let wire = b"4\r\ndata\r\n0\r\nx-amz-checksum-sha256:rfPzYw==\r\n\r\n".to_vec();
        let (body, outcome) = decode_chunked_body(
            ChunkedDecoder::unsigned(Some(4), true),
            announcing("x-amz-checksum-crc32"),
            Frames::body([wire]),
        );
        assert!(drain(body).await.1);
        assert!(matches!(
            outcome.take(),
            Some(GatewayError::InvalidRequest(_))
        ));
    }

    #[tokio::test]
    async fn the_stream_shape_reports_why_it_stopped_rather_than_leaving_a_bare_abort() {
        // Without the recorded outcome this would reach the caller as whatever the
        // backend made of a short write — a 502 for a request whose own body was wrong.
        let (stream, outcome) = decode_chunked_stream(
            ChunkedDecoder::unsigned(Some(16), false),
            announcing(""),
            frames([b"10\r\nonly-four".to_vec()]),
        );

        assert!(drain_stream(stream).await.1);
        assert!(matches!(
            outcome.take(),
            Some(GatewayError::InvalidRequest(_))
        ));
    }
}
