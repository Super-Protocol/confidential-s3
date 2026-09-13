//! The body side of signed `aws-chunked` support (SUP-125): a request body that strips
//! the framing off as it streams, verifying the chunk chain on the way through.
//!
//! Why a body wrapper rather than "read it, check it, send it": a `PutObject` may be
//! gigabytes, and the gateway runs inside a confidential VM with a fixed amount of
//! memory. Nothing here holds more than one inbound frame plus at most one chunk header.
//!
//! The cost of streaming is that a chunk's bytes are forwarded before that chunk's
//! signature has been checked, so a failure surfaces as an aborted outbound body. What
//! makes that safe is the **held-back byte**: until the decoder reports the whole chain
//! verified — last chunk signature, final chunk, trailer, declared length — this body
//! keeps one decoded byte to itself, so the outbound body stays one byte short of the
//! `Content-Length` the backend was promised.
//!
//! Without it the invariant has an end-of-stream hole, and the peer controls exactly
//! where it opens: flush the last payload byte without the CRLF that closes its chunk,
//! and the backend holds a complete body — and commits the object — while the signature
//! that would have rejected it is still in flight. The same trick hides a bad final
//! chunk or a bad trailer. Holding one byte closes all three, at a constant cost, and
//! makes the handler's post-response check deterministic: the response head for a
//! complete body cannot arrive before verification has finished.
//!
//! An aborted body is still unhelpful on its own — the transport error says nothing
//! about why — so [`VerificationOutcome`] carries the real reason back to the handler
//! and the client is told what actually went wrong.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use axum::body::Body;
use bytes::Bytes;
use http_body::{Body as HttpBody, Frame};

use gateway_auth::sigv4::chunked::{SignedChunkDecoder, SignedChunkedPayload};
use gateway_core::GatewayError;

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

/// Replace a signed aws-chunked body with the payload bytes inside it.
///
/// `decoded_length` is the client's `x-amz-decoded-content-length`, which its own
/// signature covers.
pub(crate) fn decode_signed_chunks(
    chain: &SignedChunkedPayload,
    decoded_length: u64,
    body: Body,
) -> (Body, VerificationOutcome) {
    let outcome = VerificationOutcome::default();
    let decoded = DecodedBody {
        inner: body,
        decoder: chain.decoder(decoded_length),
        outcome: outcome.clone(),
        held: None,
        ended: false,
    };
    (Body::new(decoded), outcome)
}

struct DecodedBody {
    inner: Body,
    decoder: SignedChunkDecoder,
    outcome: VerificationOutcome,
    /// The last decoded byte, withheld until the chain has verified to its end so that
    /// the backend cannot see — and therefore cannot store — a complete body first.
    held: Option<u8>,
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
                    return match self.decoder.finish() {
                        // Verified to the end: the byte held back for exactly this
                        // moment completes the body the backend was promised.
                        Ok(()) => match self.held.take() {
                            Some(last) => {
                                Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(&[last])))))
                            }
                            None => Poll::Ready(None),
                        },
                        Err(error) => Poll::Ready(Some(Err(self.abort(error)))),
                    };
                }
            };

            // Inbound trailers are part of the aws-chunked framing only when the client
            // used HTTP `Transfer-Encoding` to carry it, which the payload bytes never
            // depend on: there is nothing here to decode.
            let Some(data) = frame.data_ref() else {
                continue;
            };

            match self.decoder.decode(data) {
                Ok(decoded) => match self.release(decoded) {
                    // Framing only, or a payload byte still being held: nothing to
                    // forward yet.
                    out if out.is_empty() => continue,
                    out => return Poll::Ready(Some(Ok(Frame::data(out)))),
                },
                Err(error) => {
                    self.ended = true;
                    return Poll::Ready(Some(Err(self.abort(error))));
                }
            }
        }
    }
}

impl DecodedBody {
    /// Hand out what may be handed out — everything decoded so far except its final
    /// byte, until the chain has verified to its end.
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

    /// Record why the stream is being cut, and turn it into the transport error that
    /// cuts it.
    fn abort(&self, error: GatewayError) -> axum::Error {
        let reported = axum::Error::new(error.to_string());
        self.outcome.record(error);
        reported
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt as _;

    use gateway_auth::sigv4::parser::S3Request;
    use gateway_auth::sigv4::signature::{derive_secret_key, sign_s3_request, SigningParams};

    use super::*;

    /// A chain root built the way the authenticator builds one: sign a request that
    /// declares a signed aws-chunked payload, then read the chain back out of its parts.
    ///
    /// The happy path — a body that verifies and reaches a backend without its framing —
    /// is covered end to end in `gateway/tests/signed_chunked.rs`, against a backend that
    /// records what it received. What matters here is the other half: what a body that
    /// does *not* verify does to the stream.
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
        let (body, outcome) =
            decode_signed_chunks(&chain(), 4, Frames::body([head, b"\r\n".to_vec()]));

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
        let (body, outcome) = decode_signed_chunks(&chain(), 4, Body::from(wire));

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
        let (body, outcome) =
            decode_signed_chunks(&chain(), 4, Body::from("4\r\nbody\r\n0\r\n\r\n"));

        assert!(body.collect().await.is_err());
        assert!(matches!(
            outcome.take(),
            Some(GatewayError::InvalidRequest(_))
        ));
    }

    #[tokio::test]
    async fn a_body_that_ends_before_its_final_chunk_aborts_the_stream() {
        let (body, outcome) = decode_signed_chunks(&chain(), 4, Body::empty());

        assert!(body.collect().await.is_err());
        assert!(matches!(
            outcome.take(),
            Some(GatewayError::InvalidRequest(_))
        ));
    }
}
