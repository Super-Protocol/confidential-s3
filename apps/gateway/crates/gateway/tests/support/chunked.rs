//! The *client* side of an `aws-chunked` upload, signed or unsigned, written out from
//! the AWS specification rather than borrowed from the decoder — so a mistake in the
//! decoder cannot make a test agree with it.
//!
//! Shared by the two suites that need one, because the two data paths both have to read
//! the framing real clients put on the wire — the AWS Java SDK's signed chunks and the
//! AWS CLI v2's unsigned ones: `aws_chunked.rs` forwards the decoded payload to a
//! backend, `encrypted.rs` seals it. A second copy of this would be a second chance for
//! one path's tests to drift from the other's.

#![allow(dead_code)]

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::Request;
use http_body::{Body as HttpBody, Frame};

use gateway_auth::access_key::AccessKeyPayload;
use gateway_auth::sigv4::signature::{
    derive_secret_key, derive_signing_key, hmac_sha256_hex, sha256_hex, sign_s3_request,
    SigningParams,
};

/// A `PutObject` (or `UploadPart`) that an SDK with chunked signing switched on would
/// send: the headers it signs, and the framed body whose chunk signatures chain from
/// that signature.
pub struct ChunkedUpload<'a> {
    host: &'a str,
    region: &'a str,
    /// The service account the access key names, and the salt its secret derives from.
    account: (&'a str, &'a str),
    path: &'a str,
    query: &'a str,
    payload: &'a [u8],
    chunk_size: usize,
    trailer: Option<(&'a str, &'a str)>,
    /// Frames with no `;chunk-signature=` extension and a trailer with no signature of
    /// its own — `STREAMING-UNSIGNED-PAYLOAD[-TRAILER]`, which is what the AWS CLI v2
    /// sends by default.
    unsigned: bool,
    corrupt: bool,
    corrupt_signature: bool,
}

impl<'a> ChunkedUpload<'a> {
    pub fn new(
        host: &'a str,
        region: &'a str,
        account: (&'a str, &'a str),
        path: &'a str,
        payload: &'a [u8],
    ) -> Self {
        Self {
            host,
            region,
            account,
            path,
            query: "",
            payload,
            chunk_size: payload.len().max(1),
            trailer: None,
            unsigned: false,
            corrupt: false,
            corrupt_signature: false,
        }
    }

    /// The same upload with nothing signed over its frames: the AWS CLI v2's default,
    /// and the framing SUP-999 is about.
    pub fn unsigned(mut self) -> Self {
        self.unsigned = true;
        self
    }

    /// How much payload goes in each frame. The default is one frame for the whole
    /// object, which is also what puts the boundary of [`split_at_last_payload_byte`]
    /// at the end of the object rather than inside it.
    ///
    /// [`split_at_last_payload_byte`]: Self::split_at_last_payload_byte
    pub fn chunk_size(mut self, chunk_size: usize) -> Self {
        self.chunk_size = chunk_size;
        self
    }

    /// Query parameters, for the operation that has them: `UploadPart`.
    pub fn query(mut self, query: &'a str) -> Self {
        self.query = query;
        self
    }

    /// A trailing checksum, sent after the last chunk and signed with it — what an SDK
    /// sends with flexible checksums enabled over plain HTTP.
    pub fn trailer(mut self, name: &'a str, value: &'a str) -> Self {
        self.trailer = Some((name, value));
        self
    }

    /// Flip one payload byte after signing, the way a broken client or a tampering
    /// middlebox on a plain-HTTP hop would leave it. The framing is left alone, so what
    /// fails is a chunk's signature rather than the shape of its header.
    pub fn corrupt(mut self) -> Self {
        self.corrupt = true;
        self
    }

    /// Break the *last* chunk's signature instead of the payload, leaving the framing
    /// well-formed.
    ///
    /// The only way to break the chain of a body that has no payload bytes: an empty
    /// object is a single final chunk, so there is nothing in it to corrupt but its
    /// signature.
    pub fn corrupt_last_signature(mut self) -> Self {
        self.corrupt_signature = true;
        self
    }

    /// The upload as one write.
    pub fn request(&self) -> Request {
        let (parts, wire) = self.parts();
        Request::from_parts(parts, Body::from(wire))
    }

    /// The upload as two writes that break exactly on the last payload byte, with a real
    /// pause between them — so a backend that would answer early gets every chance to.
    ///
    /// The peer chooses where its writes land, and on the plain-HTTP hop this upload
    /// mode exists for, so does anything in the middle. This is that choice, made
    /// adversarially: every payload byte is flushed, and only then the framing that
    /// would reject it.
    pub fn split_at_last_payload_byte(&self) -> Request {
        assert_eq!(
            self.chunk_size,
            self.payload.len().max(1),
            "the split is only at the end of the object when the payload is one chunk"
        );
        let (parts, wire) = self.parts();

        // The wire is `<header>\r\n<payload>\r\n0;chunk-signature=…`: the last payload
        // byte sits immediately before the CRLF that closes its chunk.
        let boundary = wire
            .windows(2)
            .position(|pair| pair == b"\r\n")
            .expect("a chunk header")
            + 2
            + self.payload.len();

        Request::from_parts(
            parts,
            Body::new(SplitBody {
                head: Some(wire[..boundary].to_vec()),
                tail: Some(wire[boundary..].to_vec()),
                pause: None,
            }),
        )
    }

    /// The request's headers and its framed body, separately.
    pub fn parts(&self) -> (http::request::Parts, Vec<u8>) {
        let (id, salt) = self.account;
        let access_key = AccessKeyPayload::plain(id).encode();
        let secret = derive_secret_key(&access_key, salt);

        let content_sha256 = match (self.unsigned, self.trailer.is_some()) {
            (false, false) => "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
            (false, true) => "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
            (true, false) => "STREAMING-UNSIGNED-PAYLOAD",
            (true, true) => "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
        };
        let decoded_length = self.payload.len().to_string();

        // Everything the SDK signs besides the three headers `sign_s3_request` always
        // covers. The framed length is not known until the body is built, so it is not
        // signed — no SDK signs `content-length` for a chunked upload either.
        let mut extra_headers = vec![
            ("content-encoding".to_string(), "aws-chunked".to_string()),
            (
                "x-amz-decoded-content-length".to_string(),
                decoded_length.clone(),
            ),
        ];
        if let Some((name, _)) = self.trailer {
            extra_headers.push(("x-amz-trailer".to_string(), name.to_string()));
        }

        let signed = sign_s3_request(&SigningParams {
            method: "PUT",
            path: self.path,
            query: self.query,
            host: self.host,
            access_key: &access_key,
            secret_key: &secret,
            region: self.region,
            payload_hash: content_sha256,
            extra_headers: &extra_headers,
        });

        // The chunk chain starts at the request's own signature.
        let seed = signed
            .authorization
            .rsplit_once("Signature=")
            .expect("a signature in the Authorization header")
            .1
            .to_string();
        let mut chain = Chain {
            signing_key: derive_signing_key(&secret, &signed.x_amz_date[..8], self.region, "s3"),
            timestamp: signed.x_amz_date.clone(),
            scope: format!(
                "{}/{}/s3/aws4_request",
                &signed.x_amz_date[..8],
                self.region
            ),
            previous: seed,
        };

        let mut wire = Vec::new();
        for piece in self.payload.chunks(self.chunk_size.max(1)) {
            wire.extend_from_slice(&chain.frame(piece, self.unsigned));
        }
        wire.extend_from_slice(&chain.frame(b"", self.unsigned));
        if let Some((name, value)) = self.trailer {
            wire.extend_from_slice(&chain.trailer(name, value, self.unsigned));
        }
        if self.corrupt {
            // The first payload byte: a data byte, so what fails is the chunk's
            // signature rather than the shape of its header.
            let first_chunk_data = wire
                .windows(2)
                .position(|pair| pair == b"\r\n")
                .expect("a chunk header")
                + 2;
            wire[first_chunk_data] ^= 0x40;
        }
        if self.corrupt_signature {
            const MARKER: &[u8] = b"chunk-signature=";
            let at = wire
                .windows(MARKER.len())
                .rposition(|window| window == MARKER)
                .expect("a chunk signature")
                + MARKER.len();
            // Another hex digit, so the header still parses and what fails is the
            // comparison rather than the shape.
            wire[at] = if wire[at] == b'0' { b'1' } else { b'0' };
        }

        let uri = if self.query.is_empty() {
            format!("http://{}{}", self.host, self.path)
        } else {
            format!("http://{}{}?{}", self.host, self.path, self.query)
        };
        let mut builder = Request::builder()
            .method("PUT")
            .uri(uri)
            .header("host", self.host)
            .header("x-amz-date", &signed.x_amz_date)
            .header("x-amz-content-sha256", content_sha256)
            .header("authorization", &signed.authorization)
            .header("content-encoding", "aws-chunked")
            .header("x-amz-decoded-content-length", &decoded_length)
            .header("content-length", wire.len().to_string());
        if let Some((name, _)) = self.trailer {
            builder = builder.header("x-amz-trailer", name);
        }

        (builder.body(()).unwrap().into_parts().0, wire)
    }
}

/// The chunk chain, as the AWS specification defines it for the client.
struct Chain {
    signing_key: Vec<u8>,
    timestamp: String,
    scope: String,
    previous: String,
}

impl Chain {
    /// One frame. `unsigned` leaves off the `;chunk-signature=` extension — the
    /// difference between what the Java SDK sends and what the AWS CLI does.
    fn frame(&mut self, data: &[u8], unsigned: bool) -> Vec<u8> {
        if unsigned {
            let mut out = format!("{:x}\r\n", data.len()).into_bytes();
            out.extend_from_slice(data);
            out.extend_from_slice(b"\r\n");
            return out;
        }
        self.chunk(data)
    }

    fn chunk(&mut self, data: &[u8]) -> Vec<u8> {
        let signature = hmac_sha256_hex(
            &self.signing_key,
            format!(
                "AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{}\n{}\n{}",
                self.timestamp,
                self.scope,
                self.previous,
                sha256_hex(b""),
                sha256_hex(data)
            )
            .as_bytes(),
        );
        self.previous = signature.clone();

        let mut out = format!("{:x};chunk-signature={}\r\n", data.len(), signature).into_bytes();
        out.extend_from_slice(data);
        out.extend_from_slice(b"\r\n");
        out
    }

    /// The trailing-header block. Unsigned framing has no chain to sign it with, so it
    /// is the header alone — what the AWS CLI v2 puts after its final frame.
    fn trailer(&mut self, name: &str, value: &str, unsigned: bool) -> Vec<u8> {
        if unsigned {
            return format!("{name}:{value}\r\n\r\n").into_bytes();
        }
        let signature = hmac_sha256_hex(
            &self.signing_key,
            format!(
                "AWS4-HMAC-SHA256-TRAILER\n{}\n{}\n{}\n{}",
                self.timestamp,
                self.scope,
                self.previous,
                sha256_hex(format!("{}:{}\n", name, value).as_bytes())
            )
            .as_bytes(),
        );
        format!("{name}:{value}\r\nx-amz-trailer-signature:{signature}\r\n\r\n").into_bytes()
    }
}

/// A request body that delivers its two halves in separate polls, with a real pause
/// between them.
struct SplitBody {
    head: Option<Vec<u8>>,
    tail: Option<Vec<u8>>,
    pause: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl HttpBody for SplitBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(head) = self.head.take() {
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(head)))));
        }
        if self.tail.is_some() {
            let pause = self
                .pause
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(100))));
            if pause.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            let tail = self.tail.take().unwrap_or_default();
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(tail)))));
        }
        Poll::Ready(None)
    }
}
