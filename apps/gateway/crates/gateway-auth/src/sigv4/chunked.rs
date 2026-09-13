//! Signed `aws-chunked` payloads — `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`.
//!
//! New in stage 3; the source gatekeeper had nothing like it.
//!
//! ## Why this exists
//!
//! Most clients describe their payload in a way the gateway can forward untouched: a
//! full-payload SHA-256 (boto3, aws CLI), `UNSIGNED-PAYLOAD` (presigned), or
//! `STREAMING-UNSIGNED-PAYLOAD-TRAILER` (JS SDK v3 flexible checksums) — in all three
//! the bytes on the wire are the bytes the backend should see, or framing the backend
//! itself understands with nothing in it that depends on who signed the request.
//!
//! Signed `aws-chunked` is different. The body arrives as
//!
//! ```text
//! <hex-size>;chunk-signature=<64 hex>\r\n<size bytes>\r\n
//! …
//! 0;chunk-signature=<64 hex>\r\n
//! ```
//!
//! and every chunk signature is chained from the *seed* signature in the caller's
//! `Authorization` header, under the caller's own signing key. The gateway re-signs for
//! the backend with a different credential, so the seed changes and every chunk
//! signature in the body becomes wrong: forwarding such a body verbatim earns an opaque
//! signature error from the backend for a request the gateway had already authenticated
//! and authorized (SUP-125).
//!
//! So the gateway terminates the framing instead: it verifies the chunk chain with the
//! caller's key — the same integrity check the backend would have performed — and
//! forwards the decoded bytes. This is the default `PutObject` mode of the AWS Java SDK
//! and of some Go configurations over plain HTTP, which is how a client reaches a
//! gateway that terminates TLS in front of it.
//!
//! ## What is verified
//!
//! The chain's root is the `Authorization` signature, which
//! [`super::signature::verify_s3_signature`] has already checked, and which covers
//! `x-amz-content-sha256` and `x-amz-decoded-content-length`. From there each chunk's
//! signature covers the previous signature and the SHA-256 of the chunk's data, and the
//! trailer's signature covers the last chunk's. A single flipped byte anywhere in the
//! body therefore fails verification, and the declared decoded length is enforced
//! exactly — a caller cannot send more or fewer bytes than it signed for.
//!
//! Verification is streaming, so a chunk's bytes leave for the backend before that
//! chunk's signature has been checked. Nothing unverified can be *committed*, because
//! the caller of this decoder withholds the last decoded byte until
//! [`SignedChunkDecoder::is_complete`] — the whole chain, trailer included — says so.
//! Until then the outbound body is one byte short of the `Content-Length` the backend
//! was promised, so a backend cannot complete, and therefore cannot store, an object
//! whose chain has not verified to its end. See `gateway_proxy::chunked_body`.

use http::request::Parts;
use sha2::{Digest as _, Sha256};

use gateway_core::GatewayError;

use super::parser::S3Request;
use super::signature::{
    constant_time_eq, derive_signing_key, hex_encode, hmac_sha256_hex, sha256_hex,
};

/// `x-amz-content-sha256` for signed aws-chunked without trailing headers.
pub const STREAMING_SIGNED: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
/// `x-amz-content-sha256` for signed aws-chunked whose last chunk is followed by
/// trailing headers (a flexible-checksum upload over plain HTTP).
pub const STREAMING_SIGNED_TRAILER: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER";

/// Longest `<hex-size>;chunk-signature=<hex>` line we will wait for, and longest
/// trailer block we will buffer. Both are two orders of magnitude above anything an SDK
/// emits; the point is that a stream which never sends its terminator cannot make the
/// gateway buffer without bound.
const MAX_CHUNK_HEADER_LEN: usize = 1024;
const MAX_TRAILER_LEN: usize = 8 * 1024;

/// How the client described the payload it is sending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadMode {
    /// The bytes on the wire are the bytes the backend should see — a full-payload
    /// hash, `UNSIGNED-PAYLOAD`, or unsigned aws-chunked framing the backend decodes
    /// itself. Forwarded as sent.
    AsSent,
    /// Signed aws-chunked: the gateway has to decode it. `trailer` is set for the
    /// `-TRAILER` variant, where trailing headers follow the last chunk.
    SignedChunked { trailer: bool },
}

impl PayloadMode {
    pub fn from_headers(headers: &http::HeaderMap) -> Self {
        match headers
            .get("x-amz-content-sha256")
            .and_then(|value| value.to_str().ok())
        {
            Some(STREAMING_SIGNED) => Self::SignedChunked { trailer: false },
            Some(STREAMING_SIGNED_TRAILER) => Self::SignedChunked { trailer: true },
            _ => Self::AsSent,
        }
    }
}

/// The root of a chunk chain: what the data path needs to decode one signed
/// aws-chunked body.
///
/// Built during authentication because that is the only place the caller's signing key
/// exists — the data path never sees a secret.
#[derive(Clone)]
pub struct SignedChunkedPayload {
    /// The `Authorization` signature: the chain's first link.
    seed_signature: String,
    /// `HMAC` chain key for this date, region and service.
    signing_key: Vec<u8>,
    /// The full `x-amz-date` timestamp every chunk's string-to-sign repeats.
    timestamp: String,
    /// `<date>/<region>/s3/aws4_request`.
    scope: String,
    /// Whether trailing headers follow the last chunk.
    expects_trailer: bool,
}

/// Never print the signing key: a leaked chain key is the caller's credential for the
/// day.
impl std::fmt::Debug for SignedChunkedPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedChunkedPayload")
            .field("scope", &self.scope)
            .field("expects_trailer", &self.expects_trailer)
            .field("signing_key", &"<redacted>")
            .finish()
    }
}

impl SignedChunkedPayload {
    /// The chain root for a request that declared signed aws-chunked, or `None` for any
    /// other payload mode.
    ///
    /// A presigned URL never carries one: its signature is in the query string, is
    /// computed over `UNSIGNED-PAYLOAD`, and AWS defines no chunk chain rooted in it.
    pub fn detect(parts: &Parts, s3_req: &S3Request, derived_secret: &str) -> Option<Self> {
        let trailer = match PayloadMode::from_headers(&parts.headers) {
            PayloadMode::AsSent => return None,
            PayloadMode::SignedChunked { trailer } => trailer,
        };
        if s3_req.is_presigned {
            return None;
        }

        let timestamp = parts
            .headers
            .get("x-amz-date")
            .and_then(|value| value.to_str().ok())?;

        Some(Self {
            seed_signature: s3_req.signature.clone(),
            signing_key: derive_signing_key(derived_secret, &s3_req.date, &s3_req.region, "s3"),
            timestamp: timestamp.to_string(),
            scope: format!("{}/{}/s3/aws4_request", s3_req.date, s3_req.region),
            expects_trailer: trailer,
        })
    }

    /// A decoder for a body whose decoded length the client declared as
    /// `decoded_length` (`x-amz-decoded-content-length`).
    pub fn decoder(&self, decoded_length: u64) -> SignedChunkDecoder {
        SignedChunkDecoder {
            chain: self.clone(),
            previous_signature: self.seed_signature.clone(),
            declared_length: decoded_length,
            decoded: 0,
            buffer: Vec::new(),
            phase: Phase::ChunkHeader,
            chunk_remaining: 0,
            chunk_signature: String::new(),
            chunk_hasher: Sha256::new(),
            chunk_is_last: false,
        }
    }
}

/// Which part of the framing the decoder is in the middle of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Waiting for `<hex-size>;chunk-signature=<hex>\r\n`.
    ChunkHeader,
    /// Inside a chunk's data.
    ChunkData,
    /// Waiting for the `\r\n` that closes a chunk's data.
    ChunkEnd,
    /// Waiting for the trailing headers and their signature.
    Trailer,
    /// The last chunk (and trailer, if any) has been verified.
    Done,
}

/// What one pass over the buffer achieved.
enum Step {
    /// Something was consumed; go round again.
    Progressed,
    /// Not enough buffered to finish this part of the framing.
    NeedMore,
    /// The stream is complete.
    Done,
}

/// Decodes one signed aws-chunked body, verifying the chunk chain as it goes.
///
/// Feed it whatever arrives with [`decode`](Self::decode) — frame boundaries mean
/// nothing to the framing — and call [`finish`](Self::finish) when the body ends.
pub struct SignedChunkDecoder {
    chain: SignedChunkedPayload,
    /// The signature the next link is chained from.
    previous_signature: String,
    declared_length: u64,
    decoded: u64,
    /// Wire bytes received but not yet parsed.
    buffer: Vec<u8>,
    phase: Phase,
    chunk_remaining: u64,
    chunk_signature: String,
    chunk_hasher: Sha256,
    chunk_is_last: bool,
}

impl SignedChunkDecoder {
    /// Feed wire bytes; get back the decoded payload bytes they contained (possibly
    /// none, when the input only carried framing).
    pub fn decode(&mut self, input: &[u8]) -> Result<Vec<u8>, GatewayError> {
        self.buffer.extend_from_slice(input);
        let mut out = Vec::new();

        loop {
            let step = match self.phase {
                Phase::ChunkHeader => self.read_chunk_header()?,
                Phase::ChunkData => self.read_chunk_data(&mut out)?,
                Phase::ChunkEnd => self.read_chunk_end()?,
                Phase::Trailer => self.read_trailer()?,
                Phase::Done => Step::Done,
            };
            match step {
                Step::Progressed => continue,
                Step::NeedMore => break,
                Step::Done => {
                    if !self.buffer.is_empty() {
                        return Err(GatewayError::InvalidRequest(
                            "trailing bytes after the final chunk of an aws-chunked body".into(),
                        ));
                    }
                    break;
                }
            }
        }

        Ok(out)
    }

    /// Whether the chain has verified to its end *and* the payload is exactly as long
    /// as the client declared.
    ///
    /// This is the only state in which it is safe to let the backend see a complete
    /// body: anything less means some link — a chunk signature, the final chunk, the
    /// trailer — is still unchecked, or the byte count does not match what the caller
    /// signed for. `false` while more is expected; it never goes back to `false` once
    /// true.
    pub fn is_complete(&self) -> bool {
        self.phase == Phase::Done && self.decoded == self.declared_length
    }

    /// The body has ended: the chain must have ended with it.
    pub fn finish(&mut self) -> Result<(), GatewayError> {
        // The final chunk's own CRLF is the last thing on the wire, and SDKs disagree on
        // whether they send it at all — so a body that simply stops after the final
        // chunk has ended properly.
        if self.phase == Phase::ChunkEnd
            && self.chunk_is_last
            && !self.chain.expects_trailer
            && self.buffer.len() < 2
        {
            self.verify_chunk()?;
            self.buffer.clear();
            self.phase = Phase::Done;
        }

        // Likewise the blank line that closes a trailing-header block: at the end of the
        // body, whatever is left *is* the block.
        if self.phase == Phase::Trailer && !self.buffer.is_empty() {
            let block = String::from_utf8(std::mem::take(&mut self.buffer)).map_err(|_| {
                GatewayError::InvalidRequest("trailing headers are not valid UTF-8".into())
            })?;
            self.verify_trailer(&block)?;
            self.phase = Phase::Done;
        }

        if self.phase != Phase::Done {
            return Err(GatewayError::InvalidRequest(
                "the aws-chunked body ended before its final chunk".into(),
            ));
        }
        if self.decoded != self.declared_length {
            return Err(GatewayError::InvalidRequest(format!(
                "the body carried {} bytes, but x-amz-decoded-content-length declared {}",
                self.decoded, self.declared_length
            )));
        }
        Ok(())
    }

    fn consume(&mut self, count: usize) {
        self.buffer.drain(..count);
    }

    fn read_chunk_header(&mut self) -> Result<Step, GatewayError> {
        let Some(end) = find_crlf(&self.buffer) else {
            if self.buffer.len() > MAX_CHUNK_HEADER_LEN {
                return Err(GatewayError::InvalidRequest(
                    "malformed aws-chunked framing: no chunk header in sight".into(),
                ));
            }
            return Ok(Step::NeedMore);
        };
        if end > MAX_CHUNK_HEADER_LEN {
            return Err(GatewayError::InvalidRequest(
                "malformed aws-chunked framing: chunk header is implausibly long".into(),
            ));
        }

        let (size, signature) = parse_chunk_header(&self.buffer[..end])?;
        // The declared decoded length bounds the whole body, so a chunk claiming more
        // than is left is refused before a single byte of it is forwarded.
        if size > self.declared_length.saturating_sub(self.decoded) {
            return Err(GatewayError::InvalidRequest(format!(
                "aws-chunked body declared {} bytes but its chunks carry more",
                self.declared_length
            )));
        }

        self.consume(end + 2);
        self.chunk_remaining = size;
        self.chunk_signature = signature;
        self.chunk_hasher = Sha256::new();
        self.chunk_is_last = size == 0;
        self.phase = Phase::ChunkData;
        Ok(Step::Progressed)
    }

    fn read_chunk_data(&mut self, out: &mut Vec<u8>) -> Result<Step, GatewayError> {
        if self.chunk_remaining == 0 {
            self.phase = Phase::ChunkEnd;
            return Ok(Step::Progressed);
        }
        if self.buffer.is_empty() {
            return Ok(Step::NeedMore);
        }

        let take = self.chunk_remaining.min(self.buffer.len() as u64) as usize;
        self.chunk_hasher.update(&self.buffer[..take]);
        out.extend_from_slice(&self.buffer[..take]);
        self.consume(take);
        self.chunk_remaining -= take as u64;
        self.decoded += take as u64;
        Ok(Step::Progressed)
    }

    fn read_chunk_end(&mut self) -> Result<Step, GatewayError> {
        let terminated = match self.buffer.as_slice() {
            // Half of the CRLF, or nothing yet. Whether that is the end of the body is
            // `finish`'s decision, not this one's.
            [] | [b'\r'] => return Ok(Step::NeedMore),
            [b'\r', b'\n', ..] => true,
            _ => false,
        };

        if terminated {
            self.consume(2);
        } else if !(self.chunk_is_last && self.chain.expects_trailer) {
            return Err(GatewayError::InvalidRequest(
                "malformed aws-chunked framing: a chunk is not terminated by CRLF".into(),
            ));
        }
        // A trailing-header block is allowed to follow the final chunk immediately:
        // the AWS wire examples show `0;chunk-signature=…\r\n` and then the headers,
        // while the SDK encoders terminate the (empty) final chunk first. Both parse.

        self.verify_chunk()?;

        self.phase = match (self.chunk_is_last, self.chain.expects_trailer) {
            (true, true) => Phase::Trailer,
            (true, false) => Phase::Done,
            (false, _) => Phase::ChunkHeader,
        };
        Ok(Step::Progressed)
    }

    /// Check the chunk just read against the chain, and make it the chain's new head.
    fn verify_chunk(&mut self) -> Result<(), GatewayError> {
        let data_hash = hex_encode(std::mem::take(&mut self.chunk_hasher).finalize());
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{}\n{}\n{}",
            self.chain.timestamp,
            self.chain.scope,
            self.previous_signature,
            sha256_hex(b""),
            data_hash,
        );
        let expected = self.sign(&string_to_sign);

        if !constant_time_eq(expected.as_bytes(), self.chunk_signature.as_bytes()) {
            return Err(GatewayError::SignatureInvalid);
        }

        self.previous_signature = std::mem::take(&mut self.chunk_signature);
        Ok(())
    }

    /// The trailing headers and the signature over them.
    ///
    /// Wire form, after the final chunk:
    ///
    /// ```text
    /// x-amz-checksum-crc32:wdBDMA==\r\n
    /// x-amz-trailer-signature:<64 hex>\r\n
    /// \r\n
    /// ```
    fn read_trailer(&mut self) -> Result<Step, GatewayError> {
        let Some(end) = find_double_crlf(&self.buffer) else {
            if self.buffer.len() > MAX_TRAILER_LEN {
                return Err(GatewayError::InvalidRequest(
                    "malformed aws-chunked framing: trailing headers never end".into(),
                ));
            }
            return Ok(Step::NeedMore);
        };

        let block = String::from_utf8(self.buffer[..end].to_vec()).map_err(|_| {
            GatewayError::InvalidRequest("trailing headers are not valid UTF-8".into())
        })?;
        self.consume(end + 2);

        self.verify_trailer(&block)?;
        self.phase = Phase::Done;
        Ok(Step::Progressed)
    }

    /// Check a trailing-header block against the chain's last link.
    fn verify_trailer(&mut self, block: &str) -> Result<(), GatewayError> {
        let mut canonical = String::new();
        let mut signature = None;
        for line in block.split("\r\n").filter(|line| !line.is_empty()) {
            let (name, value) = line.split_once(':').ok_or_else(|| {
                GatewayError::InvalidRequest("a trailing header has no value".into())
            })?;
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            if name == "x-amz-trailer-signature" {
                signature = Some(value.to_string());
            } else {
                canonical.push_str(&format!("{}:{}\n", name, value));
            }
        }

        let signature = signature.ok_or_else(|| {
            GatewayError::InvalidRequest(
                "the trailing headers of a signed aws-chunked body carry no signature".into(),
            )
        })?;

        let string_to_sign = format!(
            "AWS4-HMAC-SHA256-TRAILER\n{}\n{}\n{}\n{}",
            self.chain.timestamp,
            self.chain.scope,
            self.previous_signature,
            sha256_hex(canonical.as_bytes()),
        );
        if !constant_time_eq(self.sign(&string_to_sign).as_bytes(), signature.as_bytes()) {
            return Err(GatewayError::SignatureInvalid);
        }

        Ok(())
    }

    fn sign(&self, string_to_sign: &str) -> String {
        hmac_sha256_hex(&self.chain.signing_key, string_to_sign.as_bytes())
    }
}

/// `<hex-size>;chunk-signature=<64 hex>` → size and signature.
fn parse_chunk_header(line: &[u8]) -> Result<(u64, String), GatewayError> {
    let malformed = || GatewayError::InvalidRequest("malformed aws-chunked chunk header".into());

    let line = std::str::from_utf8(line).map_err(|_| malformed())?;
    let (size, extension) = line.split_once(';').ok_or_else(|| {
        GatewayError::InvalidRequest(
            "an aws-chunked chunk header carries no chunk-signature".into(),
        )
    })?;
    let size = u64::from_str_radix(size.trim(), 16).map_err(|_| malformed())?;

    let signature = extension
        .trim()
        .strip_prefix("chunk-signature=")
        .ok_or_else(|| {
            GatewayError::InvalidRequest(
                "an aws-chunked chunk header carries no chunk-signature".into(),
            )
        })?;
    // Length and alphabet are checked here so that a garbage signature is a clear
    // framing error rather than an indistinguishable "signature does not match".
    if signature.len() != 64 || !signature.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(GatewayError::InvalidRequest(
            "an aws-chunked chunk-signature is not a SHA-256 HMAC".into(),
        ));
    }

    Ok((size, signature.to_string()))
}

fn find_crlf(haystack: &[u8]) -> Option<usize> {
    haystack.windows(2).position(|pair| pair == b"\r\n")
}

/// The end of a header block: the position of the `\r\n` that stands alone.
fn find_double_crlf(haystack: &[u8]) -> Option<usize> {
    haystack
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMESTAMP: &str = "20260912T120000Z";
    const SCOPE: &str = "20260912/us-east-1/s3/aws4_request";
    const SEED: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    fn chain(expects_trailer: bool) -> SignedChunkedPayload {
        SignedChunkedPayload {
            seed_signature: SEED.into(),
            signing_key: derive_signing_key("secret", "20260912", "us-east-1", "s3"),
            timestamp: TIMESTAMP.into(),
            scope: SCOPE.into(),
            expects_trailer,
        }
    }

    /// The client side of the protocol: what an SDK puts on the wire.
    ///
    /// Written out rather than driven through the decoder's own helpers, so a change in
    /// the decoder cannot quietly redefine the format it accepts.
    struct Client {
        chain: SignedChunkedPayload,
        previous: String,
    }

    impl Client {
        fn new(chain: &SignedChunkedPayload) -> Self {
            Self {
                chain: chain.clone(),
                previous: chain.seed_signature.clone(),
            }
        }

        fn sign(&self, string_to_sign: &str) -> String {
            hmac_sha256_hex(&self.chain.signing_key, string_to_sign.as_bytes())
        }

        fn chunk(&mut self, data: &[u8]) -> Vec<u8> {
            let signature = self.sign(&format!(
                "AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{}\n{}\n{}",
                self.chain.timestamp,
                self.chain.scope,
                self.previous,
                sha256_hex(b""),
                sha256_hex(data),
            ));
            self.previous = signature.clone();

            let mut out =
                format!("{:x};chunk-signature={}\r\n", data.len(), signature).into_bytes();
            out.extend_from_slice(data);
            out.extend_from_slice(b"\r\n");
            out
        }

        fn trailer(&mut self, name: &str, value: &str) -> Vec<u8> {
            let canonical = format!("{}:{}\n", name, value);
            let signature = self.sign(&format!(
                "AWS4-HMAC-SHA256-TRAILER\n{}\n{}\n{}\n{}",
                self.chain.timestamp,
                self.chain.scope,
                self.previous,
                sha256_hex(canonical.as_bytes()),
            ));
            format!("{name}:{value}\r\nx-amz-trailer-signature:{signature}\r\n\r\n").into_bytes()
        }

        /// A whole body, chunked at `chunk_size`.
        fn body(&mut self, payload: &[u8], chunk_size: usize) -> Vec<u8> {
            let mut out = Vec::new();
            for piece in payload.chunks(chunk_size.max(1)) {
                out.extend_from_slice(&self.chunk(piece));
            }
            out.extend_from_slice(&self.chunk(b""));
            out
        }
    }

    /// Feed a whole body in one go.
    fn decode_all(
        chain: &SignedChunkedPayload,
        wire: &[u8],
        declared: u64,
    ) -> Result<Vec<u8>, GatewayError> {
        let mut decoder = chain.decoder(declared);
        let out = decoder.decode(wire)?;
        decoder.finish()?;
        Ok(out)
    }

    #[test]
    fn the_payload_mode_is_read_from_the_content_sha256_header() {
        let mode = |value: &str| {
            let mut headers = http::HeaderMap::new();
            headers.insert("x-amz-content-sha256", value.parse().unwrap());
            PayloadMode::from_headers(&headers)
        };

        assert_eq!(
            mode(STREAMING_SIGNED),
            PayloadMode::SignedChunked { trailer: false }
        );
        assert_eq!(
            mode(STREAMING_SIGNED_TRAILER),
            PayloadMode::SignedChunked { trailer: true }
        );
        // The three modes the gateway can forward untouched.
        assert_eq!(mode("UNSIGNED-PAYLOAD"), PayloadMode::AsSent);
        assert_eq!(
            mode("STREAMING-UNSIGNED-PAYLOAD-TRAILER"),
            PayloadMode::AsSent
        );
        assert_eq!(mode(&sha256_hex(b"body")), PayloadMode::AsSent);
        assert_eq!(
            PayloadMode::from_headers(&http::HeaderMap::new()),
            PayloadMode::AsSent
        );
    }

    #[test]
    fn a_signed_chunked_body_decodes_to_the_bytes_the_client_sent() {
        let chain = chain(false);
        let payload: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let wire = Client::new(&chain).body(&payload, 1024);

        // The framing really is larger than the payload: this is the length mismatch
        // that makes forwarding the wire body wrong.
        assert!(wire.len() > payload.len());
        assert_eq!(
            decode_all(&chain, &wire, payload.len() as u64).unwrap(),
            payload
        );
    }

    #[test]
    fn a_body_is_incomplete_until_its_last_link_has_verified() {
        // What the data path withholds its final byte on. Splitting the wire exactly
        // where an attacker would — after the last payload byte, before the tail that
        // carries the failing signature — must not look complete.
        let chain = chain(false);
        let mut client = Client::new(&chain);
        let payload = b"the bytes the client signed for";
        let mut wire = client.chunk(payload);
        let tail = wire.split_off(wire.len() - 2); // the chunk's own CRLF
        let last = client.chunk(b"");

        let mut decoder = chain.decoder(payload.len() as u64);
        assert_eq!(decoder.decode(&wire).unwrap(), payload);
        // Every payload byte is out, and the declared length is satisfied — but the
        // chunk's signature has not been checked yet.
        assert!(!decoder.is_complete());

        decoder.decode(&tail).unwrap();
        // The data chunk verifies here, but the body could still stop short.
        assert!(!decoder.is_complete());

        decoder.decode(&last).unwrap();
        assert!(decoder.is_complete());
        decoder.finish().unwrap();
    }

    #[test]
    fn a_trailer_the_chain_still_owes_leaves_the_body_incomplete() {
        let chain = chain(true);
        let mut client = Client::new(&chain);
        let mut wire = client.chunk(b"body");
        wire.extend_from_slice(&client.chunk(b""));

        let mut decoder = chain.decoder(4);
        assert_eq!(decoder.decode(&wire).unwrap(), b"body");
        // Both chunks have verified and the length matches; the trailer has not.
        assert!(!decoder.is_complete());

        decoder
            .decode(&client.trailer("x-amz-checksum-crc32", "wdBDMA=="))
            .unwrap();
        assert!(decoder.is_complete());
    }

    #[test]
    fn an_empty_payload_is_just_the_final_chunk() {
        let chain = chain(false);
        let wire = Client::new(&chain).body(b"", 64);
        assert!(decode_all(&chain, &wire, 0).unwrap().is_empty());
    }

    #[test]
    fn the_framing_survives_arriving_one_byte_at_a_time() {
        // Frame boundaries are not chunk boundaries: a chunk header, its data and its
        // CRLF can each be split across TCP reads.
        let chain = chain(false);
        let payload = b"the quick brown fox jumps over the lazy dog".repeat(7);
        let wire = Client::new(&chain).body(&payload, 33);

        let mut decoder = chain.decoder(payload.len() as u64);
        let mut out = Vec::new();
        for byte in &wire {
            out.extend_from_slice(&decoder.decode(&[*byte]).unwrap());
        }
        decoder.finish().unwrap();
        assert_eq!(out, payload);
    }

    #[test]
    fn a_final_chunk_without_its_trailing_crlf_is_accepted() {
        // SDKs disagree on whether the last chunk's CRLF is sent at all.
        let chain = chain(false);
        let payload = b"body";
        let mut wire = Client::new(&chain).body(payload, 64);
        assert_eq!(&wire[wire.len() - 2..], b"\r\n");
        wire.truncate(wire.len() - 2);

        assert_eq!(decode_all(&chain, &wire, 4).unwrap(), payload);
    }

    #[test]
    fn a_flipped_payload_byte_fails_verification() {
        let chain = chain(false);
        let payload = b"the bytes the client signed for".to_vec();
        let mut wire = Client::new(&chain).body(&payload, 64);
        let at = wire.len() - 10;
        wire[at] ^= 0x01;

        assert!(matches!(
            decode_all(&chain, &wire, payload.len() as u64),
            Err(GatewayError::SignatureInvalid)
        ));
    }

    #[test]
    fn a_chain_rooted_in_the_wrong_seed_fails_on_the_first_chunk() {
        // This is the case the gateway used to create for itself by re-signing: a
        // correct body under a seed the verifier does not share.
        let chain = chain(false);
        let mut other = chain.clone();
        other.seed_signature = "f".repeat(64);
        let wire = Client::new(&other).body(b"payload", 64);

        assert!(matches!(
            decode_all(&chain, &wire, 7),
            Err(GatewayError::SignatureInvalid)
        ));
    }

    #[test]
    fn chunks_cannot_be_reordered_or_replayed() {
        // Each signature covers the previous one, so two chunks of a valid body cannot
        // be swapped even though each chunk is individually well-formed.
        let chain = chain(false);
        let mut client = Client::new(&chain);
        let first = client.chunk(b"aaaa");
        let second = client.chunk(b"bbbb");
        let last = client.chunk(b"");

        let mut wire = Vec::new();
        wire.extend_from_slice(&second);
        wire.extend_from_slice(&first);
        wire.extend_from_slice(&last);

        assert!(matches!(
            decode_all(&chain, &wire, 8),
            Err(GatewayError::SignatureInvalid)
        ));
    }

    #[test]
    fn a_body_that_stops_before_its_final_chunk_is_incomplete() {
        let chain = chain(false);
        let mut client = Client::new(&chain);
        let wire = client.chunk(b"half an upload");

        let mut decoder = chain.decoder(14);
        assert_eq!(decoder.decode(&wire).unwrap(), b"half an upload");
        let err = decoder.finish().unwrap_err();
        assert!(matches!(err, GatewayError::InvalidRequest(_)), "{err:?}");
    }

    #[test]
    fn a_body_shorter_than_it_declared_is_refused() {
        let chain = chain(false);
        let wire = Client::new(&chain).body(b"four", 64);
        // The client signed for four bytes but told us to expect ten: forwarding this
        // would be a short PUT the backend hangs on.
        let err = decode_all(&chain, &wire, 10).unwrap_err();
        assert!(matches!(err, GatewayError::InvalidRequest(_)), "{err:?}");
    }

    #[test]
    fn a_body_longer_than_it_declared_is_refused_before_the_extra_bytes_are_forwarded() {
        let chain = chain(false);
        let wire = Client::new(&chain).body(b"ten bytes!", 4);

        let mut decoder = chain.decoder(4);
        let err = decoder.decode(&wire).unwrap_err();
        assert!(matches!(err, GatewayError::InvalidRequest(_)), "{err:?}");
    }

    #[test]
    fn bytes_after_the_final_chunk_are_refused() {
        let chain = chain(false);
        let mut wire = Client::new(&chain).body(b"body", 64);
        wire.extend_from_slice(b"smuggled");

        let err = decode_all(&chain, &wire, 4).unwrap_err();
        assert!(matches!(err, GatewayError::InvalidRequest(_)), "{err:?}");
    }

    #[test]
    fn a_chunk_header_that_never_ends_does_not_buffer_without_bound() {
        let chain = chain(false);
        let mut decoder = chain.decoder(1 << 20);
        let err = loop {
            match decoder.decode(&b"0".repeat(256)) {
                Ok(_) => assert!(
                    decoder.buffer.len() <= MAX_CHUNK_HEADER_LEN + 256,
                    "buffered {} bytes",
                    decoder.buffer.len()
                ),
                Err(err) => break err,
            }
        };
        assert!(matches!(err, GatewayError::InvalidRequest(_)), "{err:?}");
    }

    #[test]
    fn a_chunk_header_without_a_signature_is_a_framing_error_not_a_signature_error() {
        // Plain HTTP chunked encoding, which is what a client that forgot to enable
        // aws-chunked signing sends.
        let chain = chain(false);
        let err = decode_all(&chain, b"4\r\nbody\r\n0\r\n\r\n", 4).unwrap_err();
        assert!(matches!(err, GatewayError::InvalidRequest(_)), "{err:?}");
    }

    #[test]
    fn a_chunk_signature_that_is_not_a_hash_is_rejected_by_shape() {
        let chain = chain(false);
        let err = decode_all(&chain, b"4;chunk-signature=nope\r\nbody\r\n", 4).unwrap_err();
        assert!(matches!(err, GatewayError::InvalidRequest(_)), "{err:?}");
    }

    #[test]
    fn a_trailing_checksum_is_verified_as_part_of_the_chain() {
        let chain = chain(true);
        let mut client = Client::new(&chain);
        let payload = b"checksummed body".to_vec();

        let mut wire = client.chunk(&payload);
        wire.extend_from_slice(&client.chunk(b""));
        wire.extend_from_slice(&client.trailer("x-amz-checksum-crc32", "wdBDMA=="));

        assert_eq!(
            decode_all(&chain, &wire, payload.len() as u64).unwrap(),
            payload
        );
    }

    #[test]
    fn a_trailer_block_may_follow_the_final_chunk_with_no_crlf_between_them() {
        // The AWS wire examples put the trailing headers straight after the final chunk
        // line; the SDK encoders terminate the empty final chunk first. Both are real.
        let chain = chain(true);
        let mut client = Client::new(&chain);
        let mut wire = client.chunk(b"body");
        let mut last = client.chunk(b"");
        assert_eq!(&last[last.len() - 2..], b"\r\n");
        last.truncate(last.len() - 2);
        wire.extend_from_slice(&last);
        wire.extend_from_slice(&client.trailer("x-amz-checksum-crc32", "wdBDMA=="));

        assert_eq!(decode_all(&chain, &wire, 4).unwrap(), b"body");
    }

    #[test]
    fn a_trailer_block_without_its_closing_blank_line_is_accepted() {
        let chain = chain(true);
        let mut client = Client::new(&chain);
        let mut wire = client.chunk(b"body");
        wire.extend_from_slice(&client.chunk(b""));
        let mut trailer = client.trailer("x-amz-checksum-crc32", "wdBDMA==");
        trailer.truncate(trailer.len() - 2);
        wire.extend_from_slice(&trailer);

        assert_eq!(decode_all(&chain, &wire, 4).unwrap(), b"body");
    }

    #[test]
    fn a_tampered_trailing_header_fails_verification() {
        let chain = chain(true);
        let mut client = Client::new(&chain);
        let mut wire = client.chunk(b"body");
        wire.extend_from_slice(&client.chunk(b""));
        wire.extend_from_slice(&client.trailer("x-amz-checksum-crc32", "wdBDMA=="));

        let tampered = String::from_utf8(wire)
            .unwrap()
            .replace("wdBDMA==", "AAAAAA==")
            .into_bytes();

        assert!(matches!(
            decode_all(&chain, &tampered, 4),
            Err(GatewayError::SignatureInvalid)
        ));
    }

    #[test]
    fn a_trailer_the_client_promised_but_did_not_send_is_incomplete() {
        let chain = chain(true);
        let mut client = Client::new(&chain);
        let mut wire = client.chunk(b"body");
        wire.extend_from_slice(&client.chunk(b""));

        let mut decoder = chain.decoder(4);
        decoder.decode(&wire).unwrap();
        let err = decoder.finish().unwrap_err();
        assert!(matches!(err, GatewayError::InvalidRequest(_)), "{err:?}");
    }

    #[test]
    fn trailing_headers_without_a_signature_are_refused() {
        let chain = chain(true);
        let mut client = Client::new(&chain);
        let mut wire = client.chunk(b"body");
        wire.extend_from_slice(&client.chunk(b""));
        wire.extend_from_slice(b"x-amz-checksum-crc32:wdBDMA==\r\n\r\n");

        let err = decode_all(&chain, &wire, 4).unwrap_err();
        assert!(matches!(err, GatewayError::InvalidRequest(_)), "{err:?}");
    }

    #[test]
    fn the_signing_key_never_appears_in_a_debug_dump() {
        let dump = format!("{:?}", chain(false));
        assert!(dump.contains("<redacted>"), "{dump}");
        let key = hex_encode(derive_signing_key("secret", "20260912", "us-east-1", "s3"));
        assert!(!dump.contains(&key), "{dump}");
    }
}
