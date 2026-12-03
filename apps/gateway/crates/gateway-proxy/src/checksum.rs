//! Verifying the digests a client volunteers on a request body.
//!
//! ADR-002 §7.1 decides this deployment's position: `Content-MD5` and the flexible
//! `x-amz-checksum-*` family are **verified when present and never required**. AWS
//! requires one on `PutObjectRetention` and `PutObjectLockConfiguration`; SigV4 already
//! covers the body here, so demanding a redundant hash would add no integrity and would
//! break exactly the streamed uploads AWS's own SDKs get wrong.
//!
//! "Never required" is not "never checked", and that distinction is the whole of this
//! module: accepting a body whose digest the client says is something else would be worse
//! than either requiring or ignoring the header, because the client has been told its
//! bytes arrived intact.
//!
//! The five algorithms are AWS's flexible-checksum set. `crc` and `sha1` come from crates
//! already in this workspace's dependency tree (via `regorus` and `sqlx`), so covering
//! them costs no new code in the build — and the current SDKs default to CRC32 on exactly
//! these verbs, which is why covering only the ones RustCrypto happens to provide would
//! have left the common case unchecked.
//!
//! ## Two shapes, one list of algorithms
//!
//! [`verify_body_digests`] has the body in hand: a lock request's XML document, which is
//! small and already buffered. An uploaded object is neither, and the checksum of a
//! chunked upload arrives *after* its payload — in a trailer — so there is nothing to
//! compare it with unless the digest was computed on the way past.
//! [`TrailerDigests`] is that: the algorithms `x-amz-trailer` announced, run over the
//! payload as it streams, checked when the trailer lands (SUP-999).
//!
//! Both go through [`Running`], so the set of algorithms this deployment verifies is
//! written once. A streaming upload silently skipping an algorithm the buffered path
//! checks is exactly the divergence that would make "verified when present" untrue in the
//! only case where the bytes are large enough to matter.

use base64::Engine as _;

use gateway_auth::sigv4::signature::sha256_hex;
use gateway_core::GatewayError;

/// Verify every digest header the request carries against `body`.
///
/// An `x-amz-checksum-*` naming an algorithm outside AWS's set is ignored rather than
/// refused: it is not a checksum this API defines, so there is nothing it could be wrong
/// about. A header this *can* verify and which does not match is `400 BadDigest`.
///
/// **Only for a request whose `x-amz-checksum-*` really is a digest of the body** — the
/// lock documents, where the body *is* what the client is describing. On
/// `CompleteMultipartUpload` the same header names the checksum of the assembled
/// **object**, so comparing it with the XML would refuse every correct upload; that path
/// uses [`verify_content_md5`] instead. See [`crate::multipart`].
pub fn verify_body_digests(headers: &http::HeaderMap, body: &[u8]) -> Result<(), GatewayError> {
    verify_content_md5(headers, body)?;

    for (name, value) in headers.iter() {
        let Some(algorithm) = name.as_str().strip_prefix("x-amz-checksum-") else {
            continue;
        };
        let Ok(declared) = value.to_str() else {
            return Err(GatewayError::BadDigest);
        };
        if let Some(expected) = checksum_of(algorithm, body) {
            if !matches(&expected, declared) {
                return Err(GatewayError::BadDigest);
            }
        }
    }
    Ok(())
}

/// Verify `Content-MD5` against `body`, and nothing else.
///
/// `Content-MD5` is one of S3's common request headers and always describes the message
/// body, whatever the operation — unlike `x-amz-checksum-*`, whose subject depends on the
/// verb. So this is the body check that is safe to make on any request, and it is what
/// the completion path wants.
pub fn verify_content_md5(headers: &http::HeaderMap, body: &[u8]) -> Result<(), GatewayError> {
    if let Some(declared) = text(headers, "content-md5") {
        if !matches(&md5_of(body), declared) {
            return Err(GatewayError::BadDigest);
        }
    }
    Ok(())
}

/// Hold a body to the `x-amz-content-sha256` the caller signed for it.
///
/// SigV4 signs the *declared* value — `gateway_auth::sigv4::signature` puts it into the
/// string to sign and never compares it with the bytes. For a body the gateway forwards,
/// the backend makes that comparison, because it is given the caller's own hash. So this
/// is for the requests where the gateway is the only party that will ever see the body:
/// without it the hash the caller signed for is checked by nobody (SUP-999).
///
/// Only a 64-character hex digest is a claim about these bytes. `UNSIGNED-PAYLOAD` — what
/// the AWS CLI sends on a completion — and every `STREAMING-…` literal state the opposite
/// and are held to nothing here; a chunked body's integrity is the decoder's business
/// (`gateway_auth::sigv4::chunked`), not this function's.
pub fn verify_content_sha256(headers: &http::HeaderMap, body: &[u8]) -> Result<(), GatewayError> {
    let Some(declared) = text(headers, "x-amz-content-sha256") else {
        return Ok(());
    };
    if declared.len() != 64 || !declared.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(());
    }
    // Hex case is the client's choice, not a mismatch. `sha256_hex` is the same function
    // the signer uses, so this cannot disagree with the hash the caller signed over.
    if !declared.eq_ignore_ascii_case(&sha256_hex(body)) {
        return Err(GatewayError::ContentSha256Mismatch);
    }
    Ok(())
}

/// Base64 of the named algorithm over `body`, or `None` when it is not one of AWS's.
///
/// The algorithm name arrives from the header, so it is matched case-insensitively — a
/// header name reaches here lowercased, but the comparison does not depend on that.
fn checksum_of(algorithm: &str, body: &[u8]) -> Option<String> {
    let mut running = Running::named(algorithm)?;
    running.update(body);
    Some(running.finish())
}

/// One flexible checksum, mid-computation.
///
/// The `crc` crate's `Digest` borrows its `Crc`, and a `Crc` is a lookup table built at
/// compile time — so the tables live in statics and a running digest borrows them for
/// `'static`, which is what lets this be held across a streaming body.
enum Running {
    Crc32(crc::Digest<'static, u32>),
    Crc32c(crc::Digest<'static, u32>),
    Crc64Nvme(crc::Digest<'static, u64>),
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
}

static CRC32: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC);
static CRC32C: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_ISCSI);
static CRC64NVME: crc::Crc<u64> = crc::Crc::<u64>::new(&crc::CRC_64_NVME);

impl Running {
    /// A digest for one of AWS's flexible-checksum algorithms, or `None` for a name
    /// outside that set.
    ///
    /// This match is the one list of algorithms this deployment verifies; both the
    /// buffered and the streaming path read it.
    fn named(algorithm: &str) -> Option<Self> {
        match algorithm.to_ascii_lowercase().as_str() {
            "crc32" => Some(Self::Crc32(CRC32.digest())),
            "crc32c" => Some(Self::Crc32c(CRC32C.digest())),
            "crc64nvme" => Some(Self::Crc64Nvme(CRC64NVME.digest())),
            "sha1" => Some(Self::Sha1(Default::default())),
            "sha256" => Some(Self::Sha256(Default::default())),
            // Not an algorithm this API defines. `-algorithm`, which names one rather
            // than carrying a value, lands here too and is correctly ignored.
            _ => None,
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        use sha1::Digest as _;
        match self {
            Self::Crc32(digest) | Self::Crc32c(digest) => digest.update(bytes),
            Self::Crc64Nvme(digest) => digest.update(bytes),
            Self::Sha1(digest) => digest.update(bytes),
            Self::Sha256(digest) => digest.update(bytes),
        }
    }

    /// The value as AWS writes it in a header: base64 of the big-endian digest.
    fn finish(self) -> String {
        use sha1::Digest as _;
        let digest = match self {
            Self::Crc32(digest) | Self::Crc32c(digest) => digest.finalize().to_be_bytes().to_vec(),
            Self::Crc64Nvme(digest) => digest.finalize().to_be_bytes().to_vec(),
            Self::Sha1(digest) => digest.finalize().to_vec(),
            Self::Sha256(digest) => digest.finalize().to_vec(),
        };
        base64::engine::general_purpose::STANDARD.encode(digest)
    }
}

/// The checksums a chunked upload announced it would send in a trailer, running over the
/// payload so that the value which arrives after it can be held to the bytes it
/// describes.
///
/// `x-amz-trailer` is a signed header, so what it names is the caller's own statement of
/// what will follow. Preparing from it rather than from the trailer itself is what makes
/// a streaming check possible at all: by the time the trailer arrives the payload is
/// gone, and the gateway will not buffer an object to get it back.
pub(crate) struct TrailerDigests {
    /// One per announced `x-amz-checksum-*`, keyed by that header's full lowercased name.
    announced: Vec<(String, Running)>,
}

impl TrailerDigests {
    /// The digests this request's `x-amz-trailer` named, ready to run.
    ///
    /// A name that is not a checksum header, or names an algorithm outside AWS's set, is
    /// not prepared for: there is no value this API could compute for it, so there is
    /// nothing it could later be wrong about.
    pub(crate) fn announced(headers: &http::HeaderMap) -> Self {
        let announced = headers
            .get_all("x-amz-trailer")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .filter_map(|name| {
                let name = name.trim().to_ascii_lowercase();
                let algorithm = name.strip_prefix("x-amz-checksum-")?;
                let running = Running::named(algorithm)?;
                Some((name, running))
            })
            .collect();
        Self { announced }
    }

    /// Payload bytes, in order, exactly once each.
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        for (_, running) in &mut self.announced {
            running.update(bytes);
        }
    }

    /// Check the trailing headers the body actually sent against the payload that went
    /// past.
    ///
    /// An announced checksum that never arrives is no error — nothing required the
    /// caller to send it. One that arrives and does not match is `400 BadDigest`, the
    /// same answer the buffered path gives. One that arrives *unannounced* is refused
    /// too: `x-amz-trailer` is signed, so a body sending a trailer it never declared has
    /// contradicted its own signature, and the alternative is to accept a claim about
    /// the bytes that nothing checked.
    pub(crate) fn verify(mut self, trailers: &[(String, String)]) -> Result<(), GatewayError> {
        for (name, declared) in trailers {
            let Some(algorithm) = name.strip_prefix("x-amz-checksum-") else {
                continue;
            };
            match self.announced.iter().position(|(sent, _)| sent == name) {
                Some(at) => {
                    let (_, running) = self.announced.remove(at);
                    if !matches(&running.finish(), declared) {
                        return Err(GatewayError::BadDigest);
                    }
                }
                // Not an algorithm this API defines: nothing to be wrong about, exactly
                // as the buffered path treats it.
                None if Running::named(algorithm).is_none() => continue,
                None => {
                    return Err(GatewayError::InvalidRequest(format!(
                        "the body sent a trailing {} that the request never announced in \
                         x-amz-trailer, so there is nothing to verify it as",
                        name
                    )))
                }
            }
        }
        // What is left announced never arrived, and nothing required it to.
        Ok(())
    }
}

fn md5_of(body: &[u8]) -> String {
    use md5::Digest as _;
    base64::engine::general_purpose::STANDARD.encode(md5::Md5::digest(body))
}

/// Whether a declared digest matches, tolerating the surrounding whitespace and the
/// quotes some clients put around a header value.
fn matches(expected: &str, declared: &str) -> bool {
    expected == declared.trim().trim_matches('"')
}

fn text<'h>(headers: &'h http::HeaderMap, name: &str) -> Option<&'h str> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BODY: &[u8] = b"<LegalHold><Status>ON</Status></LegalHold>";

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

    #[test]
    fn a_body_with_no_digest_header_is_accepted() {
        // ADR-002 §7.1, the one place this contract is deliberately laxer than AWS, which
        // answers 400 here. Accepting a request AWS would refuse never breaks a client.
        assert!(verify_body_digests(&http::HeaderMap::new(), BODY).is_ok());
        assert!(
            verify_body_digests(&headers(&[("content-type", "application/xml")]), BODY).is_ok()
        );
    }

    #[test]
    fn every_algorithm_aws_defines_is_verified_when_it_is_sent() {
        // The SDKs default to CRC32 on these verbs, so an implementation that covered only
        // SHA-256 would have left the common case unchecked — which is what "verified when
        // present" would then have meant in practice.
        for algorithm in ["crc32", "crc32c", "crc64nvme", "sha1", "sha256"] {
            let header = format!("x-amz-checksum-{algorithm}");
            let correct = checksum_of(algorithm, BODY).expect(algorithm);

            assert!(
                verify_body_digests(&headers(&[(&header, &correct)]), BODY).is_ok(),
                "{algorithm}: a correct checksum was refused"
            );

            let wrong = checksum_of(algorithm, b"other bytes").expect(algorithm);
            let err = verify_body_digests(&headers(&[(&header, &wrong)]), BODY).unwrap_err();
            assert_eq!(
                err.to_s3_error().code,
                "BadDigest",
                "{algorithm}: a wrong checksum was accepted"
            );
        }
    }

    #[test]
    fn the_crc32_vector_matches_the_one_the_sdk_sends() {
        // Pinned against values computed outside this code — `zlib.crc32` and a
        // Castagnoli reference implementation — so picking the wrong CRC *catalogue*,
        // ISO-HDLC against ISCSI, cannot pass by agreeing with itself.
        assert_eq!(checksum_of("crc32", b"data").as_deref(), Some("rfPzYw=="));
        assert_eq!(checksum_of("crc32c", b"data").as_deref(), Some("rth90Q=="));
        assert_eq!(
            checksum_of("sha256", b"").as_deref(),
            Some("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=")
        );
    }

    #[test]
    fn content_md5_is_verified_too_and_independently() {
        let correct = md5_of(BODY);
        assert!(verify_body_digests(&headers(&[("content-md5", &correct)]), BODY).is_ok());
        // Quotes and whitespace are a client's, not a mismatch.
        assert!(verify_body_digests(
            &headers(&[("content-md5", &format!("  \"{correct}\"  "))]),
            BODY
        )
        .is_ok());

        let err = verify_body_digests(
            &headers(&[("content-md5", "d41d8cd98f00b204e9800998ecf8427e")]),
            BODY,
        )
        .unwrap_err();
        assert_eq!(err.to_s3_error().code, "BadDigest");

        // A correct MD5 does not excuse a wrong checksum, and vice versa: each header is
        // a separate claim about the same bytes.
        let wrong_crc = checksum_of("crc32", b"other").unwrap();
        assert_eq!(
            verify_body_digests(
                &headers(&[
                    ("content-md5", &correct),
                    ("x-amz-checksum-crc32", &wrong_crc)
                ]),
                BODY,
            )
            .unwrap_err()
            .to_s3_error()
            .code,
            "BadDigest"
        );
    }

    #[test]
    fn an_algorithm_this_api_does_not_define_is_ignored_rather_than_refused() {
        // There is nothing a checksum we do not define could be wrong about, and
        // `x-amz-sdk-checksum-algorithm` / `x-amz-checksum-algorithm` name an algorithm
        // rather than carrying a value — refusing either would reject a working client.
        for (name, value) in [
            ("x-amz-checksum-whirlpool", "whatever"),
            ("x-amz-checksum-algorithm", "CRC32"),
            ("x-amz-sdk-checksum-algorithm", "CRC32"),
        ] {
            assert!(
                verify_body_digests(&headers(&[(name, value)]), BODY).is_ok(),
                "{name}"
            );
        }
    }

    /// Feed `body` through a trailer digest in pieces of `piece` bytes, and check the
    /// trailing headers `trailers` against it.
    fn streamed(
        announced: &str,
        body: &[u8],
        piece: usize,
        trailers: &[(&str, &str)],
    ) -> Result<(), GatewayError> {
        let mut digests = TrailerDigests::announced(&headers(&[("x-amz-trailer", announced)]));
        for slice in body.chunks(piece.max(1)) {
            digests.update(slice);
        }
        digests.verify(
            &trailers
                .iter()
                .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn a_streamed_digest_agrees_with_the_buffered_one_whatever_the_frame_sizes() {
        // The two paths share `Running`, and this is what holds them to the same answer:
        // a trailing checksum is only worth checking if the value it is compared against
        // is the one the client would have computed over the whole payload.
        for algorithm in ["crc32", "crc32c", "crc64nvme", "sha1", "sha256"] {
            let name = format!("x-amz-checksum-{algorithm}");
            let correct = checksum_of(algorithm, BODY).expect(algorithm);

            for piece in [1usize, 7, BODY.len(), 4096] {
                assert!(
                    streamed(&name, BODY, piece, &[(&name, &correct)]).is_ok(),
                    "{algorithm} in pieces of {piece}: a correct checksum was refused"
                );
            }

            let wrong = checksum_of(algorithm, b"other bytes").expect(algorithm);
            assert!(
                matches!(
                    streamed(&name, BODY, 7, &[(&name, &wrong)]),
                    Err(GatewayError::BadDigest)
                ),
                "{algorithm}: a wrong checksum was accepted"
            );
        }
    }

    #[test]
    fn a_trailer_is_required_of_nobody_and_invented_by_nobody() {
        let name = "x-amz-checksum-crc32";
        let correct = checksum_of("crc32", BODY).unwrap();

        // Announced and never sent: nothing required the caller to send it.
        assert!(streamed(name, BODY, 7, &[]).is_ok());
        // Sent unannounced: no digest was prepared, so there is nothing to compare it
        // with — and `x-amz-trailer` is signed, so the body has contradicted itself.
        assert!(matches!(
            streamed("", BODY, 7, &[(name, &correct)]),
            Err(GatewayError::InvalidRequest(_))
        ));
        // Unannounced, and not an algorithm this API defines: ignored, as in the
        // buffered path.
        assert!(streamed("", BODY, 7, &[("x-amz-checksum-whirlpool", "whatever")]).is_ok());
        // A trailing header that is not a checksum at all is none of this code's
        // business.
        assert!(streamed(name, BODY, 7, &[("x-amz-meta-note", "hello")]).is_ok());
    }
}
