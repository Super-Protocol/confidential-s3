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

use base64::Engine as _;

use gateway_core::GatewayError;

/// Verify every digest header the request carries against `body`.
///
/// An `x-amz-checksum-*` naming an algorithm outside AWS's set is ignored rather than
/// refused: it is not a checksum this API defines, so there is nothing it could be wrong
/// about. A header this *can* verify and which does not match is `400 BadDigest`.
pub fn verify_body_digests(headers: &http::HeaderMap, body: &[u8]) -> Result<(), GatewayError> {
    if let Some(declared) = text(headers, "content-md5") {
        if !matches(&md5_of(body), declared) {
            return Err(GatewayError::BadDigest);
        }
    }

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

/// Base64 of the named algorithm over `body`, or `None` when it is not one of AWS's.
///
/// The algorithm name arrives from the header, so it is matched case-insensitively — a
/// header name reaches here lowercased, but the comparison does not depend on that.
fn checksum_of(algorithm: &str, body: &[u8]) -> Option<String> {
    use crc::{Crc, CRC_32_ISCSI, CRC_32_ISO_HDLC, CRC_64_NVME};
    use sha1::Digest as _;

    let algorithm = algorithm.to_ascii_lowercase();
    let digest = match algorithm.as_str() {
        "crc32" => Crc::<u32>::new(&CRC_32_ISO_HDLC)
            .checksum(body)
            .to_be_bytes()
            .to_vec(),
        "crc32c" => Crc::<u32>::new(&CRC_32_ISCSI)
            .checksum(body)
            .to_be_bytes()
            .to_vec(),
        "crc64nvme" => Crc::<u64>::new(&CRC_64_NVME)
            .checksum(body)
            .to_be_bytes()
            .to_vec(),
        "sha1" => sha1::Sha1::digest(body).to_vec(),
        "sha256" => sha2::Sha256::digest(body).to_vec(),
        // Not an algorithm this API defines. `-algorithm`, which names one rather than
        // carrying a value, lands here too and is correctly ignored.
        _ => return None,
    };
    Some(base64::engine::general_purpose::STANDARD.encode(digest))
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
}
