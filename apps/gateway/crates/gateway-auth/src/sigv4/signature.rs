//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/auth/aws_sigv4/signature.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: `GatekeeperError` → `GatewayError`; signature comparison is
//! now constant-time (the source used `!=` on hex strings, which leaks a prefix-length
//! oracle to an online attacker); unit tests added (the source had none here).
//!
//! Stage 2 added the time checks the source skipped. The source accepted a header-signed
//! request of any age, so a single captured `Authorization` header stayed replayable
//! forever; and it treated a presigned URL with a missing or unparseable `X-Amz-Expires`
//! as unexpiring. Both are now hard failures.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use http::request::Parts;

use gateway_core::GatewayError;

use super::parser::S3Request;

type HmacSha256 = Hmac<Sha256>;

/// How far a header-signed request's timestamp may be from ours. Matches AWS.
pub const MAX_CLOCK_SKEW_SECS: u64 = 900;

/// The longest life a presigned URL may claim. Matches the AWS SigV4 ceiling of 7 days.
pub const MAX_PRESIGNED_EXPIRY_SECS: u64 = 7 * 24 * 60 * 60;

/// Derive the secret_key from access_key and salt.
/// `secret_key = HMAC-SHA256(salt, access_key)` — salt is the key, access_key the message.
/// This binds the secret cryptographically to the access_key contents, so a caller cannot
/// swap the evidence token in its credential without invalidating the signature.
pub fn derive_secret_key(access_key: &str, salt: &str) -> String {
    let mut mac =
        HmacSha256::new_from_slice(salt.as_bytes()).expect("HMAC can take key of any size");
    mac.update(access_key.as_bytes());
    hex_encode(mac.finalize().into_bytes())
}

/// Verify an S3 Signature V4 against the request.
///
/// Supports both header-based and presigned URL authentication.
///
/// AWS Signature V4 algorithm:
/// 1. Create the canonical request
/// 2. string_to_sign = "AWS4-HMAC-SHA256\n" + timestamp + "\n" + scope + "\n" + hash(canonical_request)
/// 3. Derive the signing key: date_key → region_key → service_key → signing_key
/// 4. signature = HMAC-SHA256(signing_key, string_to_sign)
/// 5. Compare against the signature the client sent
pub fn verify_s3_signature(
    parts: &Parts,
    s3_req: &S3Request,
    derived_secret: &str,
) -> Result<(), GatewayError> {
    verify_s3_signature_at(parts, s3_req, derived_secret, unix_now())
}

/// [`verify_s3_signature`] with the current time injected, so the time checks are
/// testable without sleeping or stubbing the clock globally.
pub fn verify_s3_signature_at(
    parts: &Parts,
    s3_req: &S3Request,
    derived_secret: &str,
    now: u64,
) -> Result<(), GatewayError> {
    if s3_req.is_presigned {
        return verify_presigned(parts, s3_req, derived_secret, now);
    }

    let canonical_request = build_canonical_request(parts, s3_req);
    let canonical_hash = sha256_hex(canonical_request.as_bytes());

    let x_amz_date = parts
        .headers
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| GatewayError::MalformedAuth("missing x-amz-date header".into()))?;

    // A header signature covers the timestamp, so an old one stays valid forever unless
    // its age is checked. AWS bounds it at 15 minutes; so do we.
    check_clock_skew(x_amz_date, now)?;

    let scope = format!("{}/{}/s3/aws4_request", s3_req.date, s3_req.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        x_amz_date, scope, canonical_hash
    );

    let signing_key = derive_signing_key(derived_secret, &s3_req.date, &s3_req.region, "s3");
    let expected_signature = hmac_sha256_hex(&signing_key, string_to_sign.as_bytes());

    if !constant_time_eq(expected_signature.as_bytes(), s3_req.signature.as_bytes()) {
        return Err(GatewayError::SignatureInvalid);
    }

    Ok(())
}

/// Verify a presigned URL signature.
///
/// The canonical request covers every query param except `X-Amz-Signature`, and the
/// payload hash is always `UNSIGNED-PAYLOAD`.
fn verify_presigned(
    parts: &Parts,
    s3_req: &S3Request,
    derived_secret: &str,
    now: u64,
) -> Result<(), GatewayError> {
    let method = parts.method.as_str();
    let path = parts.uri.path();
    let query = parts.uri.query().unwrap_or("");

    // Structural checks first: they need no secret, and a URL that cannot state its own
    // lifetime must never be treated as one that lives forever.
    let x_amz_date = query_param(query, "X-Amz-Date")
        .ok_or_else(|| GatewayError::MalformedAuth("missing X-Amz-Date in presigned URL".into()))?;
    let signed_at = parse_amz_date(&x_amz_date)
        .ok_or_else(|| GatewayError::MalformedAuth("unparseable X-Amz-Date".into()))?;

    let expires_secs: u64 = query_param(query, "X-Amz-Expires")
        .ok_or_else(|| {
            GatewayError::MalformedAuth("missing X-Amz-Expires in presigned URL".into())
        })?
        .parse()
        .map_err(|_| GatewayError::MalformedAuth("unparseable X-Amz-Expires".into()))?;
    if expires_secs == 0 || expires_secs > MAX_PRESIGNED_EXPIRY_SECS {
        return Err(GatewayError::MalformedAuth(format!(
            "X-Amz-Expires must be between 1 and {} seconds",
            MAX_PRESIGNED_EXPIRY_SECS
        )));
    }

    let canonical_query = build_presigned_canonical_query(query);
    let canonical_headers = canonical_headers(parts, &s3_req.signed_headers);

    // Presigned URLs always use UNSIGNED-PAYLOAD
    let payload_hash = "UNSIGNED-PAYLOAD";

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method, path, canonical_query, canonical_headers, s3_req.signed_headers, payload_hash
    );
    let canonical_hash = sha256_hex(canonical_request.as_bytes());

    let scope = format!("{}/{}/s3/aws4_request", s3_req.date, s3_req.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        x_amz_date, scope, canonical_hash
    );

    let signing_key = derive_signing_key(derived_secret, &s3_req.date, &s3_req.region, "s3");
    let expected_signature = hmac_sha256_hex(&signing_key, string_to_sign.as_bytes());

    if !constant_time_eq(expected_signature.as_bytes(), s3_req.signature.as_bytes()) {
        return Err(GatewayError::SignatureInvalid);
    }

    // Post-dating a URL would otherwise stretch its usable life past the 7-day ceiling.
    if signed_at > now + MAX_CLOCK_SKEW_SECS {
        return Err(GatewayError::RequestTimeTooSkewed);
    }
    if now > signed_at.saturating_add(expires_secs) {
        return Err(GatewayError::RequestExpired);
    }

    Ok(())
}

/// Reject a header signature whose timestamp is too far from ours in either direction.
fn check_clock_skew(x_amz_date: &str, now: u64) -> Result<(), GatewayError> {
    let signed_at = parse_amz_date(x_amz_date)
        .ok_or_else(|| GatewayError::MalformedAuth("unparseable x-amz-date header".into()))?;
    if signed_at.abs_diff(now) > MAX_CLOCK_SKEW_SECS {
        return Err(GatewayError::RequestTimeTooSkewed);
    }
    Ok(())
}

/// Result of signing an S3 request for proxying.
pub struct SignedRequest {
    pub authorization: String,
    pub x_amz_date: String,
    pub x_amz_content_sha256: String,
}

/// Parameters for signing one outbound S3 request.
///
/// The source took nine positional arguments; grouping them keeps call sites readable
/// and stops adjacent `&str`s from being swapped silently.
pub struct SigningParams<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub host: &'a str,
    pub access_key: &'a str,
    pub secret_key: &'a str,
    pub region: &'a str,
    pub payload_hash: &'a str,
    pub extra_headers: &'a [(String, String)],
}

/// Sign an S3 request for forwarding to a backend, with that backend's credentials.
pub fn sign_s3_request(params: &SigningParams<'_>) -> SignedRequest {
    let x_amz_date = format_amz_date(unix_now());
    let date_stamp = &x_amz_date[..8]; // 20260228

    // Signed header list: the three always-signed headers plus whatever the caller adds.
    let mut signed_header_names: Vec<String> = vec![
        "host".to_string(),
        "x-amz-content-sha256".to_string(),
        "x-amz-date".to_string(),
    ];
    for (name, _) in params.extra_headers {
        let name = name.to_lowercase();
        if !signed_header_names.contains(&name) {
            signed_header_names.push(name);
        }
    }
    signed_header_names.sort();

    let mut header_map: std::collections::HashMap<String, &str> = std::collections::HashMap::new();
    header_map.insert("host".to_string(), params.host);
    header_map.insert("x-amz-content-sha256".to_string(), params.payload_hash);
    header_map.insert("x-amz-date".to_string(), x_amz_date.as_str());
    // Lowercased at insert, because the signed-headers list is lowercased and looked up
    // by that form. A caller passing `Content-Type` would otherwise sign an empty value
    // while forwarding the real one, and the backend would reject every such request.
    for (k, v) in params.extra_headers {
        header_map.insert(k.to_lowercase(), v.as_str());
    }

    let mut canonical_headers = String::new();
    for name in &signed_header_names {
        let value = header_map.get(name).copied().unwrap_or("");
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(value.trim());
        canonical_headers.push('\n');
    }

    let signed_headers_str = signed_header_names.join(";");
    let canonical_query = canonicalize_query_string(params.query);

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        params.method,
        params.path,
        canonical_query,
        canonical_headers,
        signed_headers_str,
        params.payload_hash
    );
    let canonical_hash = sha256_hex(canonical_request.as_bytes());

    let scope = format!("{}/{}/s3/aws4_request", date_stamp, params.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        x_amz_date, scope, canonical_hash
    );

    let signing_key = derive_signing_key(params.secret_key, date_stamp, params.region, "s3");
    let signature = hmac_sha256_hex(&signing_key, string_to_sign.as_bytes());

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        params.access_key, scope, signed_headers_str, signature
    );

    SignedRequest {
        authorization,
        x_amz_date,
        x_amz_content_sha256: params.payload_hash.to_string(),
    }
}

/// Canonical header block for the headers named in `signed_headers`, in the order given.
fn canonical_headers(parts: &Parts, signed_headers: &str) -> String {
    let mut out = String::new();
    for header_name in signed_headers.split(';') {
        let value = parts
            .headers
            .get(header_name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        out.push_str(header_name);
        out.push(':');
        out.push_str(value.trim());
        out.push('\n');
    }
    out
}

/// Build the canonical request for S3 Signature V4 (header auth).
fn build_canonical_request(parts: &Parts, s3_req: &S3Request) -> String {
    let method = parts.method.as_str();
    let path = parts.uri.path();
    let canonical_query = canonicalize_query_string(parts.uri.query().unwrap_or(""));
    let canonical_headers = canonical_headers(parts, &s3_req.signed_headers);

    let payload_hash = parts
        .headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("UNSIGNED-PAYLOAD");

    format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method, path, canonical_query, canonical_headers, s3_req.signed_headers, payload_hash
    )
}

fn query_param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == name).then(|| v.to_string())
    })
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock is before the Unix epoch")
        .as_secs()
}

/// Parse the AMZ date format (20260228T153000Z) into a Unix timestamp.
fn parse_amz_date(date_str: &str) -> Option<u64> {
    if date_str.len() != 16 || !date_str.ends_with('Z') {
        return None;
    }
    let year: u64 = date_str[0..4].parse().ok()?;
    let month: u64 = date_str[4..6].parse().ok()?;
    let day: u64 = date_str[6..8].parse().ok()?;
    let hour: u64 = date_str[9..11].parse().ok()?;
    let min: u64 = date_str[11..13].parse().ok()?;
    let sec: u64 = date_str[13..15].parse().ok()?;

    let days = ymd_to_days(year, month, day)?;
    Some(days * 86400 + hour * 3600 + min * 60 + sec)
}

/// Convert year/month/day to days since the Unix epoch (1970-01-01).
/// Algorithm from <http://howardhinnant.github.io/date_algorithms.html>.
fn ymd_to_days(year: u64, month: u64, day: u64) -> Option<u64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let m = if month <= 2 { month + 9 } else { month - 3 };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe;
    // 719468 days from year 0 to 1970.
    days.checked_sub(719468)
}

/// Format a Unix timestamp as an AMZ date: 20260228T153000Z.
fn format_amz_date(epoch_secs: u64) -> String {
    let days_since_epoch = epoch_secs / 86400;
    let time_of_day = epoch_secs % 86400;
    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;

    let (year, month, day) = days_to_ymd(days_since_epoch);

    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        year, month, day, hours, minutes, seconds
    )
}

/// Algorithm from <http://howardhinnant.github.io/date_algorithms.html>.
fn days_to_ymd(days: u64) -> (u64, u64, u64) {
    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

/// Sort query parameters into canonical form.
/// Per the SigV4 spec, a parameter without a value is normalized to `key=`.
fn canonicalize_query_string(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<String> = query
        .split('&')
        .map(|p| {
            if p.contains('=') {
                p.to_string()
            } else {
                format!("{}=", p)
            }
        })
        .collect();
    pairs.sort();
    pairs.join("&")
}

/// Canonical query string for presigned URLs — every param except `X-Amz-Signature`, sorted.
fn build_presigned_canonical_query(query: &str) -> String {
    let mut pairs: Vec<String> = query
        .split('&')
        .filter(|p| !p.starts_with("X-Amz-Signature="))
        .map(|p| {
            if p.contains('=') {
                p.to_string()
            } else {
                format!("{}=", p)
            }
        })
        .collect();
    pairs.sort();
    pairs.join("&")
}

/// Derive the signing key a signature is computed under.
///
/// DateKey = HMAC-SHA256("AWS4" + secret, date)
/// DateRegionKey = HMAC-SHA256(DateKey, region)
/// DateRegionServiceKey = HMAC-SHA256(DateRegionKey, service)
/// SigningKey = HMAC-SHA256(DateRegionServiceKey, "aws4_request")
pub fn derive_signing_key(secret: &str, date: &str, region: &str, service: &str) -> Vec<u8> {
    let k_secret = format!("AWS4{}", secret);
    let k_date = hmac_sha256_bytes(k_secret.as_bytes(), date.as_bytes());
    let k_region = hmac_sha256_bytes(&k_date, region.as_bytes());
    let k_service = hmac_sha256_bytes(&k_region, service.as_bytes());
    hmac_sha256_bytes(&k_service, b"aws4_request")
}

fn hmac_sha256_bytes(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC can take key of any size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// `HMAC-SHA256(key, data)`, hex-encoded — the shape every SigV4 signature has,
/// including the per-chunk signatures of [`super::chunked`].
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    hex_encode(hmac_sha256_bytes(key, data))
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(hasher.finalize())
}

pub(crate) fn hex_encode(bytes: impl AsRef<[u8]>) -> String {
    use std::fmt::Write as _;
    bytes.as_ref().iter().fold(
        String::with_capacity(bytes.as_ref().len() * 2),
        |mut acc, b| {
            let _ = write!(acc, "{:02x}", b);
            acc
        },
    )
}

/// Compare two byte strings without an early return, so verification time does not
/// depend on how many leading bytes of a forged signature happen to be correct.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const SALT: &str = "per-service-account-salt";
    const ACCESS_KEY: &str = "WyJzYS0xIl0="; // base64 of ["sa-1"]

    /// Sign a request the way a client SDK would, then hand back the `Parts` a server sees.
    fn signed_parts(method: &str, path: &str, query: &str, payload_hash: &str) -> (Parts, String) {
        let secret = derive_secret_key(ACCESS_KEY, SALT);
        let signed = sign_s3_request(&SigningParams {
            method,
            path,
            query,
            host: "s3.confidential.local",
            access_key: ACCESS_KEY,
            secret_key: &secret,
            region: "us-east-1",
            payload_hash,
            extra_headers: &[],
        });

        let uri = if query.is_empty() {
            path.to_string()
        } else {
            format!("{}?{}", path, query)
        };

        let parts = http::Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "s3.confidential.local")
            .header("x-amz-date", &signed.x_amz_date)
            .header("x-amz-content-sha256", &signed.x_amz_content_sha256)
            .header("authorization", &signed.authorization)
            .body(())
            .unwrap()
            .into_parts()
            .0;

        (parts, secret)
    }

    #[test]
    fn signing_then_verifying_round_trips() {
        let (parts, secret) = signed_parts("GET", "/photos/a.jpg", "", "UNSIGNED-PAYLOAD");
        let req = S3Request::parse(&parts, &[]).unwrap();
        assert_eq!(req.access_key, ACCESS_KEY);
        verify_s3_signature(&parts, &req, &secret).unwrap();
    }

    #[test]
    fn round_trips_with_a_query_string() {
        let (parts, secret) = signed_parts(
            "GET",
            "/photos",
            "list-type=2&prefix=2026%2F",
            "UNSIGNED-PAYLOAD",
        );
        let req = S3Request::parse(&parts, &[]).unwrap();
        verify_s3_signature(&parts, &req, &secret).unwrap();
    }

    #[test]
    fn a_tampered_path_fails_verification() {
        let (parts, secret) = signed_parts("GET", "/photos/a.jpg", "", "UNSIGNED-PAYLOAD");
        let mut req = S3Request::parse(&parts, &[]).unwrap();

        let tampered = http::Request::builder()
            .method("GET")
            .uri("/photos/secret.jpg")
            .header("host", "s3.confidential.local")
            .header(
                "x-amz-date",
                parts.headers.get("x-amz-date").unwrap().clone(),
            )
            .header("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
            .header(
                "authorization",
                parts.headers.get("authorization").unwrap().clone(),
            )
            .body(())
            .unwrap()
            .into_parts()
            .0;
        req.addressing.key = "secret.jpg".into();

        assert!(matches!(
            verify_s3_signature(&tampered, &req, &secret),
            Err(GatewayError::SignatureInvalid)
        ));
    }

    #[test]
    fn the_wrong_salt_derives_a_secret_that_fails_verification() {
        let (parts, _) = signed_parts("PUT", "/photos/a.jpg", "", "UNSIGNED-PAYLOAD");
        let req = S3Request::parse(&parts, &[]).unwrap();
        let other_secret = derive_secret_key(ACCESS_KEY, "someone-elses-salt");
        assert!(matches!(
            verify_s3_signature(&parts, &req, &other_secret),
            Err(GatewayError::SignatureInvalid)
        ));
    }

    #[test]
    fn extra_headers_are_signed_under_their_lowercased_name() {
        // The signed-headers list is lowercased. If the value were looked up by the
        // caller's original casing it would come back empty, and the signature would
        // cover `content-type:` while the forwarded request carried the real value.
        let secret = derive_secret_key(ACCESS_KEY, SALT);
        let extra = [("Content-Type".to_string(), "image/jpeg".to_string())];
        let signed = sign_s3_request(&SigningParams {
            method: "PUT",
            path: "/photos/a.jpg",
            query: "",
            host: "s3.confidential.local",
            access_key: ACCESS_KEY,
            secret_key: &secret,
            region: "us-east-1",
            payload_hash: "UNSIGNED-PAYLOAD",
            extra_headers: &extra,
        });

        assert!(
            signed
                .authorization
                .contains("SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date"),
            "got {}",
            signed.authorization
        );

        let parts = http::Request::builder()
            .method("PUT")
            .uri("/photos/a.jpg")
            .header("host", "s3.confidential.local")
            .header("content-type", "image/jpeg")
            .header("x-amz-date", &signed.x_amz_date)
            .header("x-amz-content-sha256", &signed.x_amz_content_sha256)
            .header("authorization", &signed.authorization)
            .body(())
            .unwrap()
            .into_parts()
            .0;

        let req = S3Request::parse(&parts, &[]).unwrap();
        verify_s3_signature(&parts, &req, &secret).unwrap();
    }

    #[test]
    fn header_auth_without_x_amz_date_is_rejected() {
        let parts = http::Request::builder()
            .method("GET")
            .uri("/photos/a.jpg")
            .header("host", "s3.confidential.local")
            .header(
                "authorization",
                "AWS4-HMAC-SHA256 Credential=AKID/20260228/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef",
            )
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let req = S3Request::parse(&parts, &[]).unwrap();
        assert!(matches!(
            verify_s3_signature(&parts, &req, "secret"),
            Err(GatewayError::MalformedAuth(_))
        ));
    }

    #[test]
    fn a_header_signature_older_than_the_skew_window_is_refused() {
        // Without this, one captured Authorization header replays forever.
        let (parts, secret) = signed_parts("GET", "/photos/a.jpg", "", "UNSIGNED-PAYLOAD");
        let req = S3Request::parse(&parts, &[]).unwrap();

        let signed_at = parse_amz_date(parts.headers["x-amz-date"].to_str().unwrap()).unwrap();
        verify_s3_signature_at(&parts, &req, &secret, signed_at + MAX_CLOCK_SKEW_SECS).unwrap();
        assert!(matches!(
            verify_s3_signature_at(&parts, &req, &secret, signed_at + MAX_CLOCK_SKEW_SECS + 1),
            Err(GatewayError::RequestTimeTooSkewed)
        ));
    }

    #[test]
    fn a_header_signature_from_the_future_is_refused_too() {
        let (parts, secret) = signed_parts("GET", "/photos/a.jpg", "", "UNSIGNED-PAYLOAD");
        let req = S3Request::parse(&parts, &[]).unwrap();
        let signed_at = parse_amz_date(parts.headers["x-amz-date"].to_str().unwrap()).unwrap();
        assert!(matches!(
            verify_s3_signature_at(&parts, &req, &secret, signed_at - MAX_CLOCK_SKEW_SECS - 1),
            Err(GatewayError::RequestTimeTooSkewed)
        ));
    }

    /// Build a presigned URL the way an SDK would, so the verifier sees a real one.
    fn presign(path: &str, expires: u64, signed_at: u64) -> (Parts, String) {
        let secret = derive_secret_key(ACCESS_KEY, SALT);
        let x_amz_date = format_amz_date(signed_at);
        let date_stamp = &x_amz_date[..8];
        let scope = format!("{}/us-east-1/s3/aws4_request", date_stamp);
        let credential = urlencoding::encode(&format!("{}/{}", ACCESS_KEY, scope)).into_owned();

        let query = format!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={}&X-Amz-Date={}&X-Amz-Expires={}&X-Amz-SignedHeaders=host",
            credential, x_amz_date, expires
        );

        let canonical_request = format!(
            "GET\n{}\n{}\nhost:s3.confidential.local\n\nhost\nUNSIGNED-PAYLOAD",
            path,
            build_presigned_canonical_query(&query)
        );
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            x_amz_date,
            scope,
            sha256_hex(canonical_request.as_bytes())
        );
        let signing_key = derive_signing_key(&secret, date_stamp, "us-east-1", "s3");
        let signature = hmac_sha256_hex(&signing_key, string_to_sign.as_bytes());

        let parts = http::Request::builder()
            .method("GET")
            .uri(format!("{}?{}&X-Amz-Signature={}", path, query, signature))
            .header("host", "s3.confidential.local")
            .body(())
            .unwrap()
            .into_parts()
            .0;

        (parts, secret)
    }

    #[test]
    fn a_live_presigned_url_verifies() {
        let (parts, secret) = presign("/photos/a.jpg", 3600, unix_now());
        let req = S3Request::parse(&parts, &[]).unwrap();
        assert!(req.is_presigned);
        verify_s3_signature(&parts, &req, &secret).unwrap();
    }

    #[test]
    fn an_expired_presigned_url_is_rejected_even_though_the_signature_is_valid() {
        let (parts, secret) = presign("/photos/a.jpg", 60, unix_now() - 3600);
        let req = S3Request::parse(&parts, &[]).unwrap();
        assert!(matches!(
            verify_s3_signature(&parts, &req, &secret),
            Err(GatewayError::RequestExpired)
        ));
    }

    #[test]
    fn expiry_is_checked_to_the_second() {
        let signed_at = unix_now();
        let (parts, secret) = presign("/photos/a.jpg", 60, signed_at);
        let req = S3Request::parse(&parts, &[]).unwrap();
        verify_s3_signature_at(&parts, &req, &secret, signed_at + 60).unwrap();
        assert!(matches!(
            verify_s3_signature_at(&parts, &req, &secret, signed_at + 61),
            Err(GatewayError::RequestExpired)
        ));
    }

    #[test]
    fn a_presigned_url_that_cannot_state_its_lifetime_is_refused() {
        // The ported code silently skipped the expiry check when X-Amz-Expires was
        // missing or unparseable, which made the URL eternal.
        let (parts, secret) = presign("/photos/a.jpg", 3600, unix_now());
        let query = parts.uri.query().unwrap().to_string();

        for mutated in [
            query.replace("X-Amz-Expires=3600&", ""),
            query.replace("X-Amz-Expires=3600", "X-Amz-Expires=forever"),
            query.replace("X-Amz-Expires=3600", "X-Amz-Expires=0"),
            query.replace(
                "X-Amz-Expires=3600",
                &format!("X-Amz-Expires={}", MAX_PRESIGNED_EXPIRY_SECS + 1),
            ),
        ] {
            let mut builder = http::Request::builder()
                .method("GET")
                .uri(format!("/photos/a.jpg?{}", mutated))
                .header("host", "s3.confidential.local");
            builder = builder.header("x-amz-content-sha256", "UNSIGNED-PAYLOAD");
            let mutated_parts = builder.body(()).unwrap().into_parts().0;
            let req = S3Request::parse(&mutated_parts, &[]).unwrap();
            assert!(
                matches!(
                    verify_s3_signature(&mutated_parts, &req, &secret),
                    Err(GatewayError::MalformedAuth(_))
                ),
                "query '{mutated}' should have been refused"
            );
        }
    }

    #[test]
    fn a_post_dated_presigned_url_cannot_outlive_the_seven_day_ceiling() {
        let signed_at = unix_now() + 30 * 24 * 60 * 60;
        let (parts, secret) = presign("/photos/a.jpg", MAX_PRESIGNED_EXPIRY_SECS, signed_at);
        let req = S3Request::parse(&parts, &[]).unwrap();
        assert!(matches!(
            verify_s3_signature(&parts, &req, &secret),
            Err(GatewayError::RequestTimeTooSkewed)
        ));
    }

    #[test]
    fn derived_secrets_are_bound_to_both_access_key_and_salt() {
        let a = derive_secret_key(ACCESS_KEY, SALT);
        assert_eq!(a.len(), 64);
        assert_ne!(a, derive_secret_key("WyJzYS0yIl0=", SALT));
        assert_ne!(a, derive_secret_key(ACCESS_KEY, "other-salt"));
        assert_eq!(a, derive_secret_key(ACCESS_KEY, SALT));
    }

    #[test]
    fn amz_dates_round_trip() {
        let stamp = format_amz_date(1_772_290_200);
        assert_eq!(parse_amz_date(&stamp), Some(1_772_290_200));
        assert_eq!(format_amz_date(0), "19700101T000000Z");
        assert_eq!(parse_amz_date("nonsense"), None);
        assert_eq!(parse_amz_date("20260228T153000"), None);
    }

    #[test]
    fn canonical_query_sorts_and_normalizes_valueless_params() {
        assert_eq!(canonicalize_query_string("b=2&a=1"), "a=1&b=2");
        assert_eq!(canonicalize_query_string("uploads&x=1"), "uploads=&x=1");
        assert_eq!(canonicalize_query_string(""), "");
    }

    #[test]
    fn presigned_canonical_query_drops_only_the_signature() {
        let q = "X-Amz-Signature=abc&X-Amz-Date=20260228T153000Z&uploads";
        assert_eq!(
            build_presigned_canonical_query(q),
            "X-Amz-Date=20260228T153000Z&uploads="
        );
    }

    #[test]
    fn constant_time_eq_matches_plain_equality() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(constant_time_eq(b"", b""));
    }
}

/// The other half of the credential is minted by the control plane in TypeScript
/// (`deriveSecretKey` in `contracts/src/access-key.ts`) and re-derived here on every
/// request. Pinning both to the same vectors means a change on either side breaks a
/// build rather than every client's signature.
#[cfg(test)]
mod cross_language_secret_key_vectors {
    use super::derive_secret_key;

    const VECTORS: &str =
        include_str!("../../../../../../contracts/fixtures/access-key-vectors.json");

    #[test]
    fn derived_secrets_agree_with_the_control_plane() {
        let vectors: serde_json::Value =
            serde_json::from_str(VECTORS).expect("access-key vectors are valid JSON");
        let cases = vectors["secretKeys"].as_array().expect("secretKeys");
        assert!(!cases.is_empty(), "fixture must carry at least one vector");

        for case in cases {
            let name = case["name"].as_str().unwrap_or("<unnamed>");
            assert_eq!(
                derive_secret_key(
                    case["accessKey"].as_str().expect("accessKey"),
                    case["salt"].as_str().expect("salt"),
                ),
                case["secretKey"].as_str().expect("secretKey"),
                "secret-key mismatch for vector '{name}'"
            );
        }
    }
}
