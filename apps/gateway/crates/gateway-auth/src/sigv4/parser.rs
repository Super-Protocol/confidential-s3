//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/auth/aws_sigv4/parser.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: `GatekeeperError` → `GatewayError`; bucket/key extraction
//! moved to `gateway_core::s3` so that virtual-host addressing is understood as well as
//! path style (the source was path-style only, which answers `NoSuchBucket` to a
//! default-configured AWS SDK); percent-decoding shares the core implementation instead
//! of casting each byte to `char` (the source mangled non-ASCII object keys); structural
//! failures are now `MalformedAuth` rather than a generic auth error; the source's three
//! unit tests are kept and extended.

use http::request::Parts;

use gateway_core::s3::{percent_decode, resolve_addressing, Addressing};
use gateway_core::GatewayError;

/// Parsed S3 request components extracted from HTTP headers, host and path.
#[derive(Debug, Clone)]
pub struct S3Request {
    /// The raw access_key (base64-encoded) extracted from the Credential scope.
    pub access_key: String,
    /// Bucket and object key, however the request addressed them.
    pub addressing: Addressing,
    /// Date from the Credential scope (YYYYMMDD).
    pub date: String,
    /// Region from the Credential scope.
    pub region: String,
    /// Signed headers list from the Authorization header.
    pub signed_headers: String,
    /// The signature value from the Authorization header.
    pub signature: String,
    /// Whether this is a presigned URL request (query string auth).
    pub is_presigned: bool,
}

impl S3Request {
    pub fn bucket(&self) -> &str {
        &self.addressing.bucket
    }

    /// Whether the signature covered `name`.
    ///
    /// `SignedHeaders` is a `;`-separated, lowercased list, and a header outside it
    /// travelled unsigned however valid the signature is. That matters for any header the
    /// *service* acts on rather than merely forwards: a presigned URL signed with
    /// `SignedHeaders=host` is a bearer token for one operation, and whoever holds it
    /// could otherwise bolt on an `x-amz-object-lock-mode: COMPLIANCE` the signer never
    /// authorised — an irreversible lock from a URL that was meant to permit one upload.
    pub fn header_is_signed(&self, name: &str) -> bool {
        self.signed_headers
            .split(';')
            .any(|signed| signed.trim().eq_ignore_ascii_case(name))
    }

    pub fn key(&self) -> &str {
        &self.addressing.key
    }

    /// Parse an S3 request from request Parts (headers + URI).
    ///
    /// Supports two auth methods:
    /// 1. **Header auth**: `Authorization: AWS4-HMAC-SHA256 Credential=... SignedHeaders=... Signature=...`
    /// 2. **Query string auth (presigned URL)**: `?X-Amz-Credential=...&X-Amz-SignedHeaders=...&X-Amz-Signature=...`
    ///
    /// `s3_domains` are the endpoint domains that enable virtual-host addressing.
    pub fn parse(parts: &Parts, s3_domains: &[String]) -> Result<Self, GatewayError> {
        let addressing = resolve_addressing(&request_host(parts), parts.uri.path(), s3_domains);

        // Presigned URLs put the credential in the query string.
        let query = parts.uri.query().unwrap_or("");
        if query.contains("X-Amz-Credential") {
            return Self::parse_presigned(query, addressing);
        }

        Self::parse_header_auth(parts, addressing)
    }

    /// Parse standard Authorization header auth.
    fn parse_header_auth(parts: &Parts, addressing: Addressing) -> Result<Self, GatewayError> {
        let auth_header = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| GatewayError::Auth("missing Authorization header".into()))?;

        // Format: AWS4-HMAC-SHA256 Credential=<access_key>/<date>/<region>/s3/aws4_request,
        //         SignedHeaders=<headers>, Signature=<sig>
        let auth_str = auth_header
            .strip_prefix("AWS4-HMAC-SHA256 ")
            .or_else(|| auth_header.strip_prefix("AWS4-HMAC-SHA256\t"))
            .ok_or_else(|| GatewayError::Auth("unsupported auth scheme".into()))?;

        let credential = extract_field(auth_str, "Credential=")?;
        let signed_headers = extract_field(auth_str, "SignedHeaders=")?;
        let signature = extract_field(auth_str, "Signature=")?;

        let (access_key, date, region) = parse_credential(&credential)?;

        Ok(S3Request {
            access_key,
            addressing,
            date,
            region,
            signed_headers,
            signature,
            is_presigned: false,
        })
    }

    /// Parse presigned URL auth from the query string.
    ///
    /// Query params:
    /// - X-Amz-Algorithm=AWS4-HMAC-SHA256
    /// - X-Amz-Credential=<access_key>/<date>/<region>/s3/aws4_request
    /// - X-Amz-Date=<timestamp>
    /// - X-Amz-Expires=<seconds>
    /// - X-Amz-SignedHeaders=host
    /// - X-Amz-Signature=<signature>
    fn parse_presigned(query: &str, addressing: Addressing) -> Result<Self, GatewayError> {
        let credential = extract_query_param(query, "X-Amz-Credential").ok_or_else(|| {
            GatewayError::MalformedAuth("missing X-Amz-Credential in presigned URL".into())
        })?;
        let signature = extract_query_param(query, "X-Amz-Signature").ok_or_else(|| {
            GatewayError::MalformedAuth("missing X-Amz-Signature in presigned URL".into())
        })?;
        let signed_headers =
            extract_query_param(query, "X-Amz-SignedHeaders").unwrap_or_else(|| "host".to_string());

        let (access_key, date, region) = parse_credential(&credential)?;

        Ok(S3Request {
            access_key,
            addressing,
            date,
            region,
            signed_headers,
            signature,
            is_presigned: true,
        })
    }
}

/// The host the client addressed, from the `Host` header (HTTP/1.1) or the request
/// authority (HTTP/2, where there is no `Host` header).
pub fn request_host(parts: &Parts) -> String {
    parts
        .headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or_else(|| parts.uri.authority().map(|a| a.as_str().to_string()))
        .unwrap_or_default()
}

/// Parse a Credential string: `<access_key>/<date>/<region>/s3/aws4_request`.
fn parse_credential(credential: &str) -> Result<(String, String, String), GatewayError> {
    let cred_parts: Vec<&str> = credential.splitn(2, '/').collect();
    if cred_parts.len() < 2 {
        return Err(GatewayError::MalformedAuth(
            "invalid Credential format".into(),
        ));
    }
    let access_key = cred_parts[0].to_string();
    let scope = cred_parts[1];

    let scope_parts: Vec<&str> = scope.split('/').collect();
    if scope_parts.len() < 4 {
        return Err(GatewayError::MalformedAuth(
            "invalid Credential scope".into(),
        ));
    }
    let date = scope_parts[0].to_string();
    let region = scope_parts[1].to_string();

    Ok((access_key, date, region))
}

/// Extract a field value from the Authorization header string.
/// Fields are separated by ", " and formatted as "Key=Value".
fn extract_field(auth_str: &str, prefix: &str) -> Result<String, GatewayError> {
    let start = auth_str.find(prefix).ok_or_else(|| {
        GatewayError::MalformedAuth(format!("missing {} in Authorization", prefix))
    })?;

    let value_start = start + prefix.len();
    let rest = &auth_str[value_start..];

    // Value ends at ',' or end of string
    let value = match rest.find(',') {
        Some(pos) => &rest[..pos],
        None => rest,
    };

    Ok(value.trim().to_string())
}

/// Extract a query parameter value from a query string (URL-decoded).
fn extract_query_param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        if key == name {
            Some(percent_decode(value))
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use gateway_core::s3::AddressingStyle;

    use super::*;

    fn parts(uri: &str, auth: Option<&str>) -> Parts {
        parts_with_host(uri, auth, "s3.example.com")
    }

    fn parts_with_host(uri: &str, auth: Option<&str>, host: &str) -> Parts {
        let mut builder = http::Request::builder()
            .method("GET")
            .uri(uri)
            .header("host", host);
        if let Some(auth) = auth {
            builder = builder.header("authorization", auth);
        }
        builder.body(()).unwrap().into_parts().0
    }

    const HEADER_AUTH: &str = "AWS4-HMAC-SHA256 Credential=AKID/20260228/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=deadbeef";

    #[test]
    fn parse_credential_valid() {
        let (key, date, region) =
            parse_credential("mykey/20260228/us-east-1/s3/aws4_request").unwrap();
        assert_eq!(key, "mykey");
        assert_eq!(date, "20260228");
        assert_eq!(region, "us-east-1");
    }

    #[test]
    fn parse_credential_invalid() {
        assert!(matches!(
            parse_credential("noSlash"),
            Err(GatewayError::MalformedAuth(_))
        ));
        assert!(matches!(
            parse_credential("key/dateOnly"),
            Err(GatewayError::MalformedAuth(_))
        ));
    }

    #[test]
    fn extract_query_param_basic() {
        let query = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=mykey%2F20260228%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=abc123";
        assert_eq!(
            extract_query_param(query, "X-Amz-Signature"),
            Some("abc123".to_string())
        );
        assert_eq!(
            extract_query_param(query, "X-Amz-Credential"),
            Some("mykey/20260228/us-east-1/s3/aws4_request".to_string())
        );
        assert_eq!(extract_query_param(query, "missing"), None);
    }

    #[test]
    fn header_auth_is_parsed_into_its_fields() {
        let req = S3Request::parse(&parts("/photos/a.jpg", Some(HEADER_AUTH)), &[]).unwrap();
        assert_eq!(req.access_key, "AKID");
        assert_eq!(req.bucket(), "photos");
        assert_eq!(req.key(), "a.jpg");
        assert_eq!(req.date, "20260228");
        assert_eq!(req.region, "us-east-1");
        assert_eq!(req.signed_headers, "host;x-amz-date");
        assert_eq!(req.signature, "deadbeef");
        assert!(!req.is_presigned);
    }

    #[test]
    fn query_auth_wins_over_headers_and_is_flagged_presigned() {
        let uri = "/photos/a.jpg?X-Amz-Credential=AKID%2F20260228%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=sig&X-Amz-SignedHeaders=host";
        let req = S3Request::parse(&parts(uri, None), &[]).unwrap();
        assert!(req.is_presigned);
        assert_eq!(req.access_key, "AKID");
        assert_eq!(req.signature, "sig");
        assert_eq!(req.signed_headers, "host");
    }

    #[test]
    fn a_virtual_host_request_finds_its_bucket_in_the_host_header() {
        let domains = vec!["s3.example.com".to_string()];
        let req = S3Request::parse(
            &parts_with_host("/2026/a.jpg", Some(HEADER_AUTH), "photos.s3.example.com"),
            &domains,
        )
        .unwrap();
        assert_eq!(req.bucket(), "photos");
        assert_eq!(req.key(), "2026/a.jpg");
        assert_eq!(req.addressing.style, AddressingStyle::VirtualHost);
    }

    #[test]
    fn missing_or_foreign_authorization_is_access_denied_not_a_malformed_header() {
        // Nothing about an anonymous or Bearer-authenticated request says anything about
        // a credential, so it must not be reported as a malformed AWS4 header.
        assert!(matches!(
            S3Request::parse(&parts("/photos/a.jpg", None), &[]),
            Err(GatewayError::Auth(_))
        ));
        assert!(matches!(
            S3Request::parse(&parts("/photos/a.jpg", Some("Bearer xyz")), &[]),
            Err(GatewayError::Auth(_))
        ));
    }

    #[test]
    fn a_truncated_aws4_header_is_reported_as_malformed() {
        let truncated = "AWS4-HMAC-SHA256 Credential=AKID/20260228/us-east-1/s3/aws4_request";
        assert!(matches!(
            S3Request::parse(&parts("/photos/a.jpg", Some(truncated)), &[]),
            Err(GatewayError::MalformedAuth(_))
        ));
    }

    #[test]
    fn presigned_without_a_signature_is_rejected() {
        let uri = "/photos/a.jpg?X-Amz-Credential=AKID%2F20260228%2Fus-east-1%2Fs3%2Faws4_request";
        assert!(matches!(
            S3Request::parse(&parts(uri, None), &[]),
            Err(GatewayError::MalformedAuth(_))
        ));
    }

    #[test]
    fn the_host_falls_back_to_the_uri_authority_when_there_is_no_host_header() {
        // HTTP/2 carries `:authority` instead of a Host header.
        let parts = http::Request::builder()
            .method("GET")
            .uri("http://photos.s3.example.com/a.jpg")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert_eq!(request_host(&parts), "photos.s3.example.com");
    }
}
