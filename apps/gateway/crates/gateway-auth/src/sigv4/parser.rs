//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/auth/aws_sigv4/parser.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: `GatekeeperError` → `GatewayError`; percent-decoding now
//! decodes UTF-8 byte sequences instead of casting each byte to `char` (the source
//! mangled non-ASCII object keys); the source's three unit tests are kept and extended.

use http::request::Parts;

use gateway_core::GatewayError;

/// Parsed S3 request components extracted from HTTP headers and path.
#[derive(Debug, Clone)]
pub struct S3Request {
    /// The raw access_key (base64-encoded) extracted from the Authorization header Credential.
    pub access_key: String,
    /// Bucket name from the path (path-style: /bucket/key).
    pub bucket: String,
    /// Object key (everything after the bucket name).
    pub key: String,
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
    /// Parse an S3 request from request Parts (headers + URI).
    ///
    /// Supports two auth methods:
    /// 1. **Header auth**: `Authorization: AWS4-HMAC-SHA256 Credential=... SignedHeaders=... Signature=...`
    /// 2. **Query string auth (presigned URL)**: `?X-Amz-Credential=...&X-Amz-SignedHeaders=...&X-Amz-Signature=...`
    pub fn parse(parts: &Parts) -> Result<Self, GatewayError> {
        // Check for presigned URL first (query string auth)
        let query = parts.uri.query().unwrap_or("");
        if query.contains("X-Amz-Credential") {
            return Self::parse_presigned(parts, query);
        }

        // Standard header-based auth
        Self::parse_header_auth(parts)
    }

    /// Parse standard Authorization header auth.
    fn parse_header_auth(parts: &Parts) -> Result<Self, GatewayError> {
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

        // Parse bucket and key from path (path-style: /bucket/key)
        let (bucket, key) = parse_path_style(parts.uri.path())?;

        Ok(S3Request {
            access_key,
            bucket,
            key,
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
    fn parse_presigned(parts: &Parts, query: &str) -> Result<Self, GatewayError> {
        let credential = extract_query_param(query, "X-Amz-Credential").ok_or_else(|| {
            GatewayError::Auth("missing X-Amz-Credential in presigned URL".into())
        })?;
        let signature = extract_query_param(query, "X-Amz-Signature")
            .ok_or_else(|| GatewayError::Auth("missing X-Amz-Signature in presigned URL".into()))?;
        let signed_headers =
            extract_query_param(query, "X-Amz-SignedHeaders").unwrap_or_else(|| "host".to_string());

        let (access_key, date, region) = parse_credential(&credential)?;
        let (bucket, key) = parse_path_style(parts.uri.path())?;

        Ok(S3Request {
            access_key,
            bucket,
            key,
            date,
            region,
            signed_headers,
            signature,
            is_presigned: true,
        })
    }
}

/// Parse a Credential string: `<access_key>/<date>/<region>/s3/aws4_request`.
fn parse_credential(credential: &str) -> Result<(String, String, String), GatewayError> {
    let cred_parts: Vec<&str> = credential.splitn(2, '/').collect();
    if cred_parts.len() < 2 {
        return Err(GatewayError::Auth("invalid Credential format".into()));
    }
    let access_key = cred_parts[0].to_string();
    let scope = cred_parts[1];

    let scope_parts: Vec<&str> = scope.split('/').collect();
    if scope_parts.len() < 4 {
        return Err(GatewayError::Auth("invalid Credential scope".into()));
    }
    let date = scope_parts[0].to_string();
    let region = scope_parts[1].to_string();

    Ok((access_key, date, region))
}

/// Extract a field value from the Authorization header string.
/// Fields are separated by ", " and formatted as "Key=Value".
fn extract_field(auth_str: &str, prefix: &str) -> Result<String, GatewayError> {
    let start = auth_str
        .find(prefix)
        .ok_or_else(|| GatewayError::Auth(format!("missing {} in Authorization", prefix)))?;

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
            Some(urldecode(value))
        } else {
            None
        }
    })
}

/// Percent-decoding for query parameter values.
///
/// Decodes into a byte buffer and interprets the result as UTF-8, so multi-byte
/// sequences survive; invalid sequences are replaced rather than rejected, matching the
/// permissiveness of the surrounding parser.
fn urldecode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                match (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    (Some(hi), Some(lo)) => {
                        out.push(hi << 4 | lo);
                        i += 3;
                    }
                    _ => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Parse a path-style S3 URL `/bucket-name/key/path` into `(bucket, key)`.
fn parse_path_style(path: &str) -> Result<(String, String), GatewayError> {
    let path = path.strip_prefix('/').unwrap_or(path);

    if path.is_empty() {
        // Root path: list buckets
        return Ok((String::new(), String::new()));
    }

    match path.find('/') {
        Some(pos) => Ok((path[..pos].to_string(), path[pos + 1..].to_string())),
        None => Ok((path.to_string(), String::new())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(uri: &str, auth: Option<&str>) -> Parts {
        let mut builder = http::Request::builder().method("GET").uri(uri);
        if let Some(auth) = auth {
            builder = builder.header("authorization", auth);
        }
        builder.body(()).unwrap().into_parts().0
    }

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
        assert!(parse_credential("noSlash").is_err());
        assert!(parse_credential("key/dateOnly").is_err());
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
    fn urldecode_preserves_multibyte_utf8() {
        // "ключ" percent-encoded — the byte-per-char decoder this replaced produced mojibake.
        assert_eq!(urldecode("%D0%BA%D0%BB%D1%8E%D1%87"), "ключ");
        assert_eq!(urldecode("a+b"), "a b");
        assert_eq!(urldecode("100%"), "100%");
        // A stray '%' followed by non-hex bytes must not panic on a char boundary.
        assert_eq!(urldecode("%aé"), "%aé");
    }

    #[test]
    fn path_style_splits_bucket_from_key() {
        assert_eq!(
            parse_path_style("/photos/2026/a.jpg").unwrap(),
            ("photos".to_string(), "2026/a.jpg".to_string())
        );
        assert_eq!(
            parse_path_style("/photos").unwrap(),
            ("photos".to_string(), String::new())
        );
        assert_eq!(
            parse_path_style("/").unwrap(),
            (String::new(), String::new())
        );
    }

    #[test]
    fn header_auth_is_parsed_into_its_fields() {
        let auth = "AWS4-HMAC-SHA256 Credential=AKID/20260228/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=deadbeef";
        let req = S3Request::parse(&parts("/photos/a.jpg", Some(auth))).unwrap();
        assert_eq!(req.access_key, "AKID");
        assert_eq!(req.bucket, "photos");
        assert_eq!(req.key, "a.jpg");
        assert_eq!(req.date, "20260228");
        assert_eq!(req.region, "us-east-1");
        assert_eq!(req.signed_headers, "host;x-amz-date");
        assert_eq!(req.signature, "deadbeef");
        assert!(!req.is_presigned);
    }

    #[test]
    fn query_auth_wins_over_headers_and_is_flagged_presigned() {
        let uri = "/photos/a.jpg?X-Amz-Credential=AKID%2F20260228%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=sig&X-Amz-SignedHeaders=host";
        let req = S3Request::parse(&parts(uri, None)).unwrap();
        assert!(req.is_presigned);
        assert_eq!(req.access_key, "AKID");
        assert_eq!(req.signature, "sig");
        assert_eq!(req.signed_headers, "host");
    }

    #[test]
    fn missing_or_foreign_authorization_is_rejected() {
        assert!(S3Request::parse(&parts("/photos/a.jpg", None)).is_err());
        assert!(S3Request::parse(&parts("/photos/a.jpg", Some("Bearer xyz"))).is_err());
    }

    #[test]
    fn presigned_without_a_signature_is_rejected() {
        let uri = "/photos/a.jpg?X-Amz-Credential=AKID%2F20260228%2Fus-east-1%2Fs3%2Faws4_request";
        assert!(S3Request::parse(&parts(uri, None)).is_err());
    }
}
