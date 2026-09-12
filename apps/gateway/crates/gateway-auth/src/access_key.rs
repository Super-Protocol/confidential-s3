//! Ported verbatim (modulo the error type) from
//! `swarm-cloud/apps/swarm-gatekeeper/src/auth/common/access_key.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: `GatekeeperError` → `GatewayError`; added `encode` so the
//! control plane and tests can mint envelopes without duplicating the format; added
//! unit tests (the source had none for this module).

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;

use gateway_core::GatewayError;

/// Decoded `access_key` payload.
///
/// `access_key` is a base64-encoded JSON array:
///   `["sa_id", "optional_evidence_token", "optional_evidence_source"]`
///
/// Positions:
///   [0] — sa_id (required)
///   [1] — evidence_token (optional, null if absent)
///   [2] — evidence_source (optional, null or absent)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessKeyPayload {
    pub sa_id: String,
    pub evidence_token: Option<String>,
    pub evidence_source: Option<String>,
}

impl AccessKeyPayload {
    /// A plain, unconfined service-account credential — no evidence carried.
    pub fn plain(sa_id: impl Into<String>) -> Self {
        Self {
            sa_id: sa_id.into(),
            evidence_token: None,
            evidence_source: None,
        }
    }

    /// Decode a raw `access_key` string (base64 → JSON array → payload).
    pub fn decode(access_key: &str) -> Result<Self, GatewayError> {
        let bytes = BASE64
            .decode(access_key)
            .map_err(|e| GatewayError::Auth(format!("invalid base64 in access_key: {}", e)))?;

        let json_str = String::from_utf8(bytes)
            .map_err(|e| GatewayError::Auth(format!("access_key is not valid UTF-8: {}", e)))?;

        let arr: Vec<serde_json::Value> = serde_json::from_str(&json_str)
            .map_err(|e| GatewayError::Auth(format!("access_key is not a JSON array: {}", e)))?;

        if arr.is_empty() {
            return Err(GatewayError::Auth("access_key array is empty".into()));
        }

        let sa_id = arr[0]
            .as_str()
            .ok_or_else(|| GatewayError::Auth("sa_id must be a string".into()))?
            .to_string();

        let evidence_token = arr.get(1).and_then(|v| v.as_str()).map(|s| s.to_string());
        let evidence_source = arr.get(2).and_then(|v| v.as_str()).map(|s| s.to_string());

        Ok(Self {
            sa_id,
            evidence_token,
            evidence_source,
        })
    }

    /// Encode back into the wire form. Inverse of [`AccessKeyPayload::decode`].
    pub fn encode(&self) -> String {
        let arr = serde_json::json!([self.sa_id, self.evidence_token, self.evidence_source]);
        BASE64.encode(arr.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(s: &str) -> String {
        BASE64.encode(s)
    }

    #[test]
    fn decodes_a_bare_service_account_id() {
        let payload = AccessKeyPayload::decode(&b64(r#"["sa-1"]"#)).unwrap();
        assert_eq!(payload.sa_id, "sa-1");
        assert_eq!(payload.evidence_token, None);
        assert_eq!(payload.evidence_source, None);
    }

    #[test]
    fn decodes_token_and_source() {
        let raw = b64(r#"["sa-1","tok-abc","https://evidence.example/v1/{token}"]"#);
        let payload = AccessKeyPayload::decode(&raw).unwrap();
        assert_eq!(payload.sa_id, "sa-1");
        assert_eq!(payload.evidence_token.as_deref(), Some("tok-abc"));
        assert_eq!(
            payload.evidence_source.as_deref(),
            Some("https://evidence.example/v1/{token}")
        );
    }

    #[test]
    fn null_token_decodes_to_none() {
        let payload = AccessKeyPayload::decode(&b64(r#"["sa-1",null,null]"#)).unwrap();
        assert_eq!(payload.evidence_token, None);
        assert_eq!(payload.evidence_source, None);
    }

    #[test]
    fn encode_decode_round_trips() {
        let original = AccessKeyPayload {
            sa_id: "sa-1".into(),
            evidence_token: Some("tok".into()),
            evidence_source: Some("https://evidence.example/v1/{token}".into()),
        };
        assert_eq!(
            AccessKeyPayload::decode(&original.encode()).unwrap(),
            original
        );

        let plain = AccessKeyPayload::plain("sa-2");
        assert_eq!(AccessKeyPayload::decode(&plain.encode()).unwrap(), plain);
    }

    #[test]
    fn rejects_malformed_envelopes() {
        assert!(AccessKeyPayload::decode("not-base64!!!").is_err());
        assert!(AccessKeyPayload::decode(&b64("not json")).is_err());
        assert!(AccessKeyPayload::decode(&b64("[]")).is_err());
        assert!(AccessKeyPayload::decode(&b64("[42]")).is_err());
        assert!(AccessKeyPayload::decode(&b64(r#"{"sa_id":"sa-1"}"#)).is_err());
    }
}

/// The envelope is decoded in Rust here and encoded in TypeScript by the control plane
/// (`contracts/src/access-key.ts`). Both are tested against the same vectors, so a
/// format change on either side breaks the other's build rather than production.
#[cfg(test)]
mod cross_language_vectors {
    use super::*;

    const VECTORS: &str = include_str!("../../../../../contracts/fixtures/access-key-vectors.json");

    fn payload_from(value: &serde_json::Value) -> AccessKeyPayload {
        AccessKeyPayload {
            sa_id: value["saId"].as_str().expect("saId").to_string(),
            evidence_token: value["evidenceToken"].as_str().map(|s| s.to_string()),
            evidence_source: value["evidenceSource"].as_str().map(|s| s.to_string()),
        }
    }

    fn vectors() -> serde_json::Value {
        serde_json::from_str(VECTORS).expect("access-key vectors are valid JSON")
    }

    #[test]
    fn round_trip_vectors_agree_with_the_typescript_implementation() {
        let vectors = vectors();
        let cases = vectors["roundTrip"].as_array().expect("roundTrip");
        assert!(!cases.is_empty(), "fixture must carry at least one vector");

        for case in cases {
            let name = case["name"].as_str().unwrap_or("<unnamed>");
            let access_key = case["accessKey"].as_str().expect("accessKey");
            let expected = payload_from(&case["payload"]);

            assert_eq!(
                AccessKeyPayload::decode(access_key).unwrap(),
                expected,
                "decode mismatch for vector '{name}'"
            );
            assert_eq!(
                expected.encode(),
                access_key,
                "encode mismatch for vector '{name}'"
            );
        }
    }

    #[test]
    fn decode_only_vectors_are_accepted() {
        let vectors = vectors();
        for case in vectors["decodeOnly"].as_array().expect("decodeOnly") {
            let name = case["name"].as_str().unwrap_or("<unnamed>");
            let access_key = case["accessKey"].as_str().expect("accessKey");
            assert_eq!(
                AccessKeyPayload::decode(access_key).unwrap(),
                payload_from(&case["payload"]),
                "decode mismatch for vector '{name}'"
            );
        }
    }

    #[test]
    fn the_secret_derivation_agrees_with_the_typescript_implementation() {
        // The credential is unforgeable only if both sides derive the same secret from
        // the same (salt, access_key); a drift here silently locks every client out.
        let vectors = vectors();
        let cases = vectors["secretKeyDerivation"]
            .as_array()
            .expect("secretKeyDerivation");
        assert!(!cases.is_empty());

        for case in cases {
            let name = case["name"].as_str().unwrap_or("<unnamed>");
            let derived = crate::sigv4::signature::derive_secret_key(
                case["accessKey"].as_str().expect("accessKey"),
                case["salt"].as_str().expect("salt"),
            );
            assert_eq!(
                derived,
                case["secretKey"].as_str().expect("secretKey"),
                "derivation mismatch for vector '{name}'"
            );
        }
    }

    #[test]
    fn invalid_vectors_are_rejected() {
        let vectors = vectors();
        for case in vectors["invalid"].as_array().expect("invalid") {
            let name = case["name"].as_str().unwrap_or("<unnamed>");
            let access_key = case["accessKey"].as_str().expect("accessKey");
            assert!(
                AccessKeyPayload::decode(access_key).is_err(),
                "vector '{name}' should have been rejected"
            );
        }
    }
}
