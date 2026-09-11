//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/auth/evidence/client.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: `GatekeeperError` → `GatewayError`; `default_url` is now
//! optional, because in Confidential S3 the evidence source is normally carried by the
//! caller's own credential (ADR-001 §8) and there may be no deployment-wide default.

use std::time::Duration;

use async_trait::async_trait;

use gateway_core::GatewayError;

/// Fetches an attestation document by evidence token.
#[async_trait]
pub trait EvidenceClient: Send + Sync {
    /// - `token` — opaque evidence token from the access key
    /// - `source` — URL template of the evidence service the credential names; `None`
    ///   falls back to the client's configured default, if it has one
    async fn fetch(
        &self,
        token: &str,
        source: Option<&str>,
    ) -> Result<serde_json::Value, GatewayError>;
}

/// HTTP evidence client — fetches `GET <base>/{token}` (or substitutes the `{token}`
/// placeholder when present) and returns the JSON body verbatim.
pub struct HttpEvidenceClient {
    default_url: Option<String>,
    http: reqwest::Client,
    timeout_secs: u64,
}

impl HttpEvidenceClient {
    pub fn new(default_url: Option<String>, timeout_secs: u64) -> Self {
        Self {
            default_url,
            http: reqwest::Client::new(),
            timeout_secs,
        }
    }

    fn build_url(template: &str, token: &str) -> String {
        let encoded = urlencoding::encode(token);
        if template.contains("{token}") {
            template.replace("{token}", &encoded)
        } else {
            let trimmed = template.trim_end_matches('/');
            format!("{}/{}", trimmed, encoded)
        }
    }
}

#[async_trait]
impl EvidenceClient for HttpEvidenceClient {
    async fn fetch(
        &self,
        token: &str,
        source: Option<&str>,
    ) -> Result<serde_json::Value, GatewayError> {
        let template = source.or(self.default_url.as_deref()).ok_or_else(|| {
            GatewayError::Auth(
                "access_key carries an evidence_token but no evidence_source, and no default evidence service is configured"
                    .into(),
            )
        })?;
        let url = Self::build_url(template, token);

        let resp = self
            .http
            .get(&url)
            .timeout(Duration::from_secs(self.timeout_secs))
            .send()
            .await
            .map_err(|e| GatewayError::Auth(format!("evidence fetch failed: {}", e)))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(GatewayError::Auth("evidence token not found".into()));
        }
        if !resp.status().is_success() {
            return Err(GatewayError::Auth(format!(
                "evidence service returned {}",
                resp.status()
            )));
        }

        resp.json()
            .await
            .map_err(|e| GatewayError::Auth(format!("evidence response parse failed: {}", e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_url_uses_placeholder() {
        let url = HttpEvidenceClient::build_url("https://api/v1/evidence/{token}", "abc");
        assert_eq!(url, "https://api/v1/evidence/abc");
    }

    #[test]
    fn build_url_appends_when_no_placeholder() {
        let url = HttpEvidenceClient::build_url("https://api/v1/evidence/", "abc");
        assert_eq!(url, "https://api/v1/evidence/abc");
    }

    #[test]
    fn build_url_url_encodes_token() {
        let url = HttpEvidenceClient::build_url("https://api/v1/evidence/{token}", "a/b+c");
        assert_eq!(url, "https://api/v1/evidence/a%2Fb%2Bc");
    }

    #[tokio::test]
    async fn a_token_with_no_source_and_no_default_is_an_auth_error() {
        let client = HttpEvidenceClient::new(None, 5);
        assert!(matches!(
            client.fetch("tok", None).await,
            Err(GatewayError::Auth(_))
        ));
    }
}
