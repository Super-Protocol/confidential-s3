//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/auth/evidence/client.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: `GatekeeperError` → `GatewayError`; `default_url` is now
//! optional, because in Confidential S3 the evidence source is normally carried by the
//! caller's own credential (ADR-001 §8) and there may be no deployment-wide default; and
//! every URL is vetted by a [`SourceGuard`] before it is dialled (SUP-127) — the source
//! is caller-supplied, so without that the client is an SSRF primitive. The same hazard
//! is still in the source.

use std::time::Duration;

use async_trait::async_trait;

use gateway_core::GatewayError;

use super::guard::{guarded_resolver, SourceGuard};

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
#[derive(Debug)]
pub struct HttpEvidenceClient {
    default_url: Option<String>,
    guard: SourceGuard,
    http: reqwest::Client,
    timeout_secs: u64,
}

impl HttpEvidenceClient {
    /// Build the client. Fails when `default_url` is a source the guard would refuse:
    /// that is a startup error naming the setting, not something to discover on the first
    /// request a confined account makes.
    pub fn new(
        default_url: Option<String>,
        timeout_secs: u64,
        guard: SourceGuard,
    ) -> Result<Self, GatewayError> {
        if let Some(template) = default_url.as_deref() {
            guard
                .check(&Self::build_url(template, "startup-probe"))
                .map_err(|e| {
                    GatewayError::Config(format!("evidence.default_url is unusable: {e}"))
                })?;
        }

        let http = reqwest::Client::builder()
            // An evidence service has no business redirecting, and following one would
            // leave the guard behind: a `Location` naming an IP literal is dialled
            // without a resolver being consulted at all. A 3xx is reported as the
            // unsuccessful status it is.
            .redirect(reqwest::redirect::Policy::none())
            // An `HTTPS_PROXY` in the environment would otherwise have this client
            // connect to the proxy and ask *it* to fetch the caller's URL — a proxy
            // resolves the name itself, so the resolver below would never see it and the
            // guard would be reduced to its URL half.
            .no_proxy()
            // The guard's second layer. Every name this client resolves goes through it,
            // so the addresses admitted are the addresses connected to.
            .dns_resolver(guarded_resolver(guard.clone()))
            .build()
            .map_err(|e| {
                GatewayError::Config(format!("could not build the evidence HTTP client: {e}"))
            })?;

        Ok(Self {
            default_url,
            guard,
            http,
            timeout_secs,
        })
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
        // Vetted after substitution, not before: `{token}` may sit in the host, and then
        // the caller's token is what decides where this request goes.
        let url = self.guard.check(&Self::build_url(template, token))?;

        let resp = self
            .http
            .get(url)
            .timeout(Duration::from_secs(self.timeout_secs))
            .send()
            .await
            .map_err(|e| GatewayError::Auth(format!("evidence fetch failed: {}", chain(&e))))?;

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

/// Render a `reqwest` error with its source chain.
///
/// `reqwest::Error`'s own `Display` for a connect failure is "error sending request for
/// url (…)" and nothing more; the reason — including a refusal from the guard's resolver
/// — is one or two links down the chain. That reason is the whole value of the log line
/// `refuse_unresolved_evidence` writes when a confined account starts denying everybody.
fn chain(error: &reqwest::Error) -> String {
    let mut rendered = error.to_string();
    let mut source = std::error::Error::source(error);
    while let Some(inner) = source {
        rendered.push_str(": ");
        rendered.push_str(&inner.to_string());
        source = inner.source();
    }
    rendered
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(guard: SourceGuard) -> HttpEvidenceClient {
        HttpEvidenceClient::new(None, 5, guard).expect("a client with no default url")
    }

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
        let client = client(SourceGuard::strict());
        assert!(matches!(
            client.fetch("tok", None).await,
            Err(GatewayError::Auth(_))
        ));
    }

    #[tokio::test]
    async fn a_refused_source_is_an_auth_error_and_never_reaches_the_network() {
        // The contract SUP-123 established and this keeps: a source the guard will not
        // dial is an evidence-*fetch failure*, which `build_evidence` reports on the
        // identity. It is fatal only for a confined account, and never a 500.
        let client = client(SourceGuard::strict());

        for source in [
            "http://169.254.169.254/latest/meta-data/{token}",
            "http://127.0.0.1:9000/evidence/{token}",
            "https://[::1]/evidence/{token}",
            "https://10.0.0.5/evidence/{token}",
            "file:///etc/passwd",
        ] {
            let failed = client.fetch("tok", Some(source)).await.expect_err(source);
            assert!(matches!(failed, GatewayError::Auth(_)), "{failed:?}");
            assert!(
                failed.to_string().contains("evidence source refused"),
                "{source}: {failed}"
            );
        }
    }

    #[tokio::test]
    async fn a_token_cannot_smuggle_the_host_past_the_guard() {
        // A source whose `{token}` placeholder sits in the *host* — legal, and it means
        // the caller's own token picks the destination. Checking the template rather than
        // the built URL would wave this through.
        let client = client(SourceGuard::strict().allow_http(true));

        let failed = client
            .fetch("169.254.169.254", Some("http://{token}/latest/meta-data/"))
            .await
            .expect_err("a token-controlled host");
        assert!(failed.to_string().contains("link-local"), "{failed}");
    }

    #[test]
    fn a_default_url_the_guard_would_refuse_is_a_startup_error() {
        let rejected = HttpEvidenceClient::new(
            Some("http://169.254.169.254/latest/meta-data/{token}".into()),
            5,
            SourceGuard::strict(),
        )
        .expect_err("a refused default");
        assert!(matches!(rejected, GatewayError::Config(_)), "{rejected:?}");

        // The same URL, in a deployment that has said its evidence service is internal.
        assert!(HttpEvidenceClient::new(
            Some("http://10.0.0.5/evidence/{token}".into()),
            5,
            SourceGuard::strict()
                .allow_http(true)
                .allow_private_addresses(true),
        )
        .is_ok());
    }

    #[tokio::test]
    async fn a_name_that_resolves_into_the_deployment_is_refused_at_resolution() {
        // `localhost` passes every check that reads the URL: the scheme is fine and the
        // host is not a literal. What it resolves to is the only thing that says where
        // the request would go, which is why the guard also owns the resolver.
        let client = client(SourceGuard::strict().allow_http(true));

        let failed = client
            .fetch("tok", Some("http://localhost:9000/evidence/{token}"))
            .await
            .expect_err("localhost");
        assert!(matches!(failed, GatewayError::Auth(_)), "{failed:?}");
        assert!(
            failed.to_string().contains("loopback"),
            "the refusal should name the class it refused on: {failed}"
        );
    }
}
