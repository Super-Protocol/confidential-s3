//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/auth/evidence/client.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: `GatekeeperError` → `GatewayError`; `default_url` is now
//! optional, because in Confidential S3 the evidence source is normally carried by the
//! caller's own credential (ADR-001 §8) and there may be no deployment-wide default;
//! every URL is vetted by a [`SourceGuard`] before it is dialled (SUP-127) — the source
//! is caller-supplied, so without that the client is an SSRF primitive; and the response
//! body is capped (SUP-134), because the endpoint the caller named also decides how much
//! it sends back. Both hazards are still in the source.

use std::time::Duration;

use async_trait::async_trait;

use gateway_core::GatewayError;

use super::guard::{guarded_resolver, SourceGuard};

/// How much of an evidence response the gateway will read, when a deployment does not say.
///
/// An attestation document is small — the Swarm cloud shape SUP-133 matches against is a
/// few KiB of JSON — so this is roomy for the thing it is sized for and still far below
/// what a caller-named endpoint could otherwise spend of the gateway's memory.
pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024;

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
    max_body_bytes: usize,
    timeout_secs: u64,
}

impl HttpEvidenceClient {
    /// Build the client. Fails when `default_url` is a source the guard would refuse:
    /// that is a startup error naming the setting, not something to discover on the first
    /// request a confined account makes.
    pub fn new(
        default_url: Option<String>,
        timeout_secs: u64,
        max_body_bytes: usize,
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
            max_body_bytes,
            timeout_secs,
        })
    }

    /// Read the response body, refusing the moment it passes the cap.
    ///
    /// The caller names the endpoint (ADR-001 §2), so the endpoint decides how much it
    /// sends: buffering first and measuring afterwards would let one request hold the
    /// gateway's memory for as long as the timeout allows, a connection with it. So the
    /// limit is enforced as the body arrives, and a declared `Content-Length` over it is
    /// refused before any of the body is read at all.
    ///
    /// An oversized response is an evidence-*fetch failure* like an unreachable service:
    /// `GatewayError::Auth`, reported on the identity, fatal only for a confined account
    /// (ADR-001 §8), never a 500.
    async fn read_capped_body(&self, mut resp: reqwest::Response) -> Result<Vec<u8>, GatewayError> {
        if let Some(declared) = resp.content_length() {
            if declared > self.max_body_bytes as u64 {
                return Err(GatewayError::Auth(format!(
                    "evidence response declares {declared} bytes, over the {} byte cap (evidence.max_body_bytes)",
                    self.max_body_bytes
                )));
            }
        }

        // At most the cap, and only what was declared when the service said: a response
        // with no `Content-Length` must not be able to reserve the cap by announcing it.
        let mut body = Vec::with_capacity(resp.content_length().unwrap_or(0) as usize);
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| GatewayError::Auth(format!("evidence fetch failed: {}", chain(&e))))?
        {
            if body.len() + chunk.len() > self.max_body_bytes {
                return Err(GatewayError::Auth(format!(
                    "evidence response exceeds the {} byte cap (evidence.max_body_bytes)",
                    self.max_body_bytes
                )));
            }
            body.extend_from_slice(&chunk);
        }

        Ok(body)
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

        let body = self.read_capped_body(resp).await?;

        serde_json::from_slice(&body)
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

    use std::time::Instant;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn client(guard: SourceGuard) -> HttpEvidenceClient {
        HttpEvidenceClient::new(None, 5, DEFAULT_MAX_BODY_BYTES, guard)
            .expect("a client with no default url")
    }

    /// A guard as a test harness has to have it: the stand-in evidence service below is
    /// plain HTTP on loopback, which is the one thing SUP-127's guard exists to refuse.
    fn loopback_guard() -> SourceGuard {
        SourceGuard::strict()
            .allow_http(true)
            .allow_private_addresses(true)
    }

    /// A client that will read at most `cap` bytes of an evidence response.
    fn capped_client(cap: usize) -> HttpEvidenceClient {
        HttpEvidenceClient::new(None, 30, cap, loopback_guard()).expect("a capped client")
    }

    /// Answer one request on loopback with `response` — raw bytes, so a test writes the
    /// framing it means: a declared `Content-Length`, a chunked body, or headers and
    /// then nothing. Returns the source template to hand to `fetch`.
    async fn evidence_service(response: Vec<u8>) -> String {
        serve(move |mut socket| async move {
            let _ = socket.write_all(&response).await;
            let _ = socket.flush().await;
            // Held open, so a client that is still reading is waiting on the body rather
            // than seeing the stream end.
            tokio::time::sleep(Duration::from_secs(60)).await;
        })
        .await
    }

    /// The same, for a service that never stops sending: a chunked body with no end.
    /// A cap applied after buffering would read this until the request timeout.
    async fn endless_evidence_service() -> String {
        serve(|mut socket| async move {
            let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
            if socket.write_all(head).await.is_err() {
                return;
            }
            let chunk = format!("{:x}\r\n{}\r\n", 1024, "x".repeat(1024));
            while socket.write_all(chunk.as_bytes()).await.is_ok() {}
        })
        .await
    }

    async fn serve<F, Fut>(respond: F) -> String
    where
        F: FnOnce(tokio::net::TcpStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port");
        let port = listener.local_addr().expect("a bound address").port();

        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            // Drain the request head first: answering into a socket whose request is
            // still being written is how this races on some stacks.
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match socket.read(&mut byte).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => head.push(byte[0]),
                }
            }
            respond(socket).await;
        });

        format!("http://127.0.0.1:{port}/evidence/{{token}}")
    }

    /// `{"evidence": "xxx…"}`, exactly `len` bytes long.
    fn json_of_length(len: usize) -> String {
        let envelope = r#"{"evidence":""}"#;
        let padding = len
            .checked_sub(envelope.len())
            .expect("a length that fits the envelope");
        format!(r#"{{"evidence":"{}"}}"#, "x".repeat(padding))
    }

    fn with_content_length(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    }

    /// The same body, framed so its size is only known as it arrives.
    fn chunked(body: &str) -> Vec<u8> {
        let mut framed =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_vec();
        for piece in body.as_bytes().chunks(16) {
            framed.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
            framed.extend_from_slice(piece);
            framed.extend_from_slice(b"\r\n");
        }
        framed.extend_from_slice(b"0\r\n\r\n");
        framed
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
            DEFAULT_MAX_BODY_BYTES,
            SourceGuard::strict(),
        )
        .expect_err("a refused default");
        assert!(matches!(rejected, GatewayError::Config(_)), "{rejected:?}");

        // The same URL, in a deployment that has said its evidence service is internal.
        assert!(HttpEvidenceClient::new(
            Some("http://10.0.0.5/evidence/{token}".into()),
            5,
            DEFAULT_MAX_BODY_BYTES,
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

    // --- SUP-134: the response body cap -------------------------------------------
    //
    // The caller names the evidence endpoint, so the endpoint's *response* is as much
    // the caller's choice as its address was. A body with no ceiling is a request that
    // holds gateway memory and a connection until the timeout, repeatable as often as
    // the caller likes.

    const CAP: usize = 512;

    #[tokio::test]
    async fn a_body_at_the_cap_is_accepted() {
        let body = json_of_length(CAP);
        let source = evidence_service(with_content_length(&body)).await;

        let document = capped_client(CAP)
            .fetch("tok", Some(&source))
            .await
            .expect("a body exactly at the cap");

        assert_eq!(document["evidence"].as_str().map(str::len), Some(CAP - 15));
    }

    #[tokio::test]
    async fn a_body_one_byte_over_the_cap_is_refused() {
        let body = json_of_length(CAP + 1);
        let source = evidence_service(with_content_length(&body)).await;

        let failed = capped_client(CAP)
            .fetch("tok", Some(&source))
            .await
            .expect_err("a body one byte over the cap");

        assert!(matches!(failed, GatewayError::Auth(_)), "{failed:?}");
        assert!(
            failed.to_string().contains("evidence.max_body_bytes"),
            "the refusal should name the setting that decided it: {failed}"
        );
    }

    #[tokio::test]
    async fn an_undeclared_body_is_measured_as_it_arrives() {
        // Chunked, so `Content-Length` says nothing and the only place left to enforce
        // the cap is the read itself. One byte either side of the boundary again,
        // because that boundary is the behaviour.
        let at_the_cap = json_of_length(CAP);
        let source = evidence_service(chunked(&at_the_cap)).await;
        assert!(capped_client(CAP).fetch("tok", Some(&source)).await.is_ok());

        let over = json_of_length(CAP + 1);
        let source = evidence_service(chunked(&over)).await;
        let failed = capped_client(CAP)
            .fetch("tok", Some(&source))
            .await
            .expect_err("an undeclared body over the cap");
        assert!(
            failed.to_string().contains("evidence.max_body_bytes"),
            "{failed}"
        );
    }

    #[tokio::test]
    async fn an_endless_response_is_cut_off_rather_than_buffered() {
        // The case the cap exists for: a service that streams for as long as it is read.
        // The client's own timeout is 30s, so returning promptly is the evidence that
        // the limit is enforced while streaming rather than applied to a finished body.
        let source = endless_evidence_service().await;

        let started = Instant::now();
        let failed = capped_client(CAP)
            .fetch("tok", Some(&source))
            .await
            .expect_err("an endless response");

        assert!(matches!(failed, GatewayError::Auth(_)), "{failed:?}");
        assert!(
            failed.to_string().contains("evidence.max_body_bytes"),
            "{failed}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the stream should be cut off at the cap, not read to the timeout: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn a_declared_length_over_the_cap_is_refused_before_the_body_is_read() {
        // Headers promising 64 MiB, and then nothing on the wire at all. A client that
        // waits for the body it was promised sits here until its 30s timeout; one that
        // reads the declared length first refuses immediately.
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 67108864\r\n\r\n";
        let source = evidence_service(head.to_vec()).await;

        let failed = tokio::time::timeout(
            Duration::from_secs(5),
            capped_client(CAP).fetch("tok", Some(&source)),
        )
        .await
        .expect("the declared length should be refused without waiting for the body")
        .expect_err("a declared length over the cap");

        assert!(matches!(failed, GatewayError::Auth(_)), "{failed:?}");
        assert!(
            failed.to_string().contains("67108864"),
            "the refusal should name what was declared: {failed}"
        );
        assert!(
            failed.to_string().contains("evidence.max_body_bytes"),
            "{failed}"
        );
    }
}
