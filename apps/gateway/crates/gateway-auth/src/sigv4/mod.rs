//! AWS SigV4 authentication for the S3 data plane.
//!
//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/auth/aws_sigv4/`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: the Redis-backed `IamResolver` is replaced by the
//! [`ServiceAccountStore`] trait, and the two-level (moka + Redis) evidence cache by the
//! single-level [`EvidenceCache`] — Confidential S3 has no Redis tier (ADR-001 §1). The
//! `AuthModule` trait is gone: this gateway speaks one protocol, so the authenticator is
//! a concrete type.
//!
//! The source went straight from "verified signature" to a `NormalizedRequest` carrying
//! a bucket id and an action. Stage 2 stops at the identity: which bucket a name refers
//! to depends on the *authenticated* workspace, and which action a request performs
//! depends on its query string, so both belong after authentication rather than inside
//! it. [`AuthenticatedRequest`] is what the two steps hand over.

pub mod chunked;
pub mod parser;
pub mod signature;

use std::sync::Arc;

use http::request::Parts;

use gateway_core::{Evidence, GatewayError};

use crate::access_key::AccessKeyPayload;
use crate::evidence::EvidenceCache;
use crate::iam::{ServiceAccount, ServiceAccountStore};

use self::chunked::SignedChunkedPayload;
use self::parser::S3Request;
use self::signature::derive_secret_key;

/// A request whose signature has been verified, with the identity behind it.
#[derive(Debug, Clone)]
pub struct AuthenticatedRequest {
    pub service_account: Arc<ServiceAccount>,
    /// The dereferenced attestation document, when the credential carried a token.
    /// `None` is the unconfined default of ADR-001 §8.
    pub evidence: Option<Evidence>,
    /// Why the credential's evidence token could not be dereferenced, when it could not.
    ///
    /// A fetch failure is not an authentication failure: the signature was valid and the
    /// account is real. It only matters once the policy is known — a confined account
    /// denies (ADR-001 §8: "deny on fetch failure whenever a confinement policy is set"),
    /// while an unconfined one is an ordinary S3 credential that asked nothing of the
    /// evidence service and must not be taken down by its outage.
    pub evidence_error: Option<String>,
    /// Bucket, key and how they were addressed.
    pub request: S3Request,
    /// The chunk chain's root, for a body sent as signed `aws-chunked`.
    ///
    /// Only this step can produce it — it is keyed on the caller's signing key, and the
    /// data path never sees a secret.
    pub signed_chunks: Option<SignedChunkedPayload>,
}

impl AuthenticatedRequest {
    /// The caller offered evidence and the gateway could not resolve it.
    pub fn evidence_unresolved(&self) -> bool {
        self.evidence_error.is_some()
    }
}

/// Verifies an inbound S3 request and resolves the service account behind it.
pub struct SigV4Authenticator {
    service_accounts: Arc<dyn ServiceAccountStore>,
    evidence_cache: Option<Arc<EvidenceCache>>,
    /// Endpoint domains that enable virtual-host addressing.
    s3_domains: Vec<String>,
}

impl SigV4Authenticator {
    pub fn new(
        service_accounts: Arc<dyn ServiceAccountStore>,
        evidence_cache: Option<Arc<EvidenceCache>>,
        s3_domains: Vec<String>,
    ) -> Self {
        Self {
            service_accounts,
            evidence_cache,
            s3_domains,
        }
    }

    /// Extract the identity and verify the signature.
    ///
    /// Takes `http::request::Parts` rather than the whole request: authentication never
    /// needs the body, and keeping the body out means it can stream straight through.
    pub async fn authenticate(&self, parts: &Parts) -> Result<AuthenticatedRequest, GatewayError> {
        // 1. Parse the S3 request (access key, bucket, key, signature fields).
        let s3_req = S3Request::parse(parts, &self.s3_domains)?;

        // 2. Decode access_key → [sa_id, evidence_token?, evidence_source?].
        let payload = AccessKeyPayload::decode(&s3_req.access_key)?;

        // 3. Resolve the service account. Unknown and disabled accounts are the same
        //    opaque failure — see `ServiceAccountStore`.
        let sa = self.service_accounts.resolve_sa(&payload.sa_id).await?;

        // 4. secret_key = HMAC-SHA256(salt, access_key).
        let secret_key = derive_secret_key(&s3_req.access_key, &sa.salt);

        // 5. Verify the SigV4 signature (header or presigned form), including its age.
        signature::verify_s3_signature(parts, &s3_req, &secret_key)?;

        // 6. Dereference the evidence token, if the credential carries one.
        let (evidence, evidence_error) = self.build_evidence(&payload).await;

        Ok(AuthenticatedRequest {
            service_account: sa,
            evidence,
            evidence_error,
            signed_chunks: SignedChunkedPayload::detect(parts, &s3_req, &secret_key),
            request: s3_req,
        })
    }

    /// Build evidence from the access-key payload.
    ///
    /// No `evidence_token` → `None`, which the policy model sees as `input.evidence == null`.
    /// That is the unconfined default of ADR-001 §8: an SA with no confinement policy
    /// behaves like ordinary S3.
    ///
    /// A token the gateway cannot dereference is reported rather than raised. Whether it
    /// is fatal depends on the policy, which authentication does not know: see
    /// [`AuthenticatedRequest::evidence_error`]. Either way the caller is never admitted
    /// *as attested* on evidence that was not read — an unresolved token yields `None`,
    /// which no condition matches.
    async fn build_evidence(
        &self,
        payload: &AccessKeyPayload,
    ) -> (Option<Evidence>, Option<String>) {
        let token = match &payload.evidence_token {
            Some(t) if !t.is_empty() => t,
            _ => return (None, None),
        };

        let Some(cache) = self.evidence_cache.as_ref() else {
            return (
                None,
                Some("evidence_token present but evidence cache is not configured".into()),
            );
        };

        match cache
            .get_or_fetch(token, payload.evidence_source.as_deref())
            .await
        {
            Ok(evidence) => (Some(evidence), None),
            Err(error) => {
                tracing::warn!(subject = %payload.sa_id, %error, "could not dereference an evidence token");
                (None, Some(error.to_string()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use async_trait::async_trait;
    use gateway_core::Bucket;

    use crate::evidence::EvidenceClient;
    use crate::iam::InMemoryIam;

    use super::signature::{sign_s3_request, SigningParams};
    use super::*;

    const SALT: &str = "per-service-account-salt";

    fn iam() -> Arc<InMemoryIam> {
        Arc::new(
            InMemoryIam::new()
                .with_service_account(ServiceAccount {
                    id: "sa-1".into(),
                    workspace_id: "ws-1".into(),
                    salt: SALT.into(),
                    enabled: true,
                })
                .with_service_account(ServiceAccount {
                    id: "sa-off".into(),
                    workspace_id: "ws-1".into(),
                    salt: SALT.into(),
                    enabled: false,
                })
                .with_bucket(Bucket {
                    id: "bkt-1".into(),
                    name: "photos".into(),
                    workspace_id: "ws-1".into(),
                    mode: gateway_core::BucketMode::Internal,
                    back_storage_id: None,
                    backend_bucket: None,
                    created_at: "2026-09-11T12:00:00.000Z".into(),
                    lock: Default::default(),
                }),
        )
    }

    fn signed_parts(sa_id: &str, path: &str) -> Parts {
        let access_key = AccessKeyPayload::plain(sa_id).encode();
        let secret = derive_secret_key(&access_key, SALT);
        let signed = sign_s3_request(&SigningParams {
            method: "GET",
            path,
            query: "",
            host: "s3.confidential.local",
            access_key: &access_key,
            secret_key: &secret,
            region: "us-east-1",
            payload_hash: "UNSIGNED-PAYLOAD",
            extra_headers: &[],
        });

        http::Request::builder()
            .method("GET")
            .uri(path)
            .header("host", "s3.confidential.local")
            .header("x-amz-date", &signed.x_amz_date)
            .header("x-amz-content-sha256", &signed.x_amz_content_sha256)
            .header("authorization", &signed.authorization)
            .body(())
            .unwrap()
            .into_parts()
            .0
    }

    fn authenticator() -> SigV4Authenticator {
        SigV4Authenticator::new(iam(), None, vec![])
    }

    /// An evidence service that is down, or that does not know this token.
    struct FailingEvidenceClient;

    #[async_trait]
    impl EvidenceClient for FailingEvidenceClient {
        async fn fetch(
            &self,
            _token: &str,
            _source: Option<&str>,
        ) -> Result<serde_json::Value, GatewayError> {
            Err(GatewayError::Auth("evidence service unreachable".into()))
        }
    }

    /// Signed parts for a credential carrying an evidence token.
    fn signed_parts_with_evidence(sa_id: &str, path: &str) -> Parts {
        let access_key = AccessKeyPayload {
            sa_id: sa_id.into(),
            evidence_token: Some("tok".into()),
            evidence_source: Some("https://evidence.example/v1/{token}".into()),
        }
        .encode();
        let secret = derive_secret_key(&access_key, SALT);
        let signed = sign_s3_request(&SigningParams {
            method: "GET",
            path,
            query: "",
            host: "s3.confidential.local",
            access_key: &access_key,
            secret_key: &secret,
            region: "us-east-1",
            payload_hash: "UNSIGNED-PAYLOAD",
            extra_headers: &[],
        });

        http::Request::builder()
            .method("GET")
            .uri(path)
            .header("host", "s3.confidential.local")
            .header("x-amz-date", &signed.x_amz_date)
            .header("x-amz-content-sha256", &signed.x_amz_content_sha256)
            .header("authorization", &signed.authorization)
            .body(())
            .unwrap()
            .into_parts()
            .0
    }

    #[tokio::test]
    async fn a_correctly_signed_request_resolves_its_service_account() {
        let authed = authenticator()
            .authenticate(&signed_parts("sa-1", "/photos/a.jpg"))
            .await
            .unwrap();
        assert_eq!(authed.service_account.id, "sa-1");
        assert_eq!(authed.service_account.workspace_id, "ws-1");
        assert_eq!(authed.request.bucket(), "photos");
        assert_eq!(authed.request.key(), "a.jpg");
        assert!(authed.evidence.is_none());
    }

    #[tokio::test]
    async fn a_disabled_account_is_refused_before_its_signature_is_even_checked() {
        let err = authenticator()
            .authenticate(&signed_parts("sa-off", "/photos/a.jpg"))
            .await
            .unwrap_err();
        assert!(matches!(err, GatewayError::InvalidAccessKey), "{err:?}");
    }

    #[tokio::test]
    async fn an_unknown_account_fails_the_same_way_a_disabled_one_does() {
        let err = authenticator()
            .authenticate(&signed_parts("sa-nope", "/photos/a.jpg"))
            .await
            .unwrap_err();
        assert!(matches!(err, GatewayError::InvalidAccessKey), "{err:?}");
    }

    #[tokio::test]
    async fn an_evidence_token_the_gateway_cannot_resolve_is_reported_not_raised() {
        let access_key = AccessKeyPayload {
            sa_id: "sa-1".into(),
            evidence_token: Some("tok".into()),
            evidence_source: None,
        }
        .encode();
        let secret = derive_secret_key(&access_key, SALT);
        let signed = sign_s3_request(&SigningParams {
            method: "GET",
            path: "/photos/a.jpg",
            query: "",
            host: "s3.confidential.local",
            access_key: &access_key,
            secret_key: &secret,
            region: "us-east-1",
            payload_hash: "UNSIGNED-PAYLOAD",
            extra_headers: &[],
        });
        let parts = http::Request::builder()
            .method("GET")
            .uri("/photos/a.jpg")
            .header("host", "s3.confidential.local")
            .header("x-amz-date", &signed.x_amz_date)
            .header("x-amz-content-sha256", &signed.x_amz_content_sha256)
            .header("authorization", &signed.authorization)
            .body(())
            .unwrap()
            .into_parts()
            .0;

        // Authentication succeeded: the signature was valid and the account is real.
        // Whether the unresolved token is fatal is the policy's call, not this layer's.
        let authed = authenticator().authenticate(&parts).await.unwrap();
        assert_eq!(authed.service_account.id, "sa-1");
        assert!(
            authed.evidence.is_none(),
            "unread evidence is never invented"
        );
        assert!(authed.evidence_unresolved());
    }

    #[tokio::test]
    async fn an_evidence_service_that_refuses_the_token_leaves_the_request_unattested() {
        let cache = Arc::new(crate::evidence::EvidenceCache::new(
            Arc::new(FailingEvidenceClient),
            Duration::from_secs(60),
            10,
        ));
        let authenticator = SigV4Authenticator::new(iam(), Some(cache), vec![]);

        let authed = authenticator
            .authenticate(&signed_parts_with_evidence("sa-1", "/photos/a.jpg"))
            .await
            .unwrap();

        assert!(authed.evidence.is_none());
        assert!(authed.evidence_unresolved());
    }

    #[tokio::test]
    async fn a_credential_with_no_token_is_not_an_unresolved_one() {
        let authed = authenticator()
            .authenticate(&signed_parts("sa-1", "/photos/a.jpg"))
            .await
            .unwrap();
        assert!(!authed.evidence_unresolved());
    }
}
