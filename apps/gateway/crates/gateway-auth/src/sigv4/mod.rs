//! AWS SigV4 authentication for the S3 data plane.
//!
//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/auth/aws_sigv4/`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: the Redis-backed `IamResolver` is replaced by the
//! [`ServiceAccountStore`] / [`BucketResolver`] traits, and the two-level
//! (moka + Redis) evidence cache by the single-level [`EvidenceCache`] — Confidential S3
//! has no Redis tier (ADR-001 §1). The `AuthModule` trait is gone: this gateway speaks
//! one protocol, so the authenticator is a concrete type.

pub mod actions;
pub mod parser;
pub mod signature;

use std::collections::HashMap;
use std::sync::Arc;

use http::request::Parts;

use gateway_core::{Evidence, GatewayError, NormalizedRequest};

use crate::access_key::AccessKeyPayload;
use crate::evidence::EvidenceCache;
use crate::iam::{BucketResolver, ServiceAccountStore};

use self::parser::S3Request;
use self::signature::derive_secret_key;

/// Verifies an inbound S3 request and normalizes it for the policy engine.
pub struct SigV4Authenticator {
    service_accounts: Arc<dyn ServiceAccountStore>,
    buckets: Arc<dyn BucketResolver>,
    evidence_cache: Option<Arc<EvidenceCache>>,
}

impl SigV4Authenticator {
    pub fn new(
        service_accounts: Arc<dyn ServiceAccountStore>,
        buckets: Arc<dyn BucketResolver>,
        evidence_cache: Option<Arc<EvidenceCache>>,
    ) -> Self {
        Self {
            service_accounts,
            buckets,
            evidence_cache,
        }
    }

    /// Extract identity, verify the signature, normalize into subject/object/action.
    ///
    /// Takes `http::request::Parts` rather than the whole request: authentication never
    /// needs the body, and keeping the body out means it can stream straight through.
    pub async fn authenticate(&self, parts: &Parts) -> Result<NormalizedRequest, GatewayError> {
        // 1. Parse the S3 request (access key, bucket, key, signature fields).
        let s3_req = S3Request::parse(parts)?;

        // 2. Decode access_key → [sa_id, evidence_token?, evidence_source?].
        let payload = AccessKeyPayload::decode(&s3_req.access_key)?;

        // 3. Resolve the service account.
        let sa = self.service_accounts.resolve_sa(&payload.sa_id).await?;

        // 4. A disabled SA is rejected before any crypto work pays off.
        if !sa.enabled {
            return Err(GatewayError::Forbidden(format!(
                "service account {} is disabled",
                payload.sa_id
            )));
        }

        // 5. secret_key = HMAC-SHA256(salt, access_key).
        let secret_key = derive_secret_key(&s3_req.access_key, &sa.salt);

        // 6. Verify the SigV4 signature (header or presigned form).
        signature::verify_s3_signature(parts, &s3_req, &secret_key)?;

        // 7. Dereference the evidence token, if the credential carries one.
        let evidence = self.build_evidence(&payload).await?;

        // 8. Map the client-facing bucket name onto the internal bucket id.
        let bucket_id = self.buckets.resolve_bucket(&s3_req.bucket).await?;

        // 9. HTTP method + key → policy action.
        let action = actions::s3_action(&parts.method, &s3_req.key);

        Ok(NormalizedRequest {
            subject: payload.sa_id.clone(),
            object: format!("/s3/{}/{}", bucket_id, s3_req.key),
            action,
            evidence,
            metadata: HashMap::from([
                ("bucket_name".into(), s3_req.bucket.clone()),
                ("bucket_id".into(), bucket_id),
            ]),
        })
    }

    /// Build evidence from the access-key payload.
    ///
    /// No `evidence_token` → `None`, which the policy model sees as `input.evidence == null`.
    /// That is the unconfined default of ADR-001 §8: an SA with no confinement policy
    /// behaves like ordinary S3.
    async fn build_evidence(
        &self,
        payload: &AccessKeyPayload,
    ) -> Result<Option<Evidence>, GatewayError> {
        let token = match &payload.evidence_token {
            Some(t) if !t.is_empty() => t,
            _ => return Ok(None),
        };

        let cache = self.evidence_cache.as_ref().ok_or_else(|| {
            GatewayError::Auth("evidence_token present but evidence cache is not configured".into())
        })?;

        let evidence = cache
            .get_or_fetch(token, payload.evidence_source.as_deref())
            .await?;

        Ok(Some(evidence))
    }
}
