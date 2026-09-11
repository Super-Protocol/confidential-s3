//! HTTP surface of the gateway: health probes plus the S3 data path.
//!
//! The data path is three steps, and stage 1 exists to prove they compose:
//! authenticate (SigV4 + evidence) → admit (Rego) → re-sign and stream.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::Router;

use gateway_auth::evidence::{EvidenceCache, HttpEvidenceClient};
use gateway_auth::iam::{InMemoryIam, ServiceAccount};
use gateway_auth::SigV4Authenticator;
use gateway_core::{Decision, GatewayError};
use gateway_policy::{InMemoryPolicyStore, PolicyEngine, PolicyStore};
use gateway_proxy::backend::{BucketMode, InMemoryBackendResolver, ResolvedBackend};
use gateway_proxy::S3ResignProxy;

use crate::config::Config;

#[derive(Clone)]
pub struct AppState {
    authenticator: Arc<SigV4Authenticator>,
    policy: Arc<PolicyEngine>,
    policy_store: Arc<dyn PolicyStore>,
    proxy: Arc<S3ResignProxy>,
}

/// Build the router and everything behind it from a config.
pub fn build(config: &Config) -> Result<Router, GatewayError> {
    let evidence_client = Arc::new(HttpEvidenceClient::new(
        config.evidence.default_url.clone(),
        config.evidence.timeout_seconds,
    ));
    let evidence_cache = Arc::new(EvidenceCache::new(
        evidence_client,
        config.evidence.ttl(),
        config.evidence.max_entries,
    ));

    let mut iam = InMemoryIam::new();
    let mut backends = InMemoryBackendResolver::new();
    let mut rules = Vec::new();

    if let Some(fixtures) = &config.dev_fixtures {
        tracing::warn!(
            "dev_fixtures is set: identities and buckets come from the config file, not from the \
             control plane. This must not be enabled in a deployment."
        );
        for sa in &fixtures.service_accounts {
            iam = iam.with_service_account(ServiceAccount {
                id: sa.id.clone(),
                workspace_id: sa.workspace_id.clone(),
                salt: sa.salt.clone(),
                enabled: sa.enabled,
            });
        }
        for bucket in &fixtures.buckets {
            iam = iam.with_bucket(&bucket.name, &bucket.id);
            backends = backends.with_backend(
                &bucket.id,
                ResolvedBackend {
                    mode: BucketMode::Internal,
                    endpoint: bucket.endpoint.clone(),
                    bucket: bucket
                        .backend_bucket
                        .clone()
                        .unwrap_or_else(|| bucket.id.clone()),
                    access_key: bucket.access_key.clone(),
                    secret_key: bucket.secret_key.clone(),
                    region: bucket.region.clone(),
                },
            );
        }
        rules = fixtures.policies.clone();
    }

    let iam = Arc::new(iam);
    let state = AppState {
        authenticator: Arc::new(SigV4Authenticator::new(
            iam.clone(),
            iam,
            Some(evidence_cache),
        )),
        policy: Arc::new(PolicyEngine::new()?),
        policy_store: Arc::new(InMemoryPolicyStore::new(rules)),
        proxy: Arc::new(S3ResignProxy::new(Arc::new(backends))),
    };

    Ok(Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(healthz))
        .fallback(any(s3))
        .with_state(state))
}

async fn healthz() -> &'static str {
    "ok"
}

/// The S3 data path.
async fn s3(State(state): State<AppState>, request: Request) -> Response {
    match handle_s3(state, request).await {
        Ok(response) => response,
        Err(err) => {
            tracing::info!(error = %err, "request rejected");
            err.into_response()
        }
    }
}

async fn handle_s3(state: AppState, request: Request) -> Result<Response, GatewayError> {
    let (parts, body) = request.into_parts();

    let normalized = state.authenticator.authenticate(&parts).await?;

    let decision = state
        .policy
        .enforce(&normalized, state.policy_store.as_ref())
        .await?;
    if decision == Decision::Deny {
        return Err(GatewayError::Forbidden(format!(
            "{} on {} is not allowed for {}",
            normalized.action, normalized.object, normalized.subject
        )));
    }

    state.proxy.proxy(parts, Body::new(body), &normalized).await
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::StatusCode;
    use tower::ServiceExt as _;

    use super::*;

    fn router(yaml: &str) -> Router {
        build(&Config::from_yaml(yaml).unwrap()).unwrap()
    }

    const FIXTURES: &str = r#"
dev_fixtures:
  service_accounts:
    - id: sa-1
      workspace_id: ws-1
      salt: s3cr3t
  buckets:
    - name: photos
      id: bkt-1
      endpoint: http://127.0.0.1:1
      access_key: k
      secret_key: v
  policies:
    - subject: sa-1
      object: /s3/bkt-1/*
      action: read
      effect: allow
"#;

    async fn status(router: Router, request: Request<Body>) -> StatusCode {
        router.oneshot(request).await.unwrap().status()
    }

    #[tokio::test]
    async fn health_probes_answer_without_credentials() {
        let router = router("{}");
        let response = router
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn an_unsigned_s3_request_is_unauthorized() {
        let request = Request::builder()
            .uri("/photos/a.jpg")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            status(router(FIXTURES), request).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn a_signed_request_for_an_unknown_service_account_is_not_found() {
        // base64 of ["sa-unknown"] — a well-formed envelope naming an identity we do not have.
        let request = Request::builder()
            .uri("/photos/a.jpg")
            .header(
                "authorization",
                "AWS4-HMAC-SHA256 Credential=WyJzYS11bmtub3duIl0=/20260228/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef",
            )
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            status(router(FIXTURES), request).await,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn a_garbled_access_key_is_unauthorized() {
        let request = Request::builder()
            .uri("/photos/a.jpg")
            .header(
                "authorization",
                "AWS4-HMAC-SHA256 Credential=not-base64/20260228/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef",
            )
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            status(router(FIXTURES), request).await,
            StatusCode::UNAUTHORIZED
        );
    }
}
