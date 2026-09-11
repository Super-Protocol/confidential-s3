//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/error.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: renamed `GatekeeperError` → `GatewayError`; dropped the
//! `Redis` variant (this gateway's control-plane state lives in Postgres, ADR-001 §5)
//! and replaced it with a transport-agnostic `Store` variant; added `Backend`.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("server error: {0}")]
    Server(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Control-plane state could not be read (Postgres, cache, whatever backs the store).
    #[error("store error: {0}")]
    Store(String),

    #[error("authentication error: {0}")]
    Auth(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("policy error: {0}")]
    Policy(String),

    #[error("invalid signature")]
    SignatureInvalid,

    #[error("proxy error: {0}")]
    Proxy(String),

    /// The bucket resolves to a storage backend that is missing or misconfigured.
    #[error("backend error: {0}")]
    Backend(String),
}

impl GatewayError {
    pub fn status(&self) -> StatusCode {
        match self {
            GatewayError::Config(_) => StatusCode::INTERNAL_SERVER_ERROR,
            GatewayError::Server(_) => StatusCode::INTERNAL_SERVER_ERROR,
            GatewayError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
            GatewayError::Store(_) => StatusCode::SERVICE_UNAVAILABLE,
            GatewayError::Auth(_) => StatusCode::UNAUTHORIZED,
            GatewayError::Forbidden(_) => StatusCode::FORBIDDEN,
            GatewayError::NotFound(_) => StatusCode::NOT_FOUND,
            GatewayError::Policy(_) => StatusCode::INTERNAL_SERVER_ERROR,
            GatewayError::SignatureInvalid => StatusCode::FORBIDDEN,
            GatewayError::Proxy(_) => StatusCode::BAD_GATEWAY,
            GatewayError::Backend(_) => StatusCode::BAD_GATEWAY,
        }
    }
}

impl IntoResponse for GatewayError {
    fn into_response(self) -> Response {
        let status = self.status();
        (status, self.to_string()).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_failures_are_401_and_signature_failures_are_403() {
        assert_eq!(
            GatewayError::Auth("nope".into()).status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            GatewayError::SignatureInvalid.status(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn store_outage_is_retryable_503() {
        assert_eq!(
            GatewayError::Store("connection refused".into()).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}
