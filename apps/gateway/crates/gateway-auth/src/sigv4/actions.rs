//! Ported verbatim from
//! `swarm-cloud/apps/swarm-gatekeeper/src/auth/aws_sigv4/actions.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: unit tests added (the source had none).

use http::Method;

use gateway_core::PolicyAction;

/// Map HTTP method + object key to a policy action.
///
/// S3 action mapping:
/// - GET  + non-empty key → Read
/// - GET  + empty key (bucket root) → List
/// - HEAD + non-empty key → Read
/// - PUT  → Write
/// - POST → Write (multipart upload)
/// - DELETE → Delete
pub fn s3_action(method: &Method, key: &str) -> PolicyAction {
    match *method {
        Method::GET | Method::HEAD => {
            if key.is_empty() {
                PolicyAction::List
            } else {
                PolicyAction::Read
            }
        }
        Method::PUT | Method::POST => PolicyAction::Write,
        Method::DELETE => PolicyAction::Delete,
        _ => PolicyAction::Read,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_on_a_key_reads_and_on_the_bucket_root_lists() {
        assert_eq!(s3_action(&Method::GET, "a/b.txt"), PolicyAction::Read);
        assert_eq!(s3_action(&Method::GET, ""), PolicyAction::List);
        assert_eq!(s3_action(&Method::HEAD, "a/b.txt"), PolicyAction::Read);
        assert_eq!(s3_action(&Method::HEAD, ""), PolicyAction::List);
    }

    #[test]
    fn writes_and_deletes_map_to_their_actions() {
        assert_eq!(s3_action(&Method::PUT, "a"), PolicyAction::Write);
        assert_eq!(s3_action(&Method::POST, "a"), PolicyAction::Write);
        assert_eq!(s3_action(&Method::DELETE, "a"), PolicyAction::Delete);
    }

    #[test]
    fn unknown_methods_fall_back_to_the_least_privileged_action() {
        assert_eq!(s3_action(&Method::OPTIONS, "a"), PolicyAction::Read);
    }
}
