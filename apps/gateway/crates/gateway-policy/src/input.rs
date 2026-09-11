//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/policy/input.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: unit tests added.

use gateway_core::NormalizedRequest;

/// Build the Rego `input` document from a [`NormalizedRequest`].
///
/// ```json
/// {
///   "subject": "sa-uuid",
///   "object": "/s3/bucket-id/key",
///   "action": "read",
///   "evidence": null | { ... }
/// }
/// ```
///
/// `evidence` is always present — `null` for an unattested caller. ADR-001 §2 requires
/// this shape to stay additive, so a future channel-bound trust model can add fields
/// without breaking tenant-authored Rego.
pub fn build_rego_input(req: &NormalizedRequest) -> serde_json::Value {
    serde_json::json!({
        "subject": req.subject,
        "object": req.object,
        "action": req.action.as_str(),
        "evidence": match &req.evidence {
            Some(evidence) => evidence.data.clone(),
            None => serde_json::Value::Null,
        },
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use gateway_core::{Evidence, PolicyAction};

    use super::*;

    fn request(evidence: Option<Evidence>) -> NormalizedRequest {
        NormalizedRequest {
            subject: "sa-1".into(),
            object: "/s3/bkt-1/a.jpg".into(),
            action: PolicyAction::Read,
            evidence,
            metadata: HashMap::new(),
        }
    }

    #[test]
    fn an_unattested_caller_still_has_an_evidence_field() {
        let input = build_rego_input(&request(None));
        assert_eq!(input["subject"], "sa-1");
        assert_eq!(input["object"], "/s3/bkt-1/a.jpg");
        assert_eq!(input["action"], "read");
        assert!(input.get("evidence").is_some());
        assert!(input["evidence"].is_null());
    }

    #[test]
    fn evidence_is_passed_through_verbatim() {
        let data = serde_json::json!({ "evidenceDigest": "sha256:abc", "nested": { "a": 1 } });
        let input = build_rego_input(&request(Some(Evidence {
            data: data.clone(),
            hash: "hash".into(),
        })));
        assert_eq!(input["evidence"], data);
    }
}
