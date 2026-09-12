//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/policy/engine.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: rules come from a [`PolicyStore`] instead of Redis + a moka
//! cache; the built-in S3 model is compiled in from `contracts/policy/s3.rego` rather
//! than read out of a YAML config, since this gateway serves exactly one protocol; the
//! source had no tests for this module.

use parking_lot::Mutex;

use gateway_core::{Decision, GatewayError, NormalizedRequest};

use crate::input::build_rego_input;
use crate::store::PolicyStore;

/// The Rego package the built-in model declares.
pub const S3_POLICY_PACKAGE: &str = "s3";

/// The built-in model, shared with the control plane and the console.
///
/// The path is relative to this source file; `contracts/` sits at the repository root
/// five levels up. A build that cannot find it is a moved-directory bug, and failing at
/// compile time is the point.
pub const S3_POLICY_MODEL: &str = include_str!("../../../../../contracts/policy/s3.rego");

/// Policy engine wrapping Regorus.
///
/// Regorus evaluation is `&mut self`, so the engine sits behind a mutex. Evaluations are
/// microseconds of pure CPU with no I/O inside the lock — the store is read first.
pub struct PolicyEngine {
    engine: Mutex<regorus::Engine>,
}

impl PolicyEngine {
    /// Build an engine with the built-in S3 model loaded.
    pub fn new() -> Result<Self, GatewayError> {
        Self::with_models(&[(S3_POLICY_PACKAGE.to_string(), S3_POLICY_MODEL.to_string())])
    }

    /// Build an engine with an explicit set of `(package_name, rego_source)` models —
    /// the hook for ADR-001 §8 "advanced mode", where a tenant supplies their own Rego.
    pub fn with_models(models: &[(String, String)]) -> Result<Self, GatewayError> {
        let mut engine = regorus::Engine::new();
        register_custom_builtins(&mut engine);

        for (package_name, rego_text) in models {
            engine
                .add_policy(format!("{}.rego", package_name), rego_text.clone())
                .map_err(|e| {
                    GatewayError::Policy(format!(
                        "failed to load Rego model '{}': {}",
                        package_name, e
                    ))
                })?;
            tracing::info!("loaded Rego model: {}", package_name);
        }

        Ok(Self {
            engine: Mutex::new(engine),
        })
    }

    /// Enforce the built-in S3 model against a normalized request.
    pub async fn enforce(
        &self,
        request: &NormalizedRequest,
        store: &dyn PolicyStore,
    ) -> Result<Decision, GatewayError> {
        self.enforce_package(request, S3_POLICY_PACKAGE, store)
            .await
    }

    /// Enforce a named package. Kept separate so a tenant-supplied model can be
    /// evaluated through the same path.
    pub async fn enforce_package(
        &self,
        request: &NormalizedRequest,
        package: &str,
        store: &dyn PolicyStore,
    ) -> Result<Decision, GatewayError> {
        let rules = store.rules_for_subject(&request.subject).await?;
        self.enforce_rules(request, package, &rules)
    }

    /// Enforce against rules already in hand.
    ///
    /// `ListBuckets` evaluates one request per bucket against the same rule set; going
    /// back to the store for each would turn one listing into N lookups.
    pub fn enforce_rules(
        &self,
        request: &NormalizedRequest,
        package: &str,
        rules: &[crate::store::PolicyRule],
    ) -> Result<Decision, GatewayError> {
        let data = serde_json::json!({ package: { "policies": rules } });
        let input = build_rego_input(request);

        let decision = self.evaluate(package, &data, &input)?;

        tracing::info!(
            subject = %request.subject,
            object = %request.object,
            action = %request.action,
            package = %package,
            decision = ?decision,
            "policy enforce"
        );

        Ok(decision)
    }

    fn evaluate(
        &self,
        package: &str,
        data: &serde_json::Value,
        input: &serde_json::Value,
    ) -> Result<Decision, GatewayError> {
        let mut engine = self.engine.lock();
        engine.clear_data();

        engine
            .add_data(
                regorus::Value::from_json_str(&data.to_string())
                    .map_err(|e| GatewayError::Policy(format!("bad data JSON: {}", e)))?,
            )
            .map_err(|e| GatewayError::Policy(format!("add_data failed: {}", e)))?;

        engine.set_input(
            regorus::Value::from_json_str(&input.to_string())
                .map_err(|e| GatewayError::Policy(format!("bad input JSON: {}", e)))?,
        );

        let result = engine
            .eval_rule(format!("data.{}.allow", package))
            .map_err(|e| GatewayError::Policy(format!("eval failed: {}", e)))?;

        // Anything that is not an explicit `true` is a denial — an undefined rule, a
        // non-boolean value, a model that does not define `allow` at all.
        Ok(match result.as_bool() {
            Ok(true) => Decision::Allow,
            _ => Decision::Deny,
        })
    }
}

// ── Custom built-in functions ────────────────────────────────────────

/// Register custom built-ins in the Regorus engine.
fn register_custom_builtins(engine: &mut regorus::Engine) {
    engine
        .add_extension(
            "custom.tree_match".to_string(),
            2,
            Box::new(|params: Vec<regorus::Value>| {
                if params.len() != 2 {
                    anyhow::bail!("custom.tree_match expects 2 arguments");
                }
                Ok(regorus::Value::from(tree_match_recursive(
                    &params[0], &params[1],
                )))
            }),
        )
        .expect("failed to register custom.tree_match");

    tracing::debug!("registered custom.tree_match built-in");
}

/// Recursive object matching for attestation-evidence conditions.
///
/// Rules:
/// - every key in `pattern` must exist in `actual`
/// - object values → recurse
/// - leaf values (string, number, bool) → exact match
/// - keys in `actual` not present in `pattern` are ignored
fn tree_match_recursive(pattern: &regorus::Value, actual: &regorus::Value) -> bool {
    let (Ok(pattern_map), Ok(actual_map)) = (pattern.as_object(), actual.as_object()) else {
        // Leaf comparison: exact match
        return pattern == actual;
    };

    pattern_map
        .iter()
        .all(|(key, expected_val)| match actual_map.get(key) {
            Some(actual_val) => tree_match_recursive(expected_val, actual_val),
            None => false, // key absent in actual → no match
        })
}

impl std::fmt::Debug for PolicyEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyEngine").finish()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use gateway_core::{Evidence, PolicyAction};

    use crate::store::{InMemoryPolicyStore, PolicyRule};

    use super::*;

    const DIGEST: &str = "sha256:9f2c4e1a";

    fn request(
        action: PolicyAction,
        key: &str,
        evidence: Option<serde_json::Value>,
    ) -> NormalizedRequest {
        NormalizedRequest {
            subject: "sa-1".into(),
            object: format!("/s3/bkt-1/{}", key),
            action,
            evidence: evidence.map(|data| Evidence {
                data,
                hash: "hash".into(),
            }),
            metadata: HashMap::new(),
        }
    }

    async fn decide(rules: Vec<PolicyRule>, request: &NormalizedRequest) -> Decision {
        let engine = PolicyEngine::new().unwrap();
        let store = InMemoryPolicyStore::new(rules);
        engine.enforce(request, &store).await.unwrap()
    }

    #[tokio::test]
    async fn the_builtin_model_compiles() {
        PolicyEngine::new().unwrap();
    }

    #[tokio::test]
    async fn no_rules_means_deny() {
        let decision = decide(vec![], &request(PolicyAction::Read, "a.jpg", None)).await;
        assert_eq!(decision, Decision::Deny);
    }

    #[tokio::test]
    async fn an_unconfined_grant_admits_a_plain_s3_client() {
        let rules = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read")];
        assert_eq!(
            decide(rules, &request(PolicyAction::Read, "a.jpg", None)).await,
            Decision::Allow
        );
    }

    /// The pattern the control plane generates for a whole-bucket grant.
    ///
    /// `glob.match` is called with `/` as a delimiter, so a single `*` stops at the
    /// first slash and a `/s3/<id>/*` grant would silently miss every nested key. The
    /// control plane emits `/s3/<id>/**`; this pins that it covers what a bucket grant
    /// has to cover, including the bucket root a list or HeadBucket normalizes to.
    #[tokio::test]
    async fn a_whole_bucket_grant_covers_nested_keys_and_the_bucket_root() {
        for key in ["", "a.jpg", "nested/a.jpg", "deeply/nested/path/a.jpg"] {
            assert_eq!(
                decide(
                    vec![PolicyRule::allow("sa-1", "/s3/bkt-1/**", "read")],
                    &request(PolicyAction::Read, key, None)
                )
                .await,
                Decision::Allow,
                "a whole-bucket grant should cover {key:?}"
            );
        }

        // The narrower pattern is still available, and still means one level.
        assert_eq!(
            decide(
                vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read")],
                &request(PolicyAction::Read, "nested/a.jpg", None)
            )
            .await,
            Decision::Deny,
        );
    }

    #[tokio::test]
    async fn a_grant_does_not_leak_across_actions_buckets_or_subjects() {
        let rules = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read")];

        assert_eq!(
            decide(rules.clone(), &request(PolicyAction::Write, "a.jpg", None)).await,
            Decision::Deny,
            "read grant must not admit a write"
        );

        let other_bucket = NormalizedRequest {
            object: "/s3/bkt-2/a.jpg".into(),
            ..request(PolicyAction::Read, "a.jpg", None)
        };
        assert_eq!(
            decide(rules.clone(), &other_bucket).await,
            Decision::Deny,
            "grant must not reach another bucket"
        );

        let other_subject = NormalizedRequest {
            subject: "sa-2".into(),
            ..request(PolicyAction::Read, "a.jpg", None)
        };
        assert_eq!(
            decide(rules, &other_subject).await,
            Decision::Deny,
            "grant must not reach another service account"
        );
    }

    #[tokio::test]
    async fn the_object_glob_stops_at_the_path_separator() {
        // `*` does not cross `/`: a prefix grant is a prefix grant, not a subtree grant.
        let rules = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/public/*", "read")];
        assert_eq!(
            decide(
                rules.clone(),
                &request(PolicyAction::Read, "public/a.jpg", None)
            )
            .await,
            Decision::Allow
        );
        assert_eq!(
            decide(rules, &request(PolicyAction::Read, "private/a.jpg", None)).await,
            Decision::Deny
        );
    }

    #[tokio::test]
    async fn a_confined_grant_rejects_a_caller_that_brought_no_evidence() {
        let rules = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read")
            .with_conditions(serde_json::json!({ "evidence": "exists" }))];
        assert_eq!(
            decide(rules, &request(PolicyAction::Read, "a.jpg", None)).await,
            Decision::Deny
        );
    }

    #[tokio::test]
    async fn evidence_exists_admits_any_attested_caller() {
        let rules = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read")
            .with_conditions(serde_json::json!({ "evidence": "exists" }))];
        assert_eq!(
            decide(
                rules,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(serde_json::json!({ "anything": 1 }))
                )
            )
            .await,
            Decision::Allow
        );
    }

    #[tokio::test]
    async fn simple_mode_matches_a_pasted_digest_against_one_of() {
        // What the console writes when a user pastes expected digests (ADR-001 §8).
        let rules = vec![
            PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read").with_conditions(
                serde_json::json!({ "evidenceDigest": { "one_of": [DIGEST, "sha256:other"] } }),
            ),
        ];

        assert_eq!(
            decide(
                rules.clone(),
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(serde_json::json!({ "evidenceDigest": DIGEST }))
                )
            )
            .await,
            Decision::Allow
        );

        assert_eq!(
            decide(
                rules,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(serde_json::json!({ "evidenceDigest": "sha256:impostor" }))
                )
            )
            .await,
            Decision::Deny
        );
    }

    #[tokio::test]
    async fn an_unattested_caller_cannot_be_admitted_by_an_unconfined_sibling_rule() {
        // A confined rule and an unconfined one for different actions must not blur:
        // the unconfined read grant must not admit a write.
        let rules = vec![
            PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read"),
            PolicyRule::allow("sa-1", "/s3/bkt-1/*", "write")
                .with_conditions(serde_json::json!({ "evidenceDigest": DIGEST })),
        ];
        assert_eq!(
            decide(rules.clone(), &request(PolicyAction::Write, "a.jpg", None)).await,
            Decision::Deny
        );
        assert_eq!(
            decide(
                rules,
                &request(
                    PolicyAction::Write,
                    "a.jpg",
                    Some(serde_json::json!({ "evidenceDigest": DIGEST }))
                )
            )
            .await,
            Decision::Allow
        );
    }

    #[tokio::test]
    async fn prefix_and_glob_conditions_are_honoured() {
        let prefix = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read")
            .with_conditions(serde_json::json!({ "issuer": { "prefix": "https://sp." } }))];
        assert_eq!(
            decide(
                prefix.clone(),
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(serde_json::json!({ "issuer": "https://sp.example/att" }))
                )
            )
            .await,
            Decision::Allow
        );
        assert_eq!(
            decide(
                prefix,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(serde_json::json!({ "issuer": "https://evil.example/att" }))
                )
            )
            .await,
            Decision::Deny
        );

        let glob = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read")
            .with_conditions(serde_json::json!({ "image": { "glob": "registry.sp/app*" } }))];
        assert_eq!(
            decide(
                glob.clone(),
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(serde_json::json!({ "image": "registry.sp/app:v1" }))
                )
            )
            .await,
            Decision::Allow
        );
        assert_eq!(
            decide(
                glob,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(serde_json::json!({ "image": "registry.evil/app:v1" }))
                )
            )
            .await,
            Decision::Deny
        );
    }

    #[tokio::test]
    async fn a_glob_pattern_regorus_cannot_compile_fails_closed() {
        // Regorus implements `glob.match` over `wax`, which rejects `:` in a pattern —
        // so the digest-shaped `sha256:*` a user might reach for is not a usable glob.
        // It must never fall through to an allow; `one_of` and `prefix` are the
        // operators that work on digests. Documented in contracts/policy/README.md.
        let engine = PolicyEngine::new().unwrap();
        let store =
            InMemoryPolicyStore::new(vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read")
                .with_conditions(
                    serde_json::json!({ "evidenceDigest": { "glob": "sha256:*" } }),
                )]);

        let request = request(
            PolicyAction::Read,
            "a.jpg",
            Some(serde_json::json!({ "evidenceDigest": DIGEST })),
        );
        assert!(matches!(
            engine.enforce(&request, &store).await,
            Err(GatewayError::Policy(_))
        ));
    }

    #[tokio::test]
    async fn every_declared_condition_must_hold() {
        let rules = vec![
            PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read").with_conditions(
                serde_json::json!({ "evidenceDigest": DIGEST, "tcbStatus": "UpToDate" }),
            ),
        ];
        assert_eq!(
            decide(
                rules.clone(),
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(serde_json::json!({ "evidenceDigest": DIGEST, "tcbStatus": "UpToDate" }))
                )
            )
            .await,
            Decision::Allow
        );
        assert_eq!(
            decide(
                rules,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(serde_json::json!({ "evidenceDigest": DIGEST, "tcbStatus": "OutOfDate" }))
                )
            )
            .await,
            Decision::Deny
        );
    }

    #[tokio::test]
    async fn a_missing_evidence_field_denies_rather_than_defaulting_open() {
        let rules = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read")
            .with_conditions(serde_json::json!({ "evidenceDigest": DIGEST }))];
        assert_eq!(
            decide(
                rules,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(serde_json::json!({ "somethingElse": 1 }))
                )
            )
            .await,
            Decision::Deny
        );
    }

    #[tokio::test]
    async fn tree_match_checks_a_nested_subset() {
        let rules =
            vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read").with_conditions(
            serde_json::json!({
                "measurement": { "tree_match": { "tee": { "type": "sev-snp", "policy": 196_608 } } }
            }),
        )];

        let matching = serde_json::json!({
            "measurement": { "tee": { "type": "sev-snp", "policy": 196_608, "extra": "ignored" } }
        });
        assert_eq!(
            decide(
                rules.clone(),
                &request(PolicyAction::Read, "a.jpg", Some(matching))
            )
            .await,
            Decision::Allow
        );

        let wrong_leaf = serde_json::json!({
            "measurement": { "tee": { "type": "tdx", "policy": 196_608 } }
        });
        assert_eq!(
            decide(
                rules.clone(),
                &request(PolicyAction::Read, "a.jpg", Some(wrong_leaf))
            )
            .await,
            Decision::Deny
        );

        let missing_key = serde_json::json!({ "measurement": { "tee": { "type": "sev-snp" } } });
        assert_eq!(
            decide(
                rules,
                &request(PolicyAction::Read, "a.jpg", Some(missing_key))
            )
            .await,
            Decision::Deny
        );
    }

    #[tokio::test]
    async fn an_unknown_condition_operator_denies() {
        let rules = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read")
            .with_conditions(serde_json::json!({ "score": { "approximately": 5 } }))];
        assert_eq!(
            decide(
                rules,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(serde_json::json!({ "score": 5 }))
                )
            )
            .await,
            Decision::Deny
        );
    }

    #[test]
    fn tree_match_compares_leaves_exactly() {
        let pattern = regorus::Value::from_json_str(r#"{"a": 1}"#).unwrap();
        let same = regorus::Value::from_json_str(r#"{"a": 1, "b": 2}"#).unwrap();
        let different = regorus::Value::from_json_str(r#"{"a": 2}"#).unwrap();

        assert!(tree_match_recursive(&pattern, &same));
        assert!(!tree_match_recursive(&pattern, &different));
    }
}
