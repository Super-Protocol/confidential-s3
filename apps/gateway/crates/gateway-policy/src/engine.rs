//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/policy/engine.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Changes from the source: rules come from a [`PolicyStore`] instead of Redis + a moka
//! cache; the built-in S3 model is compiled in from `contracts/policy/s3.rego` rather
//! than read out of a YAML config, since this gateway serves exactly one protocol; the
//! source had no tests for this module.
//!
//! **A failed evaluation is a denial, not an error.** The source returned every Regorus
//! failure to the caller, and the gateway rendered it as a 500 — so a condition the
//! engine could not evaluate (`glob.match` with a pattern its matcher rejects, a
//! tenant's Rego that references a missing built-in) turned an authorization decision
//! into an internal error. That is the defect flagged on PR #2 and PR #4, still live
//! upstream. A decision this engine cannot reach is [`Decision::Deny`]: [`decide`] does
//! not return a `Result` at all, so there is no path back to a 500 to reintroduce.
//!
//! [`decide`]: PolicyEngine::decide

use std::sync::Arc;

use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use gateway_core::{Decision, GatewayError, NormalizedRequest};

use crate::input::build_rego_input;
use crate::store::{PolicyStore, SubjectPolicy};

/// The Rego package the built-in model declares.
pub const S3_POLICY_PACKAGE: &str = "s3";

/// The built-in model, shared with the control plane and the console.
///
/// The path is relative to this source file; `contracts/` sits at the repository root
/// five levels up. A build that cannot find it is a moved-directory bug, and failing at
/// compile time is the point.
pub const S3_POLICY_MODEL: &str = include_str!("../../../../../contracts/policy/s3.rego");

/// How many distinct tenant modules stay compiled. One per confined service account in
/// advanced mode, so a deployment reaches this only with hundreds of them.
const TENANT_MODEL_CACHE_CAPACITY: u64 = 256;

/// Policy engine wrapping Regorus.
///
/// Regorus evaluation is `&mut self`, so each engine sits behind a mutex. Evaluations
/// are microseconds of pure CPU with no I/O inside the lock — the store is read first.
pub struct PolicyEngine {
    builtin: Mutex<regorus::Engine>,
    /// Advanced-mode modules, keyed by a digest of their source. Compiling Rego is the
    /// expensive part of evaluating it, and a tenant's module changes when they edit it
    /// in the console, not per request. Compilation *failures* are cached too: a module
    /// that does not parse must not be re-parsed on every request it denies.
    tenant_models: moka::sync::Cache<String, Arc<Result<TenantModel, String>>>,
}

/// One tenant-supplied Rego module, compiled.
///
/// Its own engine, never the built-in one: a module that happened to declare `package
/// s3` would otherwise merge into the built-in model and could add an `allow` rule of
/// its own, turning confinement into a way around the grants it is supposed to narrow.
struct TenantModel {
    /// `data.<package>` as Regorus resolved it from the module's own declaration.
    package_path: String,
    engine: Mutex<regorus::Engine>,
}

impl PolicyEngine {
    /// Build an engine with the built-in S3 model loaded.
    pub fn new() -> Result<Self, GatewayError> {
        let mut engine = regorus::Engine::new();
        register_custom_builtins(&mut engine);
        engine
            .add_policy(
                format!("{}.rego", S3_POLICY_PACKAGE),
                S3_POLICY_MODEL.to_string(),
            )
            .map_err(|e| {
                GatewayError::Policy(format!("failed to load the built-in model: {}", e))
            })?;

        Ok(Self {
            builtin: Mutex::new(engine),
            tenant_models: moka::sync::Cache::new(TENANT_MODEL_CACHE_CAPACITY),
        })
    }

    /// Read everything the decision for `subject` depends on.
    ///
    /// Separate from [`PolicyEngine::decide`] because one request is one store read and
    /// may be several evaluations: `ListBuckets` evaluates the same policy once per
    /// bucket, and going back to the store for each would turn one listing into N
    /// lookups.
    pub async fn load(
        &self,
        store: &dyn PolicyStore,
        subject: &str,
    ) -> Result<SubjectPolicy, GatewayError> {
        Ok(SubjectPolicy {
            rules: store.rules_for_subject(subject).await?,
            tenant_rego: store.tenant_rego(subject).await?,
        })
    }

    /// Decide one request against a policy already in hand.
    ///
    /// Infallible by construction. Every way an evaluation can go wrong — a condition
    /// the engine cannot compile, a tenant module that does not parse, a built-in the
    /// model calls with the wrong shape of argument — ends in [`Decision::Deny`].
    pub fn decide(&self, request: &NormalizedRequest, policy: &SubjectPolicy) -> Decision {
        let input = build_rego_input(request);

        let granted = self.decide_builtin(&policy.rules, &input);

        // Advanced mode is ANDed with the built-in model, never substituted for it: a
        // tenant's module narrows what their grants already allow, and cannot widen it.
        let decision = match (granted, &policy.tenant_rego) {
            (Decision::Deny, _) => Decision::Deny,
            (Decision::Allow, None) => Decision::Allow,
            (Decision::Allow, Some(rego)) => self.decide_tenant(rego, &input),
        };

        tracing::info!(
            subject = %request.subject,
            object = %request.object,
            action = %request.action,
            advanced = policy.tenant_rego.is_some(),
            decision = ?decision,
            "policy enforce"
        );

        decision
    }

    /// Load and decide in one call. The straightforward path, for a caller that
    /// evaluates exactly one request.
    pub async fn enforce(
        &self,
        request: &NormalizedRequest,
        store: &dyn PolicyStore,
    ) -> Result<Decision, GatewayError> {
        let policy = self.load(store, &request.subject).await?;
        Ok(self.decide(request, &policy))
    }

    /// The built-in model over the account's grants.
    ///
    /// On an evaluation failure the rules are retried one at a time. The model's `allow`
    /// is a disjunction over `data.s3.policies`, so the answer is the same either way —
    /// but one unevaluable rule then denies only itself instead of revoking every other
    /// grant the account holds. A user who pastes `sha256:*` into one bucket's condition
    /// should lose that bucket, not all of them.
    fn decide_builtin(
        &self,
        rules: &[crate::store::PolicyRule],
        input: &serde_json::Value,
    ) -> Decision {
        match self.eval_builtin(rules, input) {
            Ok(decision) => decision,
            Err(error) => {
                tracing::warn!(
                    %error,
                    rules = rules.len(),
                    "a policy rule could not be evaluated; retrying rule by rule"
                );
                for rule in rules {
                    match self.eval_builtin(std::slice::from_ref(rule), input) {
                        Ok(Decision::Allow) => return Decision::Allow,
                        Ok(Decision::Deny) => {}
                        Err(error) => tracing::warn!(
                            %error,
                            object = %rule.object,
                            action = %rule.action,
                            "policy rule denied: its conditions cannot be evaluated"
                        ),
                    }
                }
                Decision::Deny
            }
        }
    }

    fn eval_builtin(
        &self,
        rules: &[crate::store::PolicyRule],
        input: &serde_json::Value,
    ) -> Result<Decision, String> {
        let data = serde_json::json!({ S3_POLICY_PACKAGE: { "policies": rules } });
        let mut engine = self.builtin.lock();
        evaluate(
            &mut engine,
            &format!("data.{}.allow", S3_POLICY_PACKAGE),
            Some(&data),
            input,
        )
    }

    /// Advanced mode: the tenant's own module, against the same `input`.
    ///
    /// It is given no `data` at all. The grants are the built-in model's business, and a
    /// module that could read them could also decide with them.
    fn decide_tenant(&self, rego: &str, input: &serde_json::Value) -> Decision {
        let model = self.tenant_model(rego);
        let model = match model.as_ref() {
            Ok(model) => model,
            Err(error) => {
                tracing::warn!(%error, "advanced-mode policy denied: the module does not compile");
                return Decision::Deny;
            }
        };

        let mut engine = model.engine.lock();
        match evaluate(
            &mut engine,
            &format!("{}.allow", model.package_path),
            None,
            input,
        ) {
            Ok(decision) => decision,
            Err(error) => {
                tracing::warn!(%error, "advanced-mode policy denied: evaluation failed");
                Decision::Deny
            }
        }
    }

    fn tenant_model(&self, rego: &str) -> Arc<Result<TenantModel, String>> {
        let key = format!("{:x}", Sha256::digest(rego.as_bytes()));
        self.tenant_models
            .get_with(key, || Arc::new(TenantModel::compile(rego)))
    }
}

impl TenantModel {
    fn compile(rego: &str) -> Result<Self, String> {
        let mut engine = regorus::Engine::new();
        register_custom_builtins(&mut engine);

        let package_path = engine
            .add_policy("tenant.rego".to_string(), rego.to_string())
            .map_err(|e| e.to_string())?;

        tracing::info!(package = %package_path, "compiled an advanced-mode policy module");
        Ok(Self {
            package_path,
            engine: Mutex::new(engine),
        })
    }
}

/// Evaluate one rule path, with `data` replaced and `input` set.
///
/// Anything that is not an explicit `true` is a denial — an undefined rule, a
/// non-boolean value, a model that does not define `allow` at all.
fn evaluate(
    engine: &mut regorus::Engine,
    rule: &str,
    data: Option<&serde_json::Value>,
    input: &serde_json::Value,
) -> Result<Decision, String> {
    engine.clear_data();

    if let Some(data) = data {
        engine
            .add_data(
                regorus::Value::from_json_str(&data.to_string())
                    .map_err(|e| format!("bad data JSON: {}", e))?,
            )
            .map_err(|e| format!("add_data failed: {}", e))?;
    }

    engine.set_input(
        regorus::Value::from_json_str(&input.to_string())
            .map_err(|e| format!("bad input JSON: {}", e))?,
    );

    let result = engine
        .eval_rule(rule.to_string())
        .map_err(|e| format!("eval failed: {}", e))?;

    Ok(match result.as_bool() {
        Ok(true) => Decision::Allow,
        _ => Decision::Deny,
    })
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

    /// A glob pattern regorus cannot compile: its matcher is backed by `wax`, which
    /// rejects `:` inside a pattern. The shape a user reaches for when they want to
    /// match a digest, and the input that used to produce a 500.
    const UNCOMPILABLE_GLOB: &str = "sha256:*";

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

    #[tokio::test]
    async fn an_unconfined_grant_also_admits_a_caller_carrying_evidence() {
        // ADR-001 §8: an account with no policy "admits any client". A client running in
        // a TEE presents its evidence token on every request it makes, to every bucket —
        // requiring `evidence == null` here would lock it out of the unconfined ones.
        let rules = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read")];
        assert_eq!(
            decide(
                rules,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(serde_json::json!({ "evidenceDigest": DIGEST }))
                )
            )
            .await,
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

    /// The document a Super Protocol cloud's evidence service actually answers with.
    ///
    /// `namespace` + `clusterSpace`, the digest nested one level down
    /// (`swarm-cloud-api`'s `EvidenceResponse`). Trimmed to the fields a policy could
    /// look at; the gateway passes whatever it fetched through verbatim.
    fn cloud_evidence(digest: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "namespace": { "name": "cs-9f2c", "containerImages": ["ghcr.io/acme/app@sha256:aa"] },
            "clusterSpace": {
                "id": "cs-9f2c",
                "namespace": "cs-9f2c",
                "evidenceReportJson": null,
                "evidenceDigest": digest,
                "evidenceJws": "eyJhbGciOi…",
            },
        })
    }

    #[tokio::test]
    async fn simple_mode_matches_a_digest_a_swarm_cloud_nests_under_cluster_space() {
        // The defect found in SUP-126: a policy written in the console's simple mode
        // could not admit a real confidential application, because the cloud carries the
        // digest at `clusterSpace.evidenceDigest` and only the top level was read. Both
        // locations are real documents from real deployments, so both are matched.
        let rules = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read")
            .with_conditions(serde_json::json!({ "evidenceDigest": { "one_of": [DIGEST] } }))];

        assert_eq!(
            decide(
                rules.clone(),
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(cloud_evidence(serde_json::json!(DIGEST)))
                )
            )
            .await,
            Decision::Allow
        );

        assert_eq!(
            decide(
                rules.clone(),
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(cloud_evidence(serde_json::json!("sha256:impostor")))
                )
            )
            .await,
            Decision::Deny,
            "a nested digest the policy does not name is still a denial"
        );

        // A cluster space that has not been attested yet answers `evidenceDigest: null`.
        // That is the document saying it carries no digest, not a value to match.
        assert_eq!(
            decide(
                rules,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(cloud_evidence(serde_json::Value::Null))
                )
            )
            .await,
            Decision::Deny
        );
    }

    #[tokio::test]
    async fn the_scalar_and_prefix_forms_read_the_nested_digest_too() {
        // Simple mode writes `one_of`, but the API accepts the bare scalar and `prefix`
        // for the same field. A policy that names the digest by either must not depend
        // on which of the two shapes the caller's evidence service serves.
        let scalar = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read")
            .with_conditions(serde_json::json!({ "evidenceDigest": DIGEST }))];
        assert_eq!(
            decide(
                scalar,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(cloud_evidence(serde_json::json!(DIGEST)))
                )
            )
            .await,
            Decision::Allow
        );

        let prefix = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read")
            .with_conditions(serde_json::json!({ "evidenceDigest": { "prefix": "sha256:9f2c" } }))];
        assert_eq!(
            decide(
                prefix,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(cloud_evidence(serde_json::json!(DIGEST)))
                )
            )
            .await,
            Decision::Allow
        );
    }

    #[tokio::test]
    async fn a_digest_excluded_by_not_eq_is_excluded_in_both_locations() {
        // The one negative operator. Reading a second location must never be a way for a
        // document to satisfy a condition that says "not this" — whichever of the two
        // places carries the excluded digest, the answer is the same.
        let rules = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read")
            .with_conditions(serde_json::json!({ "evidenceDigest": { "not_eq": DIGEST } }))];

        assert_eq!(
            decide(
                rules.clone(),
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(cloud_evidence(serde_json::json!(DIGEST)))
                )
            )
            .await,
            Decision::Deny
        );

        assert_eq!(
            decide(
                rules.clone(),
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(cloud_evidence(serde_json::json!("sha256:something-else")))
                )
            )
            .await,
            Decision::Allow
        );

        // Neither location carries the field: nothing to exclude is still a denial, as
        // every condition on a field the document does not have is.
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
    async fn only_the_digest_is_read_from_cluster_space() {
        // The widening is one field and two known locations, not a general "look one
        // level down" — that would quietly make every condition match more documents
        // than its author read it as matching. `conditions` gains a path-addressed form
        // if a third real shape turns up, not before.
        let rules = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read")
            .with_conditions(serde_json::json!({ "namespace": "cs-9f2c" }))];

        assert_eq!(
            decide(
                rules,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(cloud_evidence(serde_json::json!(DIGEST)))
                )
            )
            .await,
            Decision::Deny,
            "`clusterSpace.namespace` is not what a condition on `namespace` asked about"
        );
    }

    #[tokio::test]
    async fn an_unattested_caller_cannot_be_admitted_by_an_unconfined_sibling_rule() {
        // A confined rule and an unconfined one for different actions must not blur:
        // the read grant admits anyone, the write grant only the attested caller.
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

    /// The regression test for the ported defect (SUP-123, flagged on PR #2 and PR #4).
    ///
    /// Regorus implements `glob.match` over `wax`, which rejects `:` in a pattern — so
    /// the digest-shaped `sha256:*` a user might reach for is not a usable glob. It used
    /// to fail the whole evaluation, and the gateway answered 500 InternalError to a
    /// request it should simply have refused. An authorization decision is never an
    /// internal error: a rule that cannot be evaluated grants nothing.
    #[tokio::test]
    async fn a_condition_the_engine_cannot_evaluate_denies_instead_of_failing() {
        let rules = vec![
            PolicyRule::allow("sa-1", "/s3/bkt-1/*", "read").with_conditions(
                serde_json::json!({ "evidenceDigest": { "glob": UNCOMPILABLE_GLOB } }),
            ),
        ];

        assert_eq!(
            decide(
                rules,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(serde_json::json!({ "evidenceDigest": DIGEST }))
                )
            )
            .await,
            Decision::Deny
        );
    }

    #[tokio::test]
    async fn an_unevaluable_rule_denies_only_itself() {
        // Two buckets, one of them confined with a condition the engine cannot compile.
        // Failing the whole evaluation would revoke the other bucket too — a user who
        // pastes a bad pattern into one policy should lose that bucket, not all of them.
        let rules = vec![
            PolicyRule::allow("sa-1", "/s3/bkt-1/**", "read").with_conditions(
                serde_json::json!({ "evidenceDigest": { "glob": UNCOMPILABLE_GLOB } }),
            ),
            PolicyRule::allow("sa-1", "/s3/bkt-2/**", "read"),
        ];

        assert_eq!(
            decide(rules.clone(), &request(PolicyAction::Read, "a.jpg", None)).await,
            Decision::Deny,
            "the rule carrying the broken condition grants nothing"
        );

        let other_bucket = NormalizedRequest {
            object: "/s3/bkt-2/a.jpg".into(),
            ..request(PolicyAction::Read, "a.jpg", None)
        };
        assert_eq!(
            decide(rules, &other_bucket).await,
            Decision::Allow,
            "a healthy grant survives a broken sibling"
        );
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

    // ── Advanced mode: the tenant's own Rego ─────────────────────────

    /// The shape the console's advanced-mode template starts from.
    const TENANT_REGO: &str = r#"
package sa_policy

import future.keywords

default allow = false

allow {
	input.evidence.evidenceDigest == "sha256:9f2c4e1a"
}
"#;

    async fn decide_advanced(
        rules: Vec<PolicyRule>,
        rego: &str,
        request: &NormalizedRequest,
    ) -> Decision {
        let engine = PolicyEngine::new().unwrap();
        let store = InMemoryPolicyStore::new(rules).with_tenant_rego(rego);
        engine.enforce(request, &store).await.unwrap()
    }

    #[tokio::test]
    async fn advanced_mode_admits_a_caller_its_module_accepts() {
        assert_eq!(
            decide_advanced(
                vec![PolicyRule::allow("sa-1", "/s3/bkt-1/**", "read")],
                TENANT_REGO,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(serde_json::json!({ "evidenceDigest": DIGEST }))
                )
            )
            .await,
            Decision::Allow
        );
    }

    #[tokio::test]
    async fn advanced_mode_refuses_a_caller_its_module_rejects() {
        for evidence in [
            None,
            Some(serde_json::json!({ "evidenceDigest": "sha256:impostor" })),
        ] {
            assert_eq!(
                decide_advanced(
                    vec![PolicyRule::allow("sa-1", "/s3/bkt-1/**", "read")],
                    TENANT_REGO,
                    &request(PolicyAction::Read, "a.jpg", evidence.clone())
                )
                .await,
                Decision::Deny,
                "{evidence:?} should not satisfy the tenant module"
            );
        }
    }

    #[tokio::test]
    async fn advanced_mode_narrows_the_grants_and_never_widens_them() {
        // A module that allows everything still cannot reach a bucket the account holds
        // no grant on: confinement is ANDed with the built-in model, not substituted.
        let permissive = "package sa_policy\n\nallow = true\n";

        assert_eq!(
            decide_advanced(
                vec![PolicyRule::allow("sa-1", "/s3/bkt-1/**", "read")],
                permissive,
                &request(PolicyAction::Read, "a.jpg", None)
            )
            .await,
            Decision::Allow
        );

        assert_eq!(
            decide_advanced(
                vec![],
                permissive,
                &request(PolicyAction::Read, "a.jpg", None)
            )
            .await,
            Decision::Deny,
            "no grant means no access, whatever the tenant module says"
        );
    }

    #[tokio::test]
    async fn a_tenant_module_declaring_the_builtin_package_cannot_add_rules_to_it() {
        // Compiled into its own engine, so `package s3` is the tenant's `s3`, not ours.
        // Merged into the built-in model it would be an `allow` rule bypassing grants.
        let hijack = "package s3\n\nallow = true\n";

        assert_eq!(
            decide_advanced(vec![], hijack, &request(PolicyAction::Read, "a.jpg", None)).await,
            Decision::Deny
        );
    }

    #[tokio::test]
    async fn a_tenant_module_that_does_not_compile_denies() {
        for broken in [
            "this is not rego",
            // Parses, but defines no `allow` at all.
            "package sa_policy\n\ndeny = true\n",
        ] {
            assert_eq!(
                decide_advanced(
                    vec![PolicyRule::allow("sa-1", "/s3/bkt-1/**", "read")],
                    broken,
                    &request(PolicyAction::Read, "a.jpg", None)
                )
                .await,
                Decision::Deny,
                "{broken:?} should deny"
            );
        }
    }

    #[tokio::test]
    async fn a_tenant_module_that_fails_at_evaluation_denies() {
        // `glob.match` with the pattern regorus cannot compile — the same defect as in
        // simple mode, reached through a tenant's own module instead of a condition.
        let broken = format!(
            "package sa_policy\n\nallow {{\n\tglob.match(\"{}\", [], input.evidence.evidenceDigest)\n}}\n",
            UNCOMPILABLE_GLOB
        );

        assert_eq!(
            decide_advanced(
                vec![PolicyRule::allow("sa-1", "/s3/bkt-1/**", "read")],
                &broken,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(serde_json::json!({ "evidenceDigest": DIGEST }))
                )
            )
            .await,
            Decision::Deny
        );
    }

    /// The console's advanced-mode template, compiled for real.
    ///
    /// The template is generated in TypeScript (`contracts/src/policy.ts`) and the
    /// console cannot tell whether what it generates is Rego this engine accepts — a
    /// module that does not compile denies every request, which looks exactly like a
    /// policy that is working. So the exact text is a fixture, asserted against the
    /// generator by `contracts`' own suite and compiled here. Same arrangement as the
    /// access-key vectors: change the template and this fails.
    const CONSOLE_TEMPLATE: &str =
        include_str!("../../../../../contracts/fixtures/advanced-policy-template.rego");

    #[tokio::test]
    async fn the_console_template_compiles_and_admits_its_digest() {
        let rules = vec![PolicyRule::allow("sa-1", "/s3/bkt-1/**", "read")];

        assert_eq!(
            decide_advanced(
                rules.clone(),
                CONSOLE_TEMPLATE,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(serde_json::json!({ "evidenceDigest": DIGEST }))
                )
            )
            .await,
            Decision::Allow,
            "the generated module must admit the digest it was generated from"
        );

        // Generated from a simple policy, so it has to admit what that policy admits —
        // including a Swarm cloud's nested digest. Switching modes in the console is a
        // step forward, not a change of who gets in.
        assert_eq!(
            decide_advanced(
                rules.clone(),
                CONSOLE_TEMPLATE,
                &request(
                    PolicyAction::Read,
                    "a.jpg",
                    Some(cloud_evidence(serde_json::json!(DIGEST)))
                )
            )
            .await,
            Decision::Allow
        );

        for evidence in [
            None,
            Some(serde_json::json!({ "evidenceDigest": "sha256:impostor" })),
            Some(serde_json::json!({ "somethingElse": 1 })),
            Some(cloud_evidence(serde_json::json!("sha256:impostor"))),
        ] {
            assert_eq!(
                decide_advanced(
                    rules.clone(),
                    CONSOLE_TEMPLATE,
                    &request(PolicyAction::Read, "a.jpg", evidence.clone())
                )
                .await,
                Decision::Deny,
                "{evidence:?} should not satisfy the generated module"
            );
        }
    }

    #[tokio::test]
    async fn a_tenant_module_is_compiled_once_per_source() {
        // Compiling Rego is the expensive part; the cache is keyed by the module's text,
        // so a second request with the same policy reuses it and an edit does not.
        let engine = PolicyEngine::new().unwrap();
        let policy = SubjectPolicy::new(vec![PolicyRule::allow("sa-1", "/s3/bkt-1/**", "read")])
            .with_tenant_rego(TENANT_REGO);
        let attested = request(
            PolicyAction::Read,
            "a.jpg",
            Some(serde_json::json!({ "evidenceDigest": DIGEST })),
        );

        assert_eq!(engine.decide(&attested, &policy), Decision::Allow);
        assert_eq!(engine.decide(&attested, &policy), Decision::Allow);
        // moka applies a write through a queue, so the count is only settled after this.
        engine.tenant_models.run_pending_tasks();
        assert_eq!(engine.tenant_models.entry_count(), 1);

        let edited = SubjectPolicy::new(vec![PolicyRule::allow("sa-1", "/s3/bkt-1/**", "read")])
            .with_tenant_rego("package sa_policy\n\nallow = true\n");
        assert_eq!(engine.decide(&attested, &edited), Decision::Allow);
        engine.tenant_models.run_pending_tasks();
        assert_eq!(engine.tenant_models.entry_count(), 2);
    }
}
