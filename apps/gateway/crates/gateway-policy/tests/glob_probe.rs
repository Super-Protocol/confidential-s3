//! The glob semantics the whole authorization model rests on.
//!
//! Policy rules name an object as a glob (`/s3/<bucket id>/**`) matched with `/` as a
//! delimiter. Under that delimiter `*` stops at a slash and `**` does not — so a rule
//! written with a single star grants `a.jpg` and silently refuses `2026/a.jpg`, which
//! looks exactly like a broken gateway to whoever hits it.
//!
//! This is a property of the Rego engine, not of our code, so it is pinned here: if a
//! regorus upgrade ever changes it, this fails rather than the grants quietly narrowing.

use gateway_core::{Decision, NormalizedRequest, PolicyAction};
use gateway_policy::{InMemoryPolicyStore, PolicyEngine, PolicyRule};

async fn allows(rule_object: &str, key: &str, action: PolicyAction) -> bool {
    let engine = PolicyEngine::new().unwrap();
    let store = InMemoryPolicyStore::new(vec![PolicyRule::allow(
        "sa-1",
        rule_object,
        action.as_str(),
    )]);
    let request = NormalizedRequest {
        subject: "sa-1".into(),
        object: format!("/s3/bkt-1/{}", key),
        action,
        evidence: None,
        metadata: Default::default(),
    };
    engine.enforce(&request, &store).await.unwrap() == Decision::Allow
}

#[tokio::test]
async fn a_double_star_covers_every_key_in_the_bucket() {
    for key in ["a.jpg", "2026/a.jpg", "deep/nested/path/a.jpg", ""] {
        assert!(
            allows("/s3/bkt-1/**", key, PolicyAction::Read).await,
            "`/s3/bkt-1/**` should cover {key:?}"
        );
    }
}

#[tokio::test]
async fn a_single_star_stops_at_the_first_slash() {
    // Why every grant the control plane materializes uses `**`.
    assert!(allows("/s3/bkt-1/*", "a.jpg", PolicyAction::Read).await);
    assert!(!allows("/s3/bkt-1/*", "2026/a.jpg", PolicyAction::Read).await);
}

#[tokio::test]
async fn a_bucket_level_operation_is_covered_by_the_bucket_glob() {
    // ListObjectsV2 and HeadBucket normalize to `/s3/<id>/` with an empty key.
    assert!(allows("/s3/bkt-1/**", "", PolicyAction::List).await);
}

#[tokio::test]
async fn a_glob_does_not_leak_into_a_bucket_whose_id_shares_a_prefix() {
    let engine = PolicyEngine::new().unwrap();
    let store = InMemoryPolicyStore::new(vec![PolicyRule::allow("sa-1", "/s3/bkt-1/**", "read")]);
    let request = NormalizedRequest {
        subject: "sa-1".into(),
        object: "/s3/bkt-10/secret.txt".into(),
        action: PolicyAction::Read,
        evidence: None,
        metadata: Default::default(),
    };
    assert_eq!(
        engine.enforce(&request, &store).await.unwrap(),
        Decision::Deny
    );
}
