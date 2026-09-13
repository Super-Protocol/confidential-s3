//! The control-plane store against a real PostgreSQL.
//!
//! These are the tests that would notice the read interface drifting: everything the
//! gateway reads is read here, through the same code path the data plane uses, against
//! `apps/gateway/tests/fixtures/control-plane-contract.sql` — the standalone form of the
//! four views the control plane publishes.
//!
//! Set `GATEWAY_TEST_DATABASE_URL` to run them. CI always does; locally, something like
//! `docker run -e POSTGRES_PASSWORD=postgres -p 5432:5432 postgres:17-alpine` and
//! `GATEWAY_TEST_DATABASE_URL=postgres://postgres:postgres@localhost/postgres`.

use std::time::Duration;

use gateway_auth::iam::{BucketStore, ServiceAccountStore};
use gateway_core::sealed::{seal, MasterKey, SealPurpose};
use gateway_core::{BucketMode, GatewayError};
use gateway_policy::PolicyStore;
use gateway_proxy::BackStorageStore;
use gateway_store::PostgresControlPlane;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};

const CONTRACT: &str = include_str!("../../../tests/fixtures/control-plane-contract.sql");

/// The key the control plane sealed the back-storage credentials with. Test material.
fn master_key() -> MasterKey {
    MasterKey::from_bytes([42u8; 32])
}

/// Connect and make sure the contract relations exist, or return `None` when no test
/// database is configured.
async fn pool() -> Option<PgPool> {
    let url = std::env::var("GATEWAY_TEST_DATABASE_URL").ok()?;
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&url)
        .await
        .expect("GATEWAY_TEST_DATABASE_URL is set but unreachable");

    // Tests share one database and run concurrently; only one may apply the DDL.
    sqlx::query("SELECT pg_advisory_lock(hashtext('confidential-s3-contract'))")
        .execute(&pool)
        .await
        .unwrap();
    let applied = sqlx::raw_sql(CONTRACT).execute(&pool).await;
    sqlx::query("SELECT pg_advisory_unlock(hashtext('confidential-s3-contract'))")
        .execute(&pool)
        .await
        .unwrap();
    applied.expect("the contract fixture should apply to an empty database");

    Some(pool)
}

macro_rules! with_pool {
    ($pool:ident) => {
        match pool().await {
            Some(p) => p,
            None => {
                eprintln!("skipped: GATEWAY_TEST_DATABASE_URL is not set");
                return;
            }
        }
    };
}

struct Fixture {
    workspace: String,
    other_workspace: String,
    sa: String,
    disabled_sa: String,
    photos: String,
    locked: String,
}

/// Every test seeds its own workspaces, so concurrent tests never see each other's rows.
async fn seed(pool: &PgPool) -> Fixture {
    let workspace = new_id(pool).await;
    let other_workspace = new_id(pool).await;

    let sa = insert_sa(pool, &workspace, "salt-1", true).await;
    let disabled_sa = insert_sa(pool, &workspace, "salt-2", false).await;

    let photos = insert_bucket(pool, &workspace, "photos").await;
    let locked = insert_bucket(pool, &workspace, "locked").await;
    // Same name, different tenant.
    insert_bucket(pool, &other_workspace, "photos").await;

    grant(pool, &sa, &photos, "read").await;
    grant(pool, &sa, &photos, "list").await;

    Fixture {
        workspace,
        other_workspace,
        sa,
        disabled_sa,
        photos,
        locked,
    }
}

async fn new_id(pool: &PgPool) -> String {
    sqlx::query("SELECT gen_random_uuid()::text AS id")
        .fetch_one(pool)
        .await
        .unwrap()
        .get("id")
}

async fn insert_sa(pool: &PgPool, workspace: &str, salt: &str, enabled: bool) -> String {
    let id = new_id(pool).await;
    sqlx::query(
        "INSERT INTO gateway_service_accounts (id, workspace_id, salt, enabled) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&id)
    .bind(workspace)
    .bind(salt)
    .bind(enabled)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn insert_bucket(pool: &PgPool, workspace: &str, name: &str) -> String {
    let id = new_id(pool).await;
    sqlx::query(
        "INSERT INTO gateway_buckets (id, workspace_id, name, mode) VALUES ($1, $2, $3, 'internal')",
    )
    .bind(&id)
    .bind(workspace)
    .bind(name)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn grant(pool: &PgPool, sa: &str, bucket: &str, action: &str) {
    sqlx::query(
        "INSERT INTO gateway_policy_rules (subject, object, action, effect) \
         VALUES ($1, $2, $3, 'allow')",
    )
    .bind(sa)
    .bind(format!("/s3/{}/**", bucket))
    .bind(action)
    .execute(pool)
    .await
    .unwrap();
}

/// A store that never serves a cached answer, so each assertion reads the database.
fn uncached(pool: &PgPool) -> PostgresControlPlane {
    PostgresControlPlane::with_pool(pool.clone(), Duration::ZERO, 1_000, master_key())
}

fn cached(pool: &PgPool) -> PostgresControlPlane {
    PostgresControlPlane::with_pool(pool.clone(), Duration::from_secs(60), 1_000, master_key())
}

/// An external bucket and the back storage it routes to, as the control plane writes
/// them: endpoint and region in the clear, credentials sealed under the master key.
async fn insert_external_bucket(
    pool: &PgPool,
    workspace: &str,
    name: &str,
    force_path_style: bool,
) -> String {
    let id = new_id(pool).await;
    sqlx::query(
        "INSERT INTO gateway_buckets \
           (id, workspace_id, name, mode, back_storage_id, backend_bucket, \
            endpoint, region, force_path_style, access_key_id_enc, secret_access_key_enc) \
         VALUES ($1, $2, $3, 'external', $4, 'their-bucket', \
                 'https://s3.eu-central-1.amazonaws.com', 'eu-central-1', $5, $6, $7)",
    )
    .bind(&id)
    .bind(workspace)
    .bind(name)
    .bind(format!("bs-{}", id))
    .bind(force_path_style)
    .bind(
        seal(
            &master_key(),
            SealPurpose::BackStorageAccessKeyId,
            "AKIAEXAMPLE",
        )
        .unwrap(),
    )
    .bind(
        seal(
            &master_key(),
            SealPurpose::BackStorageSecretAccessKey,
            "backend-secret",
        )
        .unwrap(),
    )
    .execute(pool)
    .await
    .unwrap();
    id
}

#[tokio::test]
async fn the_contract_relations_exist_and_the_store_can_reach_them() {
    let pool = with_pool!(pool);
    uncached(&pool).ping().await.unwrap();
}

#[tokio::test]
async fn a_service_account_resolves_with_its_workspace_and_salt() {
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;

    let sa = uncached(&pool).resolve_sa(&fixture.sa).await.unwrap();
    assert_eq!(sa.id, fixture.sa);
    assert_eq!(sa.workspace_id, fixture.workspace);
    assert_eq!(sa.salt, "salt-1");
    assert!(sa.enabled);
}

#[tokio::test]
async fn unknown_disabled_and_malformed_account_ids_all_fail_identically() {
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;
    let store = uncached(&pool);

    for sa_id in [
        fixture.disabled_sa.as_str(),
        "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
        // Whatever a caller put in its access-key envelope reaches this lookup verbatim.
        "not-a-uuid",
        "'; DROP TABLE gateway_buckets; --",
        "",
    ] {
        let err = store.resolve_sa(sa_id).await.unwrap_err();
        assert!(
            matches!(err, GatewayError::InvalidAccessKey),
            "{sa_id:?} gave {err:?}"
        );
    }

    // …and the injection attempt did not do anything.
    store.resolve_sa(&fixture.sa).await.unwrap();
    assert_eq!(
        uncached(&pool)
            .list_buckets(&fixture.workspace)
            .await
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn bucket_resolution_is_scoped_to_the_workspace() {
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;
    let store = uncached(&pool);

    let mine = store
        .resolve_bucket(&fixture.workspace, "photos")
        .await
        .unwrap();
    assert_eq!(mine.id, fixture.photos);
    assert_eq!(mine.mode, BucketMode::Internal);
    assert!(mine.back_storage_id.is_none());

    // The other workspace's bucket of the same name is a different bucket…
    let theirs = store
        .resolve_bucket(&fixture.other_workspace, "photos")
        .await
        .unwrap();
    assert_ne!(theirs.id, mine.id);

    // …and a bucket that belongs to neither is simply absent.
    let err = store
        .resolve_bucket(&fixture.workspace, "nope")
        .await
        .unwrap_err();
    assert!(matches!(err, GatewayError::NoSuchBucket(_)), "{err:?}");
}

#[tokio::test]
async fn creation_dates_come_back_in_the_form_list_buckets_renders() {
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;

    let bucket = uncached(&pool)
        .resolve_bucket(&fixture.workspace, "photos")
        .await
        .unwrap();

    // `2026-09-11T12:00:00.000Z` — anything else and the SDKs fail to parse the listing.
    let created = &bucket.created_at;
    assert_eq!(created.len(), 24, "{created}");
    assert!(created.ends_with('Z'), "{created}");
    assert_eq!(&created[10..11], "T", "{created}");
    assert_eq!(&created[19..20], ".", "{created}");
}

#[tokio::test]
async fn a_workspace_lists_its_own_buckets_in_name_order() {
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;

    let names: Vec<String> = uncached(&pool)
        .list_buckets(&fixture.workspace)
        .await
        .unwrap()
        .iter()
        .map(|b| b.name.clone())
        .collect();
    assert_eq!(names, vec!["locked", "photos"]);

    assert!(uncached(&pool)
        .list_buckets("no-such-workspace")
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn an_unserveable_bucket_mode_is_an_error_not_a_guess() {
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;

    // The CHECK constraint mirrors the control plane's, so this has to go in unchecked
    // — which is exactly the situation the gateway must not paper over.
    sqlx::query("ALTER TABLE gateway_buckets DROP CONSTRAINT IF EXISTS gateway_buckets_mode_check")
        .execute(&pool)
        .await
        .unwrap();
    let id = new_id(&pool).await;
    sqlx::query("INSERT INTO gateway_buckets (id, workspace_id, name, mode) VALUES ($1, $2, 'weird', 'quantum')")
        .bind(&id)
        .bind(&fixture.workspace)
        .execute(&pool)
        .await
        .unwrap();

    let err = uncached(&pool)
        .resolve_bucket(&fixture.workspace, "weird")
        .await
        .unwrap_err();
    assert!(matches!(err, GatewayError::Store(_)), "{err:?}");

    // Clean up so the dropped constraint does not leak into another test's expectations.
    sqlx::query("DELETE FROM gateway_buckets WHERE id = $1")
        .bind(&id)
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn an_account_with_no_rules_reads_back_as_having_no_access() {
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;
    assert!(uncached(&pool)
        .rules_for_subject(&fixture.disabled_sa)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn grants_come_back_as_policy_rules_over_the_bucket_id() {
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;

    let mut rules = uncached(&pool)
        .rules_for_subject(&fixture.sa)
        .await
        .unwrap();
    rules.sort_by(|a, b| a.action.cmp(&b.action));

    assert_eq!(rules.len(), 2);
    for rule in &rules {
        assert_eq!(rule.subject, fixture.sa);
        assert_eq!(rule.effect, "allow");
        // `**`, not `*`: with `/` as a glob delimiter a single star would silently miss
        // every nested key.
        assert_eq!(rule.object, format!("/s3/{}/**", fixture.photos));
        assert!(rule.conditions.is_none());
    }
    assert_eq!(rules[0].action, "list");
    assert_eq!(rules[1].action, "read");

    // Nothing was granted on `locked`, so nothing mentions it.
    assert!(!rules.iter().any(|r| r.object.contains(&fixture.locked)));
}

#[tokio::test]
async fn a_confined_grant_carries_its_declarative_conditions() {
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;

    sqlx::query(
        "INSERT INTO gateway_policy_rules (subject, object, action, effect, conditions) \
         VALUES ($1, $2, 'write', 'allow', $3::jsonb)",
    )
    .bind(&fixture.sa)
    .bind(format!("/s3/{}/**", fixture.photos))
    .bind(r#"{"evidenceDigest":{"one_of":["sha256:abc"]}}"#)
    .execute(&pool)
    .await
    .unwrap();

    let rules = uncached(&pool)
        .rules_for_subject(&fixture.sa)
        .await
        .unwrap();
    let write = rules.iter().find(|r| r.action == "write").unwrap();
    assert_eq!(
        write.conditions.as_ref().unwrap()["evidenceDigest"]["one_of"][0],
        "sha256:abc"
    );
}

#[tokio::test]
async fn an_account_confined_in_simple_mode_has_no_rego_module() {
    // Simple mode rides on the `conditions` column; there is nothing to compile, and a
    // store that invented an empty module would confine the account to a policy that
    // denies everything.
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;
    assert_eq!(
        uncached(&pool).tenant_rego(&fixture.sa).await.unwrap(),
        None
    );
}

#[tokio::test]
async fn an_account_confined_in_advanced_mode_reads_back_its_module() {
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;
    let rego = "package sa_policy\n\nallow { input.evidence.evidenceDigest == \"sha256:abc\" }\n";

    sqlx::query(
        "UPDATE gateway_service_accounts \
         SET confinement_mode = 'advanced', confinement_rego = $2 WHERE id = $1",
    )
    .bind(&fixture.sa)
    .bind(rego)
    .execute(&pool)
    .await
    .unwrap();

    assert_eq!(
        uncached(&pool).tenant_rego(&fixture.sa).await.unwrap(),
        Some(rego.to_string())
    );
    // Confinement binds to one service account (ADR-001 §8), never to the workspace.
    assert_eq!(
        uncached(&pool)
            .tenant_rego(&fixture.disabled_sa)
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn a_simple_mode_row_is_not_read_as_a_module() {
    // `confinement_rego` is NULL for simple mode, and the mode is what decides: a store
    // keyed on the column alone would compile whatever a hand-written row left there.
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;

    sqlx::query("UPDATE gateway_service_accounts SET confinement_mode = 'simple' WHERE id = $1")
        .bind(&fixture.sa)
        .execute(&pool)
        .await
        .unwrap();

    assert_eq!(
        uncached(&pool).tenant_rego(&fixture.sa).await.unwrap(),
        None
    );
}

#[tokio::test]
async fn reads_are_cached_for_the_configured_ttl() {
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;
    let store = cached(&pool);

    assert!(store.resolve_sa(&fixture.sa).await.is_ok());

    sqlx::query("UPDATE gateway_service_accounts SET enabled = FALSE WHERE id = $1")
        .bind(&fixture.sa)
        .execute(&pool)
        .await
        .unwrap();

    // Still admitted: the TTL is how long a console change takes to reach the data plane.
    assert!(store.resolve_sa(&fixture.sa).await.is_ok());
    // A store that has not cached it sees the change at once.
    assert!(matches!(
        uncached(&pool).resolve_sa(&fixture.sa).await,
        Err(GatewayError::InvalidAccessKey)
    ));
}

#[tokio::test]
async fn negative_answers_are_cached_too() {
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;
    let store = cached(&pool);

    // A client looping on a bucket that does not exist yet must not turn every retry
    // into a query.
    assert!(store
        .resolve_bucket(&fixture.workspace, "later")
        .await
        .is_err());
    insert_bucket(&pool, &fixture.workspace, "later").await;
    assert!(store
        .resolve_bucket(&fixture.workspace, "later")
        .await
        .is_err());
    assert!(uncached(&pool)
        .resolve_bucket(&fixture.workspace, "later")
        .await
        .is_ok());
}

#[tokio::test]
async fn an_external_bucket_carries_its_backend_and_unsealed_credentials() {
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;
    let id = insert_external_bucket(&pool, &fixture.workspace, "outsourced", true).await;
    let store = uncached(&pool);

    let bucket = store
        .resolve_bucket(&fixture.workspace, "outsourced")
        .await
        .unwrap();
    assert_eq!(bucket.mode, BucketMode::External);
    assert_eq!(bucket.backend_bucket.as_deref(), Some("their-bucket"));
    assert!(bucket.back_storage_id.is_some());

    let storage = store.resolve_back_storage(&id).await.unwrap();
    assert_eq!(storage.endpoint, "https://s3.eu-central-1.amazonaws.com");
    assert_eq!(storage.region, "eu-central-1");
    assert!(storage.force_path_style);
    // Sealed in the column, open here — and nowhere in between.
    assert_eq!(storage.access_key_id, "AKIAEXAMPLE");
    assert_eq!(storage.secret_access_key, "backend-secret");

    let rendered = format!("{:?}", storage);
    assert!(!rendered.contains("backend-secret"), "{rendered}");
}

#[tokio::test]
async fn the_registered_addressing_style_survives_the_round_trip() {
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;
    // An AWS S3 backend is registered with force_path_style = false; getting this wrong
    // is a signature failure on every request, not a wrong object.
    let id = insert_external_bucket(&pool, &fixture.workspace, "virtual-host", false).await;

    let storage = uncached(&pool).resolve_back_storage(&id).await.unwrap();
    assert!(!storage.force_path_style);
}

#[tokio::test]
async fn an_internal_bucket_has_no_back_storage_to_resolve() {
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;

    // Not "the internal engine" — this lookup is only ever made for an external bucket,
    // and answering it for an internal one would be a routing decision made twice.
    let err = uncached(&pool)
        .resolve_back_storage(&fixture.photos)
        .await
        .unwrap_err();
    assert!(matches!(err, GatewayError::Backend(_)), "{err:?}");

    let err = uncached(&pool)
        .resolve_back_storage("no-such-bucket")
        .await
        .unwrap_err();
    assert!(matches!(err, GatewayError::NoSuchBucket(_)), "{err:?}");
}

#[tokio::test]
async fn credentials_sealed_under_a_different_master_key_fail_closed() {
    let pool = with_pool!(pool);
    let fixture = seed(&pool).await;
    let id = insert_external_bucket(&pool, &fixture.workspace, "mismatched", true).await;

    // A gateway deployed with the wrong master key must refuse the bucket, never reach
    // the backend with garbage credentials — and the error must not carry the ciphertext.
    let wrong_key = PostgresControlPlane::with_pool(
        pool.clone(),
        Duration::ZERO,
        1_000,
        MasterKey::from_bytes([7u8; 32]),
    );
    let err = wrong_key.resolve_back_storage(&id).await.unwrap_err();

    assert!(matches!(err, GatewayError::Config(_)), "{err:?}");
    assert!(!err.to_string().contains("AKIA"), "{err}");
}
