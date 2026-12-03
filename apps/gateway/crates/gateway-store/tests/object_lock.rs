//! The Object Lock retention store against a real PostgreSQL (ADR-002).
//!
//! The unit tests in `gateway-core::object_lock` already pin what a lock *means* and the
//! §6 transition matrix; `InMemoryLockStore` pins the store's contract. What only a real
//! database can show is the part that is about concurrency, and that is the point of this
//! file:
//!
//! - **the check/write race, closed.** An index commit and a retention write racing on one
//!   key must end in one of the two serial orders, never in a state neither order
//!   produces — an object under a retention that protects content the lock-setter never
//!   saw. Both sides take the same per-key advisory lock, which is what makes that true;
//!   nothing in a single `NOT EXISTS` statement would.
//! - **two retention writes racing**, which is a lost update rather than a lock failure:
//!   the read-modify-write through the §6 matrix must not interleave, or the shorter date
//!   can win over the longer one.
//!
//! Set `GATEWAY_TEST_DATABASE_URL` to run them, as for `postgres.rs`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use gateway_core::object_lock::{Bypass, LockChange, ObjectLock};
use gateway_core::sealed::{seal, MasterKey, SealPurpose};
use gateway_core::{DefaultRetention, RetentionMode};
use gateway_crypto::ObjectLayout;
use gateway_proxy::{IndexedObject, LockStore, ObjectIndex, PutOutcome};
use gateway_store::PostgresControlPlane;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};

const CONTRACT: &str = include_str!("../../../tests/fixtures/control-plane-contract.sql");

/// 2027-01-01T00:00:00Z, comfortably in the future of any clock this runs on.
const FUTURE: i64 = 1_798_761_600;

fn master_key() -> MasterKey {
    MasterKey::from_bytes([42u8; 32])
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

async fn pool() -> Option<PgPool> {
    let url = std::env::var("GATEWAY_TEST_DATABASE_URL").ok()?;
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&url)
        .await
        .expect("GATEWAY_TEST_DATABASE_URL is set but unreachable");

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

fn store(pool: &PgPool) -> PostgresControlPlane {
    PostgresControlPlane::with_pool(pool.clone(), Duration::ZERO, 1_000, master_key())
}

async fn new_id(pool: &PgPool) -> String {
    sqlx::query("SELECT gen_random_uuid()::text AS id")
        .fetch_one(pool)
        .await
        .unwrap()
        .get("id")
}

/// A lock-enabled encrypted bucket, as the control plane writes one.
async fn locked_bucket(pool: &PgPool) -> String {
    let id = new_id(pool).await;
    let workspace = new_id(pool).await;
    let kek = seal(
        &master_key(),
        SealPurpose::BucketKek,
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    )
    .unwrap();

    sqlx::query(
        "INSERT INTO gateway_buckets \
           (id, workspace_id, name, mode, back_storage_id, backend_bucket, wrapped_kek, \
            endpoint, region, force_path_style, access_key_id_enc, secret_access_key_enc, \
            object_lock_enabled, max_retention_days) \
         VALUES ($1, $2, $3, 'external_encrypted', 'bs-1', 'tenant-sealed', $4, \
                 'https://s3.example.com', 'us-east-1', TRUE, 'x', 'y', TRUE, NULL)",
    )
    .bind(&id)
    .bind(&workspace)
    .bind(format!("vault-{}", &id[..8]))
    .bind(kek)
    .execute(pool)
    .await
    .unwrap();
    id
}

fn object(key: &str, backend_key: &str) -> IndexedObject {
    IndexedObject {
        object_key: key.into(),
        backend_key: format!("__swarm_encrypted/{}", backend_key),
        size: 16,
        content_type: None,
        etag: format!("\"{}\"", backend_key),
        layout: ObjectLayout::single(4096, 16),
        wrapped_dek: "wrapped".into(),
        user_metadata: BTreeMap::new(),
        last_modified: String::new(),
    }
}

/// `object_retention.updated_at`, as epoch microseconds, or `None` when there is no row.
async fn retention_written_at(pool: &PgPool, bucket: &str, key: &str) -> Option<f64> {
    sqlx::query_scalar(
        "SELECT extract(epoch FROM updated_at)::double precision FROM object_retention \
         WHERE bucket_id = $1::uuid AND object_key = $2",
    )
    .bind(bucket)
    .bind(key)
    .fetch_optional(pool)
    .await
    .unwrap()
}

/// `encrypted_objects.updated_at` and `backend_key` for one key.
async fn object_written_at(pool: &PgPool, bucket: &str, key: &str) -> Option<(f64, String)> {
    sqlx::query(
        "SELECT extract(epoch FROM updated_at)::double precision AS at, backend_key FROM encrypted_objects \
         WHERE bucket_id = $1::uuid AND object_key = $2",
    )
    .bind(bucket)
    .bind(key)
    .fetch_optional(pool)
    .await
    .unwrap()
    .map(|row| (row.get("at"), row.get("backend_key")))
}

#[tokio::test]
async fn a_lock_round_trips_and_leaves_no_row_once_it_records_nothing() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = locked_bucket(&pool).await;

    assert_eq!(store.object_lock(&bucket, "a.jpg").await.unwrap(), None);

    let lock = ObjectLock {
        mode: Some(RetentionMode::Compliance),
        retain_until: Some(FUTURE),
        legal_hold: true,
    };
    store.set_object_lock(&bucket, "a.jpg", lock).await.unwrap();
    // The timestamp survives the round trip through `timestamptz` at second resolution,
    // which is the resolution the contract renders.
    assert_eq!(
        store.object_lock(&bucket, "a.jpg").await.unwrap(),
        Some(lock)
    );

    // Rows exist only while the object is locked, so a lock that records nothing deletes
    // its row rather than storing an empty one — which is what keeps `internal` and
    // `external` buckets out of needing a per-object index.
    store
        .set_object_lock(&bucket, "a.jpg", ObjectLock::default())
        .await
        .unwrap();
    assert_eq!(store.object_lock(&bucket, "a.jpg").await.unwrap(), None);
    assert_eq!(retention_written_at(&pool, &bucket, "a.jpg").await, None);
}

#[tokio::test]
async fn the_transition_matrix_is_enforced_where_the_lock_is_stored() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = locked_bucket(&pool).await;
    let no_bypass = Bypass::default();
    let bypass = Bypass {
        requested: true,
        granted: true,
    };

    store
        .change_object_lock(
            &bucket,
            "a.jpg",
            LockChange::SetRetention {
                mode: RetentionMode::Governance,
                retain_until: FUTURE,
            },
            no_bypass,
            now(),
        )
        .await
        .unwrap();

    // Removing a GOVERNANCE retention needs both halves of the bypass, and the refusal
    // leaves the row exactly as it was rather than half-applied.
    assert!(store
        .change_object_lock(
            &bucket,
            "a.jpg",
            LockChange::RemoveRetention,
            no_bypass,
            now()
        )
        .await
        .is_err());
    assert_eq!(
        store
            .object_lock(&bucket, "a.jpg")
            .await
            .unwrap()
            .unwrap()
            .retention(),
        Some((RetentionMode::Governance, FUTURE))
    );

    // Upgrading to COMPLIANCE is plain lock_write; coming back down is refused for any
    // credential at all, which is the sentence ADR-002 §11 bounds the feature with.
    store
        .change_object_lock(
            &bucket,
            "a.jpg",
            LockChange::SetRetention {
                mode: RetentionMode::Compliance,
                retain_until: FUTURE,
            },
            no_bypass,
            now(),
        )
        .await
        .unwrap();
    for change in [
        LockChange::RemoveRetention,
        LockChange::SetRetention {
            mode: RetentionMode::Governance,
            retain_until: FUTURE + 86_400,
        },
        LockChange::SetRetention {
            mode: RetentionMode::Compliance,
            retain_until: FUTURE - 86_400,
        },
    ] {
        let err = store
            .change_object_lock(&bucket, "a.jpg", change, bypass, now())
            .await
            .unwrap_err();
        assert_eq!(err.to_s3_error().code, "AccessDenied", "{change:?}");
    }

    // A legal hold is set and cleared beside a COMPLIANCE retention, by lock_write alone,
    // and clearing it does not take the retention with it.
    store
        .change_object_lock(
            &bucket,
            "a.jpg",
            LockChange::SetLegalHold(true),
            no_bypass,
            now(),
        )
        .await
        .unwrap();
    let cleared = store
        .change_object_lock(
            &bucket,
            "a.jpg",
            LockChange::SetLegalHold(false),
            no_bypass,
            now(),
        )
        .await
        .unwrap();
    assert!(!cleared.legal_hold);
    assert_eq!(
        cleared.retention(),
        Some((RetentionMode::Compliance, FUTURE))
    );
}

#[tokio::test]
async fn a_default_retention_rule_round_trips_and_its_absence_is_no_row() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = locked_bucket(&pool).await;

    assert_eq!(store.default_retention(&bucket).await.unwrap(), None);

    let rule = DefaultRetention {
        mode: RetentionMode::Governance,
        days: None,
        years: Some(2),
    };
    store
        .set_default_retention(&bucket, Some(rule))
        .await
        .unwrap();
    assert_eq!(store.default_retention(&bucket).await.unwrap(), Some(rule));

    // Replacing it is an upsert, not a second row.
    let replaced = DefaultRetention {
        mode: RetentionMode::Compliance,
        days: Some(30),
        years: None,
    };
    store
        .set_default_retention(&bucket, Some(replaced))
        .await
        .unwrap();
    assert_eq!(
        store.default_retention(&bucket).await.unwrap(),
        Some(replaced)
    );

    store.set_default_retention(&bucket, None).await.unwrap();
    assert_eq!(store.default_retention(&bucket).await.unwrap(), None);
}

#[tokio::test]
async fn an_upload_intent_is_claimed_once_and_then_gone() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = locked_bucket(&pool).await;
    let lock = ObjectLock {
        mode: Some(RetentionMode::Governance),
        retain_until: Some(FUTURE),
        legal_hold: false,
    };

    assert_eq!(
        store.take_upload_intent(&bucket, "big.bin").await.unwrap(),
        None
    );

    store
        .record_upload_intent(&bucket, "big.bin", lock)
        .await
        .unwrap();
    // A second Create on the same key replaces the intent rather than adding one: S3's
    // own last-writer-wins already puts the bytes where the last completion puts them.
    store
        .record_upload_intent(&bucket, "big.bin", lock)
        .await
        .unwrap();

    assert_eq!(
        store.take_upload_intent(&bucket, "big.bin").await.unwrap(),
        Some(lock)
    );
    assert_eq!(
        store.take_upload_intent(&bucket, "big.bin").await.unwrap(),
        None
    );
}

#[tokio::test]
async fn an_index_commit_never_lands_under_a_retention_that_predates_it() {
    // **The check/write race, as ADR-002 describes it and SUP-992 closes it.**
    //
    // A write and a retention write race on one key. The advisory lock both sides take
    // means the outcome is always one of the two serial orders:
    //
    //   retention, then write → the write is refused, and the old bytes stay protected;
    //   write, then retention → the write lands, and the retention protects *those* bytes.
    //
    // The state neither order produces, and the one the race would have produced, is a
    // committed write with a retention written *before* it: an object under a retention
    // that protects content the lock-setter never saw. That is the assertion below, and
    // it is checked on timestamps rather than on outcomes because the outcome alone
    // cannot tell the two legal orders apart.
    let pool = with_pool!(pool);
    let bucket = locked_bucket(&pool).await;
    let store = Arc::new(store(&pool));

    // Enough rounds that the interleaving varies; each uses its own key so rounds cannot
    // interfere with one another.
    for round in 0..24 {
        let key = format!("race-{round}.bin");
        let store = store.clone();
        let bucket = bucket.clone();

        // The object the lock-setter can see: written before the race starts.
        let first = object(&key, &format!("old-{round}"));
        assert!(store.put_object(&bucket, &first).await.unwrap().is_none());

        let writer = {
            let (store, bucket, key) = (store.clone(), bucket.clone(), key.clone());
            tokio::spawn(async move {
                let second = object(&key, &format!("new-{round}"));
                store
                    .put_object_if_unlocked(&bucket, &second, now())
                    .await
                    .unwrap()
            })
        };
        let locker = {
            let (store, bucket, key) = (store.clone(), bucket.clone(), key.clone());
            tokio::spawn(async move {
                store
                    .change_object_lock(
                        &bucket,
                        &key,
                        LockChange::SetRetention {
                            mode: RetentionMode::Compliance,
                            retain_until: FUTURE,
                        },
                        Bypass::default(),
                        now(),
                    )
                    .await
                    .unwrap()
            })
        };

        let outcome = writer.await.unwrap();
        locker.await.unwrap();

        let (object_at, backend_key) = object_written_at(&pool, &bucket, &key).await.unwrap();
        let retention_at = retention_written_at(&pool, &bucket, &key)
            .await
            .expect("the retention write always succeeds on an unlocked key");

        match outcome {
            // Retention first. The write was refused, so the protected bytes are the ones
            // the lock-setter saw, and nothing of the rejected write is visible.
            PutOutcome::Protected => {
                assert_eq!(
                    backend_key,
                    format!("__swarm_encrypted/old-{round}"),
                    "round {round}: a refused write must not be visible"
                );
            }
            // Write first. The retention necessarily came after the commit, which is the
            // whole of the property: it protects the bytes it was set against.
            PutOutcome::Written(_) => {
                assert_eq!(backend_key, format!("__swarm_encrypted/new-{round}"));
                assert!(
                    retention_at >= object_at,
                    "round {round}: a committed write is under a retention written \
                     {} seconds before it — the race ADR-002 describes",
                    object_at - retention_at
                );
            }
        }
    }
}

#[tokio::test]
async fn two_retention_writes_racing_do_not_lose_the_longer_one() {
    // The cheaper race the same advisory lock removes. `PUT ?retention` is a
    // read-modify-write through the §6 matrix, so two of them interleaving could let the
    // shorter date win over the longer one — a lock quietly shortened by a concurrent
    // request, which is the one direction a retention must never move in.
    let pool = with_pool!(pool);
    let bucket = locked_bucket(&pool).await;
    let store = Arc::new(store(&pool));

    for round in 0..24 {
        let key = format!("two-writers-{round}.bin");
        let shorter = FUTURE;
        let longer = FUTURE + 30 * 86_400;

        let set = |retain_until: i64| {
            let (store, bucket, key) = (store.clone(), bucket.clone(), key.clone());
            tokio::spawn(async move {
                store
                    .change_object_lock(
                        &bucket,
                        &key,
                        LockChange::SetRetention {
                            mode: RetentionMode::Compliance,
                            retain_until,
                        },
                        Bypass::default(),
                        now(),
                    )
                    .await
            })
        };

        let (a, b) = (set(longer), set(shorter));
        let outcomes = [a.await.unwrap(), b.await.unwrap()];

        // Serialized, so exactly one ordering happened. Longer-then-shorter refuses the
        // second (COMPLIANCE cannot be shortened); shorter-then-longer admits both. Either
        // way the stored date is the longer one — never the shorter.
        let stored = store
            .object_lock(&bucket, &key)
            .await
            .unwrap()
            .unwrap()
            .retain_until
            .unwrap();
        assert_eq!(
            stored, longer,
            "round {round}: the longer retention was lost"
        );

        let refusals = outcomes.iter().filter(|outcome| outcome.is_err()).count();
        assert!(
            refusals <= 1,
            "round {round}: both writes were refused, so neither read the other's state"
        );
    }
}

#[tokio::test]
async fn a_write_to_an_unlocked_key_takes_the_same_path_it_always_did() {
    // The "byte-identical without a lock" promise, at the level the store can assert it:
    // the lock-checked commit and the plain one report the same thing about the row they
    // replaced, which is what the caller deletes ciphertext on the strength of.
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = locked_bucket(&pool).await;

    let first = object("plain.bin", "one");
    assert_eq!(store.put_object(&bucket, &first).await.unwrap(), None);

    let second = object("plain.bin", "two");
    assert_eq!(
        store
            .put_object_if_unlocked(&bucket, &second, now())
            .await
            .unwrap(),
        PutOutcome::Written(Some("__swarm_encrypted/one".into()))
    );

    // An expired retention protects nothing, so the write goes through.
    store
        .set_object_lock(
            &bucket,
            "plain.bin",
            ObjectLock {
                mode: Some(RetentionMode::Compliance),
                retain_until: Some(now() - 60),
                legal_hold: false,
            },
        )
        .await
        .unwrap();
    let third = object("plain.bin", "three");
    assert_eq!(
        store
            .put_object_if_unlocked(&bucket, &third, now())
            .await
            .unwrap(),
        PutOutcome::Written(Some("__swarm_encrypted/two".into()))
    );

    // A legal hold with no retention at all still refuses it: a hold has no date, and
    // nothing in the retention columns is what makes an object protected.
    store
        .set_object_lock(
            &bucket,
            "plain.bin",
            ObjectLock {
                mode: None,
                retain_until: None,
                legal_hold: true,
            },
        )
        .await
        .unwrap();
    let fourth = object("plain.bin", "four");
    assert_eq!(
        store
            .put_object_if_unlocked(&bucket, &fourth, now())
            .await
            .unwrap(),
        PutOutcome::Protected
    );
    // And the refused write left the index untouched.
    assert_eq!(
        object_written_at(&pool, &bucket, "plain.bin")
            .await
            .unwrap()
            .1,
        "__swarm_encrypted/three"
    );
}
