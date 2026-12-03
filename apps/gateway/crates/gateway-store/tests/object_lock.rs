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
use gateway_proxy::{IndexedDelete, IndexedObject, LockStore, ObjectIndex, PutOutcome};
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

/// A second object for the same key, under a different backend key — what an overwrite
/// looks like, since backend keys are random and never reused.
fn object_with(key: &str, backend_key: &str) -> IndexedObject {
    object(key, backend_key)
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

/// Whether a retention row exists for one key.
async fn has_retention(pool: &PgPool, bucket: &str, key: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM object_retention \
         WHERE bucket_id = $1::uuid AND object_key = $2)",
    )
    .bind(bucket)
    .bind(key)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The `backend_key` the index currently points at for one key.
async fn indexed_backend_key(pool: &PgPool, bucket: &str, key: &str) -> Option<String> {
    sqlx::query_scalar(
        "SELECT backend_key FROM encrypted_objects \
         WHERE bucket_id = $1::uuid AND object_key = $2",
    )
    .bind(bucket)
    .bind(key)
    .fetch_optional(pool)
    .await
    .unwrap()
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
    assert!(store
        .set_object_lock_if_unprotected(&bucket, "a.jpg", lock, Bypass::default(), now())
        .await
        .unwrap());
    // The timestamp survives the round trip through `timestamptz` at second resolution,
    // which is the resolution the contract renders.
    assert_eq!(
        store.object_lock(&bucket, "a.jpg").await.unwrap(),
        Some(lock)
    );

    // The upload path cannot clear it while it protects anything — and a legal hold has
    // no date, so "while" is "at all" until the hold is lifted through the verb that owns
    // it. That is the defence-in-depth half of blocker 2.
    assert!(!store
        .set_object_lock_if_unprotected(
            &bucket,
            "a.jpg",
            ObjectLock::default(),
            Bypass::default(),
            FUTURE + 1
        )
        .await
        .unwrap());

    // Lifting the hold goes through the §6 matrix, and leaves the retention beside it.
    let without_hold = store
        .change_object_lock(
            &bucket,
            "a.jpg",
            LockChange::SetLegalHold(false),
            Bypass::default(),
            now(),
        )
        .await
        .unwrap();
    assert!(!without_hold.legal_hold);
    assert_eq!(
        without_hold.retention(),
        Some((RetentionMode::Compliance, FUTURE))
    );

    // Rows exist only while the object is locked, so once the retention has run out and
    // nothing else is recorded the row goes rather than being stored empty — which is what
    // keeps `internal` and `external` buckets out of needing a per-object index.
    assert!(store
        .set_object_lock_if_unprotected(
            &bucket,
            "a.jpg",
            ObjectLock::default(),
            Bypass::default(),
            FUTURE + 1
        )
        .await
        .unwrap());
    assert_eq!(store.object_lock(&bucket, "a.jpg").await.unwrap(), None);
    assert!(!has_retention(&pool, &bucket, "a.jpg").await);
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
async fn an_upload_intent_belongs_to_its_own_upload_and_is_cleared_by_an_abort() {
    // Keyed by upload id, because keyed by object name it outlives the upload that made
    // it: a `lock_write` holder could create a `COMPLIANCE` upload, abort it, and leave
    // the lock waiting for whoever completes that key next — who needs only `write` and
    // cannot have it lifted by anyone.
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = locked_bucket(&pool).await;
    let lock = ObjectLock {
        mode: Some(RetentionMode::Compliance),
        retain_until: Some(FUTURE),
        legal_hold: false,
    };

    assert_eq!(
        store
            .upload_intent("upload-a", &bucket, "big.bin")
            .await
            .unwrap(),
        None
    );

    store
        .record_upload_intent("upload-a", &bucket, "big.bin", lock)
        .await
        .unwrap();

    // Its own upload sees it; nothing else does.
    assert_eq!(
        store
            .upload_intent("upload-a", &bucket, "big.bin")
            .await
            .unwrap(),
        Some(lock)
    );
    assert_eq!(
        store
            .upload_intent("upload-b", &bucket, "big.bin")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .upload_intent("upload-a", &bucket, "other.bin")
            .await
            .unwrap(),
        None
    );

    // A read does not consume it, so a completion that fails can be retried and still get
    // the lock it asked for.
    assert_eq!(
        store
            .upload_intent("upload-a", &bucket, "big.bin")
            .await
            .unwrap(),
        Some(lock)
    );

    // An id that already has an intent in this bucket is an error, not an overwrite: on
    // `external` the tenant owns the backend and so the ids it mints, and overwriting
    // would silently replace an intent still waiting for its completion.
    assert!(store
        .record_upload_intent("upload-a", &bucket, "another-key.bin", lock)
        .await
        .is_err());
    // The attempt left the first intent alone.
    assert_eq!(
        store
            .upload_intent("upload-a", &bucket, "big.bin")
            .await
            .unwrap(),
        Some(lock)
    );

    // Discarding is scoped to all three. A delete keyed on the id alone lets anyone
    // holding `write` strip someone else's lock: abort their id against your own key, take
    // the 404 the backend answers, and their completion lands unlocked.
    store
        .discard_upload_intent("upload-a", &bucket, "someone-elses-key.bin")
        .await
        .unwrap();
    assert_eq!(
        store
            .upload_intent("upload-a", &bucket, "big.bin")
            .await
            .unwrap(),
        Some(lock),
        "an intent was discarded by an abort naming the wrong key"
    );

    // Its own upload and key takes it, and is idempotent.
    store
        .discard_upload_intent("upload-a", &bucket, "big.bin")
        .await
        .unwrap();
    store
        .discard_upload_intent("upload-a", &bucket, "big.bin")
        .await
        .unwrap();
    assert_eq!(
        store
            .upload_intent("upload-a", &bucket, "big.bin")
            .await
            .unwrap(),
        None
    );

    // The same id in a different bucket is a different intent — `(bucket_id, upload_id)`
    // is the primary key for exactly this reason, because on `external` the tenant's
    // backend mints ids that are unique only within it.
    let other = locked_bucket(&pool).await;
    store
        .record_upload_intent("upload-a", &bucket, "big.bin", lock)
        .await
        .unwrap();
    store
        .record_upload_intent("upload-a", &other, "big.bin", lock)
        .await
        .unwrap();
    store
        .discard_upload_intent("upload-a", &bucket, "big.bin")
        .await
        .unwrap();
    assert_eq!(
        store
            .upload_intent("upload-a", &other, "big.bin")
            .await
            .unwrap(),
        Some(lock),
        "discarding one bucket's intent took another bucket's with it"
    );
}

#[tokio::test]
async fn a_batch_reads_every_lock_it_names_in_one_query_and_nothing_it_does_not() {
    // What `DeleteObjects` consults. A batch names up to a thousand keys and almost none
    // of them have a row — rows exist only while an object is locked — so the shape that
    // matters is one query that returns the few that do.
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = locked_bucket(&pool).await;
    let other = locked_bucket(&pool).await;

    let compliance = ObjectLock {
        mode: Some(RetentionMode::Compliance),
        retain_until: Some(FUTURE),
        legal_hold: false,
    };
    let held = ObjectLock {
        legal_hold: true,
        ..ObjectLock::default()
    };
    for (key, lock) in [("locked.bin", compliance), ("held.bin", held)] {
        assert!(store
            .set_object_lock_if_unprotected(&bucket, key, lock, Bypass::default(), now())
            .await
            .unwrap());
    }
    // Same key, different bucket: a batch must not see another bucket's lock.
    assert!(store
        .set_object_lock_if_unprotected(&other, "free.bin", compliance, Bypass::default(), now())
        .await
        .unwrap());

    let keys: Vec<String> = ["locked.bin", "held.bin", "free.bin", "never-written.bin"]
        .iter()
        .map(|key| key.to_string())
        .collect();
    let locks = store.object_locks(&bucket, &keys).await.unwrap();

    assert_eq!(locks.len(), 2, "{locks:?}");
    assert_eq!(locks.get("locked.bin"), Some(&compliance));
    assert_eq!(locks.get("held.bin"), Some(&held));
    assert_eq!(locks.get("free.bin"), None);
    assert_eq!(locks.get("never-written.bin"), None);

    // An empty batch is a query that asks for nothing rather than one that matches
    // everything, which is the mistake an `IN ()` rewrite would make.
    assert!(store.object_locks(&bucket, &[]).await.unwrap().is_empty());
}

#[tokio::test]
async fn the_bypass_reaches_inside_the_index_transaction_and_a_hold_still_does_not_yield() {
    // The transaction *is* the refusal on an encrypted bucket, so the caller's bypass has
    // to be decided there and not before it. Three locks, one caller, three answers.
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = locked_bucket(&pool).await;
    let bypass = Bypass {
        requested: true,
        granted: true,
    };

    let governance = ObjectLock {
        mode: Some(RetentionMode::Governance),
        retain_until: Some(FUTURE),
        legal_hold: false,
    };
    let compliance = ObjectLock {
        mode: Some(RetentionMode::Compliance),
        retain_until: Some(FUTURE),
        legal_hold: false,
    };
    let held = ObjectLock {
        legal_hold: true,
        ..ObjectLock::default()
    };

    for (key, lock) in [
        ("governance.bin", governance),
        ("compliance.bin", compliance),
        ("held.bin", held),
    ] {
        store.put_object(&bucket, &object(key, key)).await.unwrap();
        assert!(store
            .set_object_lock_if_unprotected(&bucket, key, lock, Bypass::default(), now())
            .await
            .unwrap());
    }

    // GOVERNANCE yields: the overwrite lands, and the lock the write asked for replaces
    // the one that was there.
    assert!(matches!(
        store
            .put_object_if_unlocked(
                &bucket,
                &object_with("governance.bin", "second"),
                None,
                bypass,
                now()
            )
            .await
            .unwrap(),
        PutOutcome::Written(_)
    ));
    assert_eq!(
        indexed_backend_key(&pool, &bucket, "governance.bin").await,
        Some("__swarm_encrypted/second".to_string())
    );
    assert!(!has_retention(&pool, &bucket, "governance.bin").await);

    // COMPLIANCE and a legal hold do not, whatever the caller holds.
    for key in ["compliance.bin", "held.bin"] {
        assert_eq!(
            store
                .put_object_if_unlocked(&bucket, &object_with(key, "second"), None, bypass, now())
                .await
                .unwrap(),
            PutOutcome::Protected,
            "{key} was overwritten by a bypass that must not reach it"
        );
        assert_eq!(
            store
                .delete_object_if_unlocked(&bucket, key, None, bypass, now())
                .await
                .unwrap(),
            IndexedDelete::Protected,
            "{key} was deleted by a bypass that must not reach it"
        );
        assert!(has_retention(&pool, &bucket, key).await, "{key}");
    }

    // The bypassed delete, on a key that yields to it: gone, and its row with it.
    assert!(store
        .set_object_lock_if_unprotected(&bucket, "governance.bin", governance, bypass, now())
        .await
        .unwrap());
    assert!(matches!(
        store
            .delete_object_if_unlocked(&bucket, "governance.bin", None, bypass, now())
            .await
            .unwrap(),
        IndexedDelete::Deleted(_)
    ));
    assert!(!has_retention(&pool, &bucket, "governance.bin").await);
    assert_eq!(
        indexed_backend_key(&pool, &bucket, "governance.bin").await,
        None
    );

    // Half a bypass is no bypass, inside the transaction as everywhere else.
    store
        .put_object(&bucket, &object("half.bin", "half"))
        .await
        .unwrap();
    assert!(store
        .set_object_lock_if_unprotected(&bucket, "half.bin", governance, Bypass::default(), now())
        .await
        .unwrap());
    for half in [
        Bypass {
            requested: true,
            granted: false,
        },
        Bypass {
            requested: false,
            granted: true,
        },
    ] {
        assert_eq!(
            store
                .delete_object_if_unlocked(&bucket, "half.bin", None, half, now())
                .await
                .unwrap(),
            IndexedDelete::Protected,
            "{half:?}"
        );
    }
}

#[tokio::test]
async fn an_upload_time_lock_write_cannot_downgrade_an_active_retention() {
    // The upload path writes lock rows, so it must not be a way around the §6 matrix. A
    // bucket default of `GOVERNANCE` for a day would otherwise let an ordinary write
    // replace a `COMPLIANCE` retention running to 2027 with it.
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = locked_bucket(&pool).await;

    let compliance = ObjectLock {
        mode: Some(RetentionMode::Compliance),
        retain_until: Some(FUTURE),
        legal_hold: false,
    };
    assert!(store
        .set_object_lock_if_unprotected(&bucket, "a.jpg", compliance, Bypass::default(), now())
        .await
        .unwrap());

    let weaker = ObjectLock {
        mode: Some(RetentionMode::Governance),
        retain_until: Some(now() + 86_400),
        legal_hold: false,
    };
    assert!(
        !store
            .set_object_lock_if_unprotected(&bucket, "a.jpg", weaker, Bypass::default(), now())
            .await
            .unwrap(),
        "a protected row was replaced by the upload path"
    );
    assert_eq!(
        store
            .object_lock(&bucket, "a.jpg")
            .await
            .unwrap()
            .unwrap()
            .retention(),
        Some((RetentionMode::Compliance, FUTURE))
    );

    // Clearing it is the same rewrite, and is refused the same way.
    assert!(!store
        .set_object_lock_if_unprotected(
            &bucket,
            "a.jpg",
            ObjectLock::default(),
            Bypass::default(),
            now()
        )
        .await
        .unwrap());

    // Past its date the retention protects nothing, so the row is replaceable again.
    assert!(store
        .set_object_lock_if_unprotected(&bucket, "a.jpg", weaker, Bypass::default(), FUTURE + 1)
        .await
        .unwrap());
}

#[tokio::test]
async fn a_delete_runs_its_protection_test_and_its_delete_as_one_transaction() {
    // The delete half of the closed race. `delete_object` checks nothing and is still what
    // a bucket without locking uses; this is the path a lock-enabled encrypted bucket
    // takes, and the same advisory lock that makes the write atomic makes this atomic.
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = locked_bucket(&pool).await;
    let key = "delete-me.bin";

    let object = object(key, "bytes");
    assert!(store.put_object(&bucket, &object).await.unwrap().is_none());

    // Unlocked: deleted, reporting the ciphertext to clean up.
    assert_eq!(
        store
            .delete_object_if_unlocked(&bucket, key, None, Bypass::default(), now())
            .await
            .unwrap(),
        IndexedDelete::Deleted(Some("__swarm_encrypted/bytes".into()))
    );
    // Idempotent, as S3's DeleteObject is.
    assert_eq!(
        store
            .delete_object_if_unlocked(&bucket, key, None, Bypass::default(), now())
            .await
            .unwrap(),
        IndexedDelete::Deleted(None)
    );

    // Locked: refused, and the object is still there.
    let again = object_with(key, "bytes-again");
    store.put_object(&bucket, &again).await.unwrap();
    assert!(store
        .set_object_lock_if_unprotected(
            &bucket,
            key,
            ObjectLock {
                mode: None,
                retain_until: None,
                legal_hold: true,
            },
            Bypass::default(),
            now()
        )
        .await
        .unwrap());
    assert_eq!(
        store
            .delete_object_if_unlocked(&bucket, key, None, Bypass::default(), now())
            .await
            .unwrap(),
        IndexedDelete::Protected
    );
    assert_eq!(
        indexed_backend_key(&pool, &bucket, key).await.as_deref(),
        Some("__swarm_encrypted/bytes-again")
    );
}

#[tokio::test]
async fn a_version_qualified_delete_compares_inside_the_transaction_that_deletes() {
    // ADR-002 §1.1, the expensive half: a backup tool prunes by stored version id while a
    // rewrite of the same key lands. The `?versionId=` check is a round trip earlier, so
    // the comparison has to happen *here*, under the same advisory lock as the delete —
    // otherwise the prune destroys the bytes the rewrite just wrote.
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = locked_bucket(&pool).await;
    let key = "pruned.bin";

    store
        .put_object(&bucket, &object(key, "first"))
        .await
        .unwrap();
    // The rewrite: same key, new ciphertext under a new backend key.
    store
        .put_object(&bucket, &object_with(key, "second"))
        .await
        .unwrap();

    assert_eq!(
        store
            .delete_object_if_unlocked(
                &bucket,
                key,
                Some("__swarm_encrypted/first"),
                Bypass::default(),
                now()
            )
            .await
            .unwrap(),
        IndexedDelete::VersionMismatch
    );
    assert_eq!(
        indexed_backend_key(&pool, &bucket, key).await.as_deref(),
        Some("__swarm_encrypted/second"),
        "a stale version id must not destroy what the rewrite wrote"
    );

    // A version id naming a key that is not there names nothing, and still deletes
    // nothing — unlike the unqualified delete above it, which is idempotent.
    assert_eq!(
        store
            .delete_object_if_unlocked(
                &bucket,
                "absent.bin",
                Some("__swarm_encrypted/x"),
                Bypass::default(),
                now()
            )
            .await
            .unwrap(),
        IndexedDelete::VersionMismatch
    );

    // And the id that does name the current version deletes it.
    assert_eq!(
        store
            .delete_object_if_unlocked(
                &bucket,
                key,
                Some("__swarm_encrypted/second"),
                Bypass::default(),
                now()
            )
            .await
            .unwrap(),
        IndexedDelete::Deleted(Some("__swarm_encrypted/second".into()))
    );
    assert!(indexed_backend_key(&pool, &bucket, key).await.is_none());
}

#[tokio::test]
async fn a_write_clears_a_retention_row_its_object_no_longer_has() {
    // An expired retention row outliving its object would make a *new* object report the
    // old one's retention — a lock reported over bytes it was never set against.
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = locked_bucket(&pool).await;
    let key = "stale.bin";

    store
        .put_object(&bucket, &object(key, "first"))
        .await
        .unwrap();
    assert!(store
        .set_object_lock_if_unprotected(
            &bucket,
            key,
            ObjectLock {
                mode: Some(RetentionMode::Governance),
                retain_until: Some(now() - 60),
                legal_hold: false,
            },
            Bypass::default(),
            now()
        )
        .await
        .unwrap());
    assert!(has_retention(&pool, &bucket, key).await);

    // A write that asks for no lock clears it, in the same transaction as the commit.
    assert!(matches!(
        store
            .put_object_if_unlocked(
                &bucket,
                &object_with(key, "second"),
                None,
                Bypass::default(),
                now()
            )
            .await
            .unwrap(),
        PutOutcome::Written(_)
    ));
    assert!(!has_retention(&pool, &bucket, key).await);

    // So does a delete.
    assert!(store
        .set_object_lock_if_unprotected(
            &bucket,
            key,
            ObjectLock {
                mode: Some(RetentionMode::Compliance),
                retain_until: Some(now() - 60),
                legal_hold: false,
            },
            Bypass::default(),
            now()
        )
        .await
        .unwrap());
    store
        .delete_object_if_unlocked(&bucket, key, None, Bypass::default(), now())
        .await
        .unwrap();
    assert!(!has_retention(&pool, &bucket, key).await);
}

#[tokio::test]
async fn the_lock_a_write_asks_for_lands_in_the_same_transaction_as_the_commit() {
    // Writing it afterwards would reopen the race from the other side: in the gap a
    // header-less `PutObject` could land and inherit this write's lock, or a
    // `PUT ?retention COMPLIANCE` could land and be overwritten by it. There is no gap to
    // observe from here, so what this asserts is the outcome: committed index *and*
    // committed lock, from one call.
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = locked_bucket(&pool).await;
    let key = "locked-on-arrival.bin";
    let asked = ObjectLock {
        mode: Some(RetentionMode::Compliance),
        retain_until: Some(FUTURE),
        legal_hold: true,
    };

    assert!(matches!(
        store
            .put_object_if_unlocked(
                &bucket,
                &object(key, "bytes"),
                Some(asked),
                Bypass::default(),
                now()
            )
            .await
            .unwrap(),
        PutOutcome::Written(None)
    ));

    assert_eq!(store.object_lock(&bucket, key).await.unwrap(), Some(asked));
    assert_eq!(
        indexed_backend_key(&pool, &bucket, key).await.as_deref(),
        Some("__swarm_encrypted/bytes")
    );

    // And the lock it just wrote protects the key against the next write, which is the
    // whole point of writing it there.
    assert_eq!(
        store
            .put_object_if_unlocked(
                &bucket,
                &object_with(key, "more"),
                None,
                Bypass::default(),
                now()
            )
            .await
            .unwrap(),
        PutOutcome::Protected
    );
}

#[tokio::test]
async fn an_index_commit_waits_for_a_retention_write_and_is_then_refused_by_it() {
    // **The check/write race, as ADR-002 describes it and SUP-992 closes it.**
    //
    // Driven deterministically rather than by racing two tasks and hoping, because the
    // dangerous interleaving is exactly the one a scheduler is least likely to produce —
    // and because the final rows cannot tell the two legal serial orders apart, so a
    // state assertion after a race has no teeth.
    //
    // This test *is* the dangerous interleaving: a retention write holds the per-key
    // advisory lock with its row inserted but not yet committed, and the index commit
    // arrives in that window. What must happen is that the commit blocks — and then, once
    // the retention lands, is refused by it.
    //
    // Without the advisory lock on the write side this fails twice over: the commit would
    // not block (step 2), and it would not see the uncommitted retention, so it would
    // write under a retention the lock-setter never saw (step 4). A single statement with
    // a `NOT EXISTS` guard behaves exactly that way, which is why it is not what the
    // store does.
    let pool = with_pool!(pool);
    let bucket = locked_bucket(&pool).await;
    let store = Arc::new(store(&pool));
    let key = "race/contested.bin";

    // The object the lock-setter can see.
    let first = object(key, "old");
    assert!(store.put_object(&bucket, &first).await.unwrap().is_none());

    // 1. A retention write, mid-transaction: lock taken, row inserted, not yet committed.
    //    This is what `change_object_lock` looks like from the outside at that moment.
    let mut locker = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2 || '/' || $3))")
        .bind(gateway_store::object_lock::LOCK_NAMESPACE)
        .bind(&bucket)
        .bind(key)
        .execute(&mut *locker)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO object_retention (bucket_id, object_key, mode, retain_until, legal_hold)
         VALUES ($1::uuid, $2, 'COMPLIANCE', to_timestamp($3), FALSE)",
    )
    .bind(&bucket)
    .bind(key)
    .bind(FUTURE as f64)
    .execute(&mut *locker)
    .await
    .unwrap();

    // 2. The write arrives in the window, and must wait rather than read past it.
    let writer = {
        let (store, bucket) = (store.clone(), bucket.clone());
        tokio::spawn(async move {
            let second = object(key, "new");
            store
                .put_object_if_unlocked(&bucket, &second, None, Bypass::default(), now())
                .await
                .unwrap()
        })
    };
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        !writer.is_finished(),
        "the index commit did not wait for the retention write's advisory lock, so the \
         check and the write are not atomic"
    );
    // Nothing of the waiting write is visible, and neither is the uncommitted retention.
    assert_eq!(
        indexed_backend_key(&pool, &bucket, key).await.as_deref(),
        Some("__swarm_encrypted/old")
    );
    assert!(!has_retention(&pool, &bucket, key).await);

    // 3. The retention lands.
    locker.commit().await.unwrap();

    // 4. The write now sees it and is refused. The protected bytes are the ones the
    //    lock-setter saw, which is the whole property.
    assert_eq!(writer.await.unwrap(), PutOutcome::Protected);
    assert_eq!(
        indexed_backend_key(&pool, &bucket, key).await.as_deref(),
        Some("__swarm_encrypted/old")
    );
    assert!(has_retention(&pool, &bucket, key).await);
}

#[tokio::test]
async fn a_write_racing_a_retention_write_ends_in_one_of_the_two_serial_orders() {
    // The same pair, left to the scheduler. Neither order is wrong — retention-then-write
    // refuses the write, write-then-retention protects the new bytes — and what this
    // rules out is any third outcome: a write reported as refused that landed anyway, or
    // one reported as written that did not.
    //
    // Deliberately not asserted on timestamps. `now()` in Postgres is *transaction start*
    // time, and the transaction that waits on the advisory lock started before the one it
    // waits for committed — so `updated_at` orders the starts and says nothing about the
    // commits. That mistake is what this comment exists to stop someone making again.
    let pool = with_pool!(pool);
    let bucket = locked_bucket(&pool).await;
    let store = Arc::new(store(&pool));

    for round in 0..24 {
        let key = format!("race-{round}.bin");
        let first = object(&key, &format!("old-{round}"));
        assert!(store.put_object(&bucket, &first).await.unwrap().is_none());

        let writer = {
            let (store, bucket, key) = (store.clone(), bucket.clone(), key.clone());
            tokio::spawn(async move {
                let second = object(&key, &format!("new-{round}"));
                store
                    .put_object_if_unlocked(&bucket, &second, None, Bypass::default(), now())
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

        // The retention write succeeds either way: setting one on an unlocked key is
        // always permitted, and the key was unlocked in both orders.
        assert!(has_retention(&pool, &bucket, &key).await, "round {round}");

        let expected = match outcome {
            PutOutcome::Protected => format!("__swarm_encrypted/old-{round}"),
            PutOutcome::Written(_) => format!("__swarm_encrypted/new-{round}"),
        };
        assert_eq!(
            indexed_backend_key(&pool, &bucket, &key).await.as_deref(),
            Some(expected.as_str()),
            "round {round}: the outcome and the index disagree about what was written"
        );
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
            .put_object_if_unlocked(&bucket, &second, None, Bypass::default(), now())
            .await
            .unwrap(),
        PutOutcome::Written(Some("__swarm_encrypted/one".into()))
    );

    // An expired retention protects nothing, so the write goes through.
    store
        .set_object_lock_if_unprotected(
            &bucket,
            "plain.bin",
            ObjectLock {
                mode: Some(RetentionMode::Compliance),
                retain_until: Some(now() - 60),
                legal_hold: false,
            },
            Bypass::default(),
            now(),
        )
        .await
        .unwrap();
    let third = object("plain.bin", "three");
    assert_eq!(
        store
            .put_object_if_unlocked(&bucket, &third, None, Bypass::default(), now())
            .await
            .unwrap(),
        PutOutcome::Written(Some("__swarm_encrypted/two".into()))
    );

    // A legal hold with no retention at all still refuses it: a hold has no date, and
    // nothing in the retention columns is what makes an object protected.
    store
        .set_object_lock_if_unprotected(
            &bucket,
            "plain.bin",
            ObjectLock {
                mode: None,
                retain_until: None,
                legal_hold: true,
            },
            Bypass::default(),
            now(),
        )
        .await
        .unwrap();
    let fourth = object("plain.bin", "four");
    assert_eq!(
        store
            .put_object_if_unlocked(&bucket, &fourth, None, Bypass::default(), now())
            .await
            .unwrap(),
        PutOutcome::Protected
    );
    // And the refused write left the index untouched.
    assert_eq!(
        indexed_backend_key(&pool, &bucket, "plain.bin")
            .await
            .as_deref(),
        Some("__swarm_encrypted/three")
    );
}
