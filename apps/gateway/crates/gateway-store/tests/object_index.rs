//! The object index against a real PostgreSQL.
//!
//! The index is the one relation the data plane writes, and the queries behind it are the
//! ones a unit test cannot stand in for: an upsert that reports the row it replaced, an
//! atomic slot counter, and a listing whose ordering and prefix scan depend on the
//! database's collation. `InMemoryObjectIndex` implements the same trait with an obvious
//! sorted scan, and the listing tests here are written so both have to agree.
//!
//! Set `GATEWAY_TEST_DATABASE_URL` to run them, as for `postgres.rs`.

use std::collections::BTreeMap;
use std::time::Duration;

use gateway_core::sealed::{seal, MasterKey, SealPurpose};
use gateway_crypto::{BucketKek, ObjectLayout, PartLayout};
use gateway_proxy::{
    BucketKeyStore, IndexedObject, IndexedPart, IndexedUpload, ListCursor, ListQuery, ObjectIndex,
};
use gateway_store::PostgresControlPlane;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};

const CONTRACT: &str = include_str!("../../../tests/fixtures/control-plane-contract.sql");

fn master_key() -> MasterKey {
    MasterKey::from_bytes([42u8; 32])
}

async fn pool() -> Option<PgPool> {
    let url = std::env::var("GATEWAY_TEST_DATABASE_URL").ok()?;
    let pool = PgPoolOptions::new()
        .max_connections(4)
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

/// An encrypted bucket, as the control plane writes one: a registered backend and a KEK
/// sealed under the master key.
async fn encrypted_bucket(pool: &PgPool) -> String {
    let id = new_id(pool).await;
    let workspace = new_id(pool).await;
    let kek = seal(
        &master_key(),
        SealPurpose::BucketKek,
        // `randomBytes(32).toString('base64')`, as BucketsService writes it.
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    )
    .unwrap();

    sqlx::query(
        "INSERT INTO gateway_buckets \
           (id, workspace_id, name, mode, back_storage_id, backend_bucket, wrapped_kek, \
            endpoint, region, force_path_style, access_key_id_enc, secret_access_key_enc) \
         VALUES ($1, $2, $3, 'external_encrypted', 'bs-1', 'tenant-sealed', $4, \
                 'https://s3.example.com', 'us-east-1', TRUE, 'x', 'y')",
    )
    .bind(&id)
    .bind(&workspace)
    .bind(format!("sealed-{}", &id[..8]))
    .bind(kek)
    .execute(pool)
    .await
    .unwrap();
    id
}

fn object(key: &str, size: u64) -> IndexedObject {
    IndexedObject {
        object_key: key.into(),
        // Hex, not a mangling of the key: the real backend key is random, and two keys
        // must never collide on the index's (bucket, backend key) uniqueness.
        backend_key: format!(
            "__swarm_encrypted/{}",
            key.bytes().map(|b| format!("{b:02x}")).collect::<String>()
        ),
        size,
        content_type: Some("application/octet-stream".into()),
        etag: "\"deadbeef\"".into(),
        layout: ObjectLayout::single(4096, size),
        wrapped_dek: "wrapped".into(),
        user_metadata: BTreeMap::from([("author".to_string(), "denis".to_string())]),
        last_modified: String::new(),
    }
}

fn upload(bucket: &str, key: &str) -> IndexedUpload {
    IndexedUpload {
        id: String::new(),
        bucket_id: bucket.into(),
        object_key: key.into(),
        backend_key: "__swarm_encrypted/opaque".into(),
        backend_upload_id: "backend-upload-1".into(),
        chunk_size: 4096,
        wrapped_dek: "wrapped".into(),
        content_type: None,
        user_metadata: BTreeMap::new(),
        created_at: String::new(),
    }
}

fn flat(prefix: &str, max_keys: usize) -> ListQuery {
    ListQuery {
        prefix: prefix.into(),
        delimiter: None,
        after: None,
        max_keys,
    }
}

#[tokio::test]
async fn an_object_survives_the_round_trip_with_its_chunk_map_and_metadata() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = encrypted_bucket(&pool).await;

    let mut written = object("photos/2026/a.jpg", 5_242_880);
    written.layout = ObjectLayout {
        chunk_size: 4096,
        parts: vec![
            PartLayout {
                slot: 1,
                plain_len: 5_000_000,
            },
            PartLayout {
                slot: 2,
                plain_len: 242_880,
            },
        ],
    };
    assert_eq!(store.put_object(&bucket, &written).await.unwrap(), None);

    let read = store
        .get_object(&bucket, "photos/2026/a.jpg")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.layout, written.layout);
    assert_eq!(read.size, written.size);
    assert_eq!(read.backend_key, written.backend_key);
    assert_eq!(read.user_metadata, written.user_metadata);
    // The index, not the gateway, timestamps the row.
    assert!(read.last_modified.ends_with('Z'), "{}", read.last_modified);
}

#[tokio::test]
async fn overwriting_an_object_reports_the_ciphertext_that_is_now_orphaned() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = encrypted_bucket(&pool).await;

    store
        .put_object(&bucket, &object("doc.bin", 10))
        .await
        .unwrap();

    let mut replacement = object("doc.bin", 20);
    replacement.backend_key = "__swarm_encrypted/second".into();
    let orphan = store.put_object(&bucket, &replacement).await.unwrap();

    // Whoever called it now has to delete that ciphertext; nothing points at it.
    assert_eq!(orphan, Some(object("doc.bin", 10).backend_key));
    assert_eq!(
        store
            .get_object(&bucket, "doc.bin")
            .await
            .unwrap()
            .unwrap()
            .size,
        20
    );
}

#[tokio::test]
async fn an_object_is_scoped_to_its_bucket() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let (mine, theirs) = (encrypted_bucket(&pool).await, encrypted_bucket(&pool).await);

    store
        .put_object(&mine, &object("shared-name.bin", 1))
        .await
        .unwrap();

    assert!(store
        .get_object(&theirs, "shared-name.bin")
        .await
        .unwrap()
        .is_none());
    assert!(store
        .delete_object(&theirs, "shared-name.bin")
        .await
        .unwrap()
        .is_none());
    assert!(store
        .get_object(&mine, "shared-name.bin")
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn deleting_reports_the_ciphertext_once_and_then_has_nothing_to_report() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = encrypted_bucket(&pool).await;
    store
        .put_object(&bucket, &object("doomed.bin", 1))
        .await
        .unwrap();

    assert_eq!(
        store.delete_object(&bucket, "doomed.bin").await.unwrap(),
        Some(object("doomed.bin", 1).backend_key)
    );
    // S3's delete is idempotent, and a second call must not ask for a second deletion.
    assert_eq!(
        store.delete_object(&bucket, "doomed.bin").await.unwrap(),
        None
    );
}

#[tokio::test]
async fn a_listing_is_in_s3_key_order_whatever_the_databases_collation() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = encrypted_bucket(&pool).await;

    // Under a linguistic collation these sort differently — punctuation is weighted less
    // than letters — and S3 clients paging by key would see entries repeat or vanish.
    for key in ["a-b", "a/b", "aa", "a b", "aB"] {
        store.put_object(&bucket, &object(key, 1)).await.unwrap();
    }

    let listed = store.list_objects(&bucket, &flat("", 100)).await.unwrap();
    let keys: Vec<&str> = listed.objects.iter().map(|o| o.key.as_str()).collect();
    // Byte order: space (0x20), '-' (0x2D), '/' (0x2F), 'B' (0x42), 'a' (0x61).
    assert_eq!(keys, vec!["a b", "a-b", "a/b", "aB", "aa"]);
}

#[tokio::test]
async fn a_listing_carries_the_backend_key_a_version_id_is_minted_over() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = encrypted_bucket(&pool).await;

    store
        .put_object(&bucket, &object("a.jpg", 7))
        .await
        .unwrap();
    let listed = store.list_objects(&bucket, &flat("", 100)).await.unwrap();

    // ADR-002 §1.1: an encrypted bucket's version id is minted over the `backend_key`,
    // and `ListObjectVersions` has to name a version for every key it reports — so the
    // listing carries it rather than fetching it per key.
    let summary = listed.objects.first().expect("one object");
    assert_eq!(summary.backend_key, object("a.jpg", 7).backend_key);
    assert!(summary.backend_key.starts_with("__swarm_encrypted/"));

    // And it is replaced on every write, which is what retires the old version id.
    let mut rewritten = object("a.jpg", 9);
    rewritten.backend_key = "__swarm_encrypted/second".into();
    store.put_object(&bucket, &rewritten).await.unwrap();
    let relisted = store.list_objects(&bucket, &flat("", 100)).await.unwrap();
    assert_eq!(
        relisted.objects.first().unwrap().backend_key,
        "__swarm_encrypted/second"
    );
}

#[tokio::test]
async fn a_prefix_narrows_a_listing_without_matching_a_pattern() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = encrypted_bucket(&pool).await;

    for key in ["100%.txt", "100x.txt", "1_0.txt", "1a0.txt", "other"] {
        store.put_object(&bucket, &object(key, 1)).await.unwrap();
    }

    // `%` and `_` are LIKE wildcards. A prefix is a prefix: `100%` selects the one key
    // that starts with those four characters, not everything starting `100`.
    let listed = store
        .list_objects(&bucket, &flat("100%", 100))
        .await
        .unwrap();
    assert_eq!(
        listed
            .objects
            .iter()
            .map(|o| o.key.as_str())
            .collect::<Vec<_>>(),
        vec!["100%.txt"]
    );

    let underscore = store
        .list_objects(&bucket, &flat("1_0", 100))
        .await
        .unwrap();
    assert_eq!(
        underscore
            .objects
            .iter()
            .map(|o| o.key.as_str())
            .collect::<Vec<_>>(),
        vec!["1_0.txt"]
    );
}

#[tokio::test]
async fn a_delimiter_rolls_a_folder_up_and_the_scan_steps_over_it() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = encrypted_bucket(&pool).await;

    for key in [
        "tree/a.txt",
        "tree/nested/b.txt",
        "tree/nested/c.txt",
        "tree/z.txt",
    ] {
        store.put_object(&bucket, &object(key, 1)).await.unwrap();
    }

    let listed = store
        .list_objects(
            &bucket,
            &ListQuery {
                prefix: "tree/".into(),
                delimiter: Some("/".into()),
                after: None,
                max_keys: 100,
            },
        )
        .await
        .unwrap();

    assert_eq!(
        listed
            .objects
            .iter()
            .map(|o| o.key.as_str())
            .collect::<Vec<_>>(),
        vec!["tree/a.txt", "tree/z.txt"]
    );
    // One entry for the folder, however many objects are under it.
    assert_eq!(listed.common_prefixes, vec!["tree/nested/"]);
    assert!(!listed.is_truncated);
}

#[tokio::test]
async fn paging_sees_every_key_exactly_once_even_across_a_rolled_up_folder() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = encrypted_bucket(&pool).await;

    for key in ["a.txt", "d/1", "d/2", "d/3", "e.txt", "f.txt"] {
        store.put_object(&bucket, &object(key, 1)).await.unwrap();
    }

    let mut seen: Vec<String> = Vec::new();
    let mut after: Option<ListCursor> = None;
    for _ in 0..10 {
        let page = store
            .list_objects(
                &bucket,
                &ListQuery {
                    prefix: String::new(),
                    delimiter: Some("/".into()),
                    after: after.clone(),
                    max_keys: 2,
                },
            )
            .await
            .unwrap();

        seen.extend(page.objects.iter().map(|o| o.key.clone()));
        seen.extend(page.common_prefixes.iter().cloned());
        if !page.is_truncated {
            break;
        }
        after = page.next.clone();
        assert!(after.is_some(), "a truncated page must say where to resume");
    }

    assert_eq!(seen, vec!["a.txt", "d/", "e.txt", "f.txt"]);
}

#[tokio::test]
async fn a_listing_of_nothing_is_not_truncated() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = encrypted_bucket(&pool).await;

    for key in ["a.txt", "b.txt"] {
        store.put_object(&bucket, &object(key, 1)).await.unwrap();
    }

    // A truncated empty page carries no cursor to resume after, so a client paging until
    // `IsTruncated` is false never terminates. `max_keys` of 0 is the one query that can
    // produce one, and it asked for nothing. `InMemoryObjectIndex` answers the same way.
    let page = store.list_objects(&bucket, &flat("", 0)).await.unwrap();
    assert!(page.objects.is_empty());
    assert!(page.common_prefixes.is_empty());
    assert!(!page.is_truncated);
    assert_eq!(page.next, None);

    // And a resumed one must not hand back the cursor it was given: that is the token the
    // client would send again, forever.
    let resumed = store
        .list_objects(
            &bucket,
            &ListQuery {
                after: Some(ListCursor {
                    key: "a.txt".into(),
                    skip_prefix: false,
                }),
                ..flat("", 0)
            },
        )
        .await
        .unwrap();
    assert!(!resumed.is_truncated);
    assert_eq!(resumed.next, None);
}

#[tokio::test]
async fn start_after_resumes_where_a_client_says_rather_than_at_the_beginning() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = encrypted_bucket(&pool).await;
    for key in ["a", "b", "c"] {
        store.put_object(&bucket, &object(key, 1)).await.unwrap();
    }

    let listed = store
        .list_objects(
            &bucket,
            &ListQuery {
                after: Some(ListCursor {
                    key: "a".into(),
                    skip_prefix: false,
                }),
                ..flat("", 100)
            },
        )
        .await
        .unwrap();

    // Exclusive, as S3's start-after is.
    assert_eq!(
        listed
            .objects
            .iter()
            .map(|o| o.key.as_str())
            .collect::<Vec<_>>(),
        vec!["b", "c"]
    );
}

#[tokio::test]
async fn an_empty_bucket_lists_as_empty_rather_than_truncated() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = encrypted_bucket(&pool).await;

    let listed = store.list_objects(&bucket, &flat("", 100)).await.unwrap();
    assert!(listed.objects.is_empty());
    assert!(!listed.is_truncated);
    assert_eq!(listed.next, None);
}

#[tokio::test]
async fn every_upload_part_is_given_a_slot_that_upload_has_never_issued() {
    // The nonce-reuse guard. Concurrent UploadPart calls on one upload must never be
    // handed the same slot, however they interleave.
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = encrypted_bucket(&pool).await;
    let id = store
        .create_upload(&upload(&bucket, "big.bin"))
        .await
        .unwrap();

    let mut issued = Vec::new();
    for _ in 0..16 {
        issued.push(store.next_slot(&id).await.unwrap());
    }
    issued.sort_unstable();
    issued.dedup();
    assert_eq!(issued.len(), 16);

    // An upload that no longer exists issues nothing.
    store.delete_upload(&id).await.unwrap();
    assert!(store.next_slot(&id).await.is_err());
}

#[tokio::test]
async fn an_upload_id_that_is_not_one_is_not_found_rather_than_a_database_error() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = encrypted_bucket(&pool).await;

    // A client can send anything here. None of it may reach a SQL cast.
    for junk in [
        "",
        "../../etc/passwd",
        "upload-1",
        "'; DROP TABLE encrypted_uploads; --",
    ] {
        assert_eq!(
            store.get_upload(&bucket, junk).await.unwrap(),
            None,
            "{junk}"
        );
    }
}

#[tokio::test]
async fn re_uploading_a_part_replaces_it_slot_and_all() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = encrypted_bucket(&pool).await;
    let id = store
        .create_upload(&upload(&bucket, "big.bin"))
        .await
        .unwrap();

    for (slot, size) in [(1u32, 100u64), (7, 250)] {
        store
            .put_part(
                &id,
                &IndexedPart {
                    part_number: 1,
                    slot,
                    plain_size: size,
                    backend_etag: format!("\"backend-{slot}\""),
                    etag: format!("\"client-{slot}\""),
                    created_at: String::new(),
                },
            )
            .await
            .unwrap();
    }

    let parts = store.list_parts(&id).await.unwrap();
    assert_eq!(parts.len(), 1);
    // The second attempt, at its own slot — not the first resealed in place.
    assert_eq!(parts[0].slot, 7);
    assert_eq!(parts[0].plain_size, 250);
    assert_eq!(parts[0].etag, "\"client-7\"");
}

#[tokio::test]
async fn completing_or_abandoning_an_upload_takes_its_parts_with_it() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let bucket = encrypted_bucket(&pool).await;
    let id = store
        .create_upload(&upload(&bucket, "big.bin"))
        .await
        .unwrap();

    for number in 1..=3 {
        store
            .put_part(
                &id,
                &IndexedPart {
                    part_number: number,
                    slot: number,
                    plain_size: 10,
                    backend_etag: "\"b\"".into(),
                    etag: "\"c\"".into(),
                    created_at: String::new(),
                },
            )
            .await
            .unwrap();
    }
    assert_eq!(store.list_parts(&id).await.unwrap().len(), 3);

    assert!(store.delete_upload(&id).await.unwrap());
    assert!(store.list_parts(&id).await.unwrap().is_empty());
    assert!(!store.delete_upload(&id).await.unwrap());
}

#[tokio::test]
async fn uploads_in_flight_are_listed_for_their_own_bucket_only() {
    let pool = with_pool!(pool);
    let store = store(&pool);
    let (mine, theirs) = (encrypted_bucket(&pool).await, encrypted_bucket(&pool).await);

    store
        .create_upload(&upload(&mine, "reports/q3.bin"))
        .await
        .unwrap();
    store
        .create_upload(&upload(&mine, "photos/a.jpg"))
        .await
        .unwrap();
    store
        .create_upload(&upload(&theirs, "reports/q3.bin"))
        .await
        .unwrap();

    let (all, truncated) = store.list_uploads(&mine, "", 100).await.unwrap();
    assert_eq!(all.len(), 2);
    assert!(!truncated);

    let (filtered, _) = store.list_uploads(&mine, "reports/", 100).await.unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].object_key, "reports/q3.bin");

    // `IsTruncated` has to be honest, or a console pager stops early.
    let (page, truncated) = store.list_uploads(&mine, "", 1).await.unwrap();
    assert_eq!(page.len(), 1);
    assert!(truncated);
}

#[tokio::test]
async fn a_bucket_key_is_opened_with_the_master_key_and_nothing_else() {
    let pool = with_pool!(pool);
    let bucket = encrypted_bucket(&pool).await;

    let kek = store(&pool).resolve_bucket_kek(&bucket).await.unwrap();
    assert_eq!(
        *kek,
        BucketKek::from_bytes([
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31
        ])
    );

    // A deployment whose master key does not match the one the control plane sealed with
    // has unreadable encrypted buckets, and must say so rather than serve nonsense.
    let wrong = PostgresControlPlane::with_pool(
        pool.clone(),
        Duration::ZERO,
        1_000,
        MasterKey::from_bytes([1u8; 32]),
    );
    assert!(wrong.resolve_bucket_kek(&bucket).await.is_err());
}

#[tokio::test]
async fn a_bucket_with_no_key_is_refused_rather_than_served() {
    let pool = with_pool!(pool);
    let id = new_id(&pool).await;
    sqlx::query(
        "INSERT INTO gateway_buckets (id, workspace_id, name, mode) \
         VALUES ($1, $2, $3, 'external_encrypted')",
    )
    .bind(&id)
    .bind(new_id(&pool).await)
    .bind(format!("keyless-{}", &id[..8]))
    .execute(&pool)
    .await
    .unwrap();

    // The schema's CHECK makes this impossible to create through the control plane; the
    // gateway refuses it anyway, because the alternative is serving a bucket nothing can
    // open.
    assert!(store(&pool).resolve_bucket_kek(&id).await.is_err());
    assert!(store(&pool)
        .resolve_bucket_kek(&new_id(&pool).await)
        .await
        .is_err());
}
