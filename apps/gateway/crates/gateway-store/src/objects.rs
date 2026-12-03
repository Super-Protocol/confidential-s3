//! The object index and the bucket keys, against PostgreSQL.
//!
//! Everything else the gateway reads from the control plane it reads through a view and
//! caches. This is the exception on both counts: `encrypted_objects` and the two
//! multipart tables are the one place the data plane *writes*, and nothing here is
//! cached — a listing that is one TTL stale would report objects a client has already
//! deleted, and a stale upload row would hand out a nonce slot twice.
//!
//! **Listing is S3's, not SQL's.** Keys sort by UTF-8 byte order, which in Postgres means
//! `COLLATE "C"` — under a linguistic collation `a/b` and `ab` come out in an order S3
//! never produces, and the prefix scan stops being a contiguous range. `delimiter` then
//! rolls a run of keys up into one `CommonPrefix`, and the scan steps *over* that run
//! rather than reading it, so listing a bucket of a million objects with `delimiter=/`
//! costs a query per folder rather than a query per object.

use std::sync::Arc;

use async_trait::async_trait;
use sqlx::postgres::PgRow;
use sqlx::Row;

use gateway_core::object_lock::{Bypass, ObjectLock};
use gateway_core::sealed::{open, SealPurpose};
use gateway_core::GatewayError;
use gateway_crypto::{BucketKek, ObjectLayout};
use gateway_proxy::{
    BucketKeyStore, IndexedDelete, IndexedObject, IndexedPart, IndexedUpload, ListCursor, ListPage,
    ListQuery, ObjectIndex, ObjectSummary, PutOutcome,
};

use crate::control_plane::{store_error, unwrap_cached, PostgresControlPlane, ISO8601};
use crate::object_lock::{is_protected, write_lock};

/// How many rows a listing pulls at a time while rolling delimiters up. Large enough that
/// a flat listing is one round trip, small enough that a folder full of a million objects
/// does not arrive in memory to be discarded.
const LIST_BATCH: i64 = 1000;

#[async_trait]
impl BucketKeyStore for PostgresControlPlane {
    async fn resolve_bucket_kek(&self, bucket_id: &str) -> Result<Arc<BucketKek>, GatewayError> {
        self.bucket_keks
            .try_get_with(bucket_id.to_string(), self.load_bucket_kek(bucket_id))
            .await
            .map_err(unwrap_cached)
    }
}

impl PostgresControlPlane {
    async fn load_bucket_kek(&self, bucket_id: &str) -> Result<Arc<BucketKek>, GatewayError> {
        let wrapped: Option<String> =
            sqlx::query("SELECT wrapped_kek FROM gateway_buckets WHERE id = $1")
                .bind(bucket_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(store_error)?
                .ok_or_else(|| GatewayError::NoSuchBucket(bucket_id.to_string()))?
                .get("wrapped_kek");

        // The schema's CHECK makes a keyless encrypted bucket impossible to create; the
        // gateway does not assume it was applied, because the alternative to refusing is
        // serving a bucket whose objects nothing can open.
        let wrapped = wrapped.ok_or_else(|| {
            GatewayError::Backend(format!(
                "bucket '{}' is external-encrypted but has no key",
                bucket_id
            ))
        })?;

        let unsealed = open(&self.master_key, SealPurpose::BucketKek, &wrapped)?;
        Ok(Arc::new(BucketKek::from_unsealed(&unsealed)?))
    }
}

#[async_trait]
impl ObjectIndex for PostgresControlPlane {
    async fn get_object(
        &self,
        bucket_id: &str,
        key: &str,
    ) -> Result<Option<IndexedObject>, GatewayError> {
        sqlx::query(&format!(
            "SELECT object_key, backend_key, size, content_type, etag, chunk_size, \
                    wrapped_dek, user_metadata::text AS user_metadata, parts::text AS parts, \
                    to_char(updated_at AT TIME ZONE 'UTC', '{ISO8601}') AS last_modified \
             FROM encrypted_objects WHERE bucket_id = $1::uuid AND object_key = $2"
        ))
        .bind(bucket_id)
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?
        .map(object_from_row)
        .transpose()
    }

    async fn put_object(
        &self,
        bucket_id: &str,
        object: &IndexedObject,
    ) -> Result<Option<String>, GatewayError> {
        let mut connection = self.pool.acquire().await.map_err(store_error)?;
        upsert_object(&mut connection, bucket_id, object).await
    }

    /// The commit point of an encrypted bucket, with ADR-002's retention test *and* the
    /// lock this write asked for inside it.
    ///
    /// The transaction takes the per-key advisory lock first (see
    /// [`crate::object_lock`]), then tests the retention, then upserts the index, then
    /// writes the lock. All four in one transaction is what makes the sequence atomic: a
    /// `PUT ?retention` landing anywhere in it has to wait for the same lock, so it either
    /// precedes the check — and refuses this write — or follows the commit, and then
    /// protects the bytes it was actually set against.
    ///
    /// The lock belongs in here and not after the commit, which is the subtler half. In
    /// the gap between an index commit and a separate lock write, a concurrent header-less
    /// `PutObject` can land and inherit this write's lock, a `PUT ?retention COMPLIANCE`
    /// can land and be overwritten by this write's weaker one, and a failure leaves the
    /// bytes visible and unlocked behind a `500`.
    ///
    /// A single statement with a `NOT EXISTS` guard would *not* be atomic, and that is
    /// worth saying out loud because it is the obvious shape: under READ COMMITTED a
    /// retention committed after the statement's snapshot is invisible to it, and nothing
    /// in a `NOT EXISTS` over a row that does not yet exist takes a lock a concurrent
    /// insert would conflict with. The window would be narrower than the one SUP-992
    /// found, and still open.
    ///
    /// The transaction is short whatever the object's size: the body has already streamed
    /// to the backend by the time this runs, so nothing here waits on a client.
    async fn put_object_if_unlocked(
        &self,
        bucket_id: &str,
        object: &IndexedObject,
        lock: Option<ObjectLock>,
        bypass: Bypass,
        now: i64,
    ) -> Result<PutOutcome, GatewayError> {
        let mut tx = self.pool.begin().await.map_err(store_error)?;
        self.lock_key(&mut tx, bucket_id, &object.object_key)
            .await?;

        if is_protected(&mut tx, bucket_id, &object.object_key, bypass, now).await? {
            // Roll back rather than commit an empty transaction, and release the lock.
            tx.rollback().await.map_err(store_error)?;
            return Ok(PutOutcome::Protected);
        }

        let replaced = upsert_object(&mut tx, bucket_id, object).await?;
        // `None` is a write that asked for no lock, and writing the empty lock is what
        // clears a row the key still carried from an expired retention — a new object must
        // not report the old one's.
        write_lock(
            &mut tx,
            bucket_id,
            &object.object_key,
            lock.unwrap_or_default(),
        )
        .await?;
        tx.commit().await.map_err(store_error)?;
        Ok(PutOutcome::Written(replaced))
    }

    /// The delete half of the same atomicity.
    ///
    /// `delete_object` checks nothing, and is still what a bucket without locking uses.
    /// This runs the protection test and the delete under one advisory lock, so a
    /// retention landing between them cannot be stepped over — the gateway owns the commit
    /// point here, so unlike the plaintext modes there is no reason to accept that window.
    /// It clears the key's retention row too — expired, or a `GOVERNANCE` one `bypass`
    /// allowed — in the same transaction as the delete, so a row can never outlive the
    /// object it protected and a refused delete can never lose one.
    async fn delete_object_if_unlocked(
        &self,
        bucket_id: &str,
        key: &str,
        expected_backend_key: Option<&str>,
        bypass: Bypass,
        now: i64,
    ) -> Result<IndexedDelete, GatewayError> {
        let mut tx = self.pool.begin().await.map_err(store_error)?;
        self.lock_key(&mut tx, bucket_id, key).await?;

        // Inside the advisory lock, so the comparison and the delete are one decision
        // (ADR-002 §1.1). The `?versionId=` check that produced `expected_backend_key` ran
        // a round trip earlier; a delete merely *preceded* by it destroys whatever an
        // overwrite put at the key in between, which is the one failure in this feature
        // that loses data nobody asked to lose.
        if let Some(expected) = expected_backend_key {
            let current: Option<String> = sqlx::query_scalar(
                "SELECT backend_key FROM encrypted_objects \
                 WHERE bucket_id = $1::uuid AND object_key = $2",
            )
            .bind(bucket_id)
            .bind(key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(store_error)?;
            if current.as_deref() != Some(expected) {
                tx.rollback().await.map_err(store_error)?;
                return Ok(IndexedDelete::VersionMismatch);
            }
        }

        if is_protected(&mut tx, bucket_id, key, bypass, now).await? {
            tx.rollback().await.map_err(store_error)?;
            return Ok(IndexedDelete::Protected);
        }

        let orphan: Option<String> = sqlx::query_scalar(
            "DELETE FROM encrypted_objects WHERE bucket_id = $1::uuid AND object_key = $2 \
             RETURNING backend_key",
        )
        .bind(bucket_id)
        .bind(key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(store_error)?;

        write_lock(&mut tx, bucket_id, key, ObjectLock::default()).await?;
        tx.commit().await.map_err(store_error)?;
        Ok(IndexedDelete::Deleted(orphan))
    }

    async fn delete_object(
        &self,
        bucket_id: &str,
        key: &str,
    ) -> Result<Option<String>, GatewayError> {
        Ok(sqlx::query(
            "DELETE FROM encrypted_objects WHERE bucket_id = $1::uuid AND object_key = $2 \
             RETURNING backend_key",
        )
        .bind(bucket_id)
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?
        .map(|row| row.get("backend_key")))
    }

    async fn list_objects(
        &self,
        bucket_id: &str,
        query: &ListQuery,
    ) -> Result<ListPage, GatewayError> {
        // A client that asked for nothing gets nothing, and is told the listing is *not*
        // truncated — the guard `list_versions` carries, for the same reason: there is no
        // key to resume after when no entry was reported. Without it the first row trips
        // the truncation branch while `resume` is still the caller's own cursor, and the
        // client is handed back the token it just sent.
        if query.max_keys == 0 {
            return Ok(ListPage::default());
        }

        let mut page = ListPage::default();
        let mut resume = query.after.clone();
        let mut counted = 0usize;

        'scan: loop {
            let rows = self.list_batch(bucket_id, query, resume.as_ref()).await?;
            let exhausted = (rows.len() as i64) < LIST_BATCH;

            for row in rows {
                if counted == query.max_keys {
                    // There was another entry to report, so the client has more to fetch.
                    page.is_truncated = true;
                    page.next = resume;
                    break 'scan;
                }

                let key: String = row.get("object_key");
                counted += 1;
                match query.common_prefix_of(&key) {
                    Some(prefix) => {
                        page.common_prefixes.push(prefix.clone());
                        resume = Some(ListCursor {
                            key: prefix,
                            skip_prefix: true,
                        });
                        // Every remaining key of this group is already reported by the
                        // prefix; re-query from past it rather than reading through it.
                        continue 'scan;
                    }
                    None => {
                        page.objects.push(ObjectSummary {
                            size: row.get::<i64, _>("size") as u64,
                            etag: row.get("etag"),
                            last_modified: row.get("last_modified"),
                            backend_key: row.get("backend_key"),
                            key: key.clone(),
                        });
                        resume = Some(ListCursor {
                            key,
                            skip_prefix: false,
                        });
                    }
                }
            }

            if exhausted {
                break;
            }
        }

        Ok(page)
    }

    async fn create_upload(&self, upload: &IndexedUpload) -> Result<String, GatewayError> {
        Ok(sqlx::query(
            "INSERT INTO encrypted_uploads
                 (bucket_id, object_key, backend_key, backend_upload_id, chunk_size,
                  wrapped_dek, content_type, user_metadata)
             VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8::jsonb)
             RETURNING id::text AS id",
        )
        .bind(&upload.bucket_id)
        .bind(&upload.object_key)
        .bind(&upload.backend_key)
        .bind(&upload.backend_upload_id)
        .bind(upload.chunk_size as i32)
        .bind(&upload.wrapped_dek)
        .bind(upload.content_type.as_deref())
        .bind(json(&upload.user_metadata)?)
        .fetch_one(&self.pool)
        .await
        .map_err(store_error)?
        .get("id"))
    }

    async fn get_upload(
        &self,
        bucket_id: &str,
        upload_id: &str,
    ) -> Result<Option<IndexedUpload>, GatewayError> {
        // The id came from the client. Checking its shape here rather than letting
        // Postgres reject the cast turns a junk upload id into `NoSuchUpload`, which is
        // what S3 answers, instead of a 503 that says the store is unwell.
        if !looks_like_uuid(upload_id) {
            return Ok(None);
        }

        sqlx::query(&format!(
            "SELECT id::text AS id, bucket_id::text AS bucket_id, object_key, backend_key, \
                    backend_upload_id, chunk_size, wrapped_dek, content_type, \
                    user_metadata::text AS user_metadata, \
                    to_char(created_at AT TIME ZONE 'UTC', '{ISO8601}') AS created_at \
             FROM encrypted_uploads WHERE id = $1::uuid AND bucket_id = $2::uuid"
        ))
        .bind(upload_id)
        .bind(bucket_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?
        .map(upload_from_row)
        .transpose()
    }

    async fn next_slot(&self, upload_id: &str) -> Result<u32, GatewayError> {
        // The increment and the read are one statement: two `UploadPart` calls racing on
        // one upload must not be handed the same slot, because sealing two plaintexts at
        // one position under one key is what AES-GCM cannot survive.
        let slot: i32 = sqlx::query(
            "UPDATE encrypted_uploads SET next_slot = next_slot + 1 \
             WHERE id = $1::uuid RETURNING next_slot - 1 AS slot",
        )
        .bind(upload_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?
        .ok_or_else(|| GatewayError::NoSuchUpload(upload_id.to_string()))?
        .get("slot");

        u32::try_from(slot).map_err(|_| {
            GatewayError::InvalidRequest("this upload has been given too many parts".into())
        })
    }

    async fn put_part(&self, upload_id: &str, part: &IndexedPart) -> Result<(), GatewayError> {
        sqlx::query(
            "INSERT INTO encrypted_upload_parts
                 (upload_id, part_number, slot, plain_size, backend_etag, etag)
             VALUES ($1::uuid, $2, $3, $4, $5, $6)
             ON CONFLICT (upload_id, part_number) DO UPDATE SET
                 slot         = EXCLUDED.slot,
                 plain_size   = EXCLUDED.plain_size,
                 backend_etag = EXCLUDED.backend_etag,
                 etag         = EXCLUDED.etag,
                 created_at   = now()",
        )
        .bind(upload_id)
        .bind(part.part_number as i32)
        .bind(part.slot as i32)
        .bind(part.plain_size as i64)
        .bind(&part.backend_etag)
        .bind(&part.etag)
        .execute(&self.pool)
        .await
        .map_err(store_error)
        .map(|_| ())
    }

    async fn list_parts(&self, upload_id: &str) -> Result<Vec<IndexedPart>, GatewayError> {
        sqlx::query(&format!(
            "SELECT part_number, slot, plain_size, backend_etag, etag, \
                    to_char(created_at AT TIME ZONE 'UTC', '{ISO8601}') AS created_at \
             FROM encrypted_upload_parts WHERE upload_id = $1::uuid ORDER BY part_number"
        ))
        .bind(upload_id)
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?
        .into_iter()
        .map(part_from_row)
        .collect()
    }

    async fn delete_upload(&self, upload_id: &str) -> Result<bool, GatewayError> {
        // The parts go with it, by the cascade in the schema.
        Ok(
            sqlx::query("DELETE FROM encrypted_uploads WHERE id = $1::uuid")
                .bind(upload_id)
                .execute(&self.pool)
                .await
                .map_err(store_error)?
                .rows_affected()
                > 0,
        )
    }

    async fn list_uploads(
        &self,
        bucket_id: &str,
        prefix: &str,
        max_uploads: usize,
    ) -> Result<(Vec<IndexedUpload>, bool), GatewayError> {
        let rows = sqlx::query(&format!(
            "SELECT id::text AS id, bucket_id::text AS bucket_id, object_key, backend_key, \
                    backend_upload_id, chunk_size, wrapped_dek, content_type, \
                    user_metadata::text AS user_metadata, \
                    to_char(created_at AT TIME ZONE 'UTC', '{ISO8601}') AS created_at \
             FROM encrypted_uploads \
             WHERE bucket_id = $1::uuid AND ($2 = '' OR starts_with(object_key, $2)) \
             ORDER BY object_key COLLATE \"C\", created_at \
             LIMIT $3"
        ))
        .bind(bucket_id)
        .bind(prefix)
        // One more than asked for, purely to answer `IsTruncated` honestly.
        .bind(max_uploads as i64 + 1)
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;

        let is_truncated = rows.len() > max_uploads;
        rows.into_iter()
            .take(max_uploads)
            .map(upload_from_row)
            .collect::<Result<Vec<_>, _>>()
            .map(|uploads| (uploads, is_truncated))
    }
}

impl PostgresControlPlane {
    /// One batch of a listing scan, in S3's key order.
    async fn list_batch(
        &self,
        bucket_id: &str,
        query: &ListQuery,
        resume: Option<&ListCursor>,
    ) -> Result<Vec<PgRow>, GatewayError> {
        let (after, skip) = match resume {
            Some(cursor) if cursor.skip_prefix => (cursor.key.as_str(), cursor.key.as_str()),
            Some(cursor) => (cursor.key.as_str(), ""),
            None => ("", ""),
        };

        sqlx::query(&format!(
            // `backend_key` rides along because `ListObjectVersions` mints a version id
            // per key from it (ADR-002 §1.1), and a listing that fetched it per key would
            // be one query per object instead of one per page.
            "SELECT object_key, size, etag, backend_key, \
                    to_char(updated_at AT TIME ZONE 'UTC', '{ISO8601}') AS last_modified \
             FROM encrypted_objects \
             WHERE bucket_id = $1::uuid \
               AND object_key COLLATE \"C\" > $2 \
               AND ($3 = '' OR starts_with(object_key, $3)) \
               AND ($4 = '' OR NOT starts_with(object_key, $4)) \
             ORDER BY object_key COLLATE \"C\" \
             LIMIT {LIST_BATCH}"
        ))
        .bind(bucket_id)
        .bind(after)
        .bind(&query.prefix)
        .bind(skip)
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)
    }
}

fn object_from_row(row: PgRow) -> Result<IndexedObject, GatewayError> {
    Ok(IndexedObject {
        object_key: row.get("object_key"),
        backend_key: row.get("backend_key"),
        size: row.get::<i64, _>("size") as u64,
        content_type: row.get("content_type"),
        etag: row.get("etag"),
        layout: ObjectLayout {
            chunk_size: row.get::<i32, _>("chunk_size") as u32,
            parts: parse_json(row.get("parts"), "the object's chunk map")?,
        },
        wrapped_dek: row.get("wrapped_dek"),
        user_metadata: parse_json(row.get("user_metadata"), "the object's metadata")?,
        last_modified: row.get("last_modified"),
    })
}

fn upload_from_row(row: PgRow) -> Result<IndexedUpload, GatewayError> {
    Ok(IndexedUpload {
        id: row.get("id"),
        bucket_id: row.get("bucket_id"),
        object_key: row.get("object_key"),
        backend_key: row.get("backend_key"),
        backend_upload_id: row.get("backend_upload_id"),
        chunk_size: row.get::<i32, _>("chunk_size") as u32,
        wrapped_dek: row.get("wrapped_dek"),
        content_type: row.get("content_type"),
        user_metadata: parse_json(row.get("user_metadata"), "the upload's metadata")?,
        created_at: row.get("created_at"),
    })
}

fn part_from_row(row: PgRow) -> Result<IndexedPart, GatewayError> {
    Ok(IndexedPart {
        part_number: row.get::<i32, _>("part_number") as u32,
        slot: row.get::<i32, _>("slot") as u32,
        plain_size: row.get::<i64, _>("plain_size") as u64,
        backend_etag: row.get("backend_etag"),
        etag: row.get("etag"),
        created_at: row.get("created_at"),
    })
}

fn json<T: serde::Serialize>(value: &T) -> Result<String, GatewayError> {
    serde_json::to_string(value)
        .map_err(|e| GatewayError::Store(format!("could not write the object index: {}", e)))
}

fn parse_json<T: serde::de::DeserializeOwned + Default>(
    raw: Option<String>,
    what: &str,
) -> Result<T, GatewayError> {
    match raw {
        None => Ok(T::default()),
        Some(raw) => serde_json::from_str(&raw)
            .map_err(|e| GatewayError::Store(format!("{} is unreadable: {}", what, e))),
    }
}

/// Enough of a uuid check to keep a junk id out of a SQL cast.
fn looks_like_uuid(value: &str) -> bool {
    value.len() == 36
        && value.chars().enumerate().all(|(at, ch)| match at {
            8 | 13 | 18 | 23 => ch == '-',
            _ => ch.is_ascii_hexdigit(),
        })
}

/// The index upsert, over a connection or a transaction.
///
/// Taken over `&mut PgConnection` — which both a pooled connection and a transaction deref
/// to — so the plain write and the lock-checked one are the *same* statement rather than
/// two copies that could drift.
///
/// One statement, so the row the caller replaced is read from the same snapshot that
/// replaces it — two statements could report a backend key that a concurrent overwrite had
/// already taken over, and deleting it would erase a live object.
async fn upsert_object(
    executor: &mut sqlx::PgConnection,
    bucket_id: &str,
    object: &IndexedObject,
) -> Result<Option<String>, GatewayError> {
    let replaced: Option<String> = sqlx::query(
        "WITH previous AS (
             SELECT backend_key FROM encrypted_objects
             WHERE bucket_id = $1::uuid AND object_key = $2
         ), written AS (
             INSERT INTO encrypted_objects
                 (bucket_id, object_key, backend_key, size, content_type, etag,
                  chunk_size, wrapped_dek, user_metadata, parts, updated_at)
             VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb, now())
             ON CONFLICT (bucket_id, object_key) DO UPDATE SET
                 backend_key   = EXCLUDED.backend_key,
                 size          = EXCLUDED.size,
                 content_type  = EXCLUDED.content_type,
                 etag          = EXCLUDED.etag,
                 chunk_size    = EXCLUDED.chunk_size,
                 wrapped_dek   = EXCLUDED.wrapped_dek,
                 user_metadata = EXCLUDED.user_metadata,
                 parts         = EXCLUDED.parts,
                 updated_at    = now()
             RETURNING 1
         )
         SELECT backend_key FROM previous",
    )
    .bind(bucket_id)
    .bind(&object.object_key)
    .bind(&object.backend_key)
    .bind(object.size as i64)
    .bind(object.content_type.as_deref())
    .bind(&object.etag)
    .bind(object.layout.chunk_size as i32)
    .bind(&object.wrapped_dek)
    .bind(json(&object.user_metadata)?)
    .bind(json(&object.layout.parts)?)
    .fetch_optional(executor)
    .await
    .map_err(store_error)?
    .map(|row| row.get("backend_key"));

    // Overwriting a key with a new one leaves the old ciphertext orphaned; writing
    // the same key again (which cannot happen — keys are random) leaves nothing.
    Ok(replaced.filter(|previous| previous != &object.backend_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_well_formed_upload_id_reaches_the_database() {
        assert!(looks_like_uuid("01a09085-6dd9-7312-982a-b6d66b222364"));
        // What a client sends when it is guessing, or when it replays another service's
        // upload id. Postgres would answer these with an error the client cannot act on.
        assert!(!looks_like_uuid("../../etc/passwd"));
        assert!(!looks_like_uuid(""));
        assert!(!looks_like_uuid("01a09085-6dd9-7312-982a-b6d66b22236"));
        assert!(!looks_like_uuid("01a09085_6dd9_7312_982a_b6d66b222364"));
        assert!(!looks_like_uuid("zzzzzzzz-6dd9-7312-982a-b6d66b222364"));
    }
}
