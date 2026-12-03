//! The retention store, against PostgreSQL.
//!
//! Two relations the data plane writes, beside the object index: `object_retention` holds
//! one row **per locked object** and `object_lock_rules` one row per bucket that has a
//! default retention rule. Both are the control plane's own tables rather than views,
//! because the gateway writes them — `PUT ?retention` and `PUT ?object-lock` are S3 verbs,
//! so a lock can be created without the console ever being involved, and a read-only view
//! cannot carry that.
//!
//! **Rows only while locked** is the design decision that makes the feature affordable on
//! all three bucket modes: an `internal` or `external` bucket has no per-object index at
//! all, and asking for one so that every object could carry three nullable lock columns
//! would have been the expensive half of ADR-002. A lock that records nothing therefore
//! deletes its row rather than storing an empty one, and `GET ?legal-hold` on an object
//! whose hold was turned on and then off answers `404` — recorded in the ADR as accepted.
//!
//! ## The advisory lock, and what it is *not*
//!
//! Every write here runs in a transaction that first takes
//! `pg_advisory_xact_lock(LOCK_NAMESPACE, hashtext(bucket ‖ '/' ‖ key))`. It serializes
//! two things:
//!
//! 1. **Two concurrent retention writes.** `PUT ?retention` is a read-modify-write through
//!    the ADR-002 §6 matrix, and two of them interleaving is a lost update — the shorter
//!    date can win over the longer one, which is the wrong direction for a lock.
//! 2. **A retention write against an index commit** on an encrypted bucket, which is how
//!    the check/write race is closed there ([`crate::objects`] holds the write side).
//!
//! It is emphatically **not** held across the object write. The body streams, and pinning
//! a Postgres transaction for the duration of a multi-gigabyte upload is worse than the
//! race it would fix — SUP-992 ruled that out explicitly. What the lock covers is the
//! index upsert, which is a single short statement whatever the object's size.
//!
//! A `hashtext` collision between two different keys costs nothing but a little extra
//! serialization, which is why the cheap hash is the right one.

use std::collections::HashMap;

use async_trait::async_trait;
use sqlx::Row;

use gateway_core::object_lock::{apply_lock_change, Bypass, LockChange, ObjectLock};
use gateway_core::{DefaultRetention, GatewayError, RetentionMode};
use gateway_proxy::object_lock::LockStore;

use crate::control_plane::{store_error, PostgresControlPlane};

/// The advisory-lock namespace this feature uses, so it cannot collide with another
/// user of `pg_advisory_lock` in the same database.
///
/// Public because it is part of the store's observable contract rather than an internal
/// detail: anything else that wants to serialize against an object's lock has to take the
/// same lock, and `tests/object_lock.rs` takes it by hand to prove that the write side
/// waits for it.
pub const LOCK_NAMESPACE: i32 = 0x53_4c_4b_31; // "SLK1"

/// `SELECT` list for a retention row, with the timestamp already reduced to the epoch
/// seconds the rest of the gateway compares against.
const RETENTION_COLUMNS: &str =
    "mode, extract(epoch FROM retain_until)::bigint AS retain_until, legal_hold";

impl PostgresControlPlane {
    /// Take the per-key advisory lock for the rest of this transaction.
    pub(crate) async fn lock_key(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        bucket_id: &str,
        key: &str,
    ) -> Result<(), GatewayError> {
        sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2 || '/' || $3))")
            .bind(LOCK_NAMESPACE)
            .bind(bucket_id)
            .bind(key)
            .execute(&mut **tx)
            .await
            .map(|_| ())
            .map_err(store_error)
    }
}

#[async_trait]
impl LockStore for PostgresControlPlane {
    async fn object_lock(
        &self,
        bucket_id: &str,
        key: &str,
    ) -> Result<Option<ObjectLock>, GatewayError> {
        sqlx::query(&format!(
            "SELECT {RETENTION_COLUMNS} FROM object_retention \
             WHERE bucket_id = $1::uuid AND object_key = $2"
        ))
        .bind(bucket_id)
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?
        .map(lock_from_row)
        .transpose()
    }

    /// One query for the whole batch. A `DeleteObjects` names up to a thousand keys and
    /// almost none of them have a lock row — rows exist only while an object is locked —
    /// so a thousand round trips to learn that would be the wrong shape entirely.
    async fn object_locks(
        &self,
        bucket_id: &str,
        keys: &[String],
    ) -> Result<HashMap<String, ObjectLock>, GatewayError> {
        let rows = sqlx::query(&format!(
            "SELECT object_key, {RETENTION_COLUMNS} FROM object_retention \
             WHERE bucket_id = $1::uuid AND object_key = ANY($2)"
        ))
        .bind(bucket_id)
        .bind(keys)
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;

        rows.into_iter()
            .map(|row| {
                let key: String = row.get("object_key");
                Ok((key, lock_from_row(row)?))
            })
            .collect()
    }

    async fn change_object_lock(
        &self,
        bucket_id: &str,
        key: &str,
        change: LockChange,
        bypass: Bypass,
        now: i64,
    ) -> Result<ObjectLock, GatewayError> {
        let mut tx = self.pool.begin().await.map_err(store_error)?;
        self.lock_key(&mut tx, bucket_id, key).await?;

        let current = sqlx::query(&format!(
            "SELECT {RETENTION_COLUMNS} FROM object_retention \
             WHERE bucket_id = $1::uuid AND object_key = $2"
        ))
        .bind(bucket_id)
        .bind(key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(store_error)?
        .map(lock_from_row)
        .transpose()?
        .unwrap_or_default();

        // The §6 matrix is evaluated inside the same transaction that read the lock it is
        // deciding about, under the advisory lock — otherwise a concurrent write could
        // change the thing the decision was made against.
        let next = apply_lock_change(current, change, bypass, now)?;
        write_lock(&mut tx, bucket_id, key, next).await?;

        tx.commit().await.map_err(store_error)?;
        Ok(next)
    }

    async fn set_object_lock_if_unprotected(
        &self,
        bucket_id: &str,
        key: &str,
        lock: ObjectLock,
        bypass: Bypass,
        now: i64,
    ) -> Result<bool, GatewayError> {
        let mut tx = self.pool.begin().await.map_err(store_error)?;
        self.lock_key(&mut tx, bucket_id, key).await?;

        if is_protected(&mut tx, bucket_id, key, bypass, now).await? {
            tx.rollback().await.map_err(store_error)?;
            return Ok(false);
        }

        write_lock(&mut tx, bucket_id, key, lock).await?;
        tx.commit().await.map_err(store_error)?;
        Ok(true)
    }

    /// Keyed by the upload id, and carrying the bucket and key it was recorded for so a
    /// completion cannot claim an intent that belongs to a different upload.
    ///
    /// Keying it by `(bucket_id, object_key)` was the first attempt, and it was wrong in a
    /// way this comment exists to stop anyone repeating. Nothing clears an intent but the
    /// completion that consumes it, so one keyed by object name outlives the upload that
    /// created it: a caller holding `lock_write` could create a `COMPLIANCE` upload, abort
    /// it, and leave the lock waiting for whoever completes that key next — who needs only
    /// `write`, never asked for a lock, and cannot have it lifted by anyone.
    async fn record_upload_intent(
        &self,
        upload_id: &str,
        bucket_id: &str,
        key: &str,
        lock: ObjectLock,
    ) -> Result<(), GatewayError> {
        // A plain INSERT. `ON CONFLICT … DO UPDATE` was an overwrite, and on `external`
        // the tenant owns the backend and so the ids it mints — a backend that reused one
        // would have silently replaced an intent still waiting for its completion. A
        // conflict is an invariant failure, not a request to apply, so it is raised.
        sqlx::query(
            "INSERT INTO object_lock_upload_intents
                 (upload_id, bucket_id, object_key, mode, retain_until, legal_hold, created_at)
             VALUES ($1, $2::uuid, $3, $4, to_timestamp($5), $6, now())",
        )
        .bind(upload_id)
        .bind(bucket_id)
        .bind(key)
        .bind(lock.mode.map(|mode| mode.as_str()))
        .bind(lock.retain_until.map(|until| until as f64))
        .bind(lock.legal_hold)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(|err| {
            if is_unique_violation(&err) {
                tracing::error!(
                    %upload_id,
                    %bucket_id,
                    "the backend minted an upload id that already has an object lock intent"
                );
                return GatewayError::Server(format!(
                    "upload id {} already has an object lock intent in this bucket",
                    upload_id
                ));
            }
            store_error(err)
        })
    }

    async fn upload_intent(
        &self,
        upload_id: &str,
        bucket_id: &str,
        key: &str,
    ) -> Result<Option<ObjectLock>, GatewayError> {
        sqlx::query(&format!(
            "SELECT {RETENTION_COLUMNS} FROM object_lock_upload_intents \
             WHERE upload_id = $1 AND bucket_id = $2::uuid AND object_key = $3"
        ))
        .bind(upload_id)
        .bind(bucket_id)
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?
        .map(lock_from_row)
        .transpose()
    }

    async fn discard_upload_intent(
        &self,
        upload_id: &str,
        bucket_id: &str,
        key: &str,
    ) -> Result<(), GatewayError> {
        // All three, not the id alone. An upload id is the backend's on a plaintext bucket
        // and a client can read it off `ListMultipartUploads`, so a delete keyed on it by
        // itself lets anyone holding `write` strip someone else's lock: abort their id
        // against your own key, take the `404` the backend answers, and their completion
        // lands unlocked.
        sqlx::query(
            "DELETE FROM object_lock_upload_intents \
             WHERE upload_id = $1 AND bucket_id = $2::uuid AND object_key = $3",
        )
        .bind(upload_id)
        .bind(bucket_id)
        .bind(key)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(store_error)
    }

    async fn default_retention(
        &self,
        bucket_id: &str,
    ) -> Result<Option<DefaultRetention>, GatewayError> {
        let row = sqlx::query(
            "SELECT mode, days, years FROM object_lock_rules WHERE bucket_id = $1::uuid",
        )
        .bind(bucket_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;

        row.map(|row| {
            let mode: String = row.get("mode");
            let mode = RetentionMode::parse(&mode).ok_or_else(|| {
                GatewayError::Store(format!("unknown default retention mode '{}'", mode))
            })?;
            Ok(DefaultRetention {
                mode,
                days: row.get::<Option<i32>, _>("days").map(|days| days as u32),
                years: row.get::<Option<i32>, _>("years").map(|years| years as u32),
            })
        })
        .transpose()
    }

    async fn set_default_retention(
        &self,
        bucket_id: &str,
        rule: Option<DefaultRetention>,
    ) -> Result<(), GatewayError> {
        match rule {
            Some(rule) => sqlx::query(
                "INSERT INTO object_lock_rules (bucket_id, mode, days, years, updated_at)
                 VALUES ($1::uuid, $2, $3, $4, now())
                 ON CONFLICT (bucket_id) DO UPDATE SET
                     mode = EXCLUDED.mode,
                     days = EXCLUDED.days,
                     years = EXCLUDED.years,
                     updated_at = now()",
            )
            .bind(bucket_id)
            .bind(rule.mode.as_str())
            .bind(rule.days.map(|days| days as i32))
            .bind(rule.years.map(|years| years as i32)),
            // No rule is the absence of a row, not a row saying "none" — the same
            // "exists only while set" shape the per-object rows have.
            None => sqlx::query("DELETE FROM object_lock_rules WHERE bucket_id = $1::uuid")
                .bind(bucket_id),
        }
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(store_error)
    }
}

/// Keyed by `(bucket_id, object_key)` rather than by upload id, and the reason is worth
/// writing down. `internal` and `external` multipart is a pass-through: the upload id is
/// the *backend's*, and the gateway only learns it from a response body it streams rather
/// than reads. The key is the one identifier both halves of the sequence certainly share.
///
/// What that costs is precise and small: two concurrent multipart uploads to one key with
/// different lock headers leave one intent, and whichever completes gets it. S3 already
/// says the last writer wins for the object's bytes, and the completing upload *is* the
/// last writer — so the lock follows the bytes rather than contradicting them. A second
/// `CreateMultipartUpload` on the key replaces the intent for the same reason.
/// Whether the key is protected at `now` against *this* caller, read inside the caller's
/// transaction.
///
/// `pub(crate)` so [`crate::objects`] can run the same predicate under the same advisory
/// lock: one spelling of "is this protected", or a lock that holds on one path and not
/// another.
///
/// The row is fetched and [`ObjectLock::blocks`] decides, rather than the predicate being
/// written a second time in SQL. A `GOVERNANCE` retention a `lock_bypass` caller may
/// relax, a `COMPLIANCE` one nobody may, and a legal hold nobody may — that is three
/// cases, and the place they are allowed to be spelled out is ADR-002 §6's one
/// implementation in `gateway-core`.
pub(crate) async fn is_protected(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    bucket_id: &str,
    key: &str,
    bypass: Bypass,
    now: i64,
) -> Result<bool, GatewayError> {
    let lock = sqlx::query(&format!(
        "SELECT {RETENTION_COLUMNS} FROM object_retention \
         WHERE bucket_id = $1::uuid AND object_key = $2"
    ))
    .bind(bucket_id)
    .bind(key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(store_error)?
    .map(lock_from_row)
    .transpose()?;

    Ok(lock.is_some_and(|lock| lock.blocks(now, bypass)))
}

/// Write a lock, or remove the row when it records nothing.
pub(crate) async fn write_lock(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    bucket_id: &str,
    key: &str,
    lock: ObjectLock,
) -> Result<(), GatewayError> {
    if lock.is_empty() {
        sqlx::query("DELETE FROM object_retention WHERE bucket_id = $1::uuid AND object_key = $2")
            .bind(bucket_id)
            .bind(key)
            .execute(&mut **tx)
            .await
            .map(|_| ())
            .map_err(store_error)
    } else {
        sqlx::query(
            "INSERT INTO object_retention
                 (bucket_id, object_key, mode, retain_until, legal_hold, updated_at)
             VALUES ($1::uuid, $2, $3, to_timestamp($4), $5, now())
             ON CONFLICT (bucket_id, object_key) DO UPDATE SET
                 mode         = EXCLUDED.mode,
                 retain_until = EXCLUDED.retain_until,
                 legal_hold   = EXCLUDED.legal_hold,
                 updated_at   = now()",
        )
        .bind(bucket_id)
        .bind(key)
        .bind(lock.mode.map(|mode| mode.as_str()))
        .bind(lock.retain_until.map(|until| until as f64))
        .bind(lock.legal_hold)
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(store_error)
    }
}

/// Whether a database error is a unique-constraint violation.
fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db| db.code())
        .is_some_and(|code| code == "23505")
}

fn lock_from_row(row: sqlx::postgres::PgRow) -> Result<ObjectLock, GatewayError> {
    let mode: Option<String> = row.get("mode");
    let mode = mode
        .map(|mode| {
            RetentionMode::parse(&mode).ok_or_else(|| {
                // A mode the gateway does not know is not a lock it can enforce, and
                // reporting the object as unlocked would be the wrong failure.
                GatewayError::Store(format!("unknown retention mode '{}'", mode))
            })
        })
        .transpose()?;

    Ok(ObjectLock {
        mode,
        retain_until: row.get("retain_until"),
        legal_hold: row.get("legal_hold"),
    })
}
