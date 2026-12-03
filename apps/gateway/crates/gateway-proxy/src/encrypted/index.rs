//! The object index: what an external-encrypted bucket actually contains.
//!
//! The backend holds opaque keys under `__swarm_encrypted/` and ciphertext, and nothing
//! else — no names, no sizes, no directory structure. So this index, inside the
//! confidential environment, is the bucket: it answers `ListObjectsV2`, it is what
//! `HeadObject` reports, and it holds each object's wrapped DEK and chunk map.
//!
//! It is the one relation the data plane *writes*. Everything else it reads from the
//! control plane it only reads.
//!
//! Listing semantics are S3's, not SQL's: keys sort by UTF-8 byte order (`COLLATE "C"`,
//! which is also what makes a prefix scan exact), `delimiter` rolls a run of keys up into
//! a `CommonPrefix`, and a truncated page resumes from an opaque continuation token.
//! Implementing that here rather than in the gateway keeps the roll-up next to the scan
//! that feeds it.

use std::collections::BTreeMap;

use async_trait::async_trait;

use gateway_core::object_lock::{Bypass, ObjectLock};
use gateway_core::GatewayError;
use gateway_crypto::ObjectLayout;

/// An object as the index records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedObject {
    pub object_key: String,
    /// The opaque key its ciphertext lives at on the backend.
    pub backend_key: String,
    /// Plaintext length — what the client is told, never the ciphertext's length.
    pub size: u64,
    pub content_type: Option<String>,
    /// Quoted, as S3 renders it; the digest of the plaintext.
    pub etag: String,
    pub layout: ObjectLayout,
    pub wrapped_dek: String,
    pub user_metadata: BTreeMap<String, String>,
    /// ISO-8601, as `ListObjectsV2` and `HeadObject` render it.
    pub last_modified: String,
}

/// One entry of a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectSummary {
    pub key: String,
    pub size: u64,
    pub etag: String,
    pub last_modified: String,
    /// The opaque key its ciphertext lives at on the backend — the discriminator this
    /// mode's version id is minted over (ADR-002 §1.1).
    ///
    /// Carried by the listing on purpose: `ListObjectVersions` has to name a version for
    /// every key it reports, and fetching the backend key per key would turn one query
    /// into one query per object. The scan already reads the row.
    pub backend_key: String,
}

/// A `ListObjectsV2` request, already parsed out of the query string.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListQuery {
    pub prefix: String,
    pub delimiter: Option<String>,
    /// Where to resume. An opaque `continuation-token` wins over `start-after`, as in S3.
    pub after: Option<ListCursor>,
    pub max_keys: usize,
}

/// Where a listing resumes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListCursor {
    /// The last key or common prefix the previous page returned.
    pub key: String,
    /// True when `key` was a common prefix: the whole run under it is already reported,
    /// so the scan must step over it rather than back into it.
    pub skip_prefix: bool,
}

/// What an index write did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutOutcome {
    /// Written. Carries the backend key of the object this one replaced, if any — whose
    /// ciphertext the caller then deletes, since nothing points at it.
    Written(Option<String>),
    /// The key is under an Object Lock retention or a legal hold, so nothing was written.
    /// The bytes the caller already sealed are the caller's to clean up.
    Protected,
}

/// What an index delete did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexedDelete {
    /// Gone, or never there — S3's `DeleteObject` is idempotent. Carries the backend key
    /// whose ciphertext is now orphaned.
    Deleted(Option<String>),
    /// The key is protected, so nothing was deleted.
    Protected,
    /// The request named a `?versionId=` and the object at this key is no longer the one
    /// that id addressed, so nothing was deleted (ADR-002 §1.1).
    ///
    /// Distinct from [`Self::Protected`] because it is a different answer on the wire —
    /// `404 NoSuchVersion` rather than `403` — and because it is the one a *stale* delete
    /// gets: an overwrite landed between the version check and this transaction, and the
    /// object now at the key is not the caller's to remove.
    VersionMismatch,
}

/// One page of a listing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListPage {
    pub objects: Vec<ObjectSummary>,
    pub common_prefixes: Vec<String>,
    pub is_truncated: bool,
    pub next: Option<ListCursor>,
}

/// A multipart upload in flight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedUpload {
    /// Also the upload id the client holds.
    pub id: String,
    pub bucket_id: String,
    pub object_key: String,
    pub backend_key: String,
    pub backend_upload_id: String,
    pub chunk_size: u32,
    pub wrapped_dek: String,
    pub content_type: Option<String>,
    pub user_metadata: BTreeMap<String, String>,
    pub created_at: String,
}

/// One uploaded part of an upload in flight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedPart {
    pub part_number: u32,
    /// The nonce space its chunks were sealed in.
    pub slot: u32,
    pub plain_size: u64,
    /// What the backend called the ciphertext part; replayed at completion.
    pub backend_etag: String,
    /// What the client was told, quoted.
    pub etag: String,
    pub created_at: String,
}

/// Everything the encrypted data path needs from the object index.
#[async_trait]
pub trait ObjectIndex: Send + Sync {
    async fn get_object(
        &self,
        bucket_id: &str,
        key: &str,
    ) -> Result<Option<IndexedObject>, GatewayError>;

    /// Record a freshly written object, replacing whatever was at that key.
    ///
    /// Returns the backend key of the object it replaced, if any — the caller deletes
    /// that ciphertext, since nothing points at it any more.
    async fn put_object(
        &self,
        bucket_id: &str,
        object: &IndexedObject,
    ) -> Result<Option<String>, GatewayError>;

    /// Record a freshly written object, unless its key is protected by an Object Lock
    /// retention or legal hold at `now`.
    ///
    /// **This is how ADR-002's check/write race is closed on an encrypted bucket.** The
    /// gateway owns the commit point here — the index upsert is what makes the ciphertext
    /// visible — so the retention test belongs *inside* that statement. A check before it
    /// would leave the window the ADR describes: a `PUT ?retention` landing between the
    /// check and the write produces an object under a retention that protects content the
    /// lock-setter never saw.
    ///
    /// The alternative considered and rejected was a per-key advisory lock held for the
    /// whole write. The write streams, so that pins a Postgres transaction for the
    /// duration of a multi-gigabyte upload — worse than the race it fixes.
    ///
    /// On [`PutOutcome::Protected`] the bytes are already sealed on the backend and the
    /// index never pointed at them, which is the right order: rejected after the bytes
    /// landed, before anything could read them.
    ///
    /// `lock` is the lock this write asked for (ADR-002 §4), or the bucket's default rule,
    /// and it is written **in the same transaction**. Writing it afterwards would reopen
    /// the window from the other side: between the commit and the lock write, a
    /// header-less `PutObject` could land and inherit this write's lock, or a
    /// `PUT ?retention COMPLIANCE` could land and be overwritten by this write's weaker
    /// one — and a failure in between would leave the bytes visible, unlocked, under a
    /// `500`. `None` means this write asked for no lock, which also clears any expired row
    /// the key still carried: a new object must not report the old one's retention.
    async fn put_object_if_unlocked(
        &self,
        bucket_id: &str,
        object: &IndexedObject,
        lock: Option<ObjectLock>,
        bypass: Bypass,
        now: i64,
    ) -> Result<PutOutcome, GatewayError>;

    /// Forget an object, unless it is protected — the delete half of the same atomicity.
    ///
    /// `delete_object` checks nothing and is what a bucket without locking uses. This runs
    /// the protection test and the delete under the same per-key advisory lock, so a
    /// retention landing between them cannot be stepped over. It also clears the key's
    /// retention row — expired, or a `GOVERNANCE` one `bypass` allowed — in that same
    /// transaction, so the row cannot outlive the object and a delete that did not happen
    /// cannot lose it.
    ///
    /// `expected_backend_key` is the discriminator a `?versionId=` was verified against
    /// (ADR-002 §1.1), present only for a request that named one. It is compared **inside
    /// the same transaction**, which is the whole point: the version check happens a round
    /// trip earlier, and a delete that is merely preceded by a check destroys whatever an
    /// overwrite put there in between — the one failure in this feature that loses data a
    /// caller never asked to lose.
    async fn delete_object_if_unlocked(
        &self,
        bucket_id: &str,
        key: &str,
        expected_backend_key: Option<&str>,
        bypass: Bypass,
        now: i64,
    ) -> Result<IndexedDelete, GatewayError>;

    /// Forget an object, returning the backend key whose ciphertext is now orphaned.
    async fn delete_object(
        &self,
        bucket_id: &str,
        key: &str,
    ) -> Result<Option<String>, GatewayError>;

    /// One page of a listing, in S3's key order.
    ///
    /// A `max_keys` of 0 is an empty page that is **not** truncated, as AWS answers
    /// `MaxKeys=0`: a truncated page carries no cursor when it reported no entry, so a
    /// client paging until `IsTruncated` is false would page forever. Stated here because
    /// both implementations have to agree on it.
    async fn list_objects(
        &self,
        bucket_id: &str,
        query: &ListQuery,
    ) -> Result<ListPage, GatewayError>;

    async fn create_upload(&self, upload: &IndexedUpload) -> Result<String, GatewayError>;

    async fn get_upload(
        &self,
        bucket_id: &str,
        upload_id: &str,
    ) -> Result<Option<IndexedUpload>, GatewayError>;

    /// Take the next nonce slot this upload has never issued.
    ///
    /// Atomic, because two `UploadPart` calls racing on one upload must not be handed the
    /// same slot: sealing two different plaintexts at one position under one key is what
    /// AES-GCM cannot survive.
    async fn next_slot(&self, upload_id: &str) -> Result<u32, GatewayError>;

    /// Record an uploaded part, replacing any earlier attempt at that part number.
    async fn put_part(&self, upload_id: &str, part: &IndexedPart) -> Result<(), GatewayError>;

    async fn list_parts(&self, upload_id: &str) -> Result<Vec<IndexedPart>, GatewayError>;

    /// Forget an upload and its parts. Returns false when there was nothing to forget.
    async fn delete_upload(&self, upload_id: &str) -> Result<bool, GatewayError>;

    /// Uploads in flight for a bucket, ordered by key then by when they began.
    async fn list_uploads(
        &self,
        bucket_id: &str,
        prefix: &str,
        max_uploads: usize,
    ) -> Result<(Vec<IndexedUpload>, bool), GatewayError>;
}

impl ListQuery {
    /// The prefix of a key's common prefix under `delimiter`, if it has one.
    ///
    /// S3 only rolls up delimiters that occur *after* the prefix: listing `tree/` with
    /// `/` groups `tree/nested/c.txt` under `tree/nested/`, not under `tree/`.
    pub fn common_prefix_of(&self, key: &str) -> Option<String> {
        let delimiter = self.delimiter.as_deref()?;
        if delimiter.is_empty() || !key.starts_with(&self.prefix) {
            return None;
        }
        let rest = &key[self.prefix.len()..];
        let at = rest.find(delimiter)?;
        Some(format!("{}{}{}", self.prefix, &rest[..at], delimiter))
    }
}

/// An object index held in memory.
///
/// For tests, and for the gateway's own integration suite: the listing semantics are
/// fiddly enough that having a second implementation to check the SQL one against is
/// worth the hundred lines. It is deliberately naive — a sorted scan per call — because
/// being obviously correct is the whole point of it.
#[derive(Default)]
pub struct InMemoryObjectIndex {
    objects: std::sync::Mutex<std::collections::BTreeMap<(String, String), IndexedObject>>,
    uploads: std::sync::Mutex<std::collections::BTreeMap<String, (IndexedUpload, u32)>>,
    parts: std::sync::Mutex<std::collections::BTreeMap<(String, u32), IndexedPart>>,
    next_id: std::sync::atomic::AtomicU64,
    /// The retention store this index checks before a write, when there is one.
    ///
    /// Shared with whatever serves the lock verbs rather than kept here, because a second
    /// copy of "which objects are locked" is a lock that holds on one path and not
    /// another. `None` is a deployment where no bucket has locking on, which is every
    /// test that predates ADR-002 and the behaviour those tests pin.
    locks: Option<std::sync::Arc<dyn crate::object_lock::LockStore>>,
}

impl std::fmt::Debug for InMemoryObjectIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryObjectIndex")
            .finish_non_exhaustive()
    }
}

impl InMemoryObjectIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// The same index, checking `locks` before every write.
    pub fn with_locks(locks: std::sync::Arc<dyn crate::object_lock::LockStore>) -> Self {
        Self {
            locks: Some(locks),
            ..Self::default()
        }
    }
}

#[async_trait]
impl ObjectIndex for InMemoryObjectIndex {
    async fn get_object(
        &self,
        bucket_id: &str,
        key: &str,
    ) -> Result<Option<IndexedObject>, GatewayError> {
        Ok(self
            .objects
            .lock()
            .expect("poisoned")
            .get(&(bucket_id.to_string(), key.to_string()))
            .cloned())
    }

    async fn put_object_if_unlocked(
        &self,
        bucket_id: &str,
        object: &IndexedObject,
        lock: Option<ObjectLock>,
        bypass: Bypass,
        now: i64,
    ) -> Result<PutOutcome, GatewayError> {
        if let Some(locks) = &self.locks {
            let protected = locks
                .object_lock(bucket_id, &object.object_key)
                .await?
                .is_some_and(|existing| existing.blocks(now, bypass));
            if protected {
                return Ok(PutOutcome::Protected);
            }
        }
        let replaced = self.put_object(bucket_id, object).await?;
        if let Some(locks) = &self.locks {
            // The SQL store does this inside the index transaction; here the map's own
            // lock is not held across the two, which is the one place this double is
            // deliberately weaker than what it stands in for.
            locks
                .set_object_lock_if_unprotected(
                    bucket_id,
                    &object.object_key,
                    lock.unwrap_or_default(),
                    bypass,
                    now,
                )
                .await?;
        }
        Ok(PutOutcome::Written(replaced))
    }

    async fn delete_object_if_unlocked(
        &self,
        bucket_id: &str,
        key: &str,
        expected_backend_key: Option<&str>,
        bypass: Bypass,
        now: i64,
    ) -> Result<IndexedDelete, GatewayError> {
        // Mirrors the SQL store's contract rather than its mechanism, as everything else
        // here does: the comparison and the delete are two statements under one `Mutex`
        // there and two locks of this map here, which is as atomic as a naive in-memory
        // store gets. What it does pin is the *answer* — a stale version id deletes
        // nothing — which is what the tests above it are about.
        if let Some(expected) = expected_backend_key {
            let current = self
                .objects
                .lock()
                .expect("poisoned")
                .get(&(bucket_id.to_string(), key.to_string()))
                .map(|object| object.backend_key.clone());
            if current.as_deref() != Some(expected) {
                return Ok(IndexedDelete::VersionMismatch);
            }
        }

        if let Some(locks) = &self.locks {
            let protected = locks
                .object_lock(bucket_id, key)
                .await?
                .is_some_and(|existing| existing.blocks(now, bypass));
            if protected {
                return Ok(IndexedDelete::Protected);
            }
        }
        let orphan = self.delete_object(bucket_id, key).await?;
        if let Some(locks) = &self.locks {
            locks
                .set_object_lock_if_unprotected(bucket_id, key, ObjectLock::default(), bypass, now)
                .await?;
        }
        Ok(IndexedDelete::Deleted(orphan))
    }

    async fn put_object(
        &self,
        bucket_id: &str,
        object: &IndexedObject,
    ) -> Result<Option<String>, GatewayError> {
        let mut stored = object.clone();
        stored.last_modified = "2026-09-12T10:00:00.000Z".into();
        Ok(self
            .objects
            .lock()
            .expect("poisoned")
            .insert((bucket_id.to_string(), object.object_key.clone()), stored)
            .map(|previous| previous.backend_key)
            .filter(|previous| previous != &object.backend_key))
    }

    async fn delete_object(
        &self,
        bucket_id: &str,
        key: &str,
    ) -> Result<Option<String>, GatewayError> {
        Ok(self
            .objects
            .lock()
            .expect("poisoned")
            .remove(&(bucket_id.to_string(), key.to_string()))
            .map(|object| object.backend_key))
    }

    async fn list_objects(
        &self,
        bucket_id: &str,
        query: &ListQuery,
    ) -> Result<ListPage, GatewayError> {
        // A client that asked for nothing gets nothing, and is told the listing is *not*
        // truncated — the guard `list_versions` carries, for the same reason: there is no
        // key to resume after when no entry was reported.
        if query.max_keys == 0 {
            return Ok(ListPage::default());
        }

        let objects = self.objects.lock().expect("poisoned");
        // BTreeMap orders String by bytes, which is the order S3 lists in.
        let mut keys: Vec<&IndexedObject> = objects
            .iter()
            .filter(|((bucket, key), _)| bucket == bucket_id && key.starts_with(&query.prefix))
            .map(|(_, object)| object)
            .collect();
        keys.sort_by(|a, b| a.object_key.cmp(&b.object_key));

        let mut page = ListPage::default();
        let mut counted = 0;
        let mut skipping: Option<String> = None;

        for object in keys {
            if let Some(prefix) = &skipping {
                if object.object_key.starts_with(prefix) {
                    continue;
                }
                skipping = None;
            }
            if let Some(cursor) = &query.after {
                let past = if cursor.skip_prefix {
                    object.object_key > cursor.key && !object.object_key.starts_with(&cursor.key)
                } else {
                    object.object_key > cursor.key
                };
                if !past {
                    continue;
                }
            }
            if counted == query.max_keys {
                page.is_truncated = true;
                break;
            }

            counted += 1;
            match query.common_prefix_of(&object.object_key) {
                Some(prefix) => {
                    page.next = Some(ListCursor {
                        key: prefix.clone(),
                        skip_prefix: true,
                    });
                    skipping = Some(prefix.clone());
                    page.common_prefixes.push(prefix);
                }
                None => {
                    page.objects.push(ObjectSummary {
                        key: object.object_key.clone(),
                        size: object.size,
                        etag: object.etag.clone(),
                        last_modified: object.last_modified.clone(),
                        backend_key: object.backend_key.clone(),
                    });
                    page.next = Some(ListCursor {
                        key: object.object_key.clone(),
                        skip_prefix: false,
                    });
                }
            }
        }

        if !page.is_truncated {
            page.next = None;
        }
        Ok(page)
    }

    async fn create_upload(&self, upload: &IndexedUpload) -> Result<String, GatewayError> {
        let id = format!(
            "00000000-0000-4000-8000-{:012x}",
            self.next_id
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        );
        let mut stored = upload.clone();
        stored.id = id.clone();
        stored.created_at = "2026-09-12T10:00:00.000Z".into();
        self.uploads
            .lock()
            .expect("poisoned")
            .insert(id.clone(), (stored, 1));
        Ok(id)
    }

    async fn get_upload(
        &self,
        bucket_id: &str,
        upload_id: &str,
    ) -> Result<Option<IndexedUpload>, GatewayError> {
        Ok(self
            .uploads
            .lock()
            .expect("poisoned")
            .get(upload_id)
            .map(|(upload, _)| upload.clone())
            .filter(|upload| upload.bucket_id == bucket_id))
    }

    async fn next_slot(&self, upload_id: &str) -> Result<u32, GatewayError> {
        let mut uploads = self.uploads.lock().expect("poisoned");
        let (_, next) = uploads
            .get_mut(upload_id)
            .ok_or_else(|| GatewayError::NoSuchUpload(upload_id.to_string()))?;
        let slot = *next;
        *next += 1;
        Ok(slot)
    }

    async fn put_part(&self, upload_id: &str, part: &IndexedPart) -> Result<(), GatewayError> {
        let mut stored = part.clone();
        stored.created_at = "2026-09-12T10:00:00.000Z".into();
        self.parts
            .lock()
            .expect("poisoned")
            .insert((upload_id.to_string(), part.part_number), stored);
        Ok(())
    }

    async fn list_parts(&self, upload_id: &str) -> Result<Vec<IndexedPart>, GatewayError> {
        Ok(self
            .parts
            .lock()
            .expect("poisoned")
            .iter()
            .filter(|((id, _), _)| id == upload_id)
            .map(|(_, part)| part.clone())
            .collect())
    }

    async fn delete_upload(&self, upload_id: &str) -> Result<bool, GatewayError> {
        self.parts
            .lock()
            .expect("poisoned")
            .retain(|(id, _), _| id != upload_id);
        Ok(self
            .uploads
            .lock()
            .expect("poisoned")
            .remove(upload_id)
            .is_some())
    }

    async fn list_uploads(
        &self,
        bucket_id: &str,
        prefix: &str,
        max_uploads: usize,
    ) -> Result<(Vec<IndexedUpload>, bool), GatewayError> {
        let uploads = self.uploads.lock().expect("poisoned");
        let mut found: Vec<IndexedUpload> = uploads
            .values()
            .map(|(upload, _)| upload)
            .filter(|upload| upload.bucket_id == bucket_id && upload.object_key.starts_with(prefix))
            .cloned()
            .collect();
        found.sort_by(|a, b| a.object_key.cmp(&b.object_key));

        let is_truncated = found.len() > max_uploads;
        found.truncate(max_uploads);
        Ok((found, is_truncated))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(prefix: &str, delimiter: Option<&str>) -> ListQuery {
        ListQuery {
            prefix: prefix.into(),
            delimiter: delimiter.map(str::to_string),
            after: None,
            max_keys: 1000,
        }
    }

    #[test]
    fn a_delimiter_rolls_up_only_what_follows_the_prefix() {
        let q = query("tree/", Some("/"));

        assert_eq!(
            q.common_prefix_of("tree/nested/c.txt").as_deref(),
            Some("tree/nested/")
        );
        // Directly under the prefix: an object of its own, not a group.
        assert_eq!(q.common_prefix_of("tree/a.txt"), None);
        // Deeper still: the group is the *first* delimiter after the prefix.
        assert_eq!(q.common_prefix_of("tree/a/b/c").as_deref(), Some("tree/a/"));
    }

    #[test]
    fn without_a_delimiter_nothing_is_grouped() {
        assert_eq!(query("", None).common_prefix_of("a/b/c"), None);
        assert_eq!(query("", Some("")).common_prefix_of("a/b/c"), None);
    }

    #[test]
    fn a_delimiter_need_not_be_a_slash() {
        let q = query("", Some("-"));
        assert_eq!(
            q.common_prefix_of("2026-09-12.log").as_deref(),
            Some("2026-")
        );
    }

    fn indexed(key: &str) -> IndexedObject {
        IndexedObject {
            object_key: key.into(),
            backend_key: format!("__swarm_encrypted/{key}"),
            size: 1,
            content_type: None,
            etag: "\"deadbeef\"".into(),
            layout: ObjectLayout::single(4096, 1),
            wrapped_dek: "wrapped".into(),
            user_metadata: BTreeMap::new(),
            last_modified: String::new(),
        }
    }

    #[tokio::test]
    async fn a_listing_of_nothing_is_not_truncated() {
        let index = InMemoryObjectIndex::new();
        for key in ["a", "b"] {
            index.put_object("vault", &indexed(key)).await.unwrap();
        }

        // A truncated empty page carries no cursor to resume after, so a client paging
        // until `IsTruncated` is false never terminates. `max_keys` of 0 is the one query
        // that can produce one, and it asked for nothing. The SQL store answers the same
        // way — `gateway-store/tests/object_index.rs` pins its half.
        let page = index
            .list_objects(
                "vault",
                &ListQuery {
                    max_keys: 0,
                    ..query("", None)
                },
            )
            .await
            .unwrap();
        assert!(page.objects.is_empty());
        assert!(page.common_prefixes.is_empty());
        assert!(!page.is_truncated);
        assert_eq!(page.next, None);

        // And a resumed one must not hand back the cursor it was given: that is the token
        // the client would send again, forever.
        let resumed = index
            .list_objects(
                "vault",
                &ListQuery {
                    max_keys: 0,
                    after: Some(ListCursor {
                        key: "a".into(),
                        skip_prefix: false,
                    }),
                    ..query("", None)
                },
            )
            .await
            .unwrap();
        assert!(!resumed.is_truncated);
        assert_eq!(resumed.next, None);
    }
}
