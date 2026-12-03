//! The three versioning verbs of ADR-002 §1, and the version id every object has.
//!
//! A lock-enabled bucket answers as a bucket holding exactly one version per key, because
//! AWS defines Object Lock on versions and requires versioning on the bucket: `object-lock:
//! Enabled` beside `versioning: not enabled` is a combination no real S3 emits, and backup
//! and compliance tools check versioning first. The two *reads* are served on every bucket
//! — an empty `<VersioningConfiguration/>` and a `VersionId` of `null` are exactly what
//! AWS answers for a never-versioned bucket, and the projection code is the same either
//! way.
//!
//! Served here rather than routed to a backend, like the lock verbs and for a related
//! reason: no backend under any of the three modes has versioning to report. Garage has no
//! object versioning at all, and a passthrough backend's versions would be versions of
//! *its* objects, which this deployment neither records nor can lift a lock from.
//!
//! **`ListObjectVersions` is a re-rendering of a listing the gateway already obtains**, not
//! a second source of truth: the backend's `ListObjectsV2` for `internal` and `external`,
//! the object index for `external_encrypted`. It must not cost a lookup per listed key,
//! which is why §1.1's discriminator is something every listing already carries — the ETag
//! on a plaintext bucket, the `backend_key` on an encrypted one.

use std::sync::Arc;

use axum::body::Body;
use axum::response::Response;
use http::request::Parts;
use http::StatusCode;
use quick_xml::events::Event;
use quick_xml::Reader;

use gateway_core::s3::{param, percent_decode};
use gateway_core::versioning::{
    list_versions_result, parse_versioning_configuration, versioning_configuration, VersionEntry,
    VersioningStatus, VersionsEcho, VersionsPage, NULL_VERSION_ID, VERSIONING_CANNOT_BE_SUSPENDED,
    VERSIONING_IS_NOT_A_CLIENT_SETTING,
};
use gateway_core::{Bucket, BucketMode, GatewayError, Operation, VersionIds};

use crate::backend::ResolvedBackend;
use crate::encrypted::index::{ListCursor, ListQuery, ObjectIndex};
use crate::encrypted::origin::{collect, send, OriginRequest};
use crate::object_lock::read_document;

/// The largest page any listing here returns, and S3's own default.
const DEFAULT_MAX_KEYS: usize = 1000;

/// A `ListBucketResult` past this is not a page of a thousand keys; it is a backend
/// answering with something else.
const MAX_BACKEND_LISTING: usize = 8 * 1024 * 1024;

/// The versioning surface: the two documents, and the version id of an object.
pub struct VersioningGateway {
    /// The authority on what an `external_encrypted` bucket contains — the same index the
    /// encrypted data path serves from, never a second copy.
    index: Arc<dyn ObjectIndex>,
    version_ids: Arc<VersionIds>,
}

/// One admitted versioning request, with everything the pipeline already resolved.
pub struct VersionsRequest<'a> {
    pub parts: &'a Parts,
    pub body: Body,
    pub bucket: &'a Bucket,
    /// The bucket's resolved backend. `None` would be a bug: every mode has one, and a
    /// plaintext listing is read from it.
    pub backend: Option<&'a ResolvedBackend>,
    pub operation: Operation,
}

impl VersioningGateway {
    pub fn new(index: Arc<dyn ObjectIndex>, version_ids: Arc<VersionIds>) -> Self {
        Self { index, version_ids }
    }

    pub async fn serve(&self, request: VersionsRequest<'_>) -> Result<Response, GatewayError> {
        let VersionsRequest {
            parts,
            body,
            bucket,
            backend,
            operation,
        } = request;

        match operation {
            Operation::GetBucketVersioning => {
                Ok(document(versioning_configuration(bucket.lock.enabled)))
            }

            Operation::PutBucketVersioning => {
                // The bucket decides this before the body does (ADR-002 §1): on a bucket
                // without locking there is no state a client could ask for, whatever it
                // asked for, so the answer names where versioning *is* set.
                if !bucket.lock.enabled {
                    return Err(GatewayError::NotImplemented(
                        VERSIONING_IS_NOT_A_CLIENT_SETTING.to_string(),
                    ));
                }
                let body = read_document(body, &parts.headers).await?;
                match parse_versioning_configuration(&body)? {
                    // Accepting the idempotent `Enabled` matters in practice: backup and
                    // compliance tools call it to *ensure* versioning before configuring
                    // locking, and refusing a request that asks for the state the bucket
                    // is already in would fail them for no reason.
                    VersioningStatus::Enabled => Ok(empty(StatusCode::OK)),
                    VersioningStatus::Suspended => Err(GatewayError::InvalidBucketState(
                        VERSIONING_CANNOT_BE_SUSPENDED.to_string(),
                    )),
                }
            }

            Operation::ListObjectVersions => self.list_versions(bucket, backend, parts).await,

            other => Err(GatewayError::Server(format!(
                "{} is not a versioning verb",
                other.name()
            ))),
        }
    }

    async fn list_versions(
        &self,
        bucket: &Bucket,
        backend: Option<&ResolvedBackend>,
        parts: &Parts,
    ) -> Result<Response, GatewayError> {
        let query = parts.uri.query().unwrap_or("");
        let echo = VersionsEcho {
            bucket: bucket.name.clone(),
            prefix: param(query, "prefix").unwrap_or_default(),
            delimiter: param(query, "delimiter").filter(|d| !d.is_empty()),
            key_marker: param(query, "key-marker").filter(|k| !k.is_empty()),
            // Accepted and not acted on: a key has exactly one version here, so
            // "resume after this version of this key" is the position `key-marker`
            // alone already names (ADR-002 §2). Echoed back because S3 echoes it.
            version_id_marker: param(query, "version-id-marker").filter(|v| !v.is_empty()),
            max_keys: param(query, "max-keys")
                .and_then(|value| value.parse().ok())
                .unwrap_or(DEFAULT_MAX_KEYS)
                .clamp(0, DEFAULT_MAX_KEYS),
            url_encoded: param(query, "encoding-type")
                .is_some_and(|value| value.eq_ignore_ascii_case("url")),
        };

        let listing = ListQuery {
            prefix: echo.prefix.clone(),
            delimiter: echo.delimiter.clone(),
            after: echo.key_marker.clone().map(|key| ListCursor {
                // A marker that is itself a common prefix of this query names a run the
                // previous page already reported in one entry, so the scan steps over it
                // rather than back into it. This is what S3 does with a `key-marker` it
                // handed out for a delimited listing, and the only way such a listing
                // terminates.
                skip_prefix: common_prefix_of(&echo, &key).as_deref() == Some(key.as_str()),
                key,
            }),
            max_keys: echo.max_keys,
        };

        // A client that asked for nothing gets nothing, and gets told the listing is *not*
        // truncated. A truncated empty page would be a client looping forever: there is no
        // key to resume after when no entry was reported.
        let page = if echo.max_keys == 0 {
            VersionsPage::default()
        } else if bucket.mode == BucketMode::ExternalEncrypted {
            self.versions_from_index(bucket, &listing).await?
        } else {
            self.versions_from_backend(bucket, backend, &echo, &listing)
                .await?
        };

        Ok(document(list_versions_result(&echo, &page)))
    }

    /// An encrypted bucket's versions, from the index that *is* that bucket.
    async fn versions_from_index(
        &self,
        bucket: &Bucket,
        listing: &ListQuery,
    ) -> Result<VersionsPage, GatewayError> {
        let page = self.index.list_objects(&bucket.id, listing).await?;
        let versions: Vec<VersionEntry> = page
            .objects
            .iter()
            .map(|object| VersionEntry {
                key: object.key.clone(),
                version_id: self.version_id(bucket, &object.key, &object.backend_key),
                last_modified: object.last_modified.clone(),
                etag: object.etag.clone(),
                size: object.size,
            })
            .collect();

        Ok(VersionsPage {
            next_key_marker: page
                .is_truncated
                .then(|| page.next.as_ref().map(|cursor| cursor.key.clone()))
                .flatten(),
            next_version_id_marker: last_version_id(&versions, &page.common_prefixes),
            versions,
            common_prefixes: page.common_prefixes,
            is_truncated: page.is_truncated,
        })
    }

    /// A plaintext bucket's versions, from the `ListObjectsV2` the backend already answers.
    ///
    /// The backend does the prefix scan and the delimiter roll-up; this adds the version
    /// id and the marker arithmetic S3's versioned pagination uses instead of an opaque
    /// continuation token.
    async fn versions_from_backend(
        &self,
        bucket: &Bucket,
        backend: Option<&ResolvedBackend>,
        echo: &VersionsEcho,
        listing: &ListQuery,
    ) -> Result<VersionsPage, GatewayError> {
        let Some(backend) = backend else {
            return Err(GatewayError::Server(
                "a plaintext bucket's ListObjectVersions reached the gateway with no backend"
                    .into(),
            ));
        };

        // One more than the client asked for, because a `key-marker` that is a common
        // prefix comes back as that prefix again: the backend's `start-after` is a plain
        // byte comparison and `a/b` sorts after `a/`. Exactly one such entry can appear,
        // since the whole run rolls up into a single `CommonPrefix`.
        let fetch = echo.max_keys.saturating_add(1).min(DEFAULT_MAX_KEYS);
        let mut backend_query = format!("list-type=2&max-keys={}&encoding-type=url", fetch);
        // `encoding-type=url` above, always: a key XML cannot carry would otherwise be
        // dropped by the backend's own escaping, and we decode it back below. The client's
        // choice of encoding is applied when the response is rendered, not here.
        for (name, value) in [
            ("prefix", Some(echo.prefix.as_str())),
            ("delimiter", echo.delimiter.as_deref()),
            (
                "start-after",
                listing.after.as_ref().map(|c| c.key.as_str()),
            ),
        ] {
            if let Some(value) = value.filter(|value| !value.is_empty()) {
                backend_query.push('&');
                backend_query.push_str(name);
                backend_query.push('=');
                backend_query.push_str(&urlencoding::encode(value));
            }
        }

        let response = send(
            backend,
            OriginRequest::new(http::Method::GET, "").query(&backend_query),
        )
        .await?;
        if !response.status().is_success() {
            return Err(GatewayError::Backend(format!(
                "the backend answered {} to the listing behind a ListObjectVersions",
                response.status()
            )));
        }
        let body = collect(response.into_body(), MAX_BACKEND_LISTING).await?;
        let listed = parse_list_bucket_result(&body)?;

        // Contents and common prefixes arrive in two blocks; S3's pagination position is
        // one order over both, so merge them before deciding where the page ends.
        let mut entries: Vec<Entry> = listed
            .contents
            .into_iter()
            .map(Entry::Object)
            .chain(listed.common_prefixes.into_iter().map(Entry::Prefix))
            .collect();
        entries.sort_by(|a, b| a.key().as_bytes().cmp(b.key().as_bytes()));

        // Only when the marker names a run to step over. The backend's `start-after` has
        // already excluded every *key* at or before the marker, and the one entry it can
        // still produce is the marker's own roll-up — `a/b` sorts after `a/`, so listing
        // from `start-after=a/` hands `a/` straight back.
        //
        // Filtering unconditionally would be wrong, and wrong in a way that loses data: a
        // marker of `a/b` under `delimiter=/` rolls `a/c` up into `a/`, which sorts
        // *before* that marker and is the only entry the page has. Dropping it answers an
        // empty, non-truncated page for a bucket that has more to list — and the encrypted
        // path, which resumes through the index, would answer the same request correctly.
        if let Some(marker) = listing.after.as_ref().filter(|marker| marker.skip_prefix) {
            entries.retain(|entry| entry.key().as_bytes() > marker.key.as_bytes());
        }

        let mut is_truncated = listed.is_truncated;
        if entries.len() > echo.max_keys {
            entries.truncate(echo.max_keys);
            is_truncated = true;
        }

        let mut page = VersionsPage {
            is_truncated,
            next_key_marker: is_truncated
                .then(|| entries.last().map(|entry| entry.key().to_string()))
                .flatten(),
            ..VersionsPage::default()
        };
        for entry in entries {
            match entry {
                Entry::Object(object) => page.versions.push(VersionEntry {
                    version_id: self.version_id(bucket, &object.key, &object.etag),
                    key: object.key,
                    last_modified: object.last_modified,
                    etag: object.etag,
                    size: object.size,
                }),
                Entry::Prefix(prefix) => page.common_prefixes.push(prefix),
            }
        }
        page.next_version_id_marker = last_version_id(&page.versions, &page.common_prefixes);
        Ok(page)
    }

    /// The version id of one object, or the `null` of a bucket without locking.
    fn version_id(&self, bucket: &Bucket, key: &str, discriminator: &str) -> String {
        if !bucket.lock.enabled {
            return NULL_VERSION_ID.to_string();
        }
        self.version_ids.mint(&bucket.id, key, discriminator)
    }

    /// The version id of the object at `key` right now, or `None` when there is no object.
    ///
    /// The discriminator differs by mode and so does the cost. An encrypted bucket's
    /// `backend_key` is one index read, which that path takes anyway. A plaintext bucket's
    /// ETag costs one backend `HEAD` — the price ADR-002 accepts for `?versionId=`, and
    /// paid only by a request that names a version or asks for the `x-amz-version-id` of
    /// a delete.
    pub async fn current_version_id(
        &self,
        bucket: &Bucket,
        backend: Option<&ResolvedBackend>,
        key: &str,
        encoded_key: &str,
    ) -> Result<Option<String>, GatewayError> {
        if !bucket.lock.enabled {
            return Ok(Some(NULL_VERSION_ID.to_string()));
        }

        if bucket.mode == BucketMode::ExternalEncrypted {
            return Ok(self
                .index
                .get_object(&bucket.id, key)
                .await?
                .map(|object| self.version_ids.mint(&bucket.id, key, &object.backend_key)));
        }

        Ok(self
            .current_etag(backend, encoded_key)
            .await?
            .map(|etag| self.version_ids.mint(&bucket.id, key, &etag)))
    }

    /// The version id a response naming one object reports in `x-amz-version-id`
    /// (ADR-002 §5), or `None` when there is none to report.
    ///
    /// `etag` is the one the response itself carries, which is the discriminator for the
    /// two plaintext modes — so a read or a write on those costs nothing extra. An
    /// encrypted bucket's discriminator is its `backend_key`, which only the index has, so
    /// that mode pays one index read per response that names an object.
    ///
    /// Absent on a bucket without locking, matching AWS for an unversioned bucket: a
    /// client that sees no header has learnt the truth, where a client that sees `null`
    /// would have learnt a version id it could send back.
    pub async fn response_version_id(
        &self,
        bucket: &Bucket,
        key: &str,
        etag: Option<&str>,
    ) -> Result<Option<String>, GatewayError> {
        if !bucket.lock.enabled {
            return Ok(None);
        }
        if bucket.mode == BucketMode::ExternalEncrypted {
            return Ok(self
                .index
                .get_object(&bucket.id, key)
                .await?
                .map(|object| self.version_ids.mint(&bucket.id, key, &object.backend_key)));
        }
        Ok(etag.map(|etag| self.version_ids.mint(&bucket.id, key, etag)))
    }

    /// Whether `requested` names the object's current version, for the `?versionId=` of
    /// ADR-002 §2 — and **what the operation it qualifies must still be looking at**.
    ///
    /// The check alone is not the guarantee. §1.1's first property is that a version id
    /// never addresses different bytes than it did when it was minted, and a check followed
    /// by an unconditional operation gives an overwrite landing between the two exactly
    /// that: `GET ?versionId=<old>` would return the new bytes and
    /// `DELETE ?versionId=<old>` would destroy the new object — which is not an exotic
    /// race, because a backup tool pruning by stored version id alongside a rewrite of the
    /// same key is its ordinary behaviour. So this returns the discriminator it verified
    /// against, and the caller carries it into the operation: see [`VersionGuard`].
    ///
    /// On a bucket without locking the only id that exists is `null`, which is what AWS
    /// reports for an object in a never-versioned bucket — and the check costs nothing,
    /// because no object has to be looked at to know that.
    pub async fn require_current_version(
        &self,
        bucket: &Bucket,
        backend: Option<&ResolvedBackend>,
        key: &str,
        encoded_key: &str,
        requested: &str,
    ) -> Result<VersionGuard, GatewayError> {
        if !bucket.lock.enabled {
            return if requested == NULL_VERSION_ID {
                // `null` names whatever is at the key, by definition: there is no second
                // version it could have meant, so there is nothing to hold still.
                Ok(VersionGuard::Unversioned)
            } else {
                Err(GatewayError::NoSuchVersion)
            };
        }

        if bucket.mode == BucketMode::ExternalEncrypted {
            let object = self.index.get_object(&bucket.id, key).await?;
            return match object {
                Some(object)
                    if self.version_ids.mint(&bucket.id, key, &object.backend_key) == requested =>
                {
                    Ok(VersionGuard::BackendKey(object.backend_key))
                }
                _ => Err(GatewayError::NoSuchVersion),
            };
        }

        let etag = self
            .current_etag(backend, encoded_key)
            .await?
            .filter(|etag| self.version_ids.mint(&bucket.id, key, etag) == requested)
            // Including the object not being there at all: a version id that names no
            // current version names nothing, and `null` is reserved for the unversioned
            // presentation so it never matches here either.
            .ok_or(GatewayError::NoSuchVersion)?;
        Ok(VersionGuard::Etag(etag))
    }

    /// The ETag the backend currently reports for `key`, or `None` when there is no object.
    async fn current_etag(
        &self,
        backend: Option<&ResolvedBackend>,
        encoded_key: &str,
    ) -> Result<Option<String>, GatewayError> {
        let Some(backend) = backend else {
            return Err(GatewayError::Server(
                "a plaintext bucket's version id was asked for with no backend".into(),
            ));
        };
        // The encoded key, as the re-sign path forwards it: this request is signed with
        // the backend's own credential over exactly this path.
        let response = send(backend, OriginRequest::new(http::Method::HEAD, encoded_key)).await?;
        match response.status() {
            StatusCode::NOT_FOUND => Ok(None),
            status if status.is_success() => Ok(Some(
                response
                    .headers()
                    .get(http::header::ETAG)
                    .and_then(|value| value.to_str().ok())
                    .filter(|etag| !etag.is_empty())
                    .ok_or_else(|| {
                        GatewayError::Backend(
                            "the backend answered a HEAD without an ETag, so this object has \
                             no version id to report"
                                .into(),
                        )
                    })?
                    .to_string(),
            )),
            // Anything else is the backend being unavailable rather than the object being
            // absent, and must not read as "no such version".
            status => Err(GatewayError::Backend(format!(
                "the backend answered {} to a HEAD while reading an object's version id",
                status
            ))),
        }
    }
}

/// What a verified `?versionId=` was verified **against**, so the operation it qualifies
/// can be made conditional on the same thing (ADR-002 §1.1).
///
/// The check and the operation are two round trips, and nothing stops an overwrite from
/// landing between them. What closes the window differs by mode, which is why this carries
/// the discriminator rather than a boolean:
///
/// - **plaintext** — the ETag, forwarded as `If-Match`, the one conditional the re-sign
///   path has. A backend `412` then means the version went away, which is `NoSuchVersion`.
/// - **`external_encrypted`** — the `backend_key`, compared where the index row is actually
///   read, and for a delete *inside* the per-key advisory-lock transaction, so the check
///   and the delete are one decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionGuard {
    /// A bucket without locking: `null` names whatever is at the key, and there is no
    /// second version it could have meant.
    Unversioned,
    Etag(String),
    BackendKey(String),
}

impl VersionGuard {
    /// The ETag a plaintext read must still see, if this guard names one.
    pub fn etag(&self) -> Option<&str> {
        match self {
            VersionGuard::Etag(etag) => Some(etag),
            _ => None,
        }
    }

    /// The `backend_key` an encrypted operation must still find, if this guard names one.
    pub fn backend_key(&self) -> Option<&str> {
        match self {
            VersionGuard::BackendKey(key) => Some(key),
            _ => None,
        }
    }
}

/// Whether a client's own `If-Match` admits `etag`.
///
/// A version-qualified read replaces `If-Match` with the ETag the id was verified against,
/// because that is the condition the version id *is*. `If-Match` is a disjunction, so
/// replacing a client's list with one entry is only equivalent when that entry is in it —
/// otherwise the request is one that cannot succeed, and the caller answers `412` rather
/// than quietly loosening the client's condition.
///
/// Comparison is on the entity-tag, weak prefix stripped: a backend that answers `W/"x"`
/// and a client that asks for `"x"` mean the same object.
pub fn if_match_admits(header: Option<&str>, etag: &str) -> bool {
    let Some(header) = header else {
        return true;
    };
    let header = header.trim();
    if header == "*" {
        return true;
    }
    let wanted = strip_weak(etag);
    header
        .split(',')
        .any(|candidate| strip_weak(candidate.trim()) == wanted)
}

fn strip_weak(etag: &str) -> &str {
    etag.strip_prefix("W/").unwrap_or(etag)
}

/// The version id a truncated page's `NextVersionIdMarker` reports: the last version of
/// the page, when the page did not end on a common prefix.
fn last_version_id(versions: &[VersionEntry], common_prefixes: &[String]) -> Option<String> {
    let last_version = versions.last()?;
    let ends_on_a_prefix = common_prefixes
        .last()
        .is_some_and(|prefix| prefix.as_bytes() > last_version.key.as_bytes());
    (!ends_on_a_prefix).then(|| last_version.version_id.clone())
}

/// The common prefix a key rolls up into under this request's prefix and delimiter.
///
/// The same rule [`ListQuery::common_prefix_of`] applies, over the request as it arrived:
/// S3 only rolls up delimiters that occur *after* the prefix.
fn common_prefix_of(echo: &VersionsEcho, key: &str) -> Option<String> {
    let delimiter = echo.delimiter.as_deref()?;
    if delimiter.is_empty() || !key.starts_with(&echo.prefix) {
        return None;
    }
    let rest = &key[echo.prefix.len()..];
    let at = rest.find(delimiter)?;
    Some(format!("{}{}{}", echo.prefix, &rest[..at], delimiter))
}

/// One position in a merged listing: an object, or the common prefix a run rolled into.
enum Entry {
    Object(ListedObject),
    Prefix(String),
}

impl Entry {
    fn key(&self) -> &str {
        match self {
            Entry::Object(object) => &object.key,
            Entry::Prefix(prefix) => prefix,
        }
    }
}

/// One `<Contents>` of a backend `ListBucketResult`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ListedObject {
    key: String,
    last_modified: String,
    etag: String,
    size: u64,
}

/// A backend `ListObjectsV2` response, as much of it as a version listing needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ListedPage {
    contents: Vec<ListedObject>,
    common_prefixes: Vec<String>,
    is_truncated: bool,
}

/// Parse a backend's `ListBucketResult`.
///
/// Requested with `encoding-type=url`, so every key arrives percent-encoded and is decoded
/// back here: without it a key containing a character XML cannot carry would be silently
/// mangled by the backend's own escaping, and the version id minted for it would be a
/// version id of the wrong name.
fn parse_list_bucket_result(body: &[u8]) -> Result<ListedPage, GatewayError> {
    let mut page = ListedPage::default();
    let mut object = ListedObject::default();
    let mut path: Vec<String> = Vec::new();
    let mut reader = Reader::from_reader(body);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf).map_err(malformed)? {
            Event::Start(element) => {
                let name = local_name(element.name().as_ref());
                if name == "Contents" && path.len() == 1 {
                    object = ListedObject::default();
                }
                path.push(name);
            }
            Event::End(element) => {
                let name = local_name(element.name().as_ref());
                path.pop();
                if name == "Contents" && path.len() == 1 {
                    page.contents.push(std::mem::take(&mut object));
                }
            }
            Event::Text(text) => {
                let value = text.unescape().map_err(malformed)?.into_owned();
                match path.as_slice() {
                    [_, block, field] if block == "Contents" => match field.as_str() {
                        "Key" => object.key = percent_decode(&value),
                        "LastModified" => object.last_modified = value,
                        "ETag" => object.etag = value,
                        "Size" => object.size = value.trim().parse().unwrap_or_default(),
                        _ => {}
                    },
                    [_, block, field] if block == "CommonPrefixes" && field == "Prefix" => {
                        page.common_prefixes.push(percent_decode(&value))
                    }
                    [_, field] if field == "IsTruncated" => {
                        page.is_truncated = value.trim().eq_ignore_ascii_case("true")
                    }
                    _ => {}
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }

    Ok(page)
}

fn local_name(name: &[u8]) -> String {
    let name = String::from_utf8_lossy(name);
    name.rsplit(':').next().unwrap_or(&name).to_string()
}

fn malformed(err: impl std::fmt::Display) -> GatewayError {
    GatewayError::Backend(format!("the backend's listing is not valid XML: {}", err))
}

fn empty(status: StatusCode) -> Response {
    Response::builder()
        .status(status)
        .body(Body::empty())
        .expect("a status and an empty body always build")
}

fn document(body: String) -> Response {
    let mut response = Response::new(Body::from(body));
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/xml"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypted::index::{InMemoryObjectIndex, IndexedDelete, IndexedObject};
    use gateway_core::object_lock::Bypass;
    use gateway_core::sealed::{MasterKey, MASTER_KEY_BYTES};
    use gateway_core::types::{BucketLock, BucketMode};
    use gateway_crypto::ObjectLayout;
    use http::Request;
    use http_body_util::BodyExt as _;

    fn gateway() -> (VersioningGateway, Arc<InMemoryObjectIndex>) {
        let index = Arc::new(InMemoryObjectIndex::new());
        let ids = Arc::new(gateway_core::VersionIds::derive(&MasterKey::from_bytes(
            [3u8; MASTER_KEY_BYTES],
        )));
        (VersioningGateway::new(index.clone(), ids), index)
    }

    fn bucket(mode: BucketMode, lock: bool) -> Bucket {
        Bucket {
            id: "a0000000-0000-4000-8000-000000000004".into(),
            workspace_id: "ws-1".into(),
            name: "vault".into(),
            mode,
            back_storage_id: None,
            backend_bucket: None,
            created_at: "2026-12-01T00:00:00.000Z".into(),
            lock: BucketLock {
                enabled: lock,
                ..BucketLock::default()
            },
        }
    }

    fn parts(query: &str) -> Parts {
        Request::builder()
            .uri(format!("/vault?{}", query))
            .body(())
            .unwrap()
            .into_parts()
            .0
    }

    async fn body_of(response: Response) -> String {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    async fn serve(
        gateway: &VersioningGateway,
        bucket: &Bucket,
        operation: Operation,
        query: &str,
        body: &str,
    ) -> Result<Response, GatewayError> {
        let parts = parts(query);
        gateway
            .serve(VersionsRequest {
                parts: &parts,
                body: Body::from(body.to_string()),
                bucket,
                backend: None,
                operation,
            })
            .await
    }

    async fn store(index: &InMemoryObjectIndex, bucket: &str, key: &str, backend_key: &str) {
        index
            .put_object(
                bucket,
                &IndexedObject {
                    object_key: key.into(),
                    backend_key: backend_key.into(),
                    size: 7,
                    content_type: None,
                    etag: "\"abc\"".into(),
                    layout: ObjectLayout {
                        chunk_size: 1024,
                        parts: Vec::new(),
                    },
                    wrapped_dek: "dek".into(),
                    user_metadata: Default::default(),
                    last_modified: "2026-12-01T10:00:00.000Z".into(),
                },
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_lock_bucket_answers_versioning_enabled_and_a_plain_one_answers_empty() {
        let (gateway, _) = gateway();

        for (lock, expected) in [(true, true), (false, false)] {
            let bucket = bucket(BucketMode::Internal, lock);
            let response = serve(
                &gateway,
                &bucket,
                Operation::GetBucketVersioning,
                "versioning=",
                "",
            )
            .await
            .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = body_of(response).await;
            assert_eq!(
                body.contains("<Status>Enabled</Status>"),
                expected,
                "{body}"
            );
            assert!(body.contains("<VersioningConfiguration"), "{body}");
        }
    }

    #[tokio::test]
    async fn versioning_cannot_be_switched_on_a_lock_bucket_and_cannot_be_asked_for_elsewhere() {
        let (gateway, _) = gateway();
        const ENABLED: &str =
            "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
        const SUSPENDED: &str =
            "<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>";

        // The whole reason this verb is served at all: the backup tools call it to
        // *ensure* versioning before they configure locking, and a bucket already in that
        // state must not fail them.
        let vault = bucket(BucketMode::Internal, true);
        let ok = serve(
            &gateway,
            &vault,
            Operation::PutBucketVersioning,
            "versioning=",
            ENABLED,
        )
        .await
        .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);

        // Suspending it would unmake the lock's premise, and AWS's own answer is a 409.
        let err = serve(
            &gateway,
            &vault,
            Operation::PutBucketVersioning,
            "versioning=",
            SUSPENDED,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, GatewayError::InvalidBucketState(_)),
            "{err:?}"
        );
        assert!(
            err.to_string().contains("Object Lock configuration"),
            "{err}"
        );

        // On a bucket without locking the bucket decides before the body does: there is
        // no state to ask for, so even `Enabled` is told where versioning is set.
        let plain = bucket(BucketMode::Internal, false);
        for body in [ENABLED, SUSPENDED] {
            let err = serve(
                &gateway,
                &plain,
                Operation::PutBucketVersioning,
                "versioning=",
                body,
            )
            .await
            .unwrap_err();
            assert!(matches!(err, GatewayError::NotImplemented(_)), "{err:?}");
            assert!(err.to_string().contains("control plane"), "{err}");
        }
    }

    #[tokio::test]
    async fn an_encrypted_bucket_lists_one_version_per_key_from_its_index() {
        let (gateway, index) = gateway();
        let vault = bucket(BucketMode::ExternalEncrypted, true);
        store(&index, &vault.id, "2026/a.jpg", "__swarm_encrypted/1").await;
        store(&index, &vault.id, "2026/b.jpg", "__swarm_encrypted/2").await;

        let body = body_of(
            serve(
                &gateway,
                &vault,
                Operation::ListObjectVersions,
                "versions=",
                "",
            )
            .await
            .unwrap(),
        )
        .await;

        assert_eq!(body.matches("<Version>").count(), 2, "{body}");
        assert_eq!(body.matches("<IsLatest>true</IsLatest>").count(), 2);
        assert!(body.contains("<Key>2026/a.jpg</Key>"), "{body}");
        assert!(body.contains("<IsTruncated>false</IsTruncated>"));
        assert!(!body.contains("DeleteMarker"));

        // The ids are the ones the object verbs mint, which is what makes a listed id
        // usable: cache it, then re-GET by it.
        let minted = gateway
            .current_version_id(&vault, None, "2026/a.jpg", "2026/a.jpg")
            .await
            .unwrap()
            .unwrap();
        assert!(
            body.contains(&format!("<VersionId>{}</VersionId>", minted)),
            "{body}"
        );
    }

    #[tokio::test]
    async fn an_overwrite_retires_the_version_id_it_replaced() {
        let (gateway, index) = gateway();
        let vault = bucket(BucketMode::ExternalEncrypted, true);
        store(&index, &vault.id, "k", "__swarm_encrypted/1").await;

        let before = gateway
            .current_version_id(&vault, None, "k", "k")
            .await
            .unwrap()
            .unwrap();
        gateway
            .require_current_version(&vault, None, "k", "k", &before)
            .await
            .unwrap();

        // A fresh `backend_key` per upload is what makes the id change (§1.1) — the row
        // id would have survived this and handed two different sets of bytes one id.
        store(&index, &vault.id, "k", "__swarm_encrypted/2").await;
        let after = gateway
            .current_version_id(&vault, None, "k", "k")
            .await
            .unwrap()
            .unwrap();
        assert_ne!(after, before);

        let err = gateway
            .require_current_version(&vault, None, "k", "k", &before)
            .await
            .unwrap_err();
        assert!(matches!(err, GatewayError::NoSuchVersion), "{err:?}");
    }

    #[tokio::test]
    async fn a_bucket_without_locking_has_one_version_and_it_is_null() {
        let (gateway, index) = gateway();
        let plain = bucket(BucketMode::ExternalEncrypted, false);
        store(&index, &plain.id, "k", "__swarm_encrypted/1").await;

        let body = body_of(
            serve(
                &gateway,
                &plain,
                Operation::ListObjectVersions,
                "versions=",
                "",
            )
            .await
            .unwrap(),
        )
        .await;
        assert!(body.contains("<VersionId>null</VersionId>"), "{body}");

        // And `?versionId=null` is the one id such a bucket accepts, which is what AWS
        // reports for an object in a never-versioned bucket.
        gateway
            .require_current_version(&plain, None, "k", "k", "null")
            .await
            .unwrap();
        assert!(matches!(
            gateway
                .require_current_version(&plain, None, "k", "k", "something")
                .await,
            Err(GatewayError::NoSuchVersion)
        ));
    }

    #[tokio::test]
    async fn a_delimited_listing_resumes_past_the_run_a_marker_names() {
        let (gateway, index) = gateway();
        let vault = bucket(BucketMode::ExternalEncrypted, true);
        for key in ["tree/a/1", "tree/a/2", "tree/b/1", "tree/c"] {
            store(&index, &vault.id, key, &format!("__swarm_encrypted/{key}")).await;
        }

        let first = body_of(
            serve(
                &gateway,
                &vault,
                Operation::ListObjectVersions,
                "versions=&prefix=tree%2F&delimiter=%2F&max-keys=1",
                "",
            )
            .await
            .unwrap(),
        )
        .await;
        assert!(first.contains("<Prefix>tree/a/</Prefix>"), "{first}");
        assert!(first.contains("<IsTruncated>true</IsTruncated>"), "{first}");
        assert!(
            first.contains("<NextKeyMarker>tree/a/</NextKeyMarker>"),
            "{first}"
        );

        // The marker is the run's own prefix, so the next page has to step over the run
        // rather than roll it up again — without that the listing never terminates.
        let second = body_of(
            serve(
                &gateway,
                &vault,
                Operation::ListObjectVersions,
                "versions=&prefix=tree%2F&delimiter=%2F&max-keys=1&key-marker=tree%2Fa%2F",
                "",
            )
            .await
            .unwrap(),
        )
        .await;
        assert!(second.contains("<Prefix>tree/b/</Prefix>"), "{second}");
        // The marker is echoed back, but the run it names is not reported again.
        assert!(
            !second.contains("<CommonPrefixes><Prefix>tree/a/</Prefix>"),
            "{second}"
        );
        assert!(!second.contains("<Key>tree/a/"), "{second}");
    }

    #[tokio::test]
    async fn a_listing_of_nothing_is_not_truncated() {
        // A truncated empty page carries no marker to resume after, so a client paging
        // through it never terminates. `max-keys=0` is the one request that can produce
        // one, and it asked for nothing.
        let (gateway, index) = gateway();
        let vault = bucket(BucketMode::ExternalEncrypted, true);
        store(&index, &vault.id, "a", "__swarm_encrypted/1").await;

        let body = body_of(
            serve(
                &gateway,
                &vault,
                Operation::ListObjectVersions,
                "versions=&max-keys=0",
                "",
            )
            .await
            .unwrap(),
        )
        .await;
        assert!(body.contains("<IsTruncated>false</IsTruncated>"), "{body}");
        assert!(!body.contains("<Version>"), "{body}");
        assert!(!body.contains("NextKeyMarker"), "{body}");
    }

    #[tokio::test]
    async fn a_version_id_marker_resumes_from_the_same_place_key_marker_alone_names() {
        let (gateway, index) = gateway();
        let vault = bucket(BucketMode::ExternalEncrypted, true);
        for key in ["a", "b", "c"] {
            store(&index, &vault.id, key, &format!("__swarm_encrypted/{key}")).await;
        }

        // ADR-002 §2: a key has exactly one version, so "after this version of a" and
        // "after a" are the same position — and the marker is echoed back either way.
        for query in [
            "versions=&key-marker=a",
            "versions=&key-marker=a&version-id-marker=whatever",
        ] {
            let body = body_of(
                serve(&gateway, &vault, Operation::ListObjectVersions, query, "")
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(body.matches("<Version>").count(), 2, "{query}: {body}");
            assert!(body.contains("<Key>b</Key>"), "{query}: {body}");
            assert!(!body.contains("<Key>a</Key>"), "{query}: {body}");
            assert!(body.contains("<KeyMarker>a</KeyMarker>"), "{query}: {body}");
        }
    }

    #[test]
    fn a_backend_listing_is_read_with_its_keys_decoded() {
        // Requested with `encoding-type=url`, so a key XML cannot carry survives the hop
        // — and the version id is minted over the real name, not the encoded one.
        let body = br#"<?xml version="1.0" encoding="UTF-8"?>
            <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
              <Name>bkt</Name>
              <IsTruncated>true</IsTruncated>
              <EncodingType>url</EncodingType>
              <Contents>
                <Key>2026%2F%D0%BA%D0%BB%D1%8E%D1%87.pdf</Key>
                <LastModified>2026-12-01T10:17:32.000Z</LastModified>
                <ETag>&quot;d41d8cd98f00b204e9800998ecf8427e&quot;</ETag>
                <Size>51234</Size>
              </Contents>
              <CommonPrefixes><Prefix>2026%2Fnested%2F</Prefix></CommonPrefixes>
            </ListBucketResult>"#;

        let page = parse_list_bucket_result(body).unwrap();
        assert!(page.is_truncated);
        assert_eq!(page.common_prefixes, vec!["2026/nested/".to_string()]);
        assert_eq!(
            page.contents,
            vec![ListedObject {
                key: "2026/ключ.pdf".into(),
                last_modified: "2026-12-01T10:17:32.000Z".into(),
                etag: "\"d41d8cd98f00b204e9800998ecf8427e\"".into(),
                size: 51234,
            }]
        );
    }

    #[test]
    fn a_backend_answer_that_is_not_a_listing_is_an_error_rather_than_an_empty_page() {
        assert!(matches!(
            parse_list_bucket_result(b"<ListBucketResult"),
            Err(GatewayError::Backend(_))
        ));
        // An empty but well-formed document is an empty bucket, which is not an error.
        assert_eq!(
            parse_list_bucket_result(b"<ListBucketResult/>").unwrap(),
            ListedPage::default()
        );
    }

    #[test]
    fn an_absent_or_matching_if_match_admits_the_verified_etag() {
        // A version-qualified read replaces `If-Match` with the ETag the id was verified
        // against. Replacing a client's own list with one entry is equivalent only when
        // that entry is in it — otherwise the request cannot succeed and the caller must
        // say so rather than quietly loosen the condition.
        assert!(if_match_admits(None, "\"abc\""));
        assert!(if_match_admits(Some("*"), "\"abc\""));
        assert!(if_match_admits(Some("\"abc\""), "\"abc\""));
        assert!(if_match_admits(Some("\"x\", \"abc\" , \"y\""), "\"abc\""));
        // Weak and strong forms of one entity-tag name the same object.
        assert!(if_match_admits(Some("W/\"abc\""), "\"abc\""));
        assert!(if_match_admits(Some("\"abc\""), "W/\"abc\""));

        assert!(!if_match_admits(Some("\"other\""), "\"abc\""));
        assert!(!if_match_admits(Some("\"x\", \"y\""), "\"abc\""));
        assert!(!if_match_admits(Some(""), "\"abc\""));
    }

    #[tokio::test]
    async fn an_overwrite_between_the_check_and_the_delete_deletes_nothing() {
        // The expensive case ADR-002 §1.1 forbids, on the mode that can close it: a backup
        // tool prunes by stored version id while a rewrite of the same key lands. Without
        // the comparison *inside* the delete's own transaction, the prune destroys the
        // bytes the rewrite just wrote.
        let index = InMemoryObjectIndex::new();
        store(&index, "bkt", "k", "__swarm_encrypted/1").await;

        // The rewrite lands: same key, new ciphertext under a new backend key.
        store(&index, "bkt", "k", "__swarm_encrypted/2").await;

        assert_eq!(
            index
                .delete_object_if_unlocked(
                    "bkt",
                    "k",
                    Some("__swarm_encrypted/1"),
                    Bypass::default(),
                    0
                )
                .await
                .unwrap(),
            IndexedDelete::VersionMismatch
        );
        // And the object the rewrite wrote is still there.
        assert_eq!(
            index
                .get_object("bkt", "k")
                .await
                .unwrap()
                .unwrap()
                .backend_key,
            "__swarm_encrypted/2"
        );

        // The id that does name the current version deletes it, and a delete that names no
        // version at all is unchanged.
        assert_eq!(
            index
                .delete_object_if_unlocked(
                    "bkt",
                    "k",
                    Some("__swarm_encrypted/2"),
                    Bypass::default(),
                    0
                )
                .await
                .unwrap(),
            IndexedDelete::Deleted(Some("__swarm_encrypted/2".into()))
        );
    }

    #[test]
    fn a_marker_is_only_a_run_to_step_over_when_the_query_would_roll_it_up() {
        let delimited = VersionsEcho {
            prefix: "tree/".into(),
            delimiter: Some("/".into()),
            ..VersionsEcho::default()
        };
        assert_eq!(
            common_prefix_of(&delimited, "tree/a/1").as_deref(),
            Some("tree/a/")
        );
        // The prefix itself is not a run under itself, so a marker equal to it resumes
        // ordinarily rather than skipping the whole listing.
        assert_eq!(common_prefix_of(&delimited, "tree/a").as_deref(), None);
        // And without a delimiter nothing rolls up at all.
        assert_eq!(
            common_prefix_of(
                &VersionsEcho {
                    prefix: "tree/".into(),
                    ..VersionsEcho::default()
                },
                "tree/a/1"
            ),
            None
        );
    }
}
