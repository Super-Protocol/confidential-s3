//! The single-version compatibility surface of ADR-002 §1: what a `VersionId` is, and
//! the two documents the versioning family speaks.
//!
//! A lock-enabled bucket presents itself as **a versioned bucket holding exactly one
//! version per key** (D1). Nothing here is a claim about data this deployment does not
//! hold; it is the honest projection of a single-version store into S3's versioned
//! vocabulary, and it exists because AWS defines Object Lock on versions and requires
//! versioning on the bucket — so `object-lock: Enabled` beside `versioning: not enabled`
//! is a combination no real S3 emits, and backup and compliance tools check versioning
//! first.
//!
//! The projection code is the same for a bucket without locking, which is why
//! `GET ?versioning` and `GET ?versions` are served on **every** bucket: an empty
//! `<VersioningConfiguration/>` and a `VersionId` of `null` are exactly what AWS answers
//! for a bucket where versioning was never enabled, and are strictly more accurate than
//! the `501` that preceded them.
//!
//! `ListObjectVersions` itself lives in `gateway-proxy::versions`, next to the two
//! listings it projects — the backend's for `internal` and `external`, the object index's
//! for `external_encrypted`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use quick_xml::events::Event;
use quick_xml::Reader;
use sha2::Sha256;

use crate::error::GatewayError;
use crate::sealed::MasterKey;
use crate::xml::escape;

const XML_DECL: &str = r#"<?xml version="1.0" encoding="UTF-8"?>"#;
const S3_NS: &str = r#" xmlns="http://s3.amazonaws.com/doc/2006-03-01/""#;

/// The version id of an object in a bucket that is not lock-enabled — AWS's own literal
/// for an object in a never-versioned bucket. Reserved: a minted id is never this.
pub const NULL_VERSION_ID: &str = "null";

/// ADR-002 §5: the version id of the object a response is about.
pub const HEADER_VERSION_ID: &str = "x-amz-version-id";

/// The HKDF label the version-id MAC key is derived under (ADR-002 §1.1).
const VERSION_ID_INFO: &str = "confidential-s3/object-version-id/v1";

/// 23 bytes of the MAC, which base64url-encodes to 31 characters; [`VERSION_ID_PREFIX`]
/// makes up the 32 §1.1 fixes.
const VERSION_ID_BYTES: usize = 23;

/// The first character of every version id.
///
/// Not a parseable field — a version id is opaque by contract (ADR-002 §1.1) and this is
/// a constant. It exists so that an id can never *begin* with `-`, which base64url
/// produces for about one id in sixty-four and which every command-line client reads as
/// the start of a flag: `aws s3api head-object --version-id -Gyo08HE…` fails with
/// `expected one argument`, and a version id a customer's tooling cannot pass on a command
/// line is exactly the "looks broken rather than reduced" failure this surface exists to
/// avoid. §1.1 leaves the formula to the implementation as long as the two contractual
/// properties hold, and both do: 184 bits of MAC still address exactly the bytes they were
/// minted for, and nothing here is parseable.
const VERSION_ID_PREFIX: char = 'v';

/// Why `PUT /{bucket}?versioning` is refused on a bucket without locking (ADR-002 §1).
///
/// Versioning here is a consequence of the bucket's object-lock flag, not a thing a
/// client toggles, so this names where it *is* set rather than saying "not supported":
/// a client that reads the two takes different actions.
pub const VERSIONING_IS_NOT_A_CLIENT_SETTING: &str =
    "versioning follows object lock on this deployment and both are set when the bucket \
     is created, by the Confidential S3 control plane";

/// AWS's own wording for suspending versioning on a bucket with Object Lock on, so a
/// client matching on the message still matches.
pub const VERSIONING_CANNOT_BE_SUSPENDED: &str =
    "An Object Lock configuration is present on this bucket, so the versioning state \
     cannot be changed.";

/// The message of a `404 NoSuchVersion`. AWS's, trailing full stop included.
pub const NO_SUCH_VERSION: &str = "The specified version does not exist.";

/// The key the object version ids of one deployment are minted under.
///
/// Keyed rather than a bare hash so that holding a version id does not let its holder
/// confirm a guessed `(bucket, key, ETag)` offline; derived from the app master key
/// (ADR-001 §5) so it is stable across restarts and across replicas of one deployment,
/// and differs between two deployments over the same backend.
#[derive(Clone)]
pub struct VersionIds([u8; 32]);

impl std::fmt::Debug for VersionIds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VersionIds(<redacted>)")
    }
}

impl VersionIds {
    /// Derive the MAC key from the app master key. One HKDF label, so it never leaves the
    /// confidential environment and is not a new secret to manage.
    pub fn derive(master: &MasterKey) -> Self {
        Self(master.derive_subkey(VERSION_ID_INFO))
    }

    /// The version id of the bytes `discriminator` identifies.
    ///
    /// `discriminator` is the `backend_key` for an `external_encrypted` bucket and the
    /// ETag for the two plaintext modes (ADR-002 §1.1), because what is replaced on a
    /// write differs by mode. The `encrypted_objects` row id would have been the obvious
    /// candidate and is the wrong one: its upsert does not touch the primary key, so the
    /// row id survives an overwrite and would hand two different sets of bytes one
    /// version id.
    ///
    /// The two properties that *are* the contract, whatever the formula: a version id
    /// never addresses different bytes than it did when it was minted, and it is opaque.
    pub fn mint(&self, bucket_id: &str, object_key: &str, discriminator: &str) -> String {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC accepts a key of any length");
        // NUL-separated so that no two different triples share one preimage — without it
        // ("a", "bc") and ("ab", "c") would mint the same id.
        mac.update(bucket_id.as_bytes());
        mac.update(&[0]);
        mac.update(object_key.as_bytes());
        mac.update(&[0]);
        mac.update(discriminator.as_bytes());
        let mut id = String::with_capacity(32);
        id.push(VERSION_ID_PREFIX);
        URL_SAFE_NO_PAD.encode_string(&mac.finalize().into_bytes()[..VERSION_ID_BYTES], &mut id);
        id
    }
}

/// What a `PUT /{bucket}?versioning` body asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersioningStatus {
    Enabled,
    Suspended,
}

/// `GET /{bucket}?versioning`.
///
/// `Enabled` for a lock-enabled bucket; for any other bucket the empty document AWS
/// returns for a bucket where versioning was never enabled.
pub fn versioning_configuration(enabled: bool) -> String {
    if !enabled {
        return format!("{}<VersioningConfiguration{}/>", XML_DECL, S3_NS);
    }
    format!(
        "{}<VersioningConfiguration{}><Status>Enabled</Status></VersioningConfiguration>",
        XML_DECL, S3_NS
    )
}

/// Parse a `PUT /{bucket}?versioning` body.
///
/// `MfaDelete` is read and ignored: this deployment has no MFA-delete to configure, and
/// the element arriving alongside a `Status` the bucket is already in must not turn an
/// idempotent request into an error.
pub fn parse_versioning_configuration(body: &[u8]) -> Result<VersioningStatus, GatewayError> {
    let mut status: Option<String> = None;
    let mut path: Vec<String> = Vec::new();
    let mut reader = Reader::from_reader(body);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf).map_err(malformed)? {
            Event::Start(element) => path.push(local_name(element.name().as_ref())),
            Event::End(_) => {
                path.pop();
            }
            Event::Text(text) => {
                let value = text.unescape().map_err(malformed)?.into_owned();
                if let [root, field] = path.as_slice() {
                    if root == "VersioningConfiguration" && field == "Status" {
                        status = Some(value.trim().to_string());
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }

    match status.as_deref() {
        Some("Enabled") => Ok(VersioningStatus::Enabled),
        Some("Suspended") => Ok(VersioningStatus::Suspended),
        // A value outside the enum is `InvalidArgument` naming what was permitted, which
        // is ADR-002 §7's rule for every such value: the caller can act on it.
        Some(other) => Err(GatewayError::InvalidArgument(format!(
            "Status must be 'Enabled' or 'Suspended', not '{}'",
            other
        ))),
        None => Err(GatewayError::MalformedXml(
            "a VersioningConfiguration must carry a Status".into(),
        )),
    }
}

/// `<ns:Status>` and `<Status>` are the same element as far as these documents go.
fn local_name(name: &[u8]) -> String {
    let name = String::from_utf8_lossy(name);
    name.rsplit(':').next().unwrap_or(&name).to_string()
}

fn malformed(err: impl std::fmt::Display) -> GatewayError {
    GatewayError::MalformedXml(format!("the request body is not valid XML: {}", err))
}

/// One entry of a `ListObjectVersions` response: the single version of one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionEntry {
    pub key: String,
    /// The id from [`VersionIds::mint`], or [`NULL_VERSION_ID`] on a bucket without
    /// locking.
    pub version_id: String,
    pub last_modified: String,
    /// Quoted, as S3 renders it.
    pub etag: String,
    pub size: u64,
}

/// Escape a key for a listing, percent-encoding it first when the client asked.
pub fn render_key(key: &str, url_encoded: bool) -> String {
    if url_encoded {
        escape(&urlencoding::encode(key))
    } else {
        escape(key)
    }
}

/// What a `ListObjectVersions` response says about where it stopped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionsPage {
    pub versions: Vec<VersionEntry>,
    pub common_prefixes: Vec<String>,
    pub is_truncated: bool,
    /// The key to resume after. Present exactly when `is_truncated`.
    pub next_key_marker: Option<String>,
    /// The version id of the last version reported, when the page ended on one.
    pub next_version_id_marker: Option<String>,
}

/// The request, as it arrived, so the response can echo it back the way S3 does.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionsEcho {
    pub bucket: String,
    pub prefix: String,
    pub delimiter: Option<String>,
    pub key_marker: Option<String>,
    pub version_id_marker: Option<String>,
    pub max_keys: usize,
    pub url_encoded: bool,
}

/// `GET /{bucket}?versions` — one `<Version>` per key, `IsLatest: true`, and never a
/// `<DeleteMarker>`: there is exactly one version of a key here, so there is nothing a
/// marker could be hiding (ADR-002 §1.2).
pub fn list_versions_result(echo: &VersionsEcho, page: &VersionsPage) -> String {
    let encoded = echo.url_encoded;
    let mut out = String::with_capacity(512 + page.versions.len() * 220);
    out.push_str(XML_DECL);
    out.push_str("<ListVersionsResult");
    out.push_str(S3_NS);
    out.push('>');

    element(&mut out, "Name", &escape(&echo.bucket));
    element(&mut out, "Prefix", &render_key(&echo.prefix, encoded));
    element(
        &mut out,
        "KeyMarker",
        &render_key(echo.key_marker.as_deref().unwrap_or(""), encoded),
    );
    element(
        &mut out,
        "VersionIdMarker",
        &escape(echo.version_id_marker.as_deref().unwrap_or("")),
    );
    if page.is_truncated {
        element(
            &mut out,
            "NextKeyMarker",
            &render_key(page.next_key_marker.as_deref().unwrap_or(""), encoded),
        );
        if let Some(marker) = &page.next_version_id_marker {
            element(&mut out, "NextVersionIdMarker", &escape(marker));
        }
    }
    element(&mut out, "MaxKeys", &echo.max_keys.to_string());
    if let Some(delimiter) = &echo.delimiter {
        element(&mut out, "Delimiter", &render_key(delimiter, encoded));
    }
    if encoded {
        element(&mut out, "EncodingType", "url");
    }
    element(
        &mut out,
        "IsTruncated",
        if page.is_truncated { "true" } else { "false" },
    );

    for version in &page.versions {
        out.push_str("<Version>");
        element(&mut out, "Key", &render_key(&version.key, encoded));
        element(&mut out, "VersionId", &escape(&version.version_id));
        element(&mut out, "IsLatest", "true");
        element(&mut out, "LastModified", &escape(&version.last_modified));
        element(&mut out, "ETag", &escape(&version.etag));
        element(&mut out, "Size", &version.size.to_string());
        element(&mut out, "StorageClass", "STANDARD");
        out.push_str("</Version>");
    }

    for prefix in &page.common_prefixes {
        out.push_str("<CommonPrefixes>");
        element(&mut out, "Prefix", &render_key(prefix, encoded));
        out.push_str("</CommonPrefixes>");
    }

    out.push_str("</ListVersionsResult>");
    out
}

fn element(out: &mut String, name: &str, value: &str) {
    out.push('<');
    out.push_str(name);
    out.push('>');
    out.push_str(value);
    out.push_str("</");
    out.push_str(name);
    out.push('>');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sealed::MASTER_KEY_BYTES;

    fn ids(byte: u8) -> VersionIds {
        VersionIds::derive(&MasterKey::from_bytes([byte; MASTER_KEY_BYTES]))
    }

    #[test]
    fn a_version_id_is_thirty_two_url_safe_characters_and_never_starts_with_a_dash() {
        let ids = ids(7);
        // The leading-character assertion is a guard on [`VERSION_ID_PREFIX`], not a
        // statistical one: it fails the moment someone drops the prefix and lets base64url
        // start an id with `-`, which it does for about one id in sixty-four and which
        // every command-line client reads as the start of a flag —
        // `aws s3api head-object --version-id -Gyo08HE…` answers "expected one argument".
        for n in 0..8 {
            let id = ids.mint("bucket-1", &format!("2026/{n}.jpg"), "\"d41d8cd9\"");
            assert_eq!(id.len(), 32, "{id}");
            assert!(
                id.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                "{id}"
            );
            assert!(
                id.starts_with(|c: char| c.is_ascii_alphanumeric()),
                "{id} would be read as a flag"
            );
            // Opaque by contract, and `null` is reserved for the unversioned presentation.
            assert_ne!(id, NULL_VERSION_ID);
        }
    }

    #[test]
    fn a_version_id_is_stable_for_one_set_of_bytes_and_changes_with_them() {
        let ids = ids(7);
        let before = ids.mint("b", "k", "etag-1");
        assert_eq!(ids.mint("b", "k", "etag-1"), before);
        // The whole of the §1.1 contract: a new discriminator is a new id, so the old one
        // stops addressing anything.
        assert_ne!(ids.mint("b", "k", "etag-2"), before);
        assert_ne!(ids.mint("b", "other", "etag-1"), before);
        assert_ne!(ids.mint("other", "k", "etag-1"), before);
    }

    #[test]
    fn two_deployments_over_one_backend_mint_different_ids() {
        // The key is derived from the app master key, so the same bucket and key on two
        // deployments never collide — which is what keeps a version id from leaking that
        // two deployments share a backend.
        assert_ne!(ids(7).mint("b", "k", "e"), ids(8).mint("b", "k", "e"));
    }

    #[test]
    fn the_separator_keeps_adjacent_fields_from_running_together() {
        // Without the NUL bytes these two triples would share a preimage and so an id.
        let ids = ids(7);
        assert_ne!(ids.mint("a", "bc", "d"), ids.mint("ab", "c", "d"));
        assert_ne!(ids.mint("a", "b", "cd"), ids.mint("a", "bc", "d"));
    }

    #[test]
    fn the_mac_key_never_prints() {
        assert_eq!(format!("{:?}", ids(7)), "VersionIds(<redacted>)");
    }

    #[test]
    fn a_lock_bucket_reports_versioning_enabled_and_any_other_reports_nothing() {
        let enabled = versioning_configuration(true);
        assert!(enabled.contains("<Status>Enabled</Status>"));
        assert!(enabled.contains("http://s3.amazonaws.com/doc/2006-03-01/"));

        // AWS's answer for a bucket where versioning was never enabled: an empty
        // document, not an absent one and not a `501`.
        let plain = versioning_configuration(false);
        assert!(plain.contains("<VersioningConfiguration"));
        assert!(!plain.contains("<Status>"));
    }

    #[test]
    fn a_versioning_body_yields_its_status_and_tolerates_what_we_do_not_model() {
        for (body, expected) in [
            (
                r#"<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>"#,
                VersioningStatus::Enabled,
            ),
            (
                "<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>",
                VersioningStatus::Suspended,
            ),
            // MfaDelete is read and ignored rather than refused: it must not turn the
            // idempotent `Enabled` the backup tools send into an error.
            (
                "<VersioningConfiguration><MfaDelete>Disabled</MfaDelete><Status>Enabled</Status></VersioningConfiguration>",
                VersioningStatus::Enabled,
            ),
        ] {
            assert_eq!(
                parse_versioning_configuration(body.as_bytes()).unwrap(),
                expected,
                "{body}"
            );
        }
    }

    #[test]
    fn a_status_outside_the_enum_names_what_was_permitted_and_a_missing_one_does_not() {
        // ADR-002 §7's split: a wrong *value* is `InvalidArgument` and says which values
        // exist, because the caller can act on it; a body that is not the document at all
        // is `MalformedXML`.
        let err = parse_versioning_configuration(
            b"<VersioningConfiguration><Status>enabled</Status></VersioningConfiguration>",
        )
        .unwrap_err();
        assert!(matches!(err, GatewayError::InvalidArgument(_)), "{err:?}");
        assert!(err.to_string().contains("Suspended"), "{err}");

        for body in [
            &b"<VersioningConfiguration/>"[..],
            &b"<VersioningConfiguration"[..],
            &b""[..],
        ] {
            assert!(
                matches!(
                    parse_versioning_configuration(body),
                    Err(GatewayError::MalformedXml(_))
                ),
                "{:?}",
                String::from_utf8_lossy(body)
            );
        }
    }

    fn echo() -> VersionsEcho {
        VersionsEcho {
            bucket: "photos".into(),
            prefix: "2026/".into(),
            delimiter: None,
            key_marker: None,
            version_id_marker: None,
            max_keys: 1000,
            url_encoded: false,
        }
    }

    fn version(key: &str, version_id: &str) -> VersionEntry {
        VersionEntry {
            key: key.into(),
            version_id: version_id.into(),
            last_modified: "2026-12-01T10:17:32.000Z".into(),
            etag: "\"d41d8cd98f00b204e9800998ecf8427e\"".into(),
            size: 51234,
        }
    }

    #[test]
    fn a_listing_reports_one_latest_version_per_key_and_never_a_delete_marker() {
        let page = VersionsPage {
            versions: vec![version("2026/a.jpg", "r9Qh2v1pL0sYc8KmTbN4wXeZ")],
            ..Default::default()
        };
        let doc = list_versions_result(&echo(), &page);

        assert!(doc.contains("<Name>photos</Name>"));
        assert!(doc.contains("<Key>2026/a.jpg</Key>"));
        assert!(doc.contains("<VersionId>r9Qh2v1pL0sYc8KmTbN4wXeZ</VersionId>"));
        assert!(doc.contains("<IsLatest>true</IsLatest>"));
        assert!(doc.contains("<Size>51234</Size>"));
        assert!(doc.contains("<StorageClass>STANDARD</StorageClass>"));
        assert!(doc.contains("<IsTruncated>false</IsTruncated>"));
        // An empty marker element rather than an absent one, as S3 renders it.
        assert!(doc.contains("<KeyMarker></KeyMarker>"));
        assert!(doc.contains("<VersionIdMarker></VersionIdMarker>"));
        // D1: no marker is ever emitted, because there is no version to hide behind one.
        assert!(!doc.contains("DeleteMarker"));
        assert!(!doc.contains("NextKeyMarker"));
    }

    #[test]
    fn a_truncated_listing_names_where_to_resume() {
        let page = VersionsPage {
            versions: vec![version("2026/a.jpg", "vid-1")],
            common_prefixes: vec!["2026/nested/".into()],
            is_truncated: true,
            next_key_marker: Some("2026/nested/".into()),
            next_version_id_marker: None,
        };
        let doc = list_versions_result(&echo(), &page);
        assert!(doc.contains("<IsTruncated>true</IsTruncated>"));
        assert!(doc.contains("<NextKeyMarker>2026/nested/</NextKeyMarker>"));
        assert!(doc.contains("<CommonPrefixes><Prefix>2026/nested/</Prefix></CommonPrefixes>"));
        assert!(!doc.contains("NextVersionIdMarker"));
    }

    #[test]
    fn keys_are_percent_encoded_when_the_client_asks_and_never_break_the_document() {
        let encoded = VersionsEcho {
            prefix: String::new(),
            url_encoded: true,
            ..echo()
        };
        let page = VersionsPage {
            versions: vec![version("отчёт q3.pdf", "vid")],
            ..Default::default()
        };
        let doc = list_versions_result(&encoded, &page);
        assert!(doc.contains("<EncodingType>url</EncodingType>"));
        assert!(!doc.contains("отчёт"));

        // And without the encoding, markup in a key still cannot escape its element.
        let page = VersionsPage {
            versions: vec![version("</Key><Evil>", "vid")],
            ..Default::default()
        };
        let doc = list_versions_result(&echo(), &page);
        assert!(!doc.contains("<Evil>"));
        assert!(doc.contains("&lt;/Key&gt;"));
    }
}
