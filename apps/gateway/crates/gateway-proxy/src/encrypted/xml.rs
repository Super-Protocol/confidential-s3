//! The S3 XML the encrypted path has to speak for itself.
//!
//! Internal and external buckets never needed this: their requests are forwarded and the
//! backend answers in S3's own words. An encrypted bucket has no such backend to ask —
//! the object names are ciphertext there and the listing lives in the index — so every
//! document the v1 subset returns for a listing or a multipart upload is built here, and
//! the two that arrive as request bodies are parsed here.
//!
//! Built by hand, like `gateway_core::xml`: these documents are fixed by the S3 API and
//! a serialization framework would be more machinery than they are worth. Parsing is
//! quick-xml, because a client's body is untrusted input and hand-rolling that is how
//! parsers get holes.

use quick_xml::events::Event;
use quick_xml::Reader;

use gateway_core::xml::escape;
use gateway_core::GatewayError;

use super::index::{IndexedPart, IndexedUpload, ListPage, ListQuery};

const XML_DECL: &str = r#"<?xml version="1.0" encoding="UTF-8"?>"#;
const S3_NS: &str = r#" xmlns="http://s3.amazonaws.com/doc/2006-03-01/""#;

/// How keys are rendered in a listing. S3 lets the client ask for percent-encoding so
/// that keys containing characters XML cannot carry survive the round trip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEncoding {
    None,
    Url,
}

impl KeyEncoding {
    pub fn from_query(value: Option<&str>) -> Self {
        match value {
            Some(v) if v.eq_ignore_ascii_case("url") => Self::Url,
            _ => Self::None,
        }
    }

    fn render(&self, key: &str) -> String {
        match self {
            Self::None => escape(key),
            Self::Url => escape(&urlencoding::encode(key)),
        }
    }
}

/// `ListObjectsV2`, answered from the index.
pub fn list_objects_v2(
    bucket: &str,
    query: &ListQuery,
    page: &ListPage,
    encoding: KeyEncoding,
    continuation_token: Option<&str>,
) -> String {
    let mut out = String::with_capacity(512 + page.objects.len() * 200);
    out.push_str(XML_DECL);
    out.push_str("<ListBucketResult");
    out.push_str(S3_NS);
    out.push('>');

    element(&mut out, "Name", &escape(bucket));
    element(&mut out, "Prefix", &encoding.render(&query.prefix));
    element(
        &mut out,
        "KeyCount",
        &(page.objects.len() + page.common_prefixes.len()).to_string(),
    );
    element(&mut out, "MaxKeys", &query.max_keys.to_string());
    if let Some(delimiter) = &query.delimiter {
        element(&mut out, "Delimiter", &encoding.render(delimiter));
    }
    if encoding == KeyEncoding::Url {
        element(&mut out, "EncodingType", "url");
    }
    element(
        &mut out,
        "IsTruncated",
        if page.is_truncated { "true" } else { "false" },
    );
    if let Some(token) = continuation_token {
        element(&mut out, "ContinuationToken", &escape(token));
    }
    if let Some(next) = &page.next {
        element(
            &mut out,
            "NextContinuationToken",
            &escape(&encode_cursor(next)),
        );
    }

    for object in &page.objects {
        out.push_str("<Contents>");
        element(&mut out, "Key", &encoding.render(&object.key));
        element(&mut out, "LastModified", &escape(&object.last_modified));
        element(&mut out, "ETag", &escape(&object.etag));
        element(&mut out, "Size", &object.size.to_string());
        element(&mut out, "StorageClass", "STANDARD");
        out.push_str("</Contents>");
    }

    for prefix in &page.common_prefixes {
        out.push_str("<CommonPrefixes>");
        element(&mut out, "Prefix", &encoding.render(prefix));
        out.push_str("</CommonPrefixes>");
    }

    out.push_str("</ListBucketResult>");
    out
}

/// The opaque `NextContinuationToken`. Opaque to the client, not encrypted: it carries
/// only a key the client just saw in the same response.
pub fn encode_cursor(cursor: &super::index::ListCursor) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    URL_SAFE_NO_PAD.encode(format!(
        "{}{}",
        if cursor.skip_prefix { "p:" } else { "k:" },
        cursor.key
    ))
}

/// Read back a token this gateway issued. A token it did not issue is refused rather
/// than guessed at: resuming from the wrong place would silently skip objects.
pub fn decode_cursor(token: &str) -> Result<super::index::ListCursor, GatewayError> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    let decoded = URL_SAFE_NO_PAD
        .decode(token)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .ok_or_else(invalid_token)?;

    match decoded.split_at_checked(2) {
        Some(("p:", key)) => Ok(super::index::ListCursor {
            key: key.to_string(),
            skip_prefix: true,
        }),
        Some(("k:", key)) => Ok(super::index::ListCursor {
            key: key.to_string(),
            skip_prefix: false,
        }),
        _ => Err(invalid_token()),
    }
}

fn invalid_token() -> GatewayError {
    GatewayError::InvalidRequest("the continuation token is not one this endpoint issued".into())
}

/// `CreateMultipartUpload`.
pub fn initiate_multipart_upload(bucket: &str, key: &str, upload_id: &str) -> String {
    let mut out = String::new();
    out.push_str(XML_DECL);
    out.push_str("<InitiateMultipartUploadResult");
    out.push_str(S3_NS);
    out.push('>');
    element(&mut out, "Bucket", &escape(bucket));
    element(&mut out, "Key", &escape(key));
    element(&mut out, "UploadId", &escape(upload_id));
    out.push_str("</InitiateMultipartUploadResult>");
    out
}

/// `CompleteMultipartUpload`.
pub fn complete_multipart_upload(location: &str, bucket: &str, key: &str, etag: &str) -> String {
    let mut out = String::new();
    out.push_str(XML_DECL);
    out.push_str("<CompleteMultipartUploadResult");
    out.push_str(S3_NS);
    out.push('>');
    element(&mut out, "Location", &escape(location));
    element(&mut out, "Bucket", &escape(bucket));
    element(&mut out, "Key", &escape(key));
    element(&mut out, "ETag", &escape(etag));
    out.push_str("</CompleteMultipartUploadResult>");
    out
}

/// `ListParts`.
pub fn list_parts(bucket: &str, key: &str, upload_id: &str, parts: &[IndexedPart]) -> String {
    let mut out = String::new();
    out.push_str(XML_DECL);
    out.push_str("<ListPartsResult");
    out.push_str(S3_NS);
    out.push('>');
    element(&mut out, "Bucket", &escape(bucket));
    element(&mut out, "Key", &escape(key));
    element(&mut out, "UploadId", &escape(upload_id));
    element(&mut out, "StorageClass", "STANDARD");
    element(&mut out, "PartNumberMarker", "0");
    element(&mut out, "MaxParts", "1000");
    element(&mut out, "IsTruncated", "false");
    for part in parts {
        out.push_str("<Part>");
        element(&mut out, "PartNumber", &part.part_number.to_string());
        element(&mut out, "LastModified", &escape(&part.created_at));
        element(&mut out, "ETag", &escape(&part.etag));
        // The plaintext size, like every other size an encrypted bucket reports.
        element(&mut out, "Size", &part.plain_size.to_string());
        out.push_str("</Part>");
    }
    out.push_str("</ListPartsResult>");
    out
}

/// `ListMultipartUploads`.
pub fn list_multipart_uploads(
    bucket: &str,
    prefix: &str,
    delimiter: Option<&str>,
    uploads: &[IndexedUpload],
    is_truncated: bool,
) -> String {
    let mut out = String::new();
    out.push_str(XML_DECL);
    out.push_str("<ListMultipartUploadsResult");
    out.push_str(S3_NS);
    out.push('>');
    element(&mut out, "Bucket", &escape(bucket));
    element(&mut out, "Prefix", &escape(prefix));
    if let Some(delimiter) = delimiter {
        element(&mut out, "Delimiter", &escape(delimiter));
    }
    element(&mut out, "MaxUploads", "1000");
    element(
        &mut out,
        "IsTruncated",
        if is_truncated { "true" } else { "false" },
    );
    for upload in uploads {
        out.push_str("<Upload>");
        element(&mut out, "Key", &escape(&upload.object_key));
        element(&mut out, "UploadId", &escape(&upload.id));
        element(&mut out, "StorageClass", "STANDARD");
        element(&mut out, "Initiated", &escape(&upload.created_at));
        out.push_str("</Upload>");
    }
    out.push_str("</ListMultipartUploadsResult>");
    out
}

/// One outcome of a `DeleteObjects`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeleteOutcome {
    Deleted(String),
    Failed {
        key: String,
        code: &'static str,
        message: String,
    },
}

/// `DeleteObjects`. In quiet mode S3 reports only the failures.
pub fn delete_result(outcomes: &[DeleteOutcome], quiet: bool) -> String {
    let mut out = String::new();
    out.push_str(XML_DECL);
    out.push_str("<DeleteResult");
    out.push_str(S3_NS);
    out.push('>');
    for outcome in outcomes {
        match outcome {
            DeleteOutcome::Deleted(key) if !quiet => {
                out.push_str("<Deleted>");
                element(&mut out, "Key", &escape(key));
                out.push_str("</Deleted>");
            }
            DeleteOutcome::Deleted(_) => {}
            DeleteOutcome::Failed { key, code, message } => {
                out.push_str("<Error>");
                element(&mut out, "Key", &escape(key));
                element(&mut out, "Code", code);
                element(&mut out, "Message", &escape(message));
                out.push_str("</Error>");
            }
        }
    }
    out.push_str("</DeleteResult>");
    out
}

/// `GetBucketLocation`.
pub fn location_constraint(region: &str) -> String {
    // S3 renders the classic region as an empty element, and some SDKs rely on it.
    let body = if region == "us-east-1" { "" } else { region };
    format!(
        r#"{}<LocationConstraint{}>{}</LocationConstraint>"#,
        XML_DECL,
        S3_NS,
        escape(body)
    )
}

/// One `<Object>` of a `Delete` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteTarget {
    pub key: String,
    /// The entry's own `<VersionId>`, where it has one.
    ///
    /// ADR-002 §2 accepts a version id here as it does on `DeleteObject`, and it has to
    /// be *validated* rather than passed along: it is this deployment's id, minted over
    /// what identifies the stored bytes, and a backend has never heard of that namespace.
    /// The `?versionId=` in a query is stripped by `s3_resign`; this one lives in a body
    /// and so belongs to whoever owns the batch, which is the Object Lock enforcement.
    pub version_id: Option<String>,
}

/// The `Delete` document of a `DeleteObjects` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeleteRequest {
    pub objects: Vec<DeleteTarget>,
    pub quiet: bool,
}

impl DeleteRequest {
    /// The keys, in the order the document named them.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.objects.iter().map(|object| object.key.as_str())
    }

    /// Whether any entry names a version.
    ///
    /// A batch that does cannot be forwarded as it arrived: the id would reach a backend
    /// that does not know it, refused outright where versioning is off and addressing
    /// *that* bucket's history on an `external` bucket over a real versioned S3.
    pub fn names_a_version(&self) -> bool {
        self.objects
            .iter()
            .any(|object| object.version_id.is_some())
    }
}

/// Parse a `DeleteObjects` body.
pub fn parse_delete_request(body: &[u8]) -> Result<DeleteRequest, GatewayError> {
    let mut request = DeleteRequest::default();
    let mut path: Vec<String> = Vec::new();
    let mut reader = reader(body);
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf).map_err(malformed)? {
            Event::Start(element) => {
                let name = local_name(element.name().as_ref());
                // A new entry, so its `Key` and `VersionId` are read into the same
                // target. Reading them into two parallel lists was the first shape and
                // was wrong: an entry without a version would shift every later id onto
                // the wrong key, which is a delete of the wrong object.
                if name == "Object" && path.as_slice() == ["Delete"] {
                    request.objects.push(DeleteTarget {
                        key: String::new(),
                        version_id: None,
                    });
                }
                path.push(name);
            }
            Event::End(_) => {
                path.pop();
            }
            Event::Text(text) => {
                let value = text.unescape().map_err(malformed)?.into_owned();
                match path.as_slice() {
                    [root, object, field]
                        if root == "Delete" && object == "Object" && field == "Key" =>
                    {
                        if let Some(target) = request.objects.last_mut() {
                            target.key = value;
                        }
                    }
                    [root, object, field]
                        if root == "Delete" && object == "Object" && field == "VersionId" =>
                    {
                        if let Some(target) = request.objects.last_mut() {
                            // An empty element names nothing, exactly as an empty
                            // `?versionId=` does, and is treated as absent.
                            let value = value.trim().to_string();
                            target.version_id = (!value.is_empty()).then_some(value);
                        }
                    }
                    [root, quiet] if root == "Delete" && quiet == "Quiet" => {
                        request.quiet = value.trim().eq_ignore_ascii_case("true")
                    }
                    _ => {}
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }

    // An `<Object/>` with no `<Key>` names nothing; it is dropped rather than turned into
    // a delete of the empty key.
    request.objects.retain(|object| !object.key.is_empty());
    if request.objects.is_empty() {
        return Err(GatewayError::MalformedXml(
            "a DeleteObjects request must name at least one object".into(),
        ));
    }
    Ok(request)
}

/// One part of a `CompleteMultipartUpload` body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedPart {
    pub part_number: u32,
    /// As the client replays it, quotes and all.
    pub etag: String,
}

/// A `CompleteMultipartUpload` **request** body, carrying nothing but the parts.
///
/// Both data paths send one of these to a backend and neither sends a checksum with it:
/// the encrypted path replays the ETags *it* was given for the sealed parts, and the
/// re-sign path re-emits the client's own document without the per-part checksums it is
/// not forwarding (SUP-999). One emitter, so "no part checksum reaches a backend" is one
/// fact about this deployment rather than two implementations that happen to agree.
pub fn complete_request<'p>(parts: impl IntoIterator<Item = (u32, &'p str)>) -> String {
    let mut out = String::from(XML_DECL);
    out.push_str("<CompleteMultipartUpload>");
    for (part_number, etag) in parts {
        out.push_str("<Part><PartNumber>");
        out.push_str(&part_number.to_string());
        out.push_str("</PartNumber><ETag>");
        out.push_str(&escape(etag));
        out.push_str("</ETag></Part>");
    }
    out.push_str("</CompleteMultipartUpload>");
    out
}

/// Parse a `CompleteMultipartUpload` body.
pub fn parse_complete_request(body: &[u8]) -> Result<Vec<CompletedPart>, GatewayError> {
    let mut parts = Vec::new();
    let mut path: Vec<String> = Vec::new();
    let mut number: Option<u32> = None;
    let mut etag: Option<String> = None;
    let mut reader = reader(body);
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf).map_err(malformed)? {
            Event::Start(element) => {
                let name = local_name(element.name().as_ref());
                if name == "Part" && path.len() == 1 {
                    number = None;
                    etag = None;
                }
                path.push(name);
            }
            Event::End(element) => {
                let name = local_name(element.name().as_ref());
                path.pop();
                if name == "Part" && path.len() == 1 {
                    match (number.take(), etag.take()) {
                        (Some(part_number), Some(etag)) => {
                            parts.push(CompletedPart { part_number, etag })
                        }
                        _ => {
                            return Err(GatewayError::MalformedXml(
                                "every Part needs a PartNumber and an ETag".into(),
                            ))
                        }
                    }
                }
            }
            Event::Text(text) => {
                let value = text.unescape().map_err(malformed)?.into_owned();
                if let [_, part, field] = path.as_slice() {
                    if part == "Part" {
                        match field.as_str() {
                            "PartNumber" => {
                                number = Some(value.trim().parse().map_err(|_| {
                                    GatewayError::MalformedXml(format!(
                                        "'{}' is not a part number",
                                        value.trim()
                                    ))
                                })?)
                            }
                            "ETag" => etag = Some(value.trim().to_string()),
                            _ => {}
                        }
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }

    if parts.is_empty() {
        return Err(GatewayError::MalformedXml(
            "a CompleteMultipartUpload request must list at least one part".into(),
        ));
    }
    Ok(parts)
}

fn reader(body: &[u8]) -> Reader<&[u8]> {
    let mut reader = Reader::from_reader(body);
    reader.config_mut().trim_text(true);
    reader
}

/// `<ns:Key>` and `<Key>` are the same element as far as these documents go.
fn local_name(name: &[u8]) -> String {
    let name = String::from_utf8_lossy(name);
    name.rsplit(':').next().unwrap_or(&name).to_string()
}

fn malformed(err: impl std::fmt::Display) -> GatewayError {
    GatewayError::MalformedXml(format!("the request body is not valid XML: {}", err))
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
    use super::super::index::{ListCursor, ObjectSummary};
    use super::*;

    fn summary(key: &str) -> ObjectSummary {
        ObjectSummary {
            key: key.into(),
            size: 7,
            etag: "\"abc\"".into(),
            last_modified: "2026-09-12T10:00:00.000Z".into(),
            backend_key: "__swarm_encrypted/0000".into(),
        }
    }

    #[test]
    fn a_listing_reports_objects_and_groups_with_one_key_count() {
        let query = ListQuery {
            prefix: "tree/".into(),
            delimiter: Some("/".into()),
            after: None,
            max_keys: 1000,
        };
        let page = ListPage {
            objects: vec![summary("tree/a.txt")],
            common_prefixes: vec!["tree/nested/".into()],
            is_truncated: false,
            next: None,
        };

        let doc = list_objects_v2("photos", &query, &page, KeyEncoding::None, None);
        assert!(doc.contains("<Name>photos</Name>"));
        assert!(doc.contains("<Key>tree/a.txt</Key>"));
        assert!(doc.contains("<CommonPrefixes><Prefix>tree/nested/</Prefix></CommonPrefixes>"));
        // S3's KeyCount counts objects *and* common prefixes.
        assert!(doc.contains("<KeyCount>2</KeyCount>"));
        assert!(doc.contains("<IsTruncated>false</IsTruncated>"));
        assert!(!doc.contains("NextContinuationToken"));
    }

    #[test]
    fn a_truncated_listing_carries_a_token_that_reads_back() {
        let page = ListPage {
            objects: vec![summary("a")],
            common_prefixes: vec![],
            is_truncated: true,
            next: Some(ListCursor {
                key: "a".into(),
                skip_prefix: false,
            }),
        };
        let doc = list_objects_v2("b", &ListQuery::default(), &page, KeyEncoding::None, None);

        let token = doc
            .split("<NextContinuationToken>")
            .nth(1)
            .and_then(|rest| rest.split("</NextContinuationToken>").next())
            .unwrap();
        assert_eq!(
            decode_cursor(token).unwrap(),
            ListCursor {
                key: "a".into(),
                skip_prefix: false
            }
        );
    }

    #[test]
    fn a_token_for_a_common_prefix_says_to_step_over_it() {
        let cursor = ListCursor {
            key: "tree/nested/".into(),
            skip_prefix: true,
        };
        assert_eq!(decode_cursor(&encode_cursor(&cursor)).unwrap(), cursor);
    }

    #[test]
    fn a_token_this_gateway_did_not_issue_is_refused_rather_than_guessed_at() {
        // Resuming from the wrong place would silently skip objects, which a client
        // paging through a bucket would never notice.
        assert!(decode_cursor("not-base64!!").is_err());
        assert!(decode_cursor("bm9uc2Vuc2U").is_err());
    }

    #[test]
    fn keys_can_be_percent_encoded_when_the_client_asks() {
        let page = ListPage {
            objects: vec![summary("отчёт q3.pdf")],
            ..Default::default()
        };
        let doc = list_objects_v2("b", &ListQuery::default(), &page, KeyEncoding::Url, None);

        assert!(doc.contains("<EncodingType>url</EncodingType>"));
        assert!(doc.contains("q3%20report") || doc.contains("%20"), "{doc}");
        assert!(!doc.contains("отчёт"));
    }

    #[test]
    fn a_key_containing_markup_cannot_break_the_document() {
        let page = ListPage {
            objects: vec![summary("</Key><Evil>")],
            ..Default::default()
        };
        let doc = list_objects_v2("b", &ListQuery::default(), &page, KeyEncoding::None, None);
        assert!(!doc.contains("<Evil>"));
        assert!(doc.contains("&lt;/Key&gt;"));
    }

    #[test]
    fn a_delete_request_yields_its_keys_in_order() {
        let body = br#"<?xml version="1.0"?>
            <Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
              <Quiet>false</Quiet>
              <Object><Key>bulk/1</Key></Object>
              <Object><Key>bulk/2</Key><VersionId>v2</VersionId></Object>
              <Object><Key>bulk/3</Key><VersionId>  </VersionId></Object>
            </Delete>"#;

        let parsed = parse_delete_request(body).unwrap();
        assert_eq!(
            parsed.keys().collect::<Vec<_>>(),
            vec!["bulk/1", "bulk/2", "bulk/3"]
        );
        // Each id stays with the key its own `<Object>` named — the pairing is what makes
        // a mixed batch safe, because a shift by one is a delete of the wrong object.
        assert_eq!(
            parsed
                .objects
                .iter()
                .map(|object| object.version_id.as_deref())
                .collect::<Vec<_>>(),
            vec![None, Some("v2"), None]
        );
        assert!(parsed.names_a_version());
        assert!(!parsed.quiet);
    }

    #[test]
    fn a_delete_request_that_names_no_version_says_so() {
        let body =
            br#"<Delete><Object><Key>a</Key></Object><Object><Key>b</Key></Object></Delete>"#;
        assert!(!parse_delete_request(body).unwrap().names_a_version());
    }

    #[test]
    fn an_object_entry_with_no_key_is_dropped_rather_than_deleting_the_empty_key() {
        let body = br#"<Delete><Object/><Object><Key>a</Key></Object></Delete>"#;
        let parsed = parse_delete_request(body).unwrap();
        assert_eq!(parsed.keys().collect::<Vec<_>>(), vec!["a"]);

        // And a document whose every entry is empty names nothing at all.
        assert!(matches!(
            parse_delete_request(b"<Delete><Object/></Delete>"),
            Err(GatewayError::MalformedXml(_))
        ));
    }

    #[test]
    fn a_delete_request_in_quiet_mode_is_recognized() {
        let body = br#"<Delete><Quiet>true</Quiet><Object><Key>k</Key></Object></Delete>"#;
        assert!(parse_delete_request(body).unwrap().quiet);
    }

    #[test]
    fn a_delete_request_naming_nothing_is_refused() {
        assert!(matches!(
            parse_delete_request(b"<Delete></Delete>"),
            Err(GatewayError::MalformedXml(_))
        ));
        assert!(matches!(
            parse_delete_request(b"<Delete"),
            Err(GatewayError::MalformedXml(_))
        ));
    }

    #[test]
    fn a_completion_request_yields_its_parts_with_the_etags_the_client_replays() {
        let body = br#"<CompleteMultipartUpload>
              <Part><PartNumber>1</PartNumber><ETag>"aaa"</ETag></Part>
              <Part><ETag>"bbb"</ETag><PartNumber>2</PartNumber></Part>
            </CompleteMultipartUpload>"#;

        assert_eq!(
            parse_complete_request(body).unwrap(),
            vec![
                CompletedPart {
                    part_number: 1,
                    etag: "\"aaa\"".into()
                },
                CompletedPart {
                    part_number: 2,
                    etag: "\"bbb\"".into()
                },
            ]
        );
    }

    #[test]
    fn a_completion_request_missing_a_field_is_refused_rather_than_half_applied() {
        let body = br#"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber></Part></CompleteMultipartUpload>"#;
        assert!(matches!(
            parse_complete_request(body),
            Err(GatewayError::MalformedXml(_))
        ));
        assert!(matches!(
            parse_complete_request(b"<CompleteMultipartUpload/>"),
            Err(GatewayError::MalformedXml(_))
        ));
    }

    #[test]
    fn a_quiet_delete_response_reports_only_what_failed() {
        let outcomes = vec![
            DeleteOutcome::Deleted("gone".into()),
            DeleteOutcome::Failed {
                key: "stuck".into(),
                code: "InternalError",
                message: "backend refused".into(),
            },
        ];

        let loud = delete_result(&outcomes, false);
        assert!(loud.contains("<Deleted><Key>gone</Key></Deleted>"));
        assert!(loud.contains("<Code>InternalError</Code>"));

        let quiet = delete_result(&outcomes, true);
        assert!(!quiet.contains("<Deleted>"));
        assert!(quiet.contains("<Key>stuck</Key>"));
    }

    #[test]
    fn the_classic_region_is_the_empty_location_s3_returns() {
        assert!(location_constraint("us-east-1").contains("<LocationConstraint xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"></LocationConstraint>"));
        assert!(location_constraint("eu-central-1").contains(">eu-central-1<"));
    }
}
