//! The handful of S3 XML documents the gateway produces itself.
//!
//! Everything else is streamed through from the storage backend untouched, so this is
//! deliberately a few string builders rather than a serialization framework: the two
//! documents here are fixed by the S3 API and will not grow.

/// Escape text for an XML text node or attribute value.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // XML 1.0 has no way to represent these; S3 keys can legally contain them,
            // so drop rather than emit a document no parser will accept.
            c if (c as u32) < 0x20 && c != '\t' && c != '\n' && c != '\r' => {}
            c => out.push(c),
        }
    }
    out
}

/// The S3 `<Error>` document.
pub fn s3_error_document(code: &str, message: &str, resource: &str, request_id: &str) -> String {
    format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            "<Error><Code>{}</Code><Message>{}</Message>",
            "<Resource>{}</Resource><RequestId>{}</RequestId></Error>"
        ),
        escape(code),
        escape(message),
        escape(resource),
        escape(request_id)
    )
}

/// One entry of a `ListBuckets` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketEntry {
    pub name: String,
    /// ISO-8601 creation timestamp, as S3 renders it.
    pub creation_date: String,
}

/// The S3 `ListAllMyBucketsResult` document.
///
/// `ListBuckets` is answered by the gateway rather than proxied: the storage backend
/// holds internal bucket ids for every tenant of the deployment, and the caller must see
/// exactly the buckets its own grants cover, under the names its workspace gave them.
pub fn list_all_my_buckets(owner_id: &str, buckets: &[BucketEntry]) -> String {
    let mut out = String::with_capacity(256 + buckets.len() * 96);
    out.push_str(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    out.push_str(r#"<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#);
    out.push_str("<Owner><ID>");
    out.push_str(&escape(owner_id));
    out.push_str("</ID><DisplayName>");
    out.push_str(&escape(owner_id));
    out.push_str("</DisplayName></Owner><Buckets>");
    for bucket in buckets {
        out.push_str("<Bucket><Name>");
        out.push_str(&escape(&bucket.name));
        out.push_str("</Name><CreationDate>");
        out.push_str(&escape(&bucket.creation_date));
        out.push_str("</CreationDate></Bucket>");
    }
    out.push_str("</Buckets></ListAllMyBucketsResult>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markup_in_a_message_cannot_break_out_of_its_element() {
        let doc = s3_error_document("AccessDenied", "</Message><script>x</script>", "/b", "r1");
        assert!(!doc.contains("<script>"));
        assert!(doc.contains("&lt;script&gt;"));
    }

    #[test]
    fn control_characters_that_xml_cannot_carry_are_dropped() {
        // S3 object keys may contain them; a document that embeds one is unparseable.
        assert_eq!(escape("a\u{0}b\u{1}c"), "abc");
        assert_eq!(escape("keep\tthe\nwhitespace"), "keep\tthe\nwhitespace");
    }

    #[test]
    fn a_bucket_list_carries_every_bucket_with_its_creation_date() {
        let doc = list_all_my_buckets(
            "ws-1",
            &[
                BucketEntry {
                    name: "photos".into(),
                    creation_date: "2026-09-11T12:00:00.000Z".into(),
                },
                BucketEntry {
                    name: "a&b".into(),
                    creation_date: "2026-09-11T12:00:01.000Z".into(),
                },
            ],
        );
        assert!(doc.contains("<Name>photos</Name>"));
        assert!(doc.contains("<Name>a&amp;b</Name>"));
        assert!(doc.contains("<CreationDate>2026-09-11T12:00:00.000Z</CreationDate>"));
        assert_eq!(doc.matches("<Bucket>").count(), 2);
    }

    #[test]
    fn an_empty_bucket_list_is_still_a_well_formed_document() {
        let doc = list_all_my_buckets("ws-1", &[]);
        assert!(doc.contains("<Buckets></Buckets>"));
        assert!(doc.ends_with("</ListAllMyBucketsResult>"));
    }
}
