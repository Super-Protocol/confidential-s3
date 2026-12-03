//! A stand-in S3 backend that actually stores what it is given.
//!
//! Under `tests/support/` rather than beside `encrypted.rs`: a file directly in `tests/`
//! is its own test binary, and this one has no tests in it.
//!
//! The re-sign tests only ever needed a backend that *recorded* requests, because in
//! those modes the bytes are the backend's problem. Encrypted mode has to read back what
//! it wrote — through the chunk layout, the range arithmetic and the multipart
//! assembly — so the tests need a backend that keeps bytes and honours `Range`.
//!
//! Small on purpose: it implements exactly the operations the data paths perform, and
//! nothing else.
//!
//! Every test binary that declares `mod support` compiles its own copy, and each one
//! uses a different part of it — `encrypted.rs` reads bytes back, `aws_chunked.rs`
//! reads the headers a write arrived with — so an accessor is always unused somewhere.
//!
//! [`chunked`] is the other half: the client side of a signed `aws-chunked` upload, which
//! both suites drive because both data paths have to read that framing.
#![allow(dead_code)]

pub mod chunked;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::Request;
use axum::http::HeaderMap;
use axum::routing::any;
use axum::Router;
use http_body_util::BodyExt as _;

#[derive(Default)]
struct Contents {
    objects: BTreeMap<String, Vec<u8>>,
    /// `upload id` → part number → bytes.
    uploads: BTreeMap<String, BTreeMap<u32, Vec<u8>>>,
    next_upload: u64,
    /// What happens in the hop after the next `HEAD` is answered — see
    /// [`FakeObjectStore::overwrite_in_the_hop_after_the_next_head`].
    window: Window,
    /// Set by a window that armed it: every read from here on reports no `ETag`.
    etagless: bool,
}

/// What a test has armed to happen inside the one hop a version-qualified read has between
/// the gateway's check and the read it guards.
#[derive(Default)]
struct Window {
    /// The overwrite that lands there: `key` → its new bytes.
    overwrite: Option<(String, Vec<u8>)>,
    /// Or the backend going quiet about its validators from there on.
    strip_etag: bool,
}

/// A backend that stores objects, with a record of every request that reached it.
pub struct FakeObjectStore {
    pub endpoint: String,
    contents: Arc<Mutex<Contents>>,
    seen: Arc<Mutex<Vec<String>>>,
    sent: Arc<Mutex<Vec<(String, HeaderMap)>>>,
}

impl FakeObjectStore {
    /// Every `METHOD /path?query` this backend was asked for, in order.
    pub fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }

    /// The keys the backend holds — what its owner would see listing the bucket.
    pub fn keys(&self) -> Vec<String> {
        self.contents
            .lock()
            .unwrap()
            .objects
            .keys()
            .cloned()
            .collect()
    }

    /// What the backend holds under `key`, if anything.
    pub fn object(&self, key: &str) -> Option<Vec<u8>> {
        self.contents.lock().unwrap().objects.get(key).cloned()
    }

    /// Every byte the backend holds, concatenated — for asserting that a plaintext
    /// never reached it.
    pub fn all_bytes(&self) -> Vec<u8> {
        self.contents
            .lock()
            .unwrap()
            .objects
            .values()
            .flat_map(|bytes| bytes.iter().copied())
            .collect()
    }

    pub fn uploads_in_flight(&self) -> usize {
        self.contents.lock().unwrap().uploads.len()
    }

    /// The headers of every request the backend was sent, paired with the `METHOD /key`
    /// [`seen`](Self::seen) records — for asserting what the backend was *told* about a
    /// body, not just what it received.
    pub fn requests(&self) -> Vec<(String, HeaderMap)> {
        self.sent.lock().unwrap().clone()
    }

    /// Arm `key` to be rewritten the instant the next `HEAD` is answered.
    ///
    /// A version-qualified read's check *is* a `HEAD`, and the operation it guards is the
    /// next request, so "after the next `HEAD`" is exactly the one-hop window of ADR-002
    /// §1.1 — hit deterministically, rather than by two tasks racing and hoping.
    pub fn overwrite_in_the_hop_after_the_next_head(&self, key: &str, bytes: &[u8]) {
        self.contents.lock().unwrap().window.overwrite = Some((key.to_string(), bytes.to_vec()));
    }

    /// The same window, with the backend going quiet about its `ETag` instead of the object
    /// changing: a read the gateway has no validator to judge its own condition against.
    pub fn stop_reporting_etags_after_the_next_head(&self) {
        self.contents.lock().unwrap().window.strip_etag = true;
    }
}

pub async fn fake_object_store() -> FakeObjectStore {
    let contents = Arc::new(Mutex::new(Contents::default()));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sent = Arc::new(Mutex::new(Vec::new()));
    let (c, s, h) = (contents.clone(), seen.clone(), sent.clone());

    let app = Router::new().fallback(any(move |request: Request| {
        let contents = c.clone();
        let seen = s.clone();
        let sent = h.clone();
        async move { handle(contents, seen, sent, request).await }
    }));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    FakeObjectStore {
        endpoint: format!("http://{}", addr),
        contents,
        seen,
        sent,
    }
}

async fn handle(
    contents: Arc<Mutex<Contents>>,
    seen: Arc<Mutex<Vec<String>>>,
    sent: Arc<Mutex<Vec<(String, HeaderMap)>>>,
    request: Request,
) -> axum::response::Response {
    let method = request.method().clone();
    let query: BTreeMap<String, String> = request
        .uri()
        .query()
        .unwrap_or_default()
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (name.to_string(), value.to_string())
        })
        .collect();
    // Path style: `/bucket/key…`.
    let key = request
        .uri()
        .path()
        .trim_start_matches('/')
        .split_once('/')
        .map(|(_, key)| key.to_string())
        .unwrap_or_default();
    let range = request
        .headers()
        .get("range")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    // The one conditional header this backend honours, and it honours it the way Garage
    // does — a bare `304` with no validators. Garage implements `If-None-Match` and
    // `If-Modified-Since` and ignores `If-Match` and `If-Unmodified-Since` entirely, which
    // is what the gateway's conditional-read screen has to be correct against.
    let if_none_match = request
        .headers()
        .get("if-none-match")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);

    sent.lock()
        .unwrap()
        .push((format!("{} /{}", method, key), request.headers().clone()));

    seen.lock().unwrap().push(format!(
        "{} /{}{}",
        method,
        key,
        request
            .uri()
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default()
    ));

    let body = request
        .into_body()
        .collect()
        .await
        .map(|collected| collected.to_bytes())
        .unwrap_or_default();

    match (&method, query.get("uploads"), query.get("uploadId")) {
        (&axum::http::Method::POST, Some(_), _) => start_upload(&contents, &key),
        (&axum::http::Method::PUT, _, Some(upload)) => {
            let part: u32 = query.get("partNumber").unwrap().parse().unwrap();
            contents
                .lock()
                .unwrap()
                .uploads
                .get_mut(upload)
                .unwrap()
                .insert(part, body.to_vec());
            reply(200, etag(&body), Vec::new())
        }
        (&axum::http::Method::POST, _, Some(upload)) => {
            finish_upload(&contents, &key, upload, &body)
        }
        (&axum::http::Method::DELETE, _, Some(upload)) => {
            contents.lock().unwrap().uploads.remove(upload);
            reply(204, None, Vec::new())
        }
        (&axum::http::Method::PUT, _, None) => {
            contents.lock().unwrap().objects.insert(key, body.to_vec());
            reply(200, etag(&body), Vec::new())
        }
        (&axum::http::Method::GET, _, None) => {
            read(&contents, &key, range.as_deref(), if_none_match.as_deref())
        }
        // The same answer, whose body hyper drops on the way out. A real S3 serves `HEAD`
        // on every object, and the gateway's `?versionId=` check and its conditional-read
        // screen both read a plaintext bucket's validators from one.
        (&axum::http::Method::HEAD, _, None) => {
            let answer = read(&contents, &key, range.as_deref(), if_none_match.as_deref());
            // And whatever the test armed for the hop that starts now.
            close_window(&contents);
            answer
        }
        (&axum::http::Method::DELETE, _, None) => {
            contents.lock().unwrap().objects.remove(&key);
            reply(204, None, Vec::new())
        }
        _ => reply(405, None, Vec::new()),
    }
}

fn start_upload(contents: &Arc<Mutex<Contents>>, _key: &str) -> axum::response::Response {
    let mut contents = contents.lock().unwrap();
    contents.next_upload += 1;
    let id = format!("upload-{}", contents.next_upload);
    contents.uploads.insert(id.clone(), BTreeMap::new());

    reply(
        200,
        None,
        format!("<InitiateMultipartUploadResult><UploadId>{id}</UploadId></InitiateMultipartUploadResult>")
            .into_bytes(),
    )
}

fn finish_upload(
    contents: &Arc<Mutex<Contents>>,
    key: &str,
    upload: &str,
    body: &Bytes,
) -> axum::response::Response {
    // Only the parts the completion names, in the order it names them — which is what
    // S3 does, and what makes "complete with a subset of parts" behave.
    let requested: Vec<u32> = String::from_utf8_lossy(body)
        .split("<PartNumber>")
        .skip(1)
        .filter_map(|rest| rest.split('<').next()?.trim().parse().ok())
        .collect();

    let mut contents = contents.lock().unwrap();
    let Some(parts) = contents.uploads.remove(upload) else {
        return reply(
            404,
            None,
            b"<Error><Code>NoSuchUpload</Code></Error>".to_vec(),
        );
    };

    let mut assembled = Vec::new();
    for number in requested {
        assembled.extend_from_slice(parts.get(&number).map(Vec::as_slice).unwrap_or_default());
    }
    contents.objects.insert(key.to_string(), assembled);

    reply(
        200,
        None,
        b"<CompleteMultipartUploadResult></CompleteMultipartUploadResult>".to_vec(),
    )
}

/// The `Last-Modified` this backend reports for every object it serves.
///
/// Fixed, because nothing here needs it to move and a test that computed one would be
/// comparing two clocks. It is here at all because a real S3 sends one on every read and
/// the gateway's conditional-read screen judges `If-Modified-Since` and
/// `If-Unmodified-Since` against it — a backend that omitted it would leave those two
/// headers with nothing to compare (SUP-1001).
pub const STORED_AT: &str = "Fri, 11 Sep 2026 12:00:00 GMT";

/// Let whatever a test armed for the hop after a `HEAD` happen now.
fn close_window(contents: &Arc<Mutex<Contents>>) {
    let mut contents = contents.lock().unwrap();
    if let Some((key, bytes)) = contents.window.overwrite.take() {
        contents.objects.insert(key, bytes);
    }
    if std::mem::take(&mut contents.window.strip_etag) {
        contents.etagless = true;
    }
}

fn read(
    contents: &Arc<Mutex<Contents>>,
    key: &str,
    range: Option<&str>,
    if_none_match: Option<&str>,
) -> axum::response::Response {
    let contents = contents.lock().unwrap();
    let Some(stored) = contents.objects.get(key) else {
        return reply(404, None, b"<Error><Code>NoSuchKey</Code></Error>".to_vec());
    };
    let validator = |body: &[u8]| (!contents.etagless).then(|| etag(body)).flatten();

    if let (Some(sent), Some(held)) = (if_none_match, validator(stored)) {
        if sent.trim() == "*" || sent.split(',').any(|candidate| candidate.trim() == held) {
            return reply(304, None, Vec::new());
        }
    }

    let mut response = match range.and_then(|header| header.strip_prefix("bytes=")) {
        None => reply(200, validator(stored), stored.clone()),
        Some(spec) => {
            let (first, last) = spec.split_once('-').unwrap();
            let first: usize = first.parse().unwrap();
            let last: usize = last.parse().unwrap_or(stored.len() - 1);
            reply(
                206,
                // The whole object's, as S3 reports on a partial read: the ETag names the
                // representation, not the slice of it this response carries. The gateway's
                // version guard judges a ranged read against it like any other (SUP-1006).
                validator(stored),
                stored[first..=last.min(stored.len() - 1)].to_vec(),
            )
        }
    };
    response.headers_mut().insert(
        axum::http::header::LAST_MODIFIED,
        axum::http::HeaderValue::from_static(STORED_AT),
    );
    response
}

fn etag(body: &[u8]) -> Option<String> {
    Some(format!(
        "\"{:x}\"",
        md5::Md5::new_with_prefix(body).finalize()
    ))
}

use md5::Digest as _;

fn reply(status: u16, etag: Option<String>, body: Vec<u8>) -> axum::response::Response {
    let mut builder = axum::response::Response::builder().status(status);
    if let Some(etag) = etag {
        builder = builder.header("etag", etag);
    }
    builder.body(axum::body::Body::from(body)).unwrap()
}
