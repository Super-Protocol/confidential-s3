//! Where on the backend a request lands, and in which addressing style.
//!
//! Split out of [`crate::s3_resign`] when the encrypted path arrived: both need to turn
//! a bucket and a key into a URL the backend's own signature will cover, and the rule
//! that a path is *constructed* rather than rewritten has to hold for both.

use gateway_core::GatewayError;

use crate::backend::ResolvedBackend;

/// Where a request goes on the backend: the endpoint to send it to, and the path to ask
/// for once there.
#[derive(Debug)]
pub(crate) struct Address {
    pub(crate) endpoint: String,
    pub(crate) path: String,
}

/// Point the request at the backend's own bucket, in the addressing style that backend
/// wants.
///
/// Building the path rather than rewriting the incoming one is what makes virtual-host
/// addressing work on the *inbound* side — there the incoming path is the bare key — and
/// what makes it impossible for a bucket name occurring inside an object key to be
/// rewritten. The two sides are independent: a client may address the gateway either way
/// and the backend is addressed however it was registered.
pub(crate) fn address(backend: &ResolvedBackend, key: &str) -> Result<Address, GatewayError> {
    if backend.force_path_style {
        return Ok(Address {
            endpoint: backend.endpoint.clone(),
            path: backend_path(&backend.bucket, key),
        });
    }

    Ok(Address {
        endpoint: virtual_host_endpoint(&backend.endpoint, &backend.bucket)?,
        path: format!("/{}", key),
    })
}

/// The path the backend is asked for, path-style: always the backend's own bucket name.
fn backend_path(backend_bucket: &str, key: &str) -> String {
    if key.is_empty() {
        format!("/{}", backend_bucket)
    } else {
        format!("/{}/{}", backend_bucket, key)
    }
}

/// `https://s3.example.com` + `photos` → `https://photos.s3.example.com`.
///
/// The bucket becomes the first label of the host, which is also what the backend's
/// signature then covers — `host` is a signed header, so getting this wrong is a 403
/// rather than a wrong object.
fn virtual_host_endpoint(endpoint: &str, bucket: &str) -> Result<String, GatewayError> {
    let uri: http::Uri = endpoint
        .parse()
        .map_err(|e| GatewayError::Proxy(format!("invalid backend endpoint: {}", e)))?;
    let scheme = uri.scheme_str().unwrap_or("https");
    let authority = uri
        .authority()
        .ok_or_else(|| GatewayError::Proxy("backend endpoint has no host".into()))?;

    Ok(format!("{}://{}.{}", scheme, bucket, authority))
}

/// Build the full target URI from endpoint + path + query.
pub(crate) fn build_target_uri(
    endpoint: &str,
    path: &str,
    query: &str,
) -> Result<http::Uri, GatewayError> {
    let base = endpoint.trim_end_matches('/');
    let uri_str = if query.is_empty() {
        format!("{}{}", base, path)
    } else {
        format!("{}{}?{}", base, path, query)
    };
    uri_str
        .parse()
        .map_err(|e| GatewayError::Proxy(format!("invalid target URI '{}': {}", uri_str, e)))
}

#[cfg(test)]
mod tests {
    use gateway_core::BucketMode;

    use super::*;

    fn backend(mode: BucketMode) -> ResolvedBackend {
        ResolvedBackend {
            mode,
            endpoint: "http://garage:3900".into(),
            bucket: "bkt-1".into(),
            access_key: "k".into(),
            secret_key: "s".into(),
            region: "garage".into(),
            force_path_style: true,
        }
    }

    #[test]
    fn the_target_path_is_the_backend_bucket_plus_the_key_verbatim() {
        assert_eq!(backend_path("bkt-1", "2026/a.jpg"), "/bkt-1/2026/a.jpg");
        assert_eq!(backend_path("bkt-1", ""), "/bkt-1");
        // Percent-encoding is carried through untouched: re-encoding it would change the
        // object the backend resolves, and decoding it would change the signature.
        assert_eq!(backend_path("bkt-1", "a%20b.jpg"), "/bkt-1/a%20b.jpg");
    }

    #[test]
    fn a_path_style_backend_keeps_the_bucket_in_the_path() {
        let addressed = address(&backend(BucketMode::External), "2026/a.jpg").unwrap();
        assert_eq!(addressed.endpoint, "http://garage:3900");
        assert_eq!(addressed.path, "/bkt-1/2026/a.jpg");
    }

    #[test]
    fn a_virtual_host_backend_moves_the_bucket_into_the_host() {
        // What AWS S3 prefers, and what a back storage registered with
        // force_path_style = false asks for.
        let mut aws = backend(BucketMode::External);
        aws.endpoint = "https://s3.eu-central-1.amazonaws.com".into();
        aws.bucket = "their-bucket".into();
        aws.force_path_style = false;

        let addressed = address(&aws, "2026/a.jpg").unwrap();
        assert_eq!(
            addressed.endpoint,
            "https://their-bucket.s3.eu-central-1.amazonaws.com"
        );
        // The bucket is in the host now, so the path is the bare key — and the bucket
        // root is `/`, which is what ListObjectsV2 and HeadBucket are.
        assert_eq!(addressed.path, "/2026/a.jpg");
        assert_eq!(address(&aws, "").unwrap().path, "/");

        // A port and a plain-HTTP endpoint survive.
        aws.endpoint = "http://minio.internal:9000".into();
        assert_eq!(
            address(&aws, "a.jpg").unwrap().endpoint,
            "http://their-bucket.minio.internal:9000"
        );
    }

    #[test]
    fn a_backend_endpoint_that_is_not_a_url_is_a_proxy_error_not_a_panic() {
        let mut broken = backend(BucketMode::External);
        broken.endpoint = "not a url".into();
        broken.force_path_style = false;

        assert!(matches!(
            address(&broken, "a.jpg").unwrap_err(),
            GatewayError::Proxy(_)
        ));
    }

    #[test]
    fn a_bucket_name_inside_an_object_key_cannot_be_rewritten() {
        // The source's `replacen` turned /other/photos/a.jpg into /other/bkt-1/a.jpg.
        // Constructing the path makes that failure mode unreachable.
        assert_eq!(
            backend_path("bkt-1", "other/photos/a.jpg"),
            "/bkt-1/other/photos/a.jpg"
        );
    }

    #[test]
    fn target_uris_are_built_from_endpoint_path_and_query() {
        assert_eq!(
            build_target_uri("http://garage:3900/", "/bkt-1/a.jpg", "")
                .unwrap()
                .to_string(),
            "http://garage:3900/bkt-1/a.jpg"
        );
        assert_eq!(
            build_target_uri("https://s3.example.com", "/bkt-1", "list-type=2")
                .unwrap()
                .to_string(),
            "https://s3.example.com/bkt-1?list-type=2"
        );
        assert!(build_target_uri("not a url", "/x", "").is_err());
    }
}
