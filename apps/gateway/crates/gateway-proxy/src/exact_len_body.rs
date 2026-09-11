//! Ported verbatim from
//! `swarm-cloud/apps/swarm-gatekeeper/src/proxy/exact_len_body.rs`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.

use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::Body as AxumBody;
use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};

/// Wraps an Axum body so `http_body::Body::size_hint` reports an exact length.
///
/// Hyper's HTTP/1 client uses chunked encoding when the body has no exact size hint,
/// which omits `Content-Length`. S3 `UploadPart` requires `Content-Length`.
pub(crate) struct ExactLenBody {
    inner: AxumBody,
    exact: u64,
}

impl ExactLenBody {
    pub(crate) fn new(inner: AxumBody, exact: u64) -> Self {
        Self { inner, exact }
    }
}

impl HttpBody for ExactLenBody {
    type Data = Bytes;
    type Error = <AxumBody as HttpBody>::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let mut h = SizeHint::new();
        h.set_exact(self.exact);
        h
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;

    use super::*;

    #[tokio::test]
    async fn reports_an_exact_size_and_still_yields_the_body() {
        let body = ExactLenBody::new(AxumBody::from("hello"), 5);
        assert_eq!(body.size_hint().exact(), Some(5));

        let collected = AxumBody::new(body).collect().await.unwrap().to_bytes();
        assert_eq!(&collected[..], b"hello");
    }
}
