//! Sealing and opening an object as it flows through, without ever holding it.
//!
//! Both directions are stream adapters over `Bytes`: at most one chunk — 4 MiB by
//! default — is in memory at a time, whatever the object's size. That is what keeps a
//! 50 GiB upload from being a 50 GiB allocation, and it is why these are adapters rather
//! than functions over a buffer.
//!
//! Re-chunking is the fiddly part and is entirely here: what arrives from the network is
//! arbitrary-sized frames, what the cipher needs is exact chunks, and what the client
//! asked for is some byte range that begins and ends inside chunks it never sees.

use std::collections::VecDeque;

use bytes::{Buf, Bytes, BytesMut};
use futures_util::stream::{unfold, Stream, StreamExt};

use gateway_core::GatewayError;

use crate::chunk::{open_chunk, seal_chunk};
use crate::keys::DataKey;
use crate::layout::ChunkRef;

/// A stream of plaintext frames, as the client's body or the backend's response arrives.
pub type ByteStream = std::pin::Pin<Box<dyn Stream<Item = Result<Bytes, GatewayError>> + Send>>;

struct Sealing {
    inner: ByteStream,
    buffer: BytesMut,
    key: DataKey,
    slot: u32,
    index: u64,
    chunk_size: usize,
    input_done: bool,
}

/// Seal `inner`'s plaintext into chunks of `chunk_size`, in order, at `slot`.
///
/// The final chunk is short unless the plaintext divides exactly; an empty input seals
/// nothing at all, which is what makes a zero-length object zero ciphertext bytes.
pub fn encrypting_stream(
    inner: ByteStream,
    key: DataKey,
    slot: u32,
    chunk_size: usize,
) -> impl Stream<Item = Result<Bytes, GatewayError>> + Send {
    let state = Sealing {
        inner,
        buffer: BytesMut::with_capacity(chunk_size.min(1024 * 1024)),
        key,
        slot,
        index: 0,
        chunk_size,
        input_done: false,
    };

    unfold(Some(state), |state| async move {
        let mut state = state?;
        loop {
            if state.buffer.len() >= state.chunk_size {
                let plaintext = state.buffer.split_to(state.chunk_size).freeze();
                let sealed = seal_chunk(&state.key, state.slot, state.index, &plaintext);
                state.index += 1;
                return Some(match sealed {
                    Ok(bytes) => (Ok(Bytes::from(bytes)), Some(state)),
                    // Stop on failure: a half-written object must not reach the backend
                    // looking complete.
                    Err(err) => (Err(err), None),
                });
            }

            if state.input_done {
                if state.buffer.is_empty() {
                    return None;
                }
                let plaintext = state.buffer.split().freeze();
                let sealed = seal_chunk(&state.key, state.slot, state.index, &plaintext);
                state.index += 1;
                return Some(match sealed {
                    Ok(bytes) => (Ok(Bytes::from(bytes)), Some(state)),
                    Err(err) => (Err(err), None),
                });
            }

            match state.inner.next().await {
                Some(Ok(bytes)) => state.buffer.extend_from_slice(&bytes),
                Some(Err(err)) => return Some((Err(err), None)),
                None => state.input_done = true,
            }
        }
    })
}

struct Opening {
    inner: ByteStream,
    buffer: BytesMut,
    key: DataKey,
    chunks: VecDeque<ChunkRef>,
    skip: u64,
    remaining: u64,
}

/// Open exactly the chunks of a resolved range and emit the plaintext the client asked
/// for — dropping the `skip` bytes at the front of the first chunk and stopping after
/// `take`.
///
/// `inner` must deliver the ciphertext those chunks occupy, in order, and nothing else;
/// the backend's `Range` response is what guarantees that. Running out early is an
/// error, not a short object: the index says how long the object is, so a truncated
/// stream means the backend's copy no longer matches it.
pub fn decrypting_stream(
    inner: ByteStream,
    key: DataKey,
    chunks: Vec<ChunkRef>,
    skip: u64,
    take: u64,
) -> impl Stream<Item = Result<Bytes, GatewayError>> + Send {
    let state = Opening {
        inner,
        buffer: BytesMut::new(),
        key,
        chunks: chunks.into(),
        skip,
        remaining: take,
    };

    unfold(Some(state), |state| async move {
        let mut state = state?;
        loop {
            if state.remaining == 0 {
                return None;
            }

            let Some(chunk) = state.chunks.front().copied() else {
                // The layout said there was nothing left to open, but the caller still
                // expects bytes: the index and the ciphertext disagree.
                return Some((Err(truncated()), None));
            };

            if state.buffer.len() < chunk.cipher_len {
                match state.inner.next().await {
                    Some(Ok(bytes)) => {
                        state.buffer.extend_from_slice(&bytes);
                        continue;
                    }
                    Some(Err(err)) => return Some((Err(err), None)),
                    None => return Some((Err(truncated()), None)),
                }
            }

            state.chunks.pop_front();
            let ciphertext = state.buffer.split_to(chunk.cipher_len).freeze();
            let mut plaintext = match open_chunk(&state.key, chunk.slot, chunk.index, &ciphertext) {
                Ok(plaintext) => Bytes::from(plaintext),
                Err(err) => return Some((Err(err), None)),
            };

            // Only the first chunk of a range can start mid-chunk.
            let skip = state.skip.min(plaintext.len() as u64);
            plaintext.advance(skip as usize);
            state.skip -= skip;

            if plaintext.len() as u64 > state.remaining {
                plaintext.truncate(state.remaining as usize);
            }
            state.remaining -= plaintext.len() as u64;

            if plaintext.is_empty() {
                continue;
            }
            return Some((Ok(plaintext), Some(state)));
        }
    })
}

fn truncated() -> GatewayError {
    GatewayError::Backend("the object's ciphertext is shorter than the index records".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::ObjectLayout;

    const CHUNK: usize = 16;

    fn key() -> DataKey {
        DataKey::from_bytes([9u8; 32])
    }

    /// A stream that hands the bytes over in the awkward frame sizes a network produces.
    fn framed(data: &[u8], frame: usize) -> ByteStream {
        let frames: Vec<Result<Bytes, GatewayError>> = data
            .chunks(frame.max(1))
            .map(|slice| Ok(Bytes::copy_from_slice(slice)))
            .collect();
        Box::pin(futures_util::stream::iter(frames))
    }

    async fn collect(
        stream: impl Stream<Item = Result<Bytes, GatewayError>>,
    ) -> Result<Vec<u8>, GatewayError> {
        let mut out = Vec::new();
        let mut stream = Box::pin(stream);
        while let Some(next) = stream.next().await {
            out.extend_from_slice(&next?);
        }
        Ok(out)
    }

    fn plaintext(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[tokio::test]
    async fn sealing_then_opening_returns_the_original_whatever_the_frame_sizes() {
        for len in [0usize, 1, 15, 16, 17, 48, 100] {
            for frame in [1usize, 7, 16, 1024] {
                let data = plaintext(len);
                let sealed = collect(encrypting_stream(framed(&data, frame), key(), 0, CHUNK))
                    .await
                    .unwrap();

                let object = ObjectLayout::single(CHUNK as u32, len as u64);
                assert_eq!(sealed.len() as u64, object.cipher_len(), "len={len}");

                let resolved = object.resolve(None);
                let opened = collect(decrypting_stream(
                    framed(&sealed, frame),
                    key(),
                    resolved.chunks,
                    resolved.skip,
                    resolved.take,
                ))
                .await
                .unwrap();
                assert_eq!(opened, data, "len={len} frame={frame}");
            }
        }
    }

    #[tokio::test]
    async fn a_range_opens_only_its_covering_chunks_and_trims_both_ends() {
        let data = plaintext(100);
        let sealed = collect(encrypting_stream(framed(&data, 13), key(), 0, CHUNK))
            .await
            .unwrap();

        let object = ObjectLayout::single(CHUNK as u32, 100);
        let resolved = object.resolve(Some((20, 40)));
        // Chunks 1 and 2 only — 20..=40 spans them and nothing else.
        assert_eq!(resolved.chunks.len(), 2);

        let slice = &sealed[resolved.cipher_offset as usize
            ..(resolved.cipher_offset + resolved.cipher_len) as usize];
        let opened = collect(decrypting_stream(
            framed(slice, 5),
            key(),
            resolved.chunks,
            resolved.skip,
            resolved.take,
        ))
        .await
        .unwrap();

        assert_eq!(opened, data[20..=40]);
    }

    #[tokio::test]
    async fn ciphertext_that_stops_early_is_an_error_not_a_short_read() {
        let data = plaintext(48);
        let sealed = collect(encrypting_stream(framed(&data, 48), key(), 0, CHUNK))
            .await
            .unwrap();

        let resolved = ObjectLayout::single(CHUNK as u32, 48).resolve(None);
        let truncated = &sealed[..sealed.len() - 10];

        let err = collect(decrypting_stream(
            framed(truncated, 64),
            key(),
            resolved.chunks,
            resolved.skip,
            resolved.take,
        ))
        .await
        .unwrap_err();
        assert!(matches!(err, GatewayError::Backend(_)), "{err:?}");
    }

    #[tokio::test]
    async fn ciphertext_tampered_with_on_the_backend_is_never_served() {
        let data = plaintext(32);
        let mut sealed = collect(encrypting_stream(framed(&data, 32), key(), 0, CHUNK))
            .await
            .unwrap();
        sealed[3] ^= 0xff;

        let resolved = ObjectLayout::single(CHUNK as u32, 32).resolve(None);
        assert!(collect(decrypting_stream(
            framed(&sealed, 64),
            key(),
            resolved.chunks,
            resolved.skip,
            resolved.take,
        ))
        .await
        .is_err());
    }

    #[tokio::test]
    async fn an_error_on_the_way_in_stops_the_seal_rather_than_sealing_a_short_object() {
        let failing: ByteStream = Box::pin(futures_util::stream::iter(vec![
            Ok(Bytes::from_static(b"first frame that is long enough")),
            Err(GatewayError::Proxy("the client hung up".into())),
        ]));

        assert!(collect(encrypting_stream(failing, key(), 0, CHUNK))
            .await
            .is_err());
    }
}
