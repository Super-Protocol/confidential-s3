//! How an object's plaintext maps onto the ciphertext sitting on the backend.
//!
//! This is the arithmetic that makes ADR-001 §5's range GET work. An object is an
//! ordered list of parts (one for a `PutObject`, one per completed part for a multipart
//! upload); each part is a run of fixed-size plaintext chunks, each 16 bytes longer in
//! ciphertext. Because both runs are contiguous and in the same order, *any* plaintext
//! range maps to exactly one contiguous ciphertext range — so a range GET is one request
//! to the backend, not one per chunk.
//!
//! Nothing here touches a key. It is pure arithmetic over what the index recorded, which
//! is why the awkward cases — a range landing mid-chunk, a range spanning a part
//! boundary, a zero-length part — are tested here rather than through a live backend.

use serde::{Deserialize, Serialize};

use gateway_core::GatewayError;

use crate::chunk::TAG_BYTES;

/// One completed part of an object, as the index records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartLayout {
    /// The nonce space this part's chunks were sealed in. See [`crate::chunk`].
    pub slot: u32,
    /// Plaintext length. The ciphertext is longer by a tag per chunk.
    #[serde(rename = "len")]
    pub plain_len: u64,
}

/// The shape of an object's content: its chunk size and its parts, in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectLayout {
    /// Plaintext bytes per chunk. Fixed when the object was written and never changes —
    /// a deployment that raises the default keeps serving older objects at their own.
    #[serde(rename = "chunk")]
    pub chunk_size: u32,
    pub parts: Vec<PartLayout>,
}

/// One chunk a request has to fetch and open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkRef {
    pub slot: u32,
    pub index: u64,
    /// Bytes to read from the ciphertext stream for this chunk, tag included.
    pub cipher_len: usize,
}

/// The ciphertext to ask the backend for, and what to do with it once it arrives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CipherRange {
    /// Offset of the first byte to fetch. Contiguous by construction.
    pub cipher_offset: u64,
    pub cipher_len: u64,
    pub chunks: Vec<ChunkRef>,
    /// Plaintext bytes to discard from the front of the first opened chunk.
    pub skip: u64,
    /// Plaintext bytes to emit once `skip` is past — the length the client is told.
    pub take: u64,
}

impl ObjectLayout {
    /// The layout of an object written in one `PutObject`.
    pub fn single(chunk_size: u32, plain_len: u64) -> Self {
        Self {
            chunk_size,
            parts: vec![PartLayout { slot: 0, plain_len }],
        }
    }

    pub fn plain_len(&self) -> u64 {
        self.parts.iter().map(|part| part.plain_len).sum()
    }

    pub fn cipher_len(&self) -> u64 {
        self.parts
            .iter()
            .map(|part| part_cipher_len(part.plain_len, self.chunk_size))
            .sum()
    }

    /// Resolve a plaintext range (inclusive, already clamped by [`parse_range`]) into the
    /// ciphertext to fetch and the chunks to open. `None` means the whole object.
    pub fn resolve(&self, range: Option<(u64, u64)>) -> CipherRange {
        let plain_len = self.plain_len();
        let empty = CipherRange {
            cipher_offset: 0,
            cipher_len: 0,
            chunks: Vec::new(),
            skip: 0,
            take: 0,
        };
        if plain_len == 0 {
            return empty;
        }

        let (start, end) = range.unwrap_or((0, plain_len - 1));
        if start > end || start >= plain_len {
            return empty;
        }
        let end = end.min(plain_len - 1);

        let chunk = u64::from(self.chunk_size);
        let mut chunks = Vec::new();
        let mut cipher_offset = None;
        let mut skip = 0;
        let mut plain_base = 0u64;
        let mut cipher_base = 0u64;

        for part in &self.parts {
            let part_end = plain_base + part.plain_len;
            // `part_end > start` rather than `>=`: a part ending exactly where the range
            // begins contributes nothing, and a zero-length part contributes nothing at
            // all — it has no chunks to open.
            if part.plain_len > 0 && part_end > start && plain_base <= end {
                for index in 0..chunk_count(part.plain_len, chunk) {
                    let offset = index * chunk;
                    let chunk_plain_len = chunk.min(part.plain_len - offset);
                    let chunk_start = plain_base + offset;
                    let chunk_end = chunk_start + chunk_plain_len;

                    if chunk_end > start && chunk_start <= end {
                        if cipher_offset.is_none() {
                            // All chunks but a part's last are full, so a chunk's offset
                            // inside its part is exactly `index * (chunk + tag)`.
                            cipher_offset = Some(cipher_base + index * (chunk + TAG_BYTES as u64));
                            skip = start - chunk_start;
                        }
                        chunks.push(ChunkRef {
                            slot: part.slot,
                            index,
                            cipher_len: chunk_plain_len as usize + TAG_BYTES,
                        });
                    }
                }
            }
            plain_base = part_end;
            cipher_base += part_cipher_len(part.plain_len, self.chunk_size);
        }

        CipherRange {
            cipher_offset: cipher_offset.unwrap_or(0),
            cipher_len: chunks.iter().map(|c| c.cipher_len as u64).sum(),
            chunks,
            skip,
            take: end - start + 1,
        }
    }
}

/// The ciphertext length of a part of `plain_len` plaintext bytes.
pub fn part_cipher_len(plain_len: u64, chunk_size: u32) -> u64 {
    plain_len + chunk_count(plain_len, u64::from(chunk_size)) * TAG_BYTES as u64
}

fn chunk_count(plain_len: u64, chunk: u64) -> u64 {
    plain_len.div_ceil(chunk)
}

/// Parse an HTTP `Range` header against a known object length.
///
/// Returns the inclusive plaintext range, or `None` when the header is absent or in a
/// form S3 ignores (multiple ranges, or a unit that is not `bytes` — S3 serves the whole
/// object rather than failing). A syntactically valid range that lies entirely past the
/// end of the object is the one case that is an error, and S3's error for it is 416.
pub fn parse_range(
    header: Option<&str>,
    plain_len: u64,
) -> Result<Option<(u64, u64)>, GatewayError> {
    let Some(header) = header else {
        return Ok(None);
    };
    let Some(spec) = header.trim().strip_prefix("bytes=") else {
        return Ok(None);
    };
    // S3 ignores a multi-range request and returns the whole object.
    if spec.contains(',') {
        return Ok(None);
    }

    let Some((first, last)) = spec.split_once('-') else {
        return Ok(None);
    };
    let (first, last) = (first.trim(), last.trim());

    let range = match (first.is_empty(), last.is_empty()) {
        // `bytes=-500` — the final 500 bytes, clamped to the whole object.
        (true, false) => {
            let suffix: u64 = last.parse().map_err(|_| unsatisfiable())?;
            if suffix == 0 {
                return Err(unsatisfiable());
            }
            (
                plain_len.saturating_sub(suffix),
                plain_len.saturating_sub(1),
            )
        }
        // `bytes=1000-` — from 1000 to the end.
        (false, true) => (
            first.parse().map_err(|_| unsatisfiable())?,
            plain_len.saturating_sub(1),
        ),
        (false, false) => (
            first.parse().map_err(|_| unsatisfiable())?,
            last.parse().map_err(|_| unsatisfiable())?,
        ),
        (true, true) => return Ok(None),
    };

    let (start, end) = range;
    if start > end || start >= plain_len {
        return Err(unsatisfiable());
    }
    Ok(Some((start, end.min(plain_len - 1))))
}

fn unsatisfiable() -> GatewayError {
    GatewayError::InvalidRange
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHUNK: u32 = 16;

    fn layout(parts: &[(u32, u64)]) -> ObjectLayout {
        ObjectLayout {
            chunk_size: CHUNK,
            parts: parts
                .iter()
                .map(|&(slot, plain_len)| PartLayout { slot, plain_len })
                .collect(),
        }
    }

    #[test]
    fn a_part_costs_one_tag_per_chunk() {
        assert_eq!(part_cipher_len(0, CHUNK), 0);
        assert_eq!(part_cipher_len(1, CHUNK), 1 + 16);
        assert_eq!(part_cipher_len(16, CHUNK), 16 + 16);
        assert_eq!(part_cipher_len(17, CHUNK), 17 + 32);
        assert_eq!(part_cipher_len(48, CHUNK), 48 + 48);
    }

    #[test]
    fn the_whole_of_a_single_part_object_is_every_chunk_in_order() {
        let resolved = layout(&[(0, 40)]).resolve(None);

        assert_eq!(resolved.cipher_offset, 0);
        assert_eq!(resolved.skip, 0);
        assert_eq!(resolved.take, 40);
        assert_eq!(
            resolved.chunks,
            vec![
                ChunkRef {
                    slot: 0,
                    index: 0,
                    cipher_len: 32
                },
                ChunkRef {
                    slot: 0,
                    index: 1,
                    cipher_len: 32
                },
                ChunkRef {
                    slot: 0,
                    index: 2,
                    cipher_len: 24
                },
            ]
        );
        assert_eq!(resolved.cipher_len, 88);
        assert_eq!(resolved.cipher_len, layout(&[(0, 40)]).cipher_len());
    }

    #[test]
    fn a_range_inside_one_chunk_fetches_only_that_chunk() {
        // The whole point of chunking: 4 bytes out of a large object cost one chunk.
        let resolved = layout(&[(0, 1000)]).resolve(Some((20, 23)));

        assert_eq!(resolved.chunks.len(), 1);
        assert_eq!(resolved.chunks[0].index, 1);
        // Chunk 1 starts after one full chunk of ciphertext.
        assert_eq!(resolved.cipher_offset, 32);
        assert_eq!(resolved.cipher_len, 32);
        assert_eq!(resolved.skip, 4);
        assert_eq!(resolved.take, 4);
    }

    #[test]
    fn a_range_spanning_a_part_boundary_stays_one_contiguous_fetch() {
        // Parts concatenate in both plaintext and ciphertext, which is what lets a range
        // crossing them be served by a single backend GET.
        let object = layout(&[(0, 32), (1, 32)]);
        let resolved = object.resolve(Some((30, 33)));

        assert_eq!(
            resolved.chunks,
            vec![
                ChunkRef {
                    slot: 0,
                    index: 1,
                    cipher_len: 32
                },
                ChunkRef {
                    slot: 1,
                    index: 0,
                    cipher_len: 32
                },
            ]
        );
        // Part 0 is 32 + 32 = 64 ciphertext bytes; its second chunk starts at 32.
        assert_eq!(resolved.cipher_offset, 32);
        assert_eq!(resolved.cipher_len, 64);
        assert_eq!(resolved.skip, 14);
        assert_eq!(resolved.take, 4);
    }

    #[test]
    fn the_last_byte_of_an_object_is_reachable() {
        let resolved = layout(&[(0, 33)]).resolve(Some((32, 32)));

        assert_eq!(
            resolved.chunks,
            vec![ChunkRef {
                slot: 0,
                index: 2,
                cipher_len: 17
            }]
        );
        assert_eq!(resolved.cipher_offset, 64);
        assert_eq!(resolved.skip, 0);
        assert_eq!(resolved.take, 1);
    }

    #[test]
    fn a_zero_length_part_is_skipped_without_shifting_anything() {
        // A client may complete a multipart upload with an empty final part.
        let object = layout(&[(0, 16), (1, 0), (2, 16)]);
        assert_eq!(object.plain_len(), 32);
        assert_eq!(object.cipher_len(), 64);

        let resolved = object.resolve(Some((16, 31)));
        assert_eq!(
            resolved.chunks,
            vec![ChunkRef {
                slot: 2,
                index: 0,
                cipher_len: 32
            }]
        );
        assert_eq!(resolved.cipher_offset, 32);
    }

    #[test]
    fn an_empty_object_resolves_to_nothing_to_fetch() {
        let resolved = layout(&[(0, 0)]).resolve(None);

        assert!(resolved.chunks.is_empty());
        assert_eq!(resolved.cipher_len, 0);
        assert_eq!(resolved.take, 0);
    }

    #[test]
    fn ranges_are_read_the_way_s3_reads_them() {
        assert_eq!(parse_range(None, 100).unwrap(), None);
        assert_eq!(parse_range(Some("bytes=0-9"), 100).unwrap(), Some((0, 9)));
        assert_eq!(parse_range(Some("bytes=90-"), 100).unwrap(), Some((90, 99)));
        assert_eq!(parse_range(Some("bytes=-10"), 100).unwrap(), Some((90, 99)));
        // A suffix longer than the object is the whole object, not an error.
        assert_eq!(parse_range(Some("bytes=-500"), 100).unwrap(), Some((0, 99)));
        // An end past the object is clamped, as S3 does.
        assert_eq!(
            parse_range(Some("bytes=95-500"), 100).unwrap(),
            Some((95, 99))
        );
        // Multi-range and unknown units: S3 serves the whole object.
        assert_eq!(parse_range(Some("bytes=0-1,5-6"), 100).unwrap(), None);
        assert_eq!(parse_range(Some("items=0-1"), 100).unwrap(), None);
    }

    #[test]
    fn a_range_past_the_end_is_the_one_range_error_s3_reports() {
        assert!(matches!(
            parse_range(Some("bytes=100-200"), 100),
            Err(GatewayError::InvalidRange)
        ));
        assert!(matches!(
            parse_range(Some("bytes=9-1"), 100),
            Err(GatewayError::InvalidRange)
        ));
        assert!(matches!(
            parse_range(Some("bytes=abc-"), 100),
            Err(GatewayError::InvalidRange)
        ));
    }

    #[test]
    fn a_layout_round_trips_through_the_form_the_index_stores() {
        let object = layout(&[(0, 5), (7, 9)]);
        let json = serde_json::to_string(&object).unwrap();
        assert_eq!(
            json,
            r#"{"chunk":16,"parts":[{"slot":0,"len":5},{"slot":7,"len":9}]}"#
        );
        assert_eq!(serde_json::from_str::<ObjectLayout>(&json).unwrap(), object);
    }
}
