//! One chunk of an object, sealed under its DEK.
//!
//! A chunk is `ciphertext ‖ tag`, 16 bytes longer than its plaintext. Its nonce is not
//! stored: it is *derived* from where the chunk sits in the object —
//!
//! ```text
//! nonce (12 bytes) = slot (u32 big-endian) ‖ chunk index (u64 big-endian)
//! ```
//!
//! — which is what makes a range GET possible without an index of nonces, and which is
//! safe exactly because the DEK is generated per object and a (slot, chunk) position is
//! written once under it.
//!
//! A **slot** is not the S3 part number. S3 lets a client re-upload part 3, replacing the
//! first attempt, and sealing the replacement at the same position would reuse a nonce
//! under the same key — which under AES-GCM leaks the XOR of the two plaintexts and
//! forges the authentication key. So every `UploadPart` call is handed a slot the upload
//! has never issued before; the part number stays what the client called it, and the
//! index records which slot each completed part was sealed in. A single-shot `PutObject`
//! is slot 0.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::Nonce;

use gateway_core::GatewayError;

use crate::keys::DataKey;

/// AES-GCM's authentication tag, appended to every chunk.
pub const TAG_BYTES: usize = 16;
/// AES-GCM's nonce.
pub const IV_BYTES: usize = 12;

/// Domain separation, so a chunk cannot be replayed as a wrapped key or a sealed
/// credential even if the same key material were ever reused.
const CHUNK_AAD: &[u8] = b"confidential-s3/v1/object.chunk";

/// The nonce for a chunk at a given position.
fn nonce_for(slot: u32, index: u64) -> [u8; IV_BYTES] {
    let mut nonce = [0u8; IV_BYTES];
    nonce[..4].copy_from_slice(&slot.to_be_bytes());
    nonce[4..].copy_from_slice(&index.to_be_bytes());
    nonce
}

/// Seal one chunk of plaintext at `(slot, index)`.
pub fn seal_chunk(
    key: &DataKey,
    slot: u32,
    index: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, GatewayError> {
    key.cipher()
        .encrypt(
            Nonce::from_slice(&nonce_for(slot, index)),
            Payload {
                msg: plaintext,
                aad: CHUNK_AAD,
            },
        )
        .map_err(|_| GatewayError::Server("could not seal an object chunk".into()))
}

/// Open one chunk.
///
/// Failure means the ciphertext, the position or the key is not what it should be. The
/// client is told the object could not be served, never which of the three it was.
pub fn open_chunk(
    key: &DataKey,
    slot: u32,
    index: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>, GatewayError> {
    key.cipher()
        .decrypt(
            Nonce::from_slice(&nonce_for(slot, index)),
            Payload {
                msg: ciphertext,
                aad: CHUNK_AAD,
            },
        )
        .map_err(|_| {
            GatewayError::Server("an object chunk failed authentication and was not served".into())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> DataKey {
        DataKey::from_bytes([42u8; 32])
    }

    #[test]
    fn a_sealed_chunk_opens_at_the_position_it_was_sealed_at() {
        let sealed = seal_chunk(&key(), 3, 7, b"the quick brown fox").unwrap();
        assert_eq!(sealed.len(), b"the quick brown fox".len() + TAG_BYTES);

        let opened = open_chunk(&key(), 3, 7, &sealed).unwrap();
        assert_eq!(opened, b"the quick brown fox");
    }

    #[test]
    fn a_chunk_moved_to_another_position_does_not_open() {
        // Reordering or splicing the ciphertext on the backend has to fail, not silently
        // serve the wrong bytes: the position is the nonce.
        let sealed = seal_chunk(&key(), 0, 1, b"second chunk").unwrap();

        assert!(open_chunk(&key(), 0, 2, &sealed).is_err());
        assert!(open_chunk(&key(), 1, 1, &sealed).is_err());
    }

    #[test]
    fn a_chunk_from_another_object_does_not_open() {
        let sealed = seal_chunk(&key(), 0, 0, b"somebody else's bytes").unwrap();
        let other = DataKey::from_bytes([43u8; 32]);

        assert!(open_chunk(&other, 0, 0, &sealed).is_err());
    }

    #[test]
    fn a_flipped_bit_is_caught_by_the_tag() {
        let mut sealed = seal_chunk(&key(), 0, 0, b"integrity matters").unwrap();
        sealed[0] ^= 0x01;

        assert!(open_chunk(&key(), 0, 0, &sealed).is_err());
    }

    #[test]
    fn an_empty_chunk_is_still_authenticated() {
        let sealed = seal_chunk(&key(), 0, 0, b"").unwrap();
        assert_eq!(sealed.len(), TAG_BYTES);
        assert_eq!(open_chunk(&key(), 0, 0, &sealed).unwrap(), b"");
    }

    #[test]
    fn a_slot_can_never_collide_with_a_chunk_index() {
        assert_ne!(nonce_for(0, 1), nonce_for(1, 0));
        assert_ne!(nonce_for(0, 0), nonce_for(0, 1));
        // The slot occupies the high four bytes, the index the low eight.
        assert_eq!(nonce_for(1, 0), [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(nonce_for(0, 1), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    }
}
