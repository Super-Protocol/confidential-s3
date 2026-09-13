//! The two keys of the envelope, and the one prefix the backend ever sees.
//!
//! ```text
//! master key (k8s Secret)  →  bucket KEK (sealed, `buckets.wrapped_kek`)
//!                          →  object DEK (wrapped, `encrypted_objects.wrapped_dek`)
//!                          →  the object's chunks
//! ```
//!
//! Each level is opened only to open the next, and only in memory. The consequence
//! ADR-001 §5 accepts in as many words: without this deployment's database *and* its
//! master key, the ciphertext on the backend is unreadable — by us as much as by anyone.

use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload};
use aes_gcm::{AeadCore, Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;

use gateway_core::GatewayError;

use crate::chunk::{IV_BYTES, TAG_BYTES};

/// AES-256 everywhere: master key, KEK and DEK are all 32 bytes.
pub const KEY_BYTES: usize = 32;

/// Plaintext chunk size. 4 MiB per ADR-001 §5: large enough that the 16-byte tag is
/// noise (0.0004%), small enough that a small range GET does not drag megabytes over the
/// wire to serve a few bytes.
pub const DEFAULT_CHUNK_SIZE: u32 = 4 * 1024 * 1024;

/// Everything an encrypted bucket writes to the backend lives under this prefix.
///
/// The backend owner sees one folder of opaque names and nothing else — no object names,
/// no directory structure, no sizes that are not padded by the tags.
pub const ENCRYPTED_PREFIX: &str = "__swarm_encrypted/";

/// Additional authenticated data for a wrapped DEK. Mirrors the sealed-value format's
/// domain separation, so a wrapped DEK cannot be replayed as anything else.
const DEK_AAD: &[u8] = b"confidential-s3/v1/object.dek";

/// A bucket's key-encryption key, opened from `buckets.wrapped_kek`.
#[derive(Clone, PartialEq, Eq)]
pub struct BucketKek([u8; KEY_BYTES]);

/// An object's data-encryption key. Never leaves the process in the clear.
#[derive(Clone, PartialEq, Eq)]
pub struct DataKey([u8; KEY_BYTES]);

impl std::fmt::Debug for BucketKek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BucketKek(<redacted>)")
    }
}

impl std::fmt::Debug for DataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DataKey(<redacted>)")
    }
}

impl BucketKek {
    /// Read the KEK as the control plane wrote it: `randomBytes(32).toString('base64')`,
    /// sealed under the master key. The caller has already unsealed the outer layer.
    pub fn from_unsealed(value: &str) -> Result<Self, GatewayError> {
        Ok(Self(key_bytes(value, "bucket KEK")?))
    }

    pub fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
        Self(bytes)
    }

    /// Wrap a freshly generated DEK for storage in the object index.
    pub fn wrap(&self, dek: &DataKey) -> Result<String, GatewayError> {
        let cipher = Aes256Gcm::new(self.0.as_slice().into());
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let sealed = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &dek.0,
                    aad: DEK_AAD,
                },
            )
            .map_err(|_| GatewayError::Server("could not wrap a data key".into()))?;

        // iv ‖ tag ‖ ciphertext, the same order the sealed-value format uses, so both
        // envelopes in this system read the same way.
        let (ciphertext, tag) = sealed.split_at(sealed.len() - TAG_BYTES);
        let mut body = Vec::with_capacity(IV_BYTES + sealed.len());
        body.extend_from_slice(&nonce);
        body.extend_from_slice(tag);
        body.extend_from_slice(ciphertext);
        Ok(URL_SAFE_NO_PAD.encode(body))
    }

    /// Open a wrapped DEK from the object index.
    ///
    /// Every failure is the same error: a caller can do nothing different for the wrong
    /// KEK than for a tampered row, and saying which it was would be an oracle.
    pub fn unwrap_dek(&self, wrapped: &str) -> Result<DataKey, GatewayError> {
        let decoded = URL_SAFE_NO_PAD
            .decode(wrapped)
            .map_err(|_| unreadable_dek())?;
        if decoded.len() < IV_BYTES + TAG_BYTES {
            return Err(unreadable_dek());
        }

        let (iv, rest) = decoded.split_at(IV_BYTES);
        let (tag, ciphertext) = rest.split_at(TAG_BYTES);
        let mut sealed = Vec::with_capacity(ciphertext.len() + TAG_BYTES);
        sealed.extend_from_slice(ciphertext);
        sealed.extend_from_slice(tag);

        let plaintext = Aes256Gcm::new(self.0.as_slice().into())
            .decrypt(
                Nonce::from_slice(iv),
                Payload {
                    msg: &sealed,
                    aad: DEK_AAD,
                },
            )
            .map_err(|_| unreadable_dek())?;

        let bytes: [u8; KEY_BYTES] = plaintext.try_into().map_err(|_| unreadable_dek())?;
        Ok(DataKey(bytes))
    }
}

impl DataKey {
    /// A fresh key for one object. The only place a DEK is ever created.
    pub fn generate() -> Self {
        Self(Aes256Gcm::generate_key(&mut OsRng).into())
    }

    pub fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
        Self(bytes)
    }

    pub(crate) fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new(self.0.as_slice().into())
    }
}

/// Accept the key in either encoding the control plane might have written it in, and
/// insist on the exact length — a short key is a misconfiguration, not a weaker key.
fn key_bytes(value: &str, what: &str) -> Result<[u8; KEY_BYTES], GatewayError> {
    let value = value.trim();
    let decoded = [
        STANDARD.decode(value).ok(),
        URL_SAFE_NO_PAD.decode(value).ok(),
    ]
    .into_iter()
    .flatten()
    .find(|bytes| bytes.len() == KEY_BYTES)
    .ok_or_else(|| {
        // Never the value itself: it is a key.
        GatewayError::Config(format!("the {} must decode to {} bytes", what, KEY_BYTES))
    })?;

    let mut bytes = [0u8; KEY_BYTES];
    bytes.copy_from_slice(&decoded);
    Ok(bytes)
}

/// A fresh opaque key under `__swarm_encrypted/`.
///
/// 128 random bits and nothing else: the backend owner must not be able to read the
/// object's name, its type, its age or its place in a folder tree out of the key. The
/// index is what remembers which key is which object.
pub fn opaque_backend_key() -> String {
    use aes_gcm::aead::rand_core::RngCore;

    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let mut key = String::with_capacity(ENCRYPTED_PREFIX.len() + 32);
    key.push_str(ENCRYPTED_PREFIX);
    for byte in bytes {
        key.push_str(&format!("{:02x}", byte));
    }
    key
}

fn unreadable_dek() -> GatewayError {
    GatewayError::Server("the object's data key could not be opened".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kek() -> BucketKek {
        BucketKek::from_bytes([7u8; KEY_BYTES])
    }

    #[test]
    fn a_wrapped_key_comes_back_out_of_its_wrapping() {
        let dek = DataKey::generate();
        let wrapped = kek().wrap(&dek).unwrap();

        assert_eq!(kek().unwrap_dek(&wrapped).unwrap(), dek);
    }

    #[test]
    fn a_different_bucket_key_cannot_open_it() {
        // The point of a per-bucket KEK: one bucket's index row is useless to another.
        let wrapped = kek().wrap(&DataKey::generate()).unwrap();
        let other = BucketKek::from_bytes([8u8; KEY_BYTES]);

        assert!(other.unwrap_dek(&wrapped).is_err());
    }

    #[test]
    fn a_tampered_wrapping_fails_to_authenticate_rather_than_yielding_a_key() {
        let wrapped = kek().wrap(&DataKey::generate()).unwrap();
        let mut bytes = URL_SAFE_NO_PAD.decode(&wrapped).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;

        assert!(kek().unwrap_dek(&URL_SAFE_NO_PAD.encode(&bytes)).is_err());
    }

    #[test]
    fn every_generated_key_is_a_new_one() {
        assert_ne!(DataKey::generate(), DataKey::generate());
    }

    #[test]
    fn the_kek_is_read_in_the_encoding_the_control_plane_writes() {
        // `randomBytes(32).toString('base64')`, per BucketsService.
        let raw = [3u8; KEY_BYTES];
        let kek = BucketKek::from_unsealed(&STANDARD.encode(raw)).unwrap();
        assert_eq!(kek, BucketKek::from_bytes(raw));
    }

    #[test]
    fn a_key_of_the_wrong_length_is_refused_without_echoing_it() {
        let err = BucketKek::from_unsealed(&STANDARD.encode([1u8; 16])).unwrap_err();
        let rendered = err.to_string();
        assert!(rendered.contains("32 bytes"), "{rendered}");
        assert!(!rendered.contains("AQEB"), "{rendered}");
    }

    #[test]
    fn a_backend_key_carries_nothing_but_randomness() {
        let key = opaque_backend_key();

        assert!(key.starts_with(ENCRYPTED_PREFIX));
        let name = &key[ENCRYPTED_PREFIX.len()..];
        assert_eq!(name.len(), 32);
        assert!(name.chars().all(|c| c.is_ascii_hexdigit()));
        // No structure to read: two objects written a moment apart share nothing.
        assert_ne!(opaque_backend_key(), opaque_backend_key());
    }

    #[test]
    fn no_key_type_can_be_printed_by_accident() {
        assert_eq!(format!("{:?}", kek()), "BucketKek(<redacted>)");
        assert_eq!(format!("{:?}", DataKey::generate()), "DataKey(<redacted>)");
    }
}
