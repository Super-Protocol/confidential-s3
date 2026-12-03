//! Opening the secrets the control plane sealed under the app master key.
//!
//! The format is specified in `docs/contracts/control-plane-state.md` and implemented
//! twice: here, and in `contracts/src/sealed-value.ts`. Both sides are tested against
//! `contracts/fixtures/sealed-value-vectors.json`, so neither can drift alone.
//!
//! ```text
//! v1:<purpose>:<base64url(iv ‖ tag ‖ ciphertext)>        iv 12 bytes, tag 16 bytes
//! ```
//!
//! AES-256-GCM, with `confidential-s3/v1/<purpose>` as additional authenticated data.
//! The purpose travels in the clear *and* in the AAD, so a ciphertext lifted from one
//! column into another fails to authenticate rather than decrypting into the wrong
//! meaning.
//!
//! The gateway needs this to reach an external backend: `gateway_buckets` hands it the
//! backend credentials sealed, and nothing else in the deployment may open them.

use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hkdf::Hkdf;
use sha2::Sha256;

use crate::GatewayError;

const VERSION: &str = "v1";
const IV_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
/// AES-256. Anything else is a misconfiguration, not a shorter key.
pub const MASTER_KEY_BYTES: usize = 32;

/// What a sealed value is for. Part of the AAD, so it cannot be changed after sealing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealPurpose {
    BackStorageAccessKeyId,
    BackStorageSecretAccessKey,
    /// Used by the encryption stage; opened the same way.
    BucketKek,
}

impl SealPurpose {
    pub fn as_str(&self) -> &'static str {
        match self {
            SealPurpose::BackStorageAccessKeyId => "back_storage.access_key_id",
            SealPurpose::BackStorageSecretAccessKey => "back_storage.secret_access_key",
            SealPurpose::BucketKek => "bucket.kek",
        }
    }

    fn aad(&self) -> String {
        format!("confidential-s3/{}/{}", VERSION, self.as_str())
    }
}

impl fmt::Display for SealPurpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The app master key, held in one type so it cannot be printed by accident.
#[derive(Clone, PartialEq, Eq)]
pub struct MasterKey([u8; MASTER_KEY_BYTES]);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

impl MasterKey {
    /// Parse the key as the chart supplies it: hex or base64, 32 bytes either way.
    ///
    /// Mirrors `parseMasterKey` in the control plane's `config/env.ts` — the two read the
    /// same Kubernetes Secret, and a key one of them accepts and the other rejects is a
    /// deployment that half starts.
    pub fn parse(raw: &str) -> Result<Self, GatewayError> {
        let raw = raw.trim();
        let candidates: Vec<Vec<u8>> = if !raw.is_empty()
            && raw.len().is_multiple_of(2)
            && raw.bytes().all(|b| b.is_ascii_hexdigit())
        {
            hex_decode(raw).into_iter().collect()
        } else {
            [
                base64::engine::general_purpose::STANDARD.decode(raw).ok(),
                URL_SAFE_NO_PAD.decode(raw).ok(),
            ]
            .into_iter()
            .flatten()
            .collect()
        };

        let key = candidates
            .into_iter()
            .find(|bytes| bytes.len() == MASTER_KEY_BYTES)
            .ok_or_else(|| {
                // The value itself never reaches the message: it is the master key.
                GatewayError::Config(format!(
                    "the master key must decode to {} bytes of hex or base64",
                    MASTER_KEY_BYTES
                ))
            })?;

        let mut bytes = [0u8; MASTER_KEY_BYTES];
        bytes.copy_from_slice(&key);
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; MASTER_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new(self.0.as_slice().into())
    }

    /// A 32-byte subkey for one named purpose, HKDF-SHA256 off the master key.
    ///
    /// The master key's bytes stay inside this type: a caller names what the subkey is
    /// for and gets a key that is useless for anything else, and two purposes cannot
    /// collide into one key. Used for the object version-id MAC key (ADR-002 §1.1), which
    /// has to be stable across restarts and across replicas of one deployment — and
    /// different between two deployments over the same backend — which is exactly what
    /// deriving it from the master key gives.
    ///
    /// No salt: HKDF with a constant (empty) salt is the standard construction when the
    /// input key material is already a uniformly random 32-byte key, and the `info` label
    /// carries all the domain separation there is to carry.
    pub fn derive_subkey(&self, info: &str) -> [u8; MASTER_KEY_BYTES] {
        let mut subkey = [0u8; MASTER_KEY_BYTES];
        Hkdf::<Sha256>::new(None, &self.0)
            .expand(info.as_bytes(), &mut subkey)
            .expect("32 bytes is far inside HKDF-SHA256's output limit");
        subkey
    }
}

/// Open a value the control plane sealed.
///
/// Every failure is the same [`GatewayError::Config`]: a caller can do nothing different
/// for a wrong key than for a tampered ciphertext, and telling them apart would say which
/// it was.
pub fn open(key: &MasterKey, purpose: SealPurpose, sealed: &str) -> Result<String, GatewayError> {
    let mut fields = sealed.splitn(3, ':');
    let (version, stored_purpose, body) = match (fields.next(), fields.next(), fields.next()) {
        (Some(v), Some(p), Some(b)) => (v, p, b),
        _ => return Err(malformed("a sealed value has three colon-separated fields")),
    };

    if version != VERSION {
        return Err(malformed(&format!(
            "unsupported sealed-value version '{}'",
            version
        )));
    }
    // Checked here for a clear error, and again by the AAD, which is what enforces it.
    if stored_purpose != purpose.as_str() {
        return Err(malformed(&format!(
            "sealed value is for '{}', not '{}'",
            stored_purpose, purpose
        )));
    }

    let decoded = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| malformed("a sealed value's body is base64url"))?;
    if decoded.len() < IV_BYTES + TAG_BYTES {
        return Err(malformed("sealed value is truncated"));
    }

    // The TypeScript side writes iv ‖ tag ‖ ciphertext; `aes-gcm` wants the tag last.
    let (iv, rest) = decoded.split_at(IV_BYTES);
    let (tag, ciphertext) = rest.split_at(TAG_BYTES);
    let mut sealed_box = Vec::with_capacity(ciphertext.len() + TAG_BYTES);
    sealed_box.extend_from_slice(ciphertext);
    sealed_box.extend_from_slice(tag);

    let aad = purpose.aad();
    let plaintext = key
        .cipher()
        .decrypt(
            Nonce::from_slice(iv),
            Payload {
                msg: &sealed_box,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| malformed("sealed value failed authentication"))?;

    String::from_utf8(plaintext).map_err(|_| malformed("sealed value is not UTF-8"))
}

/// Seal a value the way the control plane does.
///
/// The gateway does not seal back-storage credentials — the control plane owns those —
/// but the encryption stage wraps DEKs from here, and a round-trip is the only honest
/// test of `open`.
pub fn seal(
    key: &MasterKey,
    purpose: SealPurpose,
    plaintext: &str,
) -> Result<String, GatewayError> {
    use aes_gcm::aead::OsRng;
    use aes_gcm::AeadCore;

    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let aad = purpose.aad();
    let sealed_box = key
        .cipher()
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| GatewayError::Config("could not seal a value".into()))?;

    // Back to iv ‖ tag ‖ ciphertext, which is what the format says and what the control
    // plane reads.
    let (ciphertext, tag) = sealed_box.split_at(sealed_box.len() - TAG_BYTES);
    let mut body = Vec::with_capacity(IV_BYTES + sealed_box.len());
    body.extend_from_slice(&nonce);
    body.extend_from_slice(tag);
    body.extend_from_slice(ciphertext);

    Ok(format!(
        "{}:{}:{}",
        VERSION,
        purpose,
        URL_SAFE_NO_PAD.encode(body)
    ))
}

/// Never carries the value or the key — only what was structurally wrong.
fn malformed(detail: &str) -> GatewayError {
    GatewayError::Config(format!("sealed value could not be opened: {}", detail))
}

fn hex_decode(raw: &str) -> Option<Vec<u8>> {
    (0..raw.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str =
        include_str!("../../../../../contracts/fixtures/sealed-value-vectors.json");

    fn vectors() -> serde_json::Value {
        serde_json::from_str(VECTORS).unwrap()
    }

    fn purpose_of(name: &str) -> SealPurpose {
        match name {
            "back_storage.access_key_id" => SealPurpose::BackStorageAccessKeyId,
            "back_storage.secret_access_key" => SealPurpose::BackStorageSecretAccessKey,
            "bucket.kek" => SealPurpose::BucketKek,
            other => panic!("the vectors named an unknown purpose '{other}'"),
        }
    }

    fn vector_key(doc: &serde_json::Value) -> MasterKey {
        MasterKey::parse(doc["masterKey"].as_str().unwrap()).unwrap()
    }

    /// The control plane sealed these; the gateway must open them. This is the whole
    /// point of the file — an external bucket is unreadable if the two sides disagree.
    #[test]
    fn every_vector_the_control_plane_sealed_opens_here() {
        let doc = vectors();
        let key = vector_key(&doc);

        for vector in doc["open"].as_array().unwrap() {
            let purpose = purpose_of(vector["purpose"].as_str().unwrap());
            let opened = open(&key, purpose, vector["sealed"].as_str().unwrap())
                .unwrap_or_else(|e| panic!("{}: {e}", vector["name"]));
            assert_eq!(
                opened,
                vector["plaintext"].as_str().unwrap(),
                "{}",
                vector["name"]
            );
        }
    }

    #[test]
    fn every_vector_the_format_forbids_is_refused() {
        let doc = vectors();
        let key = vector_key(&doc);

        for vector in doc["reject"].as_array().unwrap() {
            let purpose = purpose_of(vector["purpose"].as_str().unwrap());
            let result = open(&key, purpose, vector["sealed"].as_str().unwrap());
            assert!(
                result.is_err(),
                "{} should have been refused ({})",
                vector["name"],
                vector["why"]
            );
        }
    }

    #[test]
    fn what_this_side_seals_this_side_opens() {
        let key = MasterKey::from_bytes([7u8; MASTER_KEY_BYTES]);
        for purpose in [
            SealPurpose::BackStorageAccessKeyId,
            SealPurpose::BackStorageSecretAccessKey,
            SealPurpose::BucketKek,
        ] {
            let sealed = seal(&key, purpose, "ключ-é✓").unwrap();
            assert!(sealed.starts_with(&format!("v1:{}:", purpose)));
            assert_eq!(open(&key, purpose, &sealed).unwrap(), "ключ-é✓");
        }
    }

    #[test]
    fn a_value_sealed_for_one_purpose_does_not_open_as_another() {
        let key = MasterKey::from_bytes([7u8; MASTER_KEY_BYTES]);
        let sealed = seal(&key, SealPurpose::BackStorageAccessKeyId, "AKIA").unwrap();

        assert!(open(&key, SealPurpose::BucketKek, &sealed).is_err());
        // Relabelling the visible half does not help: the purpose is also the AAD.
        let relabelled = sealed.replace("back_storage.access_key_id", "bucket.kek");
        assert!(open(&key, SealPurpose::BucketKek, &relabelled).is_err());
    }

    #[test]
    fn a_different_master_key_cannot_open_it() {
        let sealed = seal(
            &MasterKey::from_bytes([7u8; MASTER_KEY_BYTES]),
            SealPurpose::BucketKek,
            "kek",
        )
        .unwrap();
        let other = MasterKey::from_bytes([8u8; MASTER_KEY_BYTES]);

        assert!(open(&other, SealPurpose::BucketKek, &sealed).is_err());
    }

    #[test]
    fn the_master_key_is_read_as_hex_or_base64_and_never_printed() {
        let hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let bytes: Vec<u8> = (0..32).collect();
        let standard = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let urlsafe = URL_SAFE_NO_PAD.encode(&bytes);

        for encoding in [hex, standard.as_str(), urlsafe.as_str()] {
            assert_eq!(
                MasterKey::parse(encoding).unwrap(),
                MasterKey::parse(hex).unwrap(),
                "{encoding}"
            );
        }

        // Too short, not an encoding, empty — all refused, none echoed back.
        for bad in ["00010203", "not a key at all", ""] {
            let err = MasterKey::parse(bad).unwrap_err().to_string();
            assert!(err.contains("32 bytes"), "{err}");
            assert!(!err.contains(bad) || bad.is_empty(), "{err}");
        }

        assert_eq!(
            format!("{:?}", MasterKey::parse(hex).unwrap()),
            "MasterKey(<redacted>)"
        );
    }

    #[test]
    fn a_subkey_is_the_same_every_time_and_different_per_purpose() {
        let key =
            MasterKey::parse("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .unwrap();

        // Stable, because it has to survive a restart and agree across replicas: an
        // object version id derived here must still address the same bytes tomorrow.
        assert_eq!(key.derive_subkey("a"), key.derive_subkey("a"));
        assert_eq!(key.derive_subkey("a").len(), MASTER_KEY_BYTES);

        // And separated by purpose, so a subkey is useless for anything but its label.
        assert_ne!(key.derive_subkey("a"), key.derive_subkey("b"));
        assert_ne!(key.derive_subkey("a").to_vec(), vec![0u8; MASTER_KEY_BYTES]);

        // A different master key is a different subkey, which is what makes two
        // deployments over one backend mint different version ids.
        let other = MasterKey::from_bytes([9u8; MASTER_KEY_BYTES]);
        assert_ne!(key.derive_subkey("a"), other.derive_subkey("a"));
    }

    #[test]
    fn a_failure_never_echoes_the_ciphertext_or_the_plaintext() {
        let key = MasterKey::from_bytes([7u8; MASTER_KEY_BYTES]);
        let sealed = seal(&key, SealPurpose::BucketKek, "the-secret-value").unwrap();
        let body = sealed.split(':').nth(2).unwrap().to_string();

        let err = open(
            &MasterKey::from_bytes([8u8; MASTER_KEY_BYTES]),
            SealPurpose::BucketKek,
            &sealed,
        )
        .unwrap_err()
        .to_string();

        assert!(!err.contains(&body), "{err}");
        assert!(!err.contains("the-secret-value"), "{err}");
    }
}
