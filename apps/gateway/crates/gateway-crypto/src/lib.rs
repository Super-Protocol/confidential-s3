//! Envelope encryption for `external_encrypted` buckets (ADR-001 §5).
//!
//! Three ideas, and the whole mode falls out of them:
//!
//! 1. **A key per object.** Every object gets a fresh random 256-bit DEK, wrapped by its
//!    bucket's KEK, which is itself sealed under the deployment's master key. Nothing
//!    ever stores a key in the clear, and no two objects share one.
//! 2. **Fixed-size chunks.** Content is sealed in independent AES-256-GCM chunks of a
//!    fixed *plaintext* size, so a range GET fetches and opens only the chunks the range
//!    touches instead of the whole object. [`ObjectLayout`] is the arithmetic that turns
//!    a plaintext range into the byte range to ask the backend for.
//! 3. **Derived nonces.** A chunk's nonce is `part number ‖ chunk index`, so no nonce is
//!    ever stored, and — because the DEK is unique to the object and a position occurs
//!    once — none is ever reused. Reusing one under AES-GCM would leak the plaintext.
//!
//! The backend sees opaque keys under `__swarm_encrypted/` and ciphertext. What an object
//! is called, how long it really is and which chunks it is made of live in the
//! control-plane index, inside the confidential environment.

pub mod chunk;
pub mod keys;
pub mod layout;
pub mod stream;

pub use chunk::{open_chunk, seal_chunk, TAG_BYTES};
pub use keys::{opaque_backend_key, BucketKek, DataKey, DEFAULT_CHUNK_SIZE, ENCRYPTED_PREFIX};
pub use layout::{parse_range, part_cipher_len, ChunkRef, CipherRange, ObjectLayout, PartLayout};
pub use stream::{decrypting_stream, encrypting_stream, ByteStream};
