//! The data path: once a request is authenticated and admitted, get its bytes to the
//! bucket's storage backend and the response back to the client without buffering.
//!
//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/proxy/` at commit
//! `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Carries all three bucket modes of ADR-001 §3. The two unencrypted ones are the
//! re-sign proxy in [`s3_resign`]; **external-encrypted** is [`encrypted`], which cannot
//! forward anything — on that backend the names and the bytes are both ciphertext — and
//! so serves each operation itself over the object index.
//!
//! Two families are served by the gateway on *every* mode rather than routed anywhere:
//! [`object_lock`], because the lock is this deployment's record and no backend holds it,
//! and [`versions`], because no backend under any mode has versioning to report.
//!
//! [`conditional`] is the mirror image of those two: a conditional read is answered by the
//! backend on the modes that have one, and by the gateway on the mode where the backend
//! holds nothing it could compare.

mod addressing;
pub mod backend;
pub mod bulk_delete;
pub mod checksum;
mod chunked_body;
pub mod conditional;
pub mod encrypted;
mod exact_len_body;
pub mod forwarder;
pub mod multipart;
pub mod object_lock;
pub mod provision;
pub mod s3_resign;
pub mod versions;

pub use backend::{
    BackStorage, BackStorageStore, BackendResolver, ControlPlaneBackendResolver,
    InMemoryBackStorages, InternalEngine, ResolvedBackend,
};
pub use encrypted::index::{
    InMemoryObjectIndex, IndexedDelete, IndexedObject, IndexedPart, IndexedUpload, ListCursor,
    ListPage, ListQuery, ObjectIndex, ObjectSummary, PutOutcome,
};
pub use encrypted::keys::{BucketKeyStore, InMemoryBucketKeys};
pub use encrypted::{EncryptedGateway, EncryptedRequest};
pub use object_lock::{InMemoryLockStore, LockRequest, LockStore, ObjectLockGateway};
pub use provision::BucketProvisioner;
pub use s3_resign::proxy_to_backend;
pub use versions::{VersionGuard, VersioningGateway, VersionsRequest};
