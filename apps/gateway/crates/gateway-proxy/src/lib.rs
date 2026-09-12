//! The data path: once a request is authenticated and admitted, get its bytes to the
//! bucket's storage backend and the response back to the client without buffering.
//!
//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/proxy/` at commit
//! `259044550e80cc04dfbc50ea46290082989e4979`.
//!
//! Carries the **internal** and **external** bucket modes of ADR-001 §3.
//! **external-encrypted** needs the object index and the chunked AES-256-GCM layer, so
//! it lands with them.

pub mod backend;
mod exact_len_body;
pub mod forwarder;
pub mod provision;
pub mod s3_resign;

pub use backend::{
    BackStorage, BackStorageStore, BackendResolver, ControlPlaneBackendResolver,
    InMemoryBackStorages, InternalEngine, ResolvedBackend,
};
pub use provision::BucketProvisioner;
pub use s3_resign::proxy_to_backend;
