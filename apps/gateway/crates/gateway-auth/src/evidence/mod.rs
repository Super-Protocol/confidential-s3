//! Evidence resolution: turn the opaque `evidence_token` from an access key into the
//! attestation document the policy engine matches against.
//!
//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/auth/evidence/`
//! at commit `259044550e80cc04dfbc50ea46290082989e4979`.

pub mod cache;
pub mod client;
pub mod guard;

pub use cache::EvidenceCache;
pub use client::{EvidenceClient, HttpEvidenceClient, DEFAULT_MAX_BODY_BYTES};
pub use guard::SourceGuard;
