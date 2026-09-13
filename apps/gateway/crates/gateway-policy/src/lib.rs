//! Policy evaluation for the Confidential S3 gateway.
//!
//! Ported from `swarm-cloud/apps/swarm-gatekeeper/src/policy/` at commit
//! `259044550e80cc04dfbc50ea46290082989e4979`, together with the Rego model that lived
//! in that service's `gatekeeper.yaml`. The model now lives in the repository's shared
//! contracts directory (`contracts/policy/s3.rego`) and is compiled into this crate, so
//! the gateway, the control plane and the console all describe the same rules.
//!
//! Two ways to confine a service account (ADR-001 §8):
//! - **simple** — the console writes a declarative `conditions` object into the policy
//!   row (`evidenceDigest: { one_of: [...] }`), and the built-in model interprets it;
//! - **advanced** — the tenant supplies Rego evaluated against the same `input`.
//!
//! A service account with no policy rows carrying `conditions` and no Rego module is
//! unconfined: it behaves like ordinary S3, which is the documented default.
//!
//! Whatever the mode, a decision this crate cannot reach is a denial — never an error a
//! caller sees as a 500. See [`engine`].

pub mod engine;
pub mod input;
pub mod store;

pub use engine::{PolicyEngine, S3_POLICY_MODEL, S3_POLICY_PACKAGE};
pub use input::build_rego_input;
pub use store::{InMemoryPolicyStore, PolicyRule, PolicyStore, SubjectPolicy};
