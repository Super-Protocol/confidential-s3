//! The control-plane reads the data plane performs, against PostgreSQL.
//!
//! ADR-001 §7 left open how gateway state reaches the gateway. It reads the database
//! directly, behind a short-TTL in-process cache — which is what keeps a per-object
//! workload from turning into a per-object query. See `apps/gateway/README.md`.
//!
//! The gateway reads the control plane through three views —
//! `gateway_service_accounts`, `gateway_buckets`, `gateway_policy_rules` — which the
//! control plane publishes over its own tables. Ids arrive already cast to text, so the
//! read path makes no assumption about how the control plane generates them.
//!
//! [`objects`] is the exception: the object index of an external-encrypted bucket is the
//! one thing the data plane *writes*, so it writes the control plane's own tables, and it
//! is keyed by the bucket id those tables use.

pub mod control_plane;
pub mod objects;

pub use control_plane::{PostgresControlPlane, StoreConfig};
