//! The control-plane reads the data plane performs, against PostgreSQL.
//!
//! ADR-001 §7 left open how gateway state reaches the gateway. It reads the database
//! directly, behind a short-TTL in-process cache — which is what keeps a per-object
//! workload from turning into a per-object query. See `apps/gateway/README.md`.
//!
//! The gateway's whole view of the control plane is three relations —
//! `gateway_service_accounts`, `gateway_buckets`, `gateway_policy_rules` — which the
//! control plane publishes as views over its own tables. Ids arrive already cast to
//! text, so the gateway makes no assumption about how the control plane generates them.

pub mod control_plane;

pub use control_plane::{PostgresControlPlane, StoreConfig};
