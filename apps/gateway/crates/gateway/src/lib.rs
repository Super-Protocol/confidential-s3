//! Confidential S3 gateway — the S3 data plane described in ADR-001 §1.
//!
//! A library as well as a binary, so the router can be assembled from in-memory stores
//! and driven by a test. `tests/encrypted.rs` is why: the encrypted path is a sequence of
//! calls between the index, the cipher and a backend, and the only honest way to test
//! that sequence is to send it a signed request and read what comes back.

pub mod config;
pub mod server;
