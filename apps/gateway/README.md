# `gateway` — the Confidential S3 data plane

A Rust workspace. The S3 request path is three steps, one crate each:

| Crate | Responsibility |
| --- | --- |
| `gateway-core` | The error type and the normalized request every other crate speaks |
| `gateway-auth` | SigV4 verification, the access-key envelope, evidence resolution |
| `gateway-policy` | Rego admission against the built-in model in `contracts/policy/s3.rego` |
| `gateway-proxy` | Bucket rewrite, re-sign with backend credentials, stream the body |
| `gateway` | The binary: config, HTTP surface, wiring |

Most of it is ported from `swarm-cloud/apps/swarm-gatekeeper` — provenance, deviations
and the bugs fixed on the way are in [`PORTED.md`](./PORTED.md).

## Build and test

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Running it

```bash
cargo run -p gateway -- gateway.example.yaml
```

Identities, buckets and policies come from the control plane. Until that lands, the
`dev_fixtures` section of the config supplies them so the data path can be exercised —
the server logs a warning when it is set, and a deployment must never enable it.

## Not here yet

`external-encrypted` buckets (ADR-001 §3, §5) — the re-sign path refuses them rather
than proxying plaintext to a backend the user asked to be blind. They arrive with the
object index and the chunked AES-256-GCM layer.
