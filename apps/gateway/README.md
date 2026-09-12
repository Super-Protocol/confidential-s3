# `gateway` — the Confidential S3 data plane

A Rust workspace. One request path, one crate per step:

| Crate | Responsibility |
| --- | --- |
| `gateway-core` | The error type, the S3 request grammar and the normalized request every other crate speaks |
| `gateway-auth` | SigV4 verification, the access-key envelope, evidence resolution |
| `gateway-policy` | Rego admission against the built-in model in `contracts/policy/s3.rego` |
| `gateway-proxy` | Backend routing, bucket provisioning, re-sign with backend credentials, stream the body |
| `gateway-store` | The control-plane reads, against PostgreSQL, cached |
| `gateway` | The binary: config, HTTP surface, wiring |

Most of the auth, policy and proxy code is ported from
`swarm-cloud/apps/swarm-gatekeeper` — provenance, deviations and the bugs fixed on the
way are in [`PORTED.md`](./PORTED.md).

## The request path

1. **Authenticate.** Verify the SigV4 signature (header or presigned form, including its
   age) and resolve the service account named by the access-key envelope.
2. **Classify.** Decide which S3 operation this is, from method *and* query string.
   Anything outside the v1 subset of ADR-001 §6 is refused here, before it can reach the
   engine.
3. **Resolve.** Map the bucket name to a bucket **inside the authenticated account's
   workspace**. The workspace never comes from the request, which is what stops a
   credential reaching another tenant.
4. **Authorize.** One Rego evaluation. A bucket grant and a caller-confinement policy are
   the same kind of rule — a grant is a rule with no `conditions`, a confined grant the
   same rule with them — so there is no second authorization mechanism to keep in
   agreement with the first. No rules at all means no access: the model is default-deny.
5. **Proxy.** Re-sign for the backend and stream, without buffering.

## What the gateway reads from the control plane

Three relations, and nothing else. The control plane publishes them as views over its own
tables, so the data plane cannot read a password hash even if it wanted to:

| Relation | Columns |
| --- | --- |
| `gateway_service_accounts` | `id`, `workspace_id`, `salt`, `enabled` |
| `gateway_buckets` | `id`, `workspace_id`, `name`, `mode`, `back_storage_id`, `backend_bucket`, `created_at` |
| `gateway_policy_rules` | `subject`, `object`, `action`, `effect`, `conditions` |

`tests/fixtures/control-plane-contract.sql` is the same interface standing alone, so the
data plane can be tested and run without the control plane. The queries are in
`crates/gateway-store/src/control_plane.rs`.

Two things about `gateway_policy_rules` are load-bearing:

- **`object` uses `/**`, not `/*`.** The model matches with `/` as a glob delimiter, so
  `/s3/<id>/*` covers `a.jpg` and silently refuses `2026/a.jpg`. Pinned by
  `crates/gateway-policy/tests/glob_probe.rs`.
- **`conditions` is where confinement lives.** `NULL` admits an unattested caller, which
  is the documented default of ADR-001 §8.

### Why a direct database read

ADR-001 §7 left the mechanism open — direct read or a Redis mirror, as `swarm-gatekeeper`
used. Confidential S3 reads directly: everything runs inside one confidential environment,
so a second stateful component would be another thing to size, back up and attest for no
gain; the read set is one account, one bucket and one rule set per request; and
`swarm-gatekeeper` needed Redis only because its control plane sat in a different trust
domain. Ours does not.

Reads are cached in process for `database.cache_ttl_seconds` (default 5), negatives
included — otherwise a client looping on a revoked credential turns every retry into a
query. That TTL is also how long a console change takes to reach the data plane; there is
no invalidation channel yet.

## Configuration

`gateway.example.yaml` documents every key. Secrets may be left out of the file and taken
from the environment instead, which is how they arrive from a Kubernetes `Secret`:

| Variable | Fills |
| --- | --- |
| `DATABASE_URL` | `database.url` |
| `INTERNAL_ENGINE_ENDPOINT` | `internal_engine.endpoint` |
| `INTERNAL_ENGINE_ACCESS_KEY` | `internal_engine.access_key` |
| `INTERNAL_ENGINE_SECRET_KEY` | `internal_engine.secret_key` |

A missing one is a startup error naming both the field and the variable, rather than a
connection failure on the first client request.

### Addressing

Path style always works. Virtual-host addressing (`bucket.s3.example.com`), which is what
the AWS SDKs use unless told otherwise, is enabled by listing the endpoint domains in
`server.s3_domains`. With none listed, a host label is never read as a bucket name — a
deployment that never meant to offer virtual-host addressing must not have
`Host: photos.anything.test` resolve `photos`.

## Build and test

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

`crates/gateway-store/tests/postgres.rs` needs a database and is skipped without one:

```bash
docker run --rm -d -p 5432:5432 -e POSTGRES_PASSWORD=postgres postgres:17-alpine
GATEWAY_TEST_DATABASE_URL=postgres://postgres:postgres@localhost/postgres cargo test --workspace
```

The end-to-end suite — the AWS SDK against this binary, a real Garage and a real
PostgreSQL — is `tests/e2e` at the repository root:

```bash
./tests/e2e/run.sh
```

## Running it

```bash
DATABASE_URL=postgres://... \
INTERNAL_ENGINE_ENDPOINT=http://garage:3900 \
INTERNAL_ENGINE_ACCESS_KEY=GK... \
INTERNAL_ENGINE_SECRET_KEY=... \
  cargo run -p gateway -- gateway.example.yaml
```

`/healthz` is liveness; `/readyz` also checks the control-plane database. Both shadow the
bucket names `healthz` and `readyz`, which the control plane refuses at creation.

## Not here yet

- **`external` buckets** (ADR-001 §3) — routing to a workspace-registered back storage,
  whose credentials the control plane holds encrypted. Refused explicitly rather than
  falling through to the internal engine.
- **`external-encrypted` buckets** (ADR-001 §3, §5) — the re-sign path refuses them
  rather than proxying plaintext to a backend the user asked to be blind. They arrive with
  the object index and the chunked AES-256-GCM layer.
- **`CopyObject`** — its source bucket arrives in a header that would have to be
  re-resolved, grant-checked and rewritten. ADR-001 §6 makes it optional for v1; forwarding
  it unrewritten would copy from a backend bucket the caller never named.
