# `gateway` — the Confidential S3 data plane

A Rust workspace. One request path, one crate per step:

| Crate | Responsibility |
| --- | --- |
| `gateway-core` | The error type, the S3 request grammar and the normalized request every other crate speaks |
| `gateway-auth` | SigV4 verification, the access-key envelope, evidence resolution |
| `gateway-policy` | Rego admission against the built-in model in `contracts/policy/s3.rego` |
| `gateway-crypto` | Envelope encryption: chunked AES-256-GCM, DEK wrapping, the layout arithmetic a range GET needs |
| `gateway-proxy` | Backend routing, bucket provisioning, re-sign with backend credentials, and serving an encrypted bucket from the object index |
| `gateway-store` | The control-plane reads, against PostgreSQL, cached — and the object index, which is written and not cached |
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
5. **Serve.** For an internal or plain external bucket: re-sign for the backend and
   stream, without buffering. For an `external_encrypted` bucket there is nothing on the
   backend to forward to — the names there are opaque and the bytes are ciphertext — so
   the gateway answers the operation itself, reading the object index for everything the
   backend would have answered and sealing or opening the bytes on the way past. Still
   without buffering: a chunk at a time, whatever the object's size.

## What the gateway reads from the control plane

Three relations, and nothing else. The control plane publishes them as views over its own
tables, so the data plane cannot read a password hash even if it wanted to:

| Relation | Columns |
| --- | --- |
| `gateway_service_accounts` | `id`, `workspace_id`, `salt`, `enabled`, `confinement_mode`, `confinement_rego` |
| `gateway_buckets` | `id`, `workspace_id`, `name`, `mode`, `back_storage_id`, `backend_bucket`, `created_at`, and for the external modes `endpoint`, `region`, `force_path_style`, `access_key_id_enc`, `secret_access_key_enc`, `wrapped_kek` |
| `gateway_policy_rules` | `subject`, `object`, `action`, `effect`, `conditions` |

`tests/fixtures/control-plane-contract.sql` is the same interface standing alone, so the
data plane can be tested and run without the control plane. The queries are in
`crates/gateway-store/src/control_plane.rs`. The control plane's `gateway-views`
integration suite asserts the real views' columns against that fixture, so the two cannot
drift apart unnoticed.

A bucket and its backend credentials are two separate reads behind two separate caches:
the `Bucket` record the rest of the data plane passes around carries no credential, and
only the proxy resolving a route ever holds one — unsealed there, with the app master
key, and redacted in every `Debug` on the way.

The object index of an encrypted bucket — `encrypted_objects`, `encrypted_uploads`,
`encrypted_upload_parts` — is the exception on both counts: they are tables rather than
views, the gateway writes them, and they are not cached. See
[`docs/contracts/control-plane-state.md`](../../docs/contracts/control-plane-state.md).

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
| `MASTER_KEY` | `master_key` |

A missing one is a startup error naming both the field and the variable, rather than a
connection failure on the first client request.

`MASTER_KEY` is the same key the control plane holds (hex or base64, 32 bytes): it opens
the sealed credentials of every registered back storage, and the KEK of every encrypted
bucket. It is required even where no external bucket exists yet — a key that only matters
once someone creates one is a key nobody notices is wrong until then.

### Addressing

Path style always works. Virtual-host addressing (`bucket.s3.example.com`), which is what
the AWS SDKs use unless told otherwise, is enabled by listing the endpoint domains in
`server.s3_domains`. With none listed, a host label is never read as a bucket name — a
deployment that never meant to offer virtual-host addressing must not have
`Host: photos.anything.test` resolve `photos`.

How the gateway addresses a *backend* is a separate, per-storage decision: the internal
engine is always path style, and an external backend follows the `force_path_style` its
workspace admin registered it with. A client may address the gateway either way
regardless.

### Bucket modes

| Mode | Where the bytes go | Provisioned by the gateway |
| --- | --- | --- |
| `internal` | the built-in engine, under the bucket's id | yes, on first use |
| `external` | the registered back storage, under `backend_bucket` | no — the bucket is the tenant's and already exists |
| `external_encrypted` | the registered back storage, under `__swarm_encrypted/<random>` | no |

External mode is a pass-through: existing content on the backend is readable as-is, and
what the gateway writes there is exactly what the client sent. The caller's signature is
stripped and the request re-signed with the backend's own credential, so the backend
never sees a Confidential S3 key and the client never sees the backend's.

### External-encrypted mode

The same routing, a different thing written there (ADR-001 §5). The client's view is plain
S3 — the end-to-end suite runs the CRUD, multipart and presigned specs against an
encrypted bucket unchanged — while the backend's owner sees one prefix of opaque names
holding ciphertext.

- **A key per object.** A random 256-bit DEK, wrapped by the bucket's KEK, which is itself
  sealed under the deployment's master key. Nothing is ever stored in the clear.
- **Fixed-size chunks.** AES-256-GCM over `encryption.chunk_size` bytes of plaintext at a
  time (4 MiB by default), so a range GET fetches and opens only the chunks the range
  touches. Plaintext and ciphertext run in the same order, so any plaintext range is one
  contiguous backend request.
- **Derived nonces.** `slot ‖ chunk index`, never stored. A *slot* is not the S3 part
  number: S3 lets a client re-upload a part, and resealing at the old position would reuse
  a nonce under the object's key — so every `UploadPart` takes a slot the upload has never
  issued.
- **Names live in Postgres.** Backend keys are random; `ListObjectsV2` is answered from the
  index, with S3's prefix, delimiter and continuation-token semantics.
- **Pre-existing backend content is not adopted.** Bytes the gateway did not write are
  bytes it cannot open, so they are neither listed nor served.
- **Signed `aws-chunked` uploads are refused** with a `NotImplemented` that names the SDK
  switch to turn off. Decoding that framing without verifying its per-chunk signatures
  would mean sealing a body whose integrity nobody checked. Tracked with the re-sign
  path's half of the same gap (SUP-125).

**Recovery, accepted (ADR-001 §5).** An external-encrypted bucket is unreadable without
this deployment's database *and* its master key. The ciphertext on the backend survives
losing either, but nothing can open it or even say what it was. Backup guidance ships with
the listing; there is no recovery path here to document because there is none.

## Build and test

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

`crates/gateway-store/tests/{postgres,object_index}.rs` need a database and are skipped
without one:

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
MASTER_KEY=$(openssl rand -hex 32) \
  cargo run -p gateway -- gateway.example.yaml
```

`/healthz` is liveness; `/readyz` also checks the control-plane database. Both shadow the
bucket names `healthz` and `readyz`, which the control plane refuses at creation.

## Not here yet

- **`external-encrypted` buckets** (ADR-001 §3, §5) — the re-sign path refuses them
  rather than proxying plaintext to a backend the user asked to be blind. They arrive with
  the object index and the chunked AES-256-GCM layer.
- **`CopyObject`** — its source bucket arrives in a header that would have to be
  re-resolved, grant-checked and rewritten. ADR-001 §6 makes it optional for v1; forwarding
  it unrewritten would copy from a backend bucket the caller never named.
