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
- **Signed `aws-chunked` uploads are verified before they are sealed** (SUP-129). The AWS
  Java SDK's default `PutObject` over plain HTTP works against an encrypted bucket like
  any other: the chunk chain is checked with the caller's own key, and the same held-back
  byte the re-sign path uses keeps the last plaintext byte — and therefore the last sealed
  chunk — from reaching the backend until it has. A write that fails leaves the backend's
  PUT short, so no index row is written and the object never becomes visible.

**Recovery, accepted (ADR-001 §5).** An external-encrypted bucket is unreadable without
this deployment's database *and* its master key. The ciphertext on the backend survives
losing either, but nothing can open it or even say what it was. Backup guidance ships with
the listing; there is no recovery path here to document because there is none.

### Conditional reads

`If-Match`, `If-None-Match`, `If-Modified-Since` and `If-Unmodified-Since` are honoured on
`GetObject` and `HeadObject` on **all three modes**, with RFC 9110 §13.2.2's precedence and
AWS's status codes: `412 PreconditionFailed` for the two that fail a read outright, and
`304 Not Modified` for `If-None-Match` matching or `If-Modified-Since` not being passed.
`If-Match` outranks `If-Unmodified-Since` and `If-None-Match` outranks `If-Modified-Since`,
so a contradictory pair gets the validator's answer rather than the stricter of the two.

One evaluator decides them, in `crates/gateway-proxy/src/conditional.rs`. Where it gets the
validators is the only thing the mode changes:

| Mode | What the condition is judged against |
| --- | --- |
| `internal`, `external` | the ETag and `Last-Modified` of the backend's own response, after the four headers were forwarded to it (`PRESERVED_HEADERS` in `crates/gateway-proxy/src/s3_resign.rs`) |
| `external_encrypted` | the object index row, before any ciphertext is fetched |

**Forwarding the headers is not the same as honouring them**, which is why the plaintext
modes are screened rather than trusted. Garage implements only the two that answer `304`
and ignores `If-Match` and `If-Unmodified-Since` outright, so a plaintext bucket handed a
contradictory `If-Match` served the object the client had just said it did not want; and an
`external` bucket's backend is somebody else's S3, which may implement any subset of the
four. So the backend gets the first word — it holds the object, and a `304` it answers costs
nothing — and `screen_conditional_read` in `crates/gateway/src/server.rs` gets the last, over
the validators the response it just received carries. No extra round trip. The cost lands
only on the request that fails: the backend has by then begun a body that is dropped, which
is cheaper than an unconditional extra `HEAD` on every conditional read.

With one thing kept back from it. `If-None-Match` and `If-Modified-Since` are also the pair
§13.2.2 evaluates **last**, so a backend allowed to answer one of them when an `If-Match`,
an `If-Unmodified-Since` or a `?versionId=` guard was *also* stated answers the outranked
question — and leaves nothing to answer the real one with, because Garage's `304` carries no
`ETag`. In exactly those cases `withhold_outranked_conditions` keeps the two back and the
backend is asked unconditionally; a plain cache revalidation, which states nothing else,
still costs one body-less round trip.

The encrypted mode has no such first word available: its backend holds ciphertext under an
opaque name, so there is nothing there to compare an ETag or a last-modified against.
**The ETag compared is the one the bucket presents to clients** — the plaintext's digest,
recorded in the index — never the backend object's, which is a digest of ciphertext no
client has ever seen. A `304` there is answered from the index row alone and fetches
nothing.

A `304` the **gateway** composes carries the validators and nothing else (§15.4.5): sending
the content type and the user metadata too would describe a body the response does not have.
That is every `304` from an `external_encrypted` bucket, and the plaintext ones the screen
decided. A `304` a *backend* composed is passed through as it wrote it, which for Garage
means a bare one with no validators — the same answer a client talking to that backend
directly would get, and enough for the cache that sent the `If-None-Match` and still holds
the ETag it sent.

The same screen decides the one condition the gateway states on its own behalf: a
version-qualified read's `If-Match`, where a backend that ignored the header would otherwise
serve an overwrite under the id it replaced — see **The single-version presentation**
below.

`x-amz-version-id` is reported on a `304` as it is on a `200`, because ADR-002 §5 is about
every response that names one object. The `x-amz-object-lock-*` headers are **not**: those
describe the representation, and a `304` carries none.

This was a gap until SUP-1001 — reported against `external_encrypted`, where it was total,
and found on the plaintext modes while fixing it. The shape of both halves is worth
remembering: the encrypted path re-implements what a backend does, so every HTTP feature
that lives *in* a backend has to be found and ported one at a time rather than inherited;
and on the modes that do have a backend, a header reaching it is not evidence that anything
read it.

### Object Lock (ADR-002)

Served on all three modes, from the gateway's own retention store rather than from any
backend — the lock is this deployment's record, and on an encrypted bucket the backend does
not even know the object's name. Only a bucket **created** with locking has it; the flag is
a control-plane property and cannot be turned on afterwards, which is AWS's restriction
kept so client expectations hold.

| Verb | Policy action |
| --- | --- |
| `GET /{bucket}?object-lock` | `lock_read` |
| `PUT /{bucket}?object-lock` | `lock_write` |
| `GET /{bucket}/{key}?retention` | `lock_read` |
| `PUT /{bucket}/{key}?retention` | `lock_write` (+ `lock_bypass` to relax) |
| `GET /{bucket}/{key}?legal-hold` | `lock_read` |
| `PUT /{bucket}/{key}?legal-hold` | `lock_write` |
| `GET /{bucket}?versioning` | `list` |
| `PUT /{bucket}?versioning` | `write` |
| `GET /{bucket}?versions` | `list` |

`x-amz-object-lock-mode`, `-retain-until-date` and `-legal-hold` are honoured on
`PutObject` and `CreateMultipartUpload`, need `lock_write` **in addition to** `write`, and
are **never forwarded to a backend** — forwarding them to a real AWS bucket with Object
Lock on would create a lock in that backend's ledger which this deployment never recorded,
cannot report and cannot lift. They come back on `GetObject`/`HeadObject` only to a caller
holding `lock_read`.

#### The single-version presentation

A lock-enabled bucket answers as **a versioned bucket holding exactly one version per key**
(ADR-002 §1). This is not decoration: AWS defines Object Lock on versions and requires
versioning on the bucket, MinIO turns it on implicitly, and `mc`, backup software and
compliance scanners all read `GetBucketVersioning` first — so `object-lock: Enabled` beside
`versioning: not enabled` is a combination no real S3 emits, and a tool that sees it
concludes the bucket is unprotected or refuses to configure locking at all.

| Surface | A lock-enabled bucket | Any other bucket |
| --- | --- | --- |
| `GET /{bucket}?versioning` | `<Status>Enabled</Status>` | empty `<VersioningConfiguration/>` |
| `GET /{bucket}?versions` | one `<Version>` per key, `IsLatest: true` | the same, `VersionId: null` |
| `x-amz-version-id` on a response | the object's id | absent |
| `?versionId=` on an object verb | accepted for the current version | accepted for `null` |
| `<DeleteMarker>` / `x-amz-delete-marker` | never emitted | never emitted |

**Both reads are served on every bucket**, not only on lock-enabled ones: an empty
configuration and a `VersionId` of `null` are exactly what AWS returns for a bucket where
versioning was never enabled, so answering them is strictly more accurate than the `501`
that preceded them — and it is the only thing this feature changes for a deployment where
no bucket has locking on.

`PUT /{bucket}?versioning` is the one member of the family not served as AWS serves it,
because versioning here follows the bucket's lock flag rather than a client's request:
`Enabled` on a lock bucket is a `200` no-op (backup tools call it to *ensure* versioning
before configuring locking, and refusing the state the bucket is already in would fail them
for no reason), `Suspended` on a lock bucket is `409 InvalidBucketState`, and anything on a
bucket without locking is `501` naming the control plane.

A `VersionId` is an opaque 32-character keyed MAC over what identifies the stored bytes —
the `backend_key` on an `external_encrypted` bucket, the ETag on the two plaintext modes —
under an HKDF subkey of the app master key. Its first character is always alphanumeric,
which is deliberate: base64url starts about one id in sixty-four with `-`, and every
command-line client reads that as the start of a flag. Two properties are the contract and the formula
is not: **a version id never addresses different bytes than it did when it was minted** (so
after an overwrite the old one answers `404 NoSuchVersion`), and it is **opaque** — clients
must not parse it, and `null` is reserved for the unversioned presentation. It is never
forwarded to a backend, which has never heard of it.

`ListObjectVersions` is a re-rendering of a listing the gateway already obtains — the
backend's `ListObjectsV2` for `internal` and `external`, the object index for
`external_encrypted` — so it costs no per-key lookup. Its pagination is S3's versioned kind
rather than an opaque token: `key-marker` resumes after a key, `version-id-marker` is
accepted and means the same position (a key has one version), and a `NextKeyMarker` that is
a `CommonPrefix` resumes *past* that whole run.

`?versionId=` costs one backend `HEAD` on a plaintext bucket, because validating it needs
the object's ETag — paid only by a request that names a version.

**The check alone would not be the guarantee.** It is a round trip of its own, and an
operation that merely *follows* it hands an overwrite landing in between exactly what §1.1
forbids: the new bytes under the old id, or a delete of the new object. So the verified
discriminator is carried into the operation, and each path makes its own operation
conditional on it:

| Mode | Operation | What holds it to the version |
| --- | --- | --- |
| `internal`, `external` | `GetObject`, `HeadObject` | `If-Match` with the verified ETag, **and** the response's own ETag compared with it — stating the condition only works on a backend that honours it, and Garage does not. Either way a mismatch is `404 NoSuchVersion` |
| `internal`, `external` | `DeleteObject` | nothing — see the race below |
| `external_encrypted` | `GetObject`, `HeadObject` | the `backend_key`, compared where the index row is read |
| `external_encrypted` | `DeleteObject` | the `backend_key`, compared **inside** the per-key advisory-lock transaction that deletes |

A client's own `If-Match` is not quietly loosened: `If-Match` is a disjunction, so replacing
its list with the one verified ETag is equivalent only when that ETag is in the list. When it
is not, the request is one that cannot succeed and the gateway answers the
`412 PreconditionFailed` the backend would have given it. The same answer on all three
modes: the plaintext paths pre-screen the header they are about to replace, and
`external_encrypted` compares the client's list with the ETag the index row presents — see
**Conditional reads** below.

One exception is written down rather than discovered: **a `DeleteObjects` entry's
`<VersionId>` is accepted and not validated** — and, on a plaintext bucket, forwarded to the
backend with the rest of the body. Checking one would need the object's ETag per key, and the
batch is still forwarded whole rather than decided per key; SUP-993 is what makes
`DeleteObjects` a per-key decision on every mode, and both the validation and the stripping
belong with it.

#### A race this does not close, on `internal` and `external`

A write's retention check and the write itself are not one operation on a plaintext bucket.
The backend write *is* the commit and the gateway does not own it, so a
`PUT ?retention` landing between the check and the bytes arriving at the backend produces
an object under a retention that protects content the lock-setter never saw. The same shape
applies to `DeleteObject`.

**This window is accepted on `internal` and `external`, and closed on
`external_encrypted`.** What is done about it:

- the check sits immediately before the request is forwarded, so the plaintext window is
  that one hop and no more;
- on `external_encrypted` the gateway owns the commit point, so there is no window: the
  protection test, the `encrypted_objects` write **and the lock the request asked for** are
  one transaction under a per-key advisory lock, and `DeleteObject` runs its test and its
  delete in another. Writing the lock after the commit instead would reopen the window from
  the other side — a header-less `PutObject` landing in the gap would inherit this write's
  lock, and a `PUT ?retention COMPLIANCE` landing there would be overwritten by it;
- the retention *writes* (`PUT ?retention`, `PUT ?legal-hold`) take the same short per-key
  advisory lock, which removes a second and cheaper race: two of them interleaving through
  the read-modify-write could let a shorter date win over a longer one.

A per-key lock held across the whole write would close the plaintext window too, and is
deliberately not used: the write streams, so that pins a Postgres transaction for the
duration of a multi-gigabyte upload — worse than the race it fixes.

The client-visible consequence, which the console must not imply otherwise: **set the lock,
then verify what it protects.** That is the only sequence that is safe against a concurrent
writer on a plaintext bucket.

#### And the same window on a version-qualified `DeleteObject`

`DELETE /{bucket}/{key}?versionId=…` verifies the id against the object's current ETag and
then deletes. On a plaintext bucket there is nothing to make the delete conditional on: S3's
API has no conditional delete and Garage offers none, so an overwrite landing between the
check and the delete means the **new** object is removed under the old version's id.

**This window is accepted on `internal` and `external`, and closed on `external_encrypted`**
— there the comparison runs inside the same per-key advisory-lock transaction as the delete,
so the two are one decision. What is done about it on the plaintext modes:

- the check is the last thing before the request is forwarded, so the window is that one hop
  and no more;
- `GetObject` and `HeadObject` *are* conditional, through `If-Match`, so a version-qualified
  **read** never serves the wrong bytes on any mode. The window is the delete alone. That
  holds even though **Garage ignores `If-Match`** (see **Conditional reads**): stating the
  condition is one half, and `screen_version_guard` in `crates/gateway/src/server.rs` is the
  other — it compares the ETag of the response that did arrive with the one the version id
  was verified against, the way the conditional screen compares the client's, and answers
  `404 NoSuchVersion` on a mismatch. No extra round trip, because the validator is already
  in the response. A guarded response carrying **no** `ETag` is not served as that version
  either: there is nothing to clear it with, and that is a `502` rather than a
  `NoSuchVersion`, because what is missing is the backend's answer and not the object
  (SUP-1006);
- it is written here rather than implied, because the caller that walks into it is an
  ordinary one: a backup tool pruning by stored version id while something rewrites the same
  key is its normal behaviour, not an exotic race.

A client that cannot accept the window has the same two answers as for the retention race:
use an `internal` or `external_encrypted` bucket, or do not delete by version id concurrently
with writes to the same key.

The retention and legal-hold verbs take `?versionId=` too and have the same shape, on every
mode. Losing that race over-protects rather than destroys — the lock lands on whatever an
overwrite put at the key, which is a lock over bytes the caller did not name rather than no
lock at all — so they are left with the check and no conditional.

#### What refuses a write, and where it is decided

One gate, in front of all three modes: `refuse_protected_write` in
`crates/gateway/src/server.rs`, before the backend is resolved and before any
mode-specific write path, so no route is a second way around the check. The exception is
`DeleteObjects`, whose answer is per key rather than per request — see below.

| Operation | `internal` / `external` | `external_encrypted` |
| --- | --- | --- |
| `PutObject` | the gate, immediately before the forward | inside the index transaction |
| `DeleteObject` | the gate | inside the index transaction |
| `CreateMultipartUpload` | the gate | the gate, **advisory** |
| `CompleteMultipartUpload` | the gate | inside the index transaction |
| `DeleteObjects` | per key, `bulk_delete` | per key, in the index transaction |

`CreateMultipartUpload` on an encrypted bucket is the one advisory check in the feature,
and deliberately so: it has no commit point to be atomic with, and its purpose is to fail
before a client streams gigabytes into a key the completion will refuse anyway. The
authoritative refusal is the completion's transaction.

`x-amz-bypass-governance-retention` is decided once per request, in the same place: the
header alone is nothing, the `lock_bypass` grant alone is nothing, and the header without
the grant is `403 AccessDenied` **whatever the object's lock turns out to be** — refusing
it only where it would have mattered would make sending it a way to ask which objects are
under a `GOVERNANCE` retention. Neither half, nor both, reaches a `COMPLIANCE` retention
or a legal hold.

#### `DeleteObjects` costs a round trip per key when it refuses one

ADR-002 §6 answers a locked key with an `<Error>` inside an otherwise successful `200` and
deletes the rest, which is what an SDK removing a prefix expects. A forwarded batch cannot
carry that answer, so on a lock-enabled **plaintext** bucket the shape depends on what the
locks say:

- **nothing refused, and no lock in force on any key** — the batch is forwarded exactly as
  it arrived, one request, and the backend's own `DeleteResult` is the answer. This is the
  ordinary case and it costs nothing extra;
- **anything refused, or any key relying on the bypass** — the surviving keys are deleted
  one signed `DELETE` at a time and the document is composed by the gateway. Only a client
  that tried to delete locked bytes reaches this. Rewriting the request body instead would
  mean re-deriving its payload hash and `Content-MD5` and then splicing refusals into
  whatever the backend answered, which is more machinery than an error path earns.

**A lock row is cleared only for a key the backend confirmed it deleted**, and that is why
the forwarded path is narrower than "nothing refused" rather than being the default for
every batch that refuses nothing. Without the bypass a surviving row can only be an
expired one, which protects nobody, so losing it because the backend failed that key costs
nothing. *With* the bypass it can be a `GOVERNANCE` retention still in force — and
clearing that for a key the backend did not delete would leave the object standing with
its lock gone. A forwarded batch cannot say which keys the backend took without parsing its
`DeleteResult`, so a batch carrying such a row takes the per-key path, where each outcome
is known. The encrypted mode has nothing to arrange here: its delete and its row clear are
one index transaction per key.

**The bypass grant is evaluated at bucket level for a batch**, because a bulk delete names
no key of its own — the same place `delete` itself is evaluated for it. A `lock_bypass`
grant scoped to a prefix therefore does not authorize the header on a `DeleteObjects`, and
the batch is refused `403 AccessDenied` as a whole, while the same caller can bypass each
of those keys through a single `DeleteObject`. That is the safe direction and it is
deliberate; per-key evaluation of the bypass would mean a second policy decision per key
in the batch.

**An entry's `<VersionId>` is validated and never forwarded** (ADR-002 §2). A batch may
name a version per entry as `DeleteObject` may in its query, and `s3_resign` strips only
the query form — a body's ids belong to whoever owns the batch. The id is this
deployment's, minted over what identifies the stored bytes, so handing it to a backend
means a refusal where versioning is off and a version of somebody else's history on an
`external` bucket over a real versioned S3. An entry naming a version is therefore enough
to take the per-key path, where the gateway composes each request itself; an id that does
not name the key's current version is that key's own
`<Error><Code>NoSuchVersion</Code></Error>` — **before** the lock is consulted, because
that is the order the single-key verb takes on every mode, and an entry of a batch has to
answer what the verb it stands for answers. (It reveals nothing a `HEAD` does not: a lock
bucket reports `x-amz-version-id` on every response that names an object.) An entry naming
the key's *current* version, or naming none, answers the lock — `AccessDenied`, opaque.
On `external_encrypted` the comparison happens
inside the delete's own transaction; on the plaintext modes it is the window §1 already
accepts for a version-qualified `DeleteObject`, for the same reason — there is no
conditional delete to hold the object still with. A bucket **without** locking has no ids
of this deployment's to name and never reports one, so its batch is forwarded untouched as
it always was.

One consequence of reading the batch at all: a `Delete` document sent as `aws-chunked` —
signed or not — is refused with `501 NotImplemented` on a lock-enabled bucket, because the
bytes are chunk framing rather than XML and decoding them here would mean re-running the
chunk-signature chain outside the path that owns it. No SDK sends one that way — chunked
framing is for streamed uploads, and a `Delete` document is a small string the signer has
in hand — and a bucket without locking still forwards it untouched.

#### The alias an `external` lock could be deleted around

ADR-002 §9 rests the `external` and `external_encrypted` guarantee on one sentence: *the
gateway is the only path to the backend*. A second bucket over the same
`(back_storage_id, backend_bucket)` **without** the lock flag breaks that sentence from
inside: the gateway would delete a locked object through the other name with nothing but
`delete` — no bypass header, no `lock_bypass` — because the request never names the bucket
whose refusals would have applied.

The fix is in the control plane, not here: `BucketsService.create` refuses to create a
bucket over a backend bucket a lock-enabled one already owns, and refuses the reverse
ordering too, naming the bucket it collides with. Two buckets over one backend bucket when
neither has locking stay allowed. Re-pointing an existing bucket needs no check because
there is no way to do it.

Three more rough edges worth knowing about rather than discovering:

- **`PUT ?retention` on an `external` bucket needs the backend to answer a `HEAD`
  honestly.** The gateway checks the object exists before creating a lock for it, and on a
  plaintext bucket that is a `HEAD` signed with the registered backend's own credential.
  AWS answers `403` rather than `404` for a missing key when that credential lacks
  `s3:ListBucket`, and the gateway reports an unexpected status as `502` rather than
  guessing — so on such a bucket a lock on a key that is not there reads as a backend
  error. Grant the registered credential `s3:ListBucket`, or expect the `502`.
- **A `CompleteMultipartUpload` that answers `200` with an `<Error>` body records no
  lock.** S3 streams that document after the status line, so a failure half way through
  cannot change the status. The gateway reads the body and declines to lock an object the
  completion did not create; the client still sees the backend's answer verbatim, and has
  to read it to learn the upload failed.
- **A write that lands and whose lock does not is `500 LockNotRecorded`** — its own code,
  not the `InternalError` that `Config`, `Server`, `Io` and `Policy` failures answer with.
  It is the only `5xx` here that says something specific about what happened: the bytes
  replaced the object and the lock the request asked for is missing, so the thing to do is
  read the object's lock and set it again. Telling it apart from a generic server fault by
  matching the message would be a client depending on prose, and a control plane that
  could not tell them apart would report a failed upload as a successful one.

### Payload signing modes

`x-amz-content-sha256` tells the gateway how the body is presented, and there are four
answers an SDK can give. Two of them describe bytes the backend can be handed unchanged;
the two `aws-chunked` framings are decoded here:

| `x-amz-content-sha256` | Who sends it | What the gateway does |
| --- | --- | --- |
| a hex SHA-256 | boto3, `aws` CLI with checksums off | forwards the body and the hash |
| `UNSIGNED-PAYLOAD` | presigned URLs | forwards the body |
| `STREAMING-UNSIGNED-PAYLOAD[-TRAILER]` | **AWS CLI v2 by default**, JS SDK v3 with flexible checksums | strips the framing here, in both data paths; holds the payload to the declared length and any trailing `x-amz-checksum-*` to the payload |
| `STREAMING-AWS4-HMAC-SHA256-PAYLOAD[-TRAILER]` | **AWS Java SDK**, some Go setups, anything over plain HTTP with chunked signing on | verifies the chunk chain and strips the framing here, in both data paths |

One decoder reads that framing for both data paths — `gateway_auth::sigv4::chunked`,
with the caller's chunk chain when there is one and with none at all for unsigned
framing — and one wrapper decides when a decoded byte may leave,
`gateway_proxy::chunked_body`, in the two shapes the paths need: a body for the re-sign
proxy, which forwards it, and a stream for the encrypted path, which seals it. Two
implementations of either would be two places for a divergence to become a security bug.

A presigned request that declares signed chunks is the one case still refused: its
signature lives in the query string, AWS roots no chunk chain in one, and there would be
nothing to verify the frames against.

**Neither chunked mode is forwarded, for two different reasons.**

The signed one *cannot* be. Every chunk carries a signature chained from the caller's
*seed* signature under the caller's own signing key — which re-signing for the backend
replaces, so the backend would recompute different chunk signatures and refuse a request
the gateway had already admitted (SUP-125). So the gateway terminates that framing itself:
it verifies the chain with the caller's key (the same integrity check the backend would
have done), strips the framing, and forwards the payload at its decoded length with the
framing headers removed. An encrypted bucket runs the same verification and seals the
payload instead of forwarding it.

The unsigned one *could* be forwarded, and until SUP-999 it was — on the theory that the
framing is the backend's to decode. That is true of a backend that accepts it and false of
Garage, the engine behind every `internal` bucket, which reads the literal
`STREAMING-UNSIGNED-PAYLOAD-TRAILER` as a malformed hex digest and answers `InvalidRequest:
Invalid content sha256 hash`. Since that literal is the AWS CLI v2 default, `aws s3 cp`
failed out of the box on two of the three bucket modes. Deciding per backend would mean
the gateway knowing what each one supports, which it otherwise never does — so this
framing ends here too, through the same decoder, minus the chain verification there is
none of.

Three consequences worth knowing, on the re-sign path:

- The outbound request is `UNSIGNED-PAYLOAD`. A hash cannot be stated for bytes that have
  not arrived yet, and an object is not buffered to compute one; the payload is
  authenticated by the chunk chain instead (or, unsigned, held to the length and checksum
  the caller declared), and the hop to the backend is the deployment's own.
- A trailing `x-amz-checksum-*` is **verified against the payload** and then dropped,
  because its value arrives after the outbound headers are long gone — so the backend
  records no checksum of its own for such an upload, but a value that does not match the
  bytes is `400 BadDigest` rather than a silent pass. The digest runs as the payload
  streams, since the trailer and the bytes it describes never exist at the same moment
  otherwise; `x-amz-trailer` is a signed header, so a body sending a trailer it never
  announced is refused rather than accepted unchecked.
- `x-amz-decoded-content-length` is required of both framings. The backend has to be given
  a `Content-Length` for the decoded body, and the only alternative to the caller's own
  declared number is buffering the object to count it.

#### Multipart checksums

Above 8 MiB the AWS CLI uploads as a multipart, and three requests carry the same checksum
intent. The gateway answers all three itself, so **no backend is ever asked to manage a
multipart checksum**:

| Request | What the client asks for | What the gateway does |
| --- | --- | --- |
| `CreateMultipartUpload` | `x-amz-checksum-algorithm` (`CRC64NVME`, for a current CLI), sometimes `x-amz-checksum-type` | drops both before re-signing |
| `UploadPart` | the part's checksum in an `aws-chunked` trailer | verifies it against that part's bytes, then drops it — as a single `PutObject`'s is |
| `CompleteMultipartUpload` | each part's checksum restated in the part list | re-emits the document without them |

The `UploadPart` trailer is the check that actually covers the data; the other two are the
client asking the backend to keep a ledger of checksums. Forwarding the algorithm made the
*backend's* set of algorithms decide which uploads work — Garage knows CRC32, CRC32C, SHA1
and SHA256 and answers `InvalidRequest: invalid checksum algorithm` to CRC64NVME, so
`aws s3 cp` of any real-sized file failed on every `internal` bucket (SUP-999). And having
removed the algorithm, the gateway must also remove the restated part checksums: leaving
them in hands the backend two requests that disagree, which Garage happens to ignore and a
real AWS S3 behind an `external` bucket would not.

The completion the backend receives is therefore one the gateway wrote, through the emitter
the encrypted path already used — `gateway_proxy::encrypted::xml::complete_request` — so
neither data path can start sending a part checksum without the other noticing. One
consequence: a completion document the gateway cannot read is `MalformedXML` from the
gateway rather than from the backend, which is the answer S3 gives and the answer an
encrypted bucket already gave.

**Rewriting it makes the gateway the only party that sees the client's document**, so the
checks the backend used to make on that body happen here instead — and they have to, because
nothing downstream can check a body it is never given:

- The `x-amz-content-sha256` the caller signed for is compared with the bytes, when it
  states a hex digest. SigV4 signs the *declared* value and never compares it with the
  body; a forwarded body was held to it by the backend. A mismatch is
  `400 XAmzContentSHA256Mismatch`. `UNSIGNED-PAYLOAD` — what the AWS CLI sends here —
  states no hash and is held to none.
- `Content-MD5` is verified against the incoming document and then **dropped**. It is one
  of S3's common request headers and always describes the message body, so it is a claim
  about this document — and forwarding it would earn a `BadDigest` for a request the
  gateway itself rewrote.
- `x-amz-checksum-*` is **dropped unchecked**, which is not the same thing. On a completion
  that header is the checksum of the assembled *object* — `x-amz-checksum-type` says
  whether it is `FULL_OBJECT` or `COMPOSITE` — and not a digest of the XML at all, so
  comparing it with the document would refuse every correct upload. It is dropped because
  forwarding it would ask the backend to confirm a whole-object checksum for an upload it
  was never told the algorithm of, and it is not verified here because the gateway would
  need the whole object to recompute it and never holds one.

What stands behind the object instead is per part: every part was held to its own checksum
against its own bytes as it streamed past, which is the check that covers the data.

An `external_encrypted` bucket runs the same two checks on its completion. It has always
been the only party that sees that document — it builds its own for the backend — so those
checks had never happened there at all.

Verification is streaming: a chunk's bytes leave before that chunk's signature has been
checked. What keeps that safe is the **held-back byte** — until the chain has verified to
its end, the gateway keeps one decoded byte to itself, so what leaves stays one byte short
of what storage was promised. A backend therefore never holds a complete body, and so can
never commit an object, whose chain has not verified; a failure leaves it with a short
body and nothing stored, and the caller gets `SignatureDoesNotMatch` rather than a
transport error.

On an encrypted bucket the same byte does the same job one layer down. One plaintext byte
short is at least one *sealed chunk* short, so the backend's write cannot complete, so the
index row that would make the object visible is never written. That ordering matters more
here than on the re-sign path: what an unverified commit would produce is not a stray
object on somebody's backend but a listed, readable object sealed under the bucket's key
and recorded as this tenant's data.

One payload has no byte to withhold: an **empty** one. It promises nothing, so there is
nothing to be short of — the outbound body is empty, storage's write is satisfied without
it ever being polled, and a chunk chain that fails would never be run at all. That one is
checked up front instead, before anything is written, which costs one chunk header's worth
of parsing.

Checking first rather than writing and reporting afterwards is the point, and on the
re-sign path it is the difference between a wart and data loss. That write lands on the
caller's *own* key, so what an unverified empty body costs is not a stray object but the
one already there — and because the chain never ran there is no recorded failure for the
check after the write to find, so the caller is told it succeeded. Measured against the
code with the check removed: 128 bytes at the key, an empty body with a broken
final-chunk signature, `200 OK`, nothing left. `crates/gateway/tests/aws_chunked.rs`
puts those bytes there and asserts they survive.

Without the held-back byte the invariant has an end-of-stream hole, and the peer picks
where it opens: flush the last payload byte without the CRLF that closes its chunk, and
the object is committed while the signature that rejects it is still in flight. The same
trick hides a bad final chunk or a bad trailer. `crates/gateway/tests/aws_chunked.rs` and
`crates/gateway/tests/encrypted.rs` split a stream at exactly that boundary — for
`PutObject` and for `UploadPart` — and assert the 403 with nothing stored and nothing
indexed; `tests/e2e/src/{aws-chunked,encrypted}.e2e.ts` do it again, in two writes,
against a real Garage and a real MinIO.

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

`external-encrypted` buckets used to head this list. They have been served since SUP-121,
and signed `aws-chunked` uploads into them since SUP-129 — see *External-encrypted mode*
above for what they do. What is actually left:

- **`CopyObject`** — its source bucket arrives in a header that would have to be
  re-resolved, grant-checked and rewritten. ADR-001 §6 makes it optional for v1; forwarding
  it unrewritten would copy from a backend bucket the caller never named.
- **`ListMultipartUploads` beyond the first page, on `external_encrypted`** (SUP-1002) — the
  verb answers from the object index, which has no cursor, so past 1000 uploads in flight on
  one bucket the listing reports `IsTruncated: true` with no `NextKeyMarker` to resume from.
  A client that pages until the flag clears does not terminate. `max-uploads` is accepted and
  ignored. Reaching it takes a thousand uploads begun and neither completed nor aborted on a
  single encrypted bucket; every other listing paginates.
- **Sweeping abandoned upload intents** (SUP-998) — an encrypted multipart upload that is
  neither completed nor aborted leaves its index rows behind. They cost storage and nothing
  else: the rows are keyed by `(bucket_id, upload_id)` (SUP-992), so an abandoned upload
  cannot collide with or shadow a later one.
- **Two one-hop windows on `internal` and `external`**, narrowed rather than closed, and
  both closed on `external_encrypted`: a write racing a retention write, and a
  version-qualified `DeleteObject` racing an overwrite. Each has its own section above (*A
  race this does not close*, *And the same window on a version-qualified `DeleteObject`*);
  they are listed here so the one page that says what is missing says this too. The
  version-qualified **read** is not among them — SUP-1006 closed that one by judging the
  answer's own ETag against the verified one, on every mode.
- **A `DeleteObjects` entry's `<VersionId>` is accepted and not validated**, which the
  versioning section states in full. It is the one place in the surface where naming a
  version does not hold the operation to it.

Everything in the Object Lock family of ADR-002 §2 is served — the nine verbs in the table
above, the upload-time headers, and `versionId` where it names the current version. What the
subset deliberately does **not** have is delete markers and recovery of a prior state: a
lock-enabled bucket holds exactly one version per key (ADR-002 §1.2). `PUT ?versioning` is
classified rather than refused, and answers a no-op, a `409` or a `501` depending on the
bucket; it is not a switch a client can throw.
