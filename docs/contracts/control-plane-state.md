# Control-plane state, and how the gateway reads it

ADR-001 §1 says the control plane owns the PostgreSQL schema and the gateway routes
traffic according to it. It does not say how the state gets from one to the other. This
document is that decision and the contract that follows from it.

## Decision: the gateway reads Postgres directly, through three views

No Redis mirror. The gateway opens its own connection to the same database and reads
three views — nothing else. It is read-only apart from one thing: the object index of an
external-encrypted bucket, which it owns and writes (see [The object
index](#the-object-index)).

`swarm-gatekeeper`, which this gateway is ported from, kept its service accounts and
policies in Redis and invalidated a local cache over pub/sub. That shape made sense
there: Redis was already in the deployment and the control plane was a different system.
Here it would mean putting a second stateful component inside the confidential
environment whose only job is to hold a copy of rows that are already two milliseconds
away, and taking on the failure mode that copy brings — a mirror that is stale, or
diverged, in a component whose whole purpose is to decide who may read what.

What Redis was actually buying was cache invalidation, and Postgres has that natively:
`LISTEN` / `NOTIFY`. The triggers are in the schema migration, so the gateway gets the
same two-tier cache it had upstream with one fewer thing to deploy.

Accepted consequences:

- **Postgres is in the data path.** A control plane outage already stops bucket and key
  management; now it also stops the gateway resolving anything it has not cached. The
  gateway's cache is what keeps a database restart from becoming an S3 outage, so it
  needs a TTL long enough to ride one out, and must serve from cache while reconnecting.
- **Connection budget.** The gateway holds a small pool per replica. Sized in the chart,
  not here.
- **One schema, two readers.** Changing a view is a cross-component change, with the
  release ordering that implies. That is exactly why the interface is three views rather
  than the tables.
- **Two relations are written, not read.** The object index of ADR-001 §5 and the Object
  Lock store of ADR-002 are tables the gateway writes, because both are created by an S3
  request rather than by the console. Everything else here it only reads.

## The read interface

The gateway's role is granted `SELECT` on these three views and on nothing else. It
cannot read `users.password_hash`, and it cannot read a back-storage row except through
`gateway_buckets`.

Keeping the two sides in step is a test, not a convention: the control plane's
`gateway-views` integration suite asserts the real views' column set against
`apps/gateway/tests/fixtures/control-plane-contract.sql`, the standalone copy the
gateway's own tests run on.

```sql
CREATE ROLE confidential_s3_gateway LOGIN PASSWORD :'gateway_password';
GRANT CONNECT ON DATABASE confidential_s3 TO confidential_s3_gateway;
GRANT USAGE ON SCHEMA public TO confidential_s3_gateway;
GRANT SELECT ON gateway_service_accounts, gateway_buckets, gateway_policy_rules
  TO confidential_s3_gateway;
GRANT SELECT, INSERT, UPDATE, DELETE
  ON encrypted_objects, encrypted_uploads, encrypted_upload_parts
  TO confidential_s3_gateway;
-- Object Lock (ADR-002). Writable for the same reason the index is: `PUT ?retention`,
-- `PUT ?legal-hold` and `PUT ?object-lock` are S3 verbs, so a lock can be created without
-- the console ever being involved.
GRANT SELECT, INSERT, UPDATE, DELETE
  ON object_retention, object_lock_rules, object_lock_upload_intents
  TO confidential_s3_gateway;
```

### `gateway_service_accounts`

Resolves the `sa_id` carried in the access-key envelope. Feeds
`ServiceAccountStore::resolve_sa`, and — for its two confinement columns —
`PolicyStore::tenant_rego`.

| Column | Meaning |
| --- | --- |
| `id` | text, the value that travels inside the access key |
| `workspace_id` | text |
| `salt` | `secret_key = HMAC-SHA256(salt, access_key)`, hex |
| `enabled` | a disabled account resolves but has no rules |
| `confinement_mode` | `simple`, `advanced`, or NULL for unconfined |
| `confinement_rego` | the tenant's own module in advanced mode, else NULL |

`confinement_mode` is what decides, not the presence of `confinement_rego`: only an
`advanced` row is read as a module. The gateway compiles it into its own Rego engine and
ANDs its `allow` with the built-in model, so a module narrows the grants below and can
never widen them. The `input` it is written against is
[the policy input contract](policy-input.md).

### `gateway_buckets`

Resolves a client-facing bucket name to an id and, for the external modes, to its
backend. Feeds `BucketResolver::resolve_bucket` and the routing that follows it.

| Column | Meaning |
| --- | --- |
| `id`, `name`, `workspace_id` | text; `name` is unique across the deployment |
| `mode` | `internal`, `external`, `external_encrypted` |
| `back_storage_id` | text; NULL for `internal` |
| `backend_bucket` | the bucket's name on the backend; NULL for `internal` |
| `created_at` | timestamptz; what `ListBuckets` renders as `<CreationDate>`, formatted as ISO-8601 in the gateway's own query |
| `wrapped_kek` | bucket KEK sealed under the master key; set only for `external_encrypted` |
| `endpoint`, `region`, `force_path_style` | the registered backend; NULL for `internal` |
| `access_key_id_enc`, `secret_access_key_enc` | sealed backend credentials (below) |
| `object_lock_enabled` | boolean; true only if it was true when the bucket was created (ADR-002 §10) |
| `max_retention_days` | integer; the retention ceiling of ADR-002 §6.1, NULL for none |

The bucket's **default retention rule** is deliberately not here; it lives in
`object_lock_rules` below. It is mutable through `PUT /{bucket}?object-lock`, and this view
is cached for the control-plane TTL, so a rule set by one request would otherwise be
invisible to the `GET` after it.

`force_path_style` decides how the gateway addresses the backend: `true` keeps the
bucket in the path (MinIO, Garage, most S3-compatible services), `false` makes it the
first label of the host (`https://<bucket>.<endpoint host>/<key>`, which AWS S3 prefers).
It is independent of how the *client* addressed the gateway.

The gateway's view of a bucket and its view of that bucket's credentials are two
separate reads with two separate caches: the `Bucket` record the rest of the data plane
passes around carries no credential at all, and only the proxy resolving a route ever
holds one.

### `gateway_policy_rules`

One row per (service account, bucket, action), in exactly the shape
`contracts/policy/rule.schema.json` describes and `gateway-policy`'s `PolicyRule`
deserializes. Feeds `PolicyStore::rules_for_subject`.

| Column | Meaning |
| --- | --- |
| `subject` | service account id |
| `object` | `/s3/<bucket id>/**` |
| `action` | `read` / `write` / `delete` / `list` / `lock_read` / `lock_write` / `lock_bypass` |
| `effect` | always `allow`; the model is default-deny |
| `conditions` | simple-mode conditions, or NULL |

The column list is the contract, not a summary of one: `gateway-views.spec.ts` runs the
gateway's own select lists against this schema, because the data plane's Rust suite
seeds `apps/gateway/tests/fixtures/control-plane-contract.sql` — a standalone copy of
this interface — and cannot notice a column the control plane never exposed. That is how
`back_storage_id` and `created_at` came to be missing here while both sides' tests
passed (fixed in `1773600000001-GatewayBucketsColumns`).

Two things about this view are load-bearing:

- **`**`, not `*`.** The model matches with `/` as a glob delimiter, so `/s3/<id>/*`
  admits `a.jpg` and silently denies `nested/a.jpg`. Pinned on both sides by
  `a_whole_bucket_grant_covers_nested_keys_and_the_bucket_root` (Rust) and the
  `gateway-views` integration suite (TypeScript).
- **A disabled account produces no rows.** Disabling revokes through the same path a
  deletion does, so there is no second revocation mechanism to keep in step.

Advanced-mode `conditions` stay NULL: a tenant's Rego is evaluated as its own model,
compiled from `gateway_service_accounts.confinement_rego`, and never folded into the
built-in one — a module that declared `package s3` would otherwise be able to add an
`allow` rule to the model that reads this view.

## The object index, and the Object Lock store

Tables, not views, and the part of the schema the data plane writes.

An external-encrypted bucket's backend holds opaque keys under `__swarm_encrypted/` and
ciphertext. There is nothing there to ask what the bucket contains, so these rows *are*
the bucket: `ListObjectsV2` is answered from them, `HeadObject` reports what they say, and
they hold the wrapped DEK without which the ciphertext is noise. The control plane owns
the schema and the cascades; the gateway owns the contents.

Two consequences follow, and both are accepted in ADR-001 §5:

- **The index is not cached.** Every other control-plane read the gateway does goes
  through a short-TTL cache. A listing one TTL stale would report objects a client has
  already deleted, and a stale upload row would hand out a nonce slot twice — so these
  queries go to the database every time.
- **Losing it loses the bucket.** Without this deployment's database *and* its master key
  the ciphertext on the backend survives and nothing can open it, or even say what it was.
  That is the price of the backend owner learning nothing, and the listing's backup
  guidance has to say so.

Unlike the three views, these — and the three Object Lock tables below — are addressed by
the control plane's own bucket id, cast to `uuid` in the query. A view could not hide that: a column that is an expression is not
writable, so exposing a text-keyed, writable view would mean `INSTEAD OF` triggers for
every statement. Changing how bucket ids are generated is a cross-component change either
way, which is what the view boundary was for.

### `encrypted_objects`

| Column | Meaning |
| --- | --- |
| `bucket_id`, `object_key` | unique together: the name the client uses |
| `backend_key` | the opaque key under `__swarm_encrypted/` the ciphertext lives at |
| `size` | plaintext length — what the client is told, never the ciphertext's |
| `content_type`, `user_metadata` | what the client sent, returned on every read |
| `etag` | MD5 of the plaintext, quoted; S3's multipart shape for a completed upload |
| `chunk_size` | plaintext bytes per AES-256-GCM chunk, fixed when the object was written |
| `parts` | the chunk map: `[{"slot":…,"len":…}, …]`, in order |
| `wrapped_dek` | the object's data key, wrapped by the bucket KEK |

`slot` is not the S3 part number. Every `UploadPart` is handed a slot the upload has never
issued, because S3 lets a client re-upload a part and resealing at the old position would
reuse an AES-GCM nonce under the object's key.

### `object_retention`

One row **per locked object** (ADR-002). Rows only while locked is what keeps `internal`
and `external` buckets out of needing the per-object index that only `external_encrypted`
has — the store is proportional to what is locked rather than to what is stored.

| Column | Meaning |
| --- | --- |
| `bucket_id`, `object_key` | the primary key: the name the client uses |
| `mode` | `GOVERNANCE` or `COMPLIANCE`; null together with `retain_until` |
| `retain_until` | the object is protected while this is in the future |
| `legal_hold` | independent of the retention, and has no expiry of its own |

`bucket_id` references `buckets` with **`ON DELETE RESTRICT`**, not a cascade. A cascade
would mean any member who can delete a bucket can erase every retention and legal hold in
it, including a `COMPLIANCE` row §11 promises no credential can lift — a lock one
`DELETE /api/buckets/:id` away from gone is not Object Lock. The control plane refuses the
deletion while any lock is still in force and clears the expired rows itself; the
constraint is the guard for a code path that forgets to.

A lock that records nothing deletes its row rather than storing an empty one, which has
one client-visible consequence the ADR accepts: an object whose hold was turned on and then
off answers `404 NoSuchObjectLockConfiguration` to `GET ?legal-hold`, where AWS would
answer `OFF`. It is the same `404` an object that never had a hold gives.

Every write takes `pg_advisory_xact_lock` on `(bucket_id, object_key)` for the duration of
its own short transaction. That serializes two retention writes against each other — the
`PUT ?retention` path is a read-modify-write, and interleaving could let a shorter date win
over a longer one — and serializes a retention write against the `encrypted_objects` upsert,
which is how ADR-002's check/write race is closed on an encrypted bucket. It is never held
across an object write: the body streams, and pinning a transaction for the duration of a
multi-gigabyte upload would be worse than the race.

### `object_lock_rules`

A bucket's default retention rule, one row per bucket that has one. A bucket property in a
table of its own, because `PUT /{bucket}?object-lock` is an S3 verb and the gateway reads
`gateway_buckets` through a view it holds nothing but `SELECT` on. `days` and `years` are
mutually exclusive and one is required; both are kept rather than reduced to a day count so
that `GET ?object-lock` renders back the element the bucket was configured with.

`buckets.object_lock_enabled` and `buckets.max_retention_days` stay on the bucket, and are
exposed read-only through `gateway_buckets`: neither is settable over S3 — the flag only at
creation, the ceiling only upward and only through the control-plane API.

### `object_lock_upload_intents`

The lock a `CreateMultipartUpload` asked for, waiting for the completion that will own it.
The object does not exist until `CompleteMultipartUpload`, and locking the key at `Create`
would make the completion refuse its own upload.

Keyed by the **upload id**, which is the only key that cannot attach one caller's lock to
another caller's bytes. Keying it by object name is the obvious shape and the wrong one:
nothing clears an intent but the completion that consumes it, so one keyed by name outlives
the upload that made it — a caller holding `lock_write` could create a `COMPLIANCE` upload,
abort it, and leave the lock waiting for whoever completes that key next, who needs only
`write` and cannot have it lifted by anyone. The id is `text` because on a plaintext bucket
it is the *backend's*, which the gateway reads out of its own `CreateMultipartUpload`
response; `AbortMultipartUpload` clears the intent.

### `encrypted_uploads`, `encrypted_upload_parts`

A multipart upload in flight. The upload id the client holds is `encrypted_uploads.id`;
the backend's own id is `backend_upload_id` and never leaves the environment. `next_slot`
is the slot counter, incremented by the statement that reads it so two concurrent
`UploadPart` calls can never share one. Both tables are transient — completing or aborting
an upload leaves nothing behind but, in the completing case, a row in `encrypted_objects`.

## Cache invalidation

Every insert, update and delete on `service_accounts`, `service_account_grants`,
`confinement_policies`, `buckets` and `back_storages` fires:

```
NOTIFY control_plane_changed, '{"entity":"<table>","id":"<row id>"}'
```

The payload is a hint to drop a cache entry, never a carrier of state — a listener that
misses a notification must still converge on its TTL, and Postgres caps a payload at
8000 bytes. A gateway that loses its listener connection should treat its cache as cold.

## Sealed values

Back-storage credentials and bucket KEKs are stored as AES-256-GCM under the app master
key (ADR-001 §5), as one line of ASCII:

```
v1:<purpose>:<base64url(iv ‖ tag ‖ ciphertext)>        iv 12 bytes, tag 16 bytes
```

`purpose` is one of `back_storage.access_key_id`, `back_storage.secret_access_key`,
`bucket.kek`, and is also the additional authenticated data, as
`confidential-s3/v1/<purpose>`. Both halves matter: a ciphertext lifted from one column
into another fails to authenticate instead of decrypting into the wrong meaning.

There are two implementations — `contracts/src/sealed-value.ts` for the control plane and
`apps/gateway/crates/gateway-core/src/sealed.rs` for the gateway — and both are tested
against `contracts/fixtures/sealed-value-vectors.json`, the way
`fixtures/access-key-vectors.json` pins the credential format. The gateway takes the same
master key the control plane holds, from `MASTER_KEY`; a deployment where the two differ
starts cleanly and then cannot open a single external bucket, so the gateway requires the
key at startup rather than on the first external request.

## Open

- **Gateway cache TTLs and the behaviour of a confined account during a database
  outage.** Fail closed is the obvious answer for a confined account and the wrong one
  for an unconfined bucket that was working a second ago. Decided with the gatekeeper
  stage, which is where evidence caching is specified.
- **Session revocation.** Sessions are stateless JWTs, so disabling or demoting a user
  does not end a session already open — see the app README. A version claim is the
  obvious fix and costs a read per request; worth deciding alongside whatever else
  starts needing per-request user state. Note this is the console's session only:
  a *service account* is checked against the database on every S3 request, so disabling
  one revokes it immediately through `gateway_policy_rules`.
- **Replica count and `DB_RUN_MIGRATIONS`.** Migrations run on boot; more than one API
  replica needs exactly one of them to own that. Decided with the chart.
