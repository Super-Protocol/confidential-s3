# ADR-002: Object Lock — the client-facing contract

- Status: Accepted
- Date: 2026-12-03
- Accepted: 2026-12-03 (PR #19)
- Deciders: anthrax63 (product), CTO agent (architecture)
- Amends: [ADR-001](ADR-001-architecture.md) §6
- Implemented by: SUP-990 stage 2 (gateway + control plane), stage 3 (console, listing, docs)

## Context

Confidential S3 answers `501 NotImplemented` to every Object Lock request today. The
`object-lock` bucket subresource and the `retention` and `legal-hold` object subresources
are named in the two refusal lists in `apps/gateway/crates/gateway-core/src/s3.rs`, along
with `versioning`, `versions` and `versionId`. ADR-001 §6 put all of it out of scope for
v1.

SUP-990 chose **Option B**: serve the real `object-lock` / `retention` / `legal-hold` API,
defined over *current objects* rather than over versions. While an object is under
retention or a legal hold, overwrite and delete are refused. There are no stored versions
and no delete markers. That delivers the property the feature is wanted for — an object
written once cannot be silently replaced or erased before its date — without the
data-plane rewrite that real versioning would be (neither Garage nor a passthrough
backend keeps versions for us, so versions would have to live in our own index for all
three bucket modes).

Option B therefore ships a **deliberately reduced subset**, and the subset is the product:
an S3 client discovers it over the wire, and the constraint on this feature is that it has
to look first-class from outside. Two parts of that cannot be decided while writing the
enforcement, because both are visible to every client and both are expensive to change
once an SDK has seen them:

1. **How a lock-enabled bucket answers `GetBucketVersioning`.** AWS defines Object Lock on
   versions and requires versioning on the bucket; MinIO turns versioning on implicitly
   when a bucket is created with locking. A bucket that reports `object-lock: Enabled` and
   `versioning: not enabled` is a combination no real S3 produces, and backup and
   compliance tools check versioning first.
2. **Which errors the refusals use.** AWS answers a *permanent* DELETE of a locked version
   with `403 AccessDenied`. The overwrite case — `PutObject` over a locked key — has no
   AWS analogue at all, because in AWS an overwrite makes a new version instead of
   failing. This product has to pick a code and publish it.

This ADR settles both, plus the full verb / header / XML / error surface, the policy
actions, the bucket modes the feature is offered on, and the two limitations we publish
rather than let a customer discover.

### One correction to the premise this work was filed on

SUP-991 recorded a defect: "the re-sign path forwards unknown `x-amz-*` headers, so these
headers already reach the backend today — ignored by Garage, but honoured by a real AWS
backend in `external` mode". **That is not what the code does.** `headers_to_preserve` in
`apps/gateway/crates/gateway-proxy/src/s3_resign.rs` is a strict allowlist
(`PRESERVED_HEADERS` plus `x-amz-checksum-*`), and the forwarding loop is commented
"forward exactly the headers that went into the signature — no more, no less".
`x-amz-object-lock-*` is not on it.

The real defect is the mirror image of the reported one, and it is just as client-visible:
**the headers are silently dropped.** A client that runs

```
aws s3 cp f s3://b/k --object-lock-mode GOVERNANCE \
    --object-lock-retain-until-date 2027-01-01T00:00:00Z
```

gets `200 OK` today and nothing is locked, anywhere. §5 below takes control of that: on a
lock-enabled bucket the headers are honoured by the gateway; on any other bucket they are
an error; in no case are they forwarded to a backend (§9). The allowlist as written is
correct and stage 2 adds a test that pins it, rather than extending it.

Confirmed independently in review of the first draft of this ADR, citing
`s3_resign.rs:33-49` as the allow-list. SUP-992's description carried the same wrong
premise and has been corrected to the requirement above.

A nearby finding that is **not** this one and is not in scope here: `PRESERVED_HEADERS`
does not carry `x-amz-meta-*` either, and only the encrypted write path handles user
metadata (`gateway-proxy/src/encrypted/mod.rs`, with the only test for it in
`gateway/tests/encrypted.rs`). On `internal` and `external` buckets a `PutObject`'s user
metadata therefore appears to be dropped, which has nothing to do with object lock. Filed
as SUP-997 rather than folded into a lock stage — and whoever fixes it has to widen the
allow-list for metadata without widening it for the lock headers, which D3 keeps off the
backend on purpose.

## Decision

Three load-bearing choices, then the surface they imply.

> **D1.** A lock-enabled bucket presents itself as a **versioned bucket that holds exactly
> one version per key**: `GetBucketVersioning` → `Enabled`, one stable opaque `VersionId`
> per object, `ListObjectVersions` returning one `Version` per key with `IsLatest: true`,
> and no `DeleteMarker` entries, ever.
>
> **D2.** Because exactly one version exists, **every DELETE is a permanent DELETE** — so
> AWS's permanent-DELETE answer, `403 AccessDenied`, is the correct answer in every case,
> and `PutObject` over a locked key takes the same `403 AccessDenied` because overwriting
> the only version destroys the protected bytes.
>
> **D3.** The three upload-time `x-amz-object-lock-*` headers are **consumed by the gateway
> and never forwarded to a backend**. The gateway is the only thing that enforces a lock
> here, so it must also be the only thing that creates one.

### 1. The versioning presentation (D1)

A store that keeps one version per key can describe itself accurately in S3's versioned
vocabulary. Nothing below is a claim about data we do not hold; it is the honest
projection of a single-version store.

| Surface | A lock-enabled bucket | Any other bucket |
| --- | --- | --- |
| `GET /{bucket}?versioning` | `<Status>Enabled</Status>` | empty `<VersioningConfiguration/>` |
| `VersionId` of an object | stable opaque id, §1.1 | the literal `null` |
| `GET /{bucket}?versions` | one `<Version>` per key, `IsLatest: true` | one `<Version>` per key, `VersionId: null` |
| `<DeleteMarker>` entries | never emitted | never emitted |
| `?versionId=…` on an object verb | accepted for the current version | accepted for `null` |

Both columns are served: `GET ?versioning` and `GET ?versions` leave the refusal list for
**all three bucket modes and all buckets**, not only lock-enabled ones. The empty
`<VersioningConfiguration/>` is exactly what AWS returns for a bucket where versioning was
never enabled, and `VersionId: null` is exactly what AWS reports for an object in such a
bucket — so answering them is strictly more accurate than today's `501`, which breaks
tooling on every bucket in the deployment. The projection code is the same either way.

`PUT /{bucket}?versioning` is the one member of the family that is **not** served as AWS
serves it, because versioning here is not a thing a client can switch on:

| Request | Answer |
| --- | --- |
| `Enabled` on a lock-enabled bucket | `200 OK`, no-op — the bucket is already in that state |
| `Suspended` on a lock-enabled bucket | `409 InvalidBucketState` — "An Object Lock configuration is present on this bucket, so the versioning state cannot be changed." (AWS's own answer) |
| anything on a non-lock bucket | `501 NotImplemented` — "versioning follows object lock on this deployment and both are set when the bucket is created, by the Confidential S3 control plane" |

Accepting the idempotent `Enabled` matters in practice: backup and compliance tools call
`PutBucketVersioning(Enabled)` to *ensure* versioning before they configure locking, and
refusing a request that asks for the state the bucket is already in would fail them for no
reason.

#### 1.1 What a `VersionId` is

An opaque, URL-safe, 32-character keyed MAC over what identifies the stored bytes, with
the input differing by mode because what changes on a write differs by mode:

```
k         = HKDF-SHA256(app master key, info = "confidential-s3/object-version-id/v1")
VersionId = base64url( HMAC-SHA256(k, bucket_id ‖ 0x00 ‖ object_key ‖ 0x00 ‖ discriminator)[0..24] )

discriminator = backend_key   for external_encrypted
              = etag          for internal and external
```

**Not the `encrypted_objects` row id**, which is the obvious candidate and the wrong one:
`put_object` in `gateway-store/src/objects.rs` is an upsert whose `ON CONFLICT DO UPDATE`
does not touch the primary key, so the row id survives an overwrite and would hand two
different sets of bytes the same version id. `backend_key` *is* replaced on every write
(a fresh UUID per upload), which is why it is the discriminator for that mode.

Keyed rather than a bare hash so that holding a version id does not let its holder confirm
a guessed `(bucket, key, ETag)` offline; derived from the app master key (ADR-001 §5) so it
is stable across restarts and across replicas of one deployment, and differs between two
deployments over the same backend.

**What stage 3 implemented, and the one way it differs** (SUP-994): the id is
`'v' ‖ base64url(HMAC-SHA256(k, …)[0..23])` — 23 bytes of MAC rather than 24, with a
constant leading `v` making up the 32 characters. The reason is not cryptographic. base64url
starts about one id in sixty-four with `-`, and every command-line client reads a leading
`-` as the start of a flag: `aws s3api head-object --version-id -Gyo08HE…` answers
`expected one argument`. A version id a customer's tooling cannot pass on a command line is
the "looks broken rather than reduced" failure this whole surface exists to avoid, so the
first character is always alphanumeric. 184 bits still address exactly the bytes they were
minted for, and the `v` is a constant rather than a parseable field.

Two properties are the contract, and the formula is an implementation detail stage 2 may
change as long as they hold:

- **A version id never addresses different bytes than it did when it was minted.** Cache
  it, re-GET by it; after the object changes, the old id answers `404 NoSuchVersion`.
- **Opaque** — clients must not parse it, and `null` is reserved for the unversioned
  presentation.

What is deliberately *not* contractual is that every write mints a new id, because the two
discriminators disagree about it and unifying them would cost more than it buys:
re-uploading byte-identical content mints a new id on `external_encrypted` (new
`backend_key`) and keeps the old one on `internal` and `external` (same ETag). Neither
breaks the property above — the id still addresses exactly the bytes it was minted for —
and a client that needs to know whether a write happened has the ETag and the
last-modified for it.

#### 1.2 The deviation this leaves, stated plainly

In AWS, a DELETE without a version id on a versioned bucket inserts a delete marker and
answers `200 OK`; the object's locked version survives underneath. Here there is nothing
to hide behind a marker, so **a DELETE without a version id is a permanent delete of the
only version** and is refused while the object is locked. A client that expects "delete
always succeeds on a versioned bucket, the bytes are just hidden" will see a `403` it does
not see against AWS.

This is the subset's single real incompatibility. It is also the whole point of the
feature: a delete marker is not WORM protection, and a product whose DELETE always
succeeds is not what SUP-990 was asked for.

### 2. The verb surface

Everything below is a new `Operation` in `gateway-core/src/s3.rs`, available on **all three
bucket modes** (§9), unless the table says otherwise.

| Operation | Request | Policy action (§8) |
| --- | --- | --- |
| `GetBucketVersioning` | `GET /{bucket}?versioning` | `list` |
| `PutBucketVersioning` | `PUT /{bucket}?versioning` | `write` |
| `ListObjectVersions` | `GET /{bucket}?versions` | `list` |
| `GetBucketObjectLockConfiguration` | `GET /{bucket}?object-lock` | `lock_read` |
| `PutBucketObjectLockConfiguration` | `PUT /{bucket}?object-lock` | `lock_write` |
| `GetObjectRetention` | `GET /{bucket}/{key}?retention` | `lock_read` |
| `PutObjectRetention` | `PUT /{bucket}/{key}?retention` | `lock_write` (+ `lock_bypass`, §6) |
| `GetObjectLegalHold` | `GET /{bucket}/{key}?legal-hold` | `lock_read` |
| `PutObjectLegalHold` | `PUT /{bucket}/{key}?legal-hold` | `lock_write` |

`PutBucketVersioning` takes plain `write` rather than `lock_write` even though it is the
only lock-family verb that looks like a configuration change, because on this deployment
it can never *be* one: every outcome is a no-op, a `409` or a `501` (§1). Gating a verb
that cannot mutate anything behind the lock grant would only break the backup tools §1
accepts it for. `GetBucketVersioning` and `ListObjectVersions` take `list` rather than a
lock action for the mirror-image reason: they report on the bucket's contents, which is
what a `list` grant is for, and a caller holding `list` already learns every key.

`ListObjectVersions` supports `prefix`, `delimiter`, `max-keys`, `encoding-type` and
`key-marker` with the same semantics `ListObjectsV2` already has. `version-id-marker` is
accepted and, because a key has exactly one version, means "resume after this key" — the
same position `key-marker` alone names.

`versionId` is additionally accepted on `GetObject`, `HeadObject`, `DeleteObject`, the two
`DeleteObjects` XML entries, and all four retention verbs. It must name the current
version (or be `null` on a non-lock bucket); anything else is `404 NoSuchVersion`.

Bucket creation is **not** part of this surface. `PUT /{bucket}` stays refused — bucket
lifecycle is the control plane's — so `x-amz-bucket-object-lock-enabled` on `CreateBucket`
is not the enabling path and is not honoured anywhere. §10 says where the flag does live.

### 3. The XML documents

Byte-for-byte the AWS shapes, in the `http://s3.amazonaws.com/doc/2006-03-01/` namespace
the rest of the gateway's XML already uses. Dates are ISO 8601 UTC with milliseconds.

`GET /{bucket}?versioning` — lock-enabled, then not:

```xml
<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Status>Enabled</Status>
</VersioningConfiguration>
```

```xml
<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>
```

`GET` / `PUT /{bucket}?object-lock`:

```xml
<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <ObjectLockEnabled>Enabled</ObjectLockEnabled>
  <Rule>
    <DefaultRetention>
      <Mode>GOVERNANCE</Mode>
      <Days>30</Days>
    </DefaultRetention>
  </Rule>
</ObjectLockConfiguration>
```

`<Rule>` is absent when the bucket has no default retention. `<Days>` and `<Years>` are
mutually exclusive; `<Years>` is stored as given and evaluated as 365 days per year, which
is what AWS does. A `PUT` body whose `<ObjectLockEnabled>` is anything but `Enabled`, or
which carries both `<Days>` and `<Years>`, is `400 MalformedXML`.

`GET` / `PUT /{bucket}/{key}?retention`:

```xml
<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Mode>COMPLIANCE</Mode>
  <RetainUntilDate>2027-01-01T00:00:00.000Z</RetainUntilDate>
</Retention>
```

An empty `<Retention/>` on `PUT` removes the retention, which is the request that needs
governance bypass (§6). `GET` on an object with no retention is `404 NoSuchObjectLockConfiguration`.

`GET` / `PUT /{bucket}/{key}?legal-hold`:

```xml
<LegalHold xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Status>ON</Status>
</LegalHold>
```

`Status` is `ON` or `OFF`. `GET` answers `404 NoSuchObjectLockConfiguration` when the
object has no lock record at all, and `<Status>OFF</Status>` when it has one with the hold
off — an object under retention with no hold, say. That is AWS's behaviour in both cases.

It leaves one detail that falls out of "a row exists only while the object is locked"
(*Consequences*, stage 2): an object whose hold was set `ON` and then `OFF`, and which has
no retention, loses its row and so answers `404` where AWS would answer `OFF`. Accepted —
it is the same `404` an object that never had a hold gives, and a client that cannot tell
"no hold" from "no hold any more" has lost nothing it can act on.

`GET /{bucket}?versions`:

```xml
<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>photos</Name>
  <Prefix>2026/</Prefix>
  <KeyMarker></KeyMarker>
  <VersionIdMarker></VersionIdMarker>
  <MaxKeys>1000</MaxKeys>
  <IsTruncated>false</IsTruncated>
  <Version>
    <Key>2026/a.jpg</Key>
    <VersionId>r9Qh2v1pL0sYc8KmTbN4wXeZ</VersionId>
    <IsLatest>true</IsLatest>
    <LastModified>2026-12-01T10:17:32.000Z</LastModified>
    <ETag>"d41d8cd98f00b204e9800998ecf8427e"</ETag>
    <Size>51234</Size>
    <StorageClass>STANDARD</StorageClass>
  </Version>
</ListVersionsResult>
```

`NextKeyMarker` / `NextVersionIdMarker` appear when `IsTruncated` is true.
`<CommonPrefixes>` works as it does in `ListObjectsV2`.

The per-key failure entry in a `POST /{bucket}?delete` response (§6) is AWS's:

```xml
<Error>
  <Key>2026/a.jpg</Key>
  <VersionId>r9Qh2v1pL0sYc8KmTbN4wXeZ</VersionId>
  <Code>AccessDenied</Code>
  <Message>Access Denied</Message>
</Error>
```

### 4. Headers in

On `PutObject` and `CreateMultipartUpload`, honoured by the gateway:

| Header | Values |
| --- | --- |
| `x-amz-object-lock-mode` | `GOVERNANCE` \| `COMPLIANCE` |
| `x-amz-object-lock-retain-until-date` | ISO 8601, must be in the future |
| `x-amz-object-lock-legal-hold` | `ON` \| `OFF` |

Mode and retain-until-date are set together: one without the other is
`400 InvalidRequest`. Setting either requires `lock_write` **in addition to** `write` —
otherwise the upload path would be a way around the `lock_write` grant. A request carrying
any of the three on a bucket without locking enabled is
`400 InvalidRequest · "Bucket is missing Object Lock Configuration"`, which is AWS's answer;
it is never ignored, and never forwarded (§9, D3).

On `PUT ?retention`, `DeleteObject`, `DeleteObjects` and `PutObject`:

| Header | Meaning |
| --- | --- |
| `x-amz-bypass-governance-retention: true` | override a `GOVERNANCE` retention; requires the `lock_bypass` grant (§6) |

The header must be exactly `true` (case-insensitive) to count. Any other value is treated
as absent, as AWS treats it. Sending it without `lock_bypass` is `403 AccessDenied` — the
same code, and the same opaque `Access Denied` message, that the operation gets without the
header, so the header is not an oracle for which grants a credential holds.

### 5. Headers out

On `GetObject` and `HeadObject` responses, each present only when set on the object:

- `x-amz-object-lock-mode`
- `x-amz-object-lock-retain-until-date`
- `x-amz-object-lock-legal-hold`

They are emitted **only to a caller holding `lock_read`**; for a caller with `read` alone
they are omitted and the read still succeeds. Failing the GET would be worse — a reader
that may not inspect locks can still read bytes it is granted — and emitting them to
everyone would leak the retention schedule to a credential that was not granted it.

On every response for a lock-enabled bucket that names a specific object —
`GetObject`, `HeadObject`, `PutObject`, `CompleteMultipartUpload`, `DeleteObject`:

- `x-amz-version-id` — the id from §1.1. Absent on non-lock buckets, matching AWS for an
  unversioned bucket. On a `DeleteObject` it is the id of the version that was removed;
  `x-amz-delete-marker` is never sent, because this product has no delete markers to
  report (§1.2).

### 6. What refuses what

The retention check sits in the proxy **before the backend is resolved**, so it covers all
three modes in one place and cannot be skipped by a mode-specific write path.

An object is **protected** when either holds:

- a retention whose `RetainUntilDate` is in the future, or
- a legal hold with `Status: ON`.

A legal hold is independent of retention and survives its expiry: an object whose
retention lapsed yesterday and whose hold is `ON` is still protected, and there is no date
at which a hold expires by itself.

| Request against a protected object | Answer |
| --- | --- |
| `DeleteObject` (with or without `versionId`) | `403 AccessDenied` |
| `DeleteObjects` entry | `200 OK` on the batch, `AccessDenied` in that key's `<Error>` |
| `PutObject` over the key | `403 AccessDenied` |
| `CreateMultipartUpload` on the key | `403 AccessDenied` |
| `CompleteMultipartUpload` on the key | `403 AccessDenied` |
| `GetObject`, `HeadObject`, `ListObjectsV2` | unaffected — a lock restricts writes, never reads |

`CreateMultipartUpload` and `CompleteMultipartUpload` are both checked: the first fails
fast before megabytes are uploaded, and the second catches a lock set while the upload was
in flight. `AbortMultipartUpload` is never refused — it destroys nothing but the caller's
own unfinished parts.

`CompleteMultipartUpload`'s check is the last one, not an atomic one. A lock that lands in
the window between any write's check and that write reaching the backend does not protect
that write, so the object it ends up protecting can be content the lock-setter never saw.
Closing the window needs a commit point the gateway owns, which it has only for
`external_encrypted` (the index upsert). SUP-992 owns the resolution: atomic there,
narrowed and documented for `internal` and `external`. A client-visible consequence either
way — *set the lock, then verify what it protects* is the only sequence that is safe
against a concurrent writer, and the console should not imply otherwise.

The two retention modes differ only in what can relax them:

| Change to the lock itself | `GOVERNANCE` | `COMPLIANCE` |
| --- | --- | --- |
| extend `RetainUntilDate` | `lock_write` | `lock_write` |
| shorten `RetainUntilDate` | `lock_write` + bypass header + `lock_bypass` | `403 AccessDenied`, always |
| remove the retention (empty `<Retention/>`) | `lock_write` + bypass header + `lock_bypass` | `403 AccessDenied`, always |
| switch `GOVERNANCE` → `COMPLIANCE` | `lock_write` | — |
| switch `COMPLIANCE` → `GOVERNANCE` | — | `403 AccessDenied`, always |
| legal hold `ON` → `OFF` | `lock_write` | `lock_write` |

With the bypass header **and** the `lock_bypass` grant, a `GOVERNANCE`-protected object may
also be deleted and overwritten, not only unlocked. Without both, a delete or overwrite of
a `GOVERNANCE` object is refused exactly as a `COMPLIANCE` one is: `403 AccessDenied`.
Bypass does nothing to a legal hold — a hold is cleared by `PUT ?legal-hold` with
`OFF` and `lock_write`, never by the bypass header.

A **default retention rule** on the bucket applies to objects created after the rule was
set, and only to a request that carries no `x-amz-object-lock-*` header of its own. It is
never applied retroactively, and changing it never touches an existing object's lock.

#### 6.1 A bucket-level ceiling on how long a lock may run

`gateway_buckets.max_retention_days` — optional, set at bucket creation and raisable but
**not lowerable** afterwards, because lowering it would be a way to shorten locks already
in force. When set, every path that writes a retention is capped by it: the
`x-amz-object-lock-retain-until-date` header, `PUT ?retention`, and the bucket's own
default rule. A request asking for longer is `400 InvalidArgument`, naming the ceiling —
the one place in this contract where a refusal says why, because the caller can act on it
and the ceiling is a property of the bucket rather than of any object.

This has nothing to do with authorization and is not redundant with `lock_write`. `COMPLIANCE`
retention is the one thing in this product that **no credential can undo**: a client with
`lock_write` that sets `COMPLIANCE` until 2126 has made those bytes, and the storage they
occupy, permanent for every party including the workspace admin — a buggy script or a
stolen `lock_write` key turns into an unbounded, unrecoverable storage bill that the
product offers no way out of short of destroying the deployment. A ceiling bounds the
blast radius of the irreversible operation, which is the one place a cap earns its
complexity.

Default: **unset**, meaning no ceiling, so nothing changes for a bucket that does not ask
for one. The console should offer it at creation next to the lock flag, and should default
a `COMPLIANCE`-capable bucket to a finite value rather than to unlimited — a recommendation
for stage 3, not a gateway rule.

### 7. The error table

Every code below is the code AWS uses for the same condition, except the three marked
**new** — and all three are conditions AWS cannot reach.

| Condition | Status | Code | Message |
| --- | --- | --- | --- |
| delete a protected object | 403 | `AccessDenied` | `Access Denied` |
| **overwrite a protected object (new)** | 403 | `AccessDenied` | `Access Denied` |
| bypass header without `lock_bypass` | 403 | `AccessDenied` | `Access Denied` |
| shorten or remove a `COMPLIANCE` retention | 403 | `AccessDenied` | `Access Denied` |
| any lock verb without its grant | 403 | `AccessDenied` | `Access Denied` |
| `GET ?object-lock` on a non-lock bucket | 404 | `ObjectLockConfigurationNotFoundError` | `Object Lock configuration does not exist for this bucket` |
| `GET ?retention` on an object with none | 404 | `NoSuchObjectLockConfiguration` | `The specified object does not have an ObjectLock configuration` |
| `GET ?legal-hold` on an object with no lock record | 404 | `NoSuchObjectLockConfiguration` | `The specified object does not have an ObjectLock configuration` |
| `?versionId=` naming a version that is not current | 404 | `NoSuchVersion` | `The specified version does not exist.` |
| `PUT ?object-lock` on a non-lock bucket | 409 | `InvalidBucketState` | `Object Lock configuration cannot be enabled on existing buckets` |
| `PUT ?versioning: Suspended` on a lock bucket | 409 | `InvalidBucketState` | `An Object Lock configuration is present on this bucket, so the versioning state cannot be changed.` |
| lock headers or a retention verb on a non-lock bucket | 400 | `InvalidRequest` | `Bucket is missing Object Lock Configuration` |
| mode without date, or date without mode | 400 | `InvalidRequest` | `x-amz-object-lock-mode and x-amz-object-lock-retain-until-date must be set together` |
| `RetainUntilDate` in the past | 400 | `InvalidArgument` | `The retain until date must be in the future` |
| unparseable date, or a mode / legal-hold value outside its enum | 400 | `InvalidArgument` | names the header or element and its permitted values |
| `RetainUntilDate` beyond `max_retention_days` (§6.1) | 400 | `InvalidArgument` | names the bucket's ceiling |
| `<Days>` and `<Years>` both present, or neither | 400 | `InvalidArgument` | `Either Days or Years must be specified, but not both` |
| malformed `Retention` / `LegalHold` / `ObjectLockConfiguration` body | 400 | `MalformedXML` | detail |
| **a write landed and its lock did not (new)** | 500 | `LockNotRecorded` | the object was written and the lock for it was not; the existing lock, if any, is unchanged |
| `Content-MD5` or `x-amz-checksum-*` present and not matching the body | 400 | `BadDigest` | `The Content-MD5 you specified did not match what we received.` |
| **`PUT ?versioning` on a non-lock bucket (new)** | 501 | `NotImplemented` | names the control plane as where versioning is set |

`LockNotRecorded` is the third code AWS has no analogue for, and the reason it is not
`InternalError` is that it is the one `5xx` in this contract a caller can act on: the bytes
replaced the object and the lock is missing, so the thing to do is read the lock and set it
again. Every other server fault here answers `InternalError`, and a caller that had to tell
the two apart by matching the message would be depending on prose — as would the console,
which renders this one as "the bytes landed but the lock did not" and must not say that
about an IO failure. It arises only on the plaintext modes, where the backend write is the
commit and the gateway does not own it (*Consequences*, and `apps/gateway/README.md`).

> Recorded in this table on 2026-12-03 during SUP-995. The condition and the status were
> always stage 2's; the code was `InternalError` until the console needed to tell it from a
> generic fault, which is a gap in this table rather than a change to a decision.

`InvalidRequest` and `InvalidArgument` split the way AWS splits them, and the line is worth
stating because stage 2 will otherwise pick one: `InvalidRequest` is *this request cannot be
made against this resource at all* — a lock verb on a bucket that has no locking, a mode
without its date. `InvalidArgument` is *the request is the right shape and one value in it
is wrong* — an unparseable date, a mode that is not one of the two, a date past the
bucket's ceiling. A client retries neither, but only the second tells it which field to
fix, which is why these messages name the offending field where the `403`s above name
nothing.

The three `403`s carry the gateway's existing opaque `Access Denied` body and nothing else.
That is deliberate and matches the rule `error.rs` already enforces for authentication:
*a caller learns that it was denied, never why*. Distinguishing "locked" from "no grant"
would turn the data plane into a probe for which objects are under retention and until
when — a map of exactly which bytes an attacker cannot touch. The console, which
authenticates a human against the control plane, is where the reason is shown.

`AccessDenied` rather than a `409`-family code for the overwrite case is the second new
decision. An overwrite of the only version destroys the protected bytes, so it *is* the
delete the lock exists to refuse, and the delete's code is the honest one. It is also the
operationally safe choice: `403` is terminal in every AWS SDK's retry classifier, while
`409` and `503` are retried, and a client looping on a lock that will not lift for seven
years is a support ticket we can decline to create.

#### 7.1 `Content-MD5`: verified when present, never required

AWS **requires** `Content-MD5` (or `x-amz-sdk-checksum-algorithm`) on
`PutObjectRetention` and `PutObjectLockConfiguration`, and on any `PutObject` carrying an
`x-amz-object-lock-*` header — a missing one is
`400 InvalidRequest · "Content-MD5 HTTP header is required for Put Object requests with
Object Lock parameters"`. The SDKs compute it, which is why the requirement is mostly
invisible, and it is a long-standing source of SDK bugs when it is not: the hash cannot be
computed from a stream without buffering it, so `aws/aws-sdk-java#2634` and
`aws/aws-sdk-php#1694` are both this requirement failing on a streamed upload into a
default-retention bucket.

**This deployment accepts the request without it**, and verifies `Content-MD5` or an
`x-amz-checksum-*` header against the body whenever one is sent (`400 BadDigest` on
mismatch). Two reasons:

- It would protect nothing here. The gateway verifies the caller's SigV4 signature itself,
  over a payload hash that covers the body — including, for signed `aws-chunked`, the whole
  chunk chain (ADR-001 §6). An MD5 adds no integrity that the signature has not already
  established, so requiring it would be ceremony rather than a check.
- It is the benign direction of divergence. Accepting a request AWS would refuse never
  breaks a client; it only means a client that works here might fail against AWS, and the
  requests in question are exactly the streamed uploads AWS's own SDKs get wrong. The
  reverse — refusing a correctly signed request for a missing redundant hash — breaks
  working clients for nothing.

This is the one place this ADR is deliberately **laxer** than AWS rather than narrower, so
it is called out rather than left to be discovered by someone diffing against the AWS docs.

### 8. Policy actions

`read` / `write` / `delete` / `list` do not cover this surface: reading a retention is not
reading the object, setting one is not writing it, and bypassing governance is a third
thing that has to be grantable on its own. Three values join `PolicyAction`, the
`gateway_policy_rules.action` CHECK constraint, `contracts/policy/`, and
`docs/contracts/policy-input.md`:

| Action | Grants |
| --- | --- |
| `lock_read` | `GET ?object-lock`, `GET ?retention`, `GET ?legal-hold`, and the lock headers on a `GetObject`/`HeadObject` response (§5) |
| `lock_write` | `PUT ?object-lock`, `PUT ?retention`, `PUT ?legal-hold`, and the `x-amz-object-lock-*` headers at upload time |
| `lock_bypass` | honouring `x-amz-bypass-governance-retention: true` |

They are independent of the four existing actions in both directions: `write` does not
imply `lock_write`, and `lock_write` does not imply `write`. `lock_bypass` is useless on
its own — a bypassed delete still needs `delete`, a bypassed overwrite still needs `write`,
a bypassed unlock still needs `lock_write`. The object pattern is unchanged
(`/s3/<bucket id>/**` for a bucket grant), and a bucket-level lock verb evaluates with the
empty key the bucket operations already use.

Two compatibility notes stage 2 owns:

- `docs/contracts/policy-input.md` currently states `action` is "one of `read`, `write`,
  `delete`, `list`". Adding values is within the additive-stability promise that page
  makes, but the page has to be updated in the same PR, and the three new values must
  appear in the Rego model's action set.
- An **advanced-mode** confinement module that enumerates actions will not mention the new
  ones, so a confined service account is denied them until its module is updated. That is
  the safe direction, and it is the one to say out loud in the release note: enabling
  locking on a bucket whose service accounts are confined by hand-written Rego requires a
  policy edit before the lock verbs work.

### 9. Bucket modes, and what we claim for each

Offered on all three modes. Refusing the weaker one would be worse than labelling it:
`external` is the mode a customer uses with their own backend, and "the gateway refuses to
delete this object" is still worth having there — it is the whole of what a vaulting
appliance in front of a filer gives you.

| Mode | What the guarantee rests on | A backend-credential holder can still |
| --- | --- | --- |
| `internal` | The engine's S3 port is never exposed (ADR-001 §4), so the gateway is the only path to the bytes. The lock is as strong as the deployment. | — there is no backend to hold credentials to |
| `external` | Only *the gateway is the only path to the backend*. | delete any object, selectively, by name |
| `external_encrypted` | Names and bytes on the backend are ciphertext under keys this deployment holds (ADR-001 §5), so nothing there identifies an object. | delete the prefix, or blobs at random — but cannot pick out one object to destroy |

**`external_encrypted` resists targeted deletion, not bulk deletion**, and the difference
is the whole of what encryption buys here. A backend-credential holder faces opaque UUIDs
under `__swarm_encrypted/` with no key, size pattern or metadata to go on, so "delete the
2026 invoices and leave everything else" is not an operation available to them. "Delete
the prefix" is, and so is "delete half of it" — both destroy data under retention, and
neither is prevented by this product. That is a meaningfully stronger position than
`external` (where every object is addressable by its real name) and meaningfully weaker
than `internal` (where there is no second path at all). The console and the listing must
state it as the middle case, not as a strong one.

The upload-time headers are **consumed, never forwarded** (D3), on every mode. The reason
is specific to `external`: forwarding `x-amz-object-lock-*` to a backend that is a real
AWS S3 bucket with Object Lock on would create a lock in the backend's own ledger — one
this gateway did not record, cannot report through `GET ?retention`, and cannot lift
through `PUT ?retention`. Two enforcement authorities over one object, disagreeing, is
strictly worse than one. The existing allowlist in `s3_resign.rs` already behaves this way;
stage 2 adds a test so it keeps behaving this way.

Locks the backend holds independently of us are not adopted, read or reported. An
`external` bucket over a backend with its own Object Lock configuration will simply see
backend deletes fail; that surfaces as a backend error, not as this product's `403`.

### 10. Where the flag lives, and when it can be set

Locking is **enabled only when the bucket is created**, and is immutable afterwards —
AWS's and MinIO's restriction, kept so client expectations hold. Because buckets here are
created by the control plane and not by `PUT /bucket`, the flag is a control-plane and
console property (`gateway_buckets.object_lock_enabled`), not an S3 header. A bucket
created without it cannot be converted; the answer to "I need locking on this bucket" is a
new bucket, which is also the answer AWS gives.

The **default retention rule** is mutable after creation, through
`PUT /{bucket}?object-lock` or the console, on a bucket that already has locking enabled —
again as AWS has it. Changing it affects objects created afterwards only (§6).

### 11. Limitations we publish

Both of these go in the marketplace listing's description and in the console, in these
words or closer to the reader's. They are honest, and they are better stated by us than
discovered by a customer.

> **An `external` bucket's protection ends where the gateway's monopoly ends.** When a
> bucket's bytes live on storage you registered yourself, Confidential S3 can refuse every
> delete and overwrite that arrives through it — and it cannot stop someone who has the
> credentials to that storage from deleting the objects directly. Object Lock on an
> `external` bucket protects against anything coming through the S3 API you hand to
> applications; it is not a lock on the storage account behind it. For protection that
> does not depend on who else holds a key to the backend, use an `internal` bucket, where
> the storage lives inside the deployment and has no second path to it. An
> `external_encrypted` bucket sits in between: because the backend holds ciphertext under
> object names it cannot read, nobody there can single out one object to destroy — but
> they can still delete the whole prefix, and that destroys locked data too.

> **Object Lock protects objects, not the deployment.** Retention and legal-hold records
> live in this deployment's database, inside the confidential environment, alongside the
> encryption keys (ADR-001 §5). Destroying the deployment or its storage volume destroys
> the data and the locks together — for an `external_encrypted` bucket the ciphertext left
> on the backend is already unreadable without this deployment. What Object Lock guarantees
> here is that no object can be *selectively and silently* replaced or erased before its
> date by anyone holding S3 credentials. It is not AWS COMPLIANCE mode's "not even the
> account root": whoever can delete the whole deployment can delete everything in it.
> Back up accordingly — the listing's backup and recovery guidance applies unchanged.

The second one bounds what `COMPLIANCE` means in this product, so the ADR says it once more
without the marketing voice: **`COMPLIANCE` here means the retention cannot be shortened or
removed through any API this deployment exposes, by any credential, including one with
`lock_bypass`.** It does not mean the retention row cannot be edited by someone with
direct access to the deployment's Postgres. The console must not render `COMPLIANCE` with a
claim stronger than that sentence.

## Consequences

### For stage 2 (gateway + control plane)

- `gateway-core/src/s3.rs`: nine new `Operation` variants; `object-lock`, `versioning`,
  `versions` out of `UNSUPPORTED_BUCKET_SUBRESOURCES`; `retention`, `legal-hold`,
  `versionId` out of `UNSUPPORTED_OBJECT_SUBRESOURCES`. The module header's rationale —
  "would let a caller configure behaviour the gateway does not model and cannot enforce" —
  is satisfied by the enforcement landing in the same change, and nowhere else.
- `gateway-core/src/error.rs`: `InvalidBucketState`, `NoSuchVersion`,
  `ObjectLockConfigurationNotFoundError`, `NoSuchObjectLockConfiguration`,
  `InvalidArgument`, `BadDigest`, and the `InvalidRequest` messages of §7. The existing
  `AccessDenied` and `MalformedXml` variants cover the rest unchanged. `InvalidArgument`
  and `InvalidRequest` are separate variants, not one with two messages — §7's split is a
  contract, and a single variant would let either message appear under either code.
- `gateway-core/src/types.rs` + `contracts/policy/` + `docs/contracts/policy-input.md`:
  `lock_read`, `lock_write`, `lock_bypass`. A `contracts/` change is a cross-component
  change by CONTRIBUTING's rule — schema, TypeScript types and Rego move together.
- `gateway-core/src/xml.rs`: the five documents of §3, and the `<Error>` entry.
- `ListObjectVersions` is rendered from whatever already answers `ListObjectsV2` for the
  bucket's mode — the backend's listing for `internal` and `external`, the object index for
  `external_encrypted` (ADR-001 §5) — projected one `<Version>` per key. It is a
  re-rendering of a listing the gateway already obtains, not a second source of truth, and
  it must not introduce a per-object lookup per listed key: §1.1's discriminator is the
  ETag (plaintext modes) or the `backend_key` (encrypted), both of which the listing
  already carries. The cost `?versionId=` carries on `internal` and `external` is the
  mirror of that: validating the id needs the object's ETag, so it costs one backend `HEAD`
  before the request is served. Acceptable, and only paid by a request that names a
  version.
- One retention check in the proxy, ahead of backend resolution, on the five write paths of
  §6.
- `apps/api` migration + `control-plane-contract.sql`: `object_retention`
  `(bucket_id, object_key)` with rows only for locked objects — which is what keeps
  `internal` and `external` buckets out of needing a full object index — plus
  `object_lock_enabled`, the default rule and `max_retention_days` (§6.1) on
  `gateway_buckets`, and the `action` CHECK constraint. The `gateway-views` suite asserts
  the fixture against the real views, so both move together. `max_retention_days` is
  raisable but not lowerable — enforce that in the control plane, not only in the console.
- The version-id MAC key: one HKDF label off the app master key (§1.1), derived where the
  bucket KEKs already are, so it never leaves the confidential environment and is not a new
  secret to manage.
- A test pinning that `x-amz-object-lock-*` is **not** in the re-sign allowlist — the
  requirement that replaced the non-existent forwarding defect (*Context*).
- e2e in `tests/e2e` against both Garage engines: retention blocks overwrite, blocks
  delete, expires; bypass works with `lock_bypass` and fails without it; `COMPLIANCE`
  cannot be shortened; a legal hold survives retention expiry and is not liftable by
  bypass; `DeleteObjects` reports a per-key `AccessDenied` without failing the batch;
  multipart is refused at `Create` and again at `Complete`; a retention past
  `max_retention_days` is `InvalidArgument`; a version id changes across an overwrite and
  the stale one answers `NoSuchVersion`; `GetBucketVersioning` says `Enabled`;
  `ListObjectVersions` returns one version per key; the upload-time headers create a lock
  that `GET ?retention` then reports.

### For stage 3 (console, listing, docs)

- The lock flag and `max_retention_days` at bucket creation; the default rule and a raise
  of the ceiling editable afterwards; per-object retention and legal hold in the file
  browser; the `COMPLIANCE` wording bounded by §11; the `external_encrypted` claim stated
  as the middle case of §9, not as a strong one.
- The two §11 paragraphs in the listing description, and the `external`-mode one wherever
  the console shows an `external` bucket's lock settings.
- `apps/gateway/README.md`'s capability table gains the nine verbs.

### What this costs

Every existing path keeps its behaviour when no bucket has the flag on: the new refusals
need a protected object, and there are none until a bucket is created with locking. The
one change visible on a deployment that never enables locking is that `GET ?versioning`
and `GET ?versions` answer instead of returning `501` — which is a fix, not a regression,
and is the only part of this ADR that affects a bucket without locking.

## Alternatives considered

**Report versioning as not enabled, and serve `object-lock` anyway.** The combination no
real S3 produces. Backup and compliance tools check `GetBucketVersioning` first and
conclude the bucket is unprotected, or refuse to configure locking at all. Rejected: it
makes the subset look broken rather than reduced, which is the opposite of the constraint
on this feature.

**Keep `?versioning` and `?versions` at `501` and serve only the lock verbs.** Smaller
diff, and the client sees a bucket that claims Object Lock while the operation AWS requires
for it is unimplemented. Rejected for the same reason, with less of an excuse: both are
projections of data we already have.

**`409 Conflict` / `OperationAborted` for the overwrite case.** Reads as "try again
later", and several SDKs' retry classifiers agree. Rejected per §7.

**A fifth bare policy action, or folding lock verbs into `read`/`write`.** Folding makes
`lock_write` ungrantable separately, which means any writer can set a seven-year
`COMPLIANCE` retention on a bucket's objects — a denial-of-service on the customer's own
storage. Rejected outright; the three-action split is the minimum that expresses the
feature.

**Forwarding the upload-time headers in `external` mode to let a real AWS backend enforce
the lock.** Tempting, because it would make `external`-mode WORM genuinely strong. Rejected
per §9: two authorities over one object's lock, with ours unable to read or lift the
backend's, is worse than one authority and an honest limitation. A customer who wants the
backend's own Object Lock can configure it on the backend; this product then simply never
succeeds at deleting those objects.

**Option A, real versioning.** Costed at 6–10 weeks in SUP-990 and left as a separate epic
for a customer who needs wire-level AWS Object Lock compatibility rather than the retention
property. Nothing in this ADR precludes it: `VersionId` is opaque by contract (§1.1), so a
later versioned store can mint real ids without breaking a client written against this
one — provided that client obeyed §1.1 and did not parse them.

## Open questions

1. Whether the default retention rule should be expressible per prefix rather than per
   bucket. AWS has no such thing; a customer asking for "two years on `/invoices`, none
   elsewhere" has to use two buckets today. Deferred until one asks.
2. Whether `GET ?retention` on an unlocked object in a lock-enabled bucket should answer
   `404 NoSuchObjectLockConfiguration` (AWS, and §3) or an empty `<Retention/>`. Kept at
   AWS's answer; revisit if an SDK is found that cannot express the difference.
3. Whether the console should let a workspace admin see, and shorten, a `COMPLIANCE`
   retention — which §11 says the database allows and the S3 API must never. Currently no:
   a break-glass path in the console would make the sentence in §11 false.
