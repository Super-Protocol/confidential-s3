# Object Lock

Write-once retention and legal hold on a Confidential S3 bucket, for the customer who has
to answer "can this object be deleted before its date?" with something stronger than a
policy document.

This page is the product documentation. The decision record behind it, with every XML
shape and error code, is [ADR-002](adr/ADR-002-object-lock.md).

## What it does

A bucket created with Object Lock enabled can hold a **retention** and a **legal hold** per
object. While either is in force, the gateway refuses to delete the object and refuses to
overwrite it — `403 AccessDenied`, to every credential, including the one that set the lock.

- **`GOVERNANCE`** retention can be shortened, lifted or deleted through, by a caller whose
  access key holds the separate `lock_bypass` grant and who sends
  `x-amz-bypass-governance-retention: true`. That is AWS's model, and the grant is what makes
  the override an audited, deliberate act rather than a flag on an ordinary key.
- **`COMPLIANCE`** retention cannot be shortened or removed through any API this deployment
  exposes, by any credential, `lock_bypass` included.
- A **legal hold** is independent of the date. It blocks after a retention has expired, and
  it is never bypassable — only cleared, by a caller holding `lock_write`.

It is offered on all three bucket modes — `internal`, `external` and `external_encrypted` —
and the guarantee is not the same strength on each. [What it does not
do](#what-it-does-not-do) says where each one ends.

## Turning it on

Object Lock is set **when the bucket is created** and cannot be turned on afterwards. That
is AWS's and MinIO's restriction, kept so that a client's expectations hold: the answer to
"I need locking on this bucket" is a new bucket, which is also the answer AWS gives.

In the console, the bucket-creation form carries the flag, an optional **default retention
rule** (mode plus days or years, applied to objects uploaded afterwards), and a
**maximum retention period** — a ceiling on how long any single lock may run. The ceiling
can be raised later and never lowered; the default rule can be edited at any time.

Over the control-plane API it is the same three fields:

```json
POST /api/buckets
{ "name": "invoices", "mode": "internal",
  "objectLockEnabled": true,
  "maxRetentionDays": 3650,
  "defaultRetention": { "mode": "COMPLIANCE", "years": 7 } }
```

A bucket created without the flag behaves exactly as it did before this feature existed.

## Using it from an S3 client

Nothing here is a Confidential S3 extension: these are the AWS Object Lock verbs, and `aws`
and `mc` drive them unmodified. The endpoint is path-style unless the deployment turned
virtual-host addressing on, so an SDK needs `forcePathStyle` and the CLI
`AWS_S3_ADDRESSING_STYLE=path`.

```bash
# The bucket reports what it is. `mc` asks this first and gives up if it reads "not enabled",
# which is why a lock-enabled bucket here presents as a versioned bucket.
aws s3api get-bucket-versioning        --bucket invoices
aws s3api get-object-lock-configuration --bucket invoices

# A lock at upload time — the headers the SDKs and `aws s3 cp` already send.
aws s3api put-object --bucket invoices --key 2026/q1.pdf --body q1.pdf \
  --object-lock-mode COMPLIANCE --object-lock-retain-until-date 2033-01-01T00:00:00Z

# Or afterwards.
aws s3api put-object-retention --bucket invoices --key 2026/q1.pdf \
  --retention '{"Mode":"COMPLIANCE","RetainUntilDate":"2033-01-01T00:00:00Z"}'
aws s3api get-object-retention --bucket invoices --key 2026/q1.pdf

aws s3api put-object-legal-hold --bucket invoices --key 2026/q1.pdf --legal-hold Status=ON

# `mc` drives the same surface. It reads GetBucketVersioning first and refuses a bucket it
# reads as unversioned, which is what the single-version presentation below is for.
mc retention set GOVERNANCE 45d cs3/invoices/2026/q1.pdf
mc retention info cs3/invoices/2026/q1.pdf
mc ls --versions cs3/invoices/2026/q1.pdf

# Refused while the lock is in force, with the reason in the error.
aws s3api delete-object --bucket invoices --key 2026/q1.pdf
aws s3 cp new.pdf s3://invoices/2026/q1.pdf

# Refused unless the key holds lock_bypass, and never for COMPLIANCE or a legal hold.
aws s3api delete-object --bucket invoices --key 2026/q1.pdf --bypass-governance-retention
```

`aws s3 rm --recursive` and `aws s3 sync --delete` behave the way an operator needs them to:
the unlocked keys are deleted and each locked key comes back as a per-key `AccessDenied` in
the result document, rather than the whole batch failing.

### The permissions

Object Lock has its own grants, because reading a retention is not reading the object and
setting one is not writing it. On a service account's grant for a bucket:

| Grant | What it allows |
| --- | --- |
| `lock_read` | read a retention, a legal hold and the bucket's lock configuration; see the lock headers on `GetObject` / `HeadObject` |
| `lock_write` | set or extend a retention, set or clear a legal hold, edit the bucket's default rule, set a lock at upload time |
| `lock_bypass` | shorten, lift or delete a `GOVERNANCE` retention, and delete an object it protects |

A key with `write` but not `lock_write` uploads objects and cannot lock them. A key without
`lock_read` sees no lock state at all. `lock_bypass` is deliberately not implied by anything.

### Versioning, as this product presents it

A lock-enabled bucket answers `GetBucketVersioning` with `Enabled` and
`ListObjectVersions` with exactly one version per key, `IsLatest: true`. `versionId` is
accepted wherever AWS accepts it, as long as it names the current version.

This is not decoration. AWS defines Object Lock on versions and requires versioning on the
bucket; MinIO turns versioning on implicitly when a bucket is created with locking. Backup
and compliance tools check `GetBucketVersioning` first, and a bucket that answered
`object-lock: Enabled` beside `versioning: not enabled` — a combination no real S3 emits —
would be read as unprotected or refused outright.

What the bucket holds is genuinely one version per key. `PUT ?versioning` is therefore not a
switch a client can throw: versioning here follows the lock flag.

## What runs inside the confidential environment

Worth stating precisely, because the honest version of this claim is already strong enough
and the overstated version is not true.

- **The enforcement runs inside the enclave.** The gateway decides every refusal; the
  retention and legal-hold records live in this deployment's own database, inside the
  confidential environment, beside the encryption keys. No backend is consulted and none is
  trusted.
- **The attested digest names the gateway version doing the enforcing.** A deployment
  publishes signed evidence of the manifests it is running, and the gateway image is pinned
  in them by digest. So "which code refused that delete" is a question with a verifiable
  answer, and replacing the enforcing binary changes the digest a data owner approved. That
  is a property ordinary S3 cannot offer: there, the enforcement is the provider's word.
- **What that does not mean.** The attestation says what is running. It does not say that
  the operator of the deployment cannot destroy the deployment, and it is not AWS
  `COMPLIANCE` mode's "not even the account root" — see the second limitation below.

## What it does not do

Three limitations, published because they are better stated here than discovered by a
customer. They are the ones the console shows and the marketplace listing carries, in the
same words.

### An `external` bucket's protection ends where the gateway's monopoly ends

When a bucket's bytes live on storage you registered yourself, Confidential S3 can refuse
every delete and overwrite that arrives through it — and it cannot stop someone who has the
credentials to that storage from deleting the objects directly. Object Lock on an `external`
bucket protects against anything coming through the S3 API you hand to applications; it is
not a lock on the storage account behind it.

For protection that does not depend on who else holds a key to the backend, use an
`internal` bucket, where the storage lives inside the deployment and has no second path to
it. An `external_encrypted` bucket sits in between: because the backend holds ciphertext
under object names it cannot read, nobody there can single out one object to destroy — but
they can still delete the whole prefix, and that destroys locked data too.

### Object Lock protects objects, not the deployment

Retention and legal-hold records live in this deployment's database, inside the confidential
environment, alongside the encryption keys. Destroying the deployment or its storage volume
destroys the data and the locks together — for an `external_encrypted` bucket the ciphertext
left on the backend is already unreadable without this deployment.

What Object Lock guarantees here is that no object can be *selectively and silently*
replaced or erased before its date by anyone holding S3 credentials. It is not AWS
`COMPLIANCE` mode's "not even the account root": whoever can delete the whole deployment can
delete everything in it. Back up accordingly.

`COMPLIANCE` in this product means the retention cannot be shortened or removed through any
API this deployment exposes, by any credential, including one with `lock_bypass`. It does
not mean the retention row cannot be edited by someone with direct access to the
deployment's PostgreSQL.

### One version per key: no delete markers, and no prior state to recover

In AWS, a DELETE without a version id on a versioned bucket inserts a delete marker and
answers `200 OK`; the locked version survives underneath it. Here there is nothing to hide
behind a marker, so a DELETE without a version id is a permanent delete of the only version
— and is refused while the object is locked. A client that expects "delete always succeeds
on a versioned bucket, the bytes are just hidden" will see a `403` it does not see against
AWS.

This is the subset's single real incompatibility, and it is also the point: a delete marker
is not WORM protection. An overwrite is refused rather than shadowed for the same reason,
which is the one case with no AWS analogue — in AWS an overwrite makes a new version instead
of failing.

## Known limitations in this release

- **`ListMultipartUploads` does not paginate on `external_encrypted` buckets** (SUP-1002).
  Past 1000 multipart uploads in flight on one encrypted bucket, the listing reports
  `IsTruncated: true` with no marker to resume from, and `max-uploads` is accepted and
  ignored. Reaching it takes a thousand uploads begun and neither completed nor aborted on a
  single bucket; every other listing paginates correctly.
- **A narrow window between setting a lock and a write already in flight**, on `internal`
  and `external` buckets only. The backend write is the commit point and the gateway does
  not own it, so a `PUT ?retention` landing in the middle of an upload can end with a
  retention over bytes the lock-setter never saw. On `external_encrypted` the window is
  closed — the retention test is part of the index transaction that makes an object visible.
  Set the lock, then verify what it covers.
- **The same one-hop window on a version-qualified delete**, again on `internal` and
  `external` only. `DELETE ?versionId=` checks the id against the object's current state and
  then deletes; S3 has no conditional delete, so an overwrite landing in that one hop means
  the new object is removed under the old version's id. A backup tool pruning by stored
  version id while something rewrites the same key is the ordinary caller that meets it. On
  `external_encrypted` the check and the delete are one transaction, so there is no window.
  A version-qualified **read** has no window on any mode: the gateway compares the ETag of
  the answer it received against the one the version id was verified against.
- **`CopyObject` is not in the v1 subset**, so an object cannot be copied server-side into
  or out of a locked bucket.

## See also

- [ADR-002 — Object Lock, the client-facing contract](adr/ADR-002-object-lock.md)
- [ADR-001 — architecture](adr/ADR-001-architecture.md), §4 (the internal engine's
  reachability) and §5 (encrypted mode, and what losing the deployment costs)
- [`docs/contracts/policy-input.md`](contracts/policy-input.md) — the `input` a tenant
  writes Rego against, including the three lock actions
- [`apps/gateway/README.md`](../apps/gateway/README.md) — the data plane's own notes: the
  verb table, the refusal points, and the race above in detail
