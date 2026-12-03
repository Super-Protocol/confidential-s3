# ADR-002: Object Lock — WORM retention over single-version objects

- Status: Proposed
- Date: 2026-12-03
- Deciders: anthrax63 (product), CTO agent (architecture)
- Supersedes: the `object lock` and `versioning` entries in ADR-001 §6's out-of-scope list

## Context

ADR-001 §6 put `versioning` and `object lock` out of scope for v1, and the data plane enforces
that literally: `object-lock` is refused as a bucket subresource and `retention` / `legal-hold` as
object subresources in `gateway-core::s3`, with `501 NotImplemented`. The refusal is deliberate —
forwarding a configuration the gateway does not model would let a caller believe in a guarantee
nothing enforces — and it covers all three bucket modes, because classification happens before the
backend is resolved. A passthrough bucket whose backend is a real S3 bucket with Object Lock
enabled gets the same 501.

Product now wants the feature (2026-12-03), with one explicit constraint: **from outside it has to
look first-class.** That constraint is what this ADR is mostly about, because the cheap way to add
retention produces something that works in a demo and that no customer's tooling will touch.

Two facts set the shape of the answer.

**Versioning cannot be delegated downward.** Garage, the engine behind `internal` buckets, has no
object versioning at all: `PutBucketVersioning` and `ListObjectVersions` are absent and
`GetBucketVersioning` is a stub that always answers "not enabled". A passthrough backend will not
keep versions on our behalf either, since we do not control what is written there beyond the
request we re-sign. Real versioning would therefore have to be built in our own index — and only
`external_encrypted` buckets have a per-object index today (`encrypted_objects`); `internal` and
`external` answer `ListObjectsV2` from the backend. Building it for all three modes is a data-plane
rewrite touching listing, the backend-key layout, multipart and every delete path, and it changes
the backup and recovery story of ADR-001 §5.

**But Object Lock is defined on versions, and clients know it.** AWS requires versioning on a
lock-enabled bucket; MinIO enables versioning implicitly when a bucket is created with locking and
refuses to enable locking afterwards. A bucket answering `object-lock: Enabled` beside
`versioning: not enabled` is a combination no real S3 emits. Backup software, compliance scanners
and `mc` check versioning first and will decline the bucket — so a retention feature that reports
versioning honestly as absent is externally indistinguishable from no feature at all.

The decision below resolves that tension without building versioned storage.

## Decisions

### 1. The guarantee: WORM retention, not version retention

A lock is a property of an **object**, not of a version. While an object is under retention or
legal hold:

- an overwrite is refused;
- a delete is refused.

This is one divergence from AWS, and it is the only one in the enforcement semantics: AWS turns a
`DELETE` of a locked version into a delete marker and an overwrite into a new version, so neither
operation fails. Here both fail, because there is no second version to put the new state in.

The divergence is in the product's favour for the case the feature is wanted for. The property a
customer buys Object Lock for is "what was written cannot be silently replaced or erased before its
date" — ransomware resistance and retention compliance. A refusal delivers that property more
loudly than a delete marker does, and a client that was relying on versioned delete markers was
never going to be served by a store that keeps one version.

It is **not** sufficient for a customer who needs bit-level AWS Object Lock behaviour over versions.
That remains a separate, larger piece of work (versioning first), and nothing here forecloses it:
every externally visible choice below is one that real versioning could later refine rather than
contradict.

### 2. A lock-enabled bucket presents itself as a single-version bucket

This is the decision that makes the feature usable from outside. For a bucket created with locking
enabled:

| Request | Answer |
| --- | --- |
| `GET /bucket?versioning` | `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>` |
| `PUT /bucket?versioning` | `501 NotImplemented` — versioning here is a consequence of the lock flag, not a client-toggled setting; the message says exactly that |
| `GET /bucket?versions` | one `<Version>` per object, `IsLatest: true`, no `<DeleteMarker>` elements |
| `versionId` on `GET` / `HEAD` / `DELETE` and on the retention verbs | accepted when it names the object's current version; `404 NoSuchVersion` otherwise |

Every other bucket keeps today's answers, including the versioning stub.

Nothing in this is a false statement about what is stored. The bucket does have versioning in the
only sense a client can observe — objects have version ids, and a version id addresses an immutable
snapshot of bytes. It has exactly one version per key, which is a state an AWS bucket is also
permitted to be in. What a client cannot do is produce a second version, and the one request that
would ask for that (`PutBucketVersioning`) is refused rather than silently accepted.

**The version id is derived, not stored.** For `external_encrypted` buckets the `encrypted_objects`
row id already is a stable per-object identifier. For `internal` and `external` buckets the id is
computed from the object's identity and its current ETag, so an overwrite changes it and no
per-object row has to be created for an object nobody locked. The derivation must be stable across
gateway restarts and across two replicas of the same deployment, and must not leak the object key
to a holder of the version id.

### 3. The verb surface

In scope, and to answer with the XML shapes AWS defines:

- `GetObjectLockConfiguration`, `PutObjectLockConfiguration` — the latter changes the bucket's
  default retention rule; it cannot turn locking on (§4)
- `GetObjectRetention`, `PutObjectRetention`
- `GetObjectLegalHold`, `PutObjectLegalHold`
- `ListObjectVersions` (§2), with its own pagination

Request headers, honoured on `PutObject` and `CreateMultipartUpload` and returned on `GetObject`
and `HeadObject`:

- `x-amz-object-lock-mode` — `GOVERNANCE` | `COMPLIANCE`
- `x-amz-object-lock-retain-until-date` — ISO-8601
- `x-amz-object-lock-legal-hold` — `ON` | `OFF`

These headers are not optional polish: they are how `aws s3 cp --object-lock-mode …` and every SDK
set a lock at upload time. Without them the feature is reachable only from our console, which is
the definition of not looking first-class from outside.

**A defect to fix as part of this.** The re-sign path forwards unrecognised `x-amz-*` headers to the
backend. These three therefore already reach it today: ignored by Garage, but **honoured by a real
AWS backend in `external` mode** — so a caller can create a lock this deployment neither enforces
nor reports, on an object this deployment will cheerfully let them delete. Taking control of the
headers closes that.

Deliberately still refused, each with a message naming this subset rather than a bare 501:
`PutBucketVersioning`, and the `acl`, `tagging`, `lifecycle`, `replication` and remaining ADR-001 §6
exclusions.

### 4. Locking is enabled when the bucket is created, and only then

As in AWS and MinIO. Buckets here are created by the control plane rather than by `PUT /bucket`
(which stays refused), so the flag is a control-plane and console property rather than
`x-amz-bucket-object-lock-enabled` — but the restriction is kept, so a client's expectations about
what a lock-enabled bucket is hold.

A default retention rule may be set at creation and changed afterwards via
`PutObjectLockConfiguration`. Changing it never affects objects already written: a retention is
materialised onto the object at write time.

### 5. Errors

| Case | Answer |
| --- | --- |
| `DELETE` of an object under retention or legal hold | `403 AccessDenied` |
| `PUT` over an object under retention or legal hold | `403 AccessDenied`, with a message naming what holds it and until when |
| `DELETE` with `x-amz-bypass-governance-retention: true`, caller lacks the bypass grant | `403 AccessDenied` |
| Bypass attempted against `COMPLIANCE` | `403 AccessDenied` |
| `PutObjectRetention` shortening or clearing a `COMPLIANCE` retention | `403 AccessDenied` |
| Malformed or past `retain-until-date`, bad mode, bad legal-hold value | `400 InvalidRequest` |
| `versionId` naming a version that is not current | `404 NoSuchVersion` |
| Retention verbs on a bucket without locking enabled | `404 ObjectLockConfigurationNotFoundError` |

`AccessDenied` for the delete is what AWS answers for a permanent `DELETE` of a locked object, so
clients already handle it. The overwrite refusal has no AWS analogue to copy, and reuses
`AccessDenied` rather than inventing a code: every SDK maps it to a permanent "you may not do that"
and none of them treat it as retryable, which is the behaviour we want from a client that just tried
to overwrite a locked object.

### 6. Grants

Two new policy actions, beside the existing `read` / `write` / `delete` / `list`:

- **`write-lock`** — `PutObjectRetention`, `PutObjectLegalHold`, `PutObjectLockConfiguration`.
- **`bypass-governance`** — the `x-amz-bypass-governance-retention` override, matching AWS's
  `s3:BypassGovernanceRetention`.

Two deliberate boundaries:

**Setting a lock at upload time rides on `write`.** A caller allowed to `PutObject` may pass the
three lock headers on that `PutObject`. Requiring `write-lock` for it would break
`aws s3 cp --object-lock-mode` for every ordinary writer, and it protects nothing: the caller was
already permitted to create that object, and locking it only removes their own ability to take it
back. Changing a lock on an object that already exists is the privileged operation, and that is
what `write-lock` governs.

**Reading lock state rides on `read`.** A retention date and a legal-hold flag are object metadata,
in the same class as what `HeadObject` already returns to anyone with `read`. A third action for it
would be a grant nobody remembers to give and whose absence makes the feature look broken.

Existing rules are unaffected: a bucket with no lock configuration behaves exactly as it does today,
and that is to be asserted by test rather than assumed.

### 7. Offered on all three bucket modes, with three different strength claims

The feature works in every mode. What it is worth differs, and the docs and the console must say so
in these terms:

- **`internal`** — strong. The engine's S3 port is never exposed outside the cluster space, so the
  gateway is the only path to the bytes.
- **`external`** — bounded by backend access. The gateway cannot stop someone holding the registered
  back-storage credentials from deleting around it. WORM here means "no deletion through this
  endpoint", which is worth having and is not the same promise.
- **`external_encrypted`** — strong. Object names and bytes on the backend are ciphertext, and the
  index that maps them lives in the deployment's database, so deleting a specific object around the
  gateway requires first knowing which blob it is.

## Consequences

### What this buys

A deployment where enforcement runs inside the enclave and the attested evidence digest names the
gateway version doing the enforcing. That is a materially better retention story than ordinary S3,
where the enforcement is the provider's word — and it is worth stating precisely rather than
loudly, because the next section is the honest bound on it.

### Limitations to publish — in the ADR, the docs and the listing

- **`external`-mode WORM is bounded by who else holds the back-storage credentials.** Stated in §7.
- **Nothing here defends against destroying the deployment's own storage.** Retention rows live in
  the deployment's Postgres; for encrypted buckets, losing that volume already loses the data
  (ADR-001 §5). The guarantee is "no selective silent deletion of what is retained", not AWS
  `COMPLIANCE` mode's "not even the account root". Said plainly: this resists an attacker or a
  mistake that deletes objects; it does not resist one that deletes the deployment.
- **One version, so no delete markers and no recovery of a prior state.** A lock prevents the
  overwrite; it does not let a client read what was there before one that succeeded.

### Rejected alternatives

**Report versioning honestly as not enabled, document the inconsistency.** Cheapest, and it fails
the one constraint this feature was given: `mc retention`, backup tools and compliance scanners gate
on versioning, so the result would be a feature that passes our own tests and that no customer's
tooling will use.

**Report `PutBucketVersioning` as accepted and ignore it.** Rejected for the reason ADR-001 §6 gave
in the first place: accepting a configuration nothing enforces is how a client comes to rely on a
guarantee that does not exist. A 501 that explains the subset is better than a 200 that lies.

**Forward the lock verbs to the backend in `external` mode.** Superficially attractive, since a real
AWS backend implements them properly. Rejected: the deployment would report a guarantee it does not
enforce and cannot attest, the behaviour would differ per backend, and `internal` and
`external_encrypted` buckets — where our story is strongest — would still need the real
implementation.

## Implementation

Staged as SUP-990's children: gateway vocabulary and the retention store (SUP-992), enforcement
(SUP-993), the single-version compatibility surface (SUP-994), the console (SUP-995), and the chart,
listing, docs and stand verification (SUP-996).

Retention lives in an `object_retention` table keyed by `(bucket_id, object_key)` with **rows only
for locked objects**, plus the lock flag and default rule on `gateway_buckets`. Rows-only-when-locked
is what keeps `internal` and `external` buckets from needing the per-object index that only
`external_encrypted` has, and is why §1's guarantee is affordable at all.
