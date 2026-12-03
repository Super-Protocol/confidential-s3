# The policy `input`, and what a confinement policy may say about it

ADR-001 §8 lets a workspace confine a service account to attested callers, in one of two
modes. Both are decided against the same document: the Rego `input` the gateway builds
for every request. This page is that document's contract — what is in it, what it means,
and what is guaranteed not to change under a policy already written.

It is the reference for anyone writing **advanced mode** Rego by hand. Simple mode needs
none of it: the console generates the conditions, and
[`contracts/policy/conditions.schema.json`](../../contracts/policy/conditions.schema.json)
is their schema.

## The document

```json
{
  "subject": "3f2c…",
  "object": "/s3/9a71…/photos/2026/a.jpg",
  "action": "read",
  "evidence": null
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `subject` | string | Service account id — the `sa_id` carried in the access-key envelope, not the human name the console shows. |
| `object` | string | `/s3/<bucket id>/<key>`. The bucket **id**, so renaming a bucket never re-points a policy. The key is percent-encoded as it arrived. |
| `action` | string | One of `read`, `write`, `delete`, `list`, `lock_read`, `lock_write`, `lock_bypass`. |
| `evidence` | object \| null | The dereferenced attestation document, verbatim. `null` when the caller brought no evidence token — and also when one could not be dereferenced. |

`action` is the normalization of an S3 operation, not the operation itself:

| `action` | S3 operations |
| --- | --- |
| `list` | `ListObjectsV2`, `HeadBucket`, and whether a bucket appears in `ListBuckets` |
| `read` | `GetObject`, `HeadObject` |
| `write` | `PutObject`, the whole multipart sequence |
| `delete` | `DeleteObject`, `DeleteObjects` |
| `lock_read` | `GetObjectLockConfiguration`, `GetObjectRetention`, `GetObjectLegalHold`, and whether a `GetObject`/`HeadObject` response carries the `x-amz-object-lock-*` headers |
| `lock_write` | `PutObjectLockConfiguration`, `PutObjectRetention`, `PutObjectLegalHold`, and the `x-amz-object-lock-*` headers at upload time |
| `lock_bypass` | honouring `x-amz-bypass-governance-retention: true` |

A single `ListBuckets` evaluates the policy once per bucket in the workspace, with
`action: "list"` and an empty key — so a bucket never appears in a listing the caller's
next request would be refused for.

### The three Object Lock actions

ADR-002 §8 added them, and they are **independent of the four above in both directions**:
`write` does not imply `lock_write`, and `lock_write` does not imply `write`. Reading a
retention is not reading the object, setting one is not writing it, and bypassing a
governance retention is a third thing that has to be grantable on its own — otherwise any
writer could put a seven-year `COMPLIANCE` retention on the customer's own storage, which
is a denial of service nothing can undo.

`lock_bypass` is useless alone: a bypassed delete still needs `delete`, a bypassed
overwrite still needs `write`, a bypassed unlock still needs `lock_write`.

A request is normalized into one of these only on a bucket created with Object Lock
enabled, so an account that never touches such a bucket never sees them.

Two bucket-level verbs of ADR-002 §2 deliberately take the *ordinary* actions rather than
a lock one. `GetBucketVersioning` and `ListObjectVersions` take `list`, because they report
on the bucket's contents and a caller holding `list` already learns every key.
`PutBucketVersioning` takes `write`, because on this deployment it can never mutate
anything — every outcome is a no-op, a `409` or a `501` — and gating it behind the lock
grant would only break the backup tools it exists for.

## Stability

The shape is **additive**. Fields may be added; the four above will not change meaning or
disappear, and `evidence` is always present even when it is `null`. ADR-001 §2 requires
this: a later channel-bound trust model has to be expressible without invalidating Rego
written today.

`action`'s value set is additive in the same sense, and ADR-002 is the first time it grew.
That has one consequence for **advanced mode** specifically, and it is worth saying
plainly because the failure looks like a broken feature rather than a stale policy: a
hand-written module that enumerates the actions it admits will not mention the lock ones,
so a confined service account is **denied** them until the module is updated. That is the
safe direction to fail in, and it means enabling Object Lock on a bucket whose service
accounts are confined by hand-written Rego needs a policy edit before the lock verbs work.
Prefer testing for the actions you mean to refuse over enumerating the ones you admit.

Two consequences worth writing policy around:

- Test `input.evidence` for what you need rather than asserting the document's exact
  shape. It is whatever the caller's evidence service returned, and the gateway does not
  interpret it.
- Do not assume `object` has a fixed number of segments. A key contains slashes.

## What `evidence` holds

Whatever the evidence service answered with, unchanged. The gateway dereferences the
`evidence_token` from the access-key envelope against the credential's `evidence_source`
URL (ADR-001 §2) and passes the JSON through — it does not reshape, normalize or
validate it. No field is guaranteed: callers need not come from the marketplace, so an
advanced-mode module should test for what it needs rather than assert a shape.

`evidence` is `null` in two different situations that a policy cannot tell apart, on
purpose:

- the credential carried no evidence token at all;
- it carried one the gateway could not dereference — the service was unreachable or refused
  the token, or the `evidence_source` it named is one this gateway will not dial at all
  (SUP-127: the source is caller-supplied, so it is bounded to public HTTPS outside the
  deployment's own network, or to `evidence.allowed_hosts` where the operator set one).

Either way there is nothing to check, so a confined grant denies. The second case is also
refused before evaluation, with the reason in the gateway's log — ADR-001 §8: *deny on
fetch failure whenever a confinement policy is set*. An **unconfined** account is
unaffected by an evidence service it never consults, so its callers keep working through
an outage of one.

### Where the digest lives: the two shapes simple mode knows

Simple mode is a list of expected evidence digests, and the evidence services a real
deployment meets do not agree on where the digest goes:

| Served by | Shape | The digest |
| --- | --- | --- |
| A Super Protocol cloud — `swarm-cloud-api`'s `/v1/evidence/{token}`, which swarm-gatekeeper also defaults to | `{ "namespace": { "name": …, "containerImages": […] }, "clusterSpace": { "id": …, "evidenceDigest": …, "evidenceJws": … } }` | `clusterSpace.evidenceDigest` |
| Anything flatter — the mock and e2e services, and whatever an application chooses to serve | `{ "evidenceDigest": …, "tcbStatus": … }` | `evidenceDigest` |

The built-in model reads **both** for the `evidenceDigest` field: a document naming an
expected digest in either location satisfies a simple-mode condition on it
(`field_values` in [`contracts/policy/s3.rego`](../../contracts/policy/s3.rego)). Three
things that special case is not:

- it is not a general fallback — every other field is read at the top level only, so a
  condition on `namespace` does not quietly start matching `clusterSpace.namespace`;
- it does not widen which digests are accepted. `not_eq` excludes a digest wherever the
  document carries it, rather than being satisfied by the location that happens not to;
- an `evidenceDigest` of `null` — a cluster space the cloud has not attested yet — is the
  document saying it carries no digest, so a condition on the field denies.

This page used to say the opposite, and the model used to match it: simple mode read the
top level only, so a policy the console generated denied every caller from a real Swarm
cloud and only hand-written Rego could admit one (SUP-133).

**If a third shape turns up**, that is the point to stop teaching the model locations and
give `conditions` a path-addressed form instead. Two known locations are cheap to
special-case and add nothing to the public schema; three are a shape the schema should be
able to express.

## Writing an advanced-mode module

```rego
package sa_policy

import future.keywords

default allow = false

expected_digests := ["sha256:9f2c4e1a…"]

allow {
	input.evidence.evidenceDigest in expected_digests
	input.action != "delete"
}

allow {
	input.evidence.clusterSpace.evidenceDigest in expected_digests
	input.action != "delete"
}
```

One `allow` body per digest location, because advanced mode gets no help from the
built-in model here — it is your module reading the document, and a single body against
`input.evidence.evidenceDigest` admits nobody from a Swarm cloud. The console's template
is generated this way, so a policy that starts in simple mode and moves to advanced keeps
admitting the same callers.

Rules the gateway imposes:

- **Declare a package.** Any name; the gateway evaluates `data.<your package>.allow`. The
  console's template uses `sa_policy`. Declaring `package s3` is harmless — the module is
  compiled into its own engine, so it cannot merge with the built-in model.
- **`allow` decides.** Anything that is not an explicit `true` — undefined, a non-boolean,
  no `allow` rule at all — is a denial. Start from `default allow = false`.
- **A module narrows, never widens.** Its verdict is ANDed with the built-in model, which
  has already checked the account's bucket grants. A module that says `allow = true`
  grants nothing the account was not granted in the console.
- **A failure is a denial.** A module that does not compile, or that fails during
  evaluation, denies every request — it is never reported to the caller as a server
  error. The same holds for a simple-mode condition the engine cannot evaluate.
- **`custom.tree_match(pattern, actual)`** is available: a recursive subset match over a
  nested object, the built-in behind simple mode's `tree_match` operator.

### `glob.match` and digests

The engine is [regorus](https://github.com/microsoft/regorus), whose `glob.match` is
backed by `wax`, which **rejects `:` inside a pattern**. `sha256:*` is therefore not a
usable glob — it is the shape people reach for first, and it fails. Use `startswith` (or
simple mode's `prefix` / `one_of`) for digest-shaped values.

This used to be worse than a limitation: the failed evaluation escaped as `500
InternalError`, so a bad pattern turned an authorization decision into a gateway fault
that clients retried. It now denies, as any unevaluable rule does. `conditions.schema.json`
rejects such a pattern at the API too, so the console cannot save one.

## Where this is enforced

| Piece | Where |
| --- | --- |
| Building `input` | `apps/gateway/crates/gateway-policy/src/input.rs` |
| The built-in model | `contracts/policy/s3.rego` |
| Evaluation, and deny-on-failure | `apps/gateway/crates/gateway-policy/src/engine.rs` |
| Deny on evidence-fetch failure | `apps/gateway/crates/gateway/src/server.rs` |
| What an `evidence_source` may be | `apps/gateway/crates/gateway-auth/src/evidence/guard.rs` |
| Simple-mode schema | `contracts/policy/conditions.schema.json` |
| Where the policy is stored | [control-plane-state.md](control-plane-state.md) |
