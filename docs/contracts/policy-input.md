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
| `action` | string | One of `read`, `write`, `delete`, `list`. |
| `evidence` | object \| null | The dereferenced attestation document, verbatim. `null` when the caller brought no evidence token — and also when one could not be dereferenced. |

`action` is the normalization of an S3 operation, not the operation itself:

| `action` | S3 operations |
| --- | --- |
| `list` | `ListObjectsV2`, `HeadBucket`, and whether a bucket appears in `ListBuckets` |
| `read` | `GetObject`, `HeadObject` |
| `write` | `PutObject`, the whole multipart sequence |
| `delete` | `DeleteObject`, `DeleteObjects` |

A single `ListBuckets` evaluates the policy once per bucket in the workspace, with
`action: "list"` and an empty key — so a bucket never appears in a listing the caller's
next request would be refused for.

## Stability

The shape is **additive**. Fields may be added; the four above will not change meaning or
disappear, and `evidence` is always present even when it is `null`. ADR-001 §2 requires
this: a later channel-bound trust model has to be expressible without invalidating Rego
written today.

Two consequences worth writing policy around:

- Test `input.evidence` for what you need rather than asserting the document's exact
  shape. It is whatever the caller's evidence service returned, and the gateway does not
  interpret it.
- Do not assume `object` has a fixed number of segments. A key contains slashes.

## What `evidence` holds

Whatever the evidence service answered with, unchanged. The gateway dereferences the
`evidence_token` from the access-key envelope against the credential's `evidence_source`
URL (ADR-001 §2) and passes the JSON through. A Super Protocol marketplace deployment's
document carries `evidenceDigest` — the value the console's simple mode matches — but no
field is guaranteed: callers need not come from the marketplace.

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

## Writing an advanced-mode module

```rego
package sa_policy

import future.keywords

default allow = false

allow {
	input.evidence.evidenceDigest == "sha256:9f2c4e1a…"
	input.action != "delete"
}
```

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
