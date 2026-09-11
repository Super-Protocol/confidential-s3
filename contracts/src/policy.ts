/**
 * The policy rule shape the built-in Rego model (`policy/s3.rego`) reads out of
 * `data.s3.policies`, and the declarative conditions of ADR-001 §8 "simple mode".
 */

/** Actions the S3 data plane normalizes a request into. */
export const POLICY_ACTIONS = ['read', 'write', 'delete', 'list'] as const;
export type PolicyAction = (typeof POLICY_ACTIONS)[number];

/**
 * One declarative condition on a field of the evidence document.
 *
 * `glob` is evaluated by the gateway's Rego engine (regorus, backed by `wax`), which
 * rejects `:` inside a pattern — so `sha256:*` is *not* a usable glob. Use `prefix` or
 * `one_of` for digest-shaped values. A pattern the engine cannot compile fails closed.
 */
export type FieldCondition =
  | string
  | number
  | boolean
  | { one_of: (string | number | boolean)[] }
  | { not_eq: string | number | boolean }
  | { prefix: string }
  | { glob: string }
  | { gte: number; lte?: number }
  | { lte: number; gte?: number }
  | { tree_match: Record<string, unknown> };

/**
 * Conditions attached to a grant.
 *
 * - absent — unconfined: the grant admits an unattested caller, ordinary S3 behaviour
 *   and the documented default;
 * - `{ evidence: 'exists' }` — any attested caller;
 * - anything else — every named field of the evidence document must satisfy its
 *   condition. A caller that brought no evidence never matches.
 */
export type PolicyConditions = { evidence: 'exists' } | Record<string, FieldCondition>;

/** A grant, as stored by the control plane and evaluated by the gateway. */
export type PolicyRule = {
  /** Service account id. */
  subject: string;
  /** Glob over the normalized object path, e.g. `/s3/<bucket id>/*`. `*` does not cross `/`. */
  object: string;
  action: PolicyAction;
  /** Only `allow` is meaningful: the model is default-deny. */
  effect: 'allow';
  conditions?: PolicyConditions;
};

/** The normalized object path a grant is matched against. */
export function policyObject(bucketId: string, key: string): string {
  return `/s3/${bucketId}/${key}`;
}

/**
 * The `object` pattern for a grant covering a whole bucket.
 *
 * `**` rather than `*`: the model calls `glob.match` with `/` as a delimiter, so a
 * single `*` stops at the first slash and `/s3/<id>/*` would admit `a.jpg` while
 * silently denying `nested/a.jpg`. Pinned on the gateway side by
 * `a_whole_bucket_grant_covers_nested_keys_and_the_bucket_root`.
 */
export function bucketGrantObject(bucketId: string): string {
  return `/s3/${bucketId}/**`;
}

/**
 * What the console's "simple mode" writes when a user pastes expected evidence digests.
 */
export function digestConditions(digests: string[]): PolicyConditions {
  return { evidenceDigest: { one_of: digests } };
}
