/**
 * The policy rule shape the built-in Rego model (`policy/s3.rego`) reads out of
 * `data.s3.policies`, and the declarative conditions of ADR-001 §8 "simple mode".
 */

/**
 * Actions the S3 data plane normalizes a request into.
 *
 * The three lock actions are ADR-002 §8 and are independent of the four above in both
 * directions: `write` does not imply `lock_write`, and `lock_write` does not imply
 * `write`. Reading a retention is not reading the object, setting one is not writing it,
 * and bypassing a governance retention is a third thing that has to be grantable on its
 * own — otherwise any writer could put a seven-year `COMPLIANCE` retention on a
 * customer's own storage.
 *
 * `lock_bypass` is useless alone: a bypassed delete still needs `delete`, a bypassed
 * overwrite still needs `write`, a bypassed unlock still needs `lock_write`.
 *
 * Adding values is within the additive-stability promise `docs/contracts/policy-input.md`
 * makes. One consequence belongs in a release note rather than here: an **advanced-mode**
 * confinement module that enumerates actions will not mention the new ones, so a confined
 * service account is denied them until its module is updated. That is the safe direction,
 * and it means enabling locking on a bucket whose service accounts are confined by
 * hand-written Rego needs a policy edit before the lock verbs work.
 */
export const POLICY_ACTIONS = ['read', 'write', 'delete', 'list', 'lock_read', 'lock_write', 'lock_bypass'] as const;
export type PolicyAction = (typeof POLICY_ACTIONS)[number];

/** The subset of {@link POLICY_ACTIONS} that ADR-002 added. */
export const LOCK_POLICY_ACTIONS = ['lock_read', 'lock_write', 'lock_bypass'] as const;

/**
 * What the console's own system service account is granted on every bucket it browses.
 *
 * Everything except `lock_bypass`, and that exclusion is the point of the constant. The
 * console is how a human sees and sets a retention, so it needs `lock_read` and
 * `lock_write`; bypassing a governance retention through it would be a break-glass path,
 * and ADR-002 open question 3 leaves that decision open rather than taking it. Spreading
 * {@link POLICY_ACTIONS} here would have taken it by accident.
 */
export const CONSOLE_GRANT_ACTIONS: readonly PolicyAction[] = POLICY_ACTIONS.filter(
  (action) => action !== 'lock_bypass',
);

/**
 * What the console's *second* system account is granted, and the only place
 * `lock_bypass` is handed to the control plane.
 *
 * ADR-002 §6 makes bypassing a `GOVERNANCE` retention a deliberate, separately grantable
 * act, and the console offers it to an `admin` alone. It is a separate credential rather
 * than three more actions on {@link CONSOLE_GRANT_ACTIONS} so that the key every file
 * listing, download and upload is signed with cannot bypass a retention at all — and so
 * that the grant exists only in a workspace where an admin has actually used it, which
 * makes its row the record that they did.
 *
 * Narrower than {@link CONSOLE_GRANT_ACTIONS} in every other respect: a bypass is only
 * ever used to delete, overwrite or lift a `GOVERNANCE` lock, so this credential has no
 * `read` and no `list`. It cannot touch a `COMPLIANCE` retention either — that is the
 * gateway's refusal, not this list's, and ADR-002 §11 promises it to every credential
 * including one holding `lock_bypass`.
 */
export const CONSOLE_BYPASS_GRANT_ACTIONS: readonly PolicyAction[] = ['write', 'delete', 'lock_write', 'lock_bypass'];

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
 * - absent — unconfined: the grant admits any caller, attested or not. Ordinary S3
 *   behaviour and the documented default (ADR-001 §8);
 * - `{ evidence: 'exists' }` — any attested caller;
 * - anything else — every named field of the evidence document must satisfy its
 *   condition. A caller that brought no evidence never matches, and neither does one
 *   whose evidence the gateway could not dereference.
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

/**
 * Split a textarea of pasted digests into the list `digestConditions` takes.
 *
 * One per line or comma-separated, both of which is how a digest arrives from a
 * marketplace listing or a chat message. Blank lines and repeats are dropped, so pasting
 * the same digest twice is not a policy that says it twice.
 */
export function parseDigestList(pasted: string): string[] {
  const digests = pasted
    .split(/[\s,]+/)
    .map((digest) => digest.trim())
    .filter(Boolean);
  return [...new Set(digests)];
}

/**
 * What `advancedRegoTemplate` writes where a digest belongs when it has none to put
 * there.
 *
 * It is deliberately not a digest: the generated module is otherwise valid Rego that
 * saves cleanly and admits nobody, so an untouched template would lock a key out of
 * every bucket while reporting success. The console refuses to save a module that still
 * contains this.
 */
export const DIGEST_PLACEHOLDER = 'sha256:…';

/**
 * The starting point the console puts in the advanced-mode editor.
 *
 * Generated from whatever the user had in simple mode, so switching modes is a step
 * forward rather than a blank page: the module it produces admits exactly the callers
 * the simple policy did. `default allow = false` is not decoration — anything that is
 * not an explicit `true` is a denial, and a module that forgets it is a module whose
 * every rule has to be right.
 *
 * The `input` it is written against is documented in `docs/contracts/policy-input.md`.
 */
export function advancedRegoTemplate(digests: string[] = []): string {
  const expected = digests.length > 0 ? digests : [DIGEST_PLACEHOLDER];
  const list = expected.map((digest) => `\t"${digest}",`).join('\n');

  return `package sa_policy

# Confinement for one service account (ADR-001 §8).
#
# Evaluated against the documented \`input\`: subject, object, action, evidence.
# ANDed with the built-in model, so this narrows the bucket grants you set in the
# console and can never widen them. Anything that is not an explicit \`true\` denies.

import future.keywords

default allow = false

expected_digests := [
${list}
]

# A Super Protocol cloud's evidence service nests the digest under \`clusterSpace\`;
# other services carry it at the top level. Simple mode matches either, so the module
# generated from a simple policy admits exactly the callers that policy did.
allow {
\tinput.evidence.evidenceDigest in expected_digests
}

allow {
\tinput.evidence.clusterSpace.evidenceDigest in expected_digests
}
`;
}
