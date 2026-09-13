import {
  advancedRegoTemplate,
  DIGEST_PLACEHOLDER,
  digestConditions,
  parseDigestList,
} from '@confidential-s3/contracts';
import type { Confinement } from '../../lib/types';

/**
 * What the two policy editors of ADR-001 §8 need out of a stored policy, and nothing
 * about React — so the part that decides what the user sees is testable without
 * rendering anything.
 *
 * Simple mode in the console is exactly one thing: a list of expected evidence digests.
 * The declarative `conditions` the API accepts are wider than that (`prefix`, `gte`,
 * `tree_match`, …), so a policy written through the API may not be one this editor can
 * represent. That is what [`digestsOf`] returning `null` means, and the editor says so
 * rather than silently rewriting the policy into something narrower on the next save.
 */
export type EditorMode = 'simple' | 'advanced';

/**
 * The digests a simple policy names, or `null` when its conditions are something this
 * editor cannot express.
 *
 * Both shapes the model accepts are read: `{ one_of: [...] }`, which is what
 * `digestConditions` writes, and a bare scalar, which is the equally valid single-digest
 * form somebody may have written by hand.
 */
export function digestsOf(confinement: Confinement | null): string[] | null {
  if (confinement?.mode !== 'simple' || !confinement.conditions) return null;

  const keys = Object.keys(confinement.conditions);
  if (keys.length !== 1 || keys[0] !== 'evidenceDigest') return null;

  const condition = confinement.conditions.evidenceDigest;
  if (typeof condition === 'string') return [condition];

  if (condition && typeof condition === 'object' && 'one_of' in condition) {
    const values = (condition as { one_of: unknown }).one_of;
    if (Array.isArray(values) && values.every((value) => typeof value === 'string')) {
      return values as string[];
    }
  }

  return null;
}

/** Whether the stored policy is a simple one the digest editor cannot show. */
export function isUnrepresentableSimplePolicy(confinement: Confinement | null): boolean {
  return confinement?.mode === 'simple' && digestsOf(confinement) === null;
}

/** The tab the editor opens on: whichever mode the account is already confined in. */
export function initialMode(confinement: Confinement | null): EditorMode {
  return confinement?.mode === 'advanced' ? 'advanced' : 'simple';
}

/** The digests textarea's starting content. */
export function initialDigests(confinement: Confinement | null): string {
  return (digestsOf(confinement) ?? []).join('\n');
}

/**
 * The Rego editor's starting content: the module already saved, or a template generated
 * from the digests of the simple policy — so switching to advanced mode starts from a
 * policy that admits the callers the simple one did, not from an empty file.
 */
export function initialRego(confinement: Confinement | null): string {
  return confinement?.rego ?? advancedRegoTemplate(digestsOf(confinement) ?? []);
}

/**
 * The conditions a given paste would be saved as, rendered for the preview beside the
 * textarea. `null` when nothing has been pasted yet — there is no policy to show, and an
 * empty `one_of` would be a policy that admits nobody.
 */
export function conditionsPreview(pasted: string): string | null {
  const digests = parseDigestList(pasted);
  if (digests.length === 0) return null;
  return JSON.stringify(digestConditions(digests), null, 2);
}

/**
 * Whether the Rego in the editor still carries the template's placeholder digest.
 *
 * The generated template is valid Rego with `sha256:…` where a digest belongs, so saving
 * it untouched would be accepted by the API and would admit nobody — a key locked out of
 * every bucket, reported as "policy saved". Checked rather than assumed, because the
 * placeholder can also survive an edit that filled in only some of the list.
 */
export function hasUnfilledPlaceholder(rego: string): boolean {
  return rego.includes(DIGEST_PLACEHOLDER);
}
