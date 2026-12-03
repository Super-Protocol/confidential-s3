import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import ruleSchema from '../policy/rule.schema.json';
import {
  advancedRegoTemplate,
  bucketGrantObject,
  CONSOLE_GRANT_ACTIONS,
  digestConditions,
  LOCK_POLICY_ACTIONS,
  POLICY_ACTIONS,
  parseDigestList,
  policyObject,
} from './policy';

describe('policy helpers', () => {
  it('builds the normalized object path the Rego model matches against', () => {
    expect(policyObject('bkt-1', '2026/a.jpg')).toBe('/s3/bkt-1/2026/a.jpg');
    // A list of the bucket root normalizes to an empty key, not a missing segment.
    expect(policyObject('bkt-1', '')).toBe('/s3/bkt-1/');
  });

  it('turns pasted digests into the conditions the built-in model understands', () => {
    expect(digestConditions(['sha256:abc', 'sha256:def'])).toEqual({
      evidenceDigest: { one_of: ['sha256:abc', 'sha256:def'] },
    });
  });
});

describe('policy actions', () => {
  it('carries the three Object Lock actions ADR-002 §8 names', () => {
    expect(POLICY_ACTIONS).toEqual(['read', 'write', 'delete', 'list', 'lock_read', 'lock_write', 'lock_bypass']);
    expect(LOCK_POLICY_ACTIONS.every((action) => POLICY_ACTIONS.includes(action))).toBe(true);
  });

  it('agrees with the rule schema the control plane validates against', () => {
    // The gateway compares `policy.action == input.action` as a string, so a value in one
    // list and not the other is a grant that stores cleanly and never matches.
    expect(new Set(ruleSchema.properties.action.enum)).toEqual(new Set(POLICY_ACTIONS));
  });

  it("keeps lock_bypass out of the console's own credential", () => {
    // Bypassing a governance retention from the console would be a break-glass path, and
    // ADR-002 open question 3 leaves that decision open. Spreading POLICY_ACTIONS into the
    // console grant would have taken it by accident.
    expect(CONSOLE_GRANT_ACTIONS).toContain('lock_read');
    expect(CONSOLE_GRANT_ACTIONS).toContain('lock_write');
    expect(CONSOLE_GRANT_ACTIONS).not.toContain('lock_bypass');
    expect(CONSOLE_GRANT_ACTIONS).toHaveLength(POLICY_ACTIONS.length - 1);
  });
});

describe('bucketGrantObject', () => {
  it('uses ** so the grant reaches nested keys', () => {
    // A single * stops at the delimiter; see the gateway test this mirrors.
    expect(bucketGrantObject('bkt-1')).toBe('/s3/bkt-1/**');
  });

  it('lines up with the paths policyObject produces', () => {
    expect(policyObject('bkt-1', 'nested/a.jpg').startsWith('/s3/bkt-1/')).toBe(true);
  });
});

describe('parseDigestList', () => {
  it('takes digests one per line, comma-separated, or both', () => {
    expect(parseDigestList('sha256:abc\nsha256:def')).toEqual(['sha256:abc', 'sha256:def']);
    expect(parseDigestList('sha256:abc, sha256:def')).toEqual(['sha256:abc', 'sha256:def']);
    expect(parseDigestList('  sha256:abc  ')).toEqual(['sha256:abc']);
  });

  it('drops blanks and repeats', () => {
    // Pasting the same digest twice is not a policy that names it twice.
    expect(parseDigestList('\n\nsha256:abc\n\nsha256:abc\n')).toEqual(['sha256:abc']);
    expect(parseDigestList('   ')).toEqual([]);
  });
});

describe('advancedRegoTemplate', () => {
  it('carries the digests of the simple policy it is generated from', () => {
    const rego = advancedRegoTemplate(['sha256:abc', 'sha256:def']);

    expect(rego).toContain('package sa_policy');
    expect(rego).toContain('"sha256:abc"');
    expect(rego).toContain('"sha256:def"');
  });

  it('matches the digest at both locations a real evidence service puts it', () => {
    // A Super Protocol cloud nests it under `clusterSpace`, everything else carries it
    // at the top level, and the built-in model matches either — so a module generated
    // from a simple policy has to admit the same callers that policy did (SUP-133).
    const rego = advancedRegoTemplate(['sha256:abc']);

    expect(rego).toContain('input.evidence.evidenceDigest in expected_digests');
    expect(rego).toContain('input.evidence.clusterSpace.evidenceDigest in expected_digests');
  });

  it('starts from a default deny', () => {
    // Anything that is not an explicit `true` denies, so a module without this is one
    // whose every rule has to be right rather than one whose gaps are refusals.
    expect(advancedRegoTemplate()).toContain('default allow = false');
  });

  it('is usable as a starting point with no digests to hand', () => {
    expect(advancedRegoTemplate()).toContain('sha256:');
  });

  /**
   * The template is Rego the *gateway* has to compile, and nothing on this side of the
   * workspace can tell whether it does. So the exact text lives in a fixture that the
   * gateway's own suite compiles and evaluates
   * (`gateway-policy`'s `the_console_template_compiles_and_admits_its_digest`) — the
   * same arrangement as `access-key-vectors.json`: change the template here and the
   * data plane's tests fail, rather than a tenant's first policy failing.
   */
  it('is the module the gateway’s suite compiles', () => {
    const fixture = join(dirname(fileURLToPath(import.meta.url)), '../fixtures/advanced-policy-template.rego');
    expect(advancedRegoTemplate(['sha256:9f2c4e1a'])).toBe(readFileSync(fixture, 'utf8'));
  });
});
