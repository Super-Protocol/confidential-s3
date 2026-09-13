import type { Confinement } from '../../lib/types';
import {
  conditionsPreview,
  digestsOf,
  hasUnfilledPlaceholder,
  initialDigests,
  initialMode,
  initialRego,
  isUnrepresentableSimplePolicy,
} from './confinement';

const simple = (conditions: Record<string, unknown>): Confinement => ({ mode: 'simple', conditions, rego: null });

const advanced = (rego: string): Confinement => ({ mode: 'advanced', conditions: null, rego });

describe('digestsOf', () => {
  it('reads back the digests the console itself wrote', () => {
    expect(digestsOf(simple({ evidenceDigest: { one_of: ['sha256:abc', 'sha256:def'] } }))).toEqual([
      'sha256:abc',
      'sha256:def',
    ]);
  });

  it('reads the bare scalar form too, which the model accepts and a human may write', () => {
    expect(digestsOf(simple({ evidenceDigest: 'sha256:abc' }))).toEqual(['sha256:abc']);
  });

  it('refuses to represent conditions the digest editor cannot express', () => {
    // Saving these from the simple tab would silently replace a policy the API allows
    // but this editor has no box for.
    expect(digestsOf(simple({ evidenceDigest: { prefix: 'sha256:' } }))).toBeNull();
    expect(digestsOf(simple({ evidenceDigest: { one_of: ['sha256:abc'] }, tcbStatus: 'UpToDate' }))).toBeNull();
    expect(digestsOf(simple({ evidence: 'exists' }))).toBeNull();
  });

  it('has nothing to read from an advanced policy or an unconfined key', () => {
    expect(digestsOf(advanced('package sa_policy\n'))).toBeNull();
    expect(digestsOf(null)).toBeNull();
  });
});

describe('isUnrepresentableSimplePolicy', () => {
  it('is what the editor warns about, and only for a simple policy it cannot show', () => {
    expect(isUnrepresentableSimplePolicy(simple({ evidenceDigest: { prefix: 'sha256:' } }))).toBe(true);
    expect(isUnrepresentableSimplePolicy(simple({ evidenceDigest: { one_of: ['sha256:abc'] } }))).toBe(false);
    expect(isUnrepresentableSimplePolicy(advanced('package sa_policy\n'))).toBe(false);
    expect(isUnrepresentableSimplePolicy(null)).toBe(false);
  });
});

describe('the tab the editor opens on', () => {
  it('is the mode the key is already confined in', () => {
    expect(initialMode(advanced('package sa_policy\n'))).toBe('advanced');
    expect(initialMode(simple({ evidenceDigest: { one_of: ['sha256:abc'] } }))).toBe('simple');
  });

  it('is simple for an unconfined key — the mode that needs no policy language', () => {
    expect(initialMode(null)).toBe('simple');
  });
});

describe('initialDigests', () => {
  it('fills the box with what is already saved, one per line', () => {
    expect(initialDigests(simple({ evidenceDigest: { one_of: ['sha256:abc', 'sha256:def'] } }))).toBe(
      'sha256:abc\nsha256:def',
    );
  });

  it('is empty when there is nothing to edit', () => {
    expect(initialDigests(null)).toBe('');
    expect(initialDigests(simple({ evidenceDigest: { prefix: 'sha256:' } }))).toBe('');
  });
});

describe('initialRego', () => {
  it('shows the module that is already saved, untouched', () => {
    const module = 'package sa_policy\n\nallow = true\n';
    expect(initialRego(advanced(module))).toBe(module);
  });

  it('carries a simple policy into the advanced editor rather than starting blank', () => {
    // Switching modes should start from a policy that admits the callers the simple one
    // did — otherwise the first save is an outage.
    const rego = initialRego(simple({ evidenceDigest: { one_of: ['sha256:abc'] } }));
    expect(rego).toContain('package sa_policy');
    expect(rego).toContain('sha256:abc');
  });

  it('offers a template for a key that has no policy at all', () => {
    expect(initialRego(null)).toContain('default allow = false');
  });
});

describe('conditionsPreview', () => {
  it('shows the exact policy the paste will be saved as', () => {
    expect(JSON.parse(conditionsPreview('sha256:abc\nsha256:def') ?? '')).toEqual({
      evidenceDigest: { one_of: ['sha256:abc', 'sha256:def'] },
    });
  });

  it('shows nothing until something is pasted', () => {
    // An empty `one_of` is a policy that admits nobody; previewing it as if it were a
    // draft would be showing the user a lockout.
    expect(conditionsPreview('')).toBeNull();
    expect(conditionsPreview('  \n ')).toBeNull();
  });
});

describe('hasUnfilledPlaceholder', () => {
  it('catches a template nobody filled in', () => {
    // Valid Rego that saves cleanly and admits nobody: the worst kind of policy to
    // accept, because the console would report it as saved.
    expect(hasUnfilledPlaceholder(initialRego(null))).toBe(true);
  });

  it('passes a template generated from real digests', () => {
    expect(hasUnfilledPlaceholder(initialRego(simple({ evidenceDigest: { one_of: ['sha256:abc'] } })))).toBe(false);
  });

  it('passes a module somebody wrote themselves', () => {
    expect(hasUnfilledPlaceholder('package sa_policy\n\nallow { input.action == "read" }\n')).toBe(false);
  });
});
