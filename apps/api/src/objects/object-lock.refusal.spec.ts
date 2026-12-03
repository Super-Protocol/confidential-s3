import type { BucketView } from '../buckets/bucket.view';
import type { ObjectLockView } from './object.view';
import { explainCeiling, explainLockNotRecorded, explainRefusal } from './object-lock.refusal';

/**
 * The sentences the console puts in place of the data plane's opaque `403`.
 *
 * Worth testing as strings, because two of them are product claims ADR-002 §11 bounds: a
 * `COMPLIANCE` retention is not described as beyond everybody, only beyond every
 * credential this deployment issues, and a `GOVERNANCE` one has to say that an override
 * exists — otherwise the console is refusing something it is also offering.
 */

const bucket = (overrides: Partial<BucketView> = {}): BucketView => ({
  id: '00000000-0000-0000-0000-000000000001',
  name: 'vault',
  mode: 'internal',
  backStorageId: null,
  backendBucket: null,
  workspaceId: '00000000-0000-0000-0000-0000000000ff',
  createdAt: new Date('2026-12-01T00:00:00Z'),
  objectLockEnabled: true,
  maxRetentionDays: 365,
  defaultRetention: null,
  ...overrides,
});

const governance: ObjectLockView = {
  mode: 'GOVERNANCE',
  retainUntil: '2027-01-01T00:00:00.000Z',
  legalHold: false,
  protected: true,
};

describe('explaining a lock refusal', () => {
  it('names the mode and the date a retention holds an object until', () => {
    const message = explainRefusal(governance, 'invoices/2026.pdf', 'delete');

    expect(message).toContain('invoices/2026.pdf');
    expect(message).toContain('GOVERNANCE');
    expect(message).toContain('2027-01-01 00:00 UTC');
  });

  it('offers the override for GOVERNANCE and withholds it for COMPLIANCE', () => {
    expect(explainRefusal(governance, 'a.bin', 'delete')).toContain('bypassing it');

    const compliance = explainRefusal({ ...governance, mode: 'COMPLIANCE' }, 'a.bin', 'delete');
    expect(compliance).toContain('cannot be shortened or removed by any credential this deployment issues');
    // The bound of ADR-002 §11: not "nobody, ever", which the database does not support.
    expect(compliance).not.toMatch(/\bnobody\b/i);
  });

  it('says a legal hold is the thing to clear, and that a bypass will not do it', () => {
    const held = explainRefusal({ ...governance, legalHold: true }, 'a.bin', 'delete');

    expect(held).toContain('legal hold is on');
    expect(held).toContain('not lifted by a governance bypass');
  });

  it('describes both records when an object carries a retention and a hold', () => {
    const both = explainRefusal({ ...governance, legalHold: true }, 'a.bin', 'retention');

    expect(both).toContain('GOVERNANCE retention holds it until');
    expect(both).toContain('a legal hold is on');
  });

  it('does not invent a lock when the refusal was not about one', () => {
    // Either the lock lapsed between the listing and the request, or the `403` came from
    // somewhere else entirely. Both are better said than papered over.
    for (const lock of [null, { ...governance, protected: false }]) {
      const message = explainRefusal(lock, 'a.bin', 'delete');
      expect(message).not.toContain('GOVERNANCE');
      expect(message).toContain('a.bin');
    }
  });
});

describe('explaining the bucket ceiling', () => {
  it('names the ceiling, which is the one refusal ADR-002 lets say why', () => {
    const message = explainCeiling(bucket({ maxRetentionDays: 365 }));

    expect(message).toContain('365');
    expect(message).toContain('raise the maximum');
  });

  it('falls back to the other reason a date is refused when there is no ceiling', () => {
    expect(explainCeiling(bucket({ maxRetentionDays: null }))).toContain('in the future');
  });
});

describe('explaining a lock that was not recorded', () => {
  it('says which half happened, because the bytes are already there', () => {
    const message = explainLockNotRecorded('a.bin');

    expect(message).toContain('The bytes landed; the lock did not.');
    expect(message).toContain('a.bin');
  });
});
