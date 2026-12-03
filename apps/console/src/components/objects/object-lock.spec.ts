import type { Bucket, ObjectLock } from '../../lib/types';
import {
  canBypass,
  defaultRetainUntil,
  describeDefaultRetention,
  earliestRetainUntil,
  isProtected,
  latestRetainUntil,
  lockBadge,
  modeLimitation,
  refusalReason,
  SUBSET_NOTE,
} from './object-lock';

const bucket = (overrides: Partial<Bucket> = {}): Bucket => ({
  id: 'b-1',
  name: 'vault',
  mode: 'internal',
  backStorageId: null,
  backendBucket: null,
  workspaceId: 'w-1',
  createdAt: '2026-12-01T00:00:00.000Z',
  objectLockEnabled: true,
  maxRetentionDays: 365,
  defaultRetention: null,
  ...overrides,
});

const lock = (overrides: Partial<ObjectLock> = {}): ObjectLock => ({
  mode: 'GOVERNANCE',
  retainUntil: '2027-01-01T00:00:00.000Z',
  legalHold: false,
  protected: true,
  ...overrides,
});

/** A fixed "now" so the date arithmetic below is not a function of when it is run. */
const NOW = new Date('2026-12-03T09:00:00.000Z');

describe('lockBadge', () => {
  it('has nothing to show for an object with no lock record', () => {
    expect(lockBadge(null)).toBeNull();
  });

  it('leads with the legal hold, because it outlives the retention beside it', () => {
    const badge = lockBadge(lock({ legalHold: true }));

    expect(badge?.label).toBe('Legal hold');
    expect(badge?.detail).toContain('A hold has no expiry');
  });

  it('names the mode and the date while a retention is in force', () => {
    const badge = lockBadge(lock());

    expect(badge?.label).toContain('Governance');
    expect(badge?.label).toContain('1 Jan 2027');
    expect(badge?.tone).toBe('warning');
  });

  it('does not call an expired retention a lock', () => {
    // The row survives its own date (ADR-002: rows exist only while an object is locked,
    // and nothing sweeps a lapsed one). Showing "locked" here would be the console
    // claiming a guarantee the deployment no longer has.
    const badge = lockBadge(lock({ retainUntil: '2026-01-01T00:00:00.000Z', protected: false }));

    expect(badge?.label).toBe('Retention expired');
    expect(badge?.tone).toBe('secondary');
    expect(badge?.detail).toContain('can be overwritten and deleted again');
  });
});

describe('isProtected', () => {
  it('is the data plane’s answer and not the presence of a record', () => {
    expect(isProtected(null)).toBe(false);
    expect(isProtected(lock({ protected: false }))).toBe(false);
    expect(isProtected(lock())).toBe(true);
  });
});

describe('canBypass', () => {
  it('is offered to an admin facing a protected GOVERNANCE retention', () => {
    expect(canBypass(lock(), 'admin')).toBe(true);
  });

  it('is never offered to a user, whatever the lock', () => {
    expect(canBypass(lock(), 'user')).toBe(false);
  });

  it('is not offered for COMPLIANCE, which no credential can relax', () => {
    expect(canBypass(lock({ mode: 'COMPLIANCE' }), 'admin')).toBe(false);
  });

  it('is not offered while a legal hold is on, which a bypass does not lift', () => {
    expect(canBypass(lock({ legalHold: true }), 'admin')).toBe(false);
  });

  it('is pointless on an object nothing is protecting', () => {
    expect(canBypass(lock({ protected: false }), 'admin')).toBe(false);
    expect(canBypass(null, 'admin')).toBe(false);
  });
});

describe('refusalReason', () => {
  it('tells an admin the override exists and a user that it does not exist for them', () => {
    expect(refusalReason(lock(), 'admin')).toContain('You may override it below');
    expect(refusalReason(lock(), 'user')).toContain('your role cannot');
  });

  it('bounds COMPLIANCE to what the deployment actually promises', () => {
    const message = refusalReason(lock({ mode: 'COMPLIANCE' }), 'admin');

    expect(message).toContain('It lapses on its own date and not before.');
    // ADR-002 §11: this is not AWS COMPLIANCE's "not even the account root".
    expect(message).not.toMatch(/\bnever\b.*\bnobody\b/i);
  });

  it('sends a reader to the hold rather than to a bypass when a hold is on', () => {
    expect(refusalReason(lock({ legalHold: true }), 'admin')).toContain('Turn the hold off first');
  });
});

describe('the dates a retention form offers', () => {
  it('starts tomorrow, because a retain-until date has to be in the future', () => {
    expect(earliestRetainUntil(NOW)).toBe('2026-12-04');
  });

  it('stops at the bucket ceiling, and nowhere when there is none', () => {
    expect(latestRetainUntil(bucket({ maxRetentionDays: 30 }), NOW)).toBe('2027-01-02');
    expect(latestRetainUntil(bucket({ maxRetentionDays: null }), NOW)).toBeNull();
  });

  it('pre-fills what the bucket’s own default rule would give a new object', () => {
    expect(defaultRetainUntil({ mode: 'GOVERNANCE', days: 30, years: null }, NOW)).toBe('2027-01-02');
    // A year is 365 days, which is what AWS does and what the gateway evaluates.
    expect(defaultRetainUntil({ mode: 'COMPLIANCE', days: null, years: 1 }, NOW)).toBe('2027-12-03');
    expect(defaultRetainUntil(null, NOW)).toBeNull();
  });
});

describe('describeDefaultRetention', () => {
  it('says there is no rule rather than leaving the field blank', () => {
    expect(describeDefaultRetention(null)).toContain('No default rule');
  });

  it('reports the element the bucket was configured with', () => {
    expect(describeDefaultRetention({ mode: 'GOVERNANCE', days: 30, years: null })).toContain('30 day(s)');
    expect(describeDefaultRetention({ mode: 'COMPLIANCE', days: null, years: 7 })).toContain('7 year(s)');
  });
});

describe('what the console publishes about each mode (ADR-002 §9, §11)', () => {
  it('says nothing extra for an internal bucket, where there is no second path', () => {
    expect(modeLimitation(bucket({ mode: 'internal' }))).toBeNull();
  });

  it('states the external limitation as the end of the gateway’s monopoly', () => {
    const text = modeLimitation(bucket({ mode: 'external' })) ?? '';

    expect(text).toContain('backend');
    expect(text).toContain('cannot stop');
  });

  it('states external-encrypted as the middle case, not a strong one', () => {
    const text = modeLimitation(bucket({ mode: 'external_encrypted' })) ?? '';

    expect(text).toContain('single out one object');
    // The half that makes it the middle case rather than the strong one.
    expect(text).toContain('delete the whole prefix');
  });

  it('says the subset out loud: one version per key, and no versioning to switch on', () => {
    expect(SUBSET_NOTE).toContain('one version per key');
    expect(SUBSET_NOTE).toContain('versioning is not something a client turns on here');
  });
});
