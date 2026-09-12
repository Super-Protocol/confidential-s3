import { randomBytes } from 'node:crypto';
import { open, SealedValueError, seal } from './sealed-value';

const key = randomBytes(32);

describe('sealed values', () => {
  it('round-trips a secret', () => {
    const sealed = seal(key, 'back_storage.secret_access_key', 'super-secret');

    expect(sealed).not.toContain('super-secret');
    expect(open(key, 'back_storage.secret_access_key', sealed)).toBe('super-secret');
  });

  it('is non-deterministic, so equal secrets do not produce equal ciphertext', () => {
    const a = seal(key, 'bucket.kek', 'same');
    const b = seal(key, 'bucket.kek', 'same');

    expect(a).not.toBe(b);
    expect(open(key, 'bucket.kek', b)).toBe('same');
  });

  it('refuses a value sealed for a different purpose', () => {
    const sealed = seal(key, 'back_storage.access_key_id', 'AKIA...');

    expect(() => open(key, 'back_storage.secret_access_key', sealed)).toThrow(SealedValueError);
  });

  it('refuses a value whose purpose label was edited to match', () => {
    // The label is also in the AAD, so rewriting the visible half does not help.
    const sealed = seal(key, 'back_storage.access_key_id', 'AKIA...');
    const relabelled = sealed.replace('back_storage.access_key_id', 'back_storage.secret_access_key');

    expect(() => open(key, 'back_storage.secret_access_key', relabelled)).toThrow(/failed authentication/);
  });

  it('refuses a value sealed under a different master key', () => {
    const sealed = seal(key, 'bucket.kek', 'kek');

    expect(() => open(randomBytes(32), 'bucket.kek', sealed)).toThrow(/failed authentication/);
  });

  it('refuses tampered ciphertext', () => {
    const sealed = seal(key, 'bucket.kek', 'kek');
    const body = sealed.split(':')[2];
    const flipped = Buffer.from(body, 'base64url');
    flipped[flipped.length - 1] ^= 0xff;

    expect(() => open(key, 'bucket.kek', `v1:bucket.kek:${flipped.toString('base64url')}`)).toThrow(
      /failed authentication/,
    );
  });

  it('rejects malformed and truncated input rather than throwing something opaque', () => {
    expect(() => open(key, 'bucket.kek', 'nonsense')).toThrow(SealedValueError);
    expect(() => open(key, 'bucket.kek', 'v2:bucket.kek:abcd')).toThrow(/unsupported sealed-value version/);
    expect(() => open(key, 'bucket.kek', 'v1:bucket.kek:AAAA')).toThrow(/truncated/);
  });
});
