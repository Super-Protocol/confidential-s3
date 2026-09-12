import { bucketGrantObject, digestConditions, policyObject } from './policy';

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

describe('bucketGrantObject', () => {
  it('uses ** so the grant reaches nested keys', () => {
    // A single * stops at the delimiter; see the gateway test this mirrors.
    expect(bucketGrantObject('bkt-1')).toBe('/s3/bkt-1/**');
  });

  it('lines up with the paths policyObject produces', () => {
    expect(policyObject('bkt-1', 'nested/a.jpg').startsWith('/s3/bkt-1/')).toBe(true);
  });
});
