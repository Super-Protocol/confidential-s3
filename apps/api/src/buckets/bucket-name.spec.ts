import { bucketNameError, isValidBucketName } from './bucket-name';

describe('bucket names', () => {
  it('accepts the names S3 clients can address', () => {
    for (const name of ['photos', 'my-bucket-2026', 'a.b.c', 'abc', 'a'.repeat(63)]) {
      expect(isValidBucketName(name)).toBe(true);
    }
  });

  it('rejects names outside the length limits', () => {
    expect(bucketNameError('ab')).toMatch(/between 3 and 63/);
    expect(bucketNameError('a'.repeat(64))).toMatch(/between 3 and 63/);
  });

  it('rejects characters and shapes the SDKs will not sign', () => {
    expect(bucketNameError('MyBucket')).toMatch(/lowercase/);
    expect(bucketNameError('my_bucket')).toMatch(/lowercase/);
    expect(bucketNameError('-bucket')).toMatch(/starting and ending/);
    expect(bucketNameError('bucket-')).toMatch(/starting and ending/);
    expect(bucketNameError('a..b')).toMatch(/adjacent dots/);
    expect(bucketNameError('a.-b')).toMatch(/dot next to a hyphen/);
    expect(bucketNameError('a-.b')).toMatch(/dot next to a hyphen/);
  });

  it('rejects a name shaped like an IP address, which is ambiguous with path-style addressing', () => {
    expect(bucketNameError('192.168.0.1')).toMatch(/IP address/);
    expect(isValidBucketName('192.168.0.1.2')).toBe(true);
  });
});
