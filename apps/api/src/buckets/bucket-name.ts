/**
 * S3 bucket naming rules, enforced here because the name is what an S3 client puts in
 * the URL: a name the SDKs will not address is a bucket nobody can ever use.
 *
 * This is the subset AWS calls "general purpose bucket naming rules", minus the
 * prefixes and suffixes reserved by specific AWS services, which mean nothing here.
 */

const MIN_LENGTH = 3;
const MAX_LENGTH = 63;
const SHAPE = /^[a-z0-9][a-z0-9.-]*[a-z0-9]$/;
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

export function bucketNameError(name: string): string | null {
  if (name.length < MIN_LENGTH || name.length > MAX_LENGTH) {
    return `must be between ${MIN_LENGTH} and ${MAX_LENGTH} characters`;
  }
  if (!SHAPE.test(name)) {
    return 'must be lowercase letters, digits, dots and hyphens, starting and ending with a letter or digit';
  }
  if (name.includes('..')) {
    return 'must not contain two adjacent dots';
  }
  if (name.includes('.-') || name.includes('-.')) {
    return 'must not contain a dot next to a hyphen';
  }
  // A name shaped like an address is ambiguous with path-style addressing.
  if (IPV4.test(name)) {
    return 'must not be formatted as an IP address';
  }
  return null;
}

export function isValidBucketName(name: string): boolean {
  return bucketNameError(name) === null;
}
