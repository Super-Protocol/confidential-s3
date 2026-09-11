import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

/**
 * The one-time tokens that stand in for email: the deployment's bootstrap token and the
 * invite token issued with every new user (ADR-001 §7 — password auth, no SMTP).
 *
 * Only the SHA-256 of a token is stored. Plain SHA-256 rather than a password hash is
 * the right primitive here and not a shortcut: these are 256 bits of `randomBytes`, so
 * there is no dictionary to slow down, and they are checked on an unauthenticated
 * endpoint where an expensive hash is a denial-of-service lever.
 */

const TOKEN_BYTES = 32;

/** A fresh token: the value to show the user once, and the digest to store. */
export function issueToken(): { token: string; hash: string } {
  const token = randomBytes(TOKEN_BYTES).toString('base64url');
  return { token, hash: hashToken(token) };
}

export function hashToken(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

/** Constant-time comparison against a stored digest. False for an absent digest. */
export function tokenMatches(token: string, storedHash: string | null): boolean {
  if (!storedHash) return false;

  const actual = Buffer.from(hashToken(token), 'hex');
  const expected = Buffer.from(storedHash, 'hex');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export function expiresInHours(hours: number, now: Date = new Date()): Date {
  return new Date(now.getTime() + hours * 60 * 60 * 1000);
}
