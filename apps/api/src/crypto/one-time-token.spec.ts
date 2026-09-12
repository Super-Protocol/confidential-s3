import { expiresInHours, hashToken, issueToken, tokenMatches } from './one-time-token';

describe('one-time tokens', () => {
  it('stores only a digest of the token it issues', () => {
    const { token, hash } = issueToken();

    expect(hash).not.toContain(token);
    expect(hash).toBe(hashToken(token));
    expect(tokenMatches(token, hash)).toBe(true);
  });

  it('does not match another token, or a missing digest', () => {
    const { hash } = issueToken();

    expect(tokenMatches(issueToken().token, hash)).toBe(false);
    expect(tokenMatches('anything', null)).toBe(false);
    expect(tokenMatches('anything', 'short')).toBe(false);
  });

  it('issues distinct tokens', () => {
    const tokens = new Set(Array.from({ length: 50 }, () => issueToken().token));

    expect(tokens.size).toBe(50);
  });

  it('computes an expiry relative to the moment it is asked', () => {
    const now = new Date('2026-01-01T00:00:00Z');

    expect(expiresInHours(24, now).toISOString()).toBe('2026-01-02T00:00:00.000Z');
  });
});
