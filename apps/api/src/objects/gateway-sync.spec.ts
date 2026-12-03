import { GATEWAY_SYNC_PENDING } from '@confidential-s3/contracts';
import { isSyncPending, isSyncPendingCode, syncPendingFailure } from './gateway-sync';

const NOW = new Date('2026-12-03T12:00:00.000Z');
const secondsAgo = (seconds: number) => new Date(NOW.getTime() - seconds * 1000);
const TTL = 5;

describe('isSyncPendingCode', () => {
  it('covers both codes an un-synced bucket or grant comes back as', () => {
    expect(isSyncPendingCode('AccessDenied')).toBe(true);
    expect(isSyncPendingCode('NoSuchBucket')).toBe(true);
  });

  it('leaves every other refusal alone', () => {
    // A ceiling, a malformed retention or an unreachable backend are answers about the
    // request, not about propagation, and describing them as a delay would be a lie
    // that retrying never resolves.
    for (const code of ['InvalidArgument', 'InvalidRetentionPeriod', 'NoSuchKey', 'InternalError']) {
      expect(isSyncPendingCode(code)).toBe(false);
    }
  });
});

describe('isSyncPending', () => {
  it('is true for a bucket created inside the gateway cache TTL', () => {
    expect(isSyncPending({ bucketCreatedAt: secondsAgo(1), grantedAt: null }, TTL, NOW)).toBe(true);
  });

  it('is true for a grant written inside the window on a bucket that is old', () => {
    // The case a bucket's own age misses: an existing bucket browsed in the console for
    // the first time is granted to the console account at that moment, and the
    // gateway's policy cache is the one that has not caught up.
    expect(isSyncPending({ bucketCreatedAt: secondsAgo(86_400), grantedAt: secondsAgo(2) }, TTL, NOW)).toBe(true);
  });

  it('stops being true once the TTL and its clock slack have passed', () => {
    const subject = { bucketCreatedAt: secondsAgo(TTL + 3), grantedAt: secondsAgo(TTL + 3) };
    expect(isSyncPending(subject, TTL, NOW)).toBe(false);
  });

  it('allows the TTL a couple of seconds of slack', () => {
    // An entry cached a moment before the write expires a full TTL after it, and the
    // control plane's clock is not the database's. Just past the TTL is still the window.
    expect(isSyncPending({ bucketCreatedAt: secondsAgo(TTL + 1), grantedAt: null }, TTL, NOW)).toBe(true);
  });

  it('is never true where the gateway caches nothing', () => {
    // `cache_ttl_seconds: 0` is how both end-to-end suites run the gateway, and there a
    // refusal is the data plane's real answer at the moment it was asked.
    expect(isSyncPending({ bucketCreatedAt: NOW, grantedAt: NOW }, 0, NOW)).toBe(false);
  });

  it('is not true for a bucket the console was never granted', () => {
    expect(isSyncPending({ bucketCreatedAt: secondsAgo(86_400), grantedAt: null }, TTL, NOW)).toBe(false);
  });
});

describe('syncPendingFailure', () => {
  it('answers 503 with the reason the console keys its own screen off', () => {
    const failure = syncPendingFailure('photos');

    expect(failure.getStatus()).toBe(503);
    expect(failure.getResponse()).toMatchObject({ statusCode: 503, reason: GATEWAY_SYNC_PENDING });
  });

  it('names the bucket and says the wait is seconds, not an error to act on', () => {
    const body = syncPendingFailure('photos').getResponse() as { message: string };

    expect(body.message).toContain('"photos"');
    expect(body.message).toContain('still being provisioned');
    // The thing the old answer said, and the whole point of this one: no `AccessDenied`.
    expect(body.message).not.toContain('AccessDenied');
  });
});
