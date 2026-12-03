import { vi } from 'vitest';
import type { BucketView } from '../buckets/bucket.view';
import type { AppConfig } from '../config/env';
import type { ConsoleCredentialsService } from './console-credentials.service';
import { S3GatewayService } from './s3-gateway.service';

const CACHE_TTL_SECONDS = 5;
const secondsAgo = (seconds: number) => new Date(Date.now() - seconds * 1000);

function bucket(createdAt: Date): BucketView {
  return {
    id: 'bkt-1',
    name: 'photos',
    mode: 'internal',
    backStorageId: null,
    backendBucket: null,
    workspaceId: 'ws-1',
    createdAt,
    objectLockEnabled: false,
    maxRetentionDays: null,
    defaultRetention: null,
  };
}

function gateway(grantedAt: Date | null, cacheTtlSeconds = CACHE_TTL_SECONDS) {
  return new S3GatewayService(
    { lastGrantedAt: vi.fn().mockResolvedValue(grantedAt) } as unknown as ConsoleCredentialsService,
    { s3: { endpoint: 'http://gateway', region: 'us-east-1', cacheTtlSeconds } } as AppConfig,
  );
}

describe('syncPending', () => {
  it('is true while the bucket itself is newer than the gateway’s cache TTL', async () => {
    expect(await gateway(null).syncPending(bucket(secondsAgo(1)))).toBe(true);
  });

  it('is true on an old bucket whose console grant was only just written', async () => {
    // The console is granted a bucket the first time it browses one, so an existing
    // bucket opened for the first time has the same window as a new one — and this is
    // the half that the bucket's own age cannot see.
    expect(await gateway(secondsAgo(1)).syncPending(bucket(secondsAgo(86_400)))).toBe(true);
  });

  it('is false once both writes are older than the window', async () => {
    expect(await gateway(secondsAgo(86_400)).syncPending(bucket(secondsAgo(86_400)))).toBe(false);
  });

  it('is false where the gateway is configured to cache nothing', async () => {
    expect(await gateway(secondsAgo(1), 0).syncPending(bucket(secondsAgo(1)))).toBe(false);
  });
});
