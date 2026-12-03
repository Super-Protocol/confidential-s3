import { S3ServiceException } from '@aws-sdk/client-s3';
import { GATEWAY_SYNC_PENDING } from '@confidential-s3/contracts';
import { HttpException } from '@nestjs/common';
import { vi } from 'vitest';
import type { Principal } from '../auth/principal';
import type { BucketView } from '../buckets/bucket.view';
import type { BucketsService } from '../buckets/buckets.service';
import type { ObjectLockStore } from './object-lock.store';
import { ObjectsService } from './objects.service';
import type { S3GatewayService } from './s3-gateway.service';

/**
 * What the control plane does with a data-plane refusal.
 *
 * The data path itself needs a running gateway and is covered by `tests/console-e2e`;
 * what is testable here is the translation — and in particular the one case the control
 * plane is the only party able to recognise, a bucket the gateway has not synced yet
 * (SUP-1010).
 */
const PRINCIPAL: Principal = {
  userId: 'user-1',
  workspaceId: 'ws-1',
  role: 'admin',
  email: 'admin@example.com',
};

function s3Failure(code: string, status: number): S3ServiceException {
  return new S3ServiceException({
    name: code,
    $fault: 'client',
    $metadata: { httpStatusCode: status },
    message: code,
  });
}

function freshBucket(): BucketView {
  return {
    id: 'bkt-1',
    name: 'photos',
    mode: 'internal',
    backStorageId: null,
    backendBucket: null,
    workspaceId: 'ws-1',
    createdAt: new Date(),
    objectLockEnabled: false,
    maxRetentionDays: null,
    defaultRetention: null,
  };
}

/**
 * The service with a stubbed data plane. `syncPending` is what `S3GatewayService`
 * answers from the grant and the configured cache TTL — covered in its own spec and in
 * `gateway-sync.spec.ts`; here it is the input to the decision under test.
 */
function harness(bucket: BucketView, syncPending: boolean) {
  const send = vi.fn();

  const service = new ObjectsService(
    { get: vi.fn().mockResolvedValue(bucket) } as unknown as BucketsService,
    {
      clientFor: vi.fn().mockResolvedValue({ send }),
      syncPending: vi.fn().mockResolvedValue(syncPending),
    } as unknown as S3GatewayService,
    { forKeys: vi.fn().mockResolvedValue(new Map()) } as unknown as ObjectLockStore,
  );

  return { service, send };
}

async function listingFailure(service: ObjectsService): Promise<HttpException> {
  try {
    await service.list(PRINCIPAL, 'bkt-1', {});
  } catch (error) {
    if (error instanceof HttpException) return error;
    throw error;
  }
  throw new Error('the listing was expected to fail');
}

describe('listing a bucket the gateway has not synced yet', () => {
  it('reports provisioning rather than the gateway’s AccessDenied', async () => {
    const { service, send } = harness(freshBucket(), true);
    send.mockRejectedValue(s3Failure('AccessDenied', 403));

    const failure = await listingFailure(service);

    expect(failure.getStatus()).toBe(503);
    expect(failure.getResponse()).toMatchObject({ reason: GATEWAY_SYNC_PENDING });
    expect(JSON.stringify(failure.getResponse())).not.toContain('AccessDenied');
  });

  it('does the same for the NoSuchBucket the bucket cache answers with', async () => {
    const { service, send } = harness(freshBucket(), true);
    send.mockRejectedValue(s3Failure('NoSuchBucket', 404));

    const failure = await listingFailure(service);

    // Not the `404 no such object` a missing key gets: the bucket is there, and
    // answering "no such object" would send the reader looking for a deleted bucket.
    expect(failure.getStatus()).toBe(503);
    expect(failure.getResponse()).toMatchObject({ reason: GATEWAY_SYNC_PENDING });
  });
});

describe('listing a bucket the gateway is genuinely refusing', () => {
  it('lets the refusal stand once the sync window has passed', async () => {
    const { service, send } = harness(freshBucket(), false);
    send.mockRejectedValue(s3Failure('AccessDenied', 403));

    const failure = await listingFailure(service);

    expect(failure.getStatus()).toBe(502);
    expect(JSON.stringify(failure.getResponse())).toContain('AccessDenied');
  });

  it('never reads a code that cannot be a propagation delay as one', async () => {
    // Inside the window, but `InternalError` is not a thing propagation explains.
    const { service, send } = harness(freshBucket(), true);
    send.mockRejectedValue(s3Failure('InternalError', 500));

    expect((await listingFailure(service)).getStatus()).toBe(502);
  });
});
