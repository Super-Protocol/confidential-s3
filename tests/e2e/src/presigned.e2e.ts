/**
 * Presigned URLs and the operations outside the v1 subset.
 *
 * A presigned URL is the one code path where the signature lives in the query string and
 * the caller is an ordinary HTTP client with no credentials of its own — so it is worth
 * exercising with `fetch`, not with the SDK that produced it.
 */

import {
  CreateBucketCommand,
  GetBucketVersioningCommand,
  GetObjectCommand,
  GetObjectTaggingCommand,
  PutBucketTaggingCommand,
  PutBucketVersioningCommand,
  PutObjectCommand,
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import { ACCOUNTS, clientFor, failure, SERVED_BUCKETS } from './harness';

const s3 = clientFor(ACCOUNTS.full);
const readonly = clientFor(ACCOUNTS.readonly);
const BUCKET = 'photos';

/**
 * The round trip runs against every served bucket mode: the gateway strips the caller's
 * query signature and re-signs with header auth for the backend, and a backend that sees
 * both forms refuses the request outright.
 */
describe.each(SERVED_BUCKETS)('presigned URLs against a $mode bucket', ({ bucket }) => {
  it('serves a presigned GET to a client holding no credentials', async () => {
    await s3.send(new PutObjectCommand({ Bucket: bucket, Key: 'presigned.txt', Body: 'signed' }));

    const url = await getSignedUrl(s3, new GetObjectCommand({ Bucket: bucket, Key: 'presigned.txt' }), {
      expiresIn: 300,
    });

    const response = await fetch(url);
    expect(response.status).toBe(200);
    expect(await response.text()).toBe('signed');
  });

  it('accepts a presigned PUT', async () => {
    const url = await getSignedUrl(s3, new PutObjectCommand({ Bucket: bucket, Key: 'uploaded-by-url.txt' }), {
      expiresIn: 300,
    });

    const put = await fetch(url, { method: 'PUT', body: 'via presigned url' });
    expect(put.status).toBe(200);

    const readBack = await fetch(
      await getSignedUrl(s3, new GetObjectCommand({ Bucket: bucket, Key: 'uploaded-by-url.txt' }), {
        expiresIn: 300,
      }),
    );
    expect(await readBack.text()).toBe('via presigned url');
  });
});

describe('presigned URLs', () => {
  it('refuses an expired presigned URL', async () => {
    const url = await getSignedUrl(
      s3,
      new GetObjectCommand({ Bucket: BUCKET, Key: 'presigned.txt' }),
      // Signed a minute ago with a one-second life.
      { expiresIn: 1, signingDate: new Date(Date.now() - 60_000) },
    );

    const response = await fetch(url);
    expect(response.status).toBe(403);
    expect(await response.text()).toContain('Request has expired');
  });

  it('refuses a presigned URL whose signature was tampered with', async () => {
    const url = await getSignedUrl(s3, new GetObjectCommand({ Bucket: BUCKET, Key: 'presigned.txt' }), {
      expiresIn: 300,
    });
    const tampered = new URL(url);
    const signature = tampered.searchParams.get('X-Amz-Signature') ?? '';
    tampered.searchParams.set('X-Amz-Signature', `${signature.slice(0, -1)}${signature.endsWith('0') ? '1' : '0'}`);

    const response = await fetch(tampered);
    expect(response.status).toBe(403);
    expect(await response.text()).toContain('SignatureDoesNotMatch');
  });

  it('carries the grants of the account that signed it, not of whoever opens it', async () => {
    const url = await getSignedUrl(
      readonly,
      new PutObjectCommand({ Bucket: BUCKET, Key: 'readonly-should-not-write.txt' }),
      { expiresIn: 300 },
    );

    const response = await fetch(url, { method: 'PUT', body: 'x' });
    expect(response.status).toBe(403);
    expect(await response.text()).toContain('AccessDenied');
  });
});

describe('operations outside the v1 subset', () => {
  // These are refused by the gateway itself, never forwarded: the engine would happily
  // configure behaviour the gateway does not model and therefore cannot enforce.
  it('refuses to switch versioning on, naming where it is set instead', async () => {
    // `GET ?versioning` left this list with ADR-002 §1 — it is a projection of what the
    // gateway already knows, and an empty document is what AWS answers for a bucket where
    // versioning was never enabled. What stays refused is *setting* it: versioning here
    // follows the bucket's object-lock flag, and both are chosen when the bucket is
    // created. `versioning.e2e.ts` owns the whole surface; this is the refusal that
    // belongs with the rest of the out-of-subset list.
    const served = await s3.send(new GetBucketVersioningCommand({ Bucket: BUCKET }));
    expect(served.Status).toBeUndefined();

    const refused = await failure(
      s3.send(new PutBucketVersioningCommand({ Bucket: BUCKET, VersioningConfiguration: { Status: 'Enabled' } })),
    );
    expect(refused.status).toBe(501);
    expect(refused.name).toBe('NotImplemented');
    expect(refused.message).toContain('control plane');
  });

  it('refuses object and bucket tagging', async () => {
    const bucketTagging = await failure(
      s3.send(new PutBucketTaggingCommand({ Bucket: BUCKET, Tagging: { TagSet: [{ Key: 'k', Value: 'v' }] } })),
    );
    expect(bucketTagging.status).toBe(501);

    const objectTagging = await failure(s3.send(new GetObjectTaggingCommand({ Bucket: BUCKET, Key: 'presigned.txt' })));
    expect(objectTagging.status).toBe(501);
  });

  it('refuses to create a bucket through the S3 API', async () => {
    // Bucket lifecycle belongs to the control plane, which is where the mode and the
    // backend are chosen (ADR-001 §3).
    const refused = await failure(s3.send(new CreateBucketCommand({ Bucket: 'brand-new-bucket' })));
    expect(refused.status).toBe(501);
  });
});
