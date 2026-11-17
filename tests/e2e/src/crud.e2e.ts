/**
 * The v1 object API of ADR-001 §6, driven by the AWS SDK against the real gateway.
 *
 * Everything here goes through SigV4 verification, the policy decision and the re-sign
 * proxy, and lands in real storage — a real Garage for an internal bucket (including the
 * bucket itself, which does not exist in the engine until the first request touches it),
 * and a second real Garage standing in for somebody else's S3 for an external one.
 *
 * The whole file runs once per served bucket mode. That is the claim external mode has
 * to meet: the same suite, the same assertions, a different backend.
 */

import {
  DeleteObjectCommand,
  DeleteObjectsCommand,
  GetObjectCommand,
  HeadBucketCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
} from '@aws-sdk/client-s3';
import { ACCOUNTS, body, clientFor, failure, filler, SERVED_BUCKETS } from './harness';

const s3 = clientFor(ACCOUNTS.full);

describe.each(SERVED_BUCKETS)('object CRUD against a $mode bucket', ({ bucket: BUCKET }) => {
  it('stores an object and reads it back', async () => {
    // For an internal bucket nothing provisioned it in Garage first: internal buckets
    // are "always available, no registration needed" (ADR-001 §3), so the gateway
    // creates it on the way past. For an external one the bucket is the tenant's and
    // already exists — the gateway must not have created it.
    await s3.send(
      new PutObjectCommand({
        Bucket: BUCKET,
        Key: 'greeting.txt',
        Body: 'hello confidential world',
        ContentType: 'text/plain',
      }),
    );

    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'greeting.txt' }));
    expect((await body(got.Body)).toString()).toBe('hello confidential world');
    expect(got.ContentType).toBe('text/plain');
  });

  it('round-trips a key with slashes, spaces and non-ASCII characters', async () => {
    // Percent-encoding has to survive signature verification and re-signing untouched.
    const key = '2026/отчёты/q3 report (final).pdf';
    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: 'pdf-bytes' }));

    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key }));
    expect((await body(got.Body)).toString()).toBe('pdf-bytes');

    const listed = await s3.send(new ListObjectsV2Command({ Bucket: BUCKET, Prefix: '2026/' }));
    expect(listed.Contents?.map((o) => o.Key)).toContain(key);
  });

  it('heads a bucket and an object', async () => {
    await expect(s3.send(new HeadBucketCommand({ Bucket: BUCKET }))).resolves.toBeDefined();

    const head = await s3.send(new HeadObjectCommand({ Bucket: BUCKET, Key: 'greeting.txt' }));
    expect(head.ContentLength).toBe(24);
    expect(head.ETag).toBeTruthy();
  });

  it('lists with a prefix and a delimiter', async () => {
    for (const key of ['tree/a.txt', 'tree/b.txt', 'tree/nested/c.txt']) {
      await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: key }));
    }

    const listed = await s3.send(new ListObjectsV2Command({ Bucket: BUCKET, Prefix: 'tree/', Delimiter: '/' }));
    expect(listed.Contents?.map((o) => o.Key).sort()).toEqual(['tree/a.txt', 'tree/b.txt']);
    expect(listed.CommonPrefixes?.map((p) => p.Prefix)).toEqual(['tree/nested/']);
  });

  it('serves a range GET of exactly the bytes asked for', async () => {
    const payload = filler(64 * 1024);
    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: 'blob.bin', Body: payload }));

    const ranged = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'blob.bin', Range: 'bytes=1000-1099' }));
    expect(ranged.ContentLength).toBe(100);
    expect(await body(ranged.Body)).toEqual(payload.subarray(1000, 1100));
  });

  it('deletes one object and reports the next read as missing', async () => {
    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: 'doomed.txt', Body: 'x' }));
    await s3.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: 'doomed.txt' }));

    const refused = await failure(s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'doomed.txt' })));
    expect(refused.status).toBe(404);
    expect(refused.name).toBe('NoSuchKey');
  });

  it('deletes many objects in one request', async () => {
    const keys = ['bulk/1', 'bulk/2', 'bulk/3'];
    for (const key of keys) {
      await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: key }));
    }

    const deleted = await s3.send(
      new DeleteObjectsCommand({
        Bucket: BUCKET,
        Delete: { Objects: keys.map((Key) => ({ Key })) },
      }),
    );
    expect(deleted.Deleted?.length).toBe(3);
    expect(deleted.Errors ?? []).toEqual([]);

    const listed = await s3.send(new ListObjectsV2Command({ Bucket: BUCKET, Prefix: 'bulk/' }));
    expect(listed.Contents ?? []).toEqual([]);
  });

  it('reports a missing bucket as NoSuchBucket', async () => {
    const refused = await failure(s3.send(new GetObjectCommand({ Bucket: 'no-such-bucket', Key: 'a' })));
    expect(refused.status).toBe(404);
    expect(refused.name).toBe('NoSuchBucket');
  });
});
